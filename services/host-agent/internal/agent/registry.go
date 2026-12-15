package agent

import (
	"sync"

	"ownmesh/services/host-agent/internal/policy"
)

// Channel kinds bound to the verified lease.
const (
	KindSFTP      = "sftp"
	KindTransfer  = "ownmesh-transfer"
	KindRFB       = "ownmesh-rfb"
	KindFileOp    = "ownmesh-fileop-v1"
	KindClipboard = "ownmesh-clipboard-v1"
	KindRotate    = "ownmesh-rotate-v1"
)

// ChannelHandle tracks one active channel/exec bound for its lifetime to the
// authenticated principal, public key, session, grant snapshot, and revision.
type ChannelHandle struct {
	ID        string
	Principal string
	PublicKey string
	Session   string
	Kind      string
	Remote    string
	Files     string
	Clipboard bool
	Revision  int64

	revoked  chan struct{}
	once     sync.Once
	reasonMu sync.Mutex
	reason   string
	closeFn  func()
}

// Done returns a channel closed when this handle is revoked.
func (h *ChannelHandle) Done() <-chan struct{} { return h.revoked }

// RevokeReason returns the recorded revocation reason.
func (h *ChannelHandle) RevokeReason() string {
	h.reasonMu.Lock()
	defer h.reasonMu.Unlock()
	return h.reason
}

// SetCloseFn registers the function that forcibly unblocks the channel.
func (h *ChannelHandle) SetCloseFn(fn func()) {
	h.reasonMu.Lock()
	h.closeFn = fn
	h.reasonMu.Unlock()
}

func (h *ChannelHandle) revoke(reason string) {
	h.once.Do(func() {
		h.reasonMu.Lock()
		if h.reason == "" {
			h.reason = reason
		}
		fn := h.closeFn
		h.reasonMu.Unlock()
		close(h.revoked)
		if fn != nil {
			fn()
		}
	})
}

// Registry tracks all active channels and implements policy.Revoker.
type Registry struct {
	mu      sync.Mutex
	handles map[string]*ChannelHandle
	policy  *policy.Manager
}

var _ policy.Revoker = (*Registry)(nil)

// NewRegistry creates a channel registry bound to the policy manager.
func NewRegistry(pm *policy.Manager) *Registry {
	return &Registry{handles: make(map[string]*ChannelHandle), policy: pm}
}

// Register adds a handle. The caller supplies an id (channel id).
func (r *Registry) Register(h *ChannelHandle) {
	r.mu.Lock()
	r.handles[h.ID] = h
	r.mu.Unlock()
	// Close the gap between currentGrant and registering the handler. A
	// concurrent lease replacement must either see us or be visible here.
	h.recheck(r.policy.Current())
}

// Unregister removes a handle.
func (r *Registry) Unregister(id string) {
	r.mu.Lock()
	delete(r.handles, id)
	r.mu.Unlock()
}

// Revoke revokes one handle by id.
func (r *Registry) Revoke(id, reason string) {
	r.mu.Lock()
	h := r.handles[id]
	r.mu.Unlock()
	if h != nil {
		h.revoke(reason)
	}
}

// CloseAll implements policy.Revoker: it revokes every active channel/relay.
func (r *Registry) CloseAll(reason string) {
	r.mu.Lock()
	list := make([]*ChannelHandle, 0, len(r.handles))
	for _, h := range r.handles {
		list = append(list, h)
	}
	r.mu.Unlock()
	for _, h := range list {
		h.revoke(reason)
	}
}

// Recheck implements policy.Revoker: after a verified renewal, every
// active channel is re-evaluated against the current verified lease/grant and
// closed if its capability disappeared or was downgraded.
func (r *Registry) Recheck() {
	lease := r.policy.Current()
	r.mu.Lock()
	list := make([]*ChannelHandle, 0, len(r.handles))
	for _, h := range r.handles {
		list = append(list, h)
	}
	r.mu.Unlock()
	for _, h := range list {
		h.recheck(lease)
	}
}

func (h *ChannelHandle) recheck(lease *policy.Lease) {
	if lease == nil {
		h.revoke("lease_expired")
		return
	}
	grant := lease.Policy.GrantForPublicKey(h.PublicKey)
	if grant == nil || grant.SourceID != h.Principal || lease.Policy.PeerByID(h.Principal) == nil {
		h.revoke("policy_revoked")
		return
	}
	if !capabilityAllowed(h.Kind, grant) || grant.Remote != h.Remote || grant.Files != h.Files || grant.Clipboard != h.Clipboard {
		h.revoke("policy_downgraded")
		return
	}
	h.reasonMu.Lock()
	h.Revision = lease.PolicyRevision
	h.reasonMu.Unlock()
}

// Count returns the number of active handles.
func (r *Registry) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.handles)
}

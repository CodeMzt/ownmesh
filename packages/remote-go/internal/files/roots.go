// SPDX-License-Identifier: GPL-3.0-or-later

package files

import (
	"context"
	"crypto/subtle"
	"errors"
	"sync"
)

// Root registry errors. Platform adapters map missing folders, revoked SAF
// tree grants and expired picker grants to these sentinels.
var (
	ErrRootMissing     = errors.New("root grant missing")
	ErrRootExpired     = errors.New("root grant expired")
	ErrRootUnavailable = errors.New("root grant unavailable")
)

// RootGrant is an opaque platform capability (desktop folder path, Android
// persistable SAF tree URI, HarmonyOS picker grant) held in memory only by the
// root registry and never written into journals.
type RootGrant struct {
	RootID string
	Kind   string
	Handle []byte
}

// RootRegistry resolves opaque root ids to platform capabilities. The registry
// itself is stored outside journals in app-protected storage.
type RootRegistry interface {
	Resolve(ctx context.Context, rootID string) (*RootGrant, error)
}

// MemoryRootRegistry is a concurrency-safe root registry for tests and simple
// adapters.
type MemoryRootRegistry struct {
	mu       sync.Mutex
	grants   map[string]*RootGrant
	failures map[string]error
}

// NewMemoryRootRegistry creates an empty registry.
func NewMemoryRootRegistry() *MemoryRootRegistry {
	return &MemoryRootRegistry{grants: map[string]*RootGrant{}, failures: map[string]error{}}
}

// Register adds or replaces a root grant.
func (r *MemoryRootRegistry) Register(g RootGrant) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := g
	cp.Handle = append([]byte(nil), g.Handle...)
	r.grants[g.RootID] = &cp
	delete(r.failures, g.RootID)
}

// Revoke removes a root grant (subsequent Resolve returns ErrRootMissing).
func (r *MemoryRootRegistry) Revoke(rootID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.grants, rootID)
}

// SetFailure makes Resolve return err for rootID without removing the grant.
func (r *MemoryRootRegistry) SetFailure(rootID string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		delete(r.failures, rootID)
		return
	}
	r.failures[rootID] = err
}

// Resolve implements RootRegistry.
func (r *MemoryRootRegistry) Resolve(ctx context.Context, rootID string) (*RootGrant, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err, ok := r.failures[rootID]; ok {
		return nil, err
	}
	g, ok := r.grants[rootID]
	if !ok {
		return nil, ErrRootMissing
	}
	cp := *g
	cp.Handle = append([]byte(nil), g.Handle...)
	return &cp, nil
}

// SourceStat is the local source metadata used for resume validation.
type SourceStat struct {
	Size    uint64
	MtimeNS int64
}

// LocalVerifier provides read-only source validation for resume. Platform
// adapters implement it over the root capability (fd/SAF/path); the verifier
// never receives plaintext paths from renderer code.
type LocalVerifier interface {
	Stat(ctx context.Context, root *RootGrant, relPath string) (SourceStat, error)
	HashPrefix(ctx context.Context, root *RootGrant, relPath string, n uint64) (string, error)
}

// RestoreStatus is the outcome of restore/reselect validation.
type RestoreStatus struct {
	State           string
	NeedsReselect   bool
	Reason          string
	BindingVerified bool
	SourceUnchanged bool
	PrefixVerified  bool
}

func rootFailureReason(err error) string {
	switch {
	case errors.Is(err, ErrRootMissing):
		return CodeRootMissing
	case errors.Is(err, ErrRootExpired):
		return CodeRootExpired
	default:
		return CodeRootUnavailable
	}
}

func (r *RestoreStatus) markNeedsReselect(j *Journal, reason string, now int64) *RestoreStatus {
	j.State = StateNeedsReselect
	j.UpdatedAt = now
	r.State = StateNeedsReselect
	r.NeedsReselect = true
	r.Reason = reason
	return r
}

func verifySourceAndPrefix(ctx context.Context, j *Journal, localRelPath string, verifier LocalVerifier, localRoot *RootGrant) error {
	if verifier == nil {
		return nil
	}
	stat, err := verifier.Stat(ctx, localRoot, localRelPath)
	if err != nil {
		return fail(CodeSourceChanged, "local source cannot be stat'ed")
	}
	if stat.Size != j.SourceSize || stat.MtimeNS != j.SourceMtimeNS {
		return fail(CodeSourceChanged, "source size/mtime changed; transfer must restart from zero")
	}
	if j.BytesCommitted > 0 {
		prefix, herr := verifier.HashPrefix(ctx, localRoot, localRelPath, j.BytesCommitted)
		if herr != nil {
			return fail(CodePrefixMismatch, "verified prefix cannot be rehashed")
		}
		if subtle.ConstantTimeCompare([]byte(prefix), []byte(j.PrefixSHA256)) != 1 {
			return fail(CodePrefixMismatch, "local prefix digest does not match journal prefix_sha256; restart from zero")
		}
	}
	return nil
}

// RestoreJournal validates a journal on restart: it decrypts locator paths
// with AAD binding, resolves both opaque roots through the root registry,
// recomputes the binding hash, and verifies source metadata and the committed
// prefix. Missing/expired/undecryptable locators move the journal to
// needs_reselect (caller persists the updated journal). A wrong binding fails
// with binding_mismatch; changed source fails with source_changed; a prefix
// mismatch fails with prefix_mismatch (the transfer then restarts from zero).
func RestoreJournal(ctx context.Context, j *Journal, cipher *LocatorCipher, registry RootRegistry, verifier LocalVerifier, now int64) (*RestoreStatus, error) {
	if err := ValidateJournal(j); err != nil {
		return nil, err
	}
	if cipher == nil || registry == nil {
		return nil, fail(CodeCryptoUnavailable, "cipher and root registry are required")
	}
	st := &RestoreStatus{State: j.State}
	if j.State == StateNeedsReselect {
		st.NeedsReselect = true
	}
	binding, err := j.PlainBinding(cipher)
	if err != nil {
		return st.markNeedsReselect(j, "locator_unavailable", now), nil
	}
	h, herr := BindingHash(binding)
	if herr != nil || h != j.JournalID || h != j.BindingHash {
		return st, fail(CodeBindingMismatch, "recomputed binding hash does not match journal_id")
	}
	st.BindingVerified = true
	localRoot, lerr := registry.Resolve(ctx, j.LocalRootID)
	if lerr != nil {
		return st.markNeedsReselect(j, rootFailureReason(lerr), now), nil
	}
	remoteRoot, rerr := registry.Resolve(ctx, j.RemoteRootID)
	if rerr != nil {
		return st.markNeedsReselect(j, rootFailureReason(rerr), now), nil
	}
	st.Reason = ""
	_ = remoteRoot
	if err := verifySourceAndPrefix(ctx, j, binding.LocalRelPath, verifier, localRoot); err != nil {
		st.SourceUnchanged = CodeOf(err) != CodeSourceChanged
		st.PrefixVerified = CodeOf(err) != CodePrefixMismatch
		return st, err
	}
	st.SourceUnchanged = true
	st.PrefixVerified = true
	if j.State == StateNeedsReselect {
		j.State = StateActive
		j.UpdatedAt = now
	}
	st.State = j.State
	st.NeedsReselect = false
	return st, nil
}

// ReselectJournal validates an explicit user re-selection (new logical
// binding/paths) against the existing journal. Resume is allowed only when the
// recomputed binding hash equals the journal id and the source metadata and
// prefix digest still match; otherwise the caller must restart from zero.
func ReselectJournal(ctx context.Context, j *Journal, cipher *LocatorCipher, selected PlainBinding, registry RootRegistry, verifier LocalVerifier, now int64) (*RestoreStatus, error) {
	if err := ValidateJournal(j); err != nil {
		return nil, err
	}
	if cipher == nil || registry == nil {
		return nil, fail(CodeCryptoUnavailable, "cipher and root registry are required")
	}
	if err := selected.Validate(); err != nil {
		return nil, err
	}
	st := &RestoreStatus{State: j.State}
	if j.State == StateNeedsReselect {
		st.NeedsReselect = true
	}
	selHash, herr := BindingHash(selected)
	if herr != nil {
		return st, fail(CodeJournalInvalid, "selected binding is invalid")
	}
	// Stored paths must also decrypt and bind to the same journal.
	if _, verr := j.VerifyBinding(cipher); verr != nil {
		if CodeOf(verr) == CodeLocatorFailed {
			return st.markNeedsReselect(j, "locator_unavailable", now), nil
		}
		return st, verr
	}
	if selHash != j.JournalID {
		return st, fail(CodeBindingMismatch, "selected folder/file binding hash does not match journal; restart from zero")
	}
	st.BindingVerified = true
	localRoot, lerr := registry.Resolve(ctx, selected.LocalRootID)
	if lerr != nil {
		return st.markNeedsReselect(j, rootFailureReason(lerr), now), nil
	}
	remoteRoot, rerr := registry.Resolve(ctx, selected.RemoteRootID)
	if rerr != nil {
		return st.markNeedsReselect(j, rootFailureReason(rerr), now), nil
	}
	_ = remoteRoot
	if err := verifySourceAndPrefix(ctx, j, selected.LocalRelPath, verifier, localRoot); err != nil {
		return st, err
	}
	st.SourceUnchanged = true
	st.PrefixVerified = true
	j.State = StateActive
	j.UpdatedAt = now
	st.State = StateActive
	st.NeedsReselect = false
	st.Reason = ""
	return st, nil
}

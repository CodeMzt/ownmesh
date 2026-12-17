package policy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ownmesh/services/host-agent/internal/canonjson"
)

// TestHostRebootProof is the M0.5 #8.3 / G3-03 two-phase reboot proof.
//
// Standalone compiled interface (go test -c):
//
//	OWNMESH_REBOOT_PHASE=learn  OWNMESH_REBOOT_STATE=/run/om-reboot/state ./binary -test.run=^TestHostRebootProof$
//	reboot the offline synthetic guest
//	OWNMESH_REBOOT_PHASE=resume OWNMESH_REBOOT_STATE=/run/om-reboot/state ./binary -test.run=^TestHostRebootProof$
//
// Without OWNMESH_REBOOT_PHASE, the test creates a temporary state directory and
// invokes itself twice as fresh child processes (learn, then resume). The state
// directory is strictly dedicated and synthetic: learn requires it to be empty
// and resume requires only the production pin state file and initialization
// marker. No private keys, grants, leases, or other secrets are persisted or
// printed; only fixed PASS markers are emitted.
const (
	rebootPhaseEnv    = "OWNMESH_REBOOT_PHASE"
	rebootStateEnv    = "OWNMESH_REBOOT_STATE"
	rebootPhaseLearn  = "learn"
	rebootPhaseResume = "resume"
	rebootPassLearn   = "HOST_REBOOT_PROOF_LEARN_PASS"
	rebootPassResume  = "HOST_REBOOT_PROOF_RESUME_PASS"
	rebootTargetID    = "dev_reboot_host"
	rebootTargetName  = "reboot-host"
	rebootOldPeerID   = "dev_reboot_a"
	rebootOldName     = "phone-a"
	rebootNewPeerID   = "dev_reboot_b"
	rebootNewName     = "phone-b"
	rebootStateFile   = "policy-keys.json"
)

type rebootTestKey struct {
	kid     string
	purpose string
	priv    ed25519.PrivateKey
	obj     KeyObject
}

func rebootKey(seed byte, kid, purpose string) rebootTestKey {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	pub := base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	return rebootTestKey{
		kid: kid, purpose: purpose, priv: priv,
		obj: KeyObject{
			Kid: kid, Purpose: purpose, PublicKey: pub,
			NotBefore: "2020-01-01T00:00:00Z", NotAfter: "2099-01-01T00:00:00Z",
		},
	}
}

var (
	rebootHostK0   = rebootKey(0x61, "rb_hp_k0", PurposeHostPolicy)
	rebootHostK1   = rebootKey(0x62, "rb_hp_k1", PurposeHostPolicy)
	rebootTicketK0 = rebootKey(0x63, "rb_pt_k0", PurposePasswordTicket)
	rebootTicketK1 = rebootKey(0x64, "rb_pt_k1", PurposePasswordTicket)
)

func rebootDevicePublicKey(seed byte) string {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	return base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
}

func rebootBindings(t *testing.T, purpose string, keys ...rebootTestKey) []KeyBinding {
	t.Helper()
	out := make([]KeyBinding, 0, len(keys))
	for _, k := range keys {
		kb, err := ParseKeyBinding(k.obj, purpose)
		if err != nil {
			t.Fatalf("ParseKeyBinding %s failed", k.kid)
		}
		out = append(out, kb)
	}
	return out
}

func rebootInitialBindings(t *testing.T) ([]KeyBinding, []KeyBinding) {
	t.Helper()
	return rebootBindings(t, PurposeHostPolicy, rebootHostK0),
		rebootBindings(t, PurposePasswordTicket, rebootTicketK0)
}

func rebootKeyMap(k KeyObject) map[string]any {
	return map[string]any{
		"kid": k.Kid, "purpose": k.Purpose, "public_key": k.PublicKey,
		"not_before": k.NotBefore, "not_after": k.NotAfter,
	}
}

func rebootKeyList(keys ...rebootTestKey) []any {
	out := make([]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, rebootKeyMap(k.obj))
	}
	return out
}

func rebootPolicyPayload(
	nonce string,
	revision int64,
	issued, expires time.Time,
	peerID, peerName, peerAddr, devicePublicKey, remote, files string,
	clipboard bool,
	hostKeys, ticketKeys []rebootTestKey,
) map[string]any {
	return map[string]any{
		"v":               1,
		"target_id":       rebootTargetID,
		"target":          rebootTargetName,
		"nonce":           nonce,
		"issued_at":       issued.UTC().Format(time.RFC3339),
		"expires_at":      expires.UTC().Format(time.RFC3339),
		"policy_revision": revision,
		"peers": []any{
			map[string]any{"id": peerID, "name": peerName, "addresses": []string{peerAddr}},
		},
		"grants": []any{
			map[string]any{
				"source_id": peerID, "name": peerName, "public_key": devicePublicKey,
				"remote": remote, "files": files, "clipboard": clipboard,
			},
		},
		"host_policy_keys":     rebootKeyList(hostKeys...),
		"password_ticket_keys": rebootKeyList(ticketKeys...),
	}
}

func rebootSignEnvelope(payload map[string]any, signers ...rebootTestKey) ([]byte, error) {
	canon, err := canonjson.MarshalCanonical(payload)
	if err != nil {
		return nil, err
	}
	ordered := append([]rebootTestKey(nil), signers...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].kid < ordered[j].kid })
	sigs := make([]map[string]any, 0, len(ordered))
	for _, signer := range ordered {
		sig := ed25519.Sign(signer.priv, append([]byte(HostPolicyPrefix), canon...))
		sigs = append(sigs, map[string]any{
			"kid": signer.kid, "signature": base64.RawURLEncoding.EncodeToString(sig),
		})
	}
	return json.Marshal(map[string]any{
		"payload": json.RawMessage(canon), "signatures": sigs,
	})
}

type rebootServer struct {
	srv   *httptest.Server
	calls atomic.Int32
}

func rebootStartServer(t *testing.T, signers []rebootTestKey, payloadFor func(nonce string) map[string]any) *rebootServer {
	t.Helper()
	rs := &rebootServer{}
	rs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/internal/v1/host-policy" {
			http.NotFound(w, r)
			return
		}
		nonce := r.URL.Query().Get("nonce")
		if !nonceRe.MatchString(nonce) {
			http.Error(w, "invalid nonce", http.StatusBadRequest)
			return
		}
		raw, err := rebootSignEnvelope(payloadFor(nonce), signers...)
		if err != nil {
			http.Error(w, "synthetic policy signing failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		rs.calls.Add(1)
	}))
	t.Cleanup(rs.srv.Close)
	addr, ok := rs.srv.Listener.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() {
		t.Fatal("httptest listener must be loopback-only")
	}
	return rs
}

type rebootRevoker struct {
	mu       sync.Mutex
	rechecks int
	closes   int
}

func (r *rebootRevoker) CloseAll(string) {
	r.mu.Lock()
	r.closes++
	r.mu.Unlock()
}

func (r *rebootRevoker) Recheck() {
	r.mu.Lock()
	r.rechecks++
	r.mu.Unlock()
}

func (r *rebootRevoker) recheckCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rechecks
}

func rebootNewManager(t *testing.T, origin string, store *StateStore, revoker Revoker) *Manager {
	t.Helper()
	transport := &http.Transport{
		Proxy:       nil,
		DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
	}
	t.Cleanup(transport.CloseIdleConnections)
	m, err := NewManager(ManagerConfig{
		Origin:       origin,
		TargetID:     rebootTargetID,
		TargetName:   rebootTargetName,
		MaxTTL:       120 * time.Second,
		Skew:         300 * time.Second,
		PollInterval: 15 * time.Second,
		HTTPTimeout:  5 * time.Second,
		Client:       &http.Client{Transport: transport, Timeout: 5 * time.Second},
		Revoker:      revoker,
	}, store)
	if err != nil {
		t.Fatal("NewManager failed for synthetic loopback policy")
	}
	return m
}

func rebootStateDir(t *testing.T, phase string) string {
	t.Helper()
	dir := rebootDedicatedDir(t, phase)
	if phase == rebootPhaseResume {
		rebootAssertStateDirLayout(t, dir)
	}
	return dir
}

func rebootDedicatedDir(t *testing.T, phase string) string {
	t.Helper()
	raw := os.Getenv(rebootStateEnv)
	if raw == "" {
		t.Fatal("OWNMESH_REBOOT_STATE is required for phase execution")
	}
	if !filepath.IsAbs(raw) || filepath.Clean(raw) != raw || filepath.Dir(raw) == raw {
		t.Fatal("OWNMESH_REBOOT_STATE must be a clean absolute dedicated directory")
	}
	info, err := os.Lstat(raw)
	if errors.Is(err, os.ErrNotExist) {
		if phase != rebootPhaseLearn {
			t.Fatal("resume phase requires the persisted synthetic state directory")
		}
		if err := os.MkdirAll(raw, 0o700); err != nil {
			t.Fatal("create synthetic reboot state directory failed")
		}
		info, err = os.Lstat(raw)
	}
	if err != nil {
		t.Fatal("inspect synthetic reboot state directory failed")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		t.Fatal("reboot state path must be a real directory")
	}
	if phase == rebootPhaseLearn {
		entries, err := os.ReadDir(raw)
		if err != nil {
			t.Fatal("read synthetic reboot state directory failed")
		}
		if len(entries) != 0 {
			t.Fatal("learn phase requires an empty dedicated synthetic directory")
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(raw, 0o700); err != nil {
				t.Fatal("set synthetic reboot state directory permissions failed")
			}
		}
	}
	return raw
}

func rebootAssertStateDirLayout(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal("read persisted reboot state directory failed")
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			t.Fatal("reboot state directory contains an unexpected non-regular entry")
		}
		names = append(names, entry.Name())
	}
	sort.Strings(names)
	want := []string{rebootStateFile, markerFileName}
	sort.Strings(want)
	if !reflect.DeepEqual(names, want) {
		t.Fatal("reboot state directory must contain only production pin state and marker files")
	}
	for _, name := range want {
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal("stat persisted reboot state file failed")
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			t.Fatal("persisted reboot state entries must be regular files")
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatal("persisted reboot state files must be 0600")
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Lstat(dir)
		if err != nil || info.Mode().Perm() != 0o700 {
			t.Fatal("persisted reboot state directory must be 0700")
		}
	}
}

func rebootAssertPinState(
	t *testing.T,
	state *PinState,
	revision int64,
	host map[string]string,
	ticket map[string]string,
) {
	t.Helper()
	if state == nil || state.SchemaVersion != SchemaVersion || state.LastPolicyRevision != revision {
		t.Fatal("persisted reboot pin state revision/schema mismatch")
	}
	rebootAssertKeyList(t, "host-policy", state.HostPolicyKeys, host)
	rebootAssertKeyList(t, "password-ticket", state.PasswordTicketKeys, ticket)
}

func rebootAssertKeyList(t *testing.T, purpose string, list []KeyBinding, want map[string]string) {
	t.Helper()
	if len(list) != len(want) {
		t.Fatalf("persisted %s pin count mismatch", purpose)
	}
	for _, kb := range list {
		wantStatus, ok := want[kb.Kid]
		if !ok || kb.Purpose != purpose || kb.Status != wantStatus {
			t.Fatalf("persisted %s pin state mismatch", purpose)
		}
		if wantStatus == StatusRetired && !kb.Tombstone {
			t.Fatalf("persisted %s retired pin must be a tombstone", purpose)
		}
		if wantStatus == StatusPinned && kb.Tombstone {
			t.Fatalf("persisted %s pinned key must not be tombstoned", purpose)
		}
		if base64.RawURLEncoding.EncodeToString(kb.pub) != kb.PublicKey {
			t.Fatalf("persisted %s pin public key is not hydrated", purpose)
		}
	}
}

func rebootAssertNoAuthorizationPersisted(t *testing.T, statePath string) {
	t.Helper()
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal("read persisted reboot pin state failed")
	}
	forbidden := []string{
		`"grants"`, `"lease"`, `"bundle"`, `"token"`, `"peers"`,
		rebootOldPeerID, rebootOldName, rebootNewPeerID, rebootNewName,
		rebootDevicePublicKey(0x71), rebootDevicePublicKey(0x72),
		"seed_hex", "private_key",
	}
	for _, marker := range forbidden {
		if bytes.Contains(raw, []byte(marker)) {
			t.Fatalf("persisted pin state contains non-pin material %q", marker)
		}
	}
}

func rebootGrantMatches(g *Grant, sourceID, name, publicKey, remote, files string, clipboard bool) bool {
	return g != nil && g.SourceID == sourceID && g.Name == name && g.PublicKey == publicKey &&
		g.Remote == remote && g.Files == files && g.Clipboard == clipboard
}

func rebootLearnPhase(t *testing.T) {
	t.Helper()
	dir := rebootStateDir(t, rebootPhaseLearn)
	statePath := filepath.Join(dir, rebootStateFile)
	hostInitial, ticketInitial := rebootInitialBindings(t)
	store, err := OpenStateStore(statePath, hostInitial, ticketInitial)
	if err != nil {
		t.Fatal("OpenStateStore first-boot initialization failed")
	}
	rebootAssertPinState(t, store.State(), 0,
		map[string]string{rebootHostK0.kid: StatusPinned},
		map[string]string{rebootTicketK0.kid: StatusPinned})

	now := time.Now().UTC().Truncate(time.Second)
	issued := now.Add(-5 * time.Second)
	expires := issued.Add(120 * time.Second)
	oldDeviceKey := rebootDevicePublicKey(0x71)
	server := rebootStartServer(t, []rebootTestKey{rebootHostK0, rebootHostK1}, func(nonce string) map[string]any {
		return rebootPolicyPayload(
			nonce, 1, issued, expires,
			rebootOldPeerID, rebootOldName, "100.64.0.10", oldDeviceKey,
			"control", "read", true,
			[]rebootTestKey{rebootHostK0, rebootHostK1},
			[]rebootTestKey{rebootTicketK0, rebootTicketK1},
		)
	})
	revoker := &rebootRevoker{}
	mgr := rebootNewManager(t, server.srv.URL, store, revoker)
	if err := mgr.FetchOnce(t.Context()); err != nil {
		t.Fatal("learn phase real transport fetch failed")
	}
	if server.calls.Load() != 1 {
		t.Fatal("learn phase loopback transport was not exercised exactly once")
	}
	lease := mgr.Current()
	if lease == nil || lease.Policy == nil {
		t.Fatal("learn phase did not install an active lease")
	}
	if lease.PolicyRevision != 1 || lease.SignedDuration != 120*time.Second ||
		!reflect.DeepEqual(lease.AuthenticatedKids, []string{rebootHostK0.kid}) ||
		!reflect.DeepEqual(lease.IgnoredWitnessKids, []string{rebootHostK1.kid}) {
		t.Fatal("learn phase lease authentication or duration mismatch")
	}
	if !rebootGrantMatches(lease.Policy.GrantForSource(rebootOldPeerID),
		rebootOldPeerID, rebootOldName, oldDeviceKey, "control", "read", true) {
		t.Fatal("learn phase active old grant mismatch")
	}
	if lease.Policy.GrantForSource(rebootNewPeerID) != nil || lease.Policy.PeerByID(rebootOldPeerID) == nil {
		t.Fatal("learn phase policy grants/peers mismatch")
	}
	if revoker.recheckCount() == 0 {
		t.Fatal("learn phase lease application did not invoke revoker recheck")
	}
	rebootAssertPinState(t, store.State(), 1,
		map[string]string{rebootHostK0.kid: StatusPinned, rebootHostK1.kid: StatusPinned},
		map[string]string{rebootTicketK0.kid: StatusPinned, rebootTicketK1.kid: StatusPinned})
	rebootAssertStateDirLayout(t, dir)
	rebootAssertNoAuthorizationPersisted(t, statePath)
	fmt.Println(rebootPassLearn)
}

func rebootCheckMissingAndCorruptRejected(t *testing.T) {
	t.Helper()
	hostInitial, ticketInitial := rebootInitialBindings(t)

	missingDir := t.TempDir()
	missingPath := filepath.Join(missingDir, rebootStateFile)
	missingStore, err := OpenStateStore(missingPath, hostInitial, ticketInitial)
	if err != nil {
		t.Fatal("missing-state synthetic setup failed")
	}
	if err := os.Remove(missingStore.Path()); err != nil {
		t.Fatal("missing-state synthetic setup removal failed")
	}
	if _, err := OpenStateStore(missingPath, hostInitial, ticketInitial); !errors.Is(err, ErrStateMissingInitialized) {
		t.Fatal("missing initialized state must fail closed instead of reloading K0 install pins")
	}
	if _, err := os.Stat(missingStore.MarkerPath()); err != nil {
		t.Fatal("missing-state check must not delete the production marker")
	}
	if _, err := os.Stat(missingStore.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing-state check must not recreate a state file")
	}

	corruptDir := t.TempDir()
	corruptPath := filepath.Join(corruptDir, rebootStateFile)
	corruptStore, err := OpenStateStore(corruptPath, hostInitial, ticketInitial)
	if err != nil {
		t.Fatal("corrupt-state synthetic setup failed")
	}
	corruptBytes := []byte(`{"schema_version":1,"host_policy_keys":`)
	if err := os.WriteFile(corruptStore.Path(), corruptBytes, 0o600); err != nil {
		t.Fatal("corrupt-state synthetic setup write failed")
	}
	if _, err := OpenStateStore(corruptPath, hostInitial, ticketInitial); !errors.Is(err, ErrStateCorrupt) {
		t.Fatal("corrupt persisted state must fail closed")
	}
	got, err := os.ReadFile(corruptStore.Path())
	if err != nil || !bytes.Equal(got, corruptBytes) {
		t.Fatal("corrupt-state rejection must not rewrite persisted state")
	}
}

func rebootResumePhase(t *testing.T) {
	t.Helper()
	dir := rebootStateDir(t, rebootPhaseResume)
	statePath := filepath.Join(dir, rebootStateFile)
	beforeState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal("read persisted reboot state failed")
	}
	rebootAssertNoAuthorizationPersisted(t, statePath)

	// The original installation configuration still only knows K0 and there is
	// no bundle; the persisted production pin state must win and load K1.
	hostInstall, ticketInstall := rebootInitialBindings(t)
	store, err := OpenStateStore(statePath, hostInstall, ticketInstall)
	if err != nil {
		t.Fatal("resume phase failed to load persisted pin state")
	}
	rebootAssertPinState(t, store.State(), 1,
		map[string]string{rebootHostK0.kid: StatusPinned, rebootHostK1.kid: StatusPinned},
		map[string]string{rebootTicketK0.kid: StatusPinned, rebootTicketK1.kid: StatusPinned})
	afterOpen, err := os.ReadFile(statePath)
	if err != nil || !bytes.Equal(beforeState, afterOpen) {
		t.Fatal("resume phase state load must not rewrite or fall back to K0")
	}

	rebootCheckMissingAndCorruptRejected(t)
	rebootAssertStateDirLayout(t, dir)
	afterRejected, err := os.ReadFile(statePath)
	if err != nil || !bytes.Equal(beforeState, afterRejected) {
		t.Fatal("missing/corrupt state checks must not alter the persisted reboot state")
	}

	now := time.Now().UTC().Truncate(time.Second)
	issued := now.Add(-5 * time.Second)
	expires := issued.Add(120 * time.Second)
	newDeviceKey := rebootDevicePublicKey(0x72)
	server := rebootStartServer(t, []rebootTestKey{rebootHostK1}, func(nonce string) map[string]any {
		return rebootPolicyPayload(
			nonce, 2, issued, expires,
			rebootNewPeerID, rebootNewName, "100.64.0.20", newDeviceKey,
			"view", "read", false,
			[]rebootTestKey{rebootHostK1},
			[]rebootTestKey{rebootTicketK1},
		)
	})
	revoker := &rebootRevoker{}
	mgr := rebootNewManager(t, server.srv.URL, store, revoker)
	if mgr.Current() != nil {
		t.Fatal("resume phase must start with no lease from the previous process/system")
	}
	if err := mgr.FetchOnce(t.Context()); err != nil {
		t.Fatal("resume phase K1-only policy fetch failed over real transport")
	}
	if server.calls.Load() != 1 {
		t.Fatal("resume phase loopback transport was not exercised exactly once")
	}
	lease := mgr.Current()
	if lease == nil || lease.Policy == nil {
		t.Fatal("resume phase did not install a fresh K1 lease")
	}
	if lease.PolicyRevision != 2 || lease.SignedDuration != 120*time.Second ||
		!reflect.DeepEqual(lease.AuthenticatedKids, []string{rebootHostK1.kid}) ||
		len(lease.IgnoredWitnessKids) != 0 {
		t.Fatal("resume phase K1-only lease authentication/duration mismatch")
	}
	if lease.Policy.GrantForSource(rebootOldPeerID) != nil ||
		lease.Policy.GrantForSource(rebootNewPeerID) == nil ||
		len(lease.Policy.Grants) != 1 ||
		!rebootGrantMatches(lease.Policy.GrantForSource(rebootNewPeerID),
			rebootNewPeerID, rebootNewName, newDeviceKey, "view", "read", false) {
		t.Fatal("resume phase must expose only the new K1-signed grant")
	}
	if lease.Policy.PeerByID(rebootOldPeerID) != nil || lease.Policy.PeerByID(rebootNewPeerID) == nil {
		t.Fatal("resume phase must not expose the old peer/authorization")
	}
	if revoker.recheckCount() == 0 {
		t.Fatal("resume phase lease application did not invoke revoker recheck")
	}
	rebootAssertPinState(t, store.State(), 2,
		map[string]string{rebootHostK0.kid: StatusRetired, rebootHostK1.kid: StatusPinned},
		map[string]string{rebootTicketK0.kid: StatusRetired, rebootTicketK1.kid: StatusPinned})
	rebootAssertStateDirLayout(t, dir)
	rebootAssertNoAuthorizationPersisted(t, statePath)
	retiredState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal("read persisted retired pin state failed")
	}

	// Reload the persisted state from disk as another manager/process would:
	// the retired K0 tombstone must be durable, old-K0-only payloads must stay
	// rejected, and a K1-only fresh fetch must recover a lease without old
	// grants or any new bundle.
	reloaded, err := OpenStateStore(statePath, hostInstall, ticketInstall)
	if err != nil {
		t.Fatal("reloaded persisted reboot state failed to open")
	}
	rebootAssertPinState(t, reloaded.State(), 2,
		map[string]string{rebootHostK0.kid: StatusRetired, rebootHostK1.kid: StatusPinned},
		map[string]string{rebootTicketK0.kid: StatusRetired, rebootTicketK1.kid: StatusPinned})
	reloadedBytes, err := os.ReadFile(statePath)
	if err != nil || !bytes.Equal(retiredState, reloadedBytes) {
		t.Fatal("reloading persisted reboot state changed the pin state file")
	}

	// After K0 is retired/tombstoned, a fresh process/manager must reject an
	// old-K0-signed policy even over the real loopback transport.
	oldServer := rebootStartServer(t, []rebootTestKey{rebootHostK0}, func(nonce string) map[string]any {
		return rebootPolicyPayload(
			nonce, 3, issued, expires,
			rebootOldPeerID, rebootOldName, "100.64.0.10", oldDeviceKeyForReboot(),
			"control", "read", true,
			[]rebootTestKey{rebootHostK0},
			[]rebootTestKey{rebootTicketK0},
		)
	})
	oldMgr := rebootNewManager(t, oldServer.srv.URL, reloaded, &rebootRevoker{})
	if err := oldMgr.FetchOnce(t.Context()); err == nil {
		t.Fatal("retired K0-only policy must be rejected after reboot")
	}
	if oldServer.calls.Load() != 1 || oldMgr.Current() != nil {
		t.Fatal("retired K0-only policy must not install a lease")
	}
	rebootAssertPinState(t, reloaded.State(), 2,
		map[string]string{rebootHostK0.kid: StatusRetired, rebootHostK1.kid: StatusPinned},
		map[string]string{rebootTicketK0.kid: StatusRetired, rebootTicketK1.kid: StatusPinned})
	rebootAssertNoAuthorizationPersisted(t, statePath)

	// A persistent tombstone still permits a fresh nonce-bearing K1-only lease
	// from the still-running new signer; no stale old grant or bundle appears.
	freshMgr := rebootNewManager(t, server.srv.URL, reloaded, &rebootRevoker{})
	if err := freshMgr.FetchOnce(t.Context()); err != nil {
		t.Fatal("fresh K1 lease after persisted reload failed over real transport")
	}
	freshLease := freshMgr.Current()
	if freshLease == nil || freshLease.Policy == nil || freshLease.PolicyRevision != 2 ||
		freshLease.Policy.GrantForSource(rebootOldPeerID) != nil ||
		freshLease.Policy.GrantForSource(rebootNewPeerID) == nil ||
		len(freshLease.Policy.Grants) != 1 ||
		!rebootGrantMatches(freshLease.Policy.GrantForSource(rebootNewPeerID),
			rebootNewPeerID, rebootNewName, newDeviceKey, "view", "read", false) {
		t.Fatal("fresh K1 lease after persisted reload exposed stale or missing grants")
	}
	rebootAssertPinState(t, reloaded.State(), 2,
		map[string]string{rebootHostK0.kid: StatusRetired, rebootHostK1.kid: StatusPinned},
		map[string]string{rebootTicketK0.kid: StatusRetired, rebootTicketK1.kid: StatusPinned})
	rebootAssertStateDirLayout(t, dir)
	rebootAssertNoAuthorizationPersisted(t, statePath)
	fmt.Println(rebootPassResume)
}

func oldDeviceKeyForReboot() string {
	return rebootDevicePublicKey(0x71)
}

func rebootRunSubprocessProof(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal("resolve test binary executable failed")
	}
	stateDir := t.TempDir()
	var baseEnv []string
	for _, kv := range os.Environ() {
		name := kv
		if idx := strings.IndexByte(kv, '='); idx >= 0 {
			name = kv[:idx]
		}
		if strings.EqualFold(name, rebootPhaseEnv) || strings.EqualFold(name, rebootStateEnv) {
			continue
		}
		baseEnv = append(baseEnv, kv)
	}
	for _, step := range []struct {
		phase  string
		marker string
	}{
		{rebootPhaseLearn, rebootPassLearn},
		{rebootPhaseResume, rebootPassResume},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestHostRebootProof$", "-test.v")
		cmd.Env = append(append([]string(nil), baseEnv...),
			rebootPhaseEnv+"="+step.phase, rebootStateEnv+"="+stateDir)
		out, runErr := cmd.CombinedOutput()
		cancel()
		if runErr != nil {
			t.Fatalf("reboot proof %s subprocess failed; output must contain only fixed test diagnostics: %v\n%s",
				step.phase, runErr, out)
		}
		if !strings.Contains(string(out), step.marker) {
			t.Fatalf("reboot proof %s subprocess did not emit its fixed PASS marker", step.phase)
		}
		rebootAssertStateDirLayout(t, stateDir)
		rebootAssertNoAuthorizationPersisted(t, filepath.Join(stateDir, rebootStateFile))
	}
	fmt.Println("HOST_REBOOT_PROOF_SUBPROCESS_PASS")
}

func TestHostRebootProof(t *testing.T) {
	phase := strings.TrimSpace(os.Getenv(rebootPhaseEnv))
	switch phase {
	case "":
		rebootRunSubprocessProof(t)
	case rebootPhaseLearn:
		rebootLearnPhase(t)
	case rebootPhaseResume:
		rebootResumePhase(t)
	default:
		t.Fatal("OWNMESH_REBOOT_PHASE must be learn or resume")
	}
}

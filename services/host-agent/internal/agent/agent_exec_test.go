package agent_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"ownmesh/services/host-agent/internal/canonjson"
	"ownmesh/services/host-agent/internal/policy"
)

func execOK(t *testing.T, client *ssh.Client, cmd string, req any) map[string]any {
	t.Helper()
	resp, err := execCall(client, cmd, req)
	if err != nil {
		t.Fatalf("exec %s failed at request level: %v", cmd, err)
	}
	if !respOK(resp) {
		b, _ := json.Marshal(resp)
		t.Fatalf("exec %s returned error: %s", cmd, b)
	}
	return respResult(resp)
}

func execErr(t *testing.T, client *ssh.Client, cmd string, req any) string {
	t.Helper()
	resp, err := execCall(client, cmd, req)
	if err != nil {
		// Rejected exec request (capability/command denial).
		return "rejected"
	}
	if respOK(resp) {
		b, _ := json.Marshal(resp)
		t.Fatalf("exec %s unexpectedly succeeded: %s", cmd, b)
	}
	return respCode(resp)
}

func TestFileOpExec(t *testing.T) {
	h := newHarness(t, nil)
	h.fetch()
	client := h.dial(h.devA)

	// mkdir
	res := execOK(t, client, "ownmesh-fileop-v1", map[string]any{"op": "mkdir", "path": "Documents/newdir"})
	if res["path"] != "Documents/newdir" {
		t.Fatalf("mkdir result = %v", res)
	}
	if fi, err := os.Stat(filepath.Join(h.rootDir, "Documents", "newdir")); err != nil || !fi.IsDir() {
		t.Fatalf("mkdir did not create directory: %v", err)
	}
	if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "mkdir", "path": "Documents/newdir"}); code != "destination_exists" {
		t.Fatalf("mkdir existing code = %q", code)
	}

	// rename / move (no replace)
	res = execOK(t, client, "ownmesh-fileop-v1", map[string]any{"op": "rename", "src": "Documents/hello.txt", "dst": "Documents/renamed.txt"})
	if res["dst"] != "Documents/renamed.txt" {
		t.Fatalf("rename result = %v", res)
	}
	if _, err := os.Stat(filepath.Join(h.rootDir, "Documents", "hello.txt")); !os.IsNotExist(err) {
		t.Fatalf("rename left source behind")
	}
	if got, _ := os.ReadFile(filepath.Join(h.rootDir, "Documents", "renamed.txt")); string(got) != "hello sftp\n" {
		t.Fatalf("renamed content = %q", got)
	}

	// copy single regular file (host-owned temp + atomic no-replace)
	res = execOK(t, client, "ownmesh-fileop-v1", map[string]any{"op": "copy", "src": "Documents/renamed.txt", "dst": "Documents/copy.txt"})
	if res["sha256"] != sha256Hex([]byte("hello sftp\n")) {
		t.Fatalf("copy sha256 = %v", res["sha256"])
	}
	if got, _ := os.ReadFile(filepath.Join(h.rootDir, "Documents", "copy.txt")); string(got) != "hello sftp\n" {
		t.Fatalf("copy content = %q", got)
	}
	// Copy onto existing destination is refused and leaves it untouched.
	if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "copy", "src": "Documents/renamed.txt", "dst": "Documents/copy.txt"}); code != "destination_exists" {
		t.Fatalf("copy over existing code = %q", code)
	}
	// Directory copy unsupported.
	if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "copy", "src": "Documents/subdir", "dst": "Documents/subdir-copy"}); code != "directory_copy_unsupported" {
		t.Fatalf("directory copy code = %q", code)
	}
	// Rename onto existing destination is refused.
	if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "rename", "src": "Documents/copy.txt", "dst": "Documents/renamed.txt"}); code != "destination_exists" {
		t.Fatalf("rename over existing code = %q", code)
	}
	if _, err := os.Stat(filepath.Join(h.rootDir, "Documents", "copy.txt")); err != nil {
		t.Fatalf("copy.txt lost after refused rename")
	}
	// No leftover transfer temps after copy/rename.
	entries, _ := os.ReadDir(filepath.Join(h.rootDir, "Documents"))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".ownmesh-part-") && e.Name() != ".ownmesh-part-deadbeef" {
			t.Fatalf("fileop left temp behind: %s", e.Name())
		}
	}

	// trash / list_trash / restore
	tres := execOK(t, client, "ownmesh-fileop-v1", map[string]any{"op": "trash", "path": "Documents/renamed.txt"})
	trashID, _ := tres["trash_id"].(string)
	if trashID == "" {
		t.Fatalf("trash result = %v", tres)
	}
	if _, err := os.Stat(filepath.Join(h.rootDir, "Documents", "renamed.txt")); !os.IsNotExist(err) {
		t.Fatalf("trash left original in place")
	}
	lt := execOK(t, client, "ownmesh-fileop-v1", map[string]any{"op": "list_trash", "dir": "Documents"})
	list, _ := lt["entries"].([]any)
	foundTrash := false
	for _, item := range list {
		m := item.(map[string]any)
		if m["trash_id"] == trashID && m["original_name"] == "renamed.txt" {
			foundTrash = true
		}
	}
	if !foundTrash {
		t.Fatalf("list_trash missing entry: %v", lt)
	}
	// Hidden trash directory is never addressable by clients.
	for _, p := range []string{"Documents/.ownmesh-trash", "Documents/.ownmesh-trash/x"} {
		if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "mkdir", "path": p}); code != "path_invalid" {
			t.Fatalf("mkdir %q code = %q, want path_invalid", p, code)
		}
	}
	// Restore fails if original location is occupied.
	execOK(t, client, "ownmesh-fileop-v1", map[string]any{"op": "mkdir", "path": "Documents/occupied"})
	// (different name: restore should succeed as renamed.txt is free)
	rres := execOK(t, client, "ownmesh-fileop-v1", map[string]any{"op": "restore", "trash_id": trashID})
	if rres["path"] != "Documents/renamed.txt" {
		t.Fatalf("restore result = %v", rres)
	}
	if got, _ := os.ReadFile(filepath.Join(h.rootDir, "Documents", "renamed.txt")); string(got) != "hello sftp\n" {
		t.Fatalf("restored content = %q", got)
	}
	if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "restore", "trash_id": trashID}); code != "not_found" {
		t.Fatalf("restore twice code = %q", code)
	}
	// Restore conflict: trash a file, create another at its original name, restore fails.
	tres2 := execOK(t, client, "ownmesh-fileop-v1", map[string]any{"op": "trash", "path": "Documents/copy.txt"})
	trashID2 := tres2["trash_id"].(string)
	execOK(t, client, "ownmesh-fileop-v1", map[string]any{"op": "copy", "src": "Documents/renamed.txt", "dst": "Documents/copy.txt"})
	if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "restore", "trash_id": trashID2}); code != "destination_exists" {
		t.Fatalf("restore conflict code = %q", code)
	}

	// delete regular file and empty dir; non-empty dir refused.
	res = execOK(t, client, "ownmesh-fileop-v1", map[string]any{"op": "delete", "path": "Documents/copy.txt"})
	if res["path"] != "Documents/copy.txt" {
		t.Fatalf("delete result = %v", res)
	}
	if _, err := os.Stat(filepath.Join(h.rootDir, "Documents", "copy.txt")); !os.IsNotExist(err) {
		t.Fatalf("delete left file behind")
	}
	if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "delete", "path": "Documents/subdir"}); code != "directory_not_empty" {
		t.Fatalf("delete non-empty dir code = %q", code)
	}
	execOK(t, client, "ownmesh-fileop-v1", map[string]any{"op": "delete", "path": "Documents/occupied"})

	// Path confinement and internal-name rejection.
	badMkdirs := []string{"../escape", "Documents/../Documents/x", "/abs", "Documents/.ownmesh-part-x", "Documents/.ownmesh-trash", "Documents/CON", "Documents/COM1.txt", "Documents/a:b", "Documents/.hidden", "Documents/dot.", "Documents/a\\b", ".ssh"}
	for _, p := range badMkdirs {
		if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "mkdir", "path": p}); code != "path_invalid" {
			t.Fatalf("mkdir %q code = %q, want path_invalid", p, code)
		}
	}
	if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "delete", "path": "Documents/.ownmesh-part-deadbeef"}); code != "path_invalid" {
		t.Fatalf("delete internal name code = %q", code)
	}
	if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "copy", "src": "Documents/.ownmesh-part-deadbeef", "dst": "Documents/out.bin"}); code != "path_invalid" {
		t.Fatalf("copy internal name code = %q", code)
	}
	if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "rename", "src": "Documents/missing.txt", "dst": "Documents/x.txt"}); code != "not_found" {
		t.Fatalf("rename missing code = %q", code)
	}
	if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "frobnicate"}); code != "invalid_params" {
		t.Fatalf("unknown op code = %q", code)
	}
	if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "mkdir", "path": "Documents/x", "extra": 1}); code != "invalid_params" {
		t.Fatalf("extra field code = %q", code)
	}
	if code := execErr(t, client, "ownmesh-fileop-v1", []byte("{not json")); code != "invalid_request" {
		t.Fatalf("malformed request code = %q", code)
	}

	// Symlink target/source rejection (skipped if symlinks cannot be created).
	outside := filepath.Join(h.dir, "outside2.txt")
	_ = os.WriteFile(outside, []byte("secret"), 0o600)
	if err := os.Symlink(outside, filepath.Join(h.rootDir, "Documents", "link-src")); err == nil {
		if code := execErr(t, client, "ownmesh-fileop-v1", map[string]any{"op": "copy", "src": "Documents/link-src", "dst": "Documents/leak.txt"}); code != "symlink_rejected" && code != "not_regular" {
			t.Fatalf("copy symlink code = %q", code)
		}
		if _, err := os.Stat(filepath.Join(h.rootDir, "Documents", "leak.txt")); !os.IsNotExist(err) {
			t.Fatalf("symlink target copied")
		}
	}

	// Capability gating: files=read device (devC) cannot use fileop; view
	// device with files=write (devB) can use file operations.
	clientC := h.dial(h.devC)
	if code := execErr(t, clientC, "ownmesh-fileop-v1", map[string]any{"op": "mkdir", "path": "Documents/x"}); code != "rejected" {
		t.Fatalf("files=read fileop code = %q, want rejected", code)
	}
	if _, err := execCall(client, "ownmesh-fileop-v1 --help", map[string]any{}); err == nil {
		t.Fatalf("fileop with attacker arguments accepted")
	}
	clientB := h.dial(h.devB)
	execOK(t, clientB, "ownmesh-fileop-v1", map[string]any{"op": "mkdir", "path": "Documents/byB"})
	if !h.audit.HasMatch("fileop_mkdir", "ok") || !waitEvent(t, h, "exec_denied", "capability_denied", h.devC.ID) {
		t.Fatalf("audit missing fileop events: %s", dumpAudit(h))
	}
}

func TestClipboardExec(t *testing.T) {
	h := newHarness(t, nil)
	h.fetch()
	clientA := h.dial(h.devA) // control + clipboard
	res := execOK(t, clientA, "ownmesh-clipboard-v1", map[string]any{"op": "set", "text": "hello clipboard"})
	if res["bytes"].(json.Number).String() != "15" {
		t.Fatalf("clipboard set result = %v", res)
	}
	h.clipboard.mu.Lock()
	stored := string(h.clipboard.text)
	h.clipboard.mu.Unlock()
	if stored != "hello clipboard" {
		t.Fatalf("helper clipboard = %q", stored)
	}
	res = execOK(t, clientA, "ownmesh-clipboard-v1", map[string]any{"op": "get"})
	if res["text"] != "hello clipboard" {
		t.Fatalf("clipboard get result = %v", res)
	}
	// Limits and validation.
	big := strings.Repeat("a", 65537)
	for _, tc := range []struct {
		name string
		req  any
		want string
	}{
		{"empty", map[string]any{"op": "set", "text": ""}, "invalid_clipboard"},
		{"nul", map[string]any{"op": "set", "text": "a\x00b"}, "invalid_clipboard"},
		{"too_large", map[string]any{"op": "set", "text": big}, "clipboard_too_large"},
		{"missing_text", map[string]any{"op": "set"}, "invalid_params"},
		{"get_with_text", map[string]any{"op": "get", "text": "x"}, "invalid_params"},
		{"unknown_op", map[string]any{"op": "clear"}, "invalid_params"},
		{"unknown_field", map[string]any{"op": "get", "size": 5}, "invalid_params"},
	} {
		if code := execErr(t, clientA, "ownmesh-clipboard-v1", tc.req); code != tc.want {
			t.Fatalf("%s: code = %q, want %q", tc.name, code, tc.want)
		}
	}
	// Invalid UTF-8 JSON text is rejected.
	rawBad := append(append([]byte(`{"op":"set","text":"`), 0xff, 0xfe), []byte(`"}`)...)
	if code := execErr(t, clientA, "ownmesh-clipboard-v1", rawBad); code != "invalid_clipboard" && code != "invalid_request" {
		t.Fatalf("invalid utf-8 clipboard code = %q", code)
	}
	// Max size is accepted.
	exact := strings.Repeat("b", 65536)
	res = execOK(t, clientA, "ownmesh-clipboard-v1", map[string]any{"op": "set", "text": exact})
	if res["bytes"].(json.Number).String() != "65536" {
		t.Fatalf("max clipboard set result = %v", res)
	}

	// Devices without control+clipboard are rejected at exec request level.
	clientC := h.dial(h.devC) // control, clipboard=false
	if code := execErr(t, clientC, "ownmesh-clipboard-v1", map[string]any{"op": "get"}); code != "rejected" {
		t.Fatalf("control-no-clipboard code = %q, want rejected", code)
	}
	clientB := h.dial(h.devB) // view, clipboard=false
	if code := execErr(t, clientB, "ownmesh-clipboard-v1", map[string]any{"op": "set", "text": "x"}); code != "rejected" {
		t.Fatalf("view clipboard code = %q, want rejected", code)
	}
	// Revoke clipboard from devA via a policy revision -> new exec denied.
	h.updateGrant(h.devA.ID, func(g *grant) { g.Clipboard = false })
	h.fetch()
	if code := execErr(t, clientA, "ownmesh-clipboard-v1", map[string]any{"op": "get"}); code != "rejected" {
		t.Fatalf("revoked clipboard exec code = %q, want rejected", code)
	}
	h.updateGrant(h.devA.ID, func(g *grant) { g.Clipboard = true })
	h.fetch()
	if _, err := execCall(clientA, "ownmesh-clipboard-v1", map[string]any{"op": "get"}); err != nil {
		t.Fatalf("clipboard after restore: %v", err)
	}
	if !waitEvent(t, h, "exec_denied", "capability_denied", h.devC.ID) {
		t.Fatalf("capability denial not audited: %s", dumpAudit(h))
	}
	_ = errors.New
}

// ---- rotate-v1 helpers ----

func signTicketPayload(t *testing.T, payload map[string]any, kid string, priv ed25519.PrivateKey) map[string]any {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	canon, err := canonjson.Canonical(raw)
	if err != nil {
		t.Fatalf("canonical ticket payload: %v", err)
	}
	sig := ed25519.Sign(priv, append([]byte(policy.TicketPrefix), canon...))
	return map[string]any{"kid": kid, "signature": base64.RawURLEncoding.EncodeToString(sig)}
}

func ticketResponseJSON(t *testing.T, payload map[string]any, expiresAt string, sigs ...map[string]any) json.RawMessage {
	t.Helper()
	sigArr := make([]any, len(sigs))
	for i, s := range sigs {
		sigArr[i] = s
	}
	env := map[string]any{
		"ticket":     map[string]any{"payload": payload, "signatures": sigArr},
		"expires_at": expiresAt,
	}
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ticketPayloadMap(source, target, challenge string, issued time.Time, ttl time.Duration) (map[string]any, string) {
	expires := issued.UTC().Add(ttl).Truncate(time.Second)
	return map[string]any{
		"v":         1,
		"source_id": source,
		"target_id": target,
		"challenge": challenge,
		"issued_at": issued.UTC().Truncate(time.Second).Format(time.RFC3339),
		"expires":   expires.Format(time.RFC3339),
	}, expires.Format(time.RFC3339)
}

func credB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestRotateExec(t *testing.T) {
	h := newHarness(t, nil)
	h.fetch()
	clientA := h.dial(h.devA) // control grant
	cred := []byte("AbCdEfGh")

	// Challenge issuance.
	cres := execOK(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "challenge"})
	challenge := cres["challenge"].(string)
	if len(challenge) != 64 || strings.Trim(challenge, "0123456789abcdef") != "" || cres["target_id"] != "dev_work_pc" {
		t.Fatalf("challenge result = %v", cres)
	}
	// Valid ticket signed by pinned pt_k0 rotates the credential.
	now := h.now()
	payload, expires := ticketPayloadMap(h.devA.ID, "dev_work_pc", challenge, now, 45*time.Second)
	ticket := ticketResponseJSON(t, payload, expires, signTicketPayload(t, payload, h.ptKey.kid, h.ptKey.priv))
	rres := execOK(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": ticket, "credential_b64": credB64(cred)})
	if rres["rotated"] != true || rres["source_id"] != h.devA.ID {
		t.Fatalf("rotate result = %v", rres)
	}
	h.rotator.mu.Lock()
	if h.rotator.calls != 1 || len(h.rotator.creds) != 1 || !bytes.Equal(h.rotator.creds[0], cred) {
		t.Fatalf("rotator calls=%d creds=%v", h.rotator.calls, h.rotator.creds)
	}
	h.rotator.mu.Unlock()
	if !waitEvent(t, h, "rotate_ok", "ok", h.devA.ID) {
		t.Fatalf("rotate_ok not audited: %s", dumpAudit(h))
	}
	// Replay of the same ticket is rejected.
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": ticket, "credential_b64": credB64([]byte("ZZZZZZZZ"))}); code != "replay_rejected" {
		t.Fatalf("replayed ticket code = %q", code)
	}

	// New challenge; ticket bound to a previous (consumed) challenge fails.
	cres2 := execOK(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "challenge"})
	challenge2 := cres2["challenge"].(string)
	// Different issued_at than the first ticket (so its digest differs) but the
	// challenge is the already-consumed one.
	oldPayload, oldExpires := ticketPayloadMap(h.devA.ID, "dev_work_pc", challenge, now.Add(time.Second), 45*time.Second)
	oldTicket := ticketResponseJSON(t, oldPayload, oldExpires, signTicketPayload(t, oldPayload, h.ptKey.kid, h.ptKey.priv))
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": oldTicket, "credential_b64": credB64(cred)}); code != "challenge_mismatch" {
		t.Fatalf("stale challenge code = %q", code)
	}

	// Invalid credential lengths.
	goodPayload, goodExpires := ticketPayloadMap(h.devA.ID, "dev_work_pc", challenge2, now, 45*time.Second)
	goodTicket := ticketResponseJSON(t, goodPayload, goodExpires, signTicketPayload(t, goodPayload, h.ptKey.kid, h.ptKey.priv))
	for _, badCred := range []string{"", credB64([]byte("short")), credB64([]byte("123456789")), "not base64!"} {
		if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": goodTicket, "credential_b64": badCred}); code != "invalid_params" {
			t.Fatalf("credential %q code = %q", badCred, code)
		}
	}

	// Wrong source / target.
	wp, we := ticketPayloadMap(h.devB.ID, "dev_work_pc", challenge2, now, 45*time.Second)
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": ticketResponseJSON(t, wp, we, signTicketPayload(t, wp, h.ptKey.kid, h.ptKey.priv)), "credential_b64": credB64(cred)}); code != "source_mismatch" {
		t.Fatalf("wrong source code = %q", code)
	}
	tp, te := ticketPayloadMap(h.devA.ID, "dev_other_pc", challenge2, now, 45*time.Second)
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": ticketResponseJSON(t, tp, te, signTicketPayload(t, tp, h.ptKey.kid, h.ptKey.priv)), "credential_b64": credB64(cred)}); code != "target_mismatch" {
		t.Fatalf("wrong target code = %q", code)
	}
	// Wrong challenge (valid outstanding challenge of another value).
	cp, ce := ticketPayloadMap(h.devA.ID, "dev_work_pc", strings.Repeat("0", 64), now, 45*time.Second)
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": ticketResponseJSON(t, cp, ce, signTicketPayload(t, cp, h.ptKey.kid, h.ptKey.priv)), "credential_b64": credB64(cred)}); code != "challenge_mismatch" {
		t.Fatalf("unknown challenge code = %q", code)
	}

	// Signature & envelope attacks.
	// (a) signature by an unpinned witness only -> no pinned signature.
	wit := signTicketPayload(t, goodPayload, "pt_k2", newTestSigningKey(0x32, "pt_k2", policy.PurposePasswordTicket).priv)
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": ticketResponseJSON(t, goodPayload, goodExpires, wit), "credential_b64": credB64(cred)}); code != "no_pinned_signature" {
		t.Fatalf("unpinned witness only code = %q", code)
	}
	// (b) wrong signature material under a pinned kid -> signature_verification_failed.
	badSig := signTicketPayload(t, goodPayload, h.ptKey.kid, newTestSigningKey(0x32, "x", policy.PurposePasswordTicket).priv)
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": ticketResponseJSON(t, goodPayload, goodExpires, badSig), "credential_b64": credB64(cred)}); code != "signature_verification_failed" {
		t.Fatalf("bad signature code = %q", code)
	}
	// (c) duplicate kid fails closed.
	dup := signTicketPayload(t, goodPayload, h.ptKey.kid, h.ptKey.priv)
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": ticketResponseJSON(t, goodPayload, goodExpires, dup, dup), "credential_b64": credB64(cred)}); code != "duplicate_kid" {
		t.Fatalf("duplicate kid code = %q", code)
	}
	// (d) unknown field in ticket payload (kid) is rejected even with a valid signature.
	uf := map[string]any{}
	for k, v := range goodPayload {
		uf[k] = v
	}
	uf["kid"] = h.ptKey.kid
	ufSig := signTicketPayload(t, uf, h.ptKey.kid, h.ptKey.priv)
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": ticketResponseJSON(t, uf, goodExpires, ufSig), "credential_b64": credB64(cred)}); code != "unknown_field" {
		t.Fatalf("unknown payload field code = %q", code)
	}
	// (e) top-level expires_at mismatch.
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": ticketResponseJSON(t, goodPayload, "2026-06-01T12:01:46Z", dup), "credential_b64": credB64(cred)}); code != "expires_mismatch" {
		t.Fatalf("expires mismatch code = %q", code)
	}
	// (f) witness signature added alongside valid pinned signature is ignored.
	witnessSig := signTicketPayload(t, goodPayload, "pt_k2", newTestSigningKey(0x32, "pt_k2", policy.PurposePasswordTicket).priv)
	res := execOK(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": ticketResponseJSON(t, goodPayload, goodExpires, dup, witnessSig), "credential_b64": credB64(cred)})
	if res["rotated"] != true {
		t.Fatalf("ticket with ignored witness failed: %v", res)
	}
	if kids, _ := res["authenticated_kids"].([]any); len(kids) != 1 || kids[0] != h.ptKey.kid {
		t.Fatalf("authenticated kids = %v", res["authenticated_kids"])
	}

	// Expired ticket.
	cres3 := execOK(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "challenge"})
	ch3 := cres3["challenge"].(string)
	expIssued := h.now()
	ep, ee := ticketPayloadMap(h.devA.ID, "dev_work_pc", ch3, expIssued, 45*time.Second)
	expTicket := ticketResponseJSON(t, ep, ee, signTicketPayload(t, ep, h.ptKey.kid, h.ptKey.priv))
	h.advanceWall(46 * time.Second)
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": expTicket, "credential_b64": credB64(cred)}); code != "ticket_expired" {
		t.Fatalf("expired ticket code = %q", code)
	}

	// Rotator failure is reported and consumes the single-use challenge.
	cres4 := execOK(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "challenge"})
	ch4 := cres4["challenge"].(string)
	p4, e4 := ticketPayloadMap(h.devA.ID, "dev_work_pc", ch4, h.now(), 45*time.Second)
	t4 := ticketResponseJSON(t, p4, e4, signTicketPayload(t, p4, h.ptKey.kid, h.ptKey.priv))
	h.rotator.mu.Lock()
	h.rotator.failErr = errors.New("helper failed")
	h.rotator.mu.Unlock()
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": t4, "credential_b64": credB64(cred)}); code != "rotate_failed" {
		t.Fatalf("rotator failure code = %q", code)
	}
	h.rotator.mu.Lock()
	h.rotator.failErr = nil
	h.rotator.mu.Unlock()
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": t4, "credential_b64": credB64(cred)}); code != "replay_rejected" {
		t.Fatalf("ticket reuse after rotator failure code = %q", code)
	}

	// P-256 control device without clipboard can rotate; view device cannot.
	clientC := h.dial(h.devC)
	cresC := execOK(t, clientC, "ownmesh-rotate-v1", map[string]any{"op": "challenge"})
	chC := cresC["challenge"].(string)
	pC, eC := ticketPayloadMap(h.devC.ID, "dev_work_pc", chC, h.now(), 45*time.Second)
	tC := ticketResponseJSON(t, pC, eC, signTicketPayload(t, pC, h.ptKey.kid, h.ptKey.priv))
	resC := execOK(t, clientC, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": tC, "credential_b64": credB64(cred)})
	if resC["rotated"] != true || resC["source_id"] != h.devC.ID {
		t.Fatalf("devC rotate result = %v", resC)
	}
	clientB := h.dial(h.devB) // view
	if code := execErr(t, clientB, "ownmesh-rotate-v1", map[string]any{"op": "challenge"}); code != "rejected" {
		t.Fatalf("view rotate code = %q, want rejected", code)
	}
	// Validate request shape rejections.
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "challenge", "ticket": ticket}); code != "invalid_params" {
		t.Fatalf("challenge with ticket code = %q", code)
	}
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "rotate", "ticket": ticket}); code != "invalid_params" {
		t.Fatalf("rotate without credential code = %q", code)
	}
	if code := execErr(t, clientA, "ownmesh-rotate-v1", map[string]any{"op": "unknown"}); code != "invalid_params" {
		t.Fatalf("unknown rotate op code = %q", code)
	}
	// Tickets never add pins.
	st := h.manager.Store().State()
	if len(st.PasswordTicketKeys) != 1 || st.PasswordTicketKeys[0].Kid != "pt_k0" || st.PasswordTicketKeys[0].Tombstone {
		t.Fatalf("ticket verification mutated pins: %+v", st.PasswordTicketKeys)
	}
}

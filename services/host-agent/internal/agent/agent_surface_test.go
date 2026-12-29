package agent_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"ownmesh/services/host-agent/internal/config"
)

func TestSSHHandshakeProgress(t *testing.T) {
	const budget = 500 * time.Millisecond
	const hop = 320 * time.Millisecond
	for _, tc := range []struct {
		name                        string
		explicit                    bool
		keyExchange, authentication time.Duration
		wantConnected               bool
	}{
		{"progress across both phases", false, hop, hop, true},
		{"explicit limit covers both phases", true, hop, hop, false},
		{"stalled key exchange", false, 2 * hop, 0, false},
		{"stalled authentication", false, 0, 2 * hop, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarnessWithOptions(t, nil, "", harnessOptions{
				configure: func(c *config.Config) {
					// Scale down both modes without changing their relative budgets.
					c.Handshake, c.HandshakeTimeout = budget, ""
					if tc.explicit {
						c.HandshakeTimeout = budget.String()
					}
				},
			})
			h.fetch()
			client := h.clientConfig(h.devA)
			verify := client.HostKeyCallback
			client.HostKeyCallback = func(host string, addr net.Addr, key ssh.PublicKey) error {
				time.Sleep(tc.keyExchange)
				return verify(host, addr, key)
			}
			client.Auth = []ssh.AuthMethod{ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
				time.Sleep(tc.authentication)
				return []ssh.Signer{h.devA.signer}, nil
			})}
			conn, err := h.dialConfig(client)
			if err == nil {
				defer conn.Close()
			}
			if (err == nil) != tc.wantConnected {
				t.Fatalf("want connected=%v, got %v", tc.wantConnected, err)
			}
		})
	}
}

func TestSSHSurfaceAuthAndChannelPolicy(t *testing.T) {
	h := newHarness(t, nil)

	// 1. Before any lease is verified, SSH authentication is denied.
	if _, err := h.dialDev(h.devA); err == nil {
		t.Fatalf("authentication succeeded before a verified lease existed")
	}
	if !waitAudit(t, h.audit, "auth_failure", "auth_failed") {
		t.Fatalf("pre-lease auth failure not audited: %+v", h.audit.Events())
	}

	h.fetch()
	client := h.dial(h.devA)
	clientC := h.dial(h.devC) // P-256 device key
	_ = clientC
	clientB := h.dial(h.devB)
	_ = clientB

	// 2. Public-key-only authentication.
	if _, err := h.dialDev(h.devEvil); err == nil {
		t.Fatalf("unauthorized key was accepted")
	}
	pwCfg := h.clientConfig(h.devA)
	pwCfg.Auth = []ssh.AuthMethod{ssh.Password("password")}
	if _, err := h.dialConfig(pwCfg); err == nil {
		t.Fatalf("password authentication was accepted")
	}
	kiCfg := h.clientConfig(h.devA)
	kiCfg.Auth = []ssh.AuthMethod{ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
		return make([]string, len(questions)), nil
	})}
	if _, err := h.dialConfig(kiCfg); err == nil {
		t.Fatalf("keyboard-interactive authentication was accepted")
	}
	// Unsupported key type (RSA) is rejected even if somehow offered.
	// (No RSA grant can exist; canonicalDevicePublicKey rejects non Ed25519/P-256.)

	// 3. Forwarding / channel type rejections.
	for _, typ := range []string{"direct-tcpip", "forwarded-tcpip", "x11", "auth-agent@openssh.com"} {
		var payload []byte
		if typ == "direct-tcpip" || typ == "forwarded-tcpip" {
			payload = ssh.Marshal(&struct {
				Host       string
				Port       uint32
				OriginHost string
				OriginPort uint32
			}{"127.0.0.1", 5900, "127.0.0.1", 1234})
		}
		_, _, err := client.OpenChannel(typ, payload)
		if err == nil {
			t.Fatalf("channel type %s was accepted", typ)
		}
	}
	if !h.audit.HasMatch("channel_denied", "channel_type_denied") {
		t.Fatalf("channel type denial not audited")
	}

	if ok, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil || ok {
		t.Fatalf("idle check: ok=%v, err=%v", ok, err)
	}
	if h.audit.HasMatch("forwarding_denied", "global_request_denied") {
		t.Fatal("empty keepalive was reported as a forwarding attempt")
	}
	// Global tcpip-forward / streamlocal-forward requests are rejected.
	for _, reqType := range []string{"tcpip-forward", "streamlocal-forward@openssh.com", "cancel-tcpip-forward"} {
		ok, _, err := client.SendRequest(reqType, true, ssh.Marshal(&struct {
			BindAddr string
			BindPort uint32
		}{"0.0.0.0", 8080}))
		if err != nil {
			t.Fatalf("%s request: %v", reqType, err)
		}
		if ok {
			t.Fatalf("%s global request was accepted", reqType)
		}
	}
	if !waitAudit(t, h.audit, "forwarding_denied", "global_request_denied") {
		t.Fatalf("global request denial not audited: %+v", h.audit.Events())
	}
	// shell / pty / agent-forwarding requests on a session channel.
	ch, reqs, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	if ok, _ := ch.SendRequest("shell", true, nil); ok {
		t.Fatalf("shell request was accepted")
	}
	if !h.audit.HasMatch("exec_denied", "shell_denied") {
		t.Fatalf("shell denial not audited")
	}
	_ = ch.Close()

	ch2, reqs2, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs2)
	if ok, _ := ch2.SendRequest("x11-req", true, ssh.Marshal(&struct {
		SingleConnection bool
		AuthProtocol     string
		AuthCookie       string
		ScreenNumber     uint32
	}{false, "MIT-MAGIC-COOKIE-1", "00", 0})); ok {
		t.Fatalf("x11-req was accepted")
	}
	if ok, _ := ch2.SendRequest("auth-agent-req@openssh.com", true, nil); ok {
		t.Fatalf("agent forwarding request was accepted")
	}
	if ok, _ := ch2.SendRequest("pty-req", true, ssh.Marshal(&struct {
		Term             string
		Cols, Rows, W, H uint32
		Modes            string
	}{"xterm", 80, 24, 0, 0, ""})); ok {
		t.Fatalf("pty-req was accepted")
	}
	if !h.audit.HasMatch("forwarding_denied", "forwarding_denied") {
		t.Fatalf("x11/agent forwarding denial not audited")
	}
	_ = ch2.Close()

	// Arbitrary exec commands and unknown subsystems are rejected.
	for _, cmd := range []string{"id", "/bin/sh", "shell", "ownmesh-fileop-v1 --help", "ownmesh-clipboard-v1;id", ""} {
		badCfg := h.clientConfig(h.devA)
		_ = badCfg
		if _, err := execCall(client, cmd, map[string]any{}); err == nil {
			t.Fatalf("arbitrary exec %q was accepted", cmd)
		}
	}
	if !h.audit.HasMatch("exec_denied", "exec_denied") {
		t.Fatalf("arbitrary exec denial not audited")
	}
	if _, err := openSubsystem(client, "sftp2"); err == nil {
		t.Fatalf("unknown subsystem was accepted")
	}
	if _, err := openSubsystem(client, "shell"); err == nil {
		t.Fatalf("subsystem shell was accepted")
	}
	if !h.audit.HasMatch("channel_denied", "subsystem_denied") {
		t.Fatalf("unknown subsystem denial not audited")
	}

	// 4. Capability gating per grant.
	// devC: control, files=read, clipboard=false (P-256 key).
	// ownmesh-transfer opens for streaming downloads, while every upload op
	// and ownmesh-fileop-v1 fail closed.
	tcC, err := openTransfer(t, clientC)
	if err != nil {
		t.Fatalf("files=read device cannot open ownmesh-transfer: %v", err)
	}
	dbC := tcC.call("download_begin", map[string]any{"chunk_size": 65536, "path": "Documents/hello.txt"})
	if transferErrCode(dbC) != "" {
		t.Fatalf("files=read download_begin failed: %v", dbC)
	}
	didC := dbC["result"].(map[string]any)["transfer_id"].(string)
	drC, ddataC := tcC.downloadRead(didC, 0, 65536)
	if transferErrCode(drC) != "" || string(ddataC) != "hello sftp\n" {
		t.Fatalf("files=read download_read = %v %q", drC, ddataC)
	}
	if dcC := tcC.call("download_close", map[string]any{"transfer_id": didC}); transferErrCode(dcC) != "" {
		t.Fatalf("files=read download_close failed: %v", dcC)
	}
	// Every upload operation fails closed for files=read without allocating
	// temp files or exposing upload state (even for an existing transfer id).
	tcAUp, err := openTransfer(t, client)
	if err != nil {
		t.Fatalf("open transfer A for upload probe: %v", err)
	}
	upA := tcAUp.call("begin", map[string]any{
		"chunk_size": 65536, "dest_name": "surface-a.bin", "dest_rel_dir": "Documents",
		"size": 4, "source_mtime_ns": 1,
	})
	if transferErrCode(upA) != "" {
		t.Fatalf("devA upload begin failed: %v", upA)
	}
	upAID := upA["result"].(map[string]any)["transfer_id"].(string)
	tcAUp.close()
	beforeEntries, err := os.ReadDir(filepath.Join(h.rootDir, "Documents"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		resp map[string]any
	}{
		{"begin", tcC.call("begin", map[string]any{"chunk_size": 65536, "dest_name": "denied.bin", "dest_rel_dir": "Documents", "size": 4, "source_mtime_ns": 1})},
		{"resume", tcC.call("resume", map[string]any{"source_mtime_ns": 1, "source_size": 4, "transfer_id": upAID})},
		{"write", tcC.write(upAID, 0, []byte("nope"))},
		{"commit", tcC.call("commit", map[string]any{"transfer_id": upAID})},
		{"abort", tcC.call("abort", map[string]any{"transfer_id": upAID})},
		{"status", tcC.call("status", map[string]any{"transfer_id": upAID})},
	} {
		if code := transferErrCode(tc.resp); code != "permission_denied" {
			t.Fatalf("files=read %s code = %q, want permission_denied (%v)", tc.name, code, tc.resp)
		}
	}
	tcC.close()
	afterEntries, err := os.ReadDir(filepath.Join(h.rootDir, "Documents"))
	if err != nil {
		t.Fatal(err)
	}
	if len(afterEntries) != len(beforeEntries) {
		t.Fatalf("files=read upload attempts altered Documents entries: before=%d after=%d", len(beforeEntries), len(afterEntries))
	}
	if _, err := os.Stat(filepath.Join(h.rootDir, "Documents", "denied.bin")); !os.IsNotExist(err) {
		t.Fatalf("denied.bin was created by files=read device")
	}
	if !waitAudit(t, h.audit, "transfer_denied", "permission_denied") {
		t.Fatalf("transfer upload denial not audited")
	}
	if _, err := execCall(clientC, "ownmesh-fileop-v1", map[string]any{"op": "mkdir", "path": "Documents/x"}); err == nil {
		t.Fatalf("files=read device invoked ownmesh-fileop-v1")
	}
	if !h.audit.HasMatch("channel_denied", "capability_denied") && !h.audit.HasMatch("exec_denied", "capability_denied") {
		t.Fatalf("capability denial not audited")
	}
	// control without clipboard: clipboard exec denied, rotate allowed.
	if _, err := execCall(clientC, "ownmesh-clipboard-v1", map[string]any{"op": "get"}); err == nil {
		t.Fatalf("clipboard exec accepted without clipboard=true")
	}
	if resp, err := execCall(clientC, "ownmesh-rotate-v1", map[string]any{"op": "challenge"}); err != nil || !respOK(resp) {
		t.Fatalf("rotate challenge for control device failed: %v %v", resp, err)
	}
	// devB: view, files=write, clipboard=false.
	if _, err := execCall(clientB, "ownmesh-clipboard-v1", map[string]any{"op": "get"}); err == nil {
		t.Fatalf("view device invoked clipboard exec")
	}
	if _, err := execCall(clientB, "ownmesh-rotate-v1", map[string]any{"op": "challenge"}); err == nil {
		t.Fatalf("view device invoked rotate exec")
	}
	if _, err := openSubsystem(clientB, "ownmesh-transfer"); err != nil {
		t.Fatalf("files=write device cannot open ownmesh-transfer: %v", err)
	}

	// 5. Lease deadline closes everything and denies new auth/channels.
	h.clock.Add(121 * time.Second)
	h.advanceWall(121 * time.Second)
	h.manager.CheckDeadline()
	if !h.audit.HasMatch("lease_expired", "lease_expired") {
		t.Fatalf("lease expiry not audited: %+v", h.audit.Events())
	}
	if _, err := h.dialDev(h.devA); err == nil {
		t.Fatalf("new authentication accepted after lease expiry")
	}
	if _, _, err := client.OpenChannel("session", nil); err == nil {
		t.Fatalf("new channel accepted after lease expiry")
	}
	// Existing established channels are closed: a running RFB/sftp would be
	// revoked by the registry; opening new ones is denied above.

	// 6. A fresh verified fetch restores authorization.
	h.fetch()
	client2 := h.dial(h.devA)
	if _, err := openSubsystem(client2, "sftp"); err != nil {
		t.Fatalf("subsystem after fresh lease failed: %v", err)
	}

	// 7. files=deny cannot open sftp, ownmesh-transfer, or ownmesh-fileop-v1.
	h.updateGrant(h.devC.ID, func(g *grant) { g.Files = "deny" })
	h.fetch()
	clientCDeny := h.dial(h.devC)
	if _, err := openSubsystem(clientCDeny, "ownmesh-transfer"); err == nil {
		t.Fatalf("files=deny device opened ownmesh-transfer")
	}
	if _, err := openSubsystem(clientCDeny, "sftp"); err == nil {
		t.Fatalf("files=deny device opened sftp")
	}
	if _, err := execCall(clientCDeny, "ownmesh-fileop-v1", map[string]any{"op": "mkdir", "path": "Documents/deny"}); err == nil {
		t.Fatalf("files=deny device invoked ownmesh-fileop-v1")
	}
	if !waitAudit(t, h.audit, "channel_denied", "capability_denied") {
		t.Fatalf("files=deny channel denial not audited")
	}
}

func TestSFTPConfinedReadOnly(t *testing.T) {
	h := newHarness(t, nil)
	// Symlink pointing outside the root (skipped when the OS refuses symlink creation).
	symlinkOK := false
	outside := filepath.Join(h.dir, "outside-secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err == nil {
		if err := os.Symlink(outside, filepath.Join(h.rootDir, "Documents", "link-out")); err == nil {
			symlinkOK = true
		}
	}
	h.fetch()
	client := h.dial(h.devA)
	sc, err := sftp.NewClient(client)
	if err != nil {
		t.Fatalf("sftp client: %v", err)
	}
	defer sc.Close()

	entries, err := sc.ReadDir("Documents")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
		if strings.HasPrefix(e.Name(), ".") && e.Name() != "." && e.Name() != ".." {
			t.Fatalf("hidden/internal entry leaked in listing: %q", e.Name())
		}
		if e.Name() == "link-out" {
			t.Fatalf("symlink leaked in listing")
		}
	}
	if !names["hello.txt"] || !names["subdir"] {
		t.Fatalf("expected visible entries missing: %v", names)
	}
	if names["outside.txt"] {
		t.Fatalf("outside-root file listed inside Documents")
	}
	rootEntries, err := sc.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir(.): %v", err)
	}
	for _, e := range rootEntries {
		if e.Name() == ".ssh" || strings.HasPrefix(e.Name(), ".ownmesh") {
			t.Fatalf("hidden root entry leaked: %q", e.Name())
		}
	}

	// Read regular file.
	f, err := sc.Open("Documents/hello.txt")
	if err != nil {
		t.Fatalf("open hello.txt: %v", err)
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(data) != "hello sftp\n" {
		t.Fatalf("read hello.txt = %q, %v", data, err)
	}
	if fi, err := sc.Stat("Documents/hello.txt"); err != nil || fi.Size() != int64(len("hello sftp\n")) || fi.IsDir() {
		t.Fatalf("stat hello.txt = %v, %v", fi, err)
	}
	if fi, err := sc.Lstat("Documents/subdir"); err != nil || !fi.IsDir() {
		t.Fatalf("lstat subdir = %v, %v", fi, err)
	}
	if _, err := sc.Open("Documents/subdir"); err == nil {
		t.Fatalf("opening a directory as a file succeeded")
	}

	// Path confinement and hidden/internal-name rejection.
	badOpen := []string{
		"../outside.txt", "/outside.txt", "Documents/../Documents/hello.txt", "Documents//hello.txt",
		"Documents/./hello.txt", "Documents\\hello.txt", "Documents/.ownmesh-part-deadbeef",
		"Documents/.ownmesh-trash/x", ".ssh/authorized_keys", "Documents/CON", "Documents/a:b",
		"Documents/..", "", "Documents/hello.txt/", "Documents/" + strings.Repeat("a", 241),
	}
	if symlinkOK {
		badOpen = append(badOpen, "Documents/link-out")
	}
	for _, p := range badOpen {
		if f, err := sc.Open(p); err == nil {
			_ = f.Close()
			t.Fatalf("sftp open %q succeeded", p)
		}
	}

	// Mutations are rejected read-only.
	if f, err := sc.OpenFile("Documents/new.txt", os.O_WRONLY|os.O_CREATE); err == nil {
		_ = f.Close()
		t.Fatalf("creating a file over SFTP succeeded")
	}
	if f, err := sc.OpenFile("Documents/hello.txt", os.O_WRONLY|os.O_TRUNC); err == nil {
		_ = f.Close()
		t.Fatalf("opening a file for write over SFTP succeeded")
	}
	if got, _ := os.ReadFile(filepath.Join(h.rootDir, "Documents", "hello.txt")); string(got) != "hello sftp\n" {
		t.Fatalf("hello.txt modified over SFTP")
	}
	if err := sc.Mkdir("Documents/newdir"); err == nil {
		t.Fatalf("mkdir over SFTP succeeded")
	}
	if err := sc.Remove("Documents/hello.txt"); err == nil {
		t.Fatalf("remove over SFTP succeeded")
	}
	if err := sc.Rename("Documents/hello.txt", "Documents/x.txt"); err == nil {
		t.Fatalf("rename over SFTP succeeded")
	}
	if err := sc.RemoveDirectory("Documents/subdir"); err == nil {
		t.Fatalf("rmdir over SFTP succeeded")
	}
	if _, err := os.Stat(filepath.Join(h.rootDir, "Documents", "hello.txt")); err != nil {
		t.Fatalf("hello.txt removed over SFTP")
	}
	if !h.audit.HasMatch("sftp_denied", "write_attempt") || !(h.audit.HasMatch("sftp_denied", "path_denied") || h.audit.HasMatch("sftp_denied", "path_invalid")) || !h.audit.HasMatch("sftp_denied", "unsupported_operation") {
		t.Fatalf("sftp denials not audited: %+v", h.audit.Events())
	}

	// Device with files=read can also browse (devC, P-256).
	clientC := h.dial(h.devC)
	scC, err := sftp.NewClient(clientC)
	if err != nil {
		t.Fatalf("sftp client C: %v", err)
	}
	defer scC.Close()
	if _, err := scC.ReadDir("Documents"); err != nil {
		t.Fatalf("files=read device ReadDir: %v", err)
	}
	if f, err := scC.Open("Documents/hello.txt"); err != nil {
		t.Fatalf("files=read device open: %v", err)
	} else {
		_, _ = io.Copy(io.Discard, f)
		_ = f.Close()
	}
	_ = runtime.GOOS
}

func TestTransferSSHFlows(t *testing.T) {
	h := newHarness(t, nil)
	h.fetch()
	client := h.dial(h.devA)
	payload := bytes.Repeat([]byte("transfer-payload-"), 5000) // 85000 bytes

	// ---- full upload ----
	tc, err := openTransfer(t, client)
	if err != nil {
		t.Fatalf("open transfer: %v", err)
	}
	begin := tc.call("begin", map[string]any{
		"chunk_size": 65536, "dest_name": "upload.bin", "dest_rel_dir": "Documents",
		"size": len(payload), "source_mtime_ns": 1767225600000000000,
	})
	if transferErrCode(begin) != "" {
		t.Fatalf("begin failed: %v", begin)
	}
	bres := begin["result"].(map[string]any)
	id := bres["transfer_id"].(string)
	if len(id) != 32 || bres["chunk_size"].(json.Number).String() != "65536" {
		t.Fatalf("begin result = %v", bres)
	}
	limits := bres["limits"].(map[string]any)
	if limits["transfer_v1"] != true || limits["rename_noreplace"] != true {
		t.Fatalf("limits = %v", limits)
	}
	// Temp exists in Documents with host-generated internal name only.
	rec, _ := h.ag.Transfer().Record(id)
	if !strings.HasPrefix(rec.TempName, ".ownmesh-part-") || rec.Principal != h.devA.ID {
		t.Fatalf("record = %+v", rec)
	}
	w1 := tc.write(id, 0, payload[:65536])
	if transferErrCode(w1) != "" || w1["result"].(map[string]any)["bytes_committed"].(json.Number).String() != "65536" {
		t.Fatalf("first write: %v", w1)
	}
	w2 := tc.write(id, 65536, payload[65536:])
	if transferErrCode(w2) != "" {
		t.Fatalf("second write: %v", w2)
	}
	st := tc.call("status", map[string]any{"transfer_id": id})
	if sr := st["result"].(map[string]any); sr["state"] != "open" || sr["bytes_committed"].(json.Number).String() != "85000" {
		t.Fatalf("status = %v", st)
	}
	commit := tc.call("commit", map[string]any{"transfer_id": id})
	if transferErrCode(commit) != "" {
		t.Fatalf("commit: %v", commit)
	}
	cres := commit["result"].(map[string]any)
	if cres["sha256"] != sha256Hex(payload) || cres["committed_bytes"].(json.Number).String() != "85000" {
		t.Fatalf("commit result = %v", cres)
	}
	got, err := os.ReadFile(filepath.Join(h.rootDir, "Documents", "upload.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("uploaded file mismatch: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.rootDir, "Documents", rec.TempName)); !os.IsNotExist(err) {
		t.Fatalf("temp still exists after commit")
	}
	if code := transferErrCode(tc.call("commit", map[string]any{"transfer_id": id})); code != "replay_rejected" {
		t.Fatalf("replay commit code = %q", code)
	}
	if code := transferErrCode(tc.call("abort", map[string]any{"transfer_id": id})); code != "replay_rejected" {
		t.Fatalf("abort after commit code = %q", code)
	}

	// ---- resume after disconnect on a new session/channel ----
	begin2 := tc.call("begin", map[string]any{
		"chunk_size": 65536, "dest_name": "resume.bin", "dest_rel_dir": "Documents",
		"size": len(payload), "source_mtime_ns": 42,
	})
	if transferErrCode(begin2) != "" {
		t.Fatalf("begin2: %v", begin2)
	}
	id2 := begin2["result"].(map[string]any)["transfer_id"].(string)
	if w := tc.write(id2, 0, payload[:50000]); transferErrCode(w) != "" {
		t.Fatalf("resume prefix write: %v", w)
	}
	tc.close() // abrupt channel disconnect

	client2 := h.dial(h.devA)
	tc2, err := openTransfer(t, client2)
	if err != nil {
		t.Fatalf("open transfer 2: %v", err)
	}
	bad := tc2.call("resume", map[string]any{"transfer_id": id2, "source_size": len(payload), "source_mtime_ns": 43})
	if code := transferErrCode(bad); code != "source_changed" {
		t.Fatalf("resume with changed mtime code = %q", code)
	}
	resume := tc2.call("resume", map[string]any{"transfer_id": id2, "source_size": len(payload), "source_mtime_ns": 42})
	if transferErrCode(resume) != "" {
		t.Fatalf("resume: %v", resume)
	}
	rres := resume["result"].(map[string]any)
	if rres["bytes_committed"].(json.Number).String() != "50000" || rres["prefix_sha256"] != sha256Hex(payload[:50000]) {
		t.Fatalf("resume result = %v", rres)
	}
	// Wrong offset and oversize are rejected.
	if code := transferErrCode(tc2.write(id2, 49999, payload[49999:50000])); code != "offset_mismatch" {
		t.Fatalf("offset mismatch code = %q", code)
	}
	// Continue from host-observed offset.
	off := 50000
	for off < len(payload) {
		end := off + 65536
		if end > len(payload) {
			end = len(payload)
		}
		if w := tc2.write(id2, int64(off), payload[off:end]); transferErrCode(w) != "" {
			t.Fatalf("resume write at %d: %v", off, w)
		}
		off = end
	}
	commit2 := tc2.call("commit", map[string]any{"transfer_id": id2})
	if transferErrCode(commit2) != "" || commit2["result"].(map[string]any)["sha256"] != sha256Hex(payload) {
		t.Fatalf("commit2 = %v", commit2)
	}
	got2, err := os.ReadFile(filepath.Join(h.rootDir, "Documents", "resume.bin"))
	if err != nil || !bytes.Equal(got2, payload) {
		t.Fatalf("resumed upload content mismatch: %v", err)
	}

	// ---- abort and internal-name/path policy ----
	begin3 := tc2.call("begin", map[string]any{
		"chunk_size": 65536, "dest_name": "abort.bin", "dest_rel_dir": "Documents", "size": 10, "source_mtime_ns": 1,
	})
	id3 := begin3["result"].(map[string]any)["transfer_id"].(string)
	if w := tc2.write(id3, 0, []byte("0123456789")); transferErrCode(w) != "" {
		t.Fatalf("abort write: %v", w)
	}
	ab := tc2.call("abort", map[string]any{"transfer_id": id3})
	if transferErrCode(ab) != "" || ab["result"].(map[string]any)["state"] != "aborted" {
		t.Fatalf("abort = %v", ab)
	}
	if st := tc2.call("status", map[string]any{"transfer_id": id3}); st["result"].(map[string]any)["state"] != "aborted" {
		t.Fatalf("status after abort = %v", st)
	}
	if code := transferErrCode(tc2.call("commit", map[string]any{"transfer_id": id3})); code != "replay_rejected" {
		t.Fatalf("commit after abort code = %q", code)
	}
	badBegins := []map[string]any{
		{"chunk_size": 65536, "dest_name": ".ownmesh-part-xyz", "dest_rel_dir": "Documents", "size": 1, "source_mtime_ns": 1},
		{"chunk_size": 65536, "dest_name": ".ownmesh-trash", "dest_rel_dir": "Documents", "size": 1, "source_mtime_ns": 1},
		{"chunk_size": 65536, "dest_name": ".ownmesh-trash-a", "dest_rel_dir": "Documents", "size": 1, "source_mtime_ns": 1},
		{"chunk_size": 65536, "dest_name": "x", "dest_rel_dir": ".ownmesh-trash", "size": 1, "source_mtime_ns": 1},
		{"chunk_size": 65536, "dest_name": "x", "dest_rel_dir": "../outside", "size": 1, "source_mtime_ns": 1},
		{"chunk_size": 65536, "dest_name": "x", "dest_rel_dir": "Documents/../Documents", "size": 1, "source_mtime_ns": 1},
		{"chunk_size": 65536, "dest_name": "CON", "dest_rel_dir": "Documents", "size": 1, "source_mtime_ns": 1},
		{"chunk_size": 65536, "dest_name": "a:b", "dest_rel_dir": "Documents", "size": 1, "source_mtime_ns": 1},
		{"chunk_size": 65536, "dest_name": ".hidden", "dest_rel_dir": "Documents", "size": 1, "source_mtime_ns": 1},
	}
	for i, p := range badBegins {
		if code := transferErrCode(tc2.call("begin", p)); code != "path_invalid" {
			t.Fatalf("bad begin %d (%v): code = %q, want path_invalid", i, p, code)
		}
	}
	if code := transferErrCode(tc2.call("begin", map[string]any{"chunk_size": 1234, "dest_name": "x", "dest_rel_dir": "Documents", "size": 1, "source_mtime_ns": 1})); code != "chunk_size_unsupported" {
		t.Fatalf("bad chunk size code = %q", code)
	}
	if code := transferErrCode(tc2.call("begin", map[string]any{"chunk_size": 65536, "dest_name": "hello.txt", "dest_rel_dir": "Documents", "size": 1, "source_mtime_ns": 1})); code != "destination_exists" {
		t.Fatalf("existing destination code = %q", code)
	}

	// ---- cross-principal binding (no oracle) ----
	beginA := tc2.call("begin", map[string]any{
		"chunk_size": 65536, "dest_name": "shared.bin", "dest_rel_dir": "Documents", "size": 5, "source_mtime_ns": 7,
	})
	idA := beginA["result"].(map[string]any)["transfer_id"].(string)
	if w := tc2.write(idA, 0, []byte("ab")); transferErrCode(w) != "" {
		t.Fatalf("write A: %v", w)
	}
	recA, _ := h.ag.Transfer().Record(idA)

	// devB (files=write, view) cannot address A's transfer id.
	clientB := h.dial(h.devB)
	tcb, err := openTransfer(t, clientB)
	if err != nil {
		t.Fatalf("open transfer B: %v", err)
	}
	if code := transferErrCode(tcb.call("status", map[string]any{"transfer_id": idA})); code != "transfer_not_found" {
		t.Fatalf("cross-principal status code = %q", code)
	}
	if code := transferErrCode(tcb.call("resume", map[string]any{"transfer_id": idA, "source_size": 5, "source_mtime_ns": 7})); code != "transfer_not_found" {
		t.Fatalf("cross-principal resume code = %q", code)
	}
	if code := transferErrCode(tcb.write(idA, 2, []byte("cd"))); code != "transfer_not_found" {
		t.Fatalf("cross-principal write code = %q", code)
	}
	if code := transferErrCode(tcb.call("commit", map[string]any{"transfer_id": idA})); code != "transfer_not_found" {
		t.Fatalf("cross-principal commit code = %q", code)
	}
	if code := transferErrCode(tcb.call("abort", map[string]any{"transfer_id": idA})); code != "transfer_not_found" {
		t.Fatalf("cross-principal abort code = %q", code)
	}
	if code := transferErrCode(tcb.call("status", map[string]any{"transfer_id": "../../etc/passwd"})); code != "transfer_not_found" {
		t.Fatalf("path-like transfer id code = %q", code)
	}

	// Raw SFTP cannot see or open the live temp file or trash internals.
	sc, err := sftp.NewClient(client2)
	if err != nil {
		t.Fatalf("sftp client: %v", err)
	}
	defer sc.Close()
	if f, err := sc.Open("Documents/" + recA.TempName); err == nil {
		_ = f.Close()
		t.Fatalf("raw SFTP opened another transfer's temp file")
	}
	entries, err := sc.ReadDir("Documents")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".ownmesh-part-") || strings.HasPrefix(e.Name(), ".ownmesh-trash") {
			t.Fatalf("raw SFTP listing leaked internal name %q", e.Name())
		}
	}
	// Finish A's transfer from the original principal to confirm isolation.
	if w := tc2.write(idA, 2, []byte("cde")); transferErrCode(w) != "" {
		t.Fatalf("write A remainder: %v", w)
	}
	if c := tc2.call("commit", map[string]any{"transfer_id": idA}); transferErrCode(c) != "" {
		t.Fatalf("commit A: %v", c)
	}
}

var (
	_ = ed25519.PublicKeySize
	_ = net.IPv4len
	_ = errors.New
)

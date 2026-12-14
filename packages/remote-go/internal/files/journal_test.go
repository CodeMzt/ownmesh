// SPDX-License-Identifier: GPL-3.0-or-later

package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"ownmesh/remote-go/internal/vectors"
)

func testCipher(t *testing.T, seed byte) *LocatorCipher {
	t.Helper()
	key := bytes.Repeat([]byte{seed}, 32)
	c, err := NewLocatorCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func testFingerprint() string {
	return "SHA256:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, 32))
}

func testBinding(dir string) PlainBinding {
	return PlainBinding{
		PeerID: "dev_phone_a", Account: "work@example.test", HostKeyFingerprint: testFingerprint(),
		Direction: DirectionUpload, LocalRootID: "root_local_1",
		LocalRelPath:  "SUPER_SECRET_LOCAL_DIR/Q3/SUPER_SECRET_LOCAL_NAME.pdf",
		RemoteRootID:  "root_remote_1",
		RemoteRelPath: "Documents/Reports/SUPER_SECRET_REMOTE_NAME.pdf",
	}
}

const testTransferID = "0123456789abcdef0123456789abcdef"

func TestJournalCreationNoPlaintextAndSchemaShape(t *testing.T) {
	cipher := testCipher(t, 0x11)
	b := testBinding("")
	size := uint64(200000)
	mtime := int64(1767225600000000000)
	j, err := NewUploadJournal(cipher, b, size, mtime, testTransferID, 1700000000)
	if err != nil {
		t.Fatalf("NewUploadJournal: %v", err)
	}
	if j.JournalID != j.BindingHash || len(j.JournalID) != 64 {
		t.Fatalf("journal id/binding hash = %q/%q", j.JournalID, j.BindingHash)
	}
	if j.V != 1 || j.ChunkSize != 65536 || j.State != StateActive || j.BytesCommitted != 0 || len(j.ChunkRanges) != 0 {
		t.Fatalf("unexpected initial journal: %+v", j)
	}
	if j.TransferID != testTransferID || j.LocalTempName != "" {
		t.Fatalf("upload journal transfer/temp fields wrong: %+v", j)
	}
	data, err := MarshalJournal(j)
	if err != nil {
		t.Fatalf("MarshalJournal: %v", err)
	}
	text := string(data)
	// No plaintext path components or filenames anywhere in the serialized journal.
	for _, secret := range []string{
		"SUPER_SECRET_LOCAL_DIR", "SUPER_SECRET_LOCAL_NAME", "SUPER_SECRET_REMOTE_NAME", "SUPER_SECRET",
		"Documents/Reports", ".ownmesh-part", ".ownmesh-trash", "local_rel_path\"", "remote_rel_path\"",
	} {
		if strings.Contains(text, secret) {
			t.Fatalf("journal leaked plaintext or host temp material %q: %s", secret, text)
		}
	}
	// Check shape against contracts/protocol/transfer-journal.schema.json:
	// every required field is present and no field outside properties exists.
	schemaBytes, rerr := os.ReadFile(filepath.Join(vectors.ProtocolDir(), "transfer-journal.schema.json"))
	if rerr != nil {
		t.Fatalf("read schema: %v", rerr)
	}
	var schema struct {
		Required   []string       `json:"required"`
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(schemaBytes, &schema); err != nil {
		t.Fatalf("parse schema: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		t.Fatalf("journal is not JSON: %v", err)
	}
	for _, req := range schema.Required {
		if _, ok := obj[req]; !ok {
			t.Errorf("journal missing schema required field %q", req)
		}
	}
	for k := range obj {
		if _, ok := schema.Properties[k]; !ok {
			t.Errorf("journal has field %q outside schema properties", k)
		}
	}
	if arr, ok := obj["chunk_ranges"].([]any); !ok || len(arr) != 0 {
		t.Errorf("chunk_ranges must serialize as an empty array")
	}
	// Strict roundtrip.
	j2, err := UnmarshalJournal(data)
	if err != nil {
		t.Fatalf("UnmarshalJournal: %v", err)
	}
	again, _ := MarshalJournal(j2)
	if !bytes.Equal(data, again) {
		t.Fatalf("journal roundtrip changed bytes")
	}
	if j2.JournalID != j.JournalID || j2.TransferID != testTransferID || j2.SourceMtimeNS != mtime || j2.TotalSize != size {
		t.Fatalf("roundtrip fields differ")
	}
	// Decrypt paths and verify binding hash.
	local, remote, err := j2.DecryptPaths(cipher)
	if err != nil || local != b.LocalRelPath || remote != b.RemoteRelPath {
		t.Fatalf("DecryptPaths = %q, %q err=%v", local, remote, err)
	}
	gotBinding, err := j2.VerifyBinding(cipher)
	if err != nil || gotBinding != b {
		t.Fatalf("VerifyBinding = %+v err=%v", gotBinding, err)
	}
	// AAD binding: moving ciphertext between fields/roots/journals fails closed.
	if _, err := cipher.Open(j.JournalID, j.LocalRootID, FieldRemoteRelPath, j.LocalRelPathEnc); CodeOf(err) != CodeLocatorFailed {
		t.Fatalf("ciphertext moved to another field accepted: %v", err)
	}
	if _, err := cipher.Open(j.JournalID, "root_other", FieldLocalRelPath, j.LocalRelPathEnc); CodeOf(err) != CodeLocatorFailed {
		t.Fatalf("ciphertext moved to another root accepted: %v", err)
	}
	if _, err := cipher.Open("otherjournal", j.LocalRootID, FieldLocalRelPath, j.LocalRelPathEnc); CodeOf(err) != CodeLocatorFailed {
		t.Fatalf("ciphertext moved to another journal accepted: %v", err)
	}
	if _, err := testCipher(t, 0x22).Open(j.JournalID, j.LocalRootID, FieldLocalRelPath, j.LocalRelPathEnc); CodeOf(err) != CodeLocatorFailed {
		t.Fatalf("wrong key accepted: %v", err)
	}
	// Tampering one ciphertext character fails authentication.
	tampered := j.LocalRelPathEnc[:len(j.LocalRelPathEnc)-2] + flipChar(j.LocalRelPathEnc[len(j.LocalRelPathEnc)-2]) + j.LocalRelPathEnc[len(j.LocalRelPathEnc)-1:]
	if tampered != j.LocalRelPathEnc {
		if _, err := cipher.Open(j.JournalID, j.LocalRootID, FieldLocalRelPath, tampered); CodeOf(err) != CodeLocatorFailed {
			t.Fatalf("tampered ciphertext accepted: %v", err)
		}
	}
	// Random nonce: sealing the same plaintext twice yields different ciphertexts.
	c1, _ := cipher.Seal(j.JournalID, j.LocalRootID, FieldLocalRelPath, []byte(b.LocalRelPath))
	c2, _ := cipher.Seal(j.JournalID, j.LocalRootID, FieldLocalRelPath, []byte(b.LocalRelPath))
	if c1 == c2 {
		t.Fatal("locator nonce reused")
	}
	for _, c := range []string{c1, c2, j.LocalRelPathEnc} {
		if strings.ContainsAny(c, "=+/") {
			t.Fatalf("locator ciphertext is not unpadded base64url: %s", c)
		}
	}
	// Different path produces a different journal id.
	b2 := b
	b2.RemoteRelPath = "Documents/Reports/other.pdf"
	id2, _ := BindingHash(b2)
	if id2 == j.JournalID {
		t.Fatal("binding hash does not bind remote path")
	}
}

func flipChar(c byte) string {
	if c == 'A' {
		return "B"
	}
	return "A"
}

func TestJournalLongPathCiphertext(t *testing.T) {
	cipher := testCipher(t, 0x77)
	seg := strings.Repeat("p", 200)
	longRel := seg + "/" + seg + "/" + seg + "/" + seg // 803 bytes, each segment <= 240
	if err := ValidateRelativePath(longRel); err != nil {
		t.Fatalf("test path invalid: %v", err)
	}
	b := testBinding("")
	b.LocalRelPath = longRel
	b.RemoteRelPath = longRel
	j, err := NewUploadJournal(cipher, b, 10, 1, testTransferID, 1)
	if err != nil {
		t.Fatalf("long-path journal rejected: %v", err)
	}
	if len(j.LocalRelPathEnc) <= 1000 {
		t.Fatalf("expected ciphertext longer than 1000 chars, got %d", len(j.LocalRelPathEnc))
	}
	data, err := MarshalJournal(j)
	if err != nil {
		t.Fatalf("marshal long-path journal: %v", err)
	}
	j2, err := UnmarshalJournal(data)
	if err != nil {
		t.Fatalf("unmarshal long-path journal: %v", err)
	}
	local, remote, err := j2.DecryptPaths(cipher)
	if err != nil || local != longRel || remote != longRel {
		t.Fatalf("long-path decrypt mismatch: %v", err)
	}
}

func TestJournalRejections(t *testing.T) {
	cipher := testCipher(t, 0x33)
	b := testBinding("")
	b.Direction = DirectionUpload
	if _, err := NewUploadJournal(cipher, b, 1, 1, "short", 1); CodeOf(err) != CodeJournalInvalid {
		t.Fatalf("short transfer id: %v", err)
	}
	if _, err := NewUploadJournal(cipher, b, 1, 1, "..%2f..%2fnotvalid", 1); CodeOf(err) != CodeJournalInvalid {
		t.Fatalf("path-like transfer id: %v", err)
	}
	if _, err := NewUploadJournal(cipher, b, 0, 1, testTransferID, 1); err != nil {
		t.Fatalf("zero-size upload rejected: %v", err)
	}
	bDownload := b
	bDownload.Direction = DirectionDownload
	dj, err := NewDownloadJournal(cipher, bDownload, 100, 100, 5, "", 1)
	if err != nil {
		t.Fatalf("download journal: %v", err)
	}
	if dj.TransferID != "" || dj.LocalTempName == "" {
		t.Fatalf("download journal fields: %+v", dj)
	}
	if err := ValidateLocalTempName(dj.LocalTempName); err != nil {
		t.Fatalf("generated download temp invalid: %v", err)
	}
	// Upload with a local temp name is rejected; download with a transfer id is rejected.
	up, err := NewUploadJournal(cipher, b, 10, 1, testTransferID, 1)
	if err != nil {
		t.Fatal(err)
	}
	badUpload := *up
	badUpload.LocalTempName = ".ownmesh-dl-abc"
	if err := ValidateJournal(&badUpload); err == nil {
		t.Fatal("upload journal with local_temp_name accepted")
	}
	badDownload := *dj
	badDownload.TransferID = testTransferID
	if err := ValidateJournal(&badDownload); err == nil {
		t.Fatal("download journal with transfer_id accepted")
	}
	hostTempDownload := *dj
	hostTempDownload.LocalTempName = ".ownmesh-part-01234567-89ab-cdef-0123-456789abcdef"
	if err := ValidateJournal(&hostTempDownload); err == nil {
		t.Fatal("download journal with host temp name accepted")
	}
	// Mutating serialized JSON and re-parsing must be rejected.
	base, _ := MarshalJournal(up)
	mutate := func(f func(m map[string]any)) error {
		var m map[string]any
		dec := json.NewDecoder(bytes.NewReader(base))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		f(m)
		raw, _ := json.Marshal(m)
		_, err := UnmarshalJournal(raw)
		return err
	}
	cases := []struct {
		name string
		f    func(m map[string]any)
		code string
	}{
		{"unknown plaintext path field", func(m map[string]any) { m["local_rel_path"] = "Work/report.pdf" }, CodeJournalInvalid},
		{"unknown field", func(m map[string]any) { m["temp_name"] = ".ownmesh-part-x" }, CodeJournalInvalid},
		{"wrong version", func(m map[string]any) { m["v"] = 2 }, CodeJournalInvalid},
		{"chunk size", func(m map[string]any) { m["chunk_size"] = 1024 }, CodeJournalInvalid},
		{"state", func(m map[string]any) { m["state"] = "paused" }, CodeJournalInvalid},
		{"direction", func(m map[string]any) { m["direction"] = "sideways" }, CodeJournalInvalid},
		{"float size", func(m map[string]any) { m["total_size"] = 1.5 }, CodeJournalInvalid},
		{"missing upload transfer_id", func(m map[string]any) { delete(m, "transfer_id") }, CodeJournalInvalid},
		{"bad binding hash mismatch", func(m map[string]any) { m["binding_hash"] = strings.Repeat("0", 64) }, CodeJournalInvalid},
		{"uppercase journal id", func(m map[string]any) {
			id := strings.ToUpper(m["journal_id"].(string))
			m["journal_id"], m["binding_hash"] = id, id
		}, CodeJournalInvalid},
		{"negative mtime", func(m map[string]any) { m["source_mtime_ns"] = -5 }, CodeJournalInvalid},
		{"committed exceeds total", func(m map[string]any) { m["bytes_committed"] = 11 }, CodeJournalInvalid},
		{"prefix not hex", func(m map[string]any) { m["prefix_sha256"] = strings.Repeat("z", 64) }, CodeJournalInvalid},
		{"enc placeholder", func(m map[string]any) { m["local_rel_path_enc"] = "not-a-ciphertext" }, CodeJournalInvalid},
		{"unknown key inside", func(m map[string]any) { m["extra"] = "x" }, CodeJournalInvalid},
		{"missing bytes_committed", func(m map[string]any) { delete(m, "bytes_committed") }, CodeJournalInvalid},
		{"host temp in local_temp_name", func(m map[string]any) {
			delete(m, "transfer_id")
			m["direction"] = DirectionDownload
			m["local_temp_name"] = ".ownmesh-part-01234567-89ab-cdef-0123-456789abcdef"
		}, CodeTempNameInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := mutate(tc.f)
			if err == nil {
				t.Fatalf("mutated journal accepted")
			}
			if CodeOf(err) != tc.code {
				t.Fatalf("code = %s, want %s (%v)", CodeOf(err), tc.code, err)
			}
		})
	}
	// Duplicate keys are rejected by the strict parser.
	dup := strings.Replace(string(base), `"v":1`, `"v":1,"v":1`, 1)
	if _, err := UnmarshalJournal([]byte(dup)); CodeOf(err) != CodeJournalInvalid {
		t.Fatalf("duplicate key journal: %v", err)
	}
	// Cipher rejects bad key sizes.
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := NewLocatorCipher(make([]byte, n)); CodeOf(err) != CodeCryptoUnavailable {
			t.Fatalf("key size %d accepted", n)
		}
	}
	// Padded base64url ciphertext rejected.
}

func TestJournalProgressAndChunkRanges(t *testing.T) {
	cipher := testCipher(t, 0x44)
	b := testBinding("")
	total := uint64(300000)
	j, err := NewUploadJournal(cipher, b, total, 1, testTransferID, 100)
	if err != nil {
		t.Fatal(err)
	}
	p1 := sha256.Sum256([]byte("chunk1"))
	if err := j.AppendCommitted(65536, p1, 101); err != nil {
		t.Fatalf("append 1: %v", err)
	}
	if j.BytesCommitted != 65536 || len(j.ChunkRanges) != 1 || j.ChunkRanges[0] != [2]uint64{0, 65536} || j.PrefixSHA256 != HashBytes([]byte("chunk1")) || j.UpdatedAt != 101 {
		t.Fatalf("after append 1: %+v", j)
	}
	p2 := sha256.Sum256([]byte("chunk2"))
	if err := j.AppendCommitted(131072, p2, 102); err != nil {
		t.Fatalf("append 2: %v", err)
	}
	if len(j.ChunkRanges) != 1 || j.ChunkRanges[0] != [2]uint64{0, 131072} {
		t.Fatalf("contiguous ranges not merged: %+v", j.ChunkRanges)
	}
	// Non-monotonic and out-of-range progress rejected.
	if err := j.AppendCommitted(131072, p2, 103); CodeOf(err) != CodeJournalInvalid {
		t.Fatalf("non-increasing append: %v", err)
	}
	if err := j.AppendCommitted(total+1, p2, 103); CodeOf(err) != CodeJournalInvalid {
		t.Fatalf("append beyond total: %v", err)
	}
	// Verifying state still allows progress; needs_reselect blocks it.
	if err := j.SetState(StateVerifying, 104); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendCommitted(200000, p2, 105); err != nil {
		t.Fatalf("append in verifying: %v", err)
	}
	if err := j.SetState(StateNeedsReselect, 106); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendCommitted(250000, p2, 107); CodeOf(err) != CodeInvalidState {
		t.Fatalf("append in needs_reselect: %v", err)
	}
	if err := j.SetState(StateVerifying, 108); CodeOf(err) != CodeInvalidState {
		t.Fatalf("needs_reselect -> verifying bypassed reselect: %v", err)
	}
	if err := j.SetState("bogus", 108); CodeOf(err) != CodeJournalInvalid {
		t.Fatalf("invalid state accepted: %v", err)
	}
	// ValidateChunkRanges edge cases.
	badRanges := [][][2]uint64{
		{{0, 10}, {11, 20}},
		{{0, 10}, {5, 20}},
		{{1, 10}},
		{{0, 10}, {10, 10}},
		{{0, 10}, {10, 25}},
	}
	for _, r := range badRanges {
		if err := ValidateChunkRanges(r, 20); err == nil {
			t.Errorf("invalid ranges accepted: %v", r)
		}
	}
	if err := ValidateChunkRanges(nil, 1); err == nil {
		t.Fatal("committed bytes without ranges accepted")
	}
}

// fakeFS is an in-memory local source tree for restore/reselect tests.
type fakeFS struct {
	files   map[string][]byte
	mtime   map[string]int64
	statErr map[string]error
}

func newFakeFS() *fakeFS {
	return &fakeFS{files: map[string][]byte{}, mtime: map[string]int64{}, statErr: map[string]error{}}
}

func (f *fakeFS) put(root, rel string, data []byte, mtime int64) {
	f.files[root+"|"+rel] = append([]byte(nil), data...)
	f.mtime[root+"|"+rel] = mtime
}

func (f *fakeFS) Stat(ctx context.Context, root *RootGrant, relPath string) (SourceStat, error) {
	key := root.RootID + "|" + relPath
	if err := f.statErr[key]; err != nil {
		return SourceStat{}, err
	}
	data, ok := f.files[key]
	if !ok {
		return SourceStat{}, errors.New("not found")
	}
	return SourceStat{Size: uint64(len(data)), MtimeNS: f.mtime[key]}, nil
}

func (f *fakeFS) HashPrefix(ctx context.Context, root *RootGrant, relPath string, n uint64) (string, error) {
	data, ok := f.files[root.RootID+"|"+relPath]
	if !ok || uint64(len(data)) < n {
		return "", errors.New("not found")
	}
	return HashBytes(data[:n]), nil
}

func setupResumeFixture(t *testing.T) (*Journal, *LocatorCipher, *MemoryRootRegistry, *fakeFS, []byte) {
	t.Helper()
	cipher := testCipher(t, 0x55)
	b := testBinding("")
	payload := make([]byte, 200000)
	for i := range payload {
		payload[i] = byte(i*7 + 3)
	}
	j, err := NewUploadJournal(cipher, b, uint64(len(payload)), 12345, testTransferID, 1000)
	if err != nil {
		t.Fatal(err)
	}
	prefix := sha256.Sum256(payload[:131072])
	if err := j.AppendCommitted(131072, prefix, 1001); err != nil {
		t.Fatal(err)
	}
	reg := NewMemoryRootRegistry()
	reg.Register(RootGrant{RootID: b.LocalRootID, Kind: "desktop-folder", Handle: []byte("/home/user/work")})
	reg.Register(RootGrant{RootID: b.RemoteRootID, Kind: "host-sftp-root", Handle: []byte("remote")})
	fs := newFakeFS()
	fs.put(b.LocalRootID, b.LocalRelPath, payload, 12345)
	return j, cipher, reg, fs, payload
}

func TestRestoreJournalNeedsReselectAndRecovery(t *testing.T) {
	ctx := context.Background()
	j, cipher, reg, fs, payload := setupResumeFixture(t)
	// Happy path: everything resolves and verifies.
	st, err := RestoreJournal(ctx, j, cipher, reg, fs, 2000)
	if err != nil {
		t.Fatalf("RestoreJournal: %v", err)
	}
	if st.NeedsReselect || !st.BindingVerified || !st.SourceUnchanged || !st.PrefixVerified || st.State != StateActive {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Missing local root -> needs_reselect with stable reason (no error).
	reg.Revoke(j.LocalRootID)
	st, err = RestoreJournal(ctx, j, cipher, reg, fs, 2001)
	if err != nil || !st.NeedsReselect || st.Reason != CodeRootMissing || j.State != StateNeedsReselect || j.UpdatedAt != 2001 {
		t.Fatalf("missing root status=%+v err=%v state=%s", st, err, j.State)
	}
	// Persist needs_reselect state and reload.
	store, err := NewJournalStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(j); err != nil {
		t.Fatal(err)
	}
	reloaded, err := store.Load(j.JournalID)
	if err != nil || reloaded.State != StateNeedsReselect {
		t.Fatalf("reloaded state = %+v err=%v", reloaded, err)
	}
	// Wrong re-selection (different file) -> binding_mismatch; never appended.
	wrongSel, _ := reloaded.PlainBinding(cipher)
	wrongSel.LocalRelPath = "SUPER_SECRET_LOCAL_DIR/Q3/WRONG_FILE.pdf"
	if _, err := ReselectJournal(ctx, reloaded, cipher, wrongSel, reg, fs, 2002); CodeOf(err) != CodeBindingMismatch {
		t.Fatalf("wrong selection: %v", err)
	}
	if reloaded.State != StateNeedsReselect || reloaded.BytesCommitted != 131072 {
		t.Fatalf("wrong selection mutated journal: %+v", reloaded)
	}
	// Root re-granted by the user; reselect with the original binding resumes.
	reg.Register(RootGrant{RootID: j.LocalRootID, Kind: "desktop-folder", Handle: []byte("/home/user/work")})
	sel, _ := reloaded.PlainBinding(cipher)
	st, err = ReselectJournal(ctx, reloaded, cipher, sel, reg, fs, 2003)
	if err != nil || st.NeedsReselect || !st.BindingVerified || !st.PrefixVerified || reloaded.State != StateActive {
		t.Fatalf("reselect success failed: %+v %v state=%s", st, err, reloaded.State)
	}
	// Expired/revoked remote grant -> needs_reselect too.
	reg.SetFailure(j.RemoteRootID, ErrRootExpired)
	st, err = RestoreJournal(ctx, reloaded, cipher, reg, fs, 2004)
	if err != nil || !st.NeedsReselect || st.Reason != CodeRootExpired || reloaded.State != StateNeedsReselect {
		t.Fatalf("expired remote root: %+v %v", st, err)
	}
	reg.SetFailure(j.RemoteRootID, nil)
	st, err = RestoreJournal(ctx, reloaded, cipher, reg, fs, 2005)
	if err != nil || st.NeedsReselect || reloaded.State != StateActive {
		t.Fatalf("restore after expiry cleared: %+v %v", st, err)
	}
	_ = payload
}

func TestRestoreSourceAndPrefixValidation(t *testing.T) {
	ctx := context.Background()
	b := testBinding("")
	// Source changed (mtime) → source_changed.
	j, cipher, reg, fs, payload := setupResumeFixture(t)
	fs.mtime[b.LocalRootID+"|"+b.LocalRelPath] = 99999
	if st, err := RestoreJournal(ctx, j, cipher, reg, fs, 3000); CodeOf(err) != CodeSourceChanged || st.SourceUnchanged {
		t.Fatalf("source mtime change: %+v %v", st, err)
	}
	// Source changed (size).
	fs.mtime[b.LocalRootID+"|"+b.LocalRelPath] = 12345
	fs.files[b.LocalRootID+"|"+b.LocalRelPath] = append(payload, 'x')
	if _, err := RestoreJournal(ctx, j, cipher, reg, fs, 3001); CodeOf(err) != CodeSourceChanged {
		t.Fatalf("source size change: %v", err)
	}
	// Prefix mismatch with same size/mtime: wrong file content → prefix_mismatch.
	wrong := append([]byte(nil), payload...)
	wrong[10] ^= 0xff
	fs.put(b.LocalRootID, b.LocalRelPath, wrong, 12345)
	if st, err := RestoreJournal(ctx, j, cipher, reg, fs, 3002); CodeOf(err) != CodePrefixMismatch || st.PrefixVerified {
		t.Fatalf("prefix mismatch: %+v %v", st, err)
	}
	// Reselect with wrong content fails too and stays needs_reselect.
	j.State = StateNeedsReselect
	sel, _ := j.PlainBinding(cipher)
	if _, err := ReselectJournal(ctx, j, cipher, sel, reg, fs, 3003); CodeOf(err) != CodePrefixMismatch {
		t.Fatalf("reselect wrong content: %v", err)
	}
	if j.State != StateNeedsReselect {
		t.Fatalf("failed reselect changed state to %s", j.State)
	}
	// Undecryptable locator -> needs_reselect with locator_unavailable reason.
	j2, cipher2, reg2, fs2, _ := setupResumeFixture(t)
	j2.LocalRelPathEnc = flipChar(j2.LocalRelPathEnc[0]) + j2.LocalRelPathEnc[1:]
	st, err := RestoreJournal(ctx, j2, cipher2, reg2, fs2, 3004)
	if err != nil || !st.NeedsReselect || st.Reason != "locator_unavailable" || j2.State != StateNeedsReselect {
		t.Fatalf("tampered locator: %+v %v", st, err)
	}
	// Tampered ciphertext must not resume even when the selected binding matches.
	st, err = ReselectJournal(ctx, j2, cipher2, PlainBinding{
		PeerID: b.PeerID, Account: b.Account, HostKeyFingerprint: b.HostKeyFingerprint, Direction: DirectionUpload,
		LocalRootID: b.LocalRootID, LocalRelPath: b.LocalRelPath, RemoteRootID: b.RemoteRootID, RemoteRelPath: b.RemoteRelPath,
	}, reg2, fs2, 3005)
	if err != nil || !st.NeedsReselect || j2.State != StateNeedsReselect {
		t.Fatalf("reselect with tampered stored locator: status=%+v err=%v state=%s", st, err, j2.State)
	}
	// Download journal: missing remote root -> needs_reselect, restore after re-grant
	// works even without a verifier.
	bd := b
	bd.Direction = DirectionDownload
	dj, err := NewDownloadJournal(cipher, bd, 500, 500, 77, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	regD := NewMemoryRootRegistry()
	regD.Register(RootGrant{RootID: bd.RemoteRootID, Kind: "host-root"})
	st, err = RestoreJournal(ctx, dj, cipher, regD, nil, 11)
	if err != nil || !st.NeedsReselect || st.Reason != CodeRootMissing || dj.State != StateNeedsReselect {
		t.Fatalf("download missing local root: %+v %v", st, err)
	}
	regD.Register(RootGrant{RootID: bd.LocalRootID, Kind: "saf-tree"})
	st, err = RestoreJournal(ctx, dj, cipher, regD, nil, 12)
	if err != nil || st.NeedsReselect || dj.State != StateActive {
		t.Fatalf("download restore: %+v %v", st, err)
	}
}

func TestJournalStoreAtomicQuarantineAndGC(t *testing.T) {
	dir := t.TempDir()
	store, err := NewJournalStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	cipher := testCipher(t, 0x66)
	b := testBinding("")
	j, err := NewUploadJournal(cipher, b, 100000, 42, testTransferID, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(j); err != nil {
		t.Fatalf("save: %v", err)
	}
	path := filepath.Join(dir, j.JournalID+".json")
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("journal file mode too open: %v", info.Mode().Perm())
		}
	}
	// No temp files remain and the stored file contains no plaintext.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != j.JournalID+".json" {
		t.Fatalf("unexpected store entries: %v", entries)
	}
	stored, _ := os.ReadFile(path)
	for _, secret := range []string{"SUPER_SECRET", "Documents/Reports", "SUPER_SECRET_LOCAL_DIR"} {
		if strings.Contains(string(stored), secret) {
			t.Fatalf("stored journal leaked %q", secret)
		}
	}
	loaded, err := store.Load(j.JournalID)
	if err != nil || loaded.JournalID != j.JournalID || loaded.TransferID != testTransferID {
		t.Fatalf("load: %+v %v", loaded, err)
	}
	// Unknown / invalid ids.
	if _, err := store.Load("../../etc/passwd"); CodeOf(err) != CodeJournalInvalid {
		t.Fatalf("invalid load id: %v", err)
	}
	if _, err := store.Load(strings.Repeat("a", 64)); CodeOf(err) != CodeJournalNotFound {
		t.Fatalf("missing journal: %v", err)
	}

	// A second journal for GC/quarantine tests.
	b2 := b
	b2.RemoteRelPath = "Documents/Reports/second.pdf"
	jOld, err := NewUploadJournal(cipher, b2, 5000, 42, "fedcba9876543210fedcba9876543210", 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(jOld); err != nil {
		t.Fatal(err)
	}
	// Progress helper flush cadence (every flushEvery bytes).
	prog := NewJournalProgress(store, j, 1024)
	p1 := sha256.Sum256([]byte("a"))
	if err := prog.Commit(600, p1, 200); err != nil {
		t.Fatal(err)
	}
	// Not flushed yet: stored copy still has 0 committed bytes.
	disk, _ := store.Load(j.JournalID)
	if disk.BytesCommitted != 0 {
		t.Fatalf("flushed before interval: %d", disk.BytesCommitted)
	}
	if err := prog.Commit(1200, p2hash(), 201); err != nil {
		t.Fatal(err)
	}
	disk, _ = store.Load(j.JournalID)
	if disk.BytesCommitted != 1200 || len(disk.ChunkRanges) != 1 || disk.ChunkRanges[0] != [2]uint64{0, 1200} {
		t.Fatalf("flush at interval failed: %+v", disk)
	}
	if err := prog.Flush(202); err != nil {
		t.Fatal(err)
	}

	// Corrupt record and misnamed record are quarantined, not deleted.
	corruptPath := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	misnamed := strings.Repeat("9", 64) + ".json"
	data, _ := MarshalJournal(jOld)
	if err := os.WriteFile(filepath.Join(dir, misnamed), data, 0o600); err != nil {
		t.Fatal(err)
	}
	jList, quarantined, err := store.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(jList) != 2 {
		t.Fatalf("valid journals = %d, want 2", len(jList))
	}
	if len(quarantined) != 2 {
		t.Fatalf("quarantined = %+v, want 2", quarantined)
	}
	if _, err := os.Stat(corruptPath); !os.IsNotExist(err) {
		t.Fatal("corrupt record left in place")
	}
	for _, q := range quarantined {
		if q.Path == "" || !strings.Contains(q.Path, "quarantine") {
			t.Fatalf("quarantine entry missing path: %+v", q)
		}
		if _, err := os.Stat(q.Path); err != nil {
			t.Fatalf("quarantined file missing: %v", err)
		}
	}
	// GC removes journal older than TTL relative to now; recent one is kept.
	// jOld.updated_at=100, j.updated_at=202. At now=202+3600 the old journal is
	// expired by TTL (1h) while the recent one is still valid (strictly older).
	now := int64(202 + 3600)
	removed, err := store.GC(now, time.Hour)
	if err != nil {
		t.Fatalf("gc: %v", err)
	}
	if len(removed) != 1 || removed[0] != jOld.JournalID {
		t.Fatalf("gc removed = %v", removed)
	}
	if _, err := store.Load(j.JournalID); err != nil {
		t.Fatalf("recent journal removed: %v", err)
	}
	if _, err := store.Load(jOld.JournalID); CodeOf(err) != CodeJournalNotFound {
		t.Fatalf("old journal still present: %v", err)
	}
	// Delete is idempotent for missing ids.
	if err := store.Delete(j.JournalID); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(j.JournalID); err != nil {
		t.Fatal(err)
	}
	if _, err := NewJournalStore(""); CodeOf(err) != CodeJournalIO {
		t.Fatalf("empty store dir accepted: %v", err)
	}
}

func p2hash() [32]byte {
	return sha256.Sum256([]byte("b"))
}

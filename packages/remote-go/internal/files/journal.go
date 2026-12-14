// SPDX-License-Identifier: GPL-3.0-or-later

package files

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"

	"ownmesh/remote-go/internal/trust"
)

// Journal constants (contracts/protocol/transfer-journal.schema.json).
const (
	JournalVersion   = 1
	JournalChunkSize = 65536
	JournalMaxRanges = 65536
	JournalMaxSize   = uint64(trust.MaxSafeInteger)
)

// Journal directions and states.
const (
	DirectionUpload   = "upload"
	DirectionDownload = "download"

	StateActive        = "active"
	StateVerifying     = "verifying"
	StateNeedsReselect = "needs_reselect"
)

var (
	hex64Re             = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostFingerprintRe   = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]+={0,2}$`)
	encFieldRe          = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	journalTransferIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
)

// PlainBinding is the logical transfer binding. It exists only in memory; at
// rest the relative paths are stored as AEAD ciphertexts.
type PlainBinding struct {
	PeerID             string
	Account            string
	HostKeyFingerprint string
	Direction          string
	LocalRootID        string
	LocalRelPath       string
	RemoteRootID       string
	RemoteRelPath      string
}

func (b PlainBinding) bindingMap() map[string]any {
	return map[string]any{
		"peer_id":              b.PeerID,
		"account":              b.Account,
		"host_key_fingerprint": b.HostKeyFingerprint,
		"direction":            b.Direction,
		"local_root_id":        b.LocalRootID,
		"local_rel_path":       b.LocalRelPath,
		"remote_root_id":       b.RemoteRootID,
		"remote_rel_path":      b.RemoteRelPath,
	}
}

// Validate checks binding fields and paths.
func (b PlainBinding) Validate() error {
	if b.PeerID == "" || len(b.PeerID) > 128 || hasControl(b.PeerID) {
		return fail(CodeJournalInvalid, "invalid peer_id")
	}
	if b.Account == "" || len(b.Account) > 256 || hasControl(b.Account) {
		return fail(CodeJournalInvalid, "invalid account")
	}
	if len(b.HostKeyFingerprint) > 128 || !hostFingerprintRe.MatchString(b.HostKeyFingerprint) {
		return fail(CodeJournalInvalid, "invalid host_key_fingerprint")
	}
	if b.Direction != DirectionUpload && b.Direction != DirectionDownload {
		return fail(CodeJournalInvalid, "invalid direction")
	}
	for _, rid := range []string{b.LocalRootID, b.RemoteRootID} {
		if rid == "" || len(rid) > 128 || hasControl(rid) {
			return fail(CodeJournalInvalid, "invalid root id")
		}
	}
	if err := ValidateRelativePath(b.LocalRelPath); err != nil {
		return err
	}
	if err := ValidateRelativePath(b.RemoteRelPath); err != nil {
		return err
	}
	return nil
}

// CanonicalBinding returns the canonical JSON of the logical binding.
func CanonicalBinding(b PlainBinding) ([]byte, error) {
	return trust.EncodeCanonical(b.bindingMap())
}

// BindingHash returns SHA-256(canonical binding) as 64 lowercase hex chars.
func BindingHash(b PlainBinding) (string, error) {
	canon, err := CanonicalBinding(b)
	if err != nil {
		return "", fail(CodeJournalInvalid, "binding is not canonicalizable")
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// Journal is the resume journal record. It never contains plaintext paths,
// host temp names, addresses, credentials or display names.
type Journal struct {
	V                  int
	JournalID          string
	BindingHash        string
	PeerID             string
	Account            string
	HostKeyFingerprint string
	Direction          string
	LocalRootID        string
	LocalRelPathEnc    string
	RemoteRootID       string
	RemoteRelPathEnc   string
	TransferID         string
	LocalTempName      string
	ChunkSize          int
	TotalSize          uint64
	SourceMtimeNS      int64
	SourceSize         uint64
	BytesCommitted     uint64
	ChunkRanges        [][2]uint64
	PrefixSHA256       string
	State              string
	UpdatedAt          int64
}

// NewUploadJournal creates an active upload journal bound to the opaque host
// transfer_id. Host temp names are never part of the journal.
func NewUploadJournal(cipher *LocatorCipher, b PlainBinding, size uint64, sourceMtimeNS int64, transferID string, now int64) (*Journal, error) {
	if b.Direction != DirectionUpload {
		return nil, fail(CodeJournalInvalid, "upload journal requires direction=upload")
	}
	if !journalTransferIDRe.MatchString(transferID) {
		return nil, fail(CodeJournalInvalid, "upload journal requires a valid opaque transfer_id")
	}
	return newJournal(cipher, b, size, size, sourceMtimeNS, transferID, "", now)
}

// NewDownloadJournal creates an active download journal with a client-local
// temp basename (generated when empty). Downloads have no transfer_id.
func NewDownloadJournal(cipher *LocatorCipher, b PlainBinding, totalSize, sourceSize uint64, sourceMtimeNS int64, localTempName string, now int64) (*Journal, error) {
	if b.Direction != DirectionDownload {
		return nil, fail(CodeJournalInvalid, "download journal requires direction=download")
	}
	if localTempName == "" {
		n, err := NewLocalTempName()
		if err != nil {
			return nil, err
		}
		localTempName = n
	}
	if err := ValidateLocalTempName(localTempName); err != nil {
		return nil, err
	}
	if sourceSize > totalSize {
		return nil, fail(CodeJournalInvalid, "source_size exceeds total_size")
	}
	return newJournal(cipher, b, totalSize, sourceSize, sourceMtimeNS, "", localTempName, now)
}

func newJournal(cipher *LocatorCipher, b PlainBinding, totalSize, sourceSize uint64, sourceMtimeNS int64, transferID, localTempName string, now int64) (*Journal, error) {
	if cipher == nil {
		return nil, fail(CodeCryptoUnavailable, "locator cipher is required")
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	if totalSize > JournalMaxSize || sourceSize > JournalMaxSize {
		return nil, fail(CodeJournalInvalid, "size exceeds 2^53-1")
	}
	if sourceMtimeNS < 0 || now < 0 {
		return nil, fail(CodeJournalInvalid, "timestamps must be non-negative")
	}
	id, err := BindingHash(b)
	if err != nil {
		return nil, err
	}
	localEnc, err := cipher.Seal(id, b.LocalRootID, FieldLocalRelPath, []byte(b.LocalRelPath))
	if err != nil {
		return nil, err
	}
	remoteEnc, err := cipher.Seal(id, b.RemoteRootID, FieldRemoteRelPath, []byte(b.RemoteRelPath))
	if err != nil {
		return nil, err
	}
	empty := sha256.Sum256(nil)
	j := &Journal{
		V: JournalVersion, JournalID: id, BindingHash: id,
		PeerID: b.PeerID, Account: b.Account, HostKeyFingerprint: b.HostKeyFingerprint, Direction: b.Direction,
		LocalRootID: b.LocalRootID, LocalRelPathEnc: localEnc,
		RemoteRootID: b.RemoteRootID, RemoteRelPathEnc: remoteEnc,
		TransferID: transferID, LocalTempName: localTempName,
		ChunkSize: JournalChunkSize, TotalSize: totalSize, SourceMtimeNS: sourceMtimeNS, SourceSize: sourceSize,
		BytesCommitted: 0, ChunkRanges: [][2]uint64{},
		PrefixSHA256: hex.EncodeToString(empty[:]), State: StateActive, UpdatedAt: now,
	}
	if err := ValidateJournal(j); err != nil {
		return nil, err
	}
	return j, nil
}

// ValidateChunkRanges enforces contiguous committed/verified ranges [start,end)
// starting at 0 and ending at bytesCommitted.
func ValidateChunkRanges(ranges [][2]uint64, bytesCommitted uint64) error {
	if len(ranges) > JournalMaxRanges {
		return fail(CodeJournalInvalid, "too many chunk_ranges")
	}
	if len(ranges) == 0 {
		if bytesCommitted != 0 {
			return fail(CodeJournalInvalid, "chunk_ranges missing for committed bytes")
		}
		return nil
	}
	var expect uint64
	for i, r := range ranges {
		if r[0] != expect || r[1] <= r[0] || r[1] > bytesCommitted {
			return fail(CodeJournalInvalid, "chunk_ranges must be contiguous committed/verified [start,end) ranges")
		}
		expect = r[1]
		_ = i
	}
	if expect != bytesCommitted {
		return fail(CodeJournalInvalid, "chunk_ranges do not cover bytes_committed")
	}
	return nil
}

// ValidateJournal checks the complete journal invariants.
func ValidateJournal(j *Journal) error {
	if j == nil {
		return fail(CodeJournalInvalid, "nil journal")
	}
	if j.V != JournalVersion {
		return fail(CodeJournalInvalid, "unsupported journal version")
	}
	if !hex64Re.MatchString(j.JournalID) || j.JournalID != j.BindingHash {
		return fail(CodeJournalInvalid, "journal_id must equal binding_hash (64 lowercase hex)")
	}
	if j.PeerID == "" || len(j.PeerID) > 128 || j.Account == "" || len(j.Account) > 256 {
		return fail(CodeJournalInvalid, "invalid peer_id/account")
	}
	if len(j.HostKeyFingerprint) > 128 || !hostFingerprintRe.MatchString(j.HostKeyFingerprint) {
		return fail(CodeJournalInvalid, "invalid host_key_fingerprint")
	}
	if j.Direction != DirectionUpload && j.Direction != DirectionDownload {
		return fail(CodeJournalInvalid, "invalid direction")
	}
	for _, rid := range []string{j.LocalRootID, j.RemoteRootID} {
		if rid == "" || len(rid) > 128 || hasControl(rid) {
			return fail(CodeJournalInvalid, "invalid root id")
		}
	}
	for _, enc := range []string{j.LocalRelPathEnc, j.RemoteRelPathEnc} {
		if len(enc) < 40 || len(enc) > 4096 || !encFieldRe.MatchString(enc) {
			return fail(CodeJournalInvalid, "encrypted locator has invalid encoding")
		}
		if raw, err := trust.DecodeBase64URL(enc, -1); err != nil || len(raw) < LocatorNonceBytes+16 {
			return fail(CodeJournalInvalid, "encrypted locator is not canonical base64url ciphertext")
		}
	}
	switch j.Direction {
	case DirectionUpload:
		if !journalTransferIDRe.MatchString(j.TransferID) {
			return fail(CodeJournalInvalid, "upload journal requires opaque transfer_id")
		}
		if j.LocalTempName != "" {
			return fail(CodeJournalInvalid, "upload journal must not carry local_temp_name")
		}
	case DirectionDownload:
		if j.TransferID != "" {
			return fail(CodeJournalInvalid, "download journal must not carry transfer_id")
		}
		if j.LocalTempName != "" {
			if err := ValidateLocalTempName(j.LocalTempName); err != nil {
				return err
			}
		}
	}
	if j.ChunkSize != JournalChunkSize {
		return fail(CodeJournalInvalid, "chunk_size must be 65536")
	}
	if j.TotalSize > JournalMaxSize || j.SourceSize > JournalMaxSize || j.BytesCommitted > JournalMaxSize {
		return fail(CodeJournalInvalid, "size exceeds 2^53-1")
	}
	if j.SourceMtimeNS < 0 || j.UpdatedAt < 0 {
		return fail(CodeJournalInvalid, "timestamps must be non-negative")
	}
	if j.BytesCommitted > j.TotalSize {
		return fail(CodeJournalInvalid, "bytes_committed exceeds total_size")
	}
	if !hex64Re.MatchString(j.PrefixSHA256) {
		return fail(CodeJournalInvalid, "prefix_sha256 must be 64 lowercase hex")
	}
	if err := ValidateChunkRanges(j.ChunkRanges, j.BytesCommitted); err != nil {
		return err
	}
	switch j.State {
	case StateActive, StateVerifying, StateNeedsReselect:
	default:
		return fail(CodeJournalInvalid, "invalid state")
	}
	return nil
}

func (j *Journal) toMap() map[string]any {
	ranges := make([]any, len(j.ChunkRanges))
	for i, r := range j.ChunkRanges {
		ranges[i] = []any{r[0], r[1]}
	}
	m := map[string]any{
		"v":                    int64(j.V),
		"journal_id":           j.JournalID,
		"binding_hash":         j.BindingHash,
		"peer_id":              j.PeerID,
		"account":              j.Account,
		"host_key_fingerprint": j.HostKeyFingerprint,
		"direction":            j.Direction,
		"local_root_id":        j.LocalRootID,
		"local_rel_path_enc":   j.LocalRelPathEnc,
		"remote_root_id":       j.RemoteRootID,
		"remote_rel_path_enc":  j.RemoteRelPathEnc,
		"chunk_size":           int64(j.ChunkSize),
		"total_size":           j.TotalSize,
		"source_mtime_ns":      j.SourceMtimeNS,
		"source_size":          j.SourceSize,
		"bytes_committed":      j.BytesCommitted,
		"chunk_ranges":         ranges,
		"prefix_sha256":        j.PrefixSHA256,
		"state":                j.State,
		"updated_at":           j.UpdatedAt,
	}
	if j.TransferID != "" {
		m["transfer_id"] = j.TransferID
	}
	if j.LocalTempName != "" {
		m["local_temp_name"] = j.LocalTempName
	}
	return m
}

// MarshalJournal validates and serializes the journal with canonical JSON
// (sorted keys, integer-only numbers, no HTML escaping).
func MarshalJournal(j *Journal) ([]byte, error) {
	if err := ValidateJournal(j); err != nil {
		return nil, err
	}
	out, err := trust.EncodeCanonicalInt64(j.toMap())
	if err != nil {
		return nil, fail(CodeJournalInvalid, "journal is not canonicalizable")
	}
	return out, nil
}

var journalAllowedFields = []string{
	"v", "journal_id", "binding_hash", "peer_id", "account", "host_key_fingerprint", "direction",
	"local_root_id", "local_rel_path_enc", "remote_root_id", "remote_rel_path_enc", "transfer_id",
	"local_temp_name", "chunk_size", "total_size", "source_mtime_ns", "source_size", "bytes_committed",
	"chunk_ranges", "prefix_sha256", "state", "updated_at",
}

var journalRequiredFields = []string{
	"v", "journal_id", "binding_hash", "peer_id", "account", "host_key_fingerprint", "direction",
	"local_root_id", "local_rel_path_enc", "remote_root_id", "remote_rel_path_enc", "chunk_size",
	"total_size", "source_mtime_ns", "source_size", "bytes_committed", "chunk_ranges", "prefix_sha256",
	"state", "updated_at",
}

func jStr(m map[string]any, key string) (string, error) {
	s, ok := m[key].(string)
	if !ok {
		return "", fail(CodeJournalInvalid, "field "+key+" must be a string")
	}
	return s, nil
}

func jInt(m map[string]any, key string) (int64, error) {
	n, ok := m[key].(int64)
	if !ok {
		return 0, fail(CodeJournalInvalid, "field "+key+" must be an integer")
	}
	return n, nil
}

func jUint(m map[string]any, key string, max uint64) (uint64, error) {
	n, err := jInt(m, key)
	if err != nil {
		return 0, err
	}
	if n < 0 || uint64(n) > max {
		return 0, fail(CodeJournalInvalid, "field "+key+" out of range")
	}
	return uint64(n), nil
}

// UnmarshalJournal parses a journal strictly: unknown fields, duplicate keys,
// floats, plaintext path fields, host temp names and invalid ranges are
// rejected.
func UnmarshalJournal(data []byte) (*Journal, error) {
	val, err := trust.ParseJSONInt64(data)
	if err != nil {
		return nil, fail(CodeJournalInvalid, "journal is not strict JSON: "+err.Error())
	}
	m, ok := val.(map[string]any)
	if !ok {
		return nil, fail(CodeJournalInvalid, "journal must be a JSON object")
	}
	allowed := make(map[string]struct{}, len(journalAllowedFields))
	for _, f := range journalAllowedFields {
		allowed[f] = struct{}{}
	}
	for k := range m {
		if _, ok := allowed[k]; !ok {
			return nil, fail(CodeJournalInvalid, "unknown journal field "+k)
		}
	}
	for _, f := range journalRequiredFields {
		if _, ok := m[f]; !ok {
			return nil, fail(CodeJournalInvalid, "missing journal field "+f)
		}
	}
	j := &Journal{}
	v, err := jInt(m, "v")
	if err != nil {
		return nil, err
	}
	j.V = int(v)
	var e error
	if j.JournalID, e = jStr(m, "journal_id"); e != nil {
		return nil, e
	}
	if j.BindingHash, e = jStr(m, "binding_hash"); e != nil {
		return nil, e
	}
	if j.PeerID, e = jStr(m, "peer_id"); e != nil {
		return nil, e
	}
	if j.Account, e = jStr(m, "account"); e != nil {
		return nil, e
	}
	if j.HostKeyFingerprint, e = jStr(m, "host_key_fingerprint"); e != nil {
		return nil, e
	}
	if j.Direction, e = jStr(m, "direction"); e != nil {
		return nil, e
	}
	if j.LocalRootID, e = jStr(m, "local_root_id"); e != nil {
		return nil, e
	}
	if j.LocalRelPathEnc, e = jStr(m, "local_rel_path_enc"); e != nil {
		return nil, e
	}
	if j.RemoteRootID, e = jStr(m, "remote_root_id"); e != nil {
		return nil, e
	}
	if j.RemoteRelPathEnc, e = jStr(m, "remote_rel_path_enc"); e != nil {
		return nil, e
	}
	if tv, ok := m["transfer_id"]; ok {
		s, ok := tv.(string)
		if !ok {
			return nil, fail(CodeJournalInvalid, "transfer_id must be a string")
		}
		j.TransferID = s
	}
	if lv, ok := m["local_temp_name"]; ok {
		s, ok := lv.(string)
		if !ok {
			return nil, fail(CodeJournalInvalid, "local_temp_name must be a string")
		}
		j.LocalTempName = s
	}
	cs, err := jInt(m, "chunk_size")
	if err != nil {
		return nil, err
	}
	if cs != JournalChunkSize {
		return nil, fail(CodeJournalInvalid, "chunk_size must be 65536")
	}
	j.ChunkSize = int(cs)
	if j.TotalSize, e = jUint(m, "total_size", JournalMaxSize); e != nil {
		return nil, e
	}
	if j.SourceMtimeNS, e = jInt(m, "source_mtime_ns"); e != nil {
		return nil, e
	}
	if j.SourceSize, e = jUint(m, "source_size", JournalMaxSize); e != nil {
		return nil, e
	}
	if j.BytesCommitted, e = jUint(m, "bytes_committed", JournalMaxSize); e != nil {
		return nil, e
	}
	rr, ok := m["chunk_ranges"].([]any)
	if !ok {
		return nil, fail(CodeJournalInvalid, "chunk_ranges must be an array")
	}
	if len(rr) > JournalMaxRanges {
		return nil, fail(CodeJournalInvalid, "too many chunk_ranges")
	}
	ranges := make([][2]uint64, 0, len(rr))
	for _, item := range rr {
		pair, ok := item.([]any)
		if !ok || len(pair) != 2 {
			return nil, fail(CodeJournalInvalid, "chunk_ranges entries must be [start,end]")
		}
		s, ok1 := pair[0].(int64)
		en, ok2 := pair[1].(int64)
		if !ok1 || !ok2 || s < 0 || en < 0 || uint64(s) > JournalMaxSize || uint64(en) > JournalMaxSize {
			return nil, fail(CodeJournalInvalid, "chunk_ranges bounds must be non-negative integers")
		}
		ranges = append(ranges, [2]uint64{uint64(s), uint64(en)})
	}
	j.ChunkRanges = ranges
	if j.PrefixSHA256, e = jStr(m, "prefix_sha256"); e != nil {
		return nil, e
	}
	if j.State, e = jStr(m, "state"); e != nil {
		return nil, e
	}
	if j.UpdatedAt, e = jInt(m, "updated_at"); e != nil {
		return nil, e
	}
	if err := ValidateJournal(j); err != nil {
		return nil, err
	}
	return j, nil
}

// DecryptPaths decrypts both relative paths using the AAD-bound locator
// ciphertexts.
func (j *Journal) DecryptPaths(cipher *LocatorCipher) (localRel, remoteRel string, err error) {
	if cipher == nil {
		return "", "", fail(CodeCryptoUnavailable, "locator cipher is required")
	}
	lp, lerr := cipher.Open(j.JournalID, j.LocalRootID, FieldLocalRelPath, j.LocalRelPathEnc)
	if lerr != nil {
		return "", "", lerr
	}
	rp, rerr := cipher.Open(j.JournalID, j.RemoteRootID, FieldRemoteRelPath, j.RemoteRelPathEnc)
	if rerr != nil {
		return "", "", rerr
	}
	return string(lp), string(rp), nil
}

// PlainBinding decrypts the stored paths and reconstructs the logical binding.
func (j *Journal) PlainBinding(cipher *LocatorCipher) (PlainBinding, error) {
	localRel, remoteRel, err := j.DecryptPaths(cipher)
	if err != nil {
		return PlainBinding{}, err
	}
	return PlainBinding{
		PeerID: j.PeerID, Account: j.Account, HostKeyFingerprint: j.HostKeyFingerprint, Direction: j.Direction,
		LocalRootID: j.LocalRootID, LocalRelPath: localRel,
		RemoteRootID: j.RemoteRootID, RemoteRelPath: remoteRel,
	}, nil
}

// VerifyBinding recomputes the binding hash from field values and decrypted
// paths and requires it to equal journal_id/binding_hash.
func (j *Journal) VerifyBinding(cipher *LocatorCipher) (PlainBinding, error) {
	b, err := j.PlainBinding(cipher)
	if err != nil {
		return b, err
	}
	h, herr := BindingHash(b)
	if herr != nil || h != j.JournalID || h != j.BindingHash {
		return b, fail(CodeBindingMismatch, "recomputed binding hash does not match journal_id")
	}
	return b, nil
}

// AppendCommitted extends the committed range to end (monotonic) and updates
// the verified prefix evidence.
func (j *Journal) AppendCommitted(end uint64, prefixSHA256 [32]byte, now int64) error {
	if j.State != StateActive && j.State != StateVerifying {
		return fail(CodeInvalidState, "cannot append progress in state "+j.State)
	}
	if end <= j.BytesCommitted {
		return fail(CodeJournalInvalid, "committed end must increase")
	}
	if end > j.TotalSize || end > JournalMaxSize {
		return fail(CodeJournalInvalid, "committed end exceeds total size")
	}
	if len(j.ChunkRanges) > 0 && j.ChunkRanges[len(j.ChunkRanges)-1][1] == j.BytesCommitted {
		j.ChunkRanges[len(j.ChunkRanges)-1][1] = end
	} else {
		if len(j.ChunkRanges) >= JournalMaxRanges {
			return fail(CodeJournalInvalid, "too many chunk_ranges")
		}
		j.ChunkRanges = append(j.ChunkRanges, [2]uint64{j.BytesCommitted, end})
	}
	j.BytesCommitted = end
	j.PrefixSHA256 = hex.EncodeToString(prefixSHA256[:])
	j.UpdatedAt = now
	return nil
}

// SetState transitions the journal state and updates updated_at.
func (j *Journal) SetState(state string, now int64) error {
	switch state {
	case StateActive, StateVerifying, StateNeedsReselect:
	default:
		return fail(CodeJournalInvalid, "invalid journal state")
	}
	if j.State == StateNeedsReselect && state == StateVerifying {
		return fail(CodeInvalidState, "needs_reselect must be re-selected before verifying")
	}
	j.State = state
	j.UpdatedAt = now
	return nil
}

package transfer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"regexp"
	"time"

	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/pathsafe"
)

const (
	StateClosed = "closed"

	defaultDownloadIdleTTL = 15 * time.Minute
	maxClosedDownloads     = 256
)

var sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

type downloadSession struct {
	id         string
	principal  string
	device     string
	rootHash   string
	relPath    string
	file       *os.File
	initialFI  os.FileInfo
	size       int64
	mtimeNS    int64
	expiresAt  time.Time
	hasher     hash.Hash
	hashOffset int64
	hashValid  bool
}

type closedDownload struct {
	principal string
	device    string
	rootHash  string
	state     string
}

// DownloadBeginParams are the wire parameters for download_begin.
type DownloadBeginParams struct {
	Path            string
	ChunkSize       int
	RootHash        *string
	ExpectedSize    *int64
	ExpectedMtimeNS *int64
	ComputeSHA256   bool
	ExpectedSHA256  *string
}

// DownloadReadParams are the wire parameters for download_read.
type DownloadReadParams struct {
	TransferID string
	Offset     int64
	Length     int64
}

// DownloadCloseParams are the wire parameters for download_close.
type DownloadCloseParams struct {
	TransferID string
}

func (m *Manager) recordClosedDownloadLocked(d *downloadSession, state string) {
	if _, exists := m.closedDownloads[d.id]; !exists {
		if len(m.closedOrder) >= maxClosedDownloads {
			oldest := m.closedOrder[0]
			m.closedOrder = m.closedOrder[1:]
			delete(m.closedDownloads, oldest)
		}
		m.closedOrder = append(m.closedOrder, d.id)
	}
	m.closedDownloads[d.id] = closedDownload{
		principal: d.principal,
		device:    d.device,
		rootHash:  d.rootHash,
		state:     state,
	}
}

func (m *Manager) closeDownloadLocked(d *downloadSession, state, event, code string) {
	if d.file != nil {
		_ = d.file.Close()
		d.file = nil
	}
	delete(m.downloads, d.id)
	m.recordClosedDownloadLocked(d, state)
	if event != "" {
		m.audit.Log(audit.Event{Event: event, Code: code, Principal: d.principal, Detail: d.id})
	}
}

func (m *Manager) downloadExpired(d *downloadSession) bool {
	return !m.now().Before(d.expiresAt)
}

func (m *Manager) sweepExpiredDownloadsLocked() int {
	n := 0
	for _, d := range m.downloads {
		if m.downloadExpired(d) {
			m.closeDownloadLocked(d, StateExpired, "transfer_download_expired", "expired")
			n++
		}
	}
	return n
}

func (m *Manager) verifyDownloadSourceLocked(d *downloadSession) *ProtoError {
	curLFI, lerr := m.root.Lstat(d.relPath, false)
	if lerr != nil {
		m.closeDownloadLocked(d, StateAborted, "transfer_download_error", "source_changed")
		if isPathCode(lerr, "symlink_rejected") {
			return perr("symlink_rejected", "download source became a symlink/reparse point")
		}
		return perr("source_changed", "download source is no longer available")
	}
	if !curLFI.Mode().IsRegular() || !os.SameFile(d.initialFI, curLFI) {
		m.closeDownloadLocked(d, StateAborted, "transfer_download_error", "source_changed")
		return perr("source_changed", "download source was replaced")
	}
	fdFI, serr := d.file.Stat()
	if serr != nil || !fdFI.Mode().IsRegular() ||
		fdFI.Size() != d.size || fdFI.ModTime().UnixNano() != d.mtimeNS ||
		curLFI.Size() != d.size || curLFI.ModTime().UnixNano() != d.mtimeNS {
		m.closeDownloadLocked(d, StateAborted, "transfer_download_error", "source_changed")
		return perr("source_changed", "download source changed during transfer")
	}
	return nil
}

func (m *Manager) verifyOpenedIdentity(rel string, f *os.File, initial os.FileInfo) *ProtoError {
	curLFI, lerr := m.root.Lstat(rel, false)
	if lerr != nil {
		if isPathCode(lerr, "symlink_rejected") {
			return perr("symlink_rejected", "download source became a symlink/reparse point")
		}
		return perr("source_changed", "download source is no longer available")
	}
	if !curLFI.Mode().IsRegular() || !os.SameFile(initial, curLFI) {
		return perr("source_changed", "download source was replaced")
	}
	fdFI, serr := f.Stat()
	if serr != nil || !fdFI.Mode().IsRegular() ||
		fdFI.Size() != initial.Size() || fdFI.ModTime().UnixNano() != initial.ModTime().UnixNano() ||
		curLFI.Size() != initial.Size() || curLFI.ModTime().UnixNano() != initial.ModTime().UnixNano() {
		return perr("source_changed", "download source changed during open")
	}
	return nil
}

func (m *Manager) lookupActiveDownloadLocked(c Caller, id string) (*downloadSession, *ProtoError) {
	if !transferIDRe.MatchString(id) {
		return nil, perr("transfer_not_found", "transfer not found")
	}
	if d := m.downloads[id]; d != nil {
		if d.principal != c.Principal {
			return nil, perr("transfer_not_found", "transfer not found")
		}
		if d.device != c.Device || d.rootHash != m.root.Hash() {
			m.audit.Log(audit.Event{Event: "transfer_download_error", Code: "unauthorized_binding", Principal: d.principal, Detail: d.id})
			return nil, perr("unauthorized_binding", "download binding does not match this principal/device/root")
		}
		if m.downloadExpired(d) {
			m.closeDownloadLocked(d, StateExpired, "transfer_download_expired", "expired")
			return nil, perr("invalid_state", "download is expired")
		}
		return d, nil
	}
	if closed, ok := m.closedDownloads[id]; ok && closed.principal == c.Principal {
		if closed.device != c.Device || closed.rootHash != m.root.Hash() {
			return nil, perr("unauthorized_binding", "download binding does not match this principal/device/root")
		}
		return nil, perr("invalid_state", "download is %s", closed.state)
	}
	return nil, perr("transfer_not_found", "transfer not found")
}

// DownloadBegin validates the principal binding, root hash, and confined
// relative path, opens the target regular file read-only, optionally verifies
// size/mtime/SHA-256 preconditions, and allocates an opaque download id scoped
// strictly to the caller's principal.
func (m *Manager) DownloadBegin(c Caller, p DownloadBeginParams) (map[string]any, *ProtoError) {
	if p.ChunkSize != ChunkSize {
		return nil, perr("chunk_size_unsupported", "chunk_size must be %d", ChunkSize)
	}
	if p.RootHash != nil {
		if *p.RootHash == "" {
			return nil, perr("invalid_params", "root_hash must be non-empty when provided")
		}
		if *p.RootHash != m.root.Hash() {
			m.audit.Log(audit.Event{Event: "transfer_download_error", Code: "unauthorized_binding", Principal: c.Principal})
			return nil, perr("unauthorized_binding", "root_hash does not match this managed root")
		}
	}
	if p.ExpectedSize != nil && *p.ExpectedSize < 0 {
		return nil, perr("invalid_params", "expected_size must be >= 0")
	}
	if p.ExpectedSHA256 != nil && !sha256HexRe.MatchString(*p.ExpectedSHA256) {
		return nil, perr("invalid_params", "expected_sha256 must be 64 lowercase hex characters")
	}
	rel, err := pathsafe.ValidateRel(p.Path, false)
	if err != nil {
		return nil, protoFromPathErr(err)
	}

	m.mu.Lock()
	m.sweepExpiredDownloadsLocked()
	active := 0
	for _, d := range m.downloads {
		if d.principal == c.Principal {
			active++
		}
	}
	limit := m.maxActiveDownloads
	m.mu.Unlock()
	if active >= limit {
		return nil, perr("invalid_state", "too many active downloads for this principal")
	}

	f, fi, oerr := m.root.OpenRead(rel)
	if oerr != nil {
		return nil, protoFromPathErr(oerr)
	}
	size := fi.Size()
	mtimeNS := fi.ModTime().UnixNano()
	if m.maxBytes > 0 && size > m.maxBytes {
		_ = f.Close()
		return nil, perr("size_exceeded", "file exceeds maximum transfer size")
	}
	if p.ExpectedSize != nil && size != *p.ExpectedSize {
		_ = f.Close()
		return nil, perr("source_changed", "file size does not match expected_size")
	}
	if p.ExpectedMtimeNS != nil && mtimeNS != *p.ExpectedMtimeNS {
		_ = f.Close()
		return nil, perr("source_changed", "file mtime_ns does not match expected_mtime_ns")
	}

	var digest string
	if p.ComputeSHA256 || p.ExpectedSHA256 != nil {
		h := sha256.New()
		n, rerr := io.Copy(h, io.NewSectionReader(f, 0, size))
		if rerr != nil || n != size {
			_ = f.Close()
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				return nil, perr("io_error", "read source for sha256 failed")
			}
			return nil, perr("source_changed", "download source changed during sha256 check")
		}
		if pe := m.verifyOpenedIdentity(rel, f, fi); pe != nil {
			_ = f.Close()
			return nil, pe
		}
		digest = hex.EncodeToString(h.Sum(nil))
		if p.ExpectedSHA256 != nil && digest != *p.ExpectedSHA256 {
			_ = f.Close()
			return nil, perr("digest_mismatch", "source sha256 does not match expected_sha256")
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepExpiredDownloadsLocked()
	active = 0
	for _, d := range m.downloads {
		if d.principal == c.Principal {
			active++
		}
	}
	if active >= m.maxActiveDownloads {
		_ = f.Close()
		return nil, perr("invalid_state", "too many active downloads for this principal")
	}
	var id string
	var gerr error
	for attempts := 0; attempts < 4; attempts++ {
		if id, gerr = randomHex(m.rand, 16); gerr != nil {
			_ = f.Close()
			return nil, perr("io_error", "random source failed")
		}
		if m.records[id] == nil && m.downloads[id] == nil {
			if _, used := m.closedDownloads[id]; !used {
				break
			}
		}
		id = ""
	}
	if id == "" {
		_ = f.Close()
		return nil, perr("io_error", "could not allocate transfer id")
	}

	d := &downloadSession{
		id:        id,
		principal: c.Principal,
		device:    c.Device,
		rootHash:  m.root.Hash(),
		relPath:   rel,
		file:      f,
		initialFI: fi,
		size:      size,
		mtimeNS:   mtimeNS,
		expiresAt: m.now().Add(m.downloadIdleTTL),
		hasher:    sha256.New(),
		hashValid: true,
	}
	m.downloads[id] = d
	m.audit.Log(audit.Event{Event: "transfer_download_begin", Code: "ok", Principal: c.Principal, Detail: id, Bytes: size})

	res := map[string]any{
		"transfer_id":      id,
		"size":             size,
		"chunk_size":       ChunkSize,
		"mtime_ns":         mtimeNS,
		"root_hash":        m.root.Hash(),
		"offset_supported": true,
	}
	if digest != "" {
		res["sha256"] = digest
	}
	return res, nil
}

// DownloadRead reads one bounded chunk at an explicit byte offset, verifying
// principal binding, active expiry, and unchanged source file identity/size/mtime
// before and after reading. When the session streams sequentially from offset 0
// through EOF, the result includes the full-file sha256 digest.
func (m *Manager) DownloadRead(c Caller, p DownloadReadParams) (map[string]any, []byte, *ProtoError) {
	if p.Offset < 0 || p.Length < 1 || p.Length > MaxDataPayload {
		return nil, nil, perr("invalid_params", "offset/length out of range")
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	d, pe := m.lookupActiveDownloadLocked(c, p.TransferID)
	if pe != nil {
		return nil, nil, pe
	}
	if pe := m.verifyDownloadSourceLocked(d); pe != nil {
		return nil, nil, pe
	}
	if p.Offset > d.size {
		return nil, nil, perr("offset_mismatch", "offset %d exceeds download size %d", p.Offset, d.size)
	}

	want := d.size - p.Offset
	if want > p.Length {
		want = p.Length
	}
	buf := make([]byte, want)
	if want > 0 {
		n, rerr := d.file.ReadAt(buf, p.Offset)
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			m.closeDownloadLocked(d, StateAborted, "transfer_download_error", "io_error")
			return nil, nil, perr("io_error", "read download failed")
		}
		if int64(n) != want {
			m.closeDownloadLocked(d, StateAborted, "transfer_download_error", "source_changed")
			return nil, nil, perr("source_changed", "download source truncated during transfer")
		}
		if pe := m.verifyDownloadSourceLocked(d); pe != nil {
			return nil, nil, pe
		}
	}

	d.expiresAt = m.now().Add(m.downloadIdleTTL)
	if p.Offset == 0 {
		d.hasher.Reset()
		d.hashOffset = 0
		d.hashValid = true
	}
	if d.hashValid && p.Offset == d.hashOffset {
		if want > 0 {
			_, _ = d.hasher.Write(buf)
		}
		d.hashOffset += want
	} else if p.Offset != d.hashOffset {
		d.hashValid = false
	}

	nextOffset := p.Offset + want
	eof := nextOffset == d.size
	res := map[string]any{
		"transfer_id": d.id,
		"offset":      p.Offset,
		"next_offset": nextOffset,
		"length":      want,
		"eof":         eof,
	}
	if eof && d.hashValid && d.hashOffset == d.size {
		res["sha256"] = hex.EncodeToString(d.hasher.Sum(nil))
	}
	return res, buf, nil
}

// DownloadClose closes the file handle and releases the download slot
// immediately. It is idempotent for the owning principal on already-closed or
// expired downloads, and returns transfer_not_found for unknown or
// cross-principal transfer ids.
func (m *Manager) DownloadClose(c Caller, p DownloadCloseParams) (map[string]any, *ProtoError) {
	if !transferIDRe.MatchString(p.TransferID) {
		return nil, perr("transfer_not_found", "transfer not found")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepExpiredDownloadsLocked()

	if d := m.downloads[p.TransferID]; d != nil {
		if d.principal != c.Principal {
			return nil, perr("transfer_not_found", "transfer not found")
		}
		if d.device != c.Device || d.rootHash != m.root.Hash() {
			return nil, perr("unauthorized_binding", "download binding does not match this principal/device/root")
		}
		m.closeDownloadLocked(d, StateClosed, "transfer_download_close", "ok")
		return map[string]any{"transfer_id": p.TransferID, "state": StateClosed}, nil
	}
	if closed, ok := m.closedDownloads[p.TransferID]; ok && closed.principal == c.Principal {
		if closed.device != c.Device || closed.rootHash != m.root.Hash() {
			return nil, perr("unauthorized_binding", "download binding does not match this principal/device/root")
		}
		return map[string]any{"transfer_id": p.TransferID, "state": StateClosed}, nil
	}
	return nil, perr("transfer_not_found", "transfer not found")
}

// closeDownloadIfOwner releases an open download owned by c when a channel
// disconnects or is revoked.
func (m *Manager) closeDownloadIfOwner(c Caller, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.downloads[id]
	if d == nil || d.principal != c.Principal || d.device != c.Device {
		return
	}
	m.closeDownloadLocked(d, StateClosed, "transfer_download_close", "channel_closed")
}

// ActiveDownloads returns the number of open download slots held by principal
// (or all principals when principal is empty). Expired downloads are swept
// first.
func (m *Manager) ActiveDownloads(principal string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweepExpiredDownloadsLocked()
	if principal == "" {
		return len(m.downloads)
	}
	n := 0
	for _, d := range m.downloads {
		if d.principal == principal {
			n++
		}
	}
	return n
}

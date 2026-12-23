package transfer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/canonjson"
	"ownmesh/services/host-agent/internal/pathsafe"
	"ownmesh/services/host-agent/internal/store"
)

const (
	StateOpen      = "open"
	StateCommitted = "committed"
	StateAborted   = "aborted"
	StateExpired   = "expired"
)

var transferIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Caller is the authenticated SSH principal/device binding; it is never taken
// from wire parameters.
type Caller struct {
	Principal string
	Device    string
}

// Record is the minimal durable host transfer record.
type Record struct {
	TransferID     string `json:"transfer_id"`
	Principal      string `json:"principal"`
	Device         string `json:"device"`
	Account        string `json:"account"`
	RootHash       string `json:"root_hash"`
	DestRelDir     string `json:"dest_rel_dir"`
	DestName       string `json:"dest_name"`
	TempName       string `json:"temp_name"`
	Size           int64  `json:"size"`
	SourceMtimeNS  int64  `json:"source_mtime_ns"`
	ChunkSize      int    `json:"chunk_size"`
	CreatedAt      string `json:"created_at"`
	UpdatedAt      string `json:"updated_at"`
	ExpiresAt      string `json:"expires_at"`
	State          string `json:"state"`
	BytesCommitted int64  `json:"bytes_committed"`
	TempRemoved    bool   `json:"temp_removed,omitempty"`
	LastError      string `json:"last_error,omitempty"`
}

// ManagerConfig configures the transfer manager.
type ManagerConfig struct {
	StateDir           string
	RootDir            string
	Account            string
	DeviceID           string
	TargetID           string
	TTL                time.Duration
	DownloadIdleTTL    time.Duration
	MaxTransferBytes   int64
	MaxActivePerDevice int
	MaxActiveDownloads int
	Now                func() time.Time
	Audit              *audit.Logger
	Rand               io.Reader
}

// Manager owns transfer records, temp files, download handles, and commit semantics.
type Manager struct {
	mu                 sync.Mutex
	root               *pathsafe.Root
	recordsDir         string
	account            string
	deviceID           string
	targetID           string
	ttl                time.Duration
	downloadIdleTTL    time.Duration
	maxBytes           int64
	maxActive          int
	maxActiveDownloads int
	now                func() time.Time
	audit              *audit.Logger
	rand               io.Reader
	records            map[string]*Record
	open               map[string]*os.File
	downloads          map[string]*downloadSession
	closedDownloads    map[string]closedDownload
	closedOrder        []string
}

// NewManager opens the managed root, loads durable records, and cleans up
// expired or orphaned transfer temps referenced by its own records.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if cfg.StateDir == "" || cfg.RootDir == "" {
		return nil, errors.New("transfer: state dir and root dir are required")
	}
	root, err := pathsafe.Open(cfg.RootDir)
	if err != nil {
		return nil, fmt.Errorf("transfer: open root: %w", err)
	}
	recordsDir := filepath.Join(cfg.StateDir, "transfers")
	if err := store.EnsureDir(recordsDir, 0o700); err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("transfer: create records dir: %w", err)
	}
	if cfg.TTL <= 0 {
		cfg.TTL = 24 * time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if cfg.Audit == nil {
		cfg.Audit = audit.New(nil, cfg.TargetID)
	}
	if cfg.MaxActivePerDevice <= 0 {
		cfg.MaxActivePerDevice = 2
	}
	if cfg.MaxActiveDownloads <= 0 {
		cfg.MaxActiveDownloads = cfg.MaxActivePerDevice
	}
	if cfg.DownloadIdleTTL <= 0 {
		cfg.DownloadIdleTTL = defaultDownloadIdleTTL
		if cfg.TTL < cfg.DownloadIdleTTL {
			cfg.DownloadIdleTTL = cfg.TTL
		}
	}
	if cfg.MaxTransferBytes <= 0 {
		cfg.MaxTransferBytes = int64(64) << 30
	}
	if cfg.DeviceID == "" {
		cfg.DeviceID = cfg.TargetID
	}
	m := &Manager{
		root: root, recordsDir: recordsDir, account: cfg.Account, deviceID: cfg.DeviceID,
		targetID: cfg.TargetID, ttl: cfg.TTL, downloadIdleTTL: cfg.DownloadIdleTTL,
		maxBytes: cfg.MaxTransferBytes, maxActive: cfg.MaxActivePerDevice, maxActiveDownloads: cfg.MaxActiveDownloads,
		now: cfg.Now, audit: cfg.Audit, rand: cfg.Rand,
		records: make(map[string]*Record), open: make(map[string]*os.File),
		downloads: make(map[string]*downloadSession), closedDownloads: make(map[string]closedDownload),
	}
	m.mu.Lock()
	if err := m.recoverLocked(); err != nil {
		m.mu.Unlock()
		_ = root.Close()
		return nil, err
	}
	m.mu.Unlock()
	return m, nil
}

// Close closes open temp/download handles and the root handle.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, f := range m.open {
		_ = f.Close()
		delete(m.open, id)
	}
	for id, d := range m.downloads {
		if d.file != nil {
			_ = d.file.Close()
			d.file = nil
		}
		delete(m.downloads, id)
	}
	clear(m.closedDownloads)
	m.closedOrder = nil
	if m.root != nil {
		return m.root.Close()
	}
	return nil
}

// RootHash returns the managed root binding hash.
func (m *Manager) RootHash() string { return m.root.Hash() }

// RecordPath returns the durable record path for an id (tests/diagnostics).
func (m *Manager) RecordPath(id string) string { return m.recPath(id) }

func (m *Manager) recPath(id string) string { return filepath.Join(m.recordsDir, id+".json") }

func (m *Manager) nowStr() string { return m.now().UTC().Format(time.RFC3339Nano) }

func tempRel(rec *Record) string {
	if rec.DestRelDir == "" {
		return rec.TempName
	}
	return rec.DestRelDir + "/" + rec.TempName
}

func destRel(rec *Record) string {
	if rec.DestRelDir == "" {
		return rec.DestName
	}
	return rec.DestRelDir + "/" + rec.DestName
}

func (m *Manager) recoverLocked() error {
	entries, err := os.ReadDir(m.recordsDir)
	if err != nil {
		return fmt.Errorf("transfer: read records dir: %w", err)
	}
	for _, ent := range entries {
		if ent.IsDir() || ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		path := filepath.Join(m.recordsDir, name)
		data, rerr := store.ReadFileStrict(path, 128*1024)
		if rerr != nil {
			m.quarantine(path, "unreadable record")
			continue
		}
		rec := &Record{}
		if derr := canonjson.DecodeStrict(data, rec); derr != nil {
			m.quarantine(path, "unparseable record: "+derr.Error())
			continue
		}
		if verr := m.validateRecord(rec, strings.TrimSuffix(name, ".json")); verr != nil {
			m.quarantine(path, "invalid record: "+verr.Error())
			continue
		}
		m.records[rec.TransferID] = rec
	}
	// Clean up stale open records and retry temp removal for expired records.
	for _, rec := range m.records {
		if rec.State == StateExpired && !rec.TempRemoved && (rec.LastError == "expired" || rec.LastError == "temp_truncated") && (rec.RootHash == "" || rec.RootHash == m.root.Hash()) {
			m.removeTempLocked(rec)
			if rec.TempRemoved {
				_, _ = m.persistLocked(rec)
			}
			continue
		}
		if rec.State != StateOpen {
			continue
		}
		if m.expired(rec) {
			m.expireLocked(rec)
			continue
		}
		if rec.RootHash != "" && rec.RootHash != m.root.Hash() {
			continue
		}
		fi, lerr := m.root.LstatInternal(tempRel(rec))
		if lerr != nil {
			// Referenced temp missing or unsafe (e.g., symlink): close the
			// record so it cannot be resumed, without following/deleting links.
			rec.State = StateExpired
			if isPathCode(lerr, "not_found") {
				rec.LastError = "temp_missing"
				rec.TempRemoved = true
			} else {
				rec.LastError = "temp_not_regular"
				rec.TempRemoved = false
			}
			_, _ = m.persistLocked(rec)
			m.audit.Log(audit.Event{Event: "transfer_expired", Code: rec.LastError, Principal: rec.Principal, Detail: rec.TransferID})
			continue
		}
		if !fi.Mode().IsRegular() {
			rec.State = StateExpired
			rec.LastError = "temp_not_regular"
			rec.TempRemoved = false
			_, _ = m.persistLocked(rec)
			m.audit.Log(audit.Event{Event: "transfer_expired", Code: "temp_not_regular", Principal: rec.Principal, Detail: rec.TransferID})
			continue
		}
		if fi.Size() < rec.BytesCommitted {
			// Committed bytes cannot be recovered: quarantine the temp.
			m.removeTempLocked(rec)
			rec.State = StateExpired
			rec.LastError = "temp_truncated"
			_, _ = m.persistLocked(rec)
			m.audit.Log(audit.Event{Event: "transfer_expired", Code: "temp_truncated", Principal: rec.Principal, Detail: rec.TransferID})
			continue
		}
		if fi.Size() > rec.BytesCommitted {
			// Drop bytes written after the last durable record update.
			f, oerr := m.root.OpenInternalFile(tempRel(rec), os.O_RDWR, 0)
			if oerr == nil {
				if terr := f.Truncate(rec.BytesCommitted); terr == nil {
					_ = f.Sync()
				}
				_ = f.Close()
			}
		}
	}
	return nil
}

func (m *Manager) quarantine(path, reason string) {
	target := path + ".quarantine"
	_ = os.Rename(path, target)
	m.audit.Log(audit.Event{Event: "transfer_record_quarantined", Code: "corrupt_record", Reason: reason, Detail: filepath.Base(path)})
}

func (m *Manager) validateRecord(rec *Record, fileID string) error {
	if !transferIDRe.MatchString(rec.TransferID) || rec.TransferID != fileID {
		return fmt.Errorf("transfer_id mismatch")
	}
	if rec.Principal == "" || !strings.HasPrefix(rec.TempName, TempPrefix) {
		return fmt.Errorf("missing binding or invalid temp name")
	}
	if _, err := pathsafe.ValidateRel(rec.DestRelDir, true); err != nil {
		return fmt.Errorf("dest_rel_dir: %v", err)
	}
	if err := pathsafe.ValidateName(rec.DestName); err != nil {
		return fmt.Errorf("dest_name: %v", err)
	}
	if rec.DestRelDir != "" {
		if _, err := pathsafe.JoinRel(rec.DestRelDir, rec.DestName); err != nil {
			return fmt.Errorf("destination path: %v", err)
		}
	}
	if rec.ChunkSize != ChunkSize || rec.Size < 0 || rec.BytesCommitted < 0 || rec.BytesCommitted > rec.Size {
		return fmt.Errorf("invalid size accounting")
	}
	switch rec.State {
	case StateOpen, StateCommitted, StateAborted, StateExpired:
	default:
		return fmt.Errorf("invalid state %q", rec.State)
	}
	if _, err := time.Parse(time.RFC3339Nano, rec.ExpiresAt); err != nil {
		return fmt.Errorf("invalid expiry")
	}
	return nil
}

func (m *Manager) persistLocked(rec *Record) (bool, error) {
	rec.UpdatedAt = m.nowStr()
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return false, err
	}
	data = append(data, '\n')
	if err := store.WriteFileAtomic(m.recPath(rec.TransferID), data, 0o600); err != nil {
		return false, err
	}
	return true, nil
}

func (m *Manager) expired(rec *Record) bool {
	t, err := time.Parse(time.RFC3339Nano, rec.ExpiresAt)
	if err != nil {
		return true
	}
	return !m.now().Before(t)
}

func (m *Manager) closeHandleLocked(id string) {
	if f, ok := m.open[id]; ok {
		_ = f.Close()
		delete(m.open, id)
	}
}

func isPathCode(err error, code string) bool {
	var pe *pathsafe.Error
	return errors.As(err, &pe) && pe.Code == code
}

func (m *Manager) removeTempLocked(rec *Record) {
	m.closeHandleLocked(rec.TransferID)
	if rec.RootHash != "" && rec.RootHash != m.root.Hash() {
		rec.TempRemoved = false
		return
	}
	fi, err := m.root.LstatInternal(tempRel(rec))
	if err != nil {
		rec.TempRemoved = isPathCode(err, "not_found")
		return
	}
	if !fi.Mode().IsRegular() {
		rec.TempRemoved = false
		return
	}
	if rerr := m.root.RemoveInternal(tempRel(rec)); rerr != nil && !isPathCode(rerr, "not_found") {
		rec.TempRemoved = false
		return
	}
	rec.TempRemoved = true
}

// expireLocked closes an open expired record, removes its referenced temp,
// and persists the terminal state. Caller holds m.mu.
func (m *Manager) expireLocked(rec *Record) {
	if rec.State != StateOpen {
		return
	}
	m.removeTempLocked(rec)
	rec.State = StateExpired
	rec.LastError = "expired"
	_, _ = m.persistLocked(rec)
	m.audit.Log(audit.Event{Event: "transfer_expired", Code: "expired", Principal: rec.Principal, Detail: rec.TransferID})
}

func (m *Manager) failCode(rec *Record, code string) {
	m.audit.Log(audit.Event{Event: "transfer_error", Code: code, Principal: rec.Principal, Detail: rec.TransferID})
}

// lookupLocked resolves a transfer id for a caller with no cross-principal
// oracle: a transfer id belonging to another principal is reported as
// transfer_not_found. Device/root mismatch for the same principal is
// unauthorized_binding. Expired open records are transitioned to expired.
func (m *Manager) lookupLocked(c Caller, id string) (*Record, *ProtoError) {
	if !transferIDRe.MatchString(id) {
		return nil, perr("transfer_not_found", "transfer not found")
	}
	rec := m.records[id]
	if rec == nil {
		return nil, perr("transfer_not_found", "transfer not found")
	}
	if rec.Principal != c.Principal {
		return nil, perr("transfer_not_found", "transfer not found")
	}
	if rec.Device != c.Device || rec.RootHash != m.root.Hash() {
		m.failCode(rec, "unauthorized_binding")
		return nil, perr("unauthorized_binding", "transfer binding does not match this principal/device/root")
	}
	if rec.State == StateOpen && m.expired(rec) {
		m.expireLocked(rec)
	}
	return rec, nil
}

func (m *Manager) handleForLocked(rec *Record) (*os.File, *ProtoError) {
	if f, ok := m.open[rec.TransferID]; ok {
		return f, nil
	}
	fi, err := m.root.LstatInternal(tempRel(rec))
	if err != nil {
		return nil, perr("invalid_state", "transfer temp is unavailable: %v", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, perr("invalid_state", "transfer temp is not a regular file")
	}
	f, oerr := m.root.OpenInternalFile(tempRel(rec), os.O_RDWR, 0)
	if oerr != nil {
		return nil, perr("io_error", "open transfer temp: %v", oerr)
	}
	st, serr := f.Stat()
	if serr != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, perr("io_error", "stat transfer temp failed")
	}
	if st.Size() < rec.BytesCommitted {
		_ = f.Close()
		return nil, perr("invalid_state", "transfer temp is shorter than committed bytes")
	}
	if st.Size() > rec.BytesCommitted {
		if err := f.Truncate(rec.BytesCommitted); err != nil {
			_ = f.Close()
			return nil, perr("io_error", "truncate transfer temp: %v", err)
		}
	}
	m.open[rec.TransferID] = f
	return f, nil
}

func randomHex(r io.Reader, n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomUUID(r io.Reader) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// BeginParams are the wire parameters for begin.
type BeginParams struct {
	DestRelDir    string
	DestName      string
	Size          int64
	SourceMtimeNS int64
	ChunkSize     int
}

func isNoSpace(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "no space") || strings.Contains(s, "disk full") || strings.Contains(s, "not enough space")
}

// Begin validates the destination, requires an active files=write grant via
// the server's authorize hook, allocates the opaque transfer id and temp,
// persists a durable record, and returns the begin result.
func (m *Manager) Begin(c Caller, p BeginParams) (map[string]any, *ProtoError) {
	if p.ChunkSize != ChunkSize {
		return nil, perr("chunk_size_unsupported", "chunk_size must be %d", ChunkSize)
	}
	if p.Size < 0 || p.Size > m.maxBytes {
		return nil, perr("invalid_params", "size out of range")
	}
	if p.SourceMtimeNS < 0 {
		return nil, perr("invalid_params", "source_mtime_ns must be >= 0")
	}
	dir, err := pathsafe.ValidateRel(p.DestRelDir, true)
	if err != nil {
		return nil, protoFromPathErr(err)
	}
	if err := pathsafe.ValidateName(p.DestName); err != nil {
		return nil, protoFromPathErr(err)
	}
	name := p.DestName
	if dir != "" {
		if _, err := pathsafe.JoinRel(dir, name); err != nil {
			return nil, protoFromPathErr(err)
		}
	} else if len(name) > pathsafe.MaxPathBytes {
		return nil, perr("path_invalid", "destination path too long")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := m.root.StatDir(dir); err != nil {
		return nil, protoFromPathErr(err)
	}
	dst := name
	if dir != "" {
		dst = dir + "/" + name
	}
	exists, lerr := m.root.Exists(dst, false)
	if lerr != nil {
		return nil, protoFromPathErr(lerr)
	}
	if exists {
		return nil, perr("destination_exists", "destination already exists")
	}
	// Expire stale records and enforce per-device active limit.
	active := 0
	for _, r := range m.records {
		if r.State == StateOpen && m.expired(r) {
			m.expireLocked(r)
		}
		if r.State == StateOpen && r.Principal == c.Principal {
			active++
		}
	}
	if active >= m.maxActive {
		return nil, perr("invalid_state", "too many active transfers for this device")
	}
	var id, uuid string
	var gerr error
	for attempts := 0; attempts < 4; attempts++ {
		if id, gerr = randomHex(m.rand, 16); gerr != nil {
			return nil, perr("io_error", "random source failed")
		}
		if uuid, gerr = randomUUID(m.rand); gerr != nil {
			return nil, perr("io_error", "random source failed")
		}
		if m.records[id] == nil {
			break
		}
		id = ""
	}
	if id == "" {
		return nil, perr("io_error", "could not allocate transfer id")
	}
	rec := &Record{
		TransferID: id, Principal: c.Principal, Device: c.Device, Account: m.account,
		RootHash: m.root.Hash(), DestRelDir: dir, DestName: name,
		TempName: TempPrefix + uuid, Size: p.Size, SourceMtimeNS: p.SourceMtimeNS,
		ChunkSize: ChunkSize, CreatedAt: m.nowStr(), ExpiresAt: m.now().Add(m.ttl).UTC().Format(time.RFC3339Nano),
		State: StateOpen,
	}
	f, oerr := m.root.OpenInternalFile(tempRel(rec), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if oerr != nil {
		if pe, ok := oerr.(*pathsafe.Error); ok && pe.Code == "path_invalid" {
			return nil, perr("invalid_request", "%v", oerr)
		}
		return nil, perr("io_error", "create temp: %v", oerr)
	}
	_ = f.Chmod(0o600)
	if _, perr2 := m.persistLocked(rec); perr2 != nil {
		_ = f.Close()
		_ = m.root.RemoveInternal(tempRel(rec))
		return nil, perr("io_error", "persist transfer record failed")
	}
	m.records[id] = rec
	m.open[id] = f
	m.audit.Log(audit.Event{Event: "transfer_begin", Code: "ok", Principal: c.Principal, Detail: id, Bytes: p.Size})
	return map[string]any{
		"transfer_id": id,
		"chunk_size":  ChunkSize,
		"limits": map[string]any{
			"max_data_bytes":   MaxDataPayload,
			"max_path_bytes":   pathsafe.MaxPathBytes,
			"rename_noreplace": true,
			"transfer_v1":      true,
		},
	}, nil
}

func protoFromPathErr(err error) *ProtoError {
	var pe *pathsafe.Error
	if errors.As(err, &pe) {
		switch pe.Code {
		case "not_found":
			return perr("path_invalid", "path does not exist")
		case "destination_exists":
			return perr("destination_exists", "destination already exists")
		default:
			return perr(pe.Code, "%s", pe.Message)
		}
	}
	return perr("io_error", "%v", err)
}

// ResumeParams are the wire parameters for resume.
type ResumeParams struct {
	TransferID    string
	SourceSize    int64
	SourceMtimeNS int64
}

// Resume returns the host-observed committed length and prefix SHA-256 for
// the same principal/device/root binding and source metadata.
func (m *Manager) Resume(c Caller, p ResumeParams) (map[string]any, *ProtoError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, pe := m.lookupLocked(c, p.TransferID)
	if pe != nil {
		return nil, pe
	}
	if rec.State != StateOpen {
		return nil, perr("invalid_state", "transfer is %s", rec.State)
	}
	if p.SourceSize != rec.Size || p.SourceMtimeNS != rec.SourceMtimeNS {
		m.failCode(rec, "source_changed")
		return nil, perr("source_changed", "source size/mtime no longer match the begin metadata")
	}
	f, pe := m.handleForLocked(rec)
	if pe != nil {
		return nil, pe
	}
	h := sha256.New()
	n, rerr := io.Copy(h, io.NewSectionReader(f, 0, rec.BytesCommitted))
	if rerr != nil || n != rec.BytesCommitted {
		m.failCode(rec, "io_error")
		return nil, perr("io_error", "readback prefix failed")
	}
	prefix := hex.EncodeToString(h.Sum(nil))
	m.audit.Log(audit.Event{Event: "transfer_resume", Code: "ok", Principal: c.Principal, Detail: rec.TransferID, Bytes: rec.BytesCommitted})
	return map[string]any{
		"transfer_id":     rec.TransferID,
		"bytes_committed": rec.BytesCommitted,
		"chunk_size":      ChunkSize,
		"prefix_sha256":   prefix,
	}, nil
}

// WriteParams are the wire parameters for write (data is the following frame).
type WriteParams struct {
	TransferID string
	Offset     int64
	Length     int64
}

// Write appends one bounded chunk at the host-observed offset.
func (m *Manager) Write(c Caller, p WriteParams, data []byte) (map[string]any, *ProtoError) {
	if p.Offset < 0 || p.Length < 1 || p.Length > MaxDataPayload {
		return nil, perr("invalid_params", "offset/length out of range")
	}
	if int64(len(data)) != p.Length {
		return nil, perr("frame_sequence_error", "data frame length %d does not match params.length %d", len(data), p.Length)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, pe := m.lookupLocked(c, p.TransferID)
	if pe != nil {
		return nil, pe
	}
	if rec.State != StateOpen {
		return nil, perr("invalid_state", "transfer is %s", rec.State)
	}
	if p.Offset != rec.BytesCommitted {
		m.failCode(rec, "offset_mismatch")
		return nil, perr("offset_mismatch", "offset %d does not equal committed length %d", p.Offset, rec.BytesCommitted)
	}
	if p.Offset+p.Length > rec.Size {
		m.failCode(rec, "size_exceeded")
		return nil, perr("size_exceeded", "write exceeds declared transfer size")
	}
	f, pe := m.handleForLocked(rec)
	if pe != nil {
		return nil, pe
	}
	n, werr := f.WriteAt(data, p.Offset)
	if werr != nil || n != len(data) {
		_ = f.Truncate(rec.BytesCommitted)
		if isNoSpace(werr) {
			m.failCode(rec, "no_space")
			return nil, perr("no_space", "no space left on device")
		}
		m.failCode(rec, "io_error")
		return nil, perr("io_error", "write temp failed")
	}
	prev := rec.BytesCommitted
	rec.BytesCommitted += int64(n)
	if _, perr2 := m.persistLocked(rec); perr2 != nil {
		rec.BytesCommitted = prev
		_ = f.Truncate(prev)
		return nil, perr("io_error", "persist transfer record failed")
	}
	return map[string]any{
		"transfer_id":     rec.TransferID,
		"bytes_committed": rec.BytesCommitted,
	}, nil
}

// CommitParams are the wire parameters for commit.
type CommitParams struct {
	TransferID string
}

func (m *Manager) failCommitLocked(rec *Record, code, msg string) (map[string]any, *ProtoError) {
	m.removeTempLocked(rec)
	rec.State = StateAborted
	rec.LastError = code
	_, _ = m.persistLocked(rec)
	m.audit.Log(audit.Event{Event: "transfer_commit_failed", Code: code, Principal: rec.Principal, Detail: rec.TransferID})
	return nil, perr(code, "%s", msg)
}

// Commit verifies the temp by host-side SHA-256 readback and publishes it
// with atomic no-replace rename. Any failure leaves the destination untouched
// and removes the temp; the record closes.
func (m *Manager) Commit(c Caller, p CommitParams) (map[string]any, *ProtoError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, pe := m.lookupLocked(c, p.TransferID)
	if pe != nil {
		return nil, pe
	}
	switch rec.State {
	case StateOpen:
	case StateCommitted, StateAborted, StateExpired:
		m.failCode(rec, "replay_rejected")
		return nil, perr("replay_rejected", "transfer is already %s", rec.State)
	default:
		return nil, perr("invalid_state", "invalid transfer state")
	}
	if rec.BytesCommitted != rec.Size {
		return nil, perr("invalid_state", "transfer incomplete: %d of %d bytes committed", rec.BytesCommitted, rec.Size)
	}
	f, pe := m.handleForLocked(rec)
	if pe != nil {
		return m.failCommitLocked(rec, pe.Code, pe.Message)
	}
	// Durable temp contents + host readback verification.
	if err := f.Sync(); err != nil && !strings.Contains(strings.ToLower(err.Error()), "invalid") {
		return m.failCommitLocked(rec, "io_error", "fsync temp failed")
	}
	st, serr := f.Stat()
	if serr != nil || st.Size() != rec.Size {
		return m.failCommitLocked(rec, "digest_mismatch", "temp size does not match declared size")
	}
	h := sha256.New()
	n, rerr := io.Copy(h, io.NewSectionReader(f, 0, rec.Size))
	if rerr != nil || n != rec.Size {
		return m.failCommitLocked(rec, "io_error", "host readback failed")
	}
	digest := hex.EncodeToString(h.Sum(nil))
	// Re-check destination immediately before publishing (no overwrite).
	exists, lerr := m.root.Exists(destRel(rec), false)
	if lerr != nil {
		return m.failCommitLocked(rec, protoFromPathErr(lerr).Code, "destination check failed")
	}
	if exists {
		return m.failCommitLocked(rec, "destination_exists", "destination already exists")
	}
	// Close the handle before rename (required on Windows).
	m.closeHandleLocked(rec.TransferID)
	if rerr := m.root.RenameNoReplace(rec.DestRelDir, rec.TempName, rec.DestName); rerr != nil {
		code := "io_error"
		msg := rerr.Error()
		if pe2, ok := rerr.(*pathsafe.Error); ok {
			code = pe2.Code
			msg = pe2.Message
		}
		return m.failCommitLocked(rec, code, msg)
	}
	_ = m.root.SyncDirRel(rec.DestRelDir)
	rec.State = StateCommitted
	rec.TempRemoved = true
	rec.LastError = ""
	if _, perr2 := m.persistLocked(rec); perr2 != nil {
		// The publish already happened; retry once so the record normally
		// reaches "committed" and never looks resumable.
		if _, retry := m.persistLocked(rec); retry != nil {
			m.audit.Log(audit.Event{Event: "transfer_commit", Code: "record_persist_failed", Principal: rec.Principal, Detail: rec.TransferID})
			return nil, perr("io_error", "file committed but record persist failed")
		}
	}
	m.audit.Log(audit.Event{Event: "transfer_commit", Code: "ok", Principal: c.Principal, Detail: rec.TransferID, Bytes: rec.Size})
	return map[string]any{
		"transfer_id":     rec.TransferID,
		"committed_bytes": rec.Size,
		"sha256":          digest,
	}, nil
}

// AbortParams are the wire parameters for abort.
type AbortParams struct {
	TransferID string
}

// Abort removes the temp and closes the record. Abort on an already-aborted
// record is idempotent; abort on a committed/expired record is replay_rejected.
func (m *Manager) Abort(c Caller, p AbortParams) (map[string]any, *ProtoError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, pe := m.lookupLocked(c, p.TransferID)
	if pe != nil {
		return nil, pe
	}
	switch rec.State {
	case StateAborted:
		return map[string]any{"transfer_id": rec.TransferID, "state": StateAborted}, nil
	case StateCommitted, StateExpired:
		m.failCode(rec, "replay_rejected")
		return nil, perr("replay_rejected", "transfer is already %s", rec.State)
	case StateOpen:
	default:
		return nil, perr("invalid_state", "invalid transfer state")
	}
	m.closeHandleLocked(rec.TransferID)
	tempRemoved := false
	if _, lerr := m.root.LstatInternal(tempRel(rec)); lerr == nil {
		if rerr := m.root.RemoveInternal(tempRel(rec)); rerr != nil {
			return nil, perr("io_error", "remove temp failed: %v", rerr)
		}
		tempRemoved = true
	} else if isPathCode(lerr, "not_found") {
		tempRemoved = true
	}
	rec.State = StateAborted
	rec.TempRemoved = tempRemoved
	rec.LastError = "aborted"
	if _, perr2 := m.persistLocked(rec); perr2 != nil {
		return nil, perr("io_error", "persist transfer record failed")
	}
	m.audit.Log(audit.Event{Event: "transfer_abort", Code: "ok", Principal: c.Principal, Detail: rec.TransferID})
	return map[string]any{"transfer_id": rec.TransferID, "state": StateAborted}, nil
}

// StatusParams are the wire parameters for status.
type StatusParams struct {
	TransferID string
}

// Status returns the host-observed transfer state and committed length.
func (m *Manager) Status(c Caller, p StatusParams) (map[string]any, *ProtoError) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, pe := m.lookupLocked(c, p.TransferID)
	if pe != nil {
		return nil, pe
	}
	return map[string]any{
		"transfer_id":     rec.TransferID,
		"state":           rec.State,
		"bytes_committed": rec.BytesCommitted,
		"size":            rec.Size,
	}, nil
}

// CleanupExpired expires all open records past their TTL and retries temp
// removal for previously expired records whose temp remained on disk. It only
// touches temps referenced by the manager's own records.
func (m *Manager) CleanupExpired() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, rec := range m.records {
		if rec.State == StateOpen && m.expired(rec) {
			m.expireLocked(rec)
			n++
			continue
		}
		if rec.State == StateExpired && !rec.TempRemoved && (rec.LastError == "expired" || rec.LastError == "temp_truncated") && (rec.RootHash == "" || rec.RootHash == m.root.Hash()) {
			m.removeTempLocked(rec)
			if rec.TempRemoved {
				_, _ = m.persistLocked(rec)
				n++
			}
		}
	}
	n += m.sweepExpiredDownloadsLocked()
	return n
}

// Record returns a copy of a record (tests/diagnostics).
func (m *Manager) Record(id string) (Record, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec := m.records[id]
	if rec == nil {
		return Record{}, false
	}
	return *rec, true
}

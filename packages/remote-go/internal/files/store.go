// SPDX-License-Identifier: GPL-3.0-or-later

package files

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultJournalTTL is the client journal expiry (7 days).
const DefaultJournalTTL = 7 * 24 * time.Hour

// JournalFlushInterval is the progress flush cadence (every 4 MiB).
const JournalFlushInterval = 4 << 20

// JournalStore persists journals in app-private storage under
// `<dir>/<journal_id>.json` with atomic write+fsync.
type JournalStore struct {
	dir string
	mu  sync.Mutex
}

// NewJournalStore opens/creates the app-private journal directory (0700).
func NewJournalStore(dir string) (*JournalStore, error) {
	if dir == "" {
		return nil, fail(CodeJournalIO, "journal directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fail(CodeJournalIO, "cannot create journal directory")
	}
	return &JournalStore{dir: dir}, nil
}

// Dir returns the journal directory.
func (s *JournalStore) Dir() string { return s.dir }

func (s *JournalStore) pathFor(journalID string) (string, error) {
	if !hex64Re.MatchString(journalID) {
		return "", fail(CodeJournalInvalid, "invalid journal id")
	}
	return filepath.Join(s.dir, journalID+".json"), nil
}

// Save validates and atomically writes the journal (temp + fsync + rename +
// directory fsync where supported, file mode 0600).
func (s *JournalStore) Save(j *Journal) error {
	data, err := MarshalJournal(j)
	if err != nil {
		return err
	}
	path, perr := s.pathFor(j.JournalID)
	if perr != nil {
		return perr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fail(CodeJournalIO, "cannot create journal directory")
	}
	tmp, oerr := os.CreateTemp(s.dir, ".journal-*.tmp")
	if oerr != nil {
		return fail(CodeJournalIO, "cannot create temp journal file")
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		cleanup()
		return fail(CodeJournalIO, "cannot set journal file mode")
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fail(CodeJournalIO, "cannot write temp journal file")
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fail(CodeJournalIO, "cannot fsync temp journal file")
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fail(CodeJournalIO, "cannot close temp journal file")
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fail(CodeJournalIO, "cannot atomically replace journal file")
	}
	if d, err := os.Open(s.dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// Load reads and strictly parses one journal.
func (s *JournalStore) Load(journalID string) (*Journal, error) {
	path, err := s.pathFor(journalID)
	if err != nil {
		return nil, err
	}
	data, rerr := os.ReadFile(path)
	if rerr != nil {
		if errors.Is(rerr, os.ErrNotExist) {
			return nil, fail(CodeJournalNotFound, "journal not found")
		}
		return nil, fail(CodeJournalIO, "cannot read journal")
	}
	return UnmarshalJournal(data)
}

// Delete removes one journal file (missing is ignored).
func (s *JournalStore) Delete(journalID string) error {
	path, err := s.pathFor(journalID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if rerr := os.Remove(path); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return fail(CodeJournalIO, "cannot delete journal")
	}
	return nil
}

// QuarantineEntry reports an unknown/unparseable journal record moved aside.
type QuarantineEntry struct {
	Name   string
	Path   string
	Reason string
}

// List loads every valid journal and quarantines unparseable records into
// `<dir>/quarantine/` (never deleting them silently). Symlinks and non-JSON
// files are skipped.
func (s *JournalStore) List() ([]*Journal, []QuarantineEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, nil, fail(CodeJournalIO, "cannot list journal directory")
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var out []*Journal
	var quarantined []QuarantineEntry
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || ent.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(name, ".json") {
			continue
		}
		path := filepath.Join(s.dir, name)
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			quarantined = append(quarantined, QuarantineEntry{Name: name, Reason: "unreadable"})
			continue
		}
		j, perr := UnmarshalJournal(data)
		if perr != nil {
			qdir := filepath.Join(s.dir, "quarantine")
			if os.MkdirAll(qdir, 0o700) == nil {
				newName := name + "." + strconv.FormatInt(time.Now().UnixNano(), 10)
				if os.Rename(path, filepath.Join(qdir, newName)) == nil {
					quarantined = append(quarantined, QuarantineEntry{Name: name, Path: filepath.Join(qdir, newName), Reason: perr.Error()})
				} else {
					quarantined = append(quarantined, QuarantineEntry{Name: name, Path: path, Reason: perr.Error()})
				}
			}
			continue
		}
		if name != j.JournalID+".json" {
			// Content id and filename disagree: quarantine rather than trust it.
			qdir := filepath.Join(s.dir, "quarantine")
			if os.MkdirAll(qdir, 0o700) == nil {
				newName := name + "." + strconv.FormatInt(time.Now().UnixNano(), 10)
				if os.Rename(path, filepath.Join(qdir, newName)) == nil {
					quarantined = append(quarantined, QuarantineEntry{Name: name, Path: filepath.Join(qdir, newName), Reason: "filename does not match journal_id"})
					continue
				}
			}
			quarantined = append(quarantined, QuarantineEntry{Name: name, Reason: "filename does not match journal_id"})
			continue
		}
		out = append(out, j)
	}
	return out, quarantined, nil
}

// GC deletes valid journals whose updated_at is older than ttl relative to now
// (Unix seconds). Unparseable records are left for List to quarantine.
func (s *JournalStore) GC(now int64, ttl time.Duration) ([]string, error) {
	if ttl <= 0 {
		ttl = DefaultJournalTTL
	}
	ttlSec := int64(ttl / time.Second)
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fail(CodeJournalIO, "cannot list journal directory")
	}
	var removed []string
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || ent.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(name, ".json") {
			continue
		}
		path := filepath.Join(s.dir, name)
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			continue
		}
		j, perr := UnmarshalJournal(data)
		if perr != nil {
			continue
		}
		if j.UpdatedAt+ttlSec < now {
			if os.Remove(path) == nil {
				removed = append(removed, j.JournalID)
			}
		}
	}
	sort.Strings(removed)
	return removed, nil
}

// JournalProgress wires committed progress into a journal and atomically
// flushes at least every flushEvery bytes (default 4 MiB).
type JournalProgress struct {
	store      *JournalStore
	j          *Journal
	flushEvery uint64
	lastFlush  uint64
}

// NewJournalProgress creates a progress helper.
func NewJournalProgress(store *JournalStore, j *Journal, flushEvery uint64) *JournalProgress {
	if flushEvery == 0 {
		flushEvery = JournalFlushInterval
	}
	return &JournalProgress{store: store, j: j, flushEvery: flushEvery, lastFlush: j.BytesCommitted}
}

// Commit records a new committed end and flushes when the interval is reached.
func (p *JournalProgress) Commit(end uint64, prefix [32]byte, now int64) error {
	if err := p.j.AppendCommitted(end, prefix, now); err != nil {
		return err
	}
	if end-p.lastFlush >= p.flushEvery {
		if err := p.store.Save(p.j); err != nil {
			return err
		}
		p.lastFlush = end
	}
	return nil
}

// Flush persists the current journal state.
func (p *JournalProgress) Flush(now int64) error {
	p.j.UpdatedAt = now
	if err := p.store.Save(p.j); err != nil {
		return err
	}
	p.lastFlush = p.j.BytesCommitted
	return nil
}

// HashBytes is a convenience helper returning SHA-256 hex of data.
func HashBytes(data []byte) string {
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

// SPDX-License-Identifier: GPL-3.0-or-later

package files

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCleanupLocalTempRefusesUnsafeTargets(t *testing.T) {
	dir := t.TempDir()

	// Empty directory rejected.
	name, err := NewLocalTempName()
	if err != nil {
		t.Fatal(err)
	}
	if err := CleanupLocalTemp("", name); CodeOf(err) != CodeTempNameInvalid {
		t.Fatalf("empty dir: err=%v, want %s", err, CodeTempNameInvalid)
	}

	// Case-variant host-internal names are rejected without deleting matching files.
	for _, bad := range []string{
		".OWNMESH-PART-01234567-89ab-cdef-0123-456789abcdef",
		".OwnMesh-Trash",
		".OWNMESH-trash-1",
	} {
		p := filepath.Join(dir, bad)
		if err := os.WriteFile(p, []byte("host-internal"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := CleanupLocalTemp(dir, bad); CodeOf(err) != CodeTempNameInvalid {
			t.Errorf("CleanupLocalTemp(%q) = %v, want %s", bad, err, CodeTempNameInvalid)
		}
		if _, err := os.Stat(p); err != nil {
			t.Errorf("host-internal file %q was touched: %v", bad, err)
		}
	}

	// Directory carrying a valid client-local temp basename is refused and kept.
	subName, err := NewLocalTempName()
	if err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(dir, subName)
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CleanupLocalTemp(dir, subName); CodeOf(err) != CodeTempNameInvalid {
		t.Fatalf("directory temp: err=%v, want %s", err, CodeTempNameInvalid)
	}
	if fi, err := os.Lstat(subDir); err != nil || !fi.IsDir() {
		t.Fatalf("directory temp was removed or altered: fi=%v err=%v", fi, err)
	}

	// Symlink carrying a valid client-local temp basename is refused; neither
	// symlink nor target is deleted (skipped when OS disallows symlinks).
	outside := t.TempDir()
	secret := filepath.Join(outside, "target.txt")
	if err := os.WriteFile(secret, []byte("keep-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	symName, err := NewLocalTempName()
	if err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(dir, symName)
	if err := os.Symlink(secret, symPath); err == nil {
		if err := CleanupLocalTemp(dir, symName); CodeOf(err) != CodeTempNameInvalid {
			t.Fatalf("symlink temp: err=%v, want %s", err, CodeTempNameInvalid)
		}
		if _, err := os.Lstat(symPath); err != nil {
			t.Fatalf("symlink temp was deleted: %v", err)
		}
		if got, err := os.ReadFile(secret); err != nil || string(got) != "keep-secret" {
			t.Fatalf("symlink target modified: %q %v", got, err)
		}
	}
}

func TestDownloadJournalLocalTempLifecycle(t *testing.T) {
	ctx := context.Background()
	cipher := testCipher(t, 0x88)
	b := testBinding("")
	b.Direction = DirectionDownload

	// Invalid download parameters rejected.
	if _, err := NewDownloadJournal(cipher, b, 50, 51, 10, "", 100); CodeOf(err) != CodeJournalInvalid {
		t.Fatalf("source_size > total_size accepted: %v", err)
	}
	if _, err := NewDownloadJournal(cipher, b, 50, 50, 10, ".OWNMESH-PART-01234567-89ab-cdef-0123-456789abcdef", 100); CodeOf(err) != CodeTempNameInvalid {
		t.Fatalf("host-internal local temp accepted: %v", err)
	}

	// Generated local temp names are distinct and client-namespaced.
	j1, err := NewDownloadJournal(cipher, b, 4096, 4096, 10, "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	j2, err := NewDownloadJournal(cipher, b, 4096, 4096, 10, "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if j1.LocalTempName == j2.LocalTempName || !strings.HasPrefix(j1.LocalTempName, ".ownmesh-dl-") {
		t.Fatalf("bad generated local temp names: %q %q", j1.LocalTempName, j2.LocalTempName)
	}

	// Persist journal and stage partial download temp + unrelated files.
	journalDir := t.TempDir()
	downloadDir := t.TempDir()
	store, err := NewJournalStore(journalDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(j1); err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(filepath.Join(journalDir, j1.JournalID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"SUPER_SECRET", ".ownmesh-part-", ".ownmesh-trash", "transfer_id"} {
		if strings.Contains(string(stored), forbidden) {
			t.Fatalf("download journal leaked %q: %s", forbidden, stored)
		}
	}
	tempPath := filepath.Join(downloadDir, j1.LocalTempName)
	keepFile := filepath.Join(downloadDir, "existing.pdf")
	hostTemp := filepath.Join(downloadDir, ".ownmesh-part-01234567-89ab-cdef-0123-456789abcdef")
	for p, data := range map[string]string{tempPath: "partial", keepFile: "keep", hostTemp: "host"} {
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Restart with missing local root -> needs_reselect; no temp deletion/scan.
	loaded, err := store.Load(j1.JournalID)
	if err != nil {
		t.Fatal(err)
	}
	reg := NewMemoryRootRegistry()
	reg.Register(RootGrant{RootID: b.RemoteRootID, Kind: "host-root"})
	st, err := RestoreJournal(ctx, loaded, cipher, reg, nil, 1001)
	if err != nil || !st.NeedsReselect || st.Reason != CodeRootMissing {
		t.Fatalf("missing root restore: st=%+v err=%v", st, err)
	}
	if _, err := os.Stat(tempPath); err != nil {
		t.Fatalf("temp removed during needs_reselect restore: %v", err)
	}

	// Explicit cancel cleans only the referenced client-local temp and journal.
	if err := CleanupLocalTemp(downloadDir, loaded.LocalTempName); err != nil {
		t.Fatalf("cancel cleanup: %v", err)
	}
	if err := store.Delete(loaded.JournalID); err != nil {
		t.Fatalf("cancel delete journal: %v", err)
	}
	if _, err := os.Stat(tempPath); !os.IsNotExist(err) {
		t.Fatalf("client-local temp left behind after cancel")
	}
	for _, p := range []string{keepFile, hostTemp} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("unrelated file %s touched by cancel cleanup: %v", p, err)
		}
	}

	// Corrupt download journal is quarantined without touching downloadDir.
	corruptPath := filepath.Join(journalDir, "bad-download.json")
	if err := os.WriteFile(corruptPath, []byte(`{"direction":"download"`), 0o600); err != nil {
		t.Fatal(err)
	}
	valid, quarantined, err := store.List()
	if err != nil || len(valid) != 0 || len(quarantined) != 1 {
		t.Fatalf("List corrupt download: valid=%d quarantined=%+v err=%v", len(valid), quarantined, err)
	}
	if _, err := os.Stat(quarantined[0].Path); err != nil {
		t.Fatalf("quarantined corrupt download journal missing: %v", err)
	}
	for _, p := range []string{keepFile, hostTemp} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("quarantine touched downloadDir file %s: %v", p, err)
		}
	}

	// DefaultJournalTTL (7 days) boundary for GC.
	ttlSec := int64(DefaultJournalTTL / time.Second)
	b2 := b
	b2.RemoteRelPath = "Documents/Reports/other-download.pdf"
	jBoundary, err := NewDownloadJournal(cipher, b2, 100, 100, 1, "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(jBoundary); err != nil {
		t.Fatal(err)
	}
	// Exactly updated_at + 7 days: kept.
	removed, err := store.GC(1000+ttlSec, 0)
	if err != nil || len(removed) != 0 {
		t.Fatalf("GC at exact 7d boundary: removed=%v err=%v", removed, err)
	}
	// One second past 7 days: removed.
	removed, err = store.GC(1000+ttlSec+1, 0)
	if err != nil || len(removed) != 1 || removed[0] != jBoundary.JournalID {
		t.Fatalf("GC past 7d boundary: removed=%v err=%v", removed, err)
	}
}

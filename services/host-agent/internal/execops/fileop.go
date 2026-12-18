package execops

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/pathsafe"
	"ownmesh/services/host-agent/internal/store"
)

const TrashDirName = ".ownmesh-trash"

var trashIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// FileOp implements ownmesh-fileop-v1: fixed, path-confined mkdir, rename/move,
// single-file copy, delete, trash, restore, and trash listing operations.
type FileOp struct {
	Root         *pathsafe.Root
	Authorize    Authorize
	Now          func() time.Time
	Rand         io.Reader
	Audit        *audit.Logger
	Principal    string
	MaxCopyBytes int64
}

type fileOpRequest struct {
	Op      string `json:"op"`
	Path    string `json:"path"`
	Src     string `json:"src"`
	Dst     string `json:"dst"`
	Dir     string `json:"dir"`
	TrashID string `json:"trash_id"`
}

type trashMeta struct {
	TrashID      string `json:"trash_id"`
	OriginalName string `json:"original_name"`
	OriginalDir  string `json:"original_dir"`
	TrashedAt    string `json:"trashed_at"`
	Kind         string `json:"kind"`
}

func (f *FileOp) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

func (f *FileOp) auditEvent(event, code, detail string) {
	if f.Audit != nil {
		f.Audit.Log(audit.Event{Event: event, Code: code, Principal: f.Principal, Detail: detail})
	}
}

func (f *FileOp) fail(pe *ErrObj) (map[string]any, *ErrObj) {
	f.auditEvent("fileop_denied", pe.Code, pe.Message)
	return nil, pe
}

func validateUserRel(p string) (string, *ErrObj) {
	rel, err := pathsafe.ValidateRel(p, false)
	if err != nil {
		return "", pathErr(err)
	}
	return rel, nil
}

func splitRel(rel string) (dir, base string) {
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		return rel[:i], rel[i+1:]
	}
	return "", rel
}

func (f *FileOp) requireParentDir(rel string) *ErrObj {
	dir, _ := splitRel(rel)
	if _, err := f.Root.StatDir(dir); err != nil {
		return pathErr(err)
	}
	return nil
}

func mapMkdirErr(err error) *ErrObj {
	if err == nil {
		return nil
	}
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "exists") {
		return errObj("destination_exists", "path already exists")
	}
	var pe *pathsafe.Error
	if errors.As(err, &pe) {
		return &ErrObj{Code: pe.Code, Message: pe.Message}
	}
	return errObj("io_error", "mkdir failed: %v", err)
}

// Handle executes one fileop request after re-checking authorization.
func (f *FileOp) Handle(data []byte) (map[string]any, *ErrObj) {
	if f.Authorize != nil {
		if pe := f.Authorize(); pe != nil {
			return f.fail(pe)
		}
	}
	req := fileOpRequest{}
	if pe := DecodeRequest(data, &req); pe != nil {
		return nil, pe
	}
	if f.MaxCopyBytes <= 0 {
		f.MaxCopyBytes = int64(64) << 30
	}
	switch req.Op {
	case "mkdir":
		if req.Path == "" || req.Src != "" || req.Dst != "" || req.Dir != "" || req.TrashID != "" {
			return f.fail(errObj("invalid_params", "mkdir requires only path"))
		}
		rel, pe := validateUserRel(req.Path)
		if pe != nil {
			return f.fail(pe)
		}
		if pe := f.requireParentDir(rel); pe != nil {
			return f.fail(pe)
		}
		exists, lerr := f.Root.Exists(rel, false)
		if lerr != nil {
			return f.fail(pathErr(lerr))
		}
		if exists {
			return f.fail(errObj("destination_exists", "path already exists"))
		}
		if err := f.Root.Mkdir(rel, 0o755); err != nil {
			// os.Root.Mkdir exposes no error details beyond the path error.
			if pe := mapMkdirErr(err); pe != nil {
				// Check whether the entry now exists (race-safe result).
				if e, _ := f.Root.Exists(rel, false); e {
					return f.fail(errObj("destination_exists", "path already exists"))
				}
				return f.fail(pe)
			}
		}
		f.auditEvent("fileop_mkdir", "ok", rel)
		return map[string]any{"path": rel}, nil

	case "rename":
		if req.Src == "" || req.Dst == "" || req.Path != "" || req.Dir != "" || req.TrashID != "" {
			return f.fail(errObj("invalid_params", "rename requires src and dst"))
		}
		srcRel, pe := validateUserRel(req.Src)
		if pe != nil {
			return f.fail(pe)
		}
		dstRel, pe := validateUserRel(req.Dst)
		if pe != nil {
			return f.fail(pe)
		}
		if _, err := f.Root.Lstat(srcRel, false); err != nil {
			return f.fail(pathErr(err))
		}
		if pe := f.requireParentDir(dstRel); pe != nil {
			return f.fail(pe)
		}
		if err := f.Root.RenameRelNoReplace(srcRel, dstRel); err != nil {
			return f.fail(pathErr(err))
		}
		f.auditEvent("fileop_rename", "ok", srcRel+" -> "+dstRel)
		return map[string]any{"src": srcRel, "dst": dstRel}, nil

	case "copy":
		if req.Src == "" || req.Dst == "" || req.Path != "" || req.Dir != "" || req.TrashID != "" {
			return f.fail(errObj("invalid_params", "copy requires src and dst"))
		}
		return f.copyFile(req.Src, req.Dst)

	case "delete":
		if req.Path == "" || req.Src != "" || req.Dst != "" || req.Dir != "" || req.TrashID != "" {
			return f.fail(errObj("invalid_params", "delete requires only path"))
		}
		rel, pe := validateUserRel(req.Path)
		if pe != nil {
			return f.fail(pe)
		}
		fi, err := f.Root.Lstat(rel, false)
		if err != nil {
			return f.fail(pathErr(err))
		}
		if fi.IsDir() {
			// Root.Remove only removes empty directories.
		} else if !fi.Mode().IsRegular() {
			return f.fail(errObj("not_regular", "refusing to delete non-regular file"))
		}
		if err := f.Root.HostRemove(rel); err != nil {
			return f.fail(pathErr(err))
		}
		f.auditEvent("fileop_delete", "ok", rel)
		return map[string]any{"path": rel}, nil

	case "trash":
		if req.Path == "" || req.Src != "" || req.Dst != "" || req.Dir != "" || req.TrashID != "" {
			return f.fail(errObj("invalid_params", "trash requires only path"))
		}
		return f.trash(req.Path)

	case "restore":
		if req.TrashID == "" || req.Path != "" || req.Src != "" || req.Dst != "" || req.Dir != "" {
			return f.fail(errObj("invalid_params", "restore requires only trash_id"))
		}
		return f.restore(req.TrashID)

	case "list_trash":
		if req.Dir == "" && req.Path != "" {
			// allow explicit empty dir only via dir field
		}
		if req.Path != "" || req.Src != "" || req.Dst != "" || req.TrashID != "" {
			return f.fail(errObj("invalid_params", "list_trash requires only dir"))
		}
		return f.listTrash(req.Dir)

	default:
		return f.fail(errObj("invalid_params", "unknown fileop %q", req.Op))
	}
}

func (f *FileOp) copyFile(srcPath, dstPath string) (map[string]any, *ErrObj) {
	srcRel, pe := validateUserRel(srcPath)
	if pe != nil {
		return f.fail(pe)
	}
	dstRel, pe := validateUserRel(dstPath)
	if pe != nil {
		return f.fail(pe)
	}
	srcFile, srcInfo, err := f.Root.OpenRead(srcRel)
	if err != nil {
		var pathsafeErr *pathsafe.Error
		if errors.As(err, &pathsafeErr) && pathsafeErr.Code == "not_regular" {
			return f.fail(errObj("directory_copy_unsupported", "copy supports regular files only"))
		}
		return f.fail(pathErr(err))
	}
	defer srcFile.Close()
	if srcInfo.IsDir() {
		return f.fail(errObj("directory_copy_unsupported", "copy supports regular files only"))
	}
	if srcInfo.Size() > f.MaxCopyBytes {
		return f.fail(errObj("size_exceeded", "source exceeds maximum copy size"))
	}
	if pe := f.requireParentDir(dstRel); pe != nil {
		return f.fail(pe)
	}
	exists, lerr := f.Root.Exists(dstRel, false)
	if lerr != nil {
		return f.fail(pathErr(lerr))
	}
	if exists {
		return f.fail(errObj("destination_exists", "destination already exists"))
	}
	dstDir, dstName := splitRel(dstRel)
	uuid, uerr := randomUUID(f.Rand)
	if uerr != nil {
		return f.fail(errObj("io_error", "random source failed"))
	}
	tempName := pathsafe.TempPrefix + uuid
	tempRel := tempName
	if dstDir != "" {
		tempRel = dstDir + "/" + tempName
	}
	temp, oerr := f.Root.OpenInternalFile(tempRel, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if oerr != nil {
		return f.fail(errObj("io_error", "create temp failed: %v", oerr))
	}
	cleanup := func() {
		_ = temp.Close()
		_ = f.Root.RemoveInternal(tempRel)
	}
	h := sha256.New()
	n, cerr := io.Copy(io.MultiWriter(temp, h), io.LimitReader(srcFile, f.MaxCopyBytes+1))
	if cerr != nil {
		cleanup()
		if strings.Contains(strings.ToLower(cerr.Error()), "no space") {
			return f.fail(errObj("no_space", "no space left on device"))
		}
		return f.fail(errObj("io_error", "copy failed: %v", cerr))
	}
	if n > f.MaxCopyBytes {
		cleanup()
		return f.fail(errObj("size_exceeded", "source exceeds maximum copy size"))
	}
	// Verify the source did not change during the copy.
	curInfo, lerr2 := f.Root.Lstat(srcRel, false)
	if lerr2 != nil || curInfo.Size() != srcInfo.Size() || !curInfo.ModTime().Equal(srcInfo.ModTime()) {
		cleanup()
		return f.fail(errObj("source_changed", "source changed during copy"))
	}
	if n != srcInfo.Size() {
		cleanup()
		return f.fail(errObj("source_changed", "source size changed during copy"))
	}
	if err := temp.Sync(); err != nil && !strings.Contains(strings.ToLower(err.Error()), "invalid") {
		cleanup()
		return f.fail(errObj("io_error", "fsync temp failed"))
	}
	if err := temp.Chmod(0o600); err != nil && !errors.Is(err, os.ErrInvalid) {
		// best effort on platforms without POSIX chmod
	}
	if err := temp.Close(); err != nil {
		_ = f.Root.RemoveInternal(tempRel)
		return f.fail(errObj("io_error", "close temp failed"))
	}
	// Publish atomically with no overwrite.
	if rerr := f.Root.RenameNoReplace(dstDir, tempName, dstName); rerr != nil {
		_ = f.Root.RemoveInternal(tempRel)
		return f.fail(pathErr(rerr))
	}
	_ = f.Root.SyncDirRel(dstDir)
	f.auditEvent("fileop_copy", "ok", srcRel+" -> "+dstRel)
	return map[string]any{"src": srcRel, "dst": dstRel, "bytes": n, "sha256": hex.EncodeToString(h.Sum(nil))}, nil
}

func encodeTrashToken(dir, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(dir + "\x00" + id))
}

func decodeTrashToken(token string) (dir, id string, pe *ErrObj) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", "", errObj("invalid_params", "invalid trash_id")
	}
	parts := strings.SplitN(string(raw), "\x00", 2)
	if len(parts) != 2 || !trashIDRe.MatchString(parts[1]) {
		return "", "", errObj("invalid_params", "invalid trash_id")
	}
	d, derr := pathsafe.ValidateRel(parts[0], true)
	if derr != nil {
		return "", "", errObj("invalid_params", "invalid trash_id")
	}
	return d, parts[1], nil
}

func (f *FileOp) trash(path string) (map[string]any, *ErrObj) {
	rel, pe := validateUserRel(path)
	if pe != nil {
		return f.fail(pe)
	}
	fi, err := f.Root.Lstat(rel, false)
	if err != nil {
		return f.fail(pathErr(err))
	}
	dir, base := splitRel(rel)
	trashDirRel := TrashDirName
	if dir != "" {
		trashDirRel = dir + "/" + TrashDirName
	}
	// Ensure the hidden host-managed trash directory exists.
	if tfi, lerr := f.Root.HostLstat(trashDirRel); lerr != nil {
		var pErr *pathsafe.Error
		if errors.As(lerr, &pErr) && pErr.Code == "not_found" {
			if mkerr := f.Root.HostMkdir(trashDirRel, 0o700); mkerr != nil {
				return f.fail(pathErr(mkerr))
			}
		} else {
			return f.fail(pathErr(lerr))
		}
	} else if !tfi.IsDir() {
		return f.fail(errObj("path_invalid", "trash location is not a real directory"))
	}
	id, rerr := randomHex(f.Rand, 16)
	if rerr != nil {
		return f.fail(errObj("io_error", "random source failed"))
	}
	now := f.now().UTC()
	entryName := strconv.FormatInt(now.UnixNano(), 10) + "-" + id
	entryRel := trashDirRel + "/" + entryName
	if err := f.Root.HostMkdir(entryRel, 0o700); err != nil {
		return f.fail(pathErr(err))
	}
	kind := "file"
	if fi.IsDir() {
		kind = "dir"
	}
	meta := trashMeta{TrashID: id, OriginalName: base, OriginalDir: dir, TrashedAt: now.Format(time.RFC3339Nano), Kind: kind}
	metaBytes, _ := json.MarshalIndent(meta, "", "  ")
	metaAbs, aerr := f.Root.HostAbs(entryRel + "/.ownmesh-trash-meta.json")
	if aerr != nil {
		_ = f.Root.HostRemove(entryRel)
		return f.fail(pathErr(aerr))
	}
	if werr := store.WriteFileAtomicWorkspace(metaAbs, metaBytes, 0o600); werr != nil {
		_ = f.Root.HostRemove(entryRel)
		return f.fail(errObj("io_error", "write trash metadata failed"))
	}
	if rerr := f.Root.HostRenameNoReplace(rel, entryRel+"/"+base); rerr != nil {
		_ = f.Root.HostRemove(entryRel + "/.ownmesh-trash-meta.json")
		_ = f.Root.HostRemove(entryRel)
		return f.fail(pathErr(rerr))
	}
	token := encodeTrashToken(dir, id)
	f.auditEvent("fileop_trash", "ok", rel)
	return map[string]any{"trash_id": token, "original_path": rel}, nil
}

func (f *FileOp) findTrashEntry(dir, id string) (entryRel string, meta trashMeta, pe *ErrObj) {
	trashDirRel := TrashDirName
	if dir != "" {
		trashDirRel = dir + "/" + TrashDirName
	}
	ents, err := f.Root.HostReadDir(trashDirRel)
	if err != nil {
		return "", meta, errObj("not_found", "trash entry not found")
	}
	suffix := "-" + id
	match := ""
	for _, ent := range ents {
		name := ent.Name()
		if !strings.HasSuffix(name, suffix) {
			continue
		}
		prefix := strings.TrimSuffix(name, suffix)
		if prefix == "" {
			continue
		}
		digits := true
		for _, r := range prefix {
			if r < '0' || r > '9' {
				digits = false
				break
			}
		}
		if digits {
			if match != "" {
				return "", meta, errObj("invalid_params", "ambiguous trash_id")
			}
			match = name
		}
	}
	if match == "" {
		return "", meta, errObj("not_found", "trash entry not found")
	}
	entryRel = trashDirRel + "/" + match
	fi, lerr := f.Root.HostLstat(entryRel)
	if lerr != nil || !fi.IsDir() {
		return "", meta, errObj("not_found", "trash entry not found")
	}
	metaFile, _, oerr := f.Root.HostOpenRead(entryRel + "/.ownmesh-trash-meta.json")
	if oerr != nil {
		return "", meta, errObj("io_error", "trash metadata unavailable")
	}
	defer metaFile.Close()
	data, rerr := io.ReadAll(io.LimitReader(metaFile, 64*1024))
	if rerr != nil {
		return "", meta, errObj("io_error", "read trash metadata failed")
	}
	if derr := DecodeRequest(data, &meta); derr != nil {
		return "", meta, errObj("io_error", "trash metadata is corrupt")
	}
	if meta.TrashID != id || meta.OriginalDir != dir || pathsafe.ValidateName(meta.OriginalName) != nil {
		return "", meta, errObj("io_error", "trash metadata mismatch")
	}
	return entryRel, meta, nil
}

func (f *FileOp) restore(token string) (map[string]any, *ErrObj) {
	dir, id, pe := decodeTrashToken(token)
	if pe != nil {
		return f.fail(pe)
	}
	entryRel, meta, pe := f.findTrashEntry(dir, id)
	if pe != nil {
		return f.fail(pe)
	}
	destRel := meta.OriginalName
	if dir != "" {
		destRel = dir + "/" + meta.OriginalName
	}
	exists, lerr := f.Root.Exists(destRel, false)
	if lerr != nil {
		return f.fail(pathErr(lerr))
	}
	if exists {
		return f.fail(errObj("destination_exists", "original location is occupied"))
	}
	if rerr := f.Root.HostRenameNoReplace(entryRel+"/"+meta.OriginalName, destRel); rerr != nil {
		return f.fail(pathErr(rerr))
	}
	_ = f.Root.HostRemove(entryRel + "/.ownmesh-trash-meta.json")
	_ = f.Root.HostRemove(entryRel)
	f.auditEvent("fileop_restore", "ok", destRel)
	return map[string]any{"trash_id": token, "path": destRel}, nil
}

func (f *FileOp) listTrash(dir string) (map[string]any, *ErrObj) {
	normDir, err := pathsafe.ValidateRel(dir, true)
	if err != nil {
		return f.fail(pathErr(err))
	}
	trashDirRel := TrashDirName
	if normDir != "" {
		trashDirRel = normDir + "/" + TrashDirName
	}
	entries := []map[string]any{}
	ents, rerr := f.Root.HostReadDir(trashDirRel)
	if rerr != nil {
		var pathsafeErr *pathsafe.Error
		if errors.As(rerr, &pathsafeErr) && pathsafeErr.Code == "not_found" {
			return map[string]any{"entries": entries}, nil
		}
		return f.fail(pathErr(rerr))
	}
	for _, ent := range ents {
		if !ent.IsDir() {
			continue
		}
		name := ent.Name()
		idx := strings.IndexByte(name, '-')
		if idx <= 0 || idx >= len(name)-1 {
			continue
		}
		id := name[idx+1:]
		if !trashIDRe.MatchString(id) {
			continue
		}
		entryRel := trashDirRel + "/" + name
		mf, _, oerr := f.Root.HostOpenRead(entryRel + "/.ownmesh-trash-meta.json")
		if oerr != nil {
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(mf, 64*1024))
		_ = mf.Close()
		var meta trashMeta
		if DecodeRequest(data, &meta) != nil || meta.TrashID != id || meta.OriginalDir != normDir {
			continue
		}
		entries = append(entries, map[string]any{
			"trash_id":      encodeTrashToken(normDir, id),
			"original_name": meta.OriginalName,
			"trashed_at":    meta.TrashedAt,
			"kind":          meta.Kind,
		})
	}
	return map[string]any{"entries": entries}, nil
}

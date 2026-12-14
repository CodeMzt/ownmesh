//go:build windows

package fsutil

import "os"

// prepareReplace clears the read-only attribute of an existing destination so
// os.Rename can replace it on Windows. POSIX rename has no such restriction.
func prepareReplace(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode().Perm()&0o200 == 0 {
		return os.Chmod(path, fi.Mode().Perm()|0o200)
	}
	return nil
}

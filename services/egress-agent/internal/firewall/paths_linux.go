//go:build linux

package firewall

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// TrustedInputs rejects links, FIFOs and paths replaceable by a service UID.
// The host checker calls it before opening either input, including the first.
func TrustedInputs(paths ...string) error {
	for _, file := range paths {
		if !filepath.IsAbs(file) || filepath.Clean(file) != file {
			return errors.New("firewall: expected a clean absolute config path")
		}
		for p := file; ; p = filepath.Dir(p) {
			info, err := os.Lstat(p)
			if err != nil {
				return errors.New("firewall: inaccessible config path")
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != 0 || info.Mode().Perm()&0022 != 0 ||
				(p == file && !info.Mode().IsRegular()) || (p != file && !info.IsDir()) {
				return errors.New("firewall: config and all parent directories must be root-owned and protected")
			}
			if p == "/" {
				break
			}
		}
	}
	return nil
}

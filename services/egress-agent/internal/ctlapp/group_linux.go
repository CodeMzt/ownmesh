//go:build linux

package ctlapp

import (
	"fmt"
	"os"
	"syscall"
)

// chgrpIfNeeded sets the group of path to gid when it differs. The caller must
// own path and be a member of gid (egress-ctl belongs to ownmesh-egress).
func chgrpIfNeeded(path string, gid int) error {
	if gid <= 0 {
		return nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Gid) == gid {
		return nil
	}
	if err := os.Chown(path, -1, gid); err != nil {
		return fmt.Errorf("chgrp %s to gid %d: %w", path, gid, err)
	}
	return nil
}

//go:build linux

package config

import "os"

// chownGroup changes only the group of path. On Linux the owner of a file may
// change its group to any group of which it is a member.
func chownGroup(path string, gid int) error {
	return os.Chown(path, -1, gid)
}

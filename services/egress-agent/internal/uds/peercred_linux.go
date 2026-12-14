//go:build linux

package uds

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

type defaultPeerUIDProvider struct{}

// PeerUID returns the peer's effective UID using SO_PEERCRED on Linux.
func (defaultPeerUIDProvider) PeerUID(conn net.Conn) (uint32, bool, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, false, fmt.Errorf("uds: not a unix connection: %T", conn)
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false, err
	}
	var (
		cred    *unix.Ucred
		credErr error
	)
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, false, err
	}
	if credErr != nil {
		return 0, false, credErr
	}
	return cred.Uid, true, nil
}

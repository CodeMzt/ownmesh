//go:build linux

package uds

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/testutil"
)

// checkOwnPeer exercises the real SO_PEERCRED path (Linux-only): the process's
// own UID is accepted and a different expected UID is rejected.
func checkOwnPeer(t *testing.T, _ string) error {
	t.Helper()
	sock := filepath.Join(testutil.ShortDir(t, "omp-"), "p.sock")
	ln, err := Listen(sock, 0o660)
	if err != nil {
		return err
	}
	defer ln.Close()
	go func() {
		c, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		_, _ = c.Write([]byte("x"))
		time.Sleep(100 * time.Millisecond)
		_ = c.Close()
	}()
	conn, err := Dial(sock, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	uid := uint32(os.Getuid())
	if err := (Checker{ExpectedUID: uid}).Check(conn); err != nil {
		return err
	}
	if err := (Checker{ExpectedUID: uid + 1}).Check(conn); err == nil {
		return errors.New("SO_PEERCRED accepted a mismatched expected UID")
	}
	// Wrong actual UID (provider returns uid+1) vs expected uid must reject.
	if err := (Checker{ExpectedUID: uid, Provider: PeerUIDFunc(func(c net.Conn) (uint32, bool, error) {
		return uid + 1, true, nil
	})}).Check(conn); err == nil {
		return errors.New("checker accepted wrong synthetic UID")
	}
	return nil
}

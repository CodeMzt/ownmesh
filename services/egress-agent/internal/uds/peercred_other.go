//go:build !linux

package uds

import "net"

type defaultPeerUIDProvider struct{}

// PeerUID reports unsupported on non-Linux platforms. Production callers
// configured with an expected UID therefore fail closed; tests inject a
// synthetic PeerUIDProvider instead.
func (defaultPeerUIDProvider) PeerUID(net.Conn) (uint32, bool, error) {
	return 0, false, ErrPeerUnsupported
}

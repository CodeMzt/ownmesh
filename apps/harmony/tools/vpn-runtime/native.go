// SPDX-License-Identifier: GPL-3.0-or-later
//go:build openharmony && cgo

package main

/*
#include <stddef.h>
#include <string.h>

static int om_bounded_len(const char *s, size_t limit, size_t *out) {
	if (s == NULL) return 0;
	size_t n = strnlen(s, limit + 1);
	if (n > limit) return 0;
	*out = n;
	return 1;
}
*/
import "C"

func readBounded(s *C.char, limit C.size_t) (string, bool) {
	var n C.size_t
	if C.om_bounded_len(s, limit, &n) == 0 {
		return "", false
	}
	return C.GoStringN(s, C.int(n)), true
}

//export ownmesh_vpn_start
func ownmesh_vpn_start(config *C.char, tunFd C.int, workDir *C.char, iface *C.char, tunName *C.char, netID C.int) C.int {
	cfg, ok := readBounded(config, maxConfigBytes)
	if !ok {
		return rcInvalidInput
	}
	dir, ok := readBounded(workDir, maxPathBytes)
	if !ok {
		return rcInvalidInput
	}
	ifName, ok := readBounded(iface, maxNameBytes)
	if !ok {
		return rcInvalidInput
	}
	tName, ok := readBounded(tunName, maxNameBytes)
	if !ok {
		return rcInvalidInput
	}
	return C.int(startVPN(cfg, int(tunFd), dir, ifName, tName, int(netID)))
}

//export ownmesh_vpn_ready
func ownmesh_vpn_ready() (ready C.int) {
	defer func() {
		if recover() != nil {
			ready = 0
		}
	}()
	if vpnReady() {
		return 1
	}
	return 0
}

//export ownmesh_vpn_stop
func ownmesh_vpn_stop() {
	stopVPN()
}

func main() {}

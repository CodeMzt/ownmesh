// SPDX-License-Identifier: GPL-3.0-or-later
//go:build openharmony && cgo

package main

/*
#cgo LDFLAGS: -lnet_connection
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <network/netmanager/net_connection.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int32_t om_bind_socket(int32_t fd, int32_t net_id) {
	NetConn_NetHandle handle = {0};
	handle.netId = net_id;
	return OH_NetConn_BindSocket(fd, &handle);
}

static int om_dup_cloexec(int fd) {
	if (fd < 0) return -1;
	return fcntl(fd, F_DUPFD_CLOEXEC, 0);
}

static int om_mtu(int fd, const char *name) {
	struct ifreq req = {0};
	strncpy(req.ifr_name, name, IFNAMSIZ - 1);
	if (ioctl(fd, SIOCGIFMTU, &req) < 0) return 1280;
	return req.ifr_mtu;
}

static int om_address(struct ifaddrs *it, char *out) {
	if (!it->ifa_addr) return 0;
	int family = it->ifa_addr->sa_family;
	const void *addr = NULL, *mask = NULL;
	int size = 0;
	if (family == AF_INET) {
		addr = &((struct sockaddr_in *)it->ifa_addr)->sin_addr;
		size = 4;
		if (it->ifa_netmask) mask = &((struct sockaddr_in *)it->ifa_netmask)->sin_addr;
	} else if (family == AF_INET6) {
		addr = &((struct sockaddr_in6 *)it->ifa_addr)->sin6_addr;
		size = 16;
		if (it->ifa_netmask) mask = &((struct sockaddr_in6 *)it->ifa_netmask)->sin6_addr;
	} else {
		return 0;
	}
	if (!inet_ntop(family, addr, out, INET6_ADDRSTRLEN)) return 0;
	int prefix = 0;
	if (mask) {
		const unsigned char *bytes = mask;
		for (int i = 0; i < size; i++) {
			unsigned char b = bytes[i];
			for (int bit = 7; bit >= 0; bit--) {
				if (b & (1 << bit)) prefix++;
			}
		}
	} else {
		prefix = size * 8;
	}
	return prefix + 1;
}
*/
import "C"

import (
	"errors"
	"fmt"

	"github.com/sagernet/sing-box/experimental/libbox"
)

func bindPhysicalSocket(fd, netID int32) error {
	if fd < 0 || netID <= 0 {
		return errors.New("invalid socket bind args")
	}
	if code := C.om_bind_socket(C.int32_t(fd), C.int32_t(netID)); code != 0 {
		return fmt.Errorf("bind failed (%d)", int32(code))
	}
	return nil
}

func dupTunFd(fd int) (int, error) {
	dup := int(C.om_dup_cloexec(C.int(fd)))
	if dup < 0 {
		return -1, errors.New("dup failed")
	}
	return dup, nil
}

func closeFd(fd int) {
	if fd >= 0 {
		_ = C.close(C.int(fd))
	}
}

// Use libc getifaddrs/freeifaddrs directly (adapted from singbox_harmony under
// GPL-3.0-or-later) to avoid leaking allocations in the OHOS Go fork.
func nativeInterfaces() ([]*libbox.NetworkInterface, error) {
	var all *C.struct_ifaddrs
	if C.getifaddrs(&all) != 0 {
		return nil, errors.New("getifaddrs failed")
	}
	defer C.freeifaddrs(all)
	fd := C.socket(C.AF_INET, C.SOCK_DGRAM, 0)
	if fd < 0 {
		return nil, errors.New("ioctl socket failed")
	}
	defer C.close(fd)
	byName := map[string]*libbox.NetworkInterface{}
	result := []*libbox.NetworkInterface{}
	for it := all; it != nil; it = it.ifa_next {
		name := C.GoString(it.ifa_name)
		item := byName[name]
		if item == nil {
			idx := int32(C.if_nametoindex(it.ifa_name))
			if idx == 0 {
				continue
			}
			item = &libbox.NetworkInterface{
				Name:      name,
				Index:     idx,
				MTU:       int32(C.om_mtu(fd, it.ifa_name)),
				Flags:     int32(it.ifa_flags),
				Type:      libbox.InterfaceTypeOther,
				Addresses: &stringIterator{},
				DNSServer: &stringIterator{},
				Gateway:   &stringIterator{},
			}
			byName[name] = item
			result = append(result, item)
		}
		var addr [C.INET6_ADDRSTRLEN]C.char
		if prefix := C.om_address(it, &addr[0]); prefix > 0 {
			itList := item.Addresses.(*stringIterator)
			itList.values = append(itList.values, fmt.Sprintf("%s/%d", C.GoString(&addr[0]), int(prefix)-1))
		}
	}
	return result, nil
}

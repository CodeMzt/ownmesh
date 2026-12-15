// SPDX-License-Identifier: GPL-3.0-or-later
// This diagnostic accepts only the output of prepareMobileProfile. It cannot
// authenticate a bundle, launch a service, or make a VPN connection.
package main

import (
	"encoding/json"
	"sync"
	"unicode/utf8"

	"github.com/sagernet/sing-box/experimental/libbox"
)

const (
	maxProfile = 262144
	valid      = 0
	rejected   = 1
	invalid    = 2
	internal   = 3
)

var checkLock sync.Mutex

func checkConfig(data []byte) (status int) {
	if len(data) == 0 || len(data) > maxProfile || !utf8.Valid(data) {
		return invalid
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil || len(root) != 5 {
		return invalid
	}
	for _, key := range []string{"endpoints", "inbounds", "outbounds", "dns", "route"} {
		if _, ok := root[key]; !ok {
			return invalid
		}
	}
	checkLock.Lock()
	defer checkLock.Unlock()
	defer func() {
		if recover() != nil {
			status = internal
		}
	}()
	// No serialization, default profile, or TUN / DNS rewrite. The libbox
	// error can contain input data. Return only a numeric result.
	if err := libbox.CheckConfig(string(data)); err != nil {
		return rejected
	}
	return valid
}

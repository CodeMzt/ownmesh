// SPDX-License-Identifier: GPL-3.0-or-later

//go:build cgo && !(openharmony && ownmesh_huks) && (!android || ownmesh_no_ssh)

package main

import "ownmesh/remote-go/pkg/remote"

func defaultRFBDeps() remote.RFBDeps {
	return remote.RFBDeps{}
}

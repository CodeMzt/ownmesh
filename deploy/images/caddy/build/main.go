// SPDX-License-Identifier: GPL-3.0-or-later
// OwnMesh Caddy entrypoint: stock Caddy standard modules plus the pinned
// rfc2136 DNS-01 provider compiled from the repository's go.mod/go.sum.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/caddy-dns/rfc2136"
)

func main() {
	caddycmd.Main()
}

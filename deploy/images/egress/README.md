# Egress images

The core image contains `egress-ctl`, `egress-proxy` and the installed
`ownmesh-hy2-auth` alias. Select the separate data-plane build for integration
with the two upstream servers. Build from the repository root on Linux.

```sh
docker build -t ownmesh-local/egress:core -f deploy/images/egress/Dockerfile .
docker build -t ownmesh-local/egress:dev -f deploy/images/egress/Dockerfile.dataplane .
```

The first build uses Go 1.24.5. The second uses a digest-pinned Go 1.26.12
builder. `build-upstreams.sh` checks the architecture-specific SHA-256 for
Hysteria 2 `app/v2.14.0` and its license, verifies the GOST `v3.3.3` source
archive, verifies the pinned `go-gost/x` dependency and checks the output
digests after the UDP accounting and session termination patches. It records
the licenses, patches, GOST module inventory and built binary digests under
`/usr/share/doc/ownmesh/egress/`. The GOST version string is
`3.3.3-ownmesh.2`. The repository carries no server executable.

## Upgrading session revocation

Update the data-plane image and `egress-ctl` together before upgrading the
control plane. Preserve `X-OwnMesh-Egress-Generation` on internal auth
responses. New proxy connections use a device-specific generation so that
late cleanup cannot close a fresh login after password rotation or re-enable.
Legacy sessions use the bare device ID. During a mixed-version upgrade,
avoid re-enabling devices until the old authorization path has drained.

Check for pending `egress_kick` jobs after upgrading. An old or unavailable
proxy keeps cleanup pending. No listener is restarted. The controller checks
once per second and verifies closure again outside the authentication window.
Hysteria 2 consumes one kick per client ID on traffic. Multiple connections
may need multiple checks, and idle clients may remain online until they send
or receive traffic. New authentication is denied immediately on revocation.

For an offline data-plane build, keep the digest-pinned builder or set
`GOST_BUILD_IMAGE` to a trusted equivalent with the same exact Go toolchain,
pass a read-only source directory as the named build context `sources`
(`--build-context sources=<dir>` containing `hysteria` and
`gost-3.3.3.tgz`), set `OWNMESH_SOURCES=/sources`, and point `GOPROXY` at a
local Go module proxy/file tree (for example `GOPROXY=file:///path/to/proxy`)
with `GOSUMDB=off`; `go.sum` still authenticates every module. The default
`sources` stage is an empty scratch context, so the normal online build is
unchanged. `build-upstreams.sh` runs `go mod download` for the complete GOST
module graph and `go mod verify` before the `-mod=readonly` build. The same
input checks run offline. Production image digests, SBOMs and release
signatures are separate release checks.

## Isolation requirements

* Install and test the validated per-UID firewall plan in the intended network
  namespace before starting either upstream listener. Neither service needs
  permission to administer the network. Do not apply the test rules to a
  workstation or use the upstream programs as standalone public proxies.
* `egress-ctl` runs as 10003. It owns the control credentials, metrics token
  and TLS tree. Its metrics directory is 0700. The metrics certificate and
  the HY2 certificate have separate pins. Authenticated `/traffic` returns the
  cumulative counters and recent samples. `/metrics` returns Prometheus text.
* `egress-proxy` runs as 10002. It receives only the read-only HY2 TLS mount
  and the shared runtime directory. Its image-side TLS parent grants traversal
  to GID 10002. The supplemental GID is selected at deploy time. The HY2
  authentication helper lives on the immutable image so the runtime mount
  can remain `noexec`.
* SOCKS and UDP relay bind to the adopted overlay IPv4 address. Both upstream
  statistics listeners are loopback-only with independent credentials
  (HY2 at `127.0.0.1:21090`, GOST at `127.0.0.1:21091`).
  Auth adapters use Unix sockets with peer-UID checks. The proxy listens at
  `/run/ownmesh/egress/proxy/control.sock` (0660) for reloads and has no
  control-plane service or metrics token.

## Disposable integration test

`Dockerfile.probe` adds iproute2, nftables and a matching Hysteria client to
a dedicated test image. It is never a service image. See the
[Linux verification report](../../../docs/reviews/linux-integration-report-4.md)
for the exact disposable network, fixtures, build arguments and observed scope.

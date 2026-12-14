# Vendored GOST authenticator plugin proto (MIT)

Files in this directory are copied **unmodified** from
`github.com/go-gost/plugin@v0.8.1` (`auth/proto/auth.pb.go`,
`auth_grpc.pb.go`, `auth.proto`, `LICENSE`), the plugin module pinned by
GOST v3.3.3 (`contracts/version.json`).

Reason for vendoring: `go-gost/plugin` v0.8.1 declares `go 1.26.0` while this
module is built with the pinned OwnMesh toolchain Go 1.24.5. The generated code
only requires gRPC-Go v1.32+ (`grpc.SupportPackageIsVersion7`) and
`google.golang.org/protobuf`, so it compiles and interoperates with the pinned
toolchain.

Upstream license: MIT, Copyright (c) 2016 ginuerzh (see `LICENSE`).

Wire contract used by GOST's gRPC auther plugin
(`github.com/go-gost/x/auth/plugin.NewGRPCPlugin`):

* service `proto.Authenticator`, method `Authenticate`
* request `AuthenticateRequest{username, password, client, service, client_cn, client_san, client_cert_fingerprint}`
* reply `AuthenticateReply{ok, id}`

`egress-ctl` serves this on `/run/ownmesh/egress/gost-auth.sock`; the proxy
configures GOST with `plugin: {type: grpc, addr: unix:///run/ownmesh/egress/gost-auth.sock}`.

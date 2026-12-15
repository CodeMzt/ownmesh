# syntax=docker/dockerfile:1
# OwnMesh egress image — dual-entrypoint image for egress-proxy (UID 10002) and egress-ctl (UID 10003).
# The Go services are built from services/egress-agent. Pinned Hysteria 2 (app/v2.14.0) and
# GOST (v3.3.3) binaries are not vendored in this repository; see deploy/images/egress/README.md
# for how the pinned binaries and SHA-256 checksums are added. Without them the proxy exits with
# a clear diagnostic (the control/metrics side still starts and reports the proxy unavailable).
# Build context: repository root.
ARG GO_BUILD_IMAGE=golang:1.24.5-bookworm
ARG EGRESS_BASE_IMAGE=debian:bookworm-slim

FROM ${GO_BUILD_IMAGE} AS builder
WORKDIR /src
COPY services/egress-agent/go.mod services/egress-agent/go.sum ./
RUN go mod download
COPY services/egress-agent/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/egress-ctl ./cmd/egress-ctl \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/egress-proxy ./cmd/egress-proxy

FROM ${EGRESS_BASE_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system --gid 10002 egress-proxy \
 && useradd --system --uid 10002 --gid 10002 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin egress-proxy \
 && groupadd --system --gid 10003 egress-ctl \
 && useradd --system --uid 10003 --gid 10003 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin egress-ctl \
 && groupadd --system --gid 10004 ownmesh-egress \
 && usermod -aG ownmesh-egress egress-proxy \
 && usermod -aG ownmesh-egress egress-ctl \
 && mkdir -p /etc/ownmesh/egress /run/ownmesh/egress /run/ownmesh/egress/proxy \
             /var/lib/ownmesh/egress-tls/hy2 /var/lib/ownmesh/egress-tls/metrics /var/lib/ownmesh/egress-state \
             /run/secrets /usr/local/libexec/ownmesh \
 && chown 10003:10004 /run/ownmesh/egress && chmod 0750 /run/ownmesh/egress \
 && chown 10002:10004 /run/ownmesh/egress/proxy && chmod 0750 /run/ownmesh/egress/proxy \
 && chown 10003:10004 /var/lib/ownmesh/egress-tls && chmod 0750 /var/lib/ownmesh/egress-tls \
 && chown 10003:10004 /var/lib/ownmesh/egress-tls/hy2 && chmod 0750 /var/lib/ownmesh/egress-tls/hy2 \
 && chown 10003:10003 /var/lib/ownmesh/egress-tls/metrics && chmod 0700 /var/lib/ownmesh/egress-tls/metrics \
 && chown 10003:10003 /var/lib/ownmesh/egress-state

COPY --from=builder /out/egress-ctl /usr/local/libexec/ownmesh/egress-ctl
COPY --from=builder /out/egress-proxy /usr/local/libexec/ownmesh/egress-proxy
COPY deploy/images/egress/bin/ownmesh-egress-proxy /usr/local/bin/ownmesh-egress-proxy
COPY deploy/images/egress/bin/ownmesh-egress-ctl /usr/local/bin/ownmesh-egress-ctl
COPY deploy/images/egress/bin/egress-health /usr/local/bin/egress-health
RUN chmod 0755 /usr/local/libexec/ownmesh/egress-ctl /usr/local/libexec/ownmesh/egress-proxy \
    /usr/local/bin/ownmesh-egress-proxy /usr/local/bin/ownmesh-egress-ctl /usr/local/bin/egress-health

# Pinned real binaries go here when vendored into the build context (see README):
#   /usr/local/libexec/ownmesh/hysteria   (Hysteria 2 app/v2.14.0, checksum verified in build)
#   /usr/local/libexec/ownmesh/gost       (GOST v3.3.3, checksum verified in build)

USER 10003:10003
ENTRYPOINT ["/usr/local/bin/ownmesh-egress-ctl"]
CMD ["--config", "/etc/ownmesh/egress/egress-ctl.toml"]

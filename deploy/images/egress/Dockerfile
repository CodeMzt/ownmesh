# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# OwnMesh egress image — dual-entrypoint image for egress-proxy (UID 10002) and egress-ctl (UID 10003).
# This core target has no public proxy binaries. Dockerfile.dataplane adds
# verified upstreams after a separate build step. See README.md for the network prerequisites.
# Build context: repository root.
ARG GO_BUILD_IMAGE=golang:1.24.5-bookworm@sha256:ef8c5c733079ac219c77edab604c425d748c740d8699530ea6aced9de79aea40
ARG EGRESS_BASE_IMAGE=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
ARG GOPROXY=https://proxy.golang.org,direct
ARG GOSUMDB=sum.golang.org
ARG SOURCE_DATE_EPOCH=0

FROM ${GO_BUILD_IMAGE} AS builder
ARG GOPROXY
ARG GOSUMDB
ENV GOFLAGS=-mod=readonly \
    GOTOOLCHAIN=local \
    GOPROXY=${GOPROXY} \
    GOSUMDB=${GOSUMDB}
WORKDIR /src
COPY --chown=0:0 --chmod=0644 services/egress-agent/go.mod services/egress-agent/go.sum ./
RUN go mod download
COPY --chown=0:0 --chmod=u=rwX,go=rX services/egress-agent/ ./
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/egress-ctl ./cmd/egress-ctl \
 && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/egress-proxy ./cmd/egress-proxy

FROM ${EGRESS_BASE_IMAGE}
ARG SOURCE_DATE_EPOCH=0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Only the controller mounts the complete TLS tree. The proxy sees the image
# parent and a read-only hy2 child mount. Use its primary GID for traversal
# because the deployment's supplemental GID is chosen at runtime.
RUN export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}" \
 && groupadd --system --gid 10002 egress-proxy \
 && useradd --system --no-log-init --uid 10002 --gid 10002 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin egress-proxy \
 && groupadd --system --gid 10003 egress-ctl \
 && useradd --system --no-log-init --uid 10003 --gid 10003 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin egress-ctl \
 && groupadd --system --gid 10004 ownmesh-egress \
 && usermod -aG ownmesh-egress egress-proxy \
 && usermod -aG ownmesh-egress egress-ctl \
 && day="$((SOURCE_DATE_EPOCH / 86400))" \
 && for sf in /etc/shadow /etc/shadow-; do \
      if [ -f "$sf" ]; then \
        awk -F: -v OFS=: -v d="$day" '(($1=="egress-proxy" || $1=="egress-ctl") && $3 ~ /^[0-9]+$/){ $3=d } { print }' "$sf" > /tmp/shadow.new \
        && test -s /tmp/shadow.new \
        && cat /tmp/shadow.new > "$sf" \
        && rm -f /tmp/shadow.new; \
      fi; \
    done \
 && mkdir -p /etc/ownmesh/egress /run/ownmesh/egress /run/ownmesh/egress/proxy \
             /var/lib/ownmesh/egress-tls/hy2 /var/lib/ownmesh/egress-tls/metrics /var/lib/ownmesh/egress-state \
             /run/secrets /usr/local/libexec/ownmesh \
 && chown 10003:10004 /run/ownmesh/egress && chmod 0750 /run/ownmesh/egress \
 && chown 10002:10004 /run/ownmesh/egress/proxy && chmod 0750 /run/ownmesh/egress/proxy \
 && chown 10003:10002 /var/lib/ownmesh/egress-tls && chmod 0710 /var/lib/ownmesh/egress-tls \
 && chown 10003:10004 /var/lib/ownmesh/egress-tls/hy2 && chmod 0750 /var/lib/ownmesh/egress-tls/hy2 \
 && chown 10003:10003 /var/lib/ownmesh/egress-tls/metrics && chmod 0700 /var/lib/ownmesh/egress-tls/metrics \
 && chown 10003:10003 /var/lib/ownmesh/egress-state

COPY --from=builder --chmod=0755 /out/egress-ctl /usr/local/libexec/ownmesh/egress-ctl
COPY --from=builder --chmod=0755 /out/egress-proxy /usr/local/libexec/ownmesh/egress-proxy
COPY --chown=0:0 --chmod=0755 deploy/images/egress/bin/ownmesh-egress-proxy /usr/local/bin/ownmesh-egress-proxy
COPY --chown=0:0 --chmod=0755 deploy/images/egress/bin/ownmesh-egress-ctl /usr/local/bin/ownmesh-egress-ctl
COPY --chown=0:0 --chmod=0755 deploy/images/egress/bin/egress-health /usr/local/bin/egress-health
RUN chmod 0755 /usr/local/libexec/ownmesh/egress-ctl /usr/local/libexec/ownmesh/egress-proxy \
    /usr/local/bin/ownmesh-egress-proxy /usr/local/bin/ownmesh-egress-ctl /usr/local/bin/egress-health

# Hysteria only accepts a single command path. Do not execute a script from /run.
RUN ln -s egress-proxy /usr/local/libexec/ownmesh/ownmesh-hy2-auth

USER 10003:10003
ENTRYPOINT ["/usr/local/bin/ownmesh-egress-ctl"]
CMD ["--config", "/etc/ownmesh/egress/egress-ctl.toml"]

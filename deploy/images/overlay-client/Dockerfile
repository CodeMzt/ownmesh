# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# OwnMesh overlay client image — pinned Tailscale client wrapper (config-managed, no compiled node identity).
# The pinned Tailscale v1.88.4 containerboot consumes TS_EXTRA_ARGS (--login-server)
# and TS_AUTH_ONCE, and forwards TS_AUTHKEY=file:<path> to `tailscale up --authkey=...`
# which supports file:; the entrypoint never reads auth_key contents itself.
# Build context: repository root.
ARG GO_BUILD_IMAGE=golang@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff
ARG OVERLAY_CLIENT_IMAGE=tailscale/tailscale@sha256:360e10ad95ad03950f66df03e0dab66287f9f89076ee4012d50bc6adceafcdf3
ARG SOURCE_DATE_EPOCH=0

FROM ${GO_BUILD_IMAGE} AS launcher-builder
ARG SOURCE_DATE_EPOCH=0
WORKDIR /build
COPY --chown=0:0 --chmod=0644 deploy/images/overlay-client/ownmesh-overlay-launcher.go /build/main.go
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -ldflags="-s -w" -o /out/ownmesh-overlay-launcher main.go \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -ldflags="-s -w -X main.purpose=health" -o /out/ownmesh-overlay-health main.go

FROM ${OVERLAY_CLIENT_IMAGE}

# The upstream image runs containerboot; we wrap it to load the overlay join config from the
# read-only secret directory mounted at /run/secrets/overlay (0700 20003:20003, files 0400).
ENV TS_STATE_DIR=/var/lib/tailscale \
    TS_USERSPACE=false \
    TS_SOCKET=/tmp/tailscaled.sock \
    TS_AUTH_ONCE=true

COPY --from=launcher-builder --chmod=0755 /out/ownmesh-overlay-launcher /usr/local/bin/ownmesh-overlay-launcher
COPY --from=launcher-builder --chmod=0755 /out/ownmesh-overlay-health /usr/local/bin/ownmesh-overlay-health
COPY --chown=0:0 --chmod=0755 deploy/images/overlay-client/ownmesh-overlay-entrypoint /usr/local/bin/ownmesh-overlay-entrypoint
COPY --chown=0:0 --chmod=0755 deploy/images/overlay-client/ownmesh-overlay-healthcheck /usr/local/bin/ownmesh-overlay-healthcheck
RUN test -x /usr/local/bin/containerboot \
    && chmod 0755 /usr/local/bin/ownmesh-overlay-launcher /usr/local/bin/ownmesh-overlay-health \
       /usr/local/bin/ownmesh-overlay-entrypoint /usr/local/bin/ownmesh-overlay-healthcheck \
    && test -x /usr/local/bin/ownmesh-overlay-launcher \
    && test -x /usr/local/bin/ownmesh-overlay-health \
    && test -x /usr/local/bin/ownmesh-overlay-healthcheck

# Initial UID 0 is used only by the fixed launchers: the main launcher installs the
# minimal NET_ADMIN ambient capability and the health launcher installs no capability;
# both irreversibly drop to 20003:20003 before exec'ing their fixed targets.
USER 0:0
ENTRYPOINT ["/usr/local/bin/ownmesh-overlay-launcher"]

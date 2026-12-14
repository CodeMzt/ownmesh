# syntax=docker/dockerfile:1
# OwnMesh overlay client image — pinned Tailscale client wrapper (config-managed, no compiled node identity).
# SKELETON / UNVERIFIED: runtime join config injection (one-time pre-auth key from /sub profile)
# is completed by the client/egress join flow; this image only shows the pinned base and entrypoint hook.
# Build context: repository root.
ARG OVERLAY_CLIENT_IMAGE=ghcr.io/tailscale/tailscale@sha256:5dec704a5d596a1d9a165bea53345b9c69a8db08d03549208129db8b460cd4fc

FROM ${OVERLAY_CLIENT_IMAGE}

# The upstream image runs containerboot; we wrap it to load the overlay join config from the
# read-only secret directory mounted at /run/secrets/overlay (0700 20003:20003, files 0400).
ENV TS_STATE_DIR=/var/lib/tailscale \
    TS_USERSPACE=false \
    TS_SOCKET=/tmp/tailscaled.sock

COPY deploy/images/overlay-client/ownmesh-overlay-entrypoint /usr/local/bin/ownmesh-overlay-entrypoint
RUN chmod 0755 /usr/local/bin/ownmesh-overlay-entrypoint

USER 20003:20003
ENTRYPOINT ["/usr/local/bin/ownmesh-overlay-entrypoint"]

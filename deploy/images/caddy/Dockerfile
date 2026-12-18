# syntax=docker/dockerfile:1
# OwnMesh edge proxy image — Caddy 2.10.2 with a compiled DNS-01 provider module.
# Base images are pinned by multi-arch index digests; the signed release manifest
# records the built image digests derived from these fixed inputs.
ARG CADDY_BUILDER_IMAGE=caddy:2.10.2-builder@sha256:01668408cc26e2e00c9d067c30cb43b2ba14ad1f2808beda55503cb2a31f59dc
ARG CADDY_IMAGE=caddy:2.10.2@sha256:c3d7ee5d2b11f9dc54f947f68a734c84e9c9666c92c88a7f30b9cba5da182adb
ARG DNS_MODULE_VERSION=v1.0.0

FROM ${CADDY_BUILDER_IMAGE} AS builder
ARG DNS_MODULE_VERSION
RUN test -n "${DNS_MODULE_VERSION}" || { echo "DNS_MODULE_VERSION build-arg is required (pinned tag/commit of github.com/caddy-dns/rfc2136)" >&2; exit 1; }
RUN xcaddy build v2.10.2 --with github.com/caddy-dns/rfc2136@${DNS_MODULE_VERSION}

FROM ${CADDY_IMAGE}
# Install a tiny HTTPS health probe client; Caddy itself never uses its admin API.
# The pinned Alpine image includes both. Fail the build if its probe dependencies change.
RUN command -v curl && test -s /etc/ssl/certs/ca-certificates.crt \
 && addgroup -S -g 20001 ownmesh-caddy \
 && adduser -S -u 20001 -G ownmesh-caddy -H -h /nonexistent -s /sbin/nologin ownmesh-caddy \
 && addgroup -S -g 20002 ownmesh-http \
 && addgroup ownmesh-caddy ownmesh-http \
 && mkdir -p /data /config /etc/caddy \
 && chown -R 20001:20001 /data /config /etc/caddy

COPY --from=builder /usr/bin/caddy /usr/bin/caddy
COPY deploy/images/caddy/ownmesh-caddy-health /usr/local/bin/ownmesh-caddy-health
RUN chmod 0755 /usr/local/bin/ownmesh-caddy-health

USER 20001:20001
EXPOSE 80 443
ENTRYPOINT ["caddy"]
CMD ["run", "--config", "/etc/caddy/caddy.json"]

# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# OwnMesh edge proxy image — Caddy 2.10.2 with a compiled DNS-01 provider module
# and the production apps/web console assets served only on the overlay admin vhost.
# Base images are pinned by multi-arch index digests; the signed release manifest
# records the built image digests derived from these fixed inputs. The Caddy
# binary is built from the repository's fixed go.mod/go.sum module graph and the
# web bundle is built from apps/web/package-lock.json.
ARG CADDY_BUILDER_IMAGE=caddy:2.10.2-builder@sha256:01668408cc26e2e00c9d067c30cb43b2ba14ad1f2808beda55503cb2a31f59dc
ARG CADDY_IMAGE=caddy:2.10.2@sha256:c3d7ee5d2b11f9dc54f947f68a734c84e9c9666c92c88a7f30b9cba5da182adb
# node:22.24.0-bookworm-slim OCI index digest verified against registry-1.docker.io.
ARG NODE_IMAGE=node:22.24.0-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
ARG GOPROXY=https://proxy.golang.org,direct
ARG GOSUMDB=sum.golang.org
ARG NPM_REGISTRY=https://registry.npmjs.org/
ARG SOURCE_DATE_EPOCH=0

FROM ${CADDY_BUILDER_IMAGE} AS builder
ARG GOPROXY
ARG GOSUMDB
ENV GOFLAGS=-mod=readonly \
    GOTOOLCHAIN=local \
    GOPROXY=${GOPROXY} \
    GOSUMDB=${GOSUMDB}
WORKDIR /build
COPY --chown=0:0 --chmod=0644 deploy/images/caddy/build/go.mod deploy/images/caddy/build/go.sum deploy/images/caddy/build/main.go ./
RUN go mod download \
 && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o /usr/bin/caddy .

FROM ${NODE_IMAGE} AS web-builder
ARG NPM_REGISTRY
WORKDIR /src
COPY --chown=0:0 --chmod=0644 apps/web/package.json apps/web/package-lock.json ./apps/web/
RUN npm --prefix apps/web ci --no-audit --no-fund --registry="${NPM_REGISTRY}"
COPY --chown=0:0 --chmod=u=rwX,go=rX contracts/version.json ./contracts/version.json
COPY --chown=0:0 --chmod=u=rwX,go=rX contracts/design ./contracts/design
COPY --chown=0:0 --chmod=u=rwX,go=rX contracts/i18n ./contracts/i18n
COPY --chown=0:0 --chmod=u=rwX,go=rX design/brand ./design/brand
COPY --chown=0:0 --chmod=0644 apps/web/index.html apps/web/vite.config.ts apps/web/tsconfig.json apps/web/tsconfig.app.json apps/web/tsconfig.node.json ./apps/web/
COPY --chown=0:0 --chmod=u=rwX,go=rX apps/web/scripts ./apps/web/scripts
COPY --chown=0:0 --chmod=u=rwX,go=rX apps/web/public ./apps/web/public
COPY --chown=0:0 --chmod=u=rwX,go=rX apps/web/src ./apps/web/src
# Stage only runtime static outputs; exclude dist/bundle-report.json (timestamped)
# and dist/.vite/ build metadata so the image remains reproducible.
RUN npm --prefix apps/web run build \
 && mkdir -p /out/web \
 && cp /src/apps/web/dist/index.html /out/web/index.html \
 && cp -r /src/apps/web/dist/assets /out/web/assets \
 && cp -r /src/apps/web/dist/brand /out/web/brand \
 && find /out/web -type d -exec chmod 0755 {} + \
 && find /out/web -type f -exec chmod 0644 {} +

FROM ${CADDY_IMAGE}
ARG SOURCE_DATE_EPOCH=0
# Install a tiny HTTPS health probe client; Caddy itself never uses its admin API.
# The pinned Alpine image includes both. Fail the build if its probe dependencies change.
RUN export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}" \
 && command -v curl && test -s /etc/ssl/certs/ca-certificates.crt \
 && addgroup -S -g 20001 ownmesh-caddy \
 && adduser -S -u 20001 -G ownmesh-caddy -H -h /nonexistent -s /sbin/nologin ownmesh-caddy \
 && addgroup -S -g 20002 ownmesh-http \
 && addgroup ownmesh-caddy ownmesh-http \
 && day="$((SOURCE_DATE_EPOCH / 86400))" \
 && awk -F: -v OFS=: -v d="$day" '($1=="ownmesh-caddy" && $3 ~ /^[0-9]+$/){ $3=d } { print }' /etc/shadow > /tmp/shadow.new \
 && test -s /tmp/shadow.new \
 && cat /tmp/shadow.new > /etc/shadow \
 && rm -f /tmp/shadow.new \
 && mkdir -p /data /config /etc/caddy \
 && chown -R 20001:20001 /data /config /etc/caddy

COPY --from=builder --chmod=0755 /usr/bin/caddy /usr/bin/caddy
COPY --from=web-builder --chown=0:0 --chmod=u=rwX,go=rX /out/web /srv/ownmesh/web
COPY --chown=0:0 --chmod=0755 deploy/images/caddy/ownmesh-caddy-health /usr/local/bin/ownmesh-caddy-health
RUN chmod 0755 /usr/local/bin/ownmesh-caddy-health \
 && /usr/bin/caddy version | grep -Eq '^v2\.10\.2([[:space:]]|$)' \
 && /usr/bin/caddy list-modules | grep -Fqx 'dns.providers.rfc2136' \
 && test -s /srv/ownmesh/web/index.html \
 && test -d /srv/ownmesh/web/assets \
 && test -d /srv/ownmesh/web/brand \
 && test ! -e /srv/ownmesh/web/bundle-report.json \
 && test ! -e /srv/ownmesh/web/.vite

USER 20001:20001
EXPOSE 80 443
ENTRYPOINT ["caddy"]
CMD ["run", "--config", "/etc/caddy/caddy.json"]

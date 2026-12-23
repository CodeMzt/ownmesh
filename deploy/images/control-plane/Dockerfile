# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# OwnMesh control-plane image. Build context: repository root.
# The container's root filesystem is read-only at runtime (`read_only: true` in
# Compose); only the documented data/secret/socket volumes are writable.
# Base image is pinned by multi-arch index digest; the signed release manifest
# records the built image digests derived from this fixed input.
ARG PYTHON_IMAGE=python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
ARG PIP_INDEX_URL=https://pypi.org/simple
ARG PIP_TRUSTED_HOST=
ARG SOURCE_DATE_EPOCH=0

FROM ${PYTHON_IMAGE}
ARG SOURCE_DATE_EPOCH=0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app

RUN export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}" \
 && groupadd --system --gid 10001 ownmesh \
 && useradd --system --no-log-init --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ownmesh \
 && day="$((SOURCE_DATE_EPOCH / 86400))" \
 && awk -F: -v OFS=: -v d="$day" '($1=="ownmesh" && $3 ~ /^[0-9]+$/){ $3=d } { print }' /etc/shadow > /tmp/shadow.new \
 && test -s /tmp/shadow.new \
 && cat /tmp/shadow.new > /etc/shadow \
 && rm -f /tmp/shadow.new \
 && mkdir -p /app /var/lib/ownmesh/backups /var/lib/ownmesh/secrets /run/ownmesh/control /run/secrets /etc/ownmesh \
 && chown -R 10001:10001 /app /var/lib/ownmesh /run/ownmesh/control

WORKDIR /app

COPY --chown=0:0 --chmod=0644 services/control-plane/requirements.lock /app/requirements.lock
ARG PIP_INDEX_URL
ARG PIP_TRUSTED_HOST
RUN extra=""; \
    if [ -n "${PIP_TRUSTED_HOST}" ]; then extra="--trusted-host ${PIP_TRUSTED_HOST}"; fi; \
    pip install --no-cache-dir --no-compile --only-binary=:all: --require-hashes --no-deps \
        --index-url "${PIP_INDEX_URL}" ${extra} -r /app/requirements.lock
COPY --chown=0:0 --chmod=u=rwX,go=rX services/control-plane/app /app/app

COPY --chown=0:0 --chmod=0755 deploy/images/control-plane/bin/ownmesh-control-plane /usr/local/bin/ownmesh-control-plane
COPY --chown=0:0 --chmod=0755 deploy/images/control-plane/bin/ownmesh-migrate /usr/local/bin/ownmesh-migrate
RUN chmod 0755 /usr/local/bin/ownmesh-control-plane /usr/local/bin/ownmesh-migrate

USER 10001:10001
EXPOSE 8003
ENTRYPOINT ["/usr/local/bin/ownmesh-control-plane"]
CMD ["--config", "/etc/ownmesh/control.toml"]

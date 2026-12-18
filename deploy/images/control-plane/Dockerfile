# syntax=docker/dockerfile:1
# OwnMesh control-plane image. Build context: repository root.
# The container's root filesystem is read-only at runtime (`read_only: true` in
# Compose); only the documented data/secret/socket volumes are writable.
# Base image is pinned by multi-arch index digest; the signed release manifest
# records the built image digests derived from this fixed input.
ARG PYTHON_IMAGE=python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app

RUN groupadd --system --gid 10001 ownmesh \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ownmesh \
 && mkdir -p /app /var/lib/ownmesh/backups /var/lib/ownmesh/secrets /run/ownmesh/control /run/secrets /etc/ownmesh \
 && chown -R 10001:10001 /app /var/lib/ownmesh /run/ownmesh/control

WORKDIR /app

COPY services/control-plane/requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir --require-hashes --no-deps -r /app/requirements.lock
COPY services/control-plane/app /app/app

COPY deploy/images/control-plane/bin/ownmesh-control-plane /usr/local/bin/ownmesh-control-plane
COPY deploy/images/control-plane/bin/ownmesh-migrate /usr/local/bin/ownmesh-migrate
RUN chmod 0755 /usr/local/bin/ownmesh-control-plane /usr/local/bin/ownmesh-migrate

USER 10001:10001
EXPOSE 8003
ENTRYPOINT ["/usr/local/bin/ownmesh-control-plane"]
CMD ["--config", "/etc/ownmesh/control.toml"]

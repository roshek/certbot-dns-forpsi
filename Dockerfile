FROM python:3.14.11-alpine3.25@sha256:7007885d2bc011d23525c64a6215967566b740c187a0a4e40acbee8d988ad624 AS builder

COPY --from=ghcr.io/astral-sh/uv:0.13.9@sha256:d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d /uv /usr/local/bin/uv

COPY requirements-build.txt pyproject.toml README.md LICENSE.txt /tmp/
COPY src /tmp/src

WORKDIR /tmp
RUN uv pip install --system --require-hashes -r requirements-build.txt \
    && uv build --wheel --no-build-isolation --out-dir /wheels

FROM certbot/certbot:v5.11.0@sha256:4f127fb6dd85678252f90895a50ff724508d0623f159c8c846fb4203a012b430

LABEL maintainer="public.repo.uncover565@passmail.net"
LABEL description="Certbot with DNS-Forpsi plugin for automated SSL certificate management"
LABEL version="0.1.1"
LABEL org.opencontainers.image.source="https://github.com/roshek/certbot-dns-forpsi"
LABEL org.opencontainers.image.documentation="https://github.com/roshek/certbot-dns-forpsi#README.md"
LABEL org.opencontainers.image.licenses="Apache-2.0"

COPY --from=ghcr.io/astral-sh/uv:0.13.9@sha256:d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d /uv /usr/local/bin/uv
COPY requirements-runtime.txt /tmp/requirements-runtime.txt
COPY --from=builder /wheels /tmp/wheels
RUN uv pip install --system --require-hashes -r /tmp/requirements-runtime.txt \
    && uv pip install --system --no-deps /tmp/wheels/*.whl \
    && rm -rf /tmp/wheels /tmp/requirements-runtime.txt /usr/local/bin/uv

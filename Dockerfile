FROM python:3.14.11-alpine3.25@sha256:7007885d2bc011d23525c64a6215967566b740c187a0a4e40acbee8d988ad624 AS builder

COPY pyproject.toml /tmp/
COPY certbot_dns_forpsi/ /tmp/certbot_dns_forpsi/

WORKDIR /tmp
RUN pip install --no-cache-dir build \
    && python -m build --wheel --outdir /wheels

FROM certbot/certbot:v5.11.0@sha256:4f127fb6dd85678252f90895a50ff724508d0623f159c8c846fb4203a012b430

LABEL maintainer="public.repo.uncover565@passmail.net"
LABEL description="Certbot with DNS-Forpsi plugin for automated SSL certificate management"
LABEL version="0.1.1"
LABEL org.opencontainers.image.source="https://github.com/roshek/certbot-dns-forpsi"
LABEL org.opencontainers.image.documentation="https://github.com/roshek/certbot-dns-forpsi#README.md"
LABEL org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /wheels /tmp/wheels
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir /tmp/wheels/*.whl \
    && rm -rf /tmp/wheels

# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    AIOS_HOME=/data/aios \
    AIOS_HTTP_HOST=0.0.0.0 \
    AIOS_HTTP_PORT=8420

WORKDIR /app

# Create unprivileged runtime user and AIOS data directory
RUN groupadd --gid 10001 aios \
    && useradd --uid 10001 --gid 10001 --home-dir /data --shell /usr/sbin/nologin aios \
    && mkdir -p /data/aios \
    && chown -R 10001:10001 /data \
    && chmod 0700 /data/aios

# Install package and runtime dependencies
COPY pyproject.toml README.md LICENSE ./
COPY aios ./aios

RUN pip install --no-cache-dir . \
    && rm -rf /root/.cache /tmp/*

USER 10001:10001

VOLUME ["/data/aios"]
EXPOSE 8420

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import os, sys, urllib.request; port = os.environ.get('AIOS_HTTP_PORT', '8420'); resp = urllib.request.urlopen(f'http://127.0.0.1:{port}/v1/health', timeout=3); sys.exit(0 if resp.status == 200 else 1)"

ENTRYPOINT ["aios"]
CMD ["daemon", "start", "--foreground", "--http-host", "0.0.0.0", "--http-port", "8420"]


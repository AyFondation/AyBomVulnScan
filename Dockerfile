# version: 2
# path: Dockerfile
# project: AyCorp/AyBomVulnScan
# v2: scanner versions resolved to `latest` at build time via the GitHub API
#     (ARG-overridable to pin) instead of stale hardcoded versions that 404'd;
#     added jq. Resolved versions recorded in /etc/scanner-versions.

FROM debian:12-slim AS base

# ---------------------------------------------------------------------------
# System dependencies
# ---------------------------------------------------------------------------
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    tar \
    jq \
    python3 \
    python3-pip \
    python3-venv \
    && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------------------
# Scanner binaries. Version is held in a Docker ARG (not hardcoded): the default
# `latest` is resolved at build time against the GitHub Releases API, or pin a
# concrete value (e.g. --build-arg TRIVY_VERSION=0.71.2) for a reproducible
# build. The asset is selected by name regex (robust to renames) and the
# resolved version is recorded in /etc/scanner-versions for introspection.
# Note: `latest` makes the build non-reproducible and uses the unauthenticated
# GitHub API (60 req/h). Pin the ARGs if either becomes a problem.
# `jq` reads the API response from a temp file (NOT `echo "$META" | jq`, whose
# dash builtin would mangle the JSON `\n` escapes into raw control chars).
# ---------------------------------------------------------------------------

# Trivy
ARG TRIVY_VERSION=latest
RUN set -eux; \
    if [ "$TRIVY_VERSION" = "latest" ]; then API="https://api.github.com/repos/aquasecurity/trivy/releases/latest"; \
    else API="https://api.github.com/repos/aquasecurity/trivy/releases/tags/v${TRIVY_VERSION#v}"; fi; \
    curl -sSfL "$API" -o /tmp/meta.json; \
    VER=$(jq -r '.tag_name' /tmp/meta.json | sed 's/^v//'); \
    URL=$(jq -r '.assets[] | select(.name | test("Linux-64bit.tar.gz$")) | .browser_download_url' /tmp/meta.json | head -n1); \
    curl -sSfL "$URL" -o /tmp/trivy.tar.gz; \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy; \
    chmod +x /usr/local/bin/trivy; \
    rm -f /tmp/trivy.tar.gz /tmp/meta.json; \
    echo "trivy ${VER}" >> /etc/scanner-versions

# Grype
ARG GRYPE_VERSION=latest
RUN set -eux; \
    if [ "$GRYPE_VERSION" = "latest" ]; then API="https://api.github.com/repos/anchore/grype/releases/latest"; \
    else API="https://api.github.com/repos/anchore/grype/releases/tags/v${GRYPE_VERSION#v}"; fi; \
    curl -sSfL "$API" -o /tmp/meta.json; \
    VER=$(jq -r '.tag_name' /tmp/meta.json | sed 's/^v//'); \
    URL=$(jq -r '.assets[] | select(.name | test("linux_amd64.tar.gz$")) | .browser_download_url' /tmp/meta.json | head -n1); \
    curl -sSfL "$URL" -o /tmp/grype.tar.gz; \
    tar -xzf /tmp/grype.tar.gz -C /usr/local/bin grype; \
    chmod +x /usr/local/bin/grype; \
    rm -f /tmp/grype.tar.gz /tmp/meta.json; \
    echo "grype ${VER}" >> /etc/scanner-versions

# OSV-Scanner
ARG OSV_VERSION=latest
RUN set -eux; \
    if [ "$OSV_VERSION" = "latest" ]; then API="https://api.github.com/repos/google/osv-scanner/releases/latest"; \
    else API="https://api.github.com/repos/google/osv-scanner/releases/tags/v${OSV_VERSION#v}"; fi; \
    curl -sSfL "$API" -o /tmp/meta.json; \
    VER=$(jq -r '.tag_name' /tmp/meta.json | sed 's/^v//'); \
    URL=$(jq -r '.assets[] | select(.name | test("linux_amd64$")) | .browser_download_url' /tmp/meta.json | head -n1); \
    curl -sSfL "$URL" -o /usr/local/bin/osv-scanner; \
    chmod +x /usr/local/bin/osv-scanner; \
    rm -f /tmp/meta.json; \
    echo "osv-scanner ${VER}" >> /etc/scanner-versions

# ---------------------------------------------------------------------------
# Python app
# ---------------------------------------------------------------------------
WORKDIR /app

# Venv to avoid PEP 668 issues on debian:slim
RUN python3 -m venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH"

COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ .
COPY config.yml /app/config.yml

# ---------------------------------------------------------------------------
# Runtime
# ---------------------------------------------------------------------------
RUN mkdir -p /tmp/aybomvulnscan

ENV PORT=8000
ENV CONFIG_PATH=/app/config.yml
ENV PYTHONUNBUFFERED=1

EXPOSE ${PORT}

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:${PORT}/health || exit 1

CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT} --workers 1"]

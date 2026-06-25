# version: 4
# path: Dockerfile
# project: AyFondation/AyBomVulnScan
#
# v4: pin the base image by digest so every build is reproducible and base
#     updates flow through reviewed Dependabot PRs (.github/dependabot.yml,
#     docker ecosystem) rather than silent tag drift. The weekly ci-build
#     still refreshes the scanner binaries (resolved `latest`).
#
# v3: supply-chain integrity verification of the scanner binaries at build time.
#     L1 (SHA-256 against the release checksums) + L2 (authenticity):
#       - Trivy / Grype : cosign verify-blob of the SIGNED checksums file, then
#                         sha256 of the asset against those verified checksums.
#       - OSV-Scanner    : sha256 (SHA256SUMS) + slsa-verifier against the SLSA
#                         provenance (which attests the binary directly).
#     cosign + slsa-verifier are kept in the image so the runtime auto-update
#     path (scanner.py) can verify downloaded binaries the same way.
#     A failed verification aborts the build (set -e).
#
# v2: scanner versions resolved to `latest` at build time via the GitHub API
#     (ARG-overridable to pin) instead of stale hardcoded versions that 404'd.

# debian:12-slim — pinned by digest; bumped by Dependabot (docker ecosystem).
FROM debian:12-slim@sha256:60eac759739651111db372c07be67863818726f754804b8707c90979bda511df AS base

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
# Supply-chain verification tools (pinned). cosign verifies the Trivy/Grype
# signed checksums; slsa-verifier verifies the OSV-Scanner SLSA provenance.
# Kept in the final image for the runtime auto-update verification path.
# ---------------------------------------------------------------------------
ARG COSIGN_VERSION=v3.1.1
ARG SLSA_VERIFIER_VERSION=v2.7.1
RUN set -eux; \
    curl -sSfL "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-amd64" -o /usr/local/bin/cosign; \
    curl -sSfL "https://github.com/slsa-framework/slsa-verifier/releases/download/${SLSA_VERIFIER_VERSION}/slsa-verifier-linux-amd64" -o /usr/local/bin/slsa-verifier; \
    chmod +x /usr/local/bin/cosign /usr/local/bin/slsa-verifier

# ---------------------------------------------------------------------------
# Scanner binaries. Version held in a Docker ARG (default `latest`, resolved at
# build time via the GitHub Releases API). The asset is selected by name regex;
# the resolved version is recorded in /etc/scanner-versions. Each binary is
# integrity- and authenticity-verified before installation (see header).
# ---------------------------------------------------------------------------

# Trivy
ARG TRIVY_VERSION=latest
RUN set -eux; cd /tmp; \
    if [ "$TRIVY_VERSION" = "latest" ]; then API="https://api.github.com/repos/aquasecurity/trivy/releases/latest"; \
    else API="https://api.github.com/repos/aquasecurity/trivy/releases/tags/v${TRIVY_VERSION#v}"; fi; \
    curl -sSfL "$API" -o meta.json; \
    VER=$(jq -r '.tag_name' meta.json | sed 's/^v//'); \
    URL=$(jq -r '.assets[] | select(.name | test("Linux-64bit.tar.gz$")) | .browser_download_url' meta.json | head -n1); \
    CK=$(jq -r '.assets[] | select(.name | test("_checksums.txt$")) | .browser_download_url' meta.json | head -n1); \
    BD=$(jq -r '.assets[] | select(.name | test("_checksums.txt.sigstore.json$")) | .browser_download_url' meta.json | head -n1); \
    ASSET=$(basename "$URL"); \
    curl -sSfL "$URL" -o "$ASSET"; \
    curl -sSfL "$CK" -o checksums.txt; \
    curl -sSfL "$BD" -o checksums.sigstore.json; \
    cosign verify-blob --new-bundle-format --bundle checksums.sigstore.json \
      --certificate-identity-regexp '^https://github.com/aquasecurity/trivy/.+' \
      --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
      checksums.txt; \
    grep " ${ASSET}\$" checksums.txt | sha256sum -c -; \
    tar -xzf "$ASSET" -C /usr/local/bin trivy; \
    chmod +x /usr/local/bin/trivy; \
    rm -f "$ASSET" checksums.txt checksums.sigstore.json meta.json; \
    echo "trivy ${VER}" >> /etc/scanner-versions

# Grype
ARG GRYPE_VERSION=latest
RUN set -eux; cd /tmp; \
    if [ "$GRYPE_VERSION" = "latest" ]; then API="https://api.github.com/repos/anchore/grype/releases/latest"; \
    else API="https://api.github.com/repos/anchore/grype/releases/tags/v${GRYPE_VERSION#v}"; fi; \
    curl -sSfL "$API" -o meta.json; \
    VER=$(jq -r '.tag_name' meta.json | sed 's/^v//'); \
    URL=$(jq -r '.assets[] | select(.name | test("linux_amd64.tar.gz$")) | .browser_download_url' meta.json | head -n1); \
    CK=$(jq -r '.assets[] | select(.name | test("_checksums.txt$")) | .browser_download_url' meta.json | head -n1); \
    SIG=$(jq -r '.assets[] | select(.name | test("_checksums.txt.sig$")) | .browser_download_url' meta.json | head -n1); \
    PEM=$(jq -r '.assets[] | select(.name | test("_checksums.txt.pem$")) | .browser_download_url' meta.json | head -n1); \
    ASSET=$(basename "$URL"); \
    curl -sSfL "$URL" -o "$ASSET"; \
    curl -sSfL "$CK" -o checksums.txt; \
    curl -sSfL "$SIG" -o checksums.sig; \
    curl -sSfL "$PEM" -o checksums.pem; \
    cosign verify-blob --certificate checksums.pem --signature checksums.sig \
      --certificate-identity-regexp '^https://github.com/anchore/grype/.+' \
      --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
      checksums.txt; \
    grep " ${ASSET}\$" checksums.txt | sha256sum -c -; \
    tar -xzf "$ASSET" -C /usr/local/bin grype; \
    chmod +x /usr/local/bin/grype; \
    rm -f "$ASSET" checksums.txt checksums.sig checksums.pem meta.json; \
    echo "grype ${VER}" >> /etc/scanner-versions

# OSV-Scanner
ARG OSV_VERSION=latest
RUN set -eux; cd /tmp; \
    if [ "$OSV_VERSION" = "latest" ]; then API="https://api.github.com/repos/google/osv-scanner/releases/latest"; \
    else API="https://api.github.com/repos/google/osv-scanner/releases/tags/v${OSV_VERSION#v}"; fi; \
    curl -sSfL "$API" -o meta.json; \
    VER=$(jq -r '.tag_name' meta.json | sed 's/^v//'); \
    URL=$(jq -r '.assets[] | select(.name | test("linux_amd64$")) | .browser_download_url' meta.json | head -n1); \
    SUMS=$(jq -r '.assets[] | select(.name | test("SHA256SUMS$")) | .browser_download_url' meta.json | head -n1); \
    PROV=$(jq -r '.assets[] | select(.name | test("intoto.jsonl$")) | .browser_download_url' meta.json | head -n1); \
    ASSET=$(basename "$URL"); \
    curl -sSfL "$URL" -o "$ASSET"; \
    curl -sSfL "$SUMS" -o SHA256SUMS; \
    curl -sSfL "$PROV" -o provenance.intoto.jsonl; \
    grep " ${ASSET}\$" SHA256SUMS | sha256sum -c -; \
    slsa-verifier verify-artifact "$ASSET" \
      --provenance-path provenance.intoto.jsonl \
      --source-uri github.com/google/osv-scanner \
      --source-tag "v${VER}"; \
    install -m 0755 "$ASSET" /usr/local/bin/osv-scanner; \
    rm -f "$ASSET" SHA256SUMS provenance.intoto.jsonl meta.json; \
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

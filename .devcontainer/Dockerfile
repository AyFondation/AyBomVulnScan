# =============================================================================
# Dockerfile for AyBomVulnScan Dev Environment
# version: 4
# path: .devcontainer/Dockerfile
# project: AyFondation/AyBomVulnScan
# Description: Development container — Python 3.13 (deadsnakes), ruff + pytest,
#              Claude Code CLI, and the three scanner binaries (Trivy, Grype,
#              OSV-Scanner) so real scans run in-dev. Reset from the ay_monorepo
#              devcontainer (v1.11): dropped Node/Playwright/testcontainers and
#              the ay_platform_core/ay_extractor/ay_platform_ui installs.
#              v2: app deps sourced from app/requirements.txt (not hardcoded);
#              dev tooling (ruff/pytest/mypy) installed separately.
#              v3: scanner versions resolved to `latest` at build time via the
#              GitHub API (ARG-overridable to pin); recorded in
#              /etc/scanner-versions. jq reads the API response from a temp file
#              (dash's echo mangled the JSON escapes → jq parse error).
#              v4: re-add HOST Docker/K8s tooling to match devcontainer.json v2
#              (docker-outside-of-docker): install kubectl, create the `docker`
#              group + add developer to it (GID re-aligned at container start),
#              and align WORKDIR with the host workspace path via the
#              LOCAL_WORKSPACE_FOLDER build arg.
# =============================================================================

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG LOCAL_WORKSPACE_FOLDER=/workspace
FROM --platform=${TARGETOS}/${TARGETARCH} ubuntu:22.04
ARG LOCAL_WORKSPACE_FOLDER=/workspace

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=Europe/Paris

USER root

# Base tooling + Python 3.13 via deadsnakes (single apt layer; no recommends).
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl wget git nano unzip tar ca-certificates gnupg lsb-release \
    net-tools iputils-ping \
    software-properties-common build-essential libffi-dev \
    sudo jq file \
    python3-pip python3-venv \
 && add-apt-repository ppa:deadsnakes/ppa -y \
 && apt-get update && apt-get install -y --no-install-recommends \
    python3.13 python3.13-venv python3.13-dev \
 && apt-get clean && rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

# Make Python 3.13 the default for python3 and python.
RUN update-alternatives --install /usr/bin/python3 python3 /usr/bin/python3.13 2 \
 && update-alternatives --install /usr/bin/python  python  /usr/bin/python3.13 2

# Ensure pip targets Python 3.13.
RUN curl -sS https://bootstrap.pypa.io/get-pip.py -o /tmp/get-pip.py \
 && python3.13 /tmp/get-pip.py \
 && rm -f /tmp/get-pip.py

# Node.js (LTS) is required by the Claude Code CLI only.
RUN curl -fsSL https://deb.nodesource.com/setup_lts.x | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

# kubectl (latest stable) — to drive the host docker-desktop Kubernetes via the
# mounted kube config (see devcontainer.json v2). The docker CLI itself is
# provided by the docker-outside-of-docker feature, not here.
RUN curl -LO "https://dl.k8s.io/release/$(curl -Ls https://dl.k8s.io/release/stable.txt)/bin/${TARGETOS}/${TARGETARCH}/kubectl" \
 && chmod +x kubectl && mv kubectl /usr/local/bin/

# Claude Code CLI + pip baseline.
RUN npm install -g @anthropic-ai/claude-code \
 && python3.13 -m pip install --upgrade --no-cache-dir pip setuptools wheel

# App + test dependencies, each from its own requirements file (single source of
# truth — build context is the repo root, see devcontainer.json `context: ".."`).
# The test runner (pytest, pytest-asyncio, pytest-cov, respx, …) is pinned in
# tests/requirements-test.txt. ruff/mypy are lint/type tooling — not in any
# requirements file, installed explicitly and kept OUT of the runtime image.
COPY app/requirements.txt /tmp/requirements.txt
COPY tests/requirements-test.txt /tmp/requirements-test.txt
RUN python3.13 -m pip install --no-cache-dir -r /tmp/requirements.txt \
 && python3.13 -m pip install --no-cache-dir -r /tmp/requirements-test.txt \
 && python3.13 -m pip install --no-cache-dir ruff mypy \
 && rm -f /tmp/requirements.txt /tmp/requirements-test.txt

# -----------------------------------------------------------------------------
# Scanner binaries. Version is held in a Docker ARG (not hardcoded): the default
# `latest` is resolved at build time against the GitHub Releases API, or pin a
# concrete value (e.g. --build-arg TRIVY_VERSION=0.51.1) for a reproducible
# build. The asset is selected by name regex (robust to renames) and the
# resolved version is recorded in /etc/scanner-versions for introspection.
# Note: `latest` makes the build non-reproducible and uses the unauthenticated
# GitHub API (60 req/h). Pin the ARGs if either becomes a problem.
# -----------------------------------------------------------------------------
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

# Docker group (GID re-aligned with the host socket at container start by
# devcontainer.json's postCreateCommand).
RUN getent group docker || groupadd -g 999 docker

# Non-root developer user.
RUN useradd -m -s /bin/bash developer \
 && usermod -aG sudo developer \
 && usermod -aG docker developer \
 && echo "developer ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers

USER developer
WORKDIR ${LOCAL_WORKSPACE_FOLDER}

CMD ["/bin/bash"]

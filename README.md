<!-- version: 9 -->
<!-- path: README.md -->
<!-- project: AyFondation/AyBomVulnScan -->

# AyBomVulnScan

[![tests](https://github.com/AyFondation/AyBomVulnScan/actions/workflows/ci-tests.yml/badge.svg)](https://github.com/AyFondation/AyBomVulnScan/actions/workflows/ci-tests.yml)
[![build images](https://github.com/AyFondation/AyBomVulnScan/actions/workflows/ci-build-images.yml/badge.svg)](https://github.com/AyFondation/AyBomVulnScan/actions/workflows/ci-build-images.yml)
<!-- Coverage badge: replace GIST_USER / COVERAGE_GIST_ID after the one-time gist setup (see "Coverage badge" below). -->
[![coverage](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/sorriso/635fcfb866248c664cdf1844e8d31de2/raw/aybomvulnscan-coverage.json)](https://github.com/AyFondation/AyBomVulnScan/actions/workflows/ci-tests.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.13](https://img.shields.io/badge/python-3.13-blue.svg)](https://www.python.org/)
[![Container: GHCR](https://img.shields.io/badge/ghcr.io-ayfondation%2Faybomvulnscan-2496ED?logo=docker&logoColor=white)](https://github.com/AyFondation/AyBomVulnScan/pkgs/container/aybomvulnscan)

**Organization:** [AyFondation](https://github.com/AyFondation)
**Project:** AyBomVulnScan
**License:** [Apache 2.0](LICENSE)

Web application for vulnerability scanning of software Bills of Materials (BOM), orchestrating several open-source scanners (Trivy, Grype, OSV-Scanner) behind a dedicated UI and a REST API for CI/CD integration. Every scan runs against the latest binary and vulnerability-database versions, and results are consolidated, deduplicated, and exportable in standard formats.

---

## Project layout

```
AyBomVulnScan/
│
├── README.md                  # This file
├── LICENSE                    # Apache License 2.0
├── NOTICE                     # Third-party attribution (bundled scanners)
├── config.yml                 # Configuration (scanners, server, BOM, scan)
├── docker-compose.yml         # Local startup + volumes (DB cache, temp)
├── Dockerfile                 # debian:slim image + scanner binaries
│
├── .github/
│   └── workflows/             # CI: tests, UI checks, image build (GHCR), k8s validate, DCO
│       ├── ci-tests.yml
│       ├── ci-ui-tests.yml
│       ├── ci-build-images.yml
│       ├── ci-k8s-validate.yml
│       └── dco.yml
│
├── docs/
│   └── REQUIREMENTS.md        # Specification (business and technical requirements)
│
└── app/
    ├── main.py                # FastAPI server — routes, SSE, orchestration, exports
    ├── scanner.py             # Scan orchestration, binary + DB updates, versions
    ├── validator.py           # Multi-format BOM detection and validation
    └── static/
        ├── index.html         # Main UI
        ├── app.js             # Frontend (upload, SSE, tabs, filters, synthesis, export)
        └── style.css          # Styles
```

---

## Supported BOM formats

| Format | Extension | Spec |
|--------|-----------|------|
| CycloneDX JSON | `.json` | 1.2 → 1.6 |
| CycloneDX XML | `.xml` | 1.2 → 1.6 |
| SPDX JSON | `.json` | 2.x |
| SPDX tag-value | `.spdx` | 2.x |

---

## Integrated scanners

| Scanner | Vendor | CVE sources |
|---------|--------|-------------|
| [Trivy](https://github.com/aquasecurity/trivy) | Aqua Security | NVD, OSV, GitHub Advisories |
| [Grype](https://github.com/anchore/grype) | Anchore | NVD, GitHub Advisories, OSS Index |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Google | OSV.dev (online) |

---

## Features

- **Client-side BOM validation** (format, errors/warnings, component count) before upload.
- **Parallel multi-tool scan** with real-time per-scanner progress (SSE).
- **Freshness guarantee**: before each scan, both the binary (GitHub Releases) **and** each scanner's vulnerability database are updated. Databases are warmed up at startup, with a waiting banner.
- **Tabbed results**: a **Synthesis** tab (first, default) plus one tab per scanner.
  - **Component tree** with `shown/total` counts that react to the active filters.
  - **Filters** by severity (CRITICAL → UNKNOWN) and by component (free text).
  - **CVE detail panel** on click (all fields + NVD / OSV.dev / GitHub Advisory links).
- **Deduplicated synthesis**: cross-scanner duplicate-free list, each CVE tagged with the scanner(s) that reported it.
- **Configuration view** (read-only): per-scanner binary **and** database versions; no secrets.
- **Exports**: per tab, current filtered selection or the whole tab, in **CycloneDX VDR**, **SARIF 2.1.0**, and **flat JSON**, with metadata (date, sources, binary + DB versions).
- **Raw ZIP** (`Raw data ZIP`): each scanner's native output + `consolidated.json`.
- **Supply-chain verification**: scanner binaries are integrity- and authenticity-verified (SHA-256 + cosign / SLSA provenance) before installation, both at image build and at runtime auto-update — verification fails closed.

> Result normalization: severities upper-cased, CVE identifiers preferred over GHSA, alias deduplication (a single CVE reported by one scanner under several advisories counts once per package).

---

## Quick start

### Docker Compose (recommended)

```bash
docker compose up --build      # or: make up
```

The UI is available at `http://localhost:8000`.

> On first startup, the vulnerability databases are downloaded (Grype ~1.7 GB); the UI shows a preparation banner. A `db_cache` volume persists them, so subsequent startups are immediate.

### Useful Make targets

| Command | Effect |
|---------|--------|
| `make up` | Build + detached start |
| `make down` | Stop + remove |
| `make logs` | Follow logs |
| `make test` | Tests + coverage |

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `8000` | Listening port |
| `CONFIG_PATH` | `config.yml` | Configuration file path |
| `GITHUB_TOKEN` | _(empty)_ | GitHub token for the releases API (avoids rate limiting) |

### Configuration (`config.yml`)

- Enable/disable scanners individually, binary URLs and patterns.
- Max BOM size, scan timeout, temp directory.
- `scan.warm_db_on_startup` (default `true`) — warm up databases at startup.
- `scan.update_db_before_scan` (default `true`) — force database update before each scan.
- `scan.capture_versions` (default `true`) — capture binary/DB versions at scan time.

---

## REST API

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/scan` | Submit a BOM, returns `job_id`, format, component count |
| `GET` | `/scan/{job_id}/status` | SSE — real-time progress |
| `GET` | `/scan/{job_id}/results` | Parsed results per scanner |
| `GET` | `/scan/{job_id}/meta` | Metadata (date, binary + DB versions) |
| `GET` | `/scan/{job_id}/download` | ZIP of raw results + consolidated |
| `GET` | `/config` | Configuration view (no secrets) |
| `GET` | `/ready` | Database readiness (200 ready / 503 otherwise) |
| `GET` | `/health` | Health check |

### CI/CD example (curl)

```bash
# Start a scan
JOB=$(curl -s -F "file=@sbom.json" http://localhost:8000/scan | jq -r '.job_id')

# Follow progress
curl -N http://localhost:8000/scan/$JOB/status

# Fetch results, metadata and the raw ZIP
curl -s http://localhost:8000/scan/$JOB/results
curl -s http://localhost:8000/scan/$JOB/meta
curl -O http://localhost:8000/scan/$JOB/download
```

---

## Local Kubernetes deployment

Two self-contained kustomize overlays target a local cluster (Docker Desktop or
kind). Both back the scanner DB cache with a static `hostPath` PV + PVC and run a
single replica (`Recreate` strategy, RWO volume).

| Overlay | Exposure | Make target |
|---------|----------|-------------|
| `local` | HTTP ingress on `app.kube.local` | `make k8s-up` |
| `dev` | HTTPS ingress on `aybomvulnscan.local` (self-signed TLS secret) | `make k8s-dev` |

### 1. Install the ingress-nginx controller (one-time)

Both overlays expose the app through an Ingress, so the cluster needs an
ingress-nginx controller. Install it (pinned version) with:

```bash
make k8s-ingress-nginx
```

This applies the upstream `cloud` manifest and waits for the controller rollout.
On Docker Desktop the controller `Service` is of type `LoadBalancer` and its
`EXTERNAL-IP` resolves to `localhost`, so the ingress is reachable directly on
host ports 80/443. Verify with:

```bash
kubectl -n ingress-nginx get svc ingress-nginx-controller   # EXTERNAL-IP -> localhost
```

> If `EXTERNAL-IP` stays `<pending>`, the Docker Desktop LoadBalancer integration
> is degraded — restart Kubernetes (Docker Desktop → Settings → Kubernetes), or
> fall back to a port-forward: `make k8s-ingress-pf` → `http://app.kube.local:8080`.

### 2. Map the hostname

```bash
# /etc/hosts
127.0.0.1 app.kube.local          # local overlay
127.0.0.1 aybomvulnscan.local     # dev overlay
```

### 3. Deploy

```bash
make k8s-up      # build image + apply 'local' overlay  -> http://app.kube.local
# or
make k8s-dev     # build image + apply 'dev' overlay + TLS secret -> https://aybomvulnscan.local
```

### Kubernetes Make targets

| Command | Effect |
|---------|--------|
| `make k8s-ingress-nginx` | Install the ingress-nginx controller |
| `make k8s-up` | Build + deploy the `local` overlay (HTTP ingress + PVC cache) |
| `make k8s-dev` | Build + deploy the `dev` overlay (HTTPS ingress + TLS secret) |
| `make k8s-tls` | (Re)create the self-signed TLS secret for `dev` |
| `make k8s-ingress-pf` | Port-forward the ingress controller to `:8080` |
| `make k8s-pf` | Port-forward the Service to `localhost:8000` (no ingress) |
| `make k8s-status` | Show pods / svc / deploy / pvc / ingress |
| `make k8s-logs` | Follow app logs |
| `make k8s-down` | Delete the deployment (namespace + PV) |

> The image is built locally and consumed with `imagePullPolicy: IfNotPresent`
> (no registry needed). Without an ingress controller, skip step 1 and reach the
> app via `make k8s-pf` → `http://localhost:8000`.

---

## AKS deployment

The application is stateless (apart from the database cache) and fully configurable through environment variables.
Mount `config.yml` via a ConfigMap if scanner customization is needed; a persistent volume can be mounted on the scanner cache (`/root/.cache`) to avoid re-downloading databases on pod restart.

```yaml
# ConfigMap example
apiVersion: v1
kind: ConfigMap
metadata:
  name: aybomvulnscan-config
data:
  config.yml: |
    server:
      port: 8000
    ...
```

---

## Links

- [Specification](docs/REQUIREMENTS.md)
- [CycloneDX Specification](https://cyclonedx.org/specification/overview/) · [VEX/VDR](https://cyclonedx.org/capabilities/vdr/)
- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
- [SPDX Specification](https://spdx.github.io/spdx-spec/)
- [NVD CVE Database](https://nvd.nist.gov/) · [OSV.dev](https://osv.dev/)

<!-- version: 4 -->
<!-- path: docs/REQUIREMENTS.md -->
<!-- project: AyFondation/AyBomVulnScan -->

# AyBomVulnScan — Specification

**Organization:** AyFondation  
**Project:** AyBomVulnScan  
**Document version:** 3  
**Status:** Aligned with the current implementation  

---

## 1. Context and objectives

### 1.1 Context

As part of compliance with ISO 21434 (automotive product cybersecurity) and the Cyber Resilience Act (CRA), identifying known vulnerabilities (CVE) in a product's software and firmware components is a mandatory activity throughout the product lifecycle.

Existing CI/CD pipelines (Azure DevOps) already cover Docker image scanning via Trivy. AyBomVulnScan extends this capability to ad hoc use on product BOMs, with a UI dedicated to cybersecurity analysts and an API enabling integration into existing pipelines.

### 1.2 Objectives

- Provide a web interface to upload a BOM and obtain the vulnerabilities identified by several open-source scanners.
- Consolidate scan results in a component-structured UI, with a cross-scanner deduplicated synthesis view.
- Guarantee that every scan runs with the latest available binary and vulnerability-database versions.
- Allow exporting results in standard formats (CycloneDX VDR, SARIF) for interoperability and CI/CD.
- Remain deployable locally (Docker) and on AKS without code changes.

---

## 2. Business requirements

### 2.1 Supported BOM formats

| ID | Requirement |
|----|-------------|
| BIZ-01 | The system must accept BOMs in CycloneDX JSON format (spec 1.2 to 1.6) |
| BIZ-02 | The system must accept BOMs in CycloneDX XML format (spec 1.2 to 1.6) |
| BIZ-03 | The system must accept BOMs in SPDX JSON format (spec 2.x) |
| BIZ-04 | The system must accept BOMs in SPDX tag-value format (.spdx) |
| BIZ-05 | The format must be detected automatically from the extension and the content |

### 2.2 BOM validation

| ID | Requirement |
|----|-------------|
| BIZ-10 | The BOM must be validated client-side before upload (format detection, immediate feedback) |
| BIZ-11 | The system must report blocking errors (missing required fields, malformed JSON/XML) |
| BIZ-12 | The system must report non-blocking warnings (missing version, missing serialNumber) |
| BIZ-13 | The number of detected components must be shown before the scan is started |
| BIZ-14 | A scan cannot be started if the BOM is invalid (blocking errors) |
| BIZ-15 | The uploaded file must be persisted under a canonical name recognized by the scanners (osv-scanner infers the format from the filename) |

### 2.3 Multi-tool scan

| ID | Requirement |
|----|-------------|
| BIZ-20 | The system must run Trivy, Grype and OSV-Scanner on the uploaded BOM |
| BIZ-21 | Scans must run in parallel |
| BIZ-22 | The user must receive real-time progress feedback for each scanner |
| BIZ-23 | A scanner in error must not block the others |
| BIZ-24 | Before each scan, the system must check whether a newer binary version is available |
| BIZ-25 | Automatic binary updates must be configurable per scanner |
| BIZ-26 | Before each scan, the system must force an update of each scanner's vulnerability database (CVE) to guarantee the latest known CVEs — configurable, non-blocking on failure |
| BIZ-27 | Vulnerability databases must be pre-downloaded at startup (warm-up) to reduce first-scan latency; the readiness state must be exposed and surfaced in the UI |
| BIZ-28 | The binary and database versions actually used must be captured at scan time |

### 2.4 Results display

| ID | Requirement |
|----|-------------|
| BIZ-30 | Results must be presented in a tabbed interface: a "Synthesis" tab (first and selected by default) plus one tab per scanner |
| BIZ-31 | Each tab must show a left panel listing components as a tree |
| BIZ-32 | Selecting the tree root must show all CVEs across all components |
| BIZ-33 | Selecting a component must filter the CVEs associated with that component |
| BIZ-34 | The tree must show, per node, the `shown/total` CVE count according to the active filters; the sum of component nodes must be consistent with the root |
| BIZ-35 | The CVE table must display: CVE identifier, severity, component, affected version, fixed version, description |
| BIZ-36 | The CVE table must be filterable by severity (CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN) |
| BIZ-37 | The CVE table must be filterable by component (free text field) |
| BIZ-38 | Clicking a CVE must open a detail panel (all available fields + external NVD / OSV.dev / GitHub Advisory links) |
| BIZ-39 | The "Synthesis" tab must present the deduplicated list of all CVEs (no cross-scanner duplicates), each CVE tagged with the scanner(s) that reported it |

### 2.5 Export and download

| ID | Requirement |
|----|-------------|
| BIZ-50 | The user must be able to download a ZIP containing each scanner's raw results (native JSON) plus a consolidated file (`consolidated.json`) |
| BIZ-51 | The user must be able to export, per tab, either the current (filtered) selection or the entire tab content |
| BIZ-52 | The export must be available in standard formats: CycloneDX VDR (JSON), SARIF 2.1.0, and a flat JSON |
| BIZ-53 | The export must include metadata: extraction date, BOM format, source(s)/scanner(s) per CVE, binary and database versions used |

### 2.6 Configuration (read-only view)

| ID | Requirement |
|----|-------------|
| BIZ-60 | The UI must expose a read-only configuration view (scanners, enablement, update sources) |
| BIZ-61 | The configuration view must show, per scanner, the local binary version and its vulnerability-database version |
| BIZ-62 | The configuration view must never expose a secret (e.g. `GITHUB_TOKEN`) |

### 2.7 CI/CD integration

| ID | Requirement |
|----|-------------|
| BIZ-70 | The REST API must allow submitting a BOM and retrieving the results without going through the UI |
| BIZ-71 | The API must expose a progress-tracking endpoint |
| BIZ-72 | The API must expose a raw-results download endpoint (ZIP) |
| BIZ-73 | The API must expose a scan metadata endpoint (versions, extraction date) |
| BIZ-74 | The API must expose a readiness endpoint reflecting the vulnerability-database preparation state |

---

## 3. Technical requirements

### 3.1 Architecture

| ID | Requirement |
|----|-------------|
| TECH-01 | The backend must be implemented in Python with FastAPI |
| TECH-02 | The frontend must be implemented in HTML + vanilla JavaScript (no framework) |
| TECH-03 | Progress communication must use Server-Sent Events (SSE) |
| TECH-04 | Scans must be executed as non-blocking asyncio subprocesses |
| TECH-05 | The application must be packaged in a single Docker image |
| TECH-06 | The Synthesis tab's cross-scanner deduplication must be performed client-side from the parsed results |

### 3.2 Configuration

| ID | Requirement |
|----|-------------|
| TECH-10 | The listening port must be configurable (default: 8000) |
| TECH-11 | Binary download URLs must be configurable in `config.yml` |
| TECH-12 | Each scanner must be individually enable/disable-able in `config.yml` |
| TECH-13 | The GitHub token (for the releases API) must be injected via the `GITHUB_TOKEN` environment variable |
| TECH-14 | The maximum uploaded BOM size must be configurable (default: 50 MB) |
| TECH-15 | The scan timeout must be configurable (default: 300 seconds) |
| TECH-16 | Database warm-up at startup must be configurable (`scan.warm_db_on_startup`, default: true) |
| TECH-17 | Forced database update before each scan must be configurable (`scan.update_db_before_scan`, default: true) |
| TECH-18 | Binary/database version capture at scan time must be configurable (`scan.capture_versions`, default: true) |

### 3.3 Binary and database updates

| ID | Requirement |
|----|-------------|
| TECH-20 | The system must query the GitHub Releases API for the latest version of each scanner |
| TECH-21 | The local version of each binary must be compared to the GitHub version before each scan |
| TECH-22 | If a newer version is available, the binary must be downloaded and replaced before the scan |
| TECH-23 | A binary update failure must not block the scan (fallback to the local version) |
| TECH-24 | The vulnerability-database update (Trivy, Grype) must be triggered before the scan; failure must not block the scan (fallback to the local database). OSV-Scanner queries the OSV.dev API online (no local database) |
| TECH-25 | Vulnerability databases must persist across container restarts (volume mounted on the scanner cache) |
| TECH-26 | Scanner binaries must be integrity- and authenticity-verified before installation — both at image build and at runtime auto-update: SHA-256 against the release checksums (L1) plus signature/provenance (L2: cosign for Trivy/Grype, SLSA via slsa-verifier for OSV-Scanner). Verification fails closed (the build aborts; the runtime keeps the local version) |

### 3.4 REST API

| ID | Requirement |
|----|-------------|
| TECH-30 | `POST /scan` — upload BOM, returns `job_id`, format and component count |
| TECH-31 | `GET /scan/{job_id}/status` — SSE progress stream |
| TECH-32 | `GET /scan/{job_id}/results` — parsed results per scanner |
| TECH-33 | `GET /scan/{job_id}/meta` — metadata (date, binary + database versions) |
| TECH-34 | `GET /scan/{job_id}/download` — ZIP of raw results + consolidated |
| TECH-35 | `GET /ready` — database readiness (200 if ready, 503 otherwise) |
| TECH-36 | `GET /health` — liveness health check |
| TECH-37 | `GET /config` — secret-free configuration view (binary + database versions) |

### 3.5 Deployment

| ID | Requirement |
|----|-------------|
| TECH-40 | The Docker image must be based on `debian:slim` |
| TECH-41 | The image must embed the three scan binaries at build time |
| TECH-42 | A `docker-compose.yml` file must allow a one-command startup |
| TECH-43 | The application must be deployable on AKS without code changes (environment-variable configuration) |
| TECH-44 | The scan temp directory must be configurable (default: `/tmp/aybomvulnscan`) |

### 3.6 Quality and robustness

| ID | Requirement |
|----|-------------|
| TECH-50 | Each scanner must have an individually configurable timeout |
| TECH-51 | Scan errors must be captured and returned in the response without crashing the server |
| TECH-52 | Scan temp files must be removed on application shutdown |
| TECH-53 | The API must return appropriate HTTP codes (400 invalid BOM, 413 too large, 404 unknown job, 202 scan in progress) |
| TECH-54 | Parsers must normalize heterogeneous results: upper-cased severities, CVE identifiers (not GHSA) when a CVE alias exists, deduplication of a single scanner's alias entries |
| TECH-55 | An automated test suite (pytest) must be maintained with a blocking coverage threshold (≥ 90%) |

---

## 4. Constraints

| ID | Constraint |
|----|------------|
| CON-01 | All components (backend, frontend, scanners) must be open source |
| CON-02 | No dependency on a third-party cloud service for scanning (OSV.dev is the public database queried by OSV-Scanner) |
| CON-03 | The application source code (comments, variables, configs), the user interface, and all messages must be in English |
| CON-04 | Scan submission is open (no authentication required) |
| CON-05 | History access is open (no authentication required) — future evolution possible |

---

## 5. Covered scanners

| Scanner | Vendor | License | CVE source |
|---------|--------|---------|------------|
| Trivy | Aqua Security | Apache 2.0 | NVD, OSV, GitHub Advisories |
| Grype | Anchore | Apache 2.0 | NVD, GitHub Advisories, OSS Index |
| OSV-Scanner | Google | Apache 2.0 | OSV.dev |

---

## 6. Out of scope (current)

- Result persistence (database, MinIO)
- Authentication and role management
- Hardware BOM support (CPE matching NVD)
- Notifications (email, webhook) on scan completion
- Aggregated multi-BOM dashboard

> Note: cross-scanner CVE deduplication, initially out of scope for v1, is now **delivered** (Synthesis tab, BIZ-39).

---

*Document produced as part of the AyFondation/AyBomVulnScan project.*

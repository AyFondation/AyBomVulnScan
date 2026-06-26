# version: 12
# path: app/scanner.py
# project: AyFondation/AyBomVulnScan

import asyncio
import hashlib
import json
import logging
import os
import re
import shutil
import stat
import tarfile
import tempfile
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Callable

import httpx
import yaml

from validator import BomFormat

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Config loader
# ---------------------------------------------------------------------------

def load_config(path: str = "config.yml") -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

class ScanStatus(str, Enum):
    PENDING   = "pending"
    UPDATING  = "updating"
    RUNNING   = "running"
    DONE      = "done"
    ERROR     = "error"


@dataclass
class ScannerEvent:
    scanner: str
    status: ScanStatus
    message: str
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())


@dataclass
class CVEFinding:
    cve_id: str
    severity: str
    component: str
    version: str
    description: str
    scanner: str
    fixed_version: str = ""


@dataclass
class ScannerResult:
    scanner: str
    status: ScanStatus
    findings: list[CVEFinding]
    raw: dict
    error: str = ""


@dataclass
class ScanJob:
    job_id: str
    bom_path: str
    status: ScanStatus
    results: dict[str, ScannerResult]
    events: list[ScannerEvent]
    created_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    bom_format: str = ""
    component_count: int = 0
    # Versions actually used for this scan (captured after binary + DB updates).
    scanner_versions: dict = field(default_factory=dict)
    db_versions: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# In-memory job store
# ---------------------------------------------------------------------------

_jobs: dict[str, ScanJob] = {}


def create_job(bom_path: str) -> ScanJob:
    job = ScanJob(
        job_id=str(uuid.uuid4()),
        bom_path=bom_path,
        status=ScanStatus.PENDING,
        results={},
        events=[],
    )
    _jobs[job.job_id] = job
    return job


def get_job(job_id: str) -> ScanJob | None:
    return _jobs.get(job_id)


# ---------------------------------------------------------------------------
# GitHub release update check
# ---------------------------------------------------------------------------

async def _get_latest_github_version(repo: str, token: str | None) -> str | None:
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    url = f"https://api.github.com/repos/{repo}/releases/latest"
    async with httpx.AsyncClient(timeout=10) as client:
        try:
            r = await client.get(url, headers=headers)
            r.raise_for_status()
            return r.json().get("tag_name", "").lstrip("v")
        except Exception as e:
            logger.warning(f"GitHub release check failed for {repo}: {e}")
            return None


async def _get_local_version(binary: str, scanner_name: str) -> str | None:
    """Run binary --version and extract semver."""
    try:
        proc = await asyncio.create_subprocess_exec(
            binary, "--version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=5)
        output = (stdout + stderr).decode("utf-8", errors="replace")
        match = re.search(r"(\d+\.\d+\.\d+)", output)
        return match.group(1) if match else None
    except Exception as e:
        logger.warning(f"Could not get local version for {scanner_name}: {e}")
        return None


# ---------------------------------------------------------------------------
# Supply-chain verification of a downloaded scanner asset (mirrors the
# build-time checks in the Dockerfile): SHA-256 against the release checksums
# (L1) + signature/provenance authenticity (L2). cosign / slsa-verifier are
# baked into the runtime image.
# ---------------------------------------------------------------------------

_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
_COSIGN_IDENTITY = {
    "trivy": "^https://github.com/aquasecurity/trivy/.+",
    "grype": "^https://github.com/anchore/grype/.+",
}


def _asset_url(assets: list, suffix: str) -> str | None:
    return next((a["browser_download_url"] for a in assets
                 if a["name"].endswith(suffix)), None)


def _sha256_matches(asset_path: Path, checksums_path: Path, asset_name: str) -> bool:
    h = hashlib.sha256()
    with open(asset_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    digest = h.hexdigest()
    with open(checksums_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2 and parts[1] == asset_name:
                return parts[0].lower() == digest
    return False


async def _run_verify(cmd: list, cwd: str) -> tuple[int, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd, cwd=cwd,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    out, _ = await proc.communicate()
    return proc.returncode, out.decode("utf-8", "replace")


async def _verify_downloaded_asset(scanner_name, version, asset_name, assets,
                                   client, tmpdir) -> bool:
    """True only if the asset passes SHA-256 (L1) and signature/SLSA (L2)."""
    async def _fetch(url: str, name: str) -> None:
        async with client.stream("GET", url, follow_redirects=True) as r:
            r.raise_for_status()
            with open(Path(tmpdir) / name, "wb") as fh:
                async for chunk in r.aiter_bytes(8192):
                    fh.write(chunk)

    try:
        if scanner_name in ("trivy", "grype"):
            ck = _asset_url(assets, "_checksums.txt")
            if not ck:
                return False
            await _fetch(ck, "checksums.txt")
            if scanner_name == "trivy":
                bundle = _asset_url(assets, "_checksums.txt.sigstore.json")
                if not bundle:
                    return False
                await _fetch(bundle, "checksums.sigstore.json")
                cmd = ["cosign", "verify-blob", "--new-bundle-format",
                       "--bundle", "checksums.sigstore.json",
                       "--certificate-identity-regexp", _COSIGN_IDENTITY["trivy"],
                       "--certificate-oidc-issuer", _OIDC_ISSUER, "checksums.txt"]
            else:
                sig = _asset_url(assets, "_checksums.txt.sig")
                pem = _asset_url(assets, "_checksums.txt.pem")
                if not (sig and pem):
                    return False
                await _fetch(sig, "checksums.sig")
                await _fetch(pem, "checksums.pem")
                cmd = ["cosign", "verify-blob",
                       "--certificate", "checksums.pem", "--signature", "checksums.sig",
                       "--certificate-identity-regexp", _COSIGN_IDENTITY["grype"],
                       "--certificate-oidc-issuer", _OIDC_ISSUER, "checksums.txt"]
            rc, out = await _run_verify(cmd, tmpdir)
            if rc != 0:
                logger.warning(f"cosign verify failed for {scanner_name}: {out[:200]}")
                return False
            return _sha256_matches(Path(tmpdir) / asset_name,
                                   Path(tmpdir) / "checksums.txt", asset_name)

        if scanner_name == "osv_scanner":
            sums = _asset_url(assets, "SHA256SUMS")
            prov = _asset_url(assets, "intoto.jsonl")
            if not (sums and prov):
                return False
            await _fetch(sums, "SHA256SUMS")
            await _fetch(prov, "provenance.intoto.jsonl")
            if not _sha256_matches(Path(tmpdir) / asset_name,
                                   Path(tmpdir) / "SHA256SUMS", asset_name):
                return False
            cmd = ["slsa-verifier", "verify-artifact", asset_name,
                   "--provenance-path", "provenance.intoto.jsonl",
                   "--source-uri", "github.com/google/osv-scanner",
                   "--source-tag", f"v{version}"]
            rc, out = await _run_verify(cmd, tmpdir)
            if rc != 0:
                logger.warning(f"slsa-verifier failed for osv_scanner: {out[:200]}")
                return False
            return True
    except Exception as e:  # noqa: BLE001 — verification must fail closed
        logger.warning(f"Verification error for {scanner_name}: {e}")
        return False

    return False  # unknown scanner — fail closed


async def _download_and_install_binary(
    scanner_name: str,
    cfg: dict,
    version: str,
    emit: Callable[[ScannerEvent], None],
    verify: bool = True,
) -> bool:
    """Download latest binary from GitHub and replace local binary."""
    pattern: str = cfg.get("release_asset_pattern", "")
    asset_name = pattern.replace("{version}", version)
    repo = cfg["github_repo"]
    binary_path = cfg["binary"]
    token = os.environ.get("GITHUB_TOKEN")

    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    # Resolve asset download URL
    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    async with httpx.AsyncClient(timeout=30) as client:
        try:
            r = await client.get(api_url, headers=headers)
            r.raise_for_status()
            assets = r.json().get("assets", [])
            download_url = next(
                (a["browser_download_url"] for a in assets if a["name"] == asset_name),
                None,
            )
            if not download_url:
                emit(ScannerEvent(scanner_name, ScanStatus.UPDATING,
                                  f"Asset '{asset_name}' not found — keeping local version"))
                return False

            emit(ScannerEvent(scanner_name, ScanStatus.UPDATING, f"Downloading {asset_name}..."))

            with tempfile.TemporaryDirectory() as tmpdir:
                dest = Path(tmpdir) / asset_name
                async with client.stream("GET", download_url, follow_redirects=True) as resp:
                    resp.raise_for_status()
                    with open(dest, "wb") as f:
                        async for chunk in resp.aiter_bytes(8192):
                            f.write(chunk)

                # Supply-chain verification (SHA-256 + signature/SLSA) before
                # installing — mirrors the build-time checks. Fails closed.
                if verify:
                    emit(ScannerEvent(scanner_name, ScanStatus.UPDATING,
                                      "Verifying binary integrity + signature..."))
                    verified = await _verify_downloaded_asset(
                        scanner_name, version, asset_name, assets, client, tmpdir)
                    if not verified:
                        emit(ScannerEvent(scanner_name, ScanStatus.UPDATING,
                                          "Integrity/signature verification FAILED — keeping local version"))
                        return False

                # Extract if tarball, else treat as raw binary
                final_bin: Path | None = None
                if asset_name.endswith(".tar.gz"):
                    with tarfile.open(dest, "r:gz") as tar:
                        members = [m for m in tar.getmembers()
                                   if m.name.split("/")[-1] == scanner_name
                                   or m.name.split("/")[-1] == Path(binary_path).name]
                        if not members:
                            emit(ScannerEvent(scanner_name, ScanStatus.UPDATING,
                                              "Binary not found in archive — keeping local version"))
                            return False
                        tar.extract(members[0], path=tmpdir)
                        final_bin = Path(tmpdir) / members[0].name
                else:
                    final_bin = dest

                if final_bin and final_bin.exists():
                    shutil.copy2(final_bin, binary_path)
                    os.chmod(binary_path, os.stat(binary_path).st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
                    emit(ScannerEvent(scanner_name, ScanStatus.UPDATING, f"Binary updated → v{version}"))
                    return True

        except Exception as e:
            emit(ScannerEvent(scanner_name, ScanStatus.UPDATING,
                              f"Update failed ({e}) — keeping local version"))
            return False

    return False


async def check_and_update_binary(
    scanner_name: str,
    cfg: dict,
    emit: Callable[[ScannerEvent], None],
    verify: bool = True,
) -> None:
    if not cfg.get("update_check", True):
        return

    token = os.environ.get("GITHUB_TOKEN")
    repo = cfg["github_repo"]
    binary = cfg["binary"]

    latest = await _get_latest_github_version(repo, token)
    if not latest:
        emit(ScannerEvent(scanner_name, ScanStatus.UPDATING, "Could not check the remote version"))
        return

    local = await _get_local_version(binary, scanner_name)

    if local == latest:
        emit(ScannerEvent(scanner_name, ScanStatus.UPDATING, f"Binary up to date (v{local})"))
        return

    emit(ScannerEvent(scanner_name, ScanStatus.UPDATING,
                      f"Update available: v{local} → v{latest}"))
    await _download_and_install_binary(scanner_name, cfg, latest, emit, verify)


# ---------------------------------------------------------------------------
# Vulnerability DB warm-up
# ---------------------------------------------------------------------------
# trivy/grype download a large local vulnerability DB on first use (grype ~1.7GB),
# which makes the first scan slow. We pre-download them on startup and expose the
# state via /ready so the UI can show progress. osv-scanner queries the OSV API
# online and needs no local DB.

# scanner name -> warm-up subcommand
_DB_WARM_CMDS = {
    "grype": ["db", "update"],
    "trivy": ["image", "--download-db-only"],
}

# scanner name -> "pending" | "downloading" | "ready" | "error"
DB_STATUS: dict[str, str] = {}


async def _warm_one(name: str, cfg: dict) -> None:
    binary = cfg["binary"]
    DB_STATUS[name] = "downloading"
    try:
        proc = await asyncio.create_subprocess_exec(
            binary, *_DB_WARM_CMDS[name],
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await proc.communicate()
        if proc.returncode == 0:
            DB_STATUS[name] = "ready"
        else:
            DB_STATUS[name] = "error"
            logger.warning(f"DB warm-up failed for {name}: {stderr.decode()[:200]}")
    except Exception as e:  # noqa: BLE001 — warm-up must never crash startup
        DB_STATUS[name] = "error"
        logger.warning(f"DB warm-up error for {name}: {e}")


async def warm_databases(config: dict) -> None:
    """Pre-download scanner vulnerability DBs (best-effort, runs in background)."""
    enabled = {n: c for n, c in config.get("scanners", {}).items() if c.get("enabled", True)}
    # Seed terminal states first so /ready is meaningful from the start.
    for name in enabled:
        DB_STATUS[name] = "pending" if name in _DB_WARM_CMDS else "ready"
    await asyncio.gather(*(
        _warm_one(name, cfg) for name, cfg in enabled.items() if name in _DB_WARM_CMDS
    ))


def databases_ready() -> bool:
    """True once no enabled scanner DB is still pending/downloading."""
    return bool(DB_STATUS) and all(s not in ("pending", "downloading") for s in DB_STATUS.values())


async def _update_db(name: str, cfg: dict, emit: Callable[[ScannerEvent], None]) -> None:
    """Force the latest vulnerability DB before a scan (best-effort, non-blocking
    on failure — a stale local DB is better than aborting the scan)."""
    if name not in _DB_WARM_CMDS:
        return  # e.g. osv-scanner queries the OSV API online
    emit(ScannerEvent(name, ScanStatus.UPDATING, "Checking vulnerability DB..."))
    try:
        proc = await asyncio.create_subprocess_exec(
            cfg["binary"], *_DB_WARM_CMDS[name],
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await proc.communicate()
        if proc.returncode == 0:
            emit(ScannerEvent(name, ScanStatus.UPDATING, "Vulnerability DB up to date"))
        else:
            emit(ScannerEvent(name, ScanStatus.UPDATING, "DB update warning — using local DB"))
            logger.warning(f"DB update failed for {name}: {stderr.decode()[:200]}")
    except Exception as e:  # noqa: BLE001
        emit(ScannerEvent(name, ScanStatus.UPDATING, f"DB update failed ({e}) — using local DB"))


async def _db_version(name: str, binary: str) -> str:
    """Human-readable version of a scanner's local vulnerability DB."""
    try:
        if name == "grype":
            proc = await asyncio.create_subprocess_exec(
                binary, "db", "status",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, err = await asyncio.wait_for(proc.communicate(), timeout=10)
            txt = (out + err).decode("utf-8", "replace")
            schema = re.search(r"Schema:\s*(\S+)", txt)
            built = re.search(r"Built:\s*(\S+)", txt)
            if schema:
                return schema.group(1) + (f" (built {built.group(1)})" if built else "")
            return "unknown"
        if name == "trivy":
            proc = await asyncio.create_subprocess_exec(
                binary, "version", "--format", "json",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
            vdb = (json.loads(out.decode("utf-8", "replace") or "{}").get("VulnerabilityDB") or {})
            if vdb:
                return f"v{vdb.get('Version', '?')} (updated {vdb.get('UpdatedAt', '?')})"
            return "unknown"
        if name == "osv_scanner":
            return "online (api.osv.dev)"
    except Exception:
        return "unknown"
    return "unknown"


async def get_db_versions(config: dict) -> dict[str, str]:
    """Map each enabled scanner to its local vulnerability DB version."""
    enabled = {n: c for n, c in config.get("scanners", {}).items() if c.get("enabled", True)}
    return {n: await _db_version(n, c.get("binary", "")) for n, c in enabled.items()}


# ---------------------------------------------------------------------------
# Scanner runners
# ---------------------------------------------------------------------------

# CycloneDX XML namespaces (spec 1.2 -> 1.6), newest first.
_CDX_XML_NAMESPACES = [
    "http://cyclonedx.org/schema/bom/1.6",
    "http://cyclonedx.org/schema/bom/1.5",
    "http://cyclonedx.org/schema/bom/1.4",
    "http://cyclonedx.org/schema/bom/1.3",
    "http://cyclonedx.org/schema/bom/1.2",
]


def _cyclonedx_xml_to_json(xml_path: str) -> str:
    """Transcode a CycloneDX XML BOM to a temporary CycloneDX JSON file.

    Trivy cannot scan cyclonedx-xml (JSON only) whereas Grype/OSV handle XML
    natively; transcoding lets every enabled scanner run on a CycloneDX XML BOM
    (BIZ-02 + BIZ-20). Only the fields scanners match on are carried
    (purl/cpe/name/version/group/type). The caller owns cleanup of the returned
    path.
    """
    root = ET.parse(xml_path).getroot()

    ns = next((c for c in _CDX_XML_NAMESPACES if c in root.tag), None)
    prefix = f"{{{ns}}}" if ns else ""
    spec_version = ns.rsplit("/", 1)[-1] if ns else "1.6"

    def _text(el: ET.Element, tag: str) -> str | None:
        child = el.find(f"{prefix}{tag}")
        return child.text if child is not None and child.text else None

    components: list[dict] = []
    container = root.find(f"{prefix}components")
    comps = container.findall(f"{prefix}component") if container is not None else []
    for comp in comps:
        entry: dict = {"type": comp.get("type") or "library"}
        ref = comp.get("bom-ref")
        if ref:
            entry["bom-ref"] = ref
        for tag in ("group", "name", "version", "purl"):
            val = _text(comp, tag)
            if val:
                entry[tag] = val
        cpe = _text(comp, "cpe")
        if cpe:
            entry["cpe"] = cpe
        components.append(entry)

    try:
        bom_version = int(root.get("version") or 1)
    except ValueError:
        bom_version = 1

    doc: dict = {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "version": bom_version,
        "components": components,
    }
    serial = root.get("serialNumber")
    if serial:
        doc["serialNumber"] = serial

    fd, json_path = tempfile.mkstemp(suffix=".cdx.json", prefix="trivy-")
    with os.fdopen(fd, "w") as f:
        json.dump(doc, f)
    return json_path


async def _run_trivy(bom_path: str, binary: str, timeout: int) -> tuple[int, bytes, bytes]:
    proc = await asyncio.create_subprocess_exec(
        binary, "sbom",
        "--format", "json",
        "--quiet",
        bom_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    return proc.returncode, stdout, stderr


async def _run_grype(bom_path: str, binary: str, timeout: int) -> tuple[int, bytes, bytes]:
    proc = await asyncio.create_subprocess_exec(
        binary,
        "--output", "json",
        "--quiet",
        f"sbom:{bom_path}",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    return proc.returncode, stdout, stderr


async def _run_osv_scanner(bom_path: str, binary: str, timeout: int) -> tuple[int, bytes, bytes]:
    proc = await asyncio.create_subprocess_exec(
        binary,
        "--sbom", bom_path,
        "--format", "json",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    return proc.returncode, stdout, stderr


# ---------------------------------------------------------------------------
# Result parsers
# ---------------------------------------------------------------------------

def _parse_trivy(raw: dict) -> list[CVEFinding]:
    findings = []
    for result in raw.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            findings.append(CVEFinding(
                cve_id=vuln.get("VulnerabilityID", "N/A"),
                severity=vuln.get("Severity", "UNKNOWN"),
                component=vuln.get("PkgName", "unknown"),
                version=vuln.get("InstalledVersion", ""),
                fixed_version=vuln.get("FixedVersion", ""),
                description=vuln.get("Description", ""),
                scanner="trivy",
            ))
    return findings


def _parse_grype(raw: dict) -> list[CVEFinding]:
    findings = []
    for match in raw.get("matches", []):
        vuln = match.get("vulnerability", {})
        artifact = match.get("artifact", {})
        # grype's primary id is often a GHSA; prefer the CVE from
        # relatedVulnerabilities so results line up with trivy/osv (the
        # consolidated/synthesis view dedups on the CVE id).
        related = [r.get("id", "") for r in match.get("relatedVulnerabilities", [])]
        cve_ids = [r for r in related if r.startswith("CVE-")]
        cve_id = cve_ids[0] if cve_ids else vuln.get("id", "N/A")
        findings.append(CVEFinding(
            cve_id=cve_id,
            # grype reports capitalized severities (Critical/High); normalize to
            # upper-case so they match trivy/osv and the UI severity filter.
            severity=(vuln.get("severity") or "UNKNOWN").upper(),
            component=artifact.get("name", "unknown"),
            version=artifact.get("version", ""),
            fixed_version=", ".join(vuln.get("fix", {}).get("versions", [])),
            description=vuln.get("description", ""),
            scanner="grype",
        ))
    return findings


def _cvss_to_severity(score: str | None) -> str:
    """Bucket a CVSS base score (string) into a severity label."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if value >= 9.0:
        return "CRITICAL"
    if value >= 7.0:
        return "HIGH"
    if value >= 4.0:
        return "MEDIUM"
    if value > 0:
        return "LOW"
    return "UNKNOWN"


def _parse_osv(raw: dict) -> list[CVEFinding]:
    # osv-scanner lists the same CVE under several alias advisories (e.g.
    # PYSEC-xxx and GHSA-yyy both aliasing one CVE), emitting one vulnerability
    # entry per advisory. Resolving each to its CVE therefore produces duplicate
    # rows for the same (cve, package). Dedup so a CVE counts once per package.
    seen: dict[tuple, CVEFinding] = {}
    for result in raw.get("results", []):
        for package in result.get("packages", []):
            pkg = package.get("package", {})
            # osv-scanner v2: severity lives in groups[].max_severity (CVSS base
            # score), keyed by the vuln ids/aliases the group covers.
            severity_by_id: dict[str, str] = {}
            for group in package.get("groups", []):
                score = group.get("max_severity", "")
                for ident in group.get("ids", []) + group.get("aliases", []):
                    severity_by_id[ident] = score
            for vuln in package.get("vulnerabilities", []):
                # osv-scanner v2: aliases is a list of strings (e.g. "CVE-..").
                aliases = vuln.get("aliases", [])
                cve_ids = [a for a in aliases if a.startswith("CVE-")]
                cve_id = cve_ids[0] if cve_ids else vuln.get("id", "N/A")
                score = severity_by_id.get(vuln.get("id", ""))
                if score is None:
                    score = next((severity_by_id[a] for a in aliases
                                  if a in severity_by_id), None)
                component = pkg.get("name", "unknown")
                version = pkg.get("version", "")
                finding = CVEFinding(
                    cve_id=cve_id,
                    severity=_cvss_to_severity(score),
                    component=component,
                    version=version,
                    description=vuln.get("summary") or vuln.get("details", ""),
                    scanner="osv_scanner",
                )
                key = (cve_id, component, version)
                existing = seen.get(key)
                if existing is None:
                    seen[key] = finding
                else:
                    # Alias duplicate — keep the most informative fields.
                    if existing.severity == "UNKNOWN" and finding.severity != "UNKNOWN":
                        existing.severity = finding.severity
                    if not existing.description and finding.description:
                        existing.description = finding.description
    return list(seen.values())


_RUNNERS = {
    "trivy":       (_run_trivy,       _parse_trivy),
    "grype":       (_run_grype,       _parse_grype),
    "osv_scanner": (_run_osv_scanner, _parse_osv),
}


# ---------------------------------------------------------------------------
# Main orchestrator
# ---------------------------------------------------------------------------

async def run_scan_job(
    job: ScanJob,
    config: dict,
    event_callback: Callable[[ScannerEvent], None],
) -> None:
    """
    Orchestrates update checks + parallel scans.
    Emits ScannerEvents via event_callback throughout.
    """
    scanners_cfg = config.get("scanners", {})
    timeout = config.get("scan", {}).get("timeout_seconds", 300)

    enabled = {
        name: cfg for name, cfg in scanners_cfg.items()
        if cfg.get("enabled", True) and name in _RUNNERS
    }

    # --- Ensure latest binary + vulnerability DB before scanning ---
    # (sequential to avoid GitHub rate limit). Binary check honours BIZ-24;
    # the DB update guarantees the scan runs against the latest CVE data.
    update_db = config.get("scan", {}).get("update_db_before_scan", True)
    verify = config.get("scan", {}).get("verify_binaries", True)
    for name, cfg in enabled.items():
        await check_and_update_binary(name, cfg, event_callback, verify)
        if update_db:
            await _update_db(name, cfg, event_callback)

    # Capture the versions actually used for this scan (for the export metadata).
    if config.get("scan", {}).get("capture_versions", True):
        job.scanner_versions = {
            name: (await _get_local_version(cfg.get("binary", ""), name) or "unknown")
            for name, cfg in enabled.items()
        }
        job.db_versions = await get_db_versions(config)

    # --- Parallel scans ---
    async def _scan_one(name: str, cfg: dict) -> ScannerResult:
        runner, parser = _RUNNERS[name]
        binary = cfg["binary"]
        event_callback(ScannerEvent(name, ScanStatus.RUNNING, "Scanning..."))
        scan_path = job.bom_path
        converted: str | None = None
        try:
            # Trivy cannot scan cyclonedx-xml — feed it a transcoded JSON instead
            # (Grype/OSV keep the original XML).
            if name == "trivy" and job.bom_format == BomFormat.CYCLONEDX_XML:
                converted = _cyclonedx_xml_to_json(job.bom_path)
                scan_path = converted
            returncode, stdout, stderr = await runner(scan_path, binary, timeout)
            if not stdout.strip():
                raise ValueError(f"Empty output (rc={returncode}) — {stderr.decode()[:200]}")
            raw = json.loads(stdout)
            findings = parser(raw)
            event_callback(ScannerEvent(name, ScanStatus.DONE,
                                        f"Done — {len(findings)} finding(s)"))
            return ScannerResult(scanner=name, status=ScanStatus.DONE,
                                 findings=findings, raw=raw)
        except asyncio.TimeoutError:
            msg = f"Timeout after {timeout}s"
            event_callback(ScannerEvent(name, ScanStatus.ERROR, msg))
            return ScannerResult(scanner=name, status=ScanStatus.ERROR,
                                 findings=[], raw={}, error=msg)
        except Exception as e:
            msg = str(e)
            event_callback(ScannerEvent(name, ScanStatus.ERROR, msg))
            return ScannerResult(scanner=name, status=ScanStatus.ERROR,
                                 findings=[], raw={}, error=msg)
        finally:
            if converted:
                try:
                    os.unlink(converted)
                except OSError:
                    pass

    tasks = [_scan_one(name, cfg) for name, cfg in enabled.items()]
    results = await asyncio.gather(*tasks)

    for result in results:
        job.results[result.scanner] = result

    job.status = ScanStatus.DONE


# ---------------------------------------------------------------------------
# Config view (read-only, IHM-facing)
# ---------------------------------------------------------------------------

def _scanner_update_url(cfg: dict) -> str:
    """GitHub releases page derived from the configured repo (update source)."""
    repo = cfg.get("github_repo", "")
    return f"https://github.com/{repo}/releases" if repo else ""


async def get_config_view(config: dict) -> dict:
    """Build a secret-free snapshot of the runtime config for the IHM.

    Includes the live *local* version of each known scanner (via `--version`).
    Never exposes secrets: GITHUB_TOKEN lives only in the environment and is
    deliberately omitted, and only `github.api_base` is surfaced.
    """
    scanners_cfg = config.get("scanners", {})
    db_versions = await get_db_versions(config)
    scanners: list[dict] = []
    for name, cfg in scanners_cfg.items():
        local_version = None
        if name in _RUNNERS:
            local_version = await _get_local_version(cfg.get("binary", ""), name)
        scanners.append({
            "name": name,
            "enabled": cfg.get("enabled", True),
            "binary": cfg.get("binary", ""),
            "update_check": cfg.get("update_check", True),
            "github_repo": cfg.get("github_repo", ""),
            "release_asset_pattern": cfg.get("release_asset_pattern", ""),
            "update_url": _scanner_update_url(cfg),
            "local_version": local_version,
            "db_version": db_versions.get(name),
        })

    bom_cfg = config.get("bom", {})
    scan_cfg = config.get("scan", {})
    server_cfg = config.get("server", {})
    return {
        "server": {
            "host": server_cfg.get("host", "0.0.0.0"),
            "port": server_cfg.get("port", 8000),
        },
        "scanners": scanners,
        "bom": {
            "supported_formats": bom_cfg.get("supported_formats", []),
            "max_size_mb": bom_cfg.get("max_size_mb", 50),
        },
        "scan": {
            "timeout_seconds": scan_cfg.get("timeout_seconds", 300),
            "parallel": scan_cfg.get("parallel", True),
        },
        "github": {
            "api_base": config.get("github", {}).get("api_base", ""),
        },
    }

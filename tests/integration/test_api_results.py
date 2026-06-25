# version: 3
# path: tests/integration/test_api_results.py
# project: AyFondation/AyBomVulnScan

import asyncio
import io
import json
import zipfile
from unittest.mock import AsyncMock, patch

import pytest

import scanner


TRIVY_RAW = {
    "Results": [
        {
            "Target": "lodash",
            "Vulnerabilities": [
                {
                    "VulnerabilityID":  "CVE-2021-23337",
                    "PkgName":          "lodash",
                    "InstalledVersion": "4.17.15",
                    "FixedVersion":     "4.17.21",
                    "Severity":         "HIGH",
                    "Description":      "Command injection.",
                },
                {
                    "VulnerabilityID":  "CVE-2020-28500",
                    "PkgName":          "lodash",
                    "InstalledVersion": "4.17.15",
                    "FixedVersion":     "4.17.21",
                    "Severity":         "MEDIUM",
                    "Description":      "ReDoS.",
                },
            ],
        }
    ]
}

GRYPE_RAW = {"matches": []}
OSV_RAW   = {"results": []}


def _runner_mock(raw):
    return AsyncMock(return_value=(0, json.dumps(raw).encode(), b""))


def _patch_runners():
    """Patch the _RUNNERS registry (the orchestrator looks up runners there,
    NOT via the module-level names — rebinding scanner._run_trivy is a no-op)."""
    return patch.dict("scanner._RUNNERS", {
        "trivy":       (_runner_mock(TRIVY_RAW), scanner._parse_trivy),
        "grype":       (_runner_mock(GRYPE_RAW), scanner._parse_grype),
        "osv_scanner": (_runner_mock(OSV_RAW),   scanner._parse_osv),
    })


async def _submit_and_wait(client, bom: bytes, filename="sbom.json") -> str:
    """Helper: submit BOM, wait for scan completion, return job_id.

    The scan runs in a background task that only executes *after* POST returns,
    so the runner patch MUST stay active for the whole job lifetime (submit +
    poll), not just the POST call — otherwise the background task hits the real
    binaries.
    """
    with _patch_runners():
        resp = await client.post(
            "/scan",
            files={"file": (filename, bom, "application/json")},
        )
        assert resp.status_code == 200
        job_id = resp.json()["job_id"]
        # Poll until results ready (max 5s)
        for _ in range(50):
            r = await client.get(f"/scan/{job_id}/results")
            if r.status_code == 200:
                return job_id
            await asyncio.sleep(0.1)
    raise TimeoutError(f"Job {job_id} did not complete in time")


# ---------------------------------------------------------------------------
# GET /scan/{job_id}/results
# ---------------------------------------------------------------------------

@pytest.mark.integration
class TestGetResults:

    async def test_results_contain_all_scanners(self, client, cdx_json_valid):
        job_id = await _submit_and_wait(client, cdx_json_valid)
        resp = await client.get(f"/scan/{job_id}/results")
        assert resp.status_code == 200
        data = resp.json()
        assert "trivy" in data
        assert "grype" in data
        assert "osv_scanner" in data

    async def test_findings_structure_is_correct(self, client, cdx_json_valid):
        job_id = await _submit_and_wait(client, cdx_json_valid)
        resp = await client.get(f"/scan/{job_id}/results")
        trivy = resp.json()["trivy"]
        assert trivy["status"] == "done"
        assert len(trivy["findings"]) == 2
        f = trivy["findings"][0]
        assert "cve_id"        in f
        assert "severity"      in f
        assert "component"     in f
        assert "version"       in f
        assert "fixed_version" in f
        assert "description"   in f

    async def test_findings_values_are_correct(self, client, cdx_json_valid):
        job_id = await _submit_and_wait(client, cdx_json_valid)
        resp = await client.get(f"/scan/{job_id}/results")
        findings = resp.json()["trivy"]["findings"]
        cve_ids = {f["cve_id"] for f in findings}
        assert "CVE-2021-23337" in cve_ids
        assert "CVE-2020-28500" in cve_ids

    async def test_unknown_job_returns_404(self, client):
        resp = await client.get("/scan/nonexistent/results")
        assert resp.status_code == 404

    async def test_scanner_error_is_reported(self, client, cdx_json_valid):
        with patch.dict("scanner._RUNNERS", {
            "trivy":       (AsyncMock(side_effect=Exception("trivy crashed")), scanner._parse_trivy),
            "grype":       (_runner_mock(GRYPE_RAW), scanner._parse_grype),
            "osv_scanner": (_runner_mock(OSV_RAW),   scanner._parse_osv),
        }):
            resp = await client.post(
                "/scan",
                files={"file": ("sbom.json", cdx_json_valid, "application/json")},
            )
            job_id = resp.json()["job_id"]
            for _ in range(50):
                r = await client.get(f"/scan/{job_id}/results")
                if r.status_code == 200:
                    trivy = r.json()["trivy"]
                    assert trivy["status"] == "error"
                    assert trivy["error"] != ""
                    return
                await asyncio.sleep(0.1)
        raise TimeoutError("Job did not complete")

    async def test_grype_empty_results_accepted(self, client, cdx_json_valid):
        job_id = await _submit_and_wait(client, cdx_json_valid)
        resp = await client.get(f"/scan/{job_id}/results")
        grype = resp.json()["grype"]
        assert grype["status"] == "done"
        assert grype["findings"] == []


# ---------------------------------------------------------------------------
# GET /scan/{job_id}/download
# ---------------------------------------------------------------------------

@pytest.mark.integration
class TestDownloadZip:

    async def test_download_returns_zip(self, client, cdx_json_valid):
        job_id = await _submit_and_wait(client, cdx_json_valid)
        resp = await client.get(f"/scan/{job_id}/download")
        assert resp.status_code == 200
        assert resp.headers["content-type"] == "application/zip"
        assert "attachment" in resp.headers.get("content-disposition", "")

    async def test_zip_contains_scanner_files(self, client, cdx_json_valid):
        job_id = await _submit_and_wait(client, cdx_json_valid)
        resp = await client.get(f"/scan/{job_id}/download")
        zf = zipfile.ZipFile(io.BytesIO(resp.content))
        names = zf.namelist()
        assert "trivy_results.json" in names
        assert "grype_results.json" in names
        assert "osv_scanner_results.json" in names
        assert "consolidated.json" in names

    async def test_zip_scanner_files_are_valid_json(self, client, cdx_json_valid):
        job_id = await _submit_and_wait(client, cdx_json_valid)
        resp = await client.get(f"/scan/{job_id}/download")
        zf = zipfile.ZipFile(io.BytesIO(resp.content))
        for name in zf.namelist():
            content = zf.read(name)
            parsed = json.loads(content)
            assert parsed is not None

    async def test_consolidated_json_structure(self, client, cdx_json_valid):
        job_id = await _submit_and_wait(client, cdx_json_valid)
        resp = await client.get(f"/scan/{job_id}/download")
        zf = zipfile.ZipFile(io.BytesIO(resp.content))
        consolidated = json.loads(zf.read("consolidated.json"))
        assert "trivy" in consolidated
        assert "grype" in consolidated
        assert "osv_scanner" in consolidated
        assert isinstance(consolidated["trivy"], list)

    async def test_download_unknown_job_returns_404(self, client):
        resp = await client.get("/scan/nonexistent/download")
        assert resp.status_code == 404


# ---------------------------------------------------------------------------
# GET /health
# ---------------------------------------------------------------------------

@pytest.mark.integration
class TestHealth:

    async def test_health_returns_ok(self, client):
        resp = await client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

    async def test_health_returns_version(self, client):
        resp = await client.get("/health")
        assert "version" in resp.json()


# ---------------------------------------------------------------------------
# GET /scan/{job_id}/meta
# ---------------------------------------------------------------------------

@pytest.mark.integration
class TestScanMeta:

    async def test_unknown_job_returns_404(self, client):
        resp = await client.get("/scan/nonexistent/meta")
        assert resp.status_code == 404

    async def test_meta_structure(self, client, cdx_json_valid):
        job_id = await _submit_and_wait(client, cdx_json_valid)
        resp = await client.get(f"/scan/{job_id}/meta")
        assert resp.status_code == 200
        d = resp.json()
        assert d["tool"] == "AyBomVulnScan"
        assert d["bom_format"] == "cyclonedx_json"
        assert d["component_count"] == 2
        assert "extracted_at" in d
        assert set(d["scanners"]) == {"trivy", "grype", "osv_scanner"}
        for s in d["scanners"].values():
            assert "version" in s and "db_version" in s
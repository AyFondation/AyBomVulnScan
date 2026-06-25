# version: 5
# path: tests/integration/test_api_scan.py
# project: AyFondation/AyBomVulnScan

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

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
                }
            ],
        }
    ]
}

GRYPE_RAW = {
    "matches": [
        {
            "vulnerability": {
                "id":          "CVE-2021-23337",
                "severity":    "High",
                "description": "Command injection.",
                "fix":         {"versions": ["4.17.21"], "state": "fixed"},
            },
            "artifact": {"name": "lodash", "version": "4.17.15"},
        }
    ]
}

OSV_RAW = {
    "results": [
        {
            "packages": [
                {
                    "package": {"name": "lodash", "version": "4.17.15"},
                    "groups": [
                        {"ids": ["GHSA-xxxx"], "aliases": ["CVE-2021-23337"],
                         "max_severity": "9.8"},
                    ],
                    "vulnerabilities": [
                        {
                            "id":      "GHSA-xxxx",
                            "aliases": ["CVE-2021-23337"],
                            "details": "Command injection.",
                        }
                    ],
                }
            ]
        }
    ]
}


def _mock_subprocess(stdout: bytes):
    """Return a mock subprocess that yields stdout and rc=0."""
    async def fake_runner(*args, **kwargs):
        proc = MagicMock()
        proc.returncode = 0
        proc.communicate = AsyncMock(return_value=(stdout, b""))
        return proc
    return fake_runner


def _patch_all_runners(trivy_out, grype_out, osv_out):
    """Patch the _RUNNERS registry the orchestrator dispatches through.

    Patching the module-level scanner._run_* names is a no-op: _RUNNERS captured
    the original function objects at import time. Scope must stay active for the
    background scan task, which runs after POST returns.
    """
    def mk(raw):
        return AsyncMock(return_value=(0, json.dumps(raw).encode(), b""))

    return patch.dict("scanner._RUNNERS", {
        "trivy":       (mk(trivy_out), scanner._parse_trivy),
        "grype":       (mk(grype_out), scanner._parse_grype),
        "osv_scanner": (mk(osv_out),   scanner._parse_osv),
    })


# ---------------------------------------------------------------------------
# POST /scan
# ---------------------------------------------------------------------------

@pytest.mark.integration
class TestPostScan:

    async def test_valid_bom_returns_job_id(self, client, cdx_json_valid):
        with _patch_all_runners(TRIVY_RAW, GRYPE_RAW, OSV_RAW):
            resp = await client.post(
                "/scan",
                files={"file": ("sbom.json", cdx_json_valid, "application/json")},
            )
        assert resp.status_code == 200
        data = resp.json()
        assert "job_id" in data
        assert data["component_count"] == 2

    async def test_returns_format_and_component_count(self, client, cdx_xml_valid):
        with _patch_all_runners(TRIVY_RAW, GRYPE_RAW, OSV_RAW):
            resp = await client.post(
                "/scan",
                files={"file": ("sbom.xml", cdx_xml_valid, "application/xml")},
            )
        assert resp.status_code == 200
        data = resp.json()
        assert data["format"] == "cyclonedx_xml"
        assert data["component_count"] == 2

    async def test_invalid_bom_returns_400(self, client, cdx_json_malformed):
        resp = await client.post(
            "/scan",
            files={"file": ("sbom.json", cdx_json_malformed, "application/json")},
        )
        assert resp.status_code == 400
        detail = resp.json()["detail"]
        assert "errors" in detail or isinstance(detail, str)

    async def test_oversized_bom_returns_413(self, client):
        # config_test.yml sets max_size_mb = 1
        big = b"x" * (2 * 1024 * 1024)
        resp = await client.post(
            "/scan",
            files={"file": ("big.json", big, "application/json")},
        )
        assert resp.status_code == 413

    async def test_unknown_format_returns_400(self, client, unknown_format):
        resp = await client.post(
            "/scan",
            files={"file": ("bom.txt", unknown_format, "text/plain")},
        )
        assert resp.status_code == 400

    async def test_spdx_json_accepted(self, client, spdx_json_valid):
        with _patch_all_runners(TRIVY_RAW, GRYPE_RAW, OSV_RAW):
            resp = await client.post(
                "/scan",
                files={"file": ("sbom.json", spdx_json_valid, "application/json")},
            )
        assert resp.status_code == 200

    async def test_spdx_tv_accepted(self, client, spdx_tv_valid):
        with _patch_all_runners(TRIVY_RAW, GRYPE_RAW, OSV_RAW):
            resp = await client.post(
                "/scan",
                files={"file": ("sbom.spdx", spdx_tv_valid, "text/plain")},
            )
        assert resp.status_code == 200

    async def test_bom_persisted_under_canonical_osv_name(self, client, cdx_json_valid):
        # Regression: osv-scanner infers the format from the filename, so an upload
        # must be persisted under a recognized name whatever its original name.
        from main import config
        with _patch_all_runners(TRIVY_RAW, GRYPE_RAW, OSV_RAW):
            resp = await client.post(
                "/scan",
                files={"file": ("my-weird-upload.json", cdx_json_valid, "application/json")},
            )
        assert resp.status_code == 200
        job_id = resp.json()["job_id"]
        temp_dir = config.get("scan", {}).get("temp_dir", "/tmp/aybomvulnscan")
        assert (Path(temp_dir) / job_id / "bom.cdx.json").exists()

    async def test_warnings_returned_in_response(self, client, cdx_json_no_components):
        with _patch_all_runners(TRIVY_RAW, GRYPE_RAW, OSV_RAW):
            resp = await client.post(
                "/scan",
                files={"file": ("sbom.json", cdx_json_no_components, "application/json")},
            )
        assert resp.status_code == 200
        assert len(resp.json().get("warnings", [])) > 0


# ---------------------------------------------------------------------------
# GET /scan/{job_id}/status — SSE
# ---------------------------------------------------------------------------

@pytest.mark.integration
class TestScanStatus:

    async def test_unknown_job_returns_404(self, client):
        resp = await client.get("/scan/nonexistent-job-id/status")
        assert resp.status_code == 404

    async def test_sse_stream_emits_done_event(self, client, cdx_json_valid):
        """
        Start a scan, collect SSE events until 'done', verify stream closes.
        """
        with _patch_all_runners(TRIVY_RAW, GRYPE_RAW, OSV_RAW):
            scan_resp = await client.post(
                "/scan",
                files={"file": ("sbom.json", cdx_json_valid, "application/json")},
            )
            assert scan_resp.status_code == 200
            job_id = scan_resp.json()["job_id"]

            # Give the background (mocked) scan task time to complete
            await asyncio.sleep(0.5)

            events = []
            async with client.stream("GET", f"/scan/{job_id}/status") as stream:
                async for line in stream.aiter_lines():
                    if line.startswith("event:"):
                        events.append(line)
                    if "done" in line:
                        break

        assert any("done" in e for e in events)


# ---------------------------------------------------------------------------
# SSE live streaming + job lifecycle (covers the in-loop event path, the
# "scan still running" 202, and the lifespan startup/shutdown)
# ---------------------------------------------------------------------------

def _patch_with_gate(release: asyncio.Event):
    """Patch _RUNNERS so trivy blocks until `release` is set — keeps the job in
    a running state long enough for a test to observe live behaviour."""
    async def slow_trivy(*_a):
        await release.wait()
        return (0, json.dumps(TRIVY_RAW).encode(), b"")

    return patch.dict("scanner._RUNNERS", {
        "trivy":       (slow_trivy, scanner._parse_trivy),
        "grype":       (AsyncMock(return_value=(0, json.dumps(GRYPE_RAW).encode(), b"")), scanner._parse_grype),
        "osv_scanner": (AsyncMock(return_value=(0, json.dumps(OSV_RAW).encode(), b"")), scanner._parse_osv),
    })


@pytest.mark.integration
class TestScanLifecycle:

    async def test_results_while_scan_running_returns_202(self, client, cdx_json_valid):
        release = asyncio.Event()
        with _patch_with_gate(release):
            post = await client.post(
                "/scan", files={"file": ("sbom.json", cdx_json_valid, "application/json")},
            )
            job_id = post.json()["job_id"]

            running = await client.get(f"/scan/{job_id}/results")
            release.set()  # let the background task finish before teardown

        assert running.status_code == 202

    async def test_lifespan_creates_then_cleans_temp_dir(self):
        """Drive the FastAPI lifespan directly (ASGITransport does not)."""
        from main import app, config, lifespan

        temp_dir = config.get("scan", {}).get("temp_dir", "/tmp/aybomvulnscan")
        async with lifespan(app):
            assert Path(temp_dir).exists()
        # rmtree on shutdown removed it
        assert not Path(temp_dir).exists()
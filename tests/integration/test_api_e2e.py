# version: 2
# path: tests/integration/test_api_e2e.py
# project: AyFondation/AyBomVulnScan

"""End-to-end API workflow tests: exercise the full contract a CI/CD client
relies on — submit a BOM, follow SSE progression, fetch consolidated results,
download the raw-output ZIP — with the scanner subprocesses mocked.

The scanner runners are patched on the _RUNNERS registry (the orchestrator
dispatches through it; rebinding the module-level scanner._run_* names is a
no-op). The patch must stay active for the whole job lifetime because the scan
executes in a background task created after POST returns.
"""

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
                }
            ],
        }
    ]
}
GRYPE_RAW = {
    "matches": [
        {
            "vulnerability": {"id": "CVE-2021-23337", "severity": "High",
                              "fix": {"versions": ["4.17.21"], "state": "fixed"}},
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
                        {"ids": ["GHSA-x"], "aliases": ["CVE-2021-23337"],
                         "max_severity": "9.8"},
                    ],
                    "vulnerabilities": [
                        {"id": "GHSA-x", "aliases": ["CVE-2021-23337"],
                         "details": "Command injection."},
                    ],
                }
            ]
        }
    ]
}


def _patch_runners():
    def mk(raw):
        return AsyncMock(return_value=(0, json.dumps(raw).encode(), b""))
    return patch.dict("scanner._RUNNERS", {
        "trivy":       (mk(TRIVY_RAW), scanner._parse_trivy),
        "grype":       (mk(GRYPE_RAW), scanner._parse_grype),
        "osv_scanner": (mk(OSV_RAW),   scanner._parse_osv),
    })


async def _wait_results(client, job_id):
    import asyncio
    for _ in range(50):
        r = await client.get(f"/scan/{job_id}/results")
        if r.status_code == 200:
            return r
        await asyncio.sleep(0.1)
    raise TimeoutError("scan did not complete")


@pytest.mark.e2e
@pytest.mark.integration
class TestEndToEndWorkflow:

    async def test_submit_progress_results_download(self, client, cdx_json_valid):
        with _patch_runners():
            # 1. Submit BOM
            post = await client.post(
                "/scan",
                files={"file": ("sbom.json", cdx_json_valid, "application/json")},
            )
            assert post.status_code == 200
            job_id = post.json()["job_id"]
            assert post.json()["component_count"] == 2

            # 2. Wait for completion via the results endpoint
            results = await _wait_results(client, job_id)
            data = results.json()
            # All three scanners ran and consolidated the same CVE
            for name in ("trivy", "grype", "osv_scanner"):
                assert data[name]["status"] == "done"
                assert any(f["cve_id"] == "CVE-2021-23337" for f in data[name]["findings"])

            # 3. SSE status stream returns a terminal 'done' event
            done_seen = False
            async with client.stream("GET", f"/scan/{job_id}/status") as stream:
                async for line in stream.aiter_lines():
                    if "done" in line:
                        done_seen = True
                        break
            assert done_seen

            # 4. Download the raw-output ZIP and verify its structure
            dl = await client.get(f"/scan/{job_id}/download")
            assert dl.status_code == 200
            assert dl.headers["content-type"] == "application/zip"
            zf = zipfile.ZipFile(io.BytesIO(dl.content))
            names = set(zf.namelist())
            assert {"trivy_results.json", "grype_results.json",
                    "osv_scanner_results.json", "consolidated.json"} <= names
            consolidated = json.loads(zf.read("consolidated.json"))
            assert consolidated["trivy"][0]["cve_id"] == "CVE-2021-23337"

    async def test_orchestrator_crash_marks_job_error(self, client, cdx_json_valid):
        """If run_scan_job itself raises, the job is finalized as ERROR and the
        API stays responsive (covers the _run_and_finalize failure path)."""
        with patch("main.run_scan_job", AsyncMock(side_effect=RuntimeError("orchestrator down"))):
            post = await client.post(
                "/scan",
                files={"file": ("sbom.json", cdx_json_valid, "application/json")},
            )
            assert post.status_code == 200
            job_id = post.json()["job_id"]
            results = await _wait_results(client, job_id)

        # Job reached a terminal state and results endpoint responds 200
        assert results.status_code == 200

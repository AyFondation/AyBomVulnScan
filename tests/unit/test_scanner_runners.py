# version: 1
# path: tests/unit/test_scanner_runners.py
# project: AyFondation/AyBomVulnScan

"""Unit tests for the low-level subprocess runners and the run_scan_job
orchestrator error/branch paths (subprocess + GitHub fully mocked)."""

import asyncio
import json
from unittest.mock import AsyncMock, patch

import pytest

import scanner
from scanner import (
    ScanStatus,
    _run_grype,
    _run_osv_scanner,
    _run_trivy,
    create_job,
    run_scan_job,
)


def _fake_proc(stdout: bytes, stderr: bytes = b"", returncode: int = 0):
    proc = AsyncMock()
    proc.returncode = returncode
    proc.communicate = AsyncMock(return_value=(stdout, stderr))
    return proc


# ---------------------------------------------------------------------------
# Low-level runners — must all honour the (returncode, stdout, stderr) contract
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestRunners:

    @pytest.mark.parametrize("runner", [_run_trivy, _run_grype, _run_osv_scanner])
    async def test_runner_returns_returncode_stdout_stderr(self, runner):
        proc = _fake_proc(b'{"ok": true}', b"warn", returncode=0)
        with patch("asyncio.create_subprocess_exec", return_value=proc):
            rc, stdout, stderr = await runner("/tmp/bom.json", "/usr/local/bin/x", 30)
        assert rc == 0
        assert stdout == b'{"ok": true}'
        assert stderr == b"warn"

    async def test_runner_propagates_nonzero_returncode(self):
        proc = _fake_proc(b"", b"boom", returncode=2)
        with patch("asyncio.create_subprocess_exec", return_value=proc):
            rc, _, stderr = await _run_grype("/tmp/bom.json", "/usr/local/bin/grype", 30)
        assert rc == 2
        assert stderr == b"boom"


# ---------------------------------------------------------------------------
# run_scan_job — orchestration branches
# ---------------------------------------------------------------------------

def _cfg(**overrides):
    base = {
        "scanners": {
            "trivy":       {"enabled": True,  "binary": "/bin/trivy",  "update_check": False},
            "grype":       {"enabled": True,  "binary": "/bin/grype",  "update_check": False},
            "osv_scanner": {"enabled": True,  "binary": "/bin/osv",    "update_check": False},
        },
        "scan": {"timeout_seconds": 5},
    }
    base["scanners"].update(overrides.get("scanners", {}))
    return base


def _ok_runner(raw):
    return AsyncMock(return_value=(0, json.dumps(raw).encode(), b""))


@pytest.mark.unit
class TestRunScanJob:

    async def test_disabled_scanner_is_skipped(self):
        job = create_job("/tmp/bom.json")
        cfg = _cfg(scanners={"grype": {"enabled": False, "binary": "/bin/grype", "update_check": False}})
        with patch.dict("scanner._RUNNERS", {
            "trivy":       (_ok_runner({"Results": []}), scanner._parse_trivy),
            "osv_scanner": (_ok_runner({"results": []}), scanner._parse_osv),
        }):
            await run_scan_job(job, cfg, lambda e: None)

        assert "grype" not in job.results
        assert job.results["trivy"].status == ScanStatus.DONE
        assert job.status == ScanStatus.DONE

    async def test_unknown_scanner_name_is_ignored(self):
        job = create_job("/tmp/bom.json")
        cfg = _cfg(scanners={"bogus": {"enabled": True, "binary": "/bin/bogus", "update_check": False}})
        with patch.dict("scanner._RUNNERS", {
            "trivy":       (_ok_runner({"Results": []}), scanner._parse_trivy),
            "grype":       (_ok_runner({"matches": []}), scanner._parse_grype),
            "osv_scanner": (_ok_runner({"results": []}), scanner._parse_osv),
        }):
            await run_scan_job(job, cfg, lambda e: None)

        assert "bogus" not in job.results

    async def test_timeout_yields_error_result(self):
        job = create_job("/tmp/bom.json")
        cfg = _cfg()
        events = []
        with patch.dict("scanner._RUNNERS", {
            "trivy":       (AsyncMock(side_effect=asyncio.TimeoutError()), scanner._parse_trivy),
            "grype":       (_ok_runner({"matches": []}), scanner._parse_grype),
            "osv_scanner": (_ok_runner({"results": []}), scanner._parse_osv),
        }):
            await run_scan_job(job, cfg, events.append)

        trivy = job.results["trivy"]
        assert trivy.status == ScanStatus.ERROR
        assert "Timeout" in trivy.error
        assert any(e.status == ScanStatus.ERROR and "Timeout" in e.message for e in events)

    async def test_empty_output_yields_error_result(self):
        job = create_job("/tmp/bom.json")
        cfg = _cfg()
        with patch.dict("scanner._RUNNERS", {
            "trivy":       (AsyncMock(return_value=(0, b"   ", b"stderr detail")), scanner._parse_trivy),
            "grype":       (_ok_runner({"matches": []}), scanner._parse_grype),
            "osv_scanner": (_ok_runner({"results": []}), scanner._parse_osv),
        }):
            await run_scan_job(job, cfg, lambda e: None)

        assert job.results["trivy"].status == ScanStatus.ERROR
        assert job.results["trivy"].error != ""

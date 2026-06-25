# version: 1
# path: tests/unit/test_scanner_warmup.py
# project: AyFondation/AyBomVulnScan

"""Unit tests for the DB warm-up state machine (subprocess fully mocked)."""

from unittest.mock import AsyncMock, patch

import pytest

import scanner
from scanner import DB_STATUS, databases_ready, warm_databases


def _fake_proc(returncode: int = 0):
    proc = AsyncMock()
    proc.returncode = returncode
    proc.communicate = AsyncMock(return_value=(b"", b""))
    return proc


_CONFIG = {
    "scanners": {
        "trivy":       {"enabled": True,  "binary": "/usr/local/bin/trivy"},
        "grype":       {"enabled": True,  "binary": "/usr/local/bin/grype"},
        "osv_scanner": {"enabled": True,  "binary": "/usr/local/bin/osv-scanner"},
        "disabled":    {"enabled": False, "binary": "/x"},
    }
}


@pytest.fixture(autouse=True)
def _clear_status():
    DB_STATUS.clear()
    yield
    DB_STATUS.clear()


@pytest.mark.unit
class TestReadiness:

    def test_not_ready_when_empty(self):
        assert databases_ready() is False

    def test_not_ready_while_downloading(self):
        DB_STATUS.update({"grype": "downloading", "trivy": "ready"})
        assert databases_ready() is False

    def test_not_ready_while_pending(self):
        DB_STATUS.update({"grype": "pending"})
        assert databases_ready() is False

    def test_ready_when_all_terminal(self):
        DB_STATUS.update({"grype": "ready", "trivy": "error", "osv_scanner": "ready"})
        assert databases_ready() is True


@pytest.mark.unit
class TestWarmDatabases:

    async def test_online_scanner_marked_ready_without_command(self):
        # osv-scanner has no warm command (queries the API online) -> ready.
        with patch("scanner.asyncio.create_subprocess_exec",
                   AsyncMock(return_value=_fake_proc(0))):
            await warm_databases(_CONFIG)
        assert DB_STATUS["osv_scanner"] == "ready"

    async def test_disabled_scanner_skipped(self):
        with patch("scanner.asyncio.create_subprocess_exec",
                   AsyncMock(return_value=_fake_proc(0))):
            await warm_databases(_CONFIG)
        assert "disabled" not in DB_STATUS

    async def test_success_marks_ready(self):
        with patch("scanner.asyncio.create_subprocess_exec",
                   AsyncMock(return_value=_fake_proc(0))):
            await warm_databases(_CONFIG)
        assert DB_STATUS["grype"] == "ready"
        assert DB_STATUS["trivy"] == "ready"
        assert databases_ready() is True

    async def test_nonzero_returncode_marks_error(self):
        with patch("scanner.asyncio.create_subprocess_exec",
                   AsyncMock(return_value=_fake_proc(1))):
            await warm_databases(_CONFIG)
        assert DB_STATUS["grype"] == "error"
        # error is terminal -> still "ready" overall (scanner self-downloads at scan time)
        assert databases_ready() is True

    async def test_exception_marks_error(self):
        with patch("scanner.asyncio.create_subprocess_exec",
                   AsyncMock(side_effect=OSError("boom"))):
            await warm_databases(_CONFIG)
        assert DB_STATUS["trivy"] == "error"
        assert DB_STATUS["grype"] == "error"

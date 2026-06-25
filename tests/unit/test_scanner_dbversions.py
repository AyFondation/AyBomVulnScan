# version: 1
# path: tests/unit/test_scanner_dbversions.py
# project: AyFondation/AyBomVulnScan

"""Unit tests for DB version reporting and the pre-scan DB update (subprocess
fully mocked)."""

from unittest.mock import AsyncMock, patch

import pytest

from scanner import _db_version, _update_db, get_db_versions


def _proc(stdout: bytes = b"", stderr: bytes = b"", rc: int = 0):
    p = AsyncMock()
    p.returncode = rc
    p.communicate = AsyncMock(return_value=(stdout, stderr))
    return p


GRYPE_STATUS = b"Path: /x\nSchema:    v6.1.7\nBuilt:     2026-06-24T17:18:09Z\nStatus: valid\n"
TRIVY_VERSION = b'{"Version":"0.71.2","VulnerabilityDB":{"Version":2,"UpdatedAt":"2026-06-25T01:12:10Z"}}'


@pytest.mark.unit
class TestDbVersion:

    async def test_grype_parses_schema_and_built(self):
        with patch("scanner.asyncio.create_subprocess_exec", AsyncMock(return_value=_proc(GRYPE_STATUS))):
            v = await _db_version("grype", "/usr/local/bin/grype")
        assert "v6.1.7" in v
        assert "built" in v.lower()

    async def test_trivy_parses_vulnerability_db(self):
        with patch("scanner.asyncio.create_subprocess_exec", AsyncMock(return_value=_proc(TRIVY_VERSION))):
            v = await _db_version("trivy", "/usr/local/bin/trivy")
        assert "v2" in v
        assert "updated" in v.lower()

    async def test_osv_is_online(self):
        v = await _db_version("osv_scanner", "/usr/local/bin/osv-scanner")
        assert "online" in v.lower()

    async def test_exception_yields_unknown(self):
        with patch("scanner.asyncio.create_subprocess_exec", AsyncMock(side_effect=OSError("boom"))):
            assert await _db_version("grype", "/x") == "unknown"


@pytest.mark.unit
class TestGetDbVersions:

    async def test_maps_enabled_only(self):
        cfg = {"scanners": {
            "osv_scanner": {"enabled": True,  "binary": "/x"},
            "trivy":       {"enabled": False, "binary": "/y"},
        }}
        res = await get_db_versions(cfg)
        assert "online" in res["osv_scanner"].lower()
        assert "trivy" not in res          # disabled scanner excluded


@pytest.mark.unit
class TestUpdateDb:

    async def test_online_scanner_skipped(self):
        events = []
        await _update_db("osv_scanner", {"binary": "/x"}, events.append)
        assert events == []                # nothing to update for an online scanner

    async def test_success_emits_up_to_date(self):
        events = []
        with patch("scanner.asyncio.create_subprocess_exec", AsyncMock(return_value=_proc(rc=0))):
            await _update_db("grype", {"binary": "/x"}, events.append)
        assert any("up to date" in e.message.lower() for e in events)

    async def test_failure_is_non_blocking(self):
        events = []
        with patch("scanner.asyncio.create_subprocess_exec", AsyncMock(return_value=_proc(stderr=b"boom", rc=1))):
            await _update_db("grype", {"binary": "/x"}, events.append)
        assert any("warning" in e.message.lower() for e in events)

    async def test_exception_is_non_blocking(self):
        events = []
        with patch("scanner.asyncio.create_subprocess_exec", AsyncMock(side_effect=OSError("x"))):
            await _update_db("trivy", {"binary": "/x"}, events.append)
        assert any("failed" in e.message.lower() for e in events)

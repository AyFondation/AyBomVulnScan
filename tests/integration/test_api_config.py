# version: 3
# path: tests/integration/test_api_config.py
# project: AyFondation/AyBomVulnScan

"""Integration tests for GET /config — the read-only runtime config view the
IHM renders. Local scanner versions are mocked (no real subprocess)."""

from unittest.mock import AsyncMock, patch

import pytest


@pytest.mark.integration
class TestGetConfig:

    async def test_returns_scanners_with_local_versions(self, client):
        with patch("scanner._get_local_version", AsyncMock(return_value="1.2.3")):
            resp = await client.get("/config")
        assert resp.status_code == 200
        data = resp.json()
        names = {s["name"] for s in data["scanners"]}
        assert {"trivy", "grype", "osv_scanner"} <= names
        for s in data["scanners"]:
            assert s["local_version"] == "1.2.3"

    async def test_update_url_is_derived_from_repo(self, client):
        with patch("scanner._get_local_version", AsyncMock(return_value=None)):
            resp = await client.get("/config")
        scanners = {s["name"]: s for s in resp.json()["scanners"]}
        assert scanners["trivy"]["update_url"] == "https://github.com/aquasecurity/trivy/releases"
        assert scanners["trivy"]["release_asset_pattern"] == "trivy_{version}_Linux-64bit.tar.gz"

    async def test_unknown_local_version_is_null(self, client):
        with patch("scanner._get_local_version", AsyncMock(return_value=None)):
            resp = await client.get("/config")
        assert all(s["local_version"] is None for s in resp.json()["scanners"])

    async def test_exposes_server_bom_scan_sections(self, client):
        with patch("scanner._get_local_version", AsyncMock(return_value="x")):
            resp = await client.get("/config")
        data = resp.json()
        assert data["server"]["port"] == 8000
        assert "cyclonedx_json" in data["bom"]["supported_formats"]
        assert data["scan"]["timeout_seconds"] == 30          # config_test.yml
        assert data["github"]["api_base"] == "https://api.github.com"

    async def test_includes_db_version(self, client):
        with patch("scanner._get_local_version", AsyncMock(return_value="1.0")), \
             patch("scanner.get_db_versions", AsyncMock(return_value={
                 "trivy": "vX", "grype": "vY", "osv_scanner": "online (api.osv.dev)"})):
            resp = await client.get("/config")
        scanners = {s["name"]: s for s in resp.json()["scanners"]}
        assert scanners["grype"]["db_version"] == "vY"
        assert scanners["osv_scanner"]["db_version"].startswith("online")

    async def test_never_leaks_secrets(self, client):
        """GITHUB_TOKEN must never appear in the payload, even if set in env."""
        with patch("scanner._get_local_version", AsyncMock(return_value="x")), \
             patch.dict("os.environ", {"GITHUB_TOKEN": "ghp_supersecret"}):
            resp = await client.get("/config")
        body = resp.text
        assert "ghp_supersecret" not in body
        assert "token" not in body.lower()


@pytest.mark.integration
class TestReadyEndpoint:
    """GET /ready — DB warm-up readiness driving the UI banner."""

    async def test_not_ready_returns_503(self, client):
        import scanner
        scanner.DB_STATUS.clear()
        resp = await client.get("/ready")
        assert resp.status_code == 503
        assert resp.json()["ready"] is False

    async def test_ready_returns_200_with_statuses(self, client):
        import scanner
        scanner.DB_STATUS.clear()
        scanner.DB_STATUS.update({"grype": "ready", "trivy": "ready", "osv_scanner": "ready"})
        try:
            resp = await client.get("/ready")
            assert resp.status_code == 200
            data = resp.json()
            assert data["ready"] is True
            assert data["databases"]["grype"] == "ready"
        finally:
            scanner.DB_STATUS.clear()

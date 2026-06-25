# version: 4
# path: tests/unit/test_scanner_updater.py
# project: AyFondation/AyBomVulnScan

import hashlib
import io
import tarfile
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from scanner import (
    ScannerEvent,
    ScanStatus,
    _download_and_install_binary,
    _get_latest_github_version,
    _get_local_version,
    check_and_update_binary,
)


# ---------------------------------------------------------------------------
# _get_latest_github_version
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestGetLatestGithubVersion:

    async def test_returns_version_from_github(self):
        mock_response = MagicMock()
        mock_response.raise_for_status = MagicMock()
        mock_response.json.return_value = {"tag_name": "v0.51.1"}

        with patch("scanner.httpx.AsyncClient") as mock_client_cls:
            mock_client = AsyncMock()
            mock_client.get = AsyncMock(return_value=mock_response)
            mock_client_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client_cls.return_value.__aexit__ = AsyncMock(return_value=False)

            version = await _get_latest_github_version("aquasecurity/trivy", token=None)

        assert version == "0.51.1"

    async def test_strips_v_prefix(self):
        mock_response = MagicMock()
        mock_response.raise_for_status = MagicMock()
        mock_response.json.return_value = {"tag_name": "v1.2.3"}

        with patch("scanner.httpx.AsyncClient") as mock_client_cls:
            mock_client = AsyncMock()
            mock_client.get = AsyncMock(return_value=mock_response)
            mock_client_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client_cls.return_value.__aexit__ = AsyncMock(return_value=False)

            version = await _get_latest_github_version("some/repo", token="mytoken")

        assert version == "1.2.3"

    async def test_returns_none_on_http_error(self):
        with patch("scanner.httpx.AsyncClient") as mock_client_cls:
            mock_client = AsyncMock()
            mock_client.get = AsyncMock(side_effect=Exception("network error"))
            mock_client_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client_cls.return_value.__aexit__ = AsyncMock(return_value=False)

            version = await _get_latest_github_version("some/repo", token=None)

        assert version is None

    async def test_returns_none_when_tag_name_missing(self):
        mock_response = MagicMock()
        mock_response.raise_for_status = MagicMock()
        mock_response.json.return_value = {}

        with patch("scanner.httpx.AsyncClient") as mock_client_cls:
            mock_client = AsyncMock()
            mock_client.get = AsyncMock(return_value=mock_response)
            mock_client_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client)
            mock_client_cls.return_value.__aexit__ = AsyncMock(return_value=False)

            version = await _get_latest_github_version("some/repo", token=None)

        assert version == ""


# ---------------------------------------------------------------------------
# _get_local_version
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestGetLocalVersion:

    async def test_extracts_semver_from_output(self):
        mock_proc = AsyncMock()
        mock_proc.communicate = AsyncMock(return_value=(b"trivy version 0.51.1\n", b""))

        with patch("asyncio.create_subprocess_exec", return_value=mock_proc):
            version = await _get_local_version("/usr/local/bin/trivy", "trivy")

        assert version == "0.51.1"

    async def test_returns_none_when_binary_missing(self):
        with patch("asyncio.create_subprocess_exec", side_effect=FileNotFoundError):
            version = await _get_local_version("/nonexistent/bin", "trivy")

        assert version is None

    async def test_returns_none_when_output_has_no_semver(self):
        mock_proc = AsyncMock()
        mock_proc.communicate = AsyncMock(return_value=(b"no version here", b""))

        with patch("asyncio.create_subprocess_exec", return_value=mock_proc):
            version = await _get_local_version("/usr/local/bin/trivy", "trivy")

        assert version is None


# ---------------------------------------------------------------------------
# check_and_update_binary
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestCheckAndUpdateBinary:

    def _make_cfg(self, update_check=True):
        return {
            "update_check": update_check,
            "binary": "/usr/local/bin/trivy",
            "github_repo": "aquasecurity/trivy",
            "release_asset_pattern": "trivy_{version}_Linux-64bit.tar.gz",
        }

    def _collect_events(self):
        events = []
        def emit(event: ScannerEvent):
            events.append(event)
        return events, emit

    async def test_skips_when_update_check_disabled(self):
        events, emit = self._collect_events()
        cfg = self._make_cfg(update_check=False)

        with patch("scanner._get_latest_github_version") as mock_latest:
            await check_and_update_binary("trivy", cfg, emit)
            mock_latest.assert_not_called()

        assert events == []

    async def test_emits_up_to_date_event_when_versions_match(self):
        events, emit = self._collect_events()
        cfg = self._make_cfg()

        with patch("scanner._get_latest_github_version", AsyncMock(return_value="0.51.1")), \
             patch("scanner._get_local_version", AsyncMock(return_value="0.51.1")):
            await check_and_update_binary("trivy", cfg, emit)

        assert any("up to date" in e.message.lower() for e in events)

    async def test_emits_update_available_when_versions_differ(self):
        events, emit = self._collect_events()
        cfg = self._make_cfg()

        with patch("scanner._get_latest_github_version", AsyncMock(return_value="0.52.0")), \
             patch("scanner._get_local_version", AsyncMock(return_value="0.51.1")), \
             patch("scanner._download_and_install_binary", AsyncMock(return_value=True)):
            await check_and_update_binary("trivy", cfg, emit)

        assert any("0.51.1" in e.message and "0.52.0" in e.message for e in events)

    async def test_emits_warning_when_remote_version_unavailable(self):
        events, emit = self._collect_events()
        cfg = self._make_cfg()

        with patch("scanner._get_latest_github_version", AsyncMock(return_value=None)):
            await check_and_update_binary("trivy", cfg, emit)

        assert any("version" in e.message.lower() for e in events)
        assert all(e.status == ScanStatus.UPDATING for e in events)


# ---------------------------------------------------------------------------
# _download_and_install_binary
# ---------------------------------------------------------------------------

class _FakeStream:
    """Async context manager mimicking httpx client.stream()."""

    def __init__(self, chunks: list[bytes]):
        self._chunks = chunks

    async def __aenter__(self):
        resp = MagicMock()
        resp.raise_for_status = MagicMock()

        async def _aiter_bytes(size):
            for c in self._chunks:
                yield c

        resp.aiter_bytes = _aiter_bytes
        return resp

    async def __aexit__(self, *exc):
        return False


def _mock_async_client(assets, chunks, get_side_effect=None):
    """Build a patched httpx.AsyncClient whose .get() returns a release payload
    and .stream() yields the given asset chunks."""
    api_resp = MagicMock()
    api_resp.raise_for_status = MagicMock()
    api_resp.json.return_value = {"assets": assets}

    client = AsyncMock()
    if get_side_effect is not None:
        client.get = AsyncMock(side_effect=get_side_effect)
    else:
        client.get = AsyncMock(return_value=api_resp)
    client.stream = MagicMock(return_value=_FakeStream(chunks))

    cls = MagicMock()
    cls.return_value.__aenter__ = AsyncMock(return_value=client)
    cls.return_value.__aexit__ = AsyncMock(return_value=False)
    return cls


def _make_targz(member_name: str, data: bytes = b"#!/bin/sh\necho ok\n") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        info = tarfile.TarInfo(name=member_name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.mark.unit
class TestDownloadAndInstallBinary:

    @pytest.fixture(autouse=True)
    def _skip_verification(self):
        # Supply-chain verification is exercised separately (TestBinaryVerification);
        # mock it here so the download/extract/install logic is tested in isolation.
        with patch("scanner._verify_downloaded_asset", AsyncMock(return_value=True)):
            yield

    def _collect(self):
        events: list[ScannerEvent] = []
        return events, events.append

    async def test_raw_binary_is_installed(self, tmp_path):
        """Asset without .tar.gz is treated as a raw binary and copied in place."""
        binary = tmp_path / "osv-scanner"
        cfg = {
            "release_asset_pattern": "osv-scanner_linux_amd64",
            "github_repo": "google/osv-scanner",
            "binary": str(binary),
        }
        assets = [{"name": "osv-scanner_linux_amd64",
                   "browser_download_url": "https://example.com/osv"}]
        events, emit = self._collect()

        with patch("scanner.httpx.AsyncClient",
                   _mock_async_client(assets, [b"RAWBINARYCONTENT"])):
            ok = await _download_and_install_binary("osv_scanner", cfg, "1.7.0", emit)

        assert ok is True
        assert binary.read_bytes() == b"RAWBINARYCONTENT"
        assert any("updated" in e.message.lower() for e in events)

    async def test_targz_member_is_extracted_and_installed(self, tmp_path):
        binary = tmp_path / "trivy"
        cfg = {
            "release_asset_pattern": "trivy_{version}_Linux-64bit.tar.gz",
            "github_repo": "aquasecurity/trivy",
            "binary": str(binary),
        }
        assets = [{"name": "trivy_0.52.0_Linux-64bit.tar.gz",
                   "browser_download_url": "https://example.com/trivy.tar.gz"}]
        targz = _make_targz("trivy", data=b"TRIVYBIN")
        events, emit = self._collect()

        with patch("scanner.httpx.AsyncClient",
                   _mock_async_client(assets, [targz])):
            ok = await _download_and_install_binary("trivy", cfg, "0.52.0", emit)

        assert ok is True
        assert binary.read_bytes() == b"TRIVYBIN"

    async def test_returns_false_when_asset_not_found(self, tmp_path):
        cfg = {
            "release_asset_pattern": "trivy_{version}_Linux-64bit.tar.gz",
            "github_repo": "aquasecurity/trivy",
            "binary": str(tmp_path / "trivy"),
        }
        assets = [{"name": "some-other-asset", "browser_download_url": "x"}]
        events, emit = self._collect()

        with patch("scanner.httpx.AsyncClient",
                   _mock_async_client(assets, [])):
            ok = await _download_and_install_binary("trivy", cfg, "0.52.0", emit)

        assert ok is False
        assert any("not found" in e.message.lower() for e in events)

    async def test_returns_false_when_targz_has_no_matching_member(self, tmp_path):
        cfg = {
            "release_asset_pattern": "trivy_{version}_Linux-64bit.tar.gz",
            "github_repo": "aquasecurity/trivy",
            "binary": str(tmp_path / "trivy"),
        }
        assets = [{"name": "trivy_0.52.0_Linux-64bit.tar.gz",
                   "browser_download_url": "https://example.com/trivy.tar.gz"}]
        targz = _make_targz("UNRELATED_FILE")
        events, emit = self._collect()

        with patch("scanner.httpx.AsyncClient",
                   _mock_async_client(assets, [targz])):
            ok = await _download_and_install_binary("trivy", cfg, "0.52.0", emit)

        assert ok is False

    async def test_returns_false_on_http_error(self, tmp_path):
        cfg = {
            "release_asset_pattern": "trivy_{version}_Linux-64bit.tar.gz",
            "github_repo": "aquasecurity/trivy",
            "binary": str(tmp_path / "trivy"),
        }
        events, emit = self._collect()

        with patch("scanner.httpx.AsyncClient",
                   _mock_async_client([], [], get_side_effect=Exception("boom"))):
            ok = await _download_and_install_binary("trivy", cfg, "0.52.0", emit)

        assert ok is False
        assert any("failed" in e.message.lower() for e in events)


# ---------------------------------------------------------------------------
# Supply-chain verification of downloaded binaries
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestBinaryVerification:

    def test_sha256_matches_true(self, tmp_path):
        from scanner import _sha256_matches
        asset = tmp_path / "trivy_x.tar.gz"
        asset.write_bytes(b"hello")
        digest = hashlib.sha256(b"hello").hexdigest()
        sums = tmp_path / "checksums.txt"
        sums.write_text(f"{digest}  trivy_x.tar.gz\n")
        assert _sha256_matches(asset, sums, "trivy_x.tar.gz") is True

    def test_sha256_mismatch_false(self, tmp_path):
        from scanner import _sha256_matches
        asset = tmp_path / "trivy_x.tar.gz"
        asset.write_bytes(b"hello")
        sums = tmp_path / "checksums.txt"
        sums.write_text("deadbeef  trivy_x.tar.gz\n")
        assert _sha256_matches(asset, sums, "trivy_x.tar.gz") is False

    def test_sha256_missing_entry_false(self, tmp_path):
        from scanner import _sha256_matches
        asset = tmp_path / "a"
        asset.write_bytes(b"x")
        sums = tmp_path / "c.txt"
        sums.write_text("abc123  other-file\n")
        assert _sha256_matches(asset, sums, "a") is False

    async def test_install_aborts_when_verification_fails(self, tmp_path):
        binary = tmp_path / "osv-scanner"
        cfg = {
            "release_asset_pattern": "osv-scanner_linux_amd64",
            "github_repo": "google/osv-scanner",
            "binary": str(binary),
        }
        assets = [{"name": "osv-scanner_linux_amd64",
                   "browser_download_url": "https://example.com/osv"}]
        events: list[ScannerEvent] = []
        with patch("scanner.httpx.AsyncClient",
                   _mock_async_client(assets, [b"RAWBINARYCONTENT"])), \
             patch("scanner._verify_downloaded_asset", AsyncMock(return_value=False)):
            ok = await _download_and_install_binary("osv_scanner", cfg, "2.4.0", events.append)

        assert ok is False
        assert not binary.exists()          # nothing installed on failed verification
        assert any("verification failed" in e.message.lower() for e in events)

    # -- _verify_downloaded_asset branches (subprocess + sha256 mocked) --------

    def _client(self):
        client = AsyncMock()
        client.stream = MagicMock(return_value=_FakeStream([b"x"]))
        return client

    async def test_verify_trivy_success(self, tmp_path):
        from scanner import _verify_downloaded_asset
        assets = [{"name": "trivy_0.71.2_checksums.txt", "browser_download_url": "u"},
                  {"name": "trivy_0.71.2_checksums.txt.sigstore.json", "browser_download_url": "u"}]
        with patch("scanner._run_verify", AsyncMock(return_value=(0, "Verified OK"))), \
             patch("scanner._sha256_matches", return_value=True):
            ok = await _verify_downloaded_asset(
                "trivy", "0.71.2", "trivy_0.71.2_Linux-64bit.tar.gz", assets,
                self._client(), str(tmp_path))
        assert ok is True

    async def test_verify_grype_success(self, tmp_path):
        from scanner import _verify_downloaded_asset
        assets = [{"name": "grype_0.114.0_checksums.txt", "browser_download_url": "u"},
                  {"name": "grype_0.114.0_checksums.txt.sig", "browser_download_url": "u"},
                  {"name": "grype_0.114.0_checksums.txt.pem", "browser_download_url": "u"}]
        with patch("scanner._run_verify", AsyncMock(return_value=(0, "Verified OK"))), \
             patch("scanner._sha256_matches", return_value=True):
            ok = await _verify_downloaded_asset(
                "grype", "0.114.0", "grype_0.114.0_linux_amd64.tar.gz", assets,
                self._client(), str(tmp_path))
        assert ok is True

    async def test_verify_osv_success(self, tmp_path):
        from scanner import _verify_downloaded_asset
        assets = [{"name": "osv-scanner_SHA256SUMS", "browser_download_url": "u"},
                  {"name": "multiple.intoto.jsonl", "browser_download_url": "u"}]
        with patch("scanner._run_verify", AsyncMock(return_value=(0, "PASSED"))), \
             patch("scanner._sha256_matches", return_value=True):
            ok = await _verify_downloaded_asset(
                "osv_scanner", "2.4.0", "osv-scanner_linux_amd64", assets,
                self._client(), str(tmp_path))
        assert ok is True

    async def test_verify_cosign_failure_returns_false(self, tmp_path):
        from scanner import _verify_downloaded_asset
        assets = [{"name": "trivy_x_checksums.txt", "browser_download_url": "u"},
                  {"name": "trivy_x_checksums.txt.sigstore.json", "browser_download_url": "u"}]
        with patch("scanner._run_verify", AsyncMock(return_value=(1, "bad signature"))):
            ok = await _verify_downloaded_asset(
                "trivy", "x", "trivy_x_Linux-64bit.tar.gz", assets,
                self._client(), str(tmp_path))
        assert ok is False

    async def test_verify_osv_sha_mismatch_returns_false(self, tmp_path):
        from scanner import _verify_downloaded_asset
        assets = [{"name": "osv-scanner_SHA256SUMS", "browser_download_url": "u"},
                  {"name": "multiple.intoto.jsonl", "browser_download_url": "u"}]
        with patch("scanner._sha256_matches", return_value=False):
            ok = await _verify_downloaded_asset(
                "osv_scanner", "2.4.0", "osv-scanner_linux_amd64", assets,
                self._client(), str(tmp_path))
        assert ok is False

    async def test_verify_missing_checksums_returns_false(self, tmp_path):
        from scanner import _verify_downloaded_asset
        ok = await _verify_downloaded_asset(
            "trivy", "x", "trivy_x.tar.gz", [], self._client(), str(tmp_path))
        assert ok is False

    async def test_verify_unknown_scanner_returns_false(self, tmp_path):
        from scanner import _verify_downloaded_asset
        ok = await _verify_downloaded_asset(
            "unknown", "x", "a", [], self._client(), str(tmp_path))
        assert ok is False

    async def test_run_verify_returns_rc_and_output(self):
        from scanner import _run_verify
        proc = AsyncMock()
        proc.returncode = 0
        proc.communicate = AsyncMock(return_value=(b"out", b""))
        with patch("scanner.asyncio.create_subprocess_exec", AsyncMock(return_value=proc)):
            rc, out = await _run_verify(["echo", "hi"], "/tmp")
        assert rc == 0
        assert "out" in out
# version: 1
# path: tests/unit/test_scanner_cdx_xml.py
# project: AyFondation/AyBomVulnScan

"""Unit tests for the CycloneDX XML -> JSON transcode that lets Trivy (JSON-only)
scan a CycloneDX XML BOM (BIZ-02 + BIZ-20). Subprocess fully mocked."""

import json
import os
from contextlib import contextmanager
from unittest.mock import patch

import pytest

import scanner
from scanner import (
    ScanStatus,
    _cyclonedx_xml_to_json,
    create_job,
    run_scan_job,
)
from validator import BomFormat


_XML_RICH = b"""<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.6" serialNumber="urn:uuid:abc" version="3">
  <components>
    <component type="library" bom-ref="ref-1">
      <group>org.apache.logging.log4j</group>
      <name>log4j-core</name>
      <version>2.14.1</version>
      <purl>pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1</purl>
      <cpe>cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*</cpe>
    </component>
    <component type="application">
      <name>libcurl</name>
      <version>7.68.0</version>
    </component>
  </components>
</bom>"""


def _write(tmp_path, content: bytes, name: str = "bom.cdx.xml") -> str:
    p = tmp_path / name
    p.write_bytes(content)
    return str(p)


# ---------------------------------------------------------------------------
# Transcoder
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestCycloneDxXmlToJson:

    def test_transcode_preserves_fields(self, tmp_path):
        json_path = _cyclonedx_xml_to_json(_write(tmp_path, _XML_RICH))
        try:
            with open(json_path) as f:
                doc = json.load(f)
        finally:
            os.unlink(json_path)

        assert doc["bomFormat"] == "CycloneDX"
        assert doc["specVersion"] == "1.6"
        assert doc["version"] == 3
        assert doc["serialNumber"] == "urn:uuid:abc"
        assert len(doc["components"]) == 2

        log4j = doc["components"][0]
        assert log4j["type"] == "library"
        assert log4j["bom-ref"] == "ref-1"
        assert log4j["group"] == "org.apache.logging.log4j"
        assert log4j["name"] == "log4j-core"
        assert log4j["version"] == "2.14.1"
        assert log4j["purl"] == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        assert log4j["cpe"].startswith("cpe:2.3:a:apache:log4j")

        curl = doc["components"][1]
        assert curl["type"] == "application"
        assert curl["name"] == "libcurl"
        assert "purl" not in curl  # absent in source -> not emitted

    def test_transcode_produces_json_extension(self, tmp_path):
        json_path = _cyclonedx_xml_to_json(_write(tmp_path, _XML_RICH))
        try:
            assert json_path.endswith(".cdx.json")
        finally:
            os.unlink(json_path)

    def test_transcode_handles_no_components(self, tmp_path):
        xml = b'<bom xmlns="http://cyclonedx.org/schema/bom/1.4" version="1"></bom>'
        json_path = _cyclonedx_xml_to_json(_write(tmp_path, xml))
        try:
            with open(json_path) as f:
                doc = json.load(f)
        finally:
            os.unlink(json_path)
        assert doc["specVersion"] == "1.4"
        assert doc["components"] == []
        assert "serialNumber" not in doc


# ---------------------------------------------------------------------------
# Orchestration — Trivy gets the transcoded JSON only for cyclonedx-xml input
# ---------------------------------------------------------------------------

def _cfg():
    return {
        "scanners": {
            "trivy":       {"enabled": True,  "binary": "/bin/trivy",  "update_check": False},
            "grype":       {"enabled": True,  "binary": "/bin/grype",  "update_check": False},
            "osv_scanner": {"enabled": True,  "binary": "/bin/osv",    "update_check": False},
        },
        "scan": {"timeout_seconds": 5},
    }


def _recording_trivy(captured):
    async def runner(path, binary, timeout):
        captured["path"] = path
        captured["existed_during"] = os.path.exists(path)
        return (0, json.dumps({"Results": []}).encode(), b"")
    return runner


def _ok_runner(raw):
    async def runner(path, binary, timeout):
        return (0, json.dumps(raw).encode(), b"")
    return runner


@contextmanager
def patch_runners(trivy_runner):
    with patch.dict("scanner._RUNNERS", {
        "trivy":       (trivy_runner,                scanner._parse_trivy),
        "grype":       (_ok_runner({"matches": []}), scanner._parse_grype),
        "osv_scanner": (_ok_runner({"results": []}), scanner._parse_osv),
    }):
        yield


@pytest.mark.unit
class TestTrivyXmlBranch:

    async def test_trivy_receives_transcoded_json_for_xml(self, tmp_path):
        bom_path = _write(tmp_path, _XML_RICH)
        job = create_job(bom_path)
        job.bom_format = BomFormat.CYCLONEDX_XML
        captured: dict = {}

        with patch_runners(_recording_trivy(captured)):
            await run_scan_job(job, _cfg(), lambda e: None)

        assert job.results["trivy"].status == ScanStatus.DONE
        assert captured["path"] != bom_path
        assert captured["path"].endswith(".cdx.json")
        assert captured["existed_during"] is True
        # Temp transcode is cleaned up after the scan.
        assert not os.path.exists(captured["path"])

    async def test_trivy_receives_original_path_for_json(self, tmp_path):
        bom_path = _write(tmp_path, b'{"bomFormat":"CycloneDX"}', name="bom.cdx.json")
        job = create_job(bom_path)
        job.bom_format = BomFormat.CYCLONEDX_JSON
        captured: dict = {}

        with patch_runners(_recording_trivy(captured)):
            await run_scan_job(job, _cfg(), lambda e: None)

        assert captured["path"] == bom_path  # no transcode for JSON input

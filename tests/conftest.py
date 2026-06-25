# version: 1
# path: tests/conftest.py
# project: AyFondation/AyBomVulnScan

import json
import os
import sys
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

# Make app/ importable
sys.path.insert(0, str(Path(__file__).parent.parent / "app"))

# Point to test config
os.environ.setdefault("CONFIG_PATH", str(Path(__file__).parent / "fixtures" / "config_test.yml"))


# ---------------------------------------------------------------------------
# BOM fixtures — minimal valid payloads for each supported format
# ---------------------------------------------------------------------------

CYCLONEDX_JSON_VALID = json.dumps({
    "bomFormat": "CycloneDX",
    "specVersion": "1.4",
    "serialNumber": "urn:uuid:test-1234",
    "version": 1,
    "components": [
        {
            "type": "library",
            "name": "lodash",
            "version": "4.17.15",
            "purl": "pkg:npm/lodash@4.17.15",
        },
        {
            "type": "library",
            "name": "axios",
            "version": "0.21.1",
            "purl": "pkg:npm/axios@0.21.1",
        },
    ],
}).encode()

CYCLONEDX_JSON_NO_COMPONENTS = json.dumps({
    "bomFormat": "CycloneDX",
    "specVersion": "1.4",
    "components": [],
}).encode()

CYCLONEDX_JSON_MISSING_FIELDS = json.dumps({
    "specVersion": "1.4",
    "components": [{"name": "pkg", "version": "1.0"}],
}).encode()

CYCLONEDX_JSON_MALFORMED = b'{"bomFormat": "CycloneDX", broken json'

CYCLONEDX_XML_VALID = b"""<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.4" version="1">
  <components>
    <component type="library">
      <name>openssl</name>
      <version>1.1.1k</version>
    </component>
    <component type="library">
      <name>libcurl</name>
      <version>7.68.0</version>
    </component>
  </components>
</bom>"""

CYCLONEDX_XML_MALFORMED = b"<bom><unclosed>"

CYCLONEDX_XML_WRONG_NS = b"""<?xml version="1.0"?>
<bom xmlns="http://example.com/unknown" version="1">
  <components/>
</bom>"""

SPDX_JSON_VALID = json.dumps({
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "test-sbom",
    "documentNamespace": "https://example.com/test-sbom-1234",
    "packages": [
        {
            "SPDXID": "SPDXRef-pkg-openssl",
            "name": "openssl",
            "versionInfo": "1.1.1k",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
        }
    ],
}).encode()

SPDX_JSON_MISSING_FIELDS = json.dumps({
    "spdxVersion": "SPDX-2.3",
    "packages": [],
}).encode()

SPDX_TV_VALID = b"""SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: test-sbom
DocumentNamespace: https://example.com/test-sbom

PackageName: openssl
SPDXID: SPDXRef-openssl
PackageVersion: 1.1.1k
FilesAnalyzed: false
"""

SPDX_TV_MISSING_TAGS = b"""SPDXVersion: SPDX-2.3
PackageName: openssl
"""

SPDX_TV_NO_PACKAGES = b"""SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: test-sbom
DocumentNamespace: https://example.com/test-sbom
"""

UNKNOWN_FORMAT = b"This is not a BOM at all."


@pytest.fixture
def cdx_json_valid():
    return CYCLONEDX_JSON_VALID

@pytest.fixture
def cdx_json_no_components():
    return CYCLONEDX_JSON_NO_COMPONENTS

@pytest.fixture
def cdx_json_missing_fields():
    return CYCLONEDX_JSON_MISSING_FIELDS

@pytest.fixture
def cdx_json_malformed():
    return CYCLONEDX_JSON_MALFORMED

@pytest.fixture
def cdx_xml_valid():
    return CYCLONEDX_XML_VALID

@pytest.fixture
def cdx_xml_malformed():
    return CYCLONEDX_XML_MALFORMED

@pytest.fixture
def cdx_xml_wrong_ns():
    return CYCLONEDX_XML_WRONG_NS

@pytest.fixture
def spdx_json_valid():
    return SPDX_JSON_VALID

@pytest.fixture
def spdx_json_missing():
    return SPDX_JSON_MISSING_FIELDS

@pytest.fixture
def spdx_tv_valid():
    return SPDX_TV_VALID

@pytest.fixture
def spdx_tv_missing():
    return SPDX_TV_MISSING_TAGS

@pytest.fixture
def spdx_tv_no_packages():
    return SPDX_TV_NO_PACKAGES

@pytest.fixture
def unknown_format():
    return UNKNOWN_FORMAT


# ---------------------------------------------------------------------------
# FastAPI async test client
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def client():
    from main import app
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c
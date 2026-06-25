# version: 3
# path: tests/unit/test_validator.py
# project: AyFondation/AyBomVulnScan

import json

import pytest
from validator import (
    BomFormat,
    _detect_format,
    _validate_cyclonedx_json,
    _validate_spdx_json,
    validate_bom,
)


def _cdx(**fields) -> bytes:
    return json.dumps(fields).encode()


# ---------------------------------------------------------------------------
# CycloneDX JSON
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestCycloneDXJson:

    def test_valid_bom_is_accepted(self, cdx_json_valid):
        result = validate_bom("sbom.json", cdx_json_valid)
        assert result.valid is True
        assert result.format == BomFormat.CYCLONEDX_JSON
        assert result.component_count == 2
        assert result.errors == []

    def test_missing_bom_format_field(self, cdx_json_missing_fields):
        result = validate_bom("sbom.json", cdx_json_missing_fields)
        assert result.valid is False
        assert any("bomFormat" in e for e in result.errors)

    def test_empty_components_yields_warning(self, cdx_json_no_components):
        result = validate_bom("sbom.json", cdx_json_no_components)
        assert result.valid is True
        assert result.component_count == 0
        assert any("component" in w.lower() for w in result.warnings)

    def test_malformed_json_is_rejected(self, cdx_json_malformed):
        result = validate_bom("sbom.json", cdx_json_malformed)
        assert result.valid is False
        assert any("JSON" in e or "invalide" in e.lower() for e in result.errors)

    def test_component_without_version_yields_warning(self):
        import json
        bom = json.dumps({
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "components": [{"type": "library", "name": "pkg-no-version"}],
        }).encode()
        result = validate_bom("sbom.json", bom)
        assert result.valid is True
        assert any("version" in w.lower() for w in result.warnings)

    def test_missing_serial_number_yields_warning(self, cdx_json_valid):
        import json
        data = json.loads(cdx_json_valid)
        data.pop("serialNumber", None)
        result = validate_bom("sbom.json", json.dumps(data).encode())
        assert result.valid is True
        assert any("serialNumber" in w for w in result.warnings)

    def test_unknown_spec_version_yields_warning(self):
        import json
        bom = json.dumps({
            "bomFormat": "CycloneDX",
            "specVersion": "9.9",
            "components": [{"name": "pkg", "version": "1.0"}],
        }).encode()
        result = validate_bom("sbom.json", bom)
        assert result.valid is True
        assert any("specVersion" in w or "9.9" in w for w in result.warnings)


# ---------------------------------------------------------------------------
# CycloneDX XML
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestCycloneDXXml:

    def test_valid_xml_bom(self, cdx_xml_valid):
        result = validate_bom("sbom.xml", cdx_xml_valid)
        assert result.valid is True
        assert result.format == BomFormat.CYCLONEDX_XML
        assert result.component_count == 2
        assert result.errors == []

    def test_malformed_xml_is_rejected(self, cdx_xml_malformed):
        result = validate_bom("sbom.xml", cdx_xml_malformed)
        assert result.valid is False
        assert any("XML" in e or "invalide" in e.lower() for e in result.errors)

    def test_unknown_namespace_is_rejected(self, cdx_xml_wrong_ns):
        result = validate_bom("sbom.xml", cdx_xml_wrong_ns)
        assert result.valid is False
        assert any("namespace" in e.lower() or "Namespace" in e for e in result.errors)

    def test_component_without_version_yields_warning(self):
        xml = b"""<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.4" version="1">
  <components>
    <component type="library"><name>pkg-no-ver</name></component>
  </components>
</bom>"""
        result = validate_bom("sbom.xml", xml)
        assert result.valid is True
        assert any("version" in w.lower() for w in result.warnings)

    def test_empty_components_yields_warning(self):
        xml = b"""<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.4" version="1">
  <components/>
</bom>"""
        result = validate_bom("sbom.xml", xml)
        assert result.valid is True
        assert any("component" in w.lower() for w in result.warnings)


# ---------------------------------------------------------------------------
# SPDX JSON
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestSpdxJson:

    def test_valid_spdx_json(self, spdx_json_valid):
        result = validate_bom("sbom.json", spdx_json_valid)
        assert result.valid is True
        assert result.format == BomFormat.SPDX_JSON
        assert result.component_count == 1
        assert result.errors == []

    def test_missing_required_fields(self, spdx_json_missing):
        result = validate_bom("sbom.json", spdx_json_missing)
        assert result.valid is False
        assert len(result.errors) >= 2

    def test_empty_packages_yields_warning(self):
        import json
        bom = json.dumps({
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "test",
            "documentNamespace": "https://example.com/test",
            "packages": [],
        }).encode()
        result = validate_bom("sbom.json", bom)
        assert result.valid is True
        assert any("package" in w.lower() for w in result.warnings)

    def test_invalid_spdx_version_format(self):
        import json
        bom = json.dumps({
            "spdxVersion": "2.3",   # missing "SPDX-" prefix
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "test",
            "documentNamespace": "https://example.com/test",
            "packages": [],
        }).encode()
        result = validate_bom("sbom.json", bom)
        assert result.valid is False
        assert any("spdxVersion" in e or "SPDX-" in e for e in result.errors)

    def test_unusual_data_license_yields_warning(self):
        import json
        bom = json.dumps({
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "MIT",    # unusual
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "test",
            "documentNamespace": "https://example.com/test",
            "packages": [],
        }).encode()
        result = validate_bom("sbom.json", bom)
        assert any("dataLicense" in w or "CC0" in w for w in result.warnings)


# ---------------------------------------------------------------------------
# SPDX tag-value
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestSpdxTagValue:

    def test_valid_spdx_tv(self, spdx_tv_valid):
        result = validate_bom("sbom.spdx", spdx_tv_valid)
        assert result.valid is True
        assert result.format == BomFormat.SPDX_TV
        assert result.component_count == 1
        assert result.errors == []

    def test_missing_required_tags(self, spdx_tv_missing):
        result = validate_bom("sbom.spdx", spdx_tv_missing)
        assert result.valid is False
        assert len(result.errors) >= 3

    def test_no_packages_yields_warning(self, spdx_tv_no_packages):
        result = validate_bom("sbom.spdx", spdx_tv_no_packages)
        assert result.valid is True
        assert any("PackageName" in w or "vide" in w.lower() for w in result.warnings)

    def test_invalid_spdx_version_tag(self):
        content = b"""SPDXVersion: 2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: test
DocumentNamespace: https://example.com/test
PackageName: pkg
"""
        result = validate_bom("sbom.spdx", content)
        assert result.valid is False
        assert any("SPDXVersion" in e or "SPDX-" in e for e in result.errors)


# ---------------------------------------------------------------------------
# Format detection
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestFormatDetection:

    def test_detects_cyclonedx_json_by_content(self, cdx_json_valid):
        result = validate_bom("bom.json", cdx_json_valid)
        assert result.format == BomFormat.CYCLONEDX_JSON

    def test_detects_cyclonedx_xml_by_extension(self, cdx_xml_valid):
        result = validate_bom("bom.xml", cdx_xml_valid)
        assert result.format == BomFormat.CYCLONEDX_XML

    def test_detects_spdx_tv_by_spdx_extension(self, spdx_tv_valid):
        result = validate_bom("bom.spdx", spdx_tv_valid)
        assert result.format == BomFormat.SPDX_TV

    def test_detects_spdx_json_by_content(self, spdx_json_valid):
        result = validate_bom("bom.json", spdx_json_valid)
        assert result.format == BomFormat.SPDX_JSON

    def test_unknown_format_returns_invalid(self, unknown_format):
        result = validate_bom("bom.txt", unknown_format)
        assert result.valid is False
        assert result.format == BomFormat.UNKNOWN
        assert len(result.errors) > 0

    def test_xml_without_cyclonedx_marker_is_unknown(self):
        assert _detect_format("x.xml", b"<note>hello</note>") == BomFormat.UNKNOWN

    def test_json_with_packages_key_falls_back_to_spdx(self):
        assert _detect_format("x.json", b'{"packages": []}') == BomFormat.SPDX_JSON

    def test_json_with_components_key_falls_back_to_cyclonedx(self):
        assert _detect_format("x.json", b'{"components": []}') == BomFormat.CYCLONEDX_JSON

    def test_malformed_json_extension_is_unknown(self):
        assert _detect_format("x.json", b"{not json") == BomFormat.UNKNOWN


# ---------------------------------------------------------------------------
# Branch coverage — error/warning paths in each validator
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestCycloneDXJsonBranches:

    def test_unexpected_bom_format_value_is_error(self):
        # bomFormat present but wrong → detected as CDX via 'components' fallback
        result = validate_bom("b.json", _cdx(bomFormat="SPDX", specVersion="1.4", components=[]))
        assert result.format == BomFormat.CYCLONEDX_JSON
        assert any("bomFormat" in e for e in result.errors)

    def test_missing_spec_version_is_error(self):
        result = validate_bom("b.json", _cdx(bomFormat="CycloneDX", components=[{"name": "x"}]))
        assert any("specVersion" in e for e in result.errors)

    def test_components_not_a_list_is_error(self):
        result = validate_bom("b.json", _cdx(bomFormat="CycloneDX", specVersion="1.4", components={}))
        assert any("list" in e for e in result.errors)

    def test_component_without_name_is_error(self):
        result = validate_bom(
            "b.json",
            _cdx(bomFormat="CycloneDX", specVersion="1.4", components=[{"version": "1.0"}]),
        )
        assert any("name" in e for e in result.errors)

    def test_decode_error_is_reported_directly(self):
        # Reached only by calling the validator directly (detection guards JSON first)
        result = _validate_cyclonedx_json(b"{broken")
        assert result.valid is False
        assert any("JSON" in e for e in result.errors)


@pytest.mark.unit
class TestCycloneDXXmlBranches:

    def test_unexpected_root_tag_is_error(self):
        xml = b'<components xmlns="http://cyclonedx.org/schema/bom/1.4"/>'
        result = validate_bom("b.xml", xml)
        assert any("root" in e.lower() for e in result.errors)

    def test_missing_version_attr_yields_warning(self):
        xml = b'<bom xmlns="http://cyclonedx.org/schema/bom/1.4"><components/></bom>'
        result = validate_bom("b.xml", xml)
        assert any("version" in w.lower() for w in result.warnings)

    def test_missing_components_element_yields_warning(self):
        xml = b'<bom xmlns="http://cyclonedx.org/schema/bom/1.4" version="1"></bom>'
        result = validate_bom("b.xml", xml)
        assert result.component_count == 0
        assert any("components" in w.lower() for w in result.warnings)

    def test_component_without_version_yields_warning(self):
        xml = (b'<bom xmlns="http://cyclonedx.org/schema/bom/1.4" version="1">'
               b'<components><component><name>openssl</name></component></components></bom>')
        result = validate_bom("b.xml", xml)
        assert result.component_count == 1
        assert any("version" in w.lower() for w in result.warnings)


@pytest.mark.unit
class TestSpdxJsonBranches:

    def _spdx(self, **fields) -> bytes:
        base = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
                "SPDXID": "SPDXRef-DOCUMENT", "name": "n",
                "documentNamespace": "https://x"}
        base.update(fields)
        return json.dumps(base).encode()

    def test_packages_not_a_list_is_error(self):
        result = validate_bom("b.json", self._spdx(packages={}))
        assert any("list" in e for e in result.errors)

    def test_package_without_name_is_error(self):
        result = validate_bom("b.json", self._spdx(packages=[{"SPDXID": "x", "versionInfo": "1"}]))
        assert any("name" in e for e in result.errors)

    def test_package_without_spdxid_is_error(self):
        result = validate_bom("b.json", self._spdx(packages=[{"name": "x", "versionInfo": "1"}]))
        assert any("SPDXID" in e for e in result.errors)

    def test_package_without_version_yields_warning(self):
        result = validate_bom("b.json", self._spdx(packages=[{"name": "x", "SPDXID": "y"}]))
        assert any("version" in w.lower() for w in result.warnings)

    def test_decode_error_is_reported_directly(self):
        result = _validate_spdx_json(b"{broken")
        assert result.valid is False
        assert any("JSON" in e for e in result.errors)
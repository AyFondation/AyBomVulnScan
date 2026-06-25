# version: 1
# path: tests/unit/test_main_bom_filename.py
# project: AyFondation/AyBomVulnScan

import pytest

from main import _canonical_bom_filename
from validator import BomFormat


@pytest.mark.unit
class TestCanonicalBomFilename:
    """osv-scanner infers the SBOM format from the filename — each validated
    format must map to a name it recognizes (trivy/grype detect by content)."""

    def test_cyclonedx_json(self):
        assert _canonical_bom_filename(BomFormat.CYCLONEDX_JSON) == "bom.cdx.json"

    def test_cyclonedx_xml(self):
        assert _canonical_bom_filename(BomFormat.CYCLONEDX_XML) == "bom.cdx.xml"

    def test_spdx_json(self):
        assert _canonical_bom_filename(BomFormat.SPDX_JSON) == "bom.spdx.json"

    def test_spdx_tv(self):
        assert _canonical_bom_filename(BomFormat.SPDX_TV) == "bom.spdx"

    def test_unknown_falls_back_to_cyclonedx_json(self):
        assert _canonical_bom_filename(BomFormat.UNKNOWN) == "bom.cdx.json"

    def test_known_formats_yield_recognized_suffixes(self):
        for fmt in (BomFormat.CYCLONEDX_JSON, BomFormat.CYCLONEDX_XML,
                    BomFormat.SPDX_JSON, BomFormat.SPDX_TV):
            assert _canonical_bom_filename(fmt).endswith(
                (".cdx.json", ".cdx.xml", ".spdx.json", ".spdx"))

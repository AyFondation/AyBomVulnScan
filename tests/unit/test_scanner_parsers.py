# version: 4
# path: tests/unit/test_scanner_parsers.py
# project: AyFondation/AyBomVulnScan

import pytest
from scanner import _parse_grype, _parse_osv, _parse_trivy


# ---------------------------------------------------------------------------
# Trivy parser
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestTrivyParser:

    def test_parses_findings_correctly(self):
        raw = {
            "Results": [
                {
                    "Target": "lodash",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-23337",
                            "PkgName":         "lodash",
                            "InstalledVersion": "4.17.15",
                            "FixedVersion":     "4.17.21",
                            "Severity":         "HIGH",
                            "Description":      "Command injection vulnerability.",
                        }
                    ],
                }
            ]
        }
        findings = _parse_trivy(raw)
        assert len(findings) == 1
        f = findings[0]
        assert f.cve_id        == "CVE-2021-23337"
        assert f.severity      == "HIGH"
        assert f.component     == "lodash"
        assert f.version       == "4.17.15"
        assert f.fixed_version == "4.17.21"
        assert f.scanner       == "trivy"
        assert "injection" in f.description.lower()

    def test_empty_results(self):
        assert _parse_trivy({"Results": []}) == []

    def test_missing_results_key(self):
        assert _parse_trivy({}) == []

    def test_result_without_vulnerabilities(self):
        raw = {"Results": [{"Target": "clean-pkg"}]}
        assert _parse_trivy(raw) == []

    def test_multiple_results_and_vulns(self):
        raw = {
            "Results": [
                {
                    "Target": "pkg-a",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-0001", "PkgName": "pkg-a",
                         "InstalledVersion": "1.0", "Severity": "CRITICAL", "Description": ""},
                        {"VulnerabilityID": "CVE-0002", "PkgName": "pkg-a",
                         "InstalledVersion": "1.0", "Severity": "LOW", "Description": ""},
                    ],
                },
                {
                    "Target": "pkg-b",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-0003", "PkgName": "pkg-b",
                         "InstalledVersion": "2.0", "Severity": "MEDIUM", "Description": ""},
                    ],
                },
            ]
        }
        findings = _parse_trivy(raw)
        assert len(findings) == 3
        ids = {f.cve_id for f in findings}
        assert ids == {"CVE-0001", "CVE-0002", "CVE-0003"}

    def test_missing_optional_fields_use_defaults(self):
        raw = {
            "Results": [
                {
                    "Target": "pkg",
                    "Vulnerabilities": [{"VulnerabilityID": "CVE-9999"}],
                }
            ]
        }
        findings = _parse_trivy(raw)
        assert len(findings) == 1
        assert findings[0].component == "unknown"
        assert findings[0].severity  == "UNKNOWN"


# ---------------------------------------------------------------------------
# Grype parser
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestGrypeParser:

    def test_parses_findings_correctly(self):
        raw = {
            "matches": [
                {
                    "vulnerability": {
                        "id":          "CVE-2021-23337",
                        "severity":    "High",
                        "description": "Command injection.",
                        "fix": {"versions": ["4.17.21"], "state": "fixed"},
                    },
                    "artifact": {
                        "name":    "lodash",
                        "version": "4.17.15",
                    },
                }
            ]
        }
        findings = _parse_grype(raw)
        assert len(findings) == 1
        f = findings[0]
        assert f.cve_id    == "CVE-2021-23337"
        assert f.severity  == "HIGH"          # normalized to upper-case
        assert f.component == "lodash"
        assert f.version   == "4.17.15"
        assert "4.17.21" in f.fixed_version
        assert f.scanner   == "grype"

    def test_prefers_cve_from_related_when_primary_is_ghsa(self):
        # grype's primary id is a GHSA; the CVE lives in relatedVulnerabilities.
        raw = {
            "matches": [
                {
                    "vulnerability": {"id": "GHSA-jfh8-c2jp-5v3q", "severity": "Critical",
                                      "description": "", "fix": {"versions": []}},
                    "relatedVulnerabilities": [{"id": "CVE-2021-44228"}],
                    "artifact": {"name": "log4j-core", "version": "2.14.1"},
                }
            ]
        }
        f = _parse_grype(raw)[0]
        assert f.cve_id   == "CVE-2021-44228"
        assert f.severity == "CRITICAL"          # capitalized -> normalized

    def test_falls_back_to_primary_id_without_cve_alias(self):
        raw = {
            "matches": [
                {
                    "vulnerability": {"id": "GHSA-xxxx", "severity": "LOW", "description": ""},
                    "relatedVulnerabilities": [{"id": "GHSA-yyyy"}],
                    "artifact": {"name": "pkg", "version": "1.0"},
                }
            ]
        }
        assert _parse_grype(raw)[0].cve_id == "GHSA-xxxx"

    def test_empty_matches(self):
        assert _parse_grype({"matches": []}) == []

    def test_missing_matches_key(self):
        assert _parse_grype({}) == []

    def test_multiple_fix_versions_joined(self):
        raw = {
            "matches": [
                {
                    "vulnerability": {
                        "id": "CVE-0001",
                        "severity": "MEDIUM",
                        "description": "",
                        "fix": {"versions": ["1.1", "2.0"], "state": "fixed"},
                    },
                    "artifact": {"name": "pkg", "version": "1.0"},
                }
            ]
        }
        findings = _parse_grype(raw)
        assert "1.1" in findings[0].fixed_version
        assert "2.0" in findings[0].fixed_version

    def test_no_fix_versions(self):
        raw = {
            "matches": [
                {
                    "vulnerability": {"id": "CVE-0001", "severity": "LOW", "description": ""},
                    "artifact": {"name": "pkg", "version": "1.0"},
                }
            ]
        }
        findings = _parse_grype(raw)
        assert findings[0].fixed_version == ""

    def test_missing_optional_fields_use_defaults(self):
        raw = {"matches": [{"vulnerability": {"id": "CVE-X"}, "artifact": {}}]}
        findings = _parse_grype(raw)
        assert findings[0].component == "unknown"
        assert findings[0].severity  == "UNKNOWN"


# ---------------------------------------------------------------------------
# OSV-Scanner parser
# ---------------------------------------------------------------------------

@pytest.mark.unit
class TestOsvParser:

    def _make_raw(self, cvss_score=None, alias_cve=True):
        # osv-scanner v2 schema: aliases are strings, severity is exposed via
        # groups[].max_severity (CVSS base score), description under 'details'.
        aliases = ["CVE-2021-99999", "GHSA-xxxx"] if alias_cve else ["GHSA-xxxx"]
        groups = []
        if cvss_score is not None:
            groups = [{"ids": ["GHSA-xxxx"], "aliases": aliases,
                       "max_severity": str(cvss_score)}]
        return {
            "results": [
                {
                    "packages": [
                        {
                            "package": {"name": "openssl", "version": "1.1.1k"},
                            "groups": groups,
                            "vulnerabilities": [
                                {
                                    "id":      "GHSA-xxxx",
                                    "aliases": aliases,
                                    "details": "Buffer overflow in OpenSSL.",
                                }
                            ],
                        }
                    ]
                }
            ]
        }

    def test_parses_finding_with_cve_alias(self):
        findings = _parse_osv(self._make_raw(cvss_score=9.8))
        assert len(findings) == 1
        assert findings[0].cve_id    == "CVE-2021-99999"
        assert findings[0].severity  == "CRITICAL"
        assert findings[0].component == "openssl"
        assert findings[0].version   == "1.1.1k"
        assert findings[0].scanner   == "osv_scanner"

    def test_falls_back_to_osv_id_when_no_cve_alias(self):
        findings = _parse_osv(self._make_raw(cvss_score=7.5, alias_cve=False))
        assert findings[0].cve_id == "GHSA-xxxx"

    def test_severity_critical(self):
        assert _parse_osv(self._make_raw(cvss_score=9.0))[0].severity  == "CRITICAL"

    def test_severity_high(self):
        assert _parse_osv(self._make_raw(cvss_score=7.5))[0].severity  == "HIGH"

    def test_severity_medium(self):
        assert _parse_osv(self._make_raw(cvss_score=5.0))[0].severity  == "MEDIUM"

    def test_severity_low(self):
        assert _parse_osv(self._make_raw(cvss_score=2.0))[0].severity  == "LOW"

    def test_no_severity_yields_unknown(self):
        assert _parse_osv(self._make_raw(cvss_score=None))[0].severity == "UNKNOWN"

    def test_empty_results(self):
        assert _parse_osv({"results": []}) == []

    def test_missing_results_key(self):
        assert _parse_osv({}) == []

    def test_multiple_packages_and_vulns(self):
        raw = {
            "results": [
                {
                    "packages": [
                        {
                            "package": {"name": "pkg-a", "version": "1.0"},
                            "groups": [
                                {"ids": ["GHSA-aaa"], "aliases": ["CVE-0001"],
                                 "max_severity": "9.0"},
                                {"ids": ["GHSA-bbb"], "aliases": [],
                                 "max_severity": ""},
                            ],
                            "vulnerabilities": [
                                {"id": "GHSA-aaa", "aliases": ["CVE-0001"], "details": ""},
                                {"id": "GHSA-bbb", "aliases": [], "details": ""},
                            ],
                        },
                        {
                            "package": {"name": "pkg-b", "version": "2.0"},
                            "groups": [
                                {"ids": ["GHSA-ccc"], "aliases": ["CVE-0003"],
                                 "max_severity": "4.0"},
                            ],
                            "vulnerabilities": [
                                {"id": "GHSA-ccc", "aliases": ["CVE-0003"], "details": ""},
                            ],
                        },
                    ]
                }
            ]
        }
        findings = _parse_osv(raw)
        assert len(findings) == 3
        components = {f.component for f in findings}
        assert components == {"pkg-a", "pkg-b"}
        by_id = {f.cve_id: f.severity for f in findings}
        assert by_id["CVE-0001"] == "CRITICAL"
        assert by_id["GHSA-bbb"] == "UNKNOWN"
        assert by_id["CVE-0003"] == "MEDIUM"

    def test_alias_duplicates_collapse_to_one(self):
        # osv lists the same CVE under multiple alias advisories (PYSEC + GHSA);
        # both resolve to CVE-2019-12781 on the same package -> a single finding.
        raw = {
            "results": [
                {
                    "packages": [
                        {
                            "package": {"name": "django", "version": "2.2.0"},
                            "groups": [
                                {"ids": ["PYSEC-2019-10", "GHSA-6c7v"],
                                 "aliases": ["CVE-2019-12781"], "max_severity": "6.9"},
                            ],
                            "vulnerabilities": [
                                {"id": "PYSEC-2019-10", "aliases": ["CVE-2019-12781"], "details": "x"},
                                {"id": "GHSA-6c7v",     "aliases": ["CVE-2019-12781"], "details": "x"},
                            ],
                        }
                    ]
                }
            ]
        }
        findings = _parse_osv(raw)
        assert len(findings) == 1
        assert findings[0].cve_id   == "CVE-2019-12781"
        assert findings[0].severity == "MEDIUM"          # 6.9
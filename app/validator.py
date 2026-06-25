# version: 2
# path: app/validator.py
# project: AyFondation/AyBomVulnScan

import json
import xml.etree.ElementTree as ET
from enum import Enum
from dataclasses import dataclass
from pathlib import Path


class BomFormat(str, Enum):
    CYCLONEDX_JSON = "cyclonedx_json"
    CYCLONEDX_XML  = "cyclonedx_xml"
    SPDX_JSON      = "spdx_json"
    SPDX_TV        = "spdx_tv"
    UNKNOWN        = "unknown"


@dataclass
class ValidationResult:
    valid: bool
    format: BomFormat
    component_count: int
    errors: list[str]
    warnings: list[str]


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def validate_bom(filename: str, content: bytes) -> ValidationResult:
    """
    Detect format from filename + content, then validate.
    Returns a ValidationResult with structured feedback.
    """
    fmt = _detect_format(filename, content)

    if fmt == BomFormat.CYCLONEDX_JSON:
        return _validate_cyclonedx_json(content)
    elif fmt == BomFormat.CYCLONEDX_XML:
        return _validate_cyclonedx_xml(content)
    elif fmt == BomFormat.SPDX_JSON:
        return _validate_spdx_json(content)
    elif fmt == BomFormat.SPDX_TV:
        return _validate_spdx_tv(content)
    else:
        return ValidationResult(
            valid=False,
            format=BomFormat.UNKNOWN,
            component_count=0,
            errors=["Unrecognized format. Supported formats: CycloneDX JSON/XML, SPDX JSON, SPDX tag-value (.spdx)"],
            warnings=[],
        )


# ---------------------------------------------------------------------------
# Format detection
# ---------------------------------------------------------------------------

def _detect_format(filename: str, content: bytes) -> BomFormat:
    ext = Path(filename).suffix.lower()
    preview = content[:2048]

    if ext == ".spdx":
        return BomFormat.SPDX_TV

    if ext == ".xml":
        if b"cyclonedx" in preview.lower() or b"bom" in preview.lower():
            return BomFormat.CYCLONEDX_XML
        return BomFormat.UNKNOWN

    if ext == ".json":
        try:
            data = json.loads(content)
        except Exception:
            return BomFormat.UNKNOWN

        if "bomFormat" in data and data.get("bomFormat", "").lower() == "cyclonedx":
            return BomFormat.CYCLONEDX_JSON
        if "SPDXID" in data or "spdxVersion" in data:
            return BomFormat.SPDX_JSON
        # Heuristic fallback
        if "components" in data:
            return BomFormat.CYCLONEDX_JSON
        if "packages" in data:
            return BomFormat.SPDX_JSON

    return BomFormat.UNKNOWN


# ---------------------------------------------------------------------------
# CycloneDX JSON
# ---------------------------------------------------------------------------

def _validate_cyclonedx_json(content: bytes) -> ValidationResult:
    errors: list[str] = []
    warnings: list[str] = []

    try:
        data = json.loads(content)
    except json.JSONDecodeError as e:
        return ValidationResult(False, BomFormat.CYCLONEDX_JSON, 0, [f"Invalid JSON: {e}"], [])

    # Required fields
    if "bomFormat" not in data:
        errors.append("Missing 'bomFormat' field")
    elif data["bomFormat"] != "CycloneDX":
        errors.append(f"Unexpected bomFormat: '{data['bomFormat']}'")

    if "specVersion" not in data:
        errors.append("Missing 'specVersion' field")
    else:
        supported = ["1.2", "1.3", "1.4", "1.5", "1.6"]
        if str(data["specVersion"]) not in supported:
            warnings.append(f"specVersion '{data['specVersion']}' untested — known versions: {supported}")

    if "serialNumber" not in data:
        warnings.append("Missing 'serialNumber' field (recommended)")

    components = data.get("components", [])
    if not isinstance(components, list):
        errors.append("'components' must be a list")
        components = []

    if len(components) == 0:
        warnings.append("No component declared in 'components'")

    # Per-component checks (sample on first 50)
    for i, comp in enumerate(components[:50]):
        if "name" not in comp:
            errors.append(f"Component #{i}: missing 'name' field")
        if "version" not in comp:
            warnings.append(f"Component '{comp.get('name', f'#{i}')}': missing version")

    return ValidationResult(
        valid=len(errors) == 0,
        format=BomFormat.CYCLONEDX_JSON,
        component_count=len(components),
        errors=errors,
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# CycloneDX XML
# ---------------------------------------------------------------------------

_CDX_NAMESPACES = [
    "http://cyclonedx.org/schema/bom/1.6",
    "http://cyclonedx.org/schema/bom/1.5",
    "http://cyclonedx.org/schema/bom/1.4",
    "http://cyclonedx.org/schema/bom/1.3",
    "http://cyclonedx.org/schema/bom/1.2",
]

def _validate_cyclonedx_xml(content: bytes) -> ValidationResult:
    errors: list[str] = []
    warnings: list[str] = []

    try:
        root = ET.fromstring(content)
    except ET.ParseError as e:
        return ValidationResult(False, BomFormat.CYCLONEDX_XML, 0, [f"Invalid XML: {e}"], [])

    # Detect namespace
    ns = None
    for candidate in _CDX_NAMESPACES:
        if candidate in root.tag:
            ns = candidate
            break

    if ns is None:
        errors.append("Unrecognized CycloneDX namespace in root tag")
        return ValidationResult(False, BomFormat.CYCLONEDX_XML, 0, errors, warnings)

    prefix = f"{{{ns}}}"

    if root.tag != f"{prefix}bom":
        errors.append(f"Unexpected root tag: '{root.tag}'")

    version_attr = root.get("version")
    if version_attr is None:
        warnings.append("Missing 'version' attribute on <bom>")

    components_el = root.find(f"{prefix}components")
    if components_el is None:
        warnings.append("Missing <components> element")
        component_count = 0
    else:
        components = components_el.findall(f"{prefix}component")
        component_count = len(components)
        if component_count == 0:
            warnings.append("No component declared")

        for i, comp in enumerate(components[:50]):
            name_el = comp.find(f"{prefix}name")
            version_el = comp.find(f"{prefix}version")
            if name_el is None or not name_el.text:
                errors.append(f"Component #{i}: <name> missing or empty")
            if version_el is None or not version_el.text:
                name = name_el.text if name_el is not None else f"#{i}"
                warnings.append(f"Component '{name}': missing <version>")

    return ValidationResult(
        valid=len(errors) == 0,
        format=BomFormat.CYCLONEDX_XML,
        component_count=component_count,
        errors=errors,
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# SPDX JSON
# ---------------------------------------------------------------------------

def _validate_spdx_json(content: bytes) -> ValidationResult:
    errors: list[str] = []
    warnings: list[str] = []

    try:
        data = json.loads(content)
    except json.JSONDecodeError as e:
        return ValidationResult(False, BomFormat.SPDX_JSON, 0, [f"Invalid JSON: {e}"], [])

    required = ["spdxVersion", "dataLicense", "SPDXID", "name", "documentNamespace"]
    for field in required:
        if field not in data:
            errors.append(f"Missing required SPDX field: '{field}'")

    if "spdxVersion" in data:
        version = data["spdxVersion"]
        if not version.startswith("SPDX-"):
            errors.append(f"Invalid spdxVersion: '{version}' (expected 'SPDX-2.x')")

    if "dataLicense" in data and data["dataLicense"] != "CC0-1.0":
        warnings.append(f"Unusual dataLicense '{data['dataLicense']}' (expected CC0-1.0)")

    packages = data.get("packages", [])
    if not isinstance(packages, list):
        errors.append("'packages' must be a list")
        packages = []

    if len(packages) == 0:
        warnings.append("No package declared")

    for i, pkg in enumerate(packages[:50]):
        if "name" not in pkg:
            errors.append(f"Package #{i}: missing 'name'")
        if "SPDXID" not in pkg:
            errors.append(f"Package '{pkg.get('name', f'#{i}')}': missing 'SPDXID'")
        if "versionInfo" not in pkg:
            warnings.append(f"Package '{pkg.get('name', f'#{i}')}': missing version")

    return ValidationResult(
        valid=len(errors) == 0,
        format=BomFormat.SPDX_JSON,
        component_count=len(packages),
        errors=errors,
        warnings=warnings,
    )


# ---------------------------------------------------------------------------
# SPDX tag-value
# ---------------------------------------------------------------------------

_SPDX_TV_REQUIRED_TAGS = [
    "SPDXVersion",
    "DataLicense",
    "SPDXID",
    "DocumentName",
    "DocumentNamespace",
]

def _validate_spdx_tv(content: bytes) -> ValidationResult:
    errors: list[str] = []
    warnings: list[str] = []

    try:
        text = content.decode("utf-8", errors="replace")
    except Exception as e:
        return ValidationResult(False, BomFormat.SPDX_TV, 0, [f"UTF-8 decoding failed: {e}"], [])

    lines = text.splitlines()
    tags_found: dict[str, str] = {}
    package_count = 0

    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            tag, _, value = line.partition(":")
            tag = tag.strip()
            value = value.strip()
            tags_found[tag] = value
            if tag == "PackageName":
                package_count += 1

    for required in _SPDX_TV_REQUIRED_TAGS:
        if required not in tags_found:
            errors.append(f"Missing required SPDX tag: '{required}'")

    if "SPDXVersion" in tags_found:
        v = tags_found["SPDXVersion"]
        if not v.startswith("SPDX-"):
            errors.append(f"Invalid SPDXVersion: '{v}'")

    if package_count == 0:
        warnings.append("No PackageName detected — possibly empty BOM")

    return ValidationResult(
        valid=len(errors) == 0,
        format=BomFormat.SPDX_TV,
        component_count=package_count,
        errors=errors,
        warnings=warnings,
    )

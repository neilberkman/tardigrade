# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Validate saved reports against published schemas and documented row fields."""

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Mapping

_SCRIPTS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SCRIPTS_DIR.parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from fault_classification import _effective_boot_cycle_is_final, _effective_boot_signals  # noqa: E402

JUNIT_XSD = ("https://raw.githubusercontent.com/jenkinsci/xunit-plugin/master/"
             "src/main/resources/org/jenkinsci/plugins/xunit/types/model/xsd/junit-10.xsd")
SCHEMAS_DIR = _REPO_ROOT / "schemas"
JUNIT_XSD_PATH = SCHEMAS_DIR / "junit-10.xsd"
SARIF_SCHEMA_PATH = SCHEMAS_DIR / "sarif-schema-2.1.0.json"
AUDIT_REPORT_SCHEMA_PATH = SCHEMAS_DIR / "audit-report.schema.json"
CORPUS_SUMMARY_SCHEMA_PATH = SCHEMAS_DIR / "corpus-summary.schema.json"
CORPUS_SCHEMA_PATH = SCHEMAS_DIR / "corpus.schema.json"

_XSD_NS = {"xs": "http://www.w3.org/2001/XMLSchema"}
_JSON_SCHEMA_VALIDATOR_CACHE: dict[Path, Any] = {}
_RESULT_ROW_VALIDATOR_CACHE: dict[Path, Any] = {}


def _signals_have_failed_memory_checks(signals: Any) -> bool:
    if not isinstance(signals, Mapping):
        return False
    if signals.get("failed_memory_checks"):
        return True
    success_checks = signals.get("success_checks")
    if isinstance(success_checks, Mapping):
        mc = success_checks.get("memory_checks")
        if isinstance(mc, list) and any(
            isinstance(item, Mapping) and item.get("ok") is False for item in mc
        ):
            return True
    return False


def _row_has_non_memory_check_failures(row: Mapping[str, Any]) -> bool:
    for field in (
        "invariant_violations",
        "semantic_assertion_failures",
        "semantic_observation_failures",
        "metadata_delta_violations",
    ):
        if row.get(field):
            return True
    return False


def _row_has_effective_check_failures(row: Mapping[str, Any]) -> bool:
    if _row_has_non_memory_check_failures(row):
        return True
    row_dict = dict(row)
    if _effective_boot_cycle_is_final(row_dict):
        boot_cycles = row.get("boot_cycles")
        if isinstance(boot_cycles, list) and len(boot_cycles) >= 2:
            final_cycle = boot_cycles[-1]
            if isinstance(final_cycle, Mapping) and final_cycle.get("failed_memory_checks"):
                return True
        return _signals_have_failed_memory_checks(_effective_boot_signals(row_dict))
    if row.get("failed_memory_checks"):
        return True
    if _signals_have_failed_memory_checks(row.get("signals")):
        return True
    success_checks = row.get("success_checks")
    if isinstance(success_checks, Mapping):
        mc = success_checks.get("memory_checks")
        if isinstance(mc, list) and any(
            isinstance(item, Mapping) and item.get("ok") is False for item in mc
        ):
            return True
    return False


def _row_has_check_failures(row: Mapping[str, Any]) -> bool:
    if _row_has_effective_check_failures(row):
        return True
    boot_cycles = row.get("boot_cycles")
    if isinstance(boot_cycles, list) and len(boot_cycles) >= 2:
        for cycle in boot_cycles:
            if not isinstance(cycle, Mapping):
                continue
            if cycle.get("failed_memory_checks"):
                return True
            if _signals_have_failed_memory_checks(cycle.get("signals")):
                return True
    return False


def _row_has_snapshot_comparison(row: Mapping[str, Any]) -> tuple[bool, bool]:
    has_image = False
    has_diff = False
    snapshot = row.get("fault_snapshot")
    if isinstance(snapshot, Mapping):
        closest = snapshot.get("closest_declared_image")
        if isinstance(closest, Mapping):
            if closest.get("name") is not None:
                has_image = True
            if closest.get("differing_bytes") is not None:
                has_diff = True
    signals = row.get("signals")
    if isinstance(signals, Mapping):
        if signals.get("fault_snapshot_closest_image") is not None:
            has_image = True
        if signals.get("fault_snapshot_differing_bytes") is not None:
            has_diff = True
    return has_image, has_diff


def _assert_failed_check_fields(
    mapping: Mapping[str, Any],
    context: str,
    *,
    required: bool,
    detail_required: bool | None = None,
) -> None:
    if detail_required is None:
        detail_required = required
    if required or "effective_failed_checks" in mapping:
        failed = mapping.get("effective_failed_checks")
        assert isinstance(failed, list) and failed, (
            f"{context}.effective_failed_checks must be a non-empty list"
        )
        for idx, item in enumerate(failed):
            assert isinstance(item, Mapping), (
                f"{context}.effective_failed_checks[{idx}] must be a mapping"
            )
            assert isinstance(item.get("kind"), str) and item["kind"], (
                f"{context}.effective_failed_checks[{idx}].kind must be a non-empty string"
            )
            assert isinstance(item.get("name"), str) and item["name"], (
                f"{context}.effective_failed_checks[{idx}].name must be a non-empty string"
            )
    if detail_required or "failed_checks_detail" in mapping:
        detail = mapping.get("failed_checks_detail")
        assert isinstance(detail, list) and detail, (
            f"{context}.failed_checks_detail must be a non-empty list"
        )
        for idx, item in enumerate(detail):
            assert isinstance(item, Mapping), (
                f"{context}.failed_checks_detail[{idx}] must be a mapping"
            )
            assert isinstance(item.get("check"), str) and item["check"], (
                f"{context}.failed_checks_detail[{idx}].check must be a non-empty string"
            )
            finding_code = item.get("finding_code")
            assert finding_code is None or isinstance(finding_code, str), (
                f"{context}.failed_checks_detail[{idx}].finding_code must be a string or None"
            )
            assert isinstance(item.get("kind"), str) and item["kind"], (
                f"{context}.failed_checks_detail[{idx}].kind must be a non-empty string"
            )
            if "cycle" in item:
                cycle = item["cycle"]
                assert type(cycle) is int and cycle >= 0, (
                    f"{context}.failed_checks_detail[{idx}].cycle must be a non-negative integer"
                )


def validate_report_json(report: Mapping[str, Any]) -> None:
    """Assert that documented per-cut row and control summary fields are present and typed."""
    assert isinstance(report, Mapping), "report must be a JSON object"
    rows = report.get("runtime_sweep_results")
    if isinstance(rows, list):
        for idx, row in enumerate(rows):
            context = f"runtime_sweep_results[{idx}]"
            assert isinstance(row, Mapping), f"{context} must be a mapping"
            has_effective_failures = _row_has_effective_check_failures(row)
            has_detail_failures = _row_has_check_failures(row)
            is_failing_cut = (
                not row.get("is_control")
                and (
                    has_effective_failures
                    or str(row.get("effective_outcome") or row.get("boot_outcome") or "")
                    not in ("", "success", "skipped")
                )
            )
            if is_failing_cut or "effective_outcome" in row:
                eff = row.get("effective_outcome")
                assert isinstance(eff, str) and eff, (
                    f"{context}.effective_outcome must be a non-empty string"
                )
            _assert_failed_check_fields(
                row,
                context,
                required=has_effective_failures,
                detail_required=has_detail_failures,
            )
            has_image, has_diff = _row_has_snapshot_comparison(row)
            if has_image or "closest_declared_image" in row:
                closest = row.get("closest_declared_image")
                assert isinstance(closest, str) and closest, (
                    f"{context}.closest_declared_image must be a non-empty string"
                )
            if has_diff or "differing_bytes" in row:
                diff = row.get("differing_bytes")
                assert type(diff) is int and diff >= 0, (
                    f"{context}.differing_bytes must be a non-negative integer"
                )

    summary = report.get("summary")
    if isinstance(summary, Mapping):
        runtime = summary.get("runtime_sweep")
        if isinstance(runtime, Mapping):
            control = runtime.get("control")
            if isinstance(control, Mapping):
                has_ctrl_failed = bool(control.get("effective_failed_checks"))
                if has_ctrl_failed or "failed_checks_detail" in control:
                    _assert_failed_check_fields(
                        control,
                        "summary.runtime_sweep.control",
                        required=has_ctrl_failed,
                    )

    if "profile" in report or "verdict" in report:
        validate_audit_report_schema(report)


def _load_xsd_element_rules(schema_path: Path) -> tuple[dict[str, dict[str, Any]], dict[str, re.Pattern[str]]]:
    """Parse element, attribute, child, and regex restrictions from junit-10.xsd."""
    root = ET.parse(str(schema_path)).getroot()
    patterns: dict[str, re.Pattern[str]] = {}
    for st in root.findall("xs:simpleType", _XSD_NS):
        name = st.get("name")
        pat = st.find("xs:restriction/xs:pattern", _XSD_NS)
        if name and pat is not None and pat.get("value"):
            patterns[name] = re.compile(r"\A(?:" + pat.get("value", "") + r")\Z")

    named_types: dict[str, ET.Element] = {
        ct.get("name", ""): ct
        for ct in root.findall("xs:complexType", _XSD_NS)
        if ct.get("name")
    }

    rules: dict[str, dict[str, Any]] = {}
    for elem in root.findall("xs:element", _XSD_NS):
        name = elem.get("name")
        if not name:
            continue
        ct = elem.find("xs:complexType", _XSD_NS)
        if ct is None and elem.get("type") in named_types:
            ct = named_types[elem.get("type", "")]
        allowed_attrs: dict[str, str | None] = {}
        required_attrs: set[str] = set()
        allowed_children: set[str] = set()
        if ct is not None:
            for attr in ct.findall("xs:attribute", _XSD_NS):
                aname = attr.get("name")
                if not aname:
                    continue
                allowed_attrs[aname] = attr.get("type")
                if attr.get("use") == "required":
                    required_attrs.add(aname)
            for child_el in ct.findall(".//xs:element", _XSD_NS):
                ref = child_el.get("ref") or child_el.get("name")
                if ref:
                    allowed_children.add(ref)
        rules[name] = {
            "allowed_attrs": allowed_attrs,
            "required_attrs": required_attrs,
            "allowed_children": allowed_children,
        }
    return rules, patterns


def _validate_junit_against_xsd_stdlib(xml_text: str, schema_path: Path = JUNIT_XSD_PATH) -> None:
    """Validate JUnit XML elements, children, attributes, and patterns using the pinned XSD."""
    rules, patterns = _load_xsd_element_rules(schema_path)
    root = ET.fromstring(xml_text)
    if root.tag not in ("testsuites", "testsuite"):
        raise ValueError(f"JUnit root element {root.tag!r} must be 'testsuites' or 'testsuite'")

    def _check(node: ET.Element, path: str) -> None:
        rule = rules.get(node.tag)
        if rule is None:
            raise ValueError(f"{path}: element {node.tag!r} is not declared in {schema_path.name}")
        allowed_attrs = rule["allowed_attrs"]
        for attr_name, attr_val in node.attrib.items():
            if attr_name not in allowed_attrs:
                raise ValueError(
                    f"{path}: Element '{node.tag}', attribute '{attr_name}': "
                    f"The attribute '{attr_name}' is not allowed."
                )
            attr_type = allowed_attrs[attr_name]
            if attr_type in patterns and not patterns[attr_type].match(attr_val):
                raise ValueError(
                    f"{path}: Element '{node.tag}', attribute '{attr_name}': "
                    f"value {attr_val!r} does not match XSD type {attr_type}"
                )
        for req in sorted(rule["required_attrs"]):
            if req not in node.attrib:
                raise ValueError(f"{path}: Element '{node.tag}' is missing required attribute '{req}'")
        for idx, child in enumerate(list(node)):
            if child.tag not in rule["allowed_children"]:
                raise ValueError(
                    f"{path}/{child.tag}[{idx}]: child element '{child.tag}' is not allowed under '{node.tag}'"
                )
            _check(child, f"{path}/{child.tag}[{idx}]")

    _check(root, f"/{root.tag}")


def validate_junit_xml(
    xml_source: Path | str,
    *,
    schema_path: Path = JUNIT_XSD_PATH,
) -> None:
    """Validate a JUnit XML document against the pinned Jenkins junit-10.xsd offline."""
    if not schema_path.is_file():
        raise FileNotFoundError(f"Pinned JUnit XSD not found: {schema_path}")
    is_path = isinstance(xml_source, Path)
    xml_text = xml_source.read_text(encoding="utf-8") if is_path else str(xml_source)

    try:
        from lxml import etree  # type: ignore[import-untyped]
    except ImportError:
        etree = None

    if etree is not None:
        xsd = etree.XMLSchema(etree.parse(str(schema_path)))
        doc = etree.parse(str(xml_source)) if is_path else etree.fromstring(xml_text.encode("utf-8"))
        xsd.assertValid(doc)
        return

    xmllint = shutil.which("xmllint")
    if xmllint:
        if is_path:
            proc = subprocess.run(
                [xmllint, "--noout", "--schema", str(schema_path), str(xml_source)],
                capture_output=True,
                text=True,
            )
        else:
            with tempfile.NamedTemporaryFile("w", suffix=".xml", encoding="utf-8", delete=True) as tmp:
                tmp.write(xml_text)
                tmp.flush()
                proc = subprocess.run(
                    [xmllint, "--noout", "--schema", str(schema_path), tmp.name],
                    capture_output=True,
                    text=True,
                )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "xmllint validation failed").strip()
            raise ValueError(detail)
        return

    _validate_junit_against_xsd_stdlib(xml_text, schema_path=schema_path)


def _validate_json_schema(
    data: Mapping[str, Any],
    *,
    schema_path: Path,
    label: str,
) -> None:
    if not schema_path.is_file():
        raise FileNotFoundError(f"Pinned {label} schema not found: {schema_path}")
    resolved = schema_path.resolve()
    validator = _JSON_SCHEMA_VALIDATOR_CACHE.get(resolved)
    if validator is None:
        schema = json.loads(resolved.read_text(encoding="utf-8"))
        try:
            from jsonschema import Draft7Validator, FormatChecker  # type: ignore[import-untyped]
        except ImportError:
            import fastjsonschema

            compiled = fastjsonschema.compile(schema)
            validator = ("fastjsonschema", compiled)
        else:
            validator = ("jsonschema", Draft7Validator(schema, format_checker=FormatChecker()))
        _JSON_SCHEMA_VALIDATOR_CACHE[resolved] = validator

    kind, impl = validator
    if kind == "jsonschema":
        impl.validate(data)
    else:
        impl(data)


def _validate_result_row_schema(
    row: Mapping[str, Any],
    *,
    schema_path: Path = AUDIT_REPORT_SCHEMA_PATH,
) -> None:
    if not schema_path.is_file():
        return
    resolved = schema_path.resolve()
    validator = _RESULT_ROW_VALIDATOR_CACHE.get(resolved)
    if validator is None:
        full_schema = json.loads(resolved.read_text(encoding="utf-8"))
        row_schema = {
            "$schema": full_schema.get("$schema", "http://json-schema.org/draft-07/schema#"),
            "definitions": full_schema.get("definitions", {}),
            "$ref": "#/definitions/result_row",
        }
        try:
            from jsonschema import Draft7Validator, FormatChecker  # type: ignore[import-untyped]
        except ImportError:
            import fastjsonschema

            validator = ("fastjsonschema", fastjsonschema.compile(row_schema))
        else:
            validator = ("jsonschema", Draft7Validator(row_schema, format_checker=FormatChecker()))
        _RESULT_ROW_VALIDATOR_CACHE[resolved] = validator
    kind, impl = validator
    if kind == "jsonschema":
        impl.validate(row)
    else:
        impl(row)


def validate_audit_report_schema(
    report_data: Mapping[str, Any],
    *,
    schema_path: Path = AUDIT_REPORT_SCHEMA_PATH,
) -> None:
    """Validate an audit report JSON object against schemas/audit-report.schema.json offline."""
    _validate_json_schema(report_data, schema_path=schema_path, label="audit report")


def validate_corpus_summary_json(
    summary_data: Mapping[str, Any],
    *,
    schema_path: Path = CORPUS_SUMMARY_SCHEMA_PATH,
) -> None:
    """Validate a corpus --summary JSON object against schemas/corpus-summary.schema.json offline."""
    _validate_json_schema(summary_data, schema_path=schema_path, label="corpus summary")


def validate_corpus_data(
    corpus_data: Mapping[str, Any],
    *,
    schema_path: Path = CORPUS_SCHEMA_PATH,
) -> None:
    """Validate a recovery-chain corpus YAML/JSON object against schemas/corpus.schema.json offline."""
    _validate_json_schema(corpus_data, schema_path=schema_path, label="corpus")


def validate_sarif_json(
    sarif_data: Mapping[str, Any],
    *,
    schema_path: Path = SARIF_SCHEMA_PATH,
) -> None:
    """Validate a SARIF 2.1.0 JSON object against the pinned OASIS schema offline."""
    _validate_json_schema(sarif_data, schema_path=schema_path, label="SARIF")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--junit", type=Path, help="JUnit XML report to validate against schemas/junit-10.xsd")
    parser.add_argument("--sarif", type=Path, help="SARIF 2.1.0 report to validate against schemas/sarif-schema-2.1.0.json")
    parser.add_argument("--report", type=Path, help="audit JSON report to validate against schemas/audit-report.schema.json and row-field contracts")
    parser.add_argument("--corpus-summary", type=Path, help="corpus --summary JSON file to validate against schemas/corpus-summary.schema.json")
    parser.add_argument("--corpus", type=Path, help="chain corpus YAML/JSON file to validate against schemas/corpus.schema.json")
    args = parser.parse_args()
    if (
        args.junit is None
        and args.sarif is None
        and args.report is None
        and args.corpus_summary is None
        and args.corpus is None
    ):
        parser.error("provide --report, --junit, --sarif, --corpus-summary, and/or --corpus")
    validated = []
    if args.report is not None:
        report_obj = json.loads(args.report.read_text(encoding="utf-8"))
        validate_audit_report_schema(report_obj)
        validate_report_json(report_obj)
        validated.append(f"{args.report} (audit report JSON schema)")
    if args.corpus_summary is not None:
        validate_corpus_summary_json(json.loads(args.corpus_summary.read_text(encoding="utf-8")))
        validated.append(f"{args.corpus_summary} (corpus summary JSON schema)")
    if args.corpus is not None:
        import yaml

        corpus_obj = yaml.safe_load(args.corpus.read_text(encoding="utf-8"))
        validate_corpus_data(corpus_obj)
        validated.append(f"{args.corpus} (corpus schema)")
    if args.sarif is not None:
        validate_sarif_json(json.loads(args.sarif.read_text(encoding="utf-8")))
        validated.append(f"{args.sarif} (SARIF 2.1.0)")
    if args.junit is not None:
        validate_junit_xml(args.junit)
        validated.append(f"{args.junit} (Jenkins junit-10.xsd)")
    print("Validated " + "; ".join(validated))


if __name__ == "__main__":
    main()

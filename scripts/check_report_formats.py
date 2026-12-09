# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Validate saved reports against published schemas and documented row fields."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Mapping
from urllib.request import urlopen

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from fault_classification import _effective_boot_cycle_is_final, _effective_boot_signals  # noqa: E402

JUNIT_XSD = ("https://raw.githubusercontent.com/jenkinsci/xunit-plugin/master/"
             "src/main/resources/org/jenkinsci/plugins/xunit/types/model/xsd/junit-10.xsd")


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--junit", type=Path)
    parser.add_argument("--sarif", type=Path)
    parser.add_argument("--report", type=Path, help="audit JSON report to validate")
    args = parser.parse_args()
    if args.junit is None and args.sarif is None and args.report is None:
        parser.error("provide --report and/or --junit and --sarif")
    validated = []
    if args.report is not None:
        validate_report_json(json.loads(args.report.read_text(encoding="utf-8")))
        validated.append(f"{args.report} (audit report JSON)")
    if args.sarif is not None or args.junit is not None:
        if args.sarif is None or args.junit is None:
            parser.error("--junit and --sarif must be supplied together")
        from jsonschema import Draft7Validator, FormatChecker
        from lxml import etree
        from report_sarif import SARIF_SCHEMA

        with urlopen(SARIF_SCHEMA, timeout=30) as schema:
            Draft7Validator(json.load(schema), format_checker=FormatChecker()).validate(
                json.loads(args.sarif.read_text(encoding="utf-8")))
        with urlopen(JUNIT_XSD, timeout=30) as schema:
            etree.XMLSchema(etree.parse(schema)).assertValid(etree.parse(str(args.junit)))
        validated.append(f"{args.sarif} (SARIF 2.1.0) and {args.junit} (Jenkins junit-10.xsd)")
    print("Validated " + "; ".join(validated))


if __name__ == "__main__":
    main()

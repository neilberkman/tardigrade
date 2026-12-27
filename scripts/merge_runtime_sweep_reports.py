#!/usr/bin/env python3
"""Merge sliced runtime sweep reports into one recomputed audit payload."""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from audit_report import (
    compute_verdict,
    mram_fault_evidence_needs_normalization,
    normalize_legacy_mram_fault_evidence_row,
    summarize_expected_points,
    summarize_runtime_sweep,
)
from report_formats import add_report_options, requested, saved_run, validate_report_paths, write_formats
from profile_loader import ExpectConfig, ProfileConfig, load_profile


def _load_payload(path: Path) -> Dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"{path}: expected JSON object payload")
    if not isinstance(payload.get("runtime_sweep_results"), list):
        raise ValueError(f"{path}: missing runtime_sweep_results list")
    return payload


def _result_sort_key(row: Dict[str, Any]) -> Tuple[int, int, str]:
    if row.get("is_control", False):
        return (-1, -1, "control")
    fault_at = row.get("fault_at", row.get("fault_point"))
    try:
        order = int(fault_at)
    except (TypeError, ValueError):
        order = sys.maxsize
    return (0, order, str(row.get("fault_type") or ""))


def _result_identity(row: Dict[str, Any]) -> Tuple[Any, ...]:
    if row.get("is_control", False):
        return ("control",)
    fault_at = row.get("fault_at", row.get("fault_point"))
    fault_type = row.get("fault_type")
    if fault_at is not None:
        return ("fault", fault_type, int(fault_at))
    return ("row", json.dumps(row, sort_keys=True, separators=(",", ":")))


def _result_torn_word_mode(row: Dict[str, Any]) -> Optional[str]:
    value = row.get("mram_torn_word")
    if value is None:
        value = row.get("torn_word")
    if value is None and isinstance(row.get("signals"), dict):
        signals = row["signals"]
        value = signals.get("mram_torn_word_mode", signals.get("torn_word_mode"))
    text = str(value or "").strip().lower()
    return text or None


def _runtime_sweep_plan(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    raw_plan = payload.get("runtime_sweep_plan")
    if raw_plan is None:
        return [
            {
                "fault_at": int(row.get("fault_at", row.get("fault_point"))),
                "fault_type": str(
                    row.get("fault_requested_type") or row.get("fault_type") or "w"
                ),
                "torn_word_mode": _result_torn_word_mode(row),
            }
            for row in payload.get("runtime_sweep_results", [])
            if isinstance(row, dict) and not row.get("is_control", False)
        ]
    if not isinstance(raw_plan, list):
        raise ValueError("runtime_sweep_plan must be a list")
    plan: List[Dict[str, Any]] = []
    for entry in raw_plan:
        if not isinstance(entry, dict):
            raise ValueError("runtime_sweep_plan entries must be mappings")
        point = entry.get("fault_at", entry.get("fault_point"))
        if point is None or entry.get("fault_type") is None:
            raise ValueError(
                "runtime_sweep_plan entries require fault_at and fault_type"
            )
        mode = entry.get("torn_word_mode")
        plan.append(
            {
                "fault_at": int(point),
                "fault_type": str(entry["fault_type"]),
                "torn_word_mode": (
                    str(mode).strip().lower() if mode is not None else None
                ),
            }
        )
    return plan


def _load_profile_if_present(profile_path: Optional[str]) -> Optional[ProfileConfig]:
    if not profile_path:
        return None
    path = Path(profile_path)
    if not path.exists():
        return None
    return load_profile(path)


def _embedded_expect_config(raw: Any) -> ExpectConfig:
    values = raw if isinstance(raw, dict) else {}
    supported = {
        "should_find_issues",
        "control_outcome",
        "allow_semantic_only_issues",
        "allow_control_only_issues",
        "required_issue_reasons",
        "ignored_issue_fault_types",
        "findings_per_mode",
        "points",
        "mode",
    }
    return ExpectConfig(**{key: value for key, value in values.items() if key in supported})


def merge_runtime_sweep_payloads(
    payloads: Sequence[Dict[str, Any]],
    source_paths: Optional[Sequence[Path]] = None,
) -> Dict[str, Any]:
    if not payloads:
        raise ValueError("at least one payload is required")

    first = payloads[0]
    first_profile_path = first.get("profile_path")
    first_target_source = first.get("target_source")
    first_rc_injection_config = first.get("rc_injection_config")
    first_expect = first.get("expect")
    request_flags = {
        bool((payload.get("execution") or {}).get("require_expected_points", False))
        for payload in payloads
    }
    if len(request_flags) > 1:
        raise ValueError(
            "cannot merge reports with different require-expected-points policies"
        )
    require_expected_points = request_flags.pop() if request_flags else False
    not_requested_sets = [
        set(
            (payload.get("execution") or {}).get(
                "not_requested_expected_points", ()
            )
            or ()
        )
        for payload in payloads
    ]
    not_requested_expected_points = sorted(
        set.intersection(*not_requested_sets) if not_requested_sets else set()
    )
    for payload in payloads[1:]:
        if payload.get("profile") != first.get("profile"):
            raise ValueError("cannot merge reports from different profiles")
        if payload.get("profile_path") != first_profile_path:
            raise ValueError("cannot merge reports with different profile paths")
        if payload.get("target_source") != first_target_source:
            raise ValueError("cannot merge reports with different target sources")
        if payload.get("rc_injection_config") != first_rc_injection_config:
            raise ValueError("cannot merge reports with different RC injection policies")
        if payload.get("expect") != first_expect:
            raise ValueError("cannot merge reports with different expectations")

    profile = _load_profile_if_present(first_profile_path)
    merged_results: List[Dict[str, Any]] = []
    seen: set[Tuple[Any, ...]] = set()
    control_row: Optional[Dict[str, Any]] = None

    for payload in payloads:
        for row in payload.get("runtime_sweep_results", []):
            if not isinstance(row, dict):
                raise ValueError("runtime_sweep_results rows must be mappings")
            identity = _result_identity(row)
            if identity in seen:
                continue
            seen.add(identity)
            if mram_fault_evidence_needs_normalization(row):
                row = copy.deepcopy(row)
                normalize_legacy_mram_fault_evidence_row(row)
            if row.get("is_control", False):
                if control_row is None:
                    control_row = row
                continue
            merged_results.append(row)

    merged_plan_by_identity: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    for payload in payloads:
        for entry in _runtime_sweep_plan(payload):
            identity = _result_identity(entry)
            previous = merged_plan_by_identity.get(identity)
            if previous is not None and previous != entry:
                raise ValueError(
                    "conflicting runtime_sweep_plan entries for {}".format(identity)
                )
            merged_plan_by_identity[identity] = entry
    merged_plan = sorted(merged_plan_by_identity.values(), key=_result_sort_key)

    merged_results.sort(key=_result_sort_key)
    ordered_results = ([control_row] if control_row is not None else []) + merged_results

    calibrated_writes = max(int(payload.get("calibrated_writes") or 0) for payload in payloads)
    calibrated_erases = max(int(payload.get("calibrated_erases") or 0) for payload in payloads)
    source_point_counts = (
        (first.get("summary") or {}).get("runtime_sweep") or {}
    ).get("point_counts") or {}
    source_calibration = source_point_counts.get("calibration") or {}
    source_first_cut_states = (
        first.get("first_cut_states")
        or source_point_counts.get("first_cut_states")
    )
    calibration_cov: Dict[str, Any] = {
        operation: dict(source_calibration.get(operation) or {})
        for operation in ("program", "erase")
    }
    if isinstance(source_first_cut_states, dict):
        calibration_cov["first_cut_states"] = dict(source_first_cut_states)
    summary = summarize_runtime_sweep(
        ordered_results,
        total_writes=calibrated_writes,
        profile=profile,
        expected_fault_points=len(merged_plan),
        planned_fault_types=[
            str(entry["fault_type"])
            for entry in merged_plan
        ],
        planned_torn_word_modes=[
            entry.get("torn_word_mode") for entry in merged_plan
        ],
        calibration_point_coverage=calibration_cov,
        expected_outcome_override=(
            first_expect.get("control_outcome")
            if isinstance(first_expect, dict)
            else None
        ),
        rc_injection_config_override=(
            first_rc_injection_config
            if isinstance(first_rc_injection_config, dict)
            else None
        ),
        not_requested_expected_points=not_requested_expected_points,
        require_expected_points=require_expected_points,
    )
    expect_config = profile.expect if profile is not None else _embedded_expect_config(
        first_expect
    )
    if profile is None and expect_config.points:
        expected_summary = summarize_expected_points(
            ordered_results,
            expect_config.points,
            not_requested=not_requested_expected_points,
            require_not_requested=require_expected_points,
        )
        summary["expected_points"] = expected_summary
        if expected_summary["failures"]:
            summary["expected_points_error"] = "; ".join(
                expected_summary["failures"]
            )
    merged_verdict = (
        compute_verdict(summary, expect_config)
        if expect_config.points
        else first.get("verdict")
    )

    from report_enums import REPORT_SCHEMA_VERSION

    if isinstance(summary.get("point_counts"), dict):
        summary["point_counts"]["sources"] = ["runtime_sweep"]
    merged_payload: Dict[str, Any] = {
        "engine": first.get("engine"),
        "profile": first.get("profile"),
        "profile_path": first_profile_path,
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "schema_version": first.get("schema_version"),
        "calibrated_writes": calibrated_writes,
        "calibrated_erases": calibrated_erases,
        "setup_writes": max(int(payload.get("setup_writes") or 0) for payload in payloads),
        "fault_points_tested": len(merged_plan),
        "fault_points_tested_scope": (
            "requested main-runtime plan entries merged across slices; excludes "
            "the clean control and follow-on campaigns"
        ),
        "quick": any(bool(payload.get("quick")) for payload in payloads),
        "heuristic": first.get("heuristic"),
        "heuristic_config": first.get("heuristic_config"),
        "multi_fault": first.get("multi_fault"),
        "verdict": merged_verdict,
        "summary": {"runtime_sweep": summary},
        "expect": first_expect,
        "security_policy": first.get("security_policy"),
        **(
            {"rc_injection_config": first_rc_injection_config}
            if first_rc_injection_config is not None
            else {}
        ),
        "runtime_sweep_plan": merged_plan,
        "runtime_sweep_results": ordered_results,
        "execution": {
            "run_utc": dt.datetime.now(dt.timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
            "merged_reports": [str(path) for path in source_paths or []],
            "slice_count": len(payloads),
            "not_requested_expected_points": not_requested_expected_points,
            "require_expected_points": require_expected_points,
        },
        "git": first.get("git"),
    }
    if first_target_source is not None:
        merged_payload["target_source"] = first_target_source
    if isinstance(source_first_cut_states, dict):
        merged_payload["first_cut_states"] = dict(source_first_cut_states)
    for key in ("contracts", "calibration", "clean_trace"):
        if key in first:
            merged_payload[key] = first.get(key)
    from script_notices import merge_notices
    notices = merge_notices(*(payload.get("notices") for payload in payloads))
    if notices["entries"] or notices["omitted_calls"]:
        merged_payload["notices"] = notices
    from clause_evidence import clause_evidence
    merged_payload["clause_evidence"] = clause_evidence(merged_payload)
    return merged_payload


def merge_runtime_sweep_files(paths: Iterable[Path]) -> Dict[str, Any]:
    source_paths = [Path(path) for path in paths]
    payloads = [_load_payload(path) for path in source_paths]
    return merge_runtime_sweep_payloads(payloads, source_paths=source_paths)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Merge sliced runtime sweep reports into one recomputed report.",
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        type=Path,
        help="Input report JSON files to merge",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Write merged payload to this path instead of stdout",
    )
    add_report_options(parser)
    args = parser.parse_args()
    validate_report_paths(parser, args, args.inputs)

    payload = merge_runtime_sweep_files(args.inputs)
    if requested(args):
        run = saved_run(payload, args.output or args.inputs[0], Path.cwd())
        if args.sarif and run.profile_path is None:
            parser.error("--sarif requires source reports with profile_path")
        write_formats(args, [run], Path.cwd())
    rendered = json.dumps(payload, indent=2, sort_keys=True)
    if args.output is None:
        print(rendered)
        return
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")


if __name__ == "__main__":
    main()

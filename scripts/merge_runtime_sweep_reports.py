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
    summarize_runtime_sweep,
)
from chain_keys import canonical
from fault_types import operation_kind_for_fault_type
from first_cut_states import format_first_cut_states_for_report, summarize_first_cut_states
from merge_observations import live_replay_match, observation_conflict
from point_counts import _configured_torn_word_modes, _result_torn_word_mode
from profile_loader import ExpectConfig, ProfileConfig, ProfileError, _parse_expect, load_profile
from report_formats import add_report_options, requested, saved_run, validate_report_paths, write_formats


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


def _merge_expectations(
    saved: Any, sweeps: Sequence[Dict[str, Any]], profile: Optional[ProfileConfig]
) -> Tuple[ExpectConfig, Optional[List[str]]]:
    if saved is not None and not isinstance(saved, dict):
        raise ValueError("cannot merge reports without an expect mapping")
    # The report schema allows empty point collections. In a profile the
    # default is expressed by omitting the key.
    values = {key: value for key, value in (saved or {}).items() if value is not None}
    if values.get("points") in ({}, []):
        del values["points"]
    expect = _parse_expect(values)
    if profile is not None:
        for key in saved or ():
            if getattr(expect, key, None) != getattr(profile.expect, key, None):
                raise ValueError(f"cannot merge reports with a different profile expect.{key}")
        expect = profile.expect

    modes = _configured_torn_word_modes(profile)
    fault_sweep = getattr(profile, "fault_sweep", None)
    for sweep in sweeps:
        if not expect.points and (sweep.get("expected_points") or sweep.get("expected_points_error")):
            raise ValueError("cannot merge without the source audit's expect.points")
        if sweep.get("per_mode_findings_error") and not expect.findings_per_mode:
            raise ValueError("cannot merge without the source audit's expect.findings_per_mode")
        for field, option in (
            ("per_mode_coverage_error", "require_judged_points_per_mode"),
            ("zero_point_fault_kind_error", "require_planned_points_per_kind"),
            ("zero_evaluated_fault_kind_error", "require_evaluated_points_per_kind"),
        ):
            if sweep.get(field) and not getattr(fault_sweep, option, False):
                raise ValueError(f"cannot merge without a profile with fault_sweep.{option}")
        if expect.findings_per_mode:
            # A configured mode can be absent from every slice's plan and rows.
            saved_modes = (sweep.get("point_counts") or {}).get("configured_modes")
            if saved_modes is None:
                continue
            if (
                not isinstance(saved_modes, list)
                or not saved_modes
                or not all(isinstance(mode, str) and mode for mode in saved_modes)
                or len(set(saved_modes)) != len(saved_modes)
                or (modes and modes != saved_modes)
            ):
                raise ValueError("expect.findings_per_mode requires consistent configured_modes")
            modes = saved_modes
    if expect.findings_per_mode and not modes:
        raise ValueError(
            "cannot merge expect.findings_per_mode without the profile or "
            "summary.runtime_sweep.point_counts.configured_modes"
        )
    return expect, modes or None


def _copy_order(row: Dict[str, Any]) -> Tuple[bool, str]:
    """Prefer a live replay check, then retain one whole row in canonical order."""
    return live_replay_match(row) is None, canonical(row)


def _conflicting_field(left: Any, right: Any, path: str = "") -> Optional[str]:
    """Return the first differing evidence path in a reproducible order."""
    if isinstance(left, dict) and isinstance(right, dict):
        for key in sorted(left.keys() | right.keys()):
            field = f"{path}.{key}" if path else key
            if key not in left or key not in right:
                return field
            conflict = _conflicting_field(left[key], right[key], field)
            if conflict:
                return conflict
    elif isinstance(left, list) and isinstance(right, list):
        if len(left) != len(right):
            return path
        for index, (a, b) in enumerate(zip(left, right)):
            conflict = _conflicting_field(a, b, f"{path}[{index}]")
            if conflict:
                return conflict
    elif type(left) is not type(right) or left != right:
        return path
    return None


def _merged_first_cut_states(payloads, sweeps):
    """Regroup complete slice tables in trace order, including shared states."""
    tables = [
        payload.get("first_cut_states") or (sweep.get("point_counts") or {}).get("first_cut_states")
        for payload, sweep in zip(payloads, sweeps)
    ]
    first = tables[0]
    if all(table == first for table in tables):
        return first
    # A compact table can omit the very cuts needed to identify duplicates.
    # Leave this optional coverage unavailable instead of reporting one slice.
    if any(
        not table or table.get("tables_omitted") or table.get("cap") is not None
        or "representatives" not in table or "phases" not in table
        for table in tables
    ):
        return None
    context = {key: first.get(key) for key in (
        "initial_state_identity", "final_state_identity", "backend_kind",
        "torn_word_mode", "torn_word_choices", "torn_word_seed", "cap",
    )}
    layouts = {
        tuple((p["phase_index"], p["region"], p["start_sequence"], p["end_sequence"])
              for p in table["phases"])
        for table in tables
    }
    if len(layouts) != 1 or any(
        table.get(k) != v for table in tables for k, v in context.items()
    ):
        return None
    candidates = {}
    for table in tables:
        for rep in table["representatives"]:
            for cut in rep["represented_cuts"]:
                key = (cut["fault_type"], cut["operation_index"])
                record = {
                    "cut": cut, "state_identity": rep["state_identity"],
                    "uncorrectable_words": rep["uncorrectable_words"],
                }
                field = _conflicting_field(candidates.setdefault(key, record), record)
                if field:
                    raise ValueError(f"conflicting first_cut_states for {key} at {field}")
    ordered = [
        (r["cut"], r["state_identity"], r["uncorrectable_words"])
        for r in sorted(candidates.values(), key=lambda r: r["cut"]["sequence"])
    ]
    states = summarize_first_cut_states(ordered, copy.deepcopy(first["phases"]), context)
    return format_first_cut_states_for_report(
        states, sampled=any(t.get("sampled") for t in tables), include_full_tables=True,
    )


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
    sweeps = [(p.get("summary") or {}).get("runtime_sweep") or {} for p in payloads]
    expect_config, configured_modes = _merge_expectations(first_expect, sweeps, profile)
    for key in ("calibration_coverage", "configured_fault_types"):
        if any(sweep.get(key) != sweeps[0].get(key) for sweep in sweeps[1:]):
            raise ValueError(f"cannot merge reports with different {key}")
    # Only an explicit --no-control on every slice waives the clean control.
    no_control = all(
        (sweep.get("campaign_integrity") or {}).get("expected_control_points") == 0
        for sweep in sweeps
    )
    seen: Dict[Tuple[Any, ...], Dict[str, Any]] = {}

    for payload in payloads:
        for row in payload.get("runtime_sweep_results", []):
            if not isinstance(row, dict):
                raise ValueError("runtime_sweep_results rows must be mappings")
            identity = _result_identity(row)
            if mram_fault_evidence_needs_normalization(row):
                row = copy.deepcopy(row)
                normalize_legacy_mram_fault_evidence_row(row)
            if identity in seen:
                previous = seen[identity]
                field = observation_conflict(
                    previous, row, expect_config.control_outcome, points=expect_config.points,
                )
                if field:
                    raise ValueError(
                        f"conflicting runtime_sweep_results for {identity} at {field}"
                    )
                row = min(previous, row, key=_copy_order)
            seen[identity] = row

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

    ordered_results = sorted(seen.values(), key=_result_sort_key)

    calibrated_writes = max(int(payload.get("calibrated_writes") or 0) for payload in payloads)
    calibrated_erases = max(int(payload.get("calibrated_erases") or 0) for payload in payloads)
    source_first_cut_states = _merged_first_cut_states(payloads, sweeps)
    calibration_cov = {}
    for operation in ("program", "erase"):
        sources = [
            ((s.get("point_counts") or {}).get("calibration") or {}).get(operation) or {}
            for s in sweeps
        ]
        planned = {
            entry["fault_at"] for entry in merged_plan
            if operation_kind_for_fault_type(entry["fault_type"]) == operation
        }
        # Sampled plans may stand for a wider calibrated range than the
        # recorded cuts. Overlaps count once even with multiple fault types.
        calibration_cov[operation] = {
            "calibrated": max(int(c.get("calibrated") or 0) for c in sources),
            "planned_range": max(len(planned), max(int(c.get("planned_range") or 0) for c in sources)),
            "representation": sorted({r for c in sources for r in c.get("representation") or []}),
        }
    if isinstance(source_first_cut_states, dict):
        calibration_cov["first_cut_states"] = dict(source_first_cut_states)
    summary = summarize_runtime_sweep(
        ordered_results,
        total_writes=calibrated_writes,
        profile=profile,
        expected_fault_points=len(merged_plan),
        expected_control_points=0 if no_control else 1,
        calibration_coverage=sweeps[0].get("calibration_coverage"),
        planned_fault_types=[
            str(entry["fault_type"])
            for entry in merged_plan
        ],
        planned_torn_word_modes=[
            entry.get("torn_word_mode") for entry in merged_plan
        ],
        calibration_point_coverage=calibration_cov,
        expect=expect_config,
        configured_torn_word_modes=configured_modes,
        rc_injection_config_override=(
            first_rc_injection_config
            if isinstance(first_rc_injection_config, dict)
            else None
        ),
        not_requested_expected_points=not_requested_expected_points,
        require_expected_points=require_expected_points,
    )
    if "configured_fault_types" in sweeps[0]:
        summary["configured_fault_types"] = sweeps[0]["configured_fault_types"]
    merged_verdict = compute_verdict(summary, expect_config)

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

    try:
        payload = merge_runtime_sweep_files(args.inputs)
    except (ValueError, ProfileError) as exc:
        parser.error(str(exc))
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

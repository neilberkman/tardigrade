#!/usr/bin/env python3
# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Record campaign resources and enforce explicit performance budgets.

The recorder wraps an arbitrary command without changing its arguments or
point plan. It samples the process tree and, when supplied, reads the fresh
audit report after the command exits. Time-bound campaigns can still be
slightly perturbed by that host-side observation. The analyzer can also
summarize an existing report without running a command.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
import platform
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterable, Mapping, Sequence

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from boot_time_breakdown import (
    BOOT_TIME_COMPONENT_KEYS,
    summarize_boot_time_breakdowns,
)
from memory_telemetry import tree_rss_bytes as _shared_tree_rss_bytes

try:
    import psutil
except ImportError:  # analyze and check remain usable without the recorder dependency
    psutil = None

try:
    import resource
except ImportError:  # pragma: no cover - unavailable on Windows
    resource = None


SCHEMA_VERSION = 1


class PerformanceError(ValueError):
    pass


def _finite_number(value: Any, context: str, *, nonnegative: bool = True) -> float:
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or not math.isfinite(float(value))
        or (nonnegative and float(value) < 0)
    ):
        qualifier = "a non-negative finite number" if nonnegative else "a finite number"
        raise PerformanceError("{} must be {}".format(context, qualifier))
    return float(value)


def _load_object(path: Path, context: str) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PerformanceError("cannot read {} {}: {}".format(context, path, exc)) from exc
    except ValueError as exc:
        raise PerformanceError("{} {} is not valid JSON: {}".format(context, path, exc)) from exc
    if not isinstance(value, dict):
        raise PerformanceError("{} {} must contain a JSON object".format(context, path))
    return value


def _runtime_summary(report: Mapping[str, Any]) -> Mapping[str, Any]:
    summary = report.get("summary")
    if not isinstance(summary, dict):
        return {}
    runtime = summary.get("runtime_sweep")
    return runtime if isinstance(runtime, dict) else {}


def _optional_count(
    container: Mapping[str, Any], name: str, context: str
) -> int | None:
    if name not in container:
        return None
    value = container.get(name)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise PerformanceError(
            "{}.{} must be a non-negative integer".format(context, name)
        )
    return value


def _point_count_totals(runtime: Mapping[str, Any]) -> Dict[str, int | None]:
    point_counts = runtime.get("point_counts")
    if not isinstance(point_counts, dict):
        return {
            key: None for key in ("requested", "run", "evaluated", "reused", "missing")
        }
    totals = point_counts.get("totals")
    if not isinstance(totals, dict):
        return {
            key: None for key in ("requested", "run", "evaluated", "reused", "missing")
        }
    return {
        key: _optional_count(totals, key, "point_counts.totals")
        for key in ("requested", "run", "evaluated", "reused", "missing")
    }


_FIRST_CUT_COUNT_KEYS = (
    "candidate_cuts",
    "distinct_states",
    "planned_states",
    "tested_states",
    "duplicate_cuts",
    "capped_states",
)


def _first_cut_counts(runtime: Mapping[str, Any]) -> Dict[str, Any]:
    point_counts = runtime.get("point_counts")
    first = point_counts.get("first_cut_states") if isinstance(point_counts, dict) else None
    if not isinstance(first, dict):
        return {
            "available": None,
            "strategy": None,
            "cap": None,
            **{key: None for key in _FIRST_CUT_COUNT_KEYS},
            "program": {key: None for key in _FIRST_CUT_COUNT_KEYS},
            "erase": {key: None for key in _FIRST_CUT_COUNT_KEYS},
        }
    available = first.get("available")
    if available is not None and not isinstance(available, bool):
        raise PerformanceError("point_counts.first_cut_states.available must be boolean")
    cap = first.get("cap")
    if cap is not None and (
        not isinstance(cap, int) or isinstance(cap, bool) or cap < 0
    ):
        raise PerformanceError("point_counts.first_cut_states.cap must be non-negative or null")

    result: Dict[str, Any] = {
        "available": available,
        "strategy": first.get("strategy"),
        "cap": cap,
    }
    for key in _FIRST_CUT_COUNT_KEYS:
        result[key] = _optional_count(first, key, "point_counts.first_cut_states")
    for operation in ("program", "erase"):
        values = first.get(operation)
        if not isinstance(values, dict):
            result[operation] = {key: None for key in _FIRST_CUT_COUNT_KEYS}
            continue
        result[operation] = {
            key: _optional_count(
                values,
                key,
                "point_counts.first_cut_states.{}".format(operation),
            )
            for key in _FIRST_CUT_COUNT_KEYS
        }
    return result


def _state_search_metrics(search: Mapping[str, Any]) -> Dict[str, Any]:
    complete = search.get("complete")
    if complete is not None and not isinstance(complete, bool):
        raise PerformanceError("recovery_state_search.complete must be boolean")
    stopped_reason = search.get("stopped_reason")
    if stopped_reason is not None and not isinstance(stopped_reason, str):
        raise PerformanceError("recovery_state_search.stopped_reason must be a string")
    metrics = {
        "complete": complete,
        "stopped_reason": stopped_reason,
        **{
            key: _optional_count(search, key, "recovery_state_search")
            for key in (
                "states_computed",
                "states_reused",
                "first_cuts_selected",
                "recovery_operations_considered",
            )
        },
    }
    for optional_key in ("states_reused_exact", "states_reused_by_read_set"):
        if optional_key in search:
            metrics[optional_key] = _optional_count(
                search, optional_key, "recovery_state_search"
            )
    read_set_report = search.get("read_set_reuse")
    if isinstance(read_set_report, Mapping):
        metrics["read_set_reuse"] = dict(read_set_report)
    snapshot_report = search.get("snapshot_start")
    if isinstance(snapshot_report, Mapping):
        metrics["snapshot_start"] = dict(snapshot_report)
    if "workers" in search:
        metrics["workers"] = _optional_count(search, "workers", "recovery_state_search")
    worker_util = search.get("worker_utilization")
    if isinstance(worker_util, Mapping):
        metrics["worker_utilization"] = dict(worker_util)
    return metrics


def _calibration_counts(report: Mapping[str, Any]) -> Dict[str, int | None]:
    calibration = report.get("calibration")
    calibration = calibration if isinstance(calibration, dict) else {}
    result: Dict[str, int | None] = {}
    for name, report_name in (("writes", "calibrated_writes"), ("erases", "calibrated_erases")):
        if name in calibration:
            result[name] = _optional_count(calibration, name, "calibration")
            continue
        value = report.get(report_name)
        if value is None:
            result[name] = None
        elif not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise PerformanceError("{} must be a non-negative integer".format(report_name))
        else:
            result[name] = value
    return result


def _state_search_summary(report: Mapping[str, Any]) -> Mapping[str, Any]:
    runtime = _runtime_summary(report)
    search = runtime.get("recovery_state_search")
    if isinstance(search, dict):
        return search
    rows = report.get("runtime_sweep_results")
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict):
                continue
            candidate = row.get("recovery_state_search_summary")
            if isinstance(candidate, dict):
                return candidate
    return {}


def _is_infrastructure(row: Mapping[str, Any]) -> bool:
    error_kind = str(row.get("error_kind") or "")
    return bool(
        row.get("infrastructure_error")
        or row.get("status") == "infrastructure_error"
        or (error_kind and not error_kind.endswith("timeout"))
    )


def _is_timeout(row: Mapping[str, Any]) -> bool:
    return bool(
        row.get("status") == "timeout"
        or row.get("boot_outcome") == "timeout"
        or row.get("timed_out") is True
        or row.get("point_budget_exceeded") is True
        or str(row.get("error_kind") or "").endswith("timeout")
    )


def _is_skipped(row: Mapping[str, Any]) -> bool:
    return bool(row.get("skip_reason") or row.get("boot_outcome") == "skipped")


def _is_reused_state_row(row: Mapping[str, Any]) -> bool:
    if row.get("reused") is True:
        return True
    rs = row.get("recovery_state_search")
    return isinstance(rs, Mapping) and rs.get("reused") is True


def _row_booted_states(row: Mapping[str, Any]) -> int:
    if _is_skipped(row) or _is_infrastructure(row) or _is_reused_state_row(row):
        return 0
    return 1


def _row_boot_cycles(row: Mapping[str, Any]) -> int:
    if _is_skipped(row) or _is_infrastructure(row) or _is_reused_state_row(row):
        return 0
    cycles = row.get("boot_cycles")
    if isinstance(cycles, list) and len(cycles) > 0:
        return len(cycles)
    return 1


def _row_outcome_boots(row: Mapping[str, Any]) -> int:
    return _row_boot_cycles(row)


def _calibration_breakdown(report: Mapping[str, Any]) -> Mapping[str, Any] | None:
    calibration = report.get("calibration")
    if not isinstance(calibration, dict):
        return None
    if calibration.get("performed") is False:
        return None
    breakdown = calibration.get("wall_time_breakdown")
    return breakdown if isinstance(breakdown, dict) else None


def _calibration_boot_time_breakdown(report: Mapping[str, Any]) -> Mapping[str, Any] | None:
    calibration = report.get("calibration")
    if not isinstance(calibration, dict):
        return None
    if calibration.get("performed") is False:
        return None
    breakdown = calibration.get("boot_time_breakdown")
    return breakdown if isinstance(breakdown, dict) else None


def _validate_boot_time_breakdown_entry(breakdown: Mapping[str, Any], context: str) -> None:
    if "measured_boot_wall_s" not in breakdown:
        raise PerformanceError(
            "{}.measured_boot_wall_s must be present".format(context)
        )
    _finite_number(
        breakdown.get("measured_boot_wall_s"),
        "{}.measured_boot_wall_s".format(context),
    )
    components = breakdown.get("components")
    if not isinstance(components, dict):
        raise PerformanceError("{}.components must be an object".format(context))
    for key in BOOT_TIME_COMPONENT_KEYS:
        if key in components:
            _finite_number(components.get(key), "{}.components.{}".format(context, key))
    for field in (
        "executed_instructions",
        "emulated_s",
        "emulation_host_s",
        "instructions_per_host_s",
        "host_to_emulated_ratio",
    ):
        if field in breakdown and breakdown.get(field) is not None:
            _finite_number(breakdown.get(field), "{}.{}".format(context, field))
    followup = breakdown.get("followup_boots")
    if followup is not None:
        if not isinstance(followup, list):
            raise PerformanceError("{}.followup_boots must be an array".format(context))
        for idx, cycle in enumerate(followup):
            if not isinstance(cycle, dict):
                raise PerformanceError(
                    "{}.followup_boots[{}] must be an object".format(context, idx)
                )
            for field in ("boot_wall_s", "measured_wall_s"):
                if field in cycle and cycle.get(field) is not None:
                    _finite_number(
                        cycle.get(field),
                        "{}.followup_boots[{}].{}".format(context, idx, field),
                    )


def _row_breakdowns(row: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    signals = row.get("signals")
    row_breakdowns = []
    if isinstance(signals, dict):
        for key, value in signals.items():
            if key.endswith("_wall_time_breakdown") and isinstance(value, dict):
                row_breakdowns.append(value)
                yield value
    cycles = row.get("boot_cycles")
    if not isinstance(cycles, list):
        return
    # Cycle zero normally repeats the first boot's top-level phase breakdown.
    # Start at cycle one when that top-level evidence exists so aggregate time
    # is not counted twice, while still retaining follow-up boot telemetry.
    cycle_start = 1 if row_breakdowns else 0
    for cycle in cycles[cycle_start:]:
        if not isinstance(cycle, dict):
            continue
        cycle_signals = cycle.get("signals")
        if not isinstance(cycle_signals, dict):
            continue
        for key, value in cycle_signals.items():
            if key.endswith("_wall_time_breakdown") and isinstance(value, dict):
                yield value


def _optional_nonneg_float(value: Any) -> float | None:
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or not math.isfinite(float(value))
        or float(value) < 0.0
    ):
        return None
    return float(value)


def _campaign_wall_time_breakdown(
    report: Mapping[str, Any],
    rows: Sequence[Mapping[str, Any]],
    boot_time_summary: Mapping[str, Any],
    cal_boot_bd: Mapping[str, Any] | None,
    calibration_breakdown: Mapping[str, Any] | None,
    runtime: Mapping[str, Any],
    search: Mapping[str, Any],
) -> Dict[str, Any]:
    calibration = report.get("calibration")
    calibration_s = 0.0
    cal_emu_start_s = 0.0
    if isinstance(calibration, dict) and calibration.get("performed") is True:
        cal_elapsed = _optional_nonneg_float(calibration.get("elapsed_s"))
        cal_bd_measured = (
            _optional_nonneg_float(cal_boot_bd.get("measured_boot_wall_s"))
            if isinstance(cal_boot_bd, Mapping)
            else None
        )
        if cal_bd_measured is not None and cal_elapsed is not None:
            calibration_s = max(cal_bd_measured, cal_elapsed)
        elif cal_bd_measured is not None:
            calibration_s = cal_bd_measured
        elif cal_elapsed is not None:
            calibration_s = cal_elapsed
        elif isinstance(calibration_breakdown, Mapping):
            calibration_s = (
                (_optional_nonneg_float(calibration_breakdown.get("run_for_s")) or 0.0)
                + (_optional_nonneg_float(calibration_breakdown.get("outside_run_for_s")) or 0.0)
            )
        if isinstance(cal_boot_bd, Mapping):
            cal_details = cal_boot_bd.get("details")
            if isinstance(cal_details, Mapping):
                cal_emu_start_s = _optional_nonneg_float(cal_details.get("emulator_start_s")) or 0.0

    control_s = 0.0
    corpus_replay_s = 0.0
    exploration_s = 0.0
    saw_corpus_row_bd = False
    for row in rows:
        bd = row.get("boot_time_breakdown")
        if not isinstance(bd, Mapping):
            continue
        measured = _optional_nonneg_float(bd.get("measured_boot_wall_s")) or 0.0
        if row.get("is_control") is True:
            control_s += measured
        elif row.get("corpus_replay_step") is True:
            corpus_replay_s += measured
            saw_corpus_row_bd = True
        else:
            exploration_s += measured
    if not saw_corpus_row_bd:
        corpus_info = search.get("corpus")
        if isinstance(corpus_info, Mapping):
            corpus_replay_s = _optional_nonneg_float(corpus_info.get("replay_elapsed_s")) or 0.0

    determinism_preflight_s = (
        _optional_nonneg_float(search.get("determinism_preflight_wall_s")) or 0.0
    )
    live_cross_checks_s = _optional_nonneg_float(search.get("cross_check_wall_s")) or 0.0
    checkpoint_saves = search.get("checkpoint_saves")
    checkpoint_writes_s = (
        (_optional_nonneg_float(checkpoint_saves.get("write_s")) or 0.0)
        if isinstance(checkpoint_saves, Mapping)
        else 0.0
    )
    snapshot_start = search.get("snapshot_start")
    snapshot_capture_s = (
        (_optional_nonneg_float(snapshot_start.get("capture_wall_s")) or 0.0)
        if isinstance(snapshot_start, Mapping)
        else 0.0
    )
    snapshot_verification_s = (
        (_optional_nonneg_float(snapshot_start.get("verification_wall_s")) or 0.0)
        if isinstance(snapshot_start, Mapping)
        else 0.0
    )

    row_startup = boot_time_summary.get("session_startup")
    row_emu_start_s = (
        (_optional_nonneg_float(row_startup.get("total_s")) or 0.0)
        if isinstance(row_startup, Mapping)
        else 0.0
    )
    session_startup_s = round(cal_emu_start_s + row_emu_start_s, 6)

    execution = (
        report.get("execution")
        if isinstance(report.get("execution"), Mapping)
        else {}
    )
    worker_sizing = (
        execution.get("worker_sizing")
        if isinstance(execution.get("worker_sizing"), Mapping)
        else {}
    )
    worker_candidates = [1]
    for raw_w in (
        search.get("workers"),
        execution.get("workers"),
        worker_sizing.get("effective_workers"),
    ):
        if isinstance(raw_w, int) and not isinstance(raw_w, bool) and raw_w >= 1:
            worker_candidates.append(int(raw_w))
    workers = max(worker_candidates)
    shards_raw = search.get("shard_count")
    shards = (
        int(shards_raw)
        if isinstance(shards_raw, int) and not isinstance(shards_raw, bool) and shards_raw >= 1
        else 1
    )
    if isinstance(report.get("state_search_shards"), list) and len(report["state_search_shards"]) > 1:
        shards = max(shards, len(report["state_search_shards"]))
    parallel_workers = max(workers, shards)

    accounted_s = round(
        calibration_s
        + control_s
        + determinism_preflight_s
        + corpus_replay_s
        + exploration_s
        + live_cross_checks_s
        + checkpoint_writes_s
        + snapshot_capture_s
        + snapshot_verification_s,
        6,
    )

    sweep_wall_s = _optional_nonneg_float(runtime.get("wall_time_s"))
    search_elapsed_s = _optional_nonneg_float(search.get("elapsed_s"))
    if sweep_wall_s is not None:
        observed_wall_s: float | None = round(calibration_s + sweep_wall_s, 6)
        observed_wall_source: str | None = "calibration_plus_runtime_sweep"
    elif search_elapsed_s is not None:
        observed_wall_s = round(calibration_s + control_s + search_elapsed_s, 6)
        observed_wall_source = "calibration_plus_state_search"
    else:
        observed_wall_s = None
        observed_wall_source = None

    if observed_wall_s is not None:
        residual_s: float | None = round(observed_wall_s - accounted_s, 6)
        report_and_other_s: float | None = (
            round(max(0.0, observed_wall_s - accounted_s), 6)
            if parallel_workers <= 1
            else None
        )
    else:
        residual_s = None
        report_and_other_s = None

    phases_s: Dict[str, float | None] = {
        "calibration_s": round(calibration_s, 6),
        "control_s": round(control_s, 6),
        "determinism_preflight_s": round(determinism_preflight_s, 6),
        "corpus_replay_s": round(corpus_replay_s, 6),
        "exploration_s": round(exploration_s, 6),
        "live_cross_checks_s": round(live_cross_checks_s, 6),
        "checkpoint_writes_s": round(checkpoint_writes_s, 6),
        "snapshot_capture_s": round(snapshot_capture_s, 6),
        "snapshot_verification_s": round(snapshot_verification_s, 6),
        "report_and_other_s": report_and_other_s,
    }

    if observed_wall_s is not None and observed_wall_s > 0.0 and parallel_workers <= 1:
        denom = observed_wall_s
    elif accounted_s > 0.0:
        denom = accounted_s
    else:
        denom = 0.0

    shares: Dict[str, float | None] = {}
    for phase_key, value in phases_s.items():
        share_key = phase_key[:-2] if phase_key.endswith("_s") else phase_key
        if value is None:
            shares[share_key] = None
        elif denom > 0.0:
            shares[share_key] = round(value / denom, 6)
        else:
            shares[share_key] = 0.0

    return {
        "schema_version": SCHEMA_VERSION,
        "observed_wall_s": observed_wall_s,
        "observed_wall_source": observed_wall_source,
        "parallel_workers": parallel_workers,
        "phases_s": phases_s,
        "session_startup_s": session_startup_s,
        "accounted_s": accounted_s,
        "residual_s": residual_s,
        "shares": shares,
    }


def analyze_audit_report(report: Mapping[str, Any]) -> Dict[str, Any]:
    rows_value = report.get("runtime_sweep_results")
    if not isinstance(rows_value, list):
        raise PerformanceError("audit report runtime_sweep_results must be an array")
    if any(not isinstance(row, dict) for row in rows_value):
        raise PerformanceError(
            "audit report runtime_sweep_results entries must be objects"
        )
    rows = list(rows_value)
    controls = [row for row in rows if row.get("is_control") is True]
    faults = [row for row in rows if row.get("is_control") is not True]

    runtime = _runtime_summary(report)
    search = _state_search_summary(report)
    states_booted = search.get("states_booted")
    if not isinstance(states_booted, int) or isinstance(states_booted, bool) or states_booted < 0:
        states_booted = None

    corpus = search.get("corpus") if isinstance(search.get("corpus"), Mapping) else None
    corpus_replay_boots: int | None = None
    replay_counted_in_states_booted: bool | None = None
    if isinstance(corpus, Mapping):
        raw_replay = corpus.get("replay_boots")
        if isinstance(raw_replay, int) and not isinstance(raw_replay, bool) and raw_replay >= 0:
            corpus_replay_boots = raw_replay
        raw_counted = corpus.get("replay_boots_counted_in_states_booted")
        if isinstance(raw_counted, bool):
            replay_counted_in_states_booted = raw_counted

    state_rows = [row for row in rows if row.get("fault_type") == "rs"]
    other_rows = [row for row in rows if row.get("fault_type") != "rs"]
    other_booted_states = sum(_row_booted_states(row) for row in other_rows)
    other_boot_cycles = sum(_row_boot_cycles(row) for row in other_rows)
    row_state_booted_states = sum(_row_booted_states(row) for row in state_rows)
    row_state_boot_cycles = sum(_row_boot_cycles(row) for row in state_rows)
    row_corpus_replay_states = sum(
        _row_booted_states(row)
        for row in state_rows
        if row.get("corpus_replay_step") is True
    )
    if corpus_replay_boots is None and row_corpus_replay_states > 0:
        corpus_replay_boots = row_corpus_replay_states

    summary_state_booted: int | None = None
    if states_booted is not None:
        summary_state_booted = states_booted
        if replay_counted_in_states_booted is False and corpus_replay_boots:
            summary_state_booted += corpus_replay_boots

    if summary_state_booted is not None:
        state_search_booted_states: int | None = max(
            summary_state_booted, row_state_booted_states
        )
        unrepresented_states = max(0, summary_state_booted - row_state_booted_states)
        state_search_boot_cycles: int | None = (
            row_state_boot_cycles + unrepresented_states
        )
        if row_state_booted_states >= summary_state_booted and row_state_booted_states > 0:
            boot_source = "runtime result outcome records (state and cycle consistent)"
        elif replay_counted_in_states_booted is False and corpus_replay_boots:
            boot_source = (
                "recovery_state_search.states_booted plus corpus.replay_boots "
                "and runtime outcome records"
            )
        else:
            boot_source = (
                "recovery_state_search.states_booted plus runtime outcome records"
            )
    elif state_rows:
        state_search_booted_states = row_state_booted_states
        state_search_boot_cycles = row_state_boot_cycles
        boot_source = "runtime result outcome records"
    else:
        state_search_booted_states = None
        state_search_boot_cycles = None
        boot_source = "runtime result outcome records"

    outcome_booted_states = other_booted_states + (state_search_booted_states or 0)
    outcome_boot_cycles = other_boot_cycles + (state_search_boot_cycles or 0)

    calibration = report.get("calibration")
    calibration_boots = 0
    if isinstance(calibration, dict) and calibration.get("performed") is True:
        calibration_boots = 1

    breakdowns = []
    calibration_breakdown = _calibration_breakdown(report)
    if calibration_breakdown is not None:
        breakdowns.append(calibration_breakdown)
    for row in rows:
        breakdowns.extend(_row_breakdowns(row))

    run_for_s = 0.0
    outside_run_for_s = 0.0
    run_for_calls = 0
    valid_breakdowns = 0
    for index, breakdown in enumerate(breakdowns):
        run_for = _finite_number(
            breakdown.get("run_for_s", 0.0),
            "wall_time_breakdown[{}].run_for_s".format(index),
        )
        outside = _finite_number(
            breakdown.get("outside_run_for_s", 0.0),
            "wall_time_breakdown[{}].outside_run_for_s".format(index),
        )
        calls = breakdown.get("run_for_calls", 0)
        if not isinstance(calls, int) or isinstance(calls, bool) or calls < 0:
            raise PerformanceError(
                "wall_time_breakdown[{}].run_for_calls must be a non-negative integer".format(index)
            )
        run_for_s += run_for
        outside_run_for_s += outside
        run_for_calls += calls
        valid_breakdowns += 1
    measured_phase_s = run_for_s + outside_run_for_s

    for idx, row in enumerate(rows):
        row_bd = row.get("boot_time_breakdown")
        if row_bd is not None:
            if not isinstance(row_bd, dict):
                raise PerformanceError(
                    "runtime_sweep_results[{}].boot_time_breakdown must be an object".format(idx)
                )
            _validate_boot_time_breakdown_entry(
                row_bd, "runtime_sweep_results[{}].boot_time_breakdown".format(idx)
            )
    boot_time_summary = summarize_boot_time_breakdowns(rows)
    snapshot_start_summary = search.get("snapshot_start")
    if isinstance(snapshot_start_summary, Mapping) and snapshot_start_summary.get("requested"):
        snap_cap_s = _optional_nonneg_float(snapshot_start_summary.get("capture_wall_s")) or 0.0
        snap_ver_s = (
            _optional_nonneg_float(snapshot_start_summary.get("verification_wall_s")) or 0.0
        )
        boot_time_summary["snapshot_overhead"] = {
            "capture_wall_s": round(snap_cap_s, 6),
            "verification_wall_s": round(snap_ver_s, 6),
            "total_s": round(snap_cap_s + snap_ver_s, 6),
        }
    cal_boot_bd = _calibration_boot_time_breakdown(report)
    if cal_boot_bd is not None:
        _validate_boot_time_breakdown_entry(cal_boot_bd, "calibration.boot_time_breakdown")
    campaign_wall_bd = _campaign_wall_time_breakdown(
        report=report,
        rows=rows,
        boot_time_summary=boot_time_summary,
        cal_boot_bd=cal_boot_bd,
        calibration_breakdown=calibration_breakdown,
        runtime=runtime,
        search=search,
    )

    audit_summary: Dict[str, Any] = {
        "profile": report.get("profile"),
        "verdict": report.get("verdict"),
        "points": {
            "total": len(rows),
            "fault": len(faults),
            "control": len(controls),
            "infrastructure_error": sum(_is_infrastructure(row) for row in rows),
            "timeout": sum(_is_timeout(row) for row in rows),
            "skipped": sum(_is_skipped(row) for row in rows),
        },
        "boots": {
            "outcome": outcome_boot_cycles,
            "calibration": calibration_boots,
            "total_observed": outcome_boot_cycles + calibration_boots,
            "boot_cycles": outcome_boot_cycles,
            "total_boot_cycles": outcome_boot_cycles + calibration_boots,
            "booted_states": outcome_booted_states,
            "total_booted_states": outcome_booted_states + calibration_boots,
            "state_search": state_search_booted_states,
            "state_search_cycles": state_search_boot_cycles,
            "corpus_replay": corpus_replay_boots,
            "unit": "boot_cycles",
            "source": boot_source,
        },
        "point_counts": _point_count_totals(runtime),
        "first_cut_states": _first_cut_counts(runtime),
        "state_search": _state_search_metrics(search),
        "calibration": _calibration_counts(report),
        "run_for": {
            "records": valid_breakdowns,
            "calls": run_for_calls,
            "run_for_s_sum": round(run_for_s, 6),
            "outside_run_for_s_sum": round(outside_run_for_s, 6),
            "measured_phase_s_sum": round(measured_phase_s, 6),
            "run_for_fraction": (
                round(run_for_s / measured_phase_s, 6) if measured_phase_s else None
            ),
        },
        "boot_time_breakdown": boot_time_summary,
        "campaign_wall_time_breakdown": campaign_wall_bd,
    }
    if cal_boot_bd is not None:
        audit_summary["calibration_boot_time_breakdown"] = dict(cal_boot_bd)
    return audit_summary


def _rusage_snapshot() -> tuple[float, float] | None:
    if resource is None:
        return None
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return float(usage.ru_utime), float(usage.ru_stime)


def _tree_rss_bytes(process: Any) -> int:
    if psutil is None:
        return 0
    return _shared_tree_rss_bytes(process)


def record_command(command: Sequence[str], sample_interval_s: float) -> Dict[str, Any]:
    if not command:
        raise PerformanceError("record requires a command after --")
    sample_interval_s = _finite_number(sample_interval_s, "sample interval")
    if sample_interval_s <= 0:
        raise PerformanceError("sample interval must be positive")

    usage_before = _rusage_snapshot()
    started_wall = time.monotonic()
    started_at = dt.datetime.now(dt.timezone.utc)
    process = subprocess.Popen(list(command))
    observed = psutil.Process(process.pid) if psutil is not None else None
    peak_rss = 0
    samples = 0
    while process.poll() is None:
        if observed is not None:
            peak_rss = max(peak_rss, _tree_rss_bytes(observed))
            samples += 1
        time.sleep(sample_interval_s)
    if observed is not None:
        peak_rss = max(peak_rss, _tree_rss_bytes(observed))
        samples += 1
    wall_s = max(0.0, time.monotonic() - started_wall)
    usage_after = _rusage_snapshot()

    cpu_user_s = None
    cpu_system_s = None
    cpu_s = None
    if usage_before is not None and usage_after is not None:
        cpu_user_s = max(0.0, usage_after[0] - usage_before[0])
        cpu_system_s = max(0.0, usage_after[1] - usage_before[1])
        cpu_s = cpu_user_s + cpu_system_s

    return {
        "command": list(command),
        "exit_code": int(process.returncode),
        "started_at": started_at.isoformat().replace("+00:00", "Z"),
        "wall_time_s": round(wall_s, 6),
        "cpu_time_s": round(cpu_s, 6) if cpu_s is not None else None,
        "cpu_user_s": round(cpu_user_s, 6) if cpu_user_s is not None else None,
        "cpu_system_s": round(cpu_system_s, 6) if cpu_system_s is not None else None,
        "peak_tree_rss_bytes": int(peak_rss) if observed is not None else None,
        "rss_samples": samples,
        "sample_interval_s": sample_interval_s,
        "resource_scope": {
            "cpu_time": "host child-process accounting",
            "peak_rss": "sampled host-visible wrapped process tree",
            "process_tree_only": True,
            "docker_daemon_or_vm_included": False,
            "cpu_time_available": cpu_s is not None,
            "peak_rss_available": observed is not None,
            "note": (
                "CPU and RSS used outside the wrapped process tree, including "
                "Renode launched through a Docker daemon or VM, are not included."
            ),
        },
    }


def _metric(payload: Mapping[str, Any], dotted: str) -> Any:
    current: Any = payload
    for component in dotted.split("."):
        if not component or not isinstance(current, dict) or component not in current:
            raise KeyError(dotted)
        current = current[component]
    return current


def _pre_first_read_unobservable(measurement: Mapping[str, Any], dotted: str) -> bool:
    """Return True when a pre_first_persistent_read metric cannot be trusted."""
    if "pre_first_persistent_read" not in dotted:
        return False
    if dotted.startswith("audit.calibration_boot_time_breakdown."):
        try:
            cal_fpr = _metric(
                measurement, "audit.calibration_boot_time_breakdown.first_persistent_read"
            )
        except KeyError:
            return True
        return not isinstance(cal_fpr, Mapping) or cal_fpr.get("observable") is not True
    try:
        fpr = _metric(measurement, "audit.boot_time_breakdown.first_persistent_read")
    except KeyError:
        return False
    if not isinstance(fpr, Mapping):
        return False
    unobs = fpr.get("unobservable_states", 0)
    return isinstance(unobs, int) and not isinstance(unobs, bool) and unobs > 0


def _parse_tolerance_pct(value: Any, label: str) -> float:
    parsed = _finite_number(value, label)
    if parsed < 0.0:
        raise PerformanceError("{} must be a non-negative number".format(label))
    return parsed


def check_budget(measurement: Mapping[str, Any], budget: Mapping[str, Any]) -> Dict[str, Any]:
    if measurement.get("schema_version") != SCHEMA_VERSION:
        raise PerformanceError("performance measurement schema_version must be 1")
    if budget.get("schema_version") != SCHEMA_VERSION:
        raise PerformanceError("performance budget schema_version must be 1")
    unknown = set(budget) - {"schema_version", "equals", "min", "max", "tolerance_pct"}
    if unknown:
        raise PerformanceError(
            "performance budget has unknown keys: {}".format(", ".join(sorted(unknown)))
        )
    default_tolerance_pct: Optional[float] = None
    if "tolerance_pct" in budget and budget["tolerance_pct"] is not None:
        default_tolerance_pct = _parse_tolerance_pct(
            budget["tolerance_pct"], "budget tolerance_pct"
        )

    violations = []
    checked = 0
    for operator in ("equals", "min", "max"):
        limits = budget.get(operator, {})
        if not isinstance(limits, dict):
            raise PerformanceError("performance budget {} must be an object".format(operator))
        for dotted, expected in sorted(limits.items()):
            if not isinstance(dotted, str) or not dotted:
                raise PerformanceError("performance budget metric names must be non-empty strings")
            if _pre_first_read_unobservable(measurement, dotted):
                try:
                    actual_val = _metric(measurement, dotted)
                except KeyError:
                    actual_val = None
                violations.append({
                    "metric": dotted,
                    "operator": operator,
                    "expected": expected,
                    "actual": actual_val,
                    "reason": "first_persistent_read_unobservable",
                })
                checked += 1
                continue
            try:
                actual = _metric(measurement, dotted)
            except KeyError:
                violations.append({
                    "metric": dotted,
                    "operator": operator,
                    "expected": expected,
                    "actual": None,
                    "reason": "missing metric",
                })
                checked += 1
                continue
            if actual is None:
                violations.append({
                    "metric": dotted,
                    "operator": operator,
                    "expected": expected,
                    "actual": None,
                    "reason": "missing metric",
                })
                checked += 1
                continue
            if operator == "equals":
                if isinstance(actual, bool) != isinstance(expected, bool):
                    passed = False
                else:
                    passed = actual == expected
                if not passed:
                    violations.append({
                        "metric": dotted,
                        "operator": operator,
                        "expected": expected,
                        "actual": actual,
                        "reason": "budget mismatch",
                    })
            else:
                metric_tol_pct = default_tolerance_pct
                raw_expected = expected
                if isinstance(expected, dict):
                    unknown_entry = set(expected) - {"value", "tolerance_pct"}
                    if unknown_entry or "value" not in expected:
                        raise PerformanceError(
                            "budget {} {} object must specify 'value' and optional 'tolerance_pct'".format(
                                operator, dotted
                            )
                        )
                    raw_expected = expected["value"]
                    if "tolerance_pct" in expected and expected["tolerance_pct"] is not None:
                        metric_tol_pct = _parse_tolerance_pct(
                            expected["tolerance_pct"],
                            "budget {} {}.tolerance_pct".format(operator, dotted),
                        )
                expected_number = _finite_number(raw_expected, "budget {} {}".format(operator, dotted))
                actual_number = _finite_number(actual, "measurement {}".format(dotted))
                if metric_tol_pct is not None:
                    if operator == "max":
                        effective_limit = expected_number * (1.0 + metric_tol_pct / 100.0)
                        passed = actual_number <= effective_limit
                    else:
                        effective_limit = expected_number * (1.0 - metric_tol_pct / 100.0)
                        passed = actual_number >= effective_limit
                else:
                    effective_limit = expected_number
                    passed = actual_number >= expected_number if operator == "min" else actual_number <= expected_number
                if not passed:
                    violation: Dict[str, Any] = {
                        "metric": dotted,
                        "operator": operator,
                        "expected": expected_number,
                        "actual": actual,
                        "reason": "budget exceeded" if operator == "max" else "budget mismatch",
                    }
                    if metric_tol_pct is not None:
                        violation["tolerance_pct"] = metric_tol_pct
                        violation["effective_limit"] = effective_limit
                    violations.append(violation)
            checked += 1
    if checked == 0:
        raise PerformanceError(
            "performance budget must define at least one check under equals, min, or max"
        )
    return {"passed": not violations, "checked": checked, "violations": violations}


def _measurement(process: Mapping[str, Any] | None, audit: Mapping[str, Any] | None) -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "environment": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
        },
        "process": dict(process) if process is not None else None,
        "audit": dict(audit) if audit is not None else None,
    }


def _write_json(path: Path | None, payload: Mapping[str, Any]) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if path is None:
        sys.stdout.write(text)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _file_version(path: Path) -> tuple[int, int, int, int, int] | None:
    try:
        stat = path.stat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise PerformanceError("cannot inspect audit report {}: {}".format(path, exc)) from exc
    return (
        int(stat.st_dev),
        int(stat.st_ino),
        int(stat.st_size),
        int(stat.st_mtime_ns),
        int(stat.st_ctime_ns),
    )


def _parser(prog: str | None = None) -> argparse.ArgumentParser:
    from cli_option_specs import format_command_epilog

    parser = argparse.ArgumentParser(
        prog=prog,
        description="Record Tardigrade campaign resources and enforce explicit budgets.",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("perf", env_command=""),
    )
    commands = parser.add_subparsers(dest="action", required=True)

    analyze = commands.add_parser(
        "analyze",
        help="summarize an existing audit report",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("perf analyze", env_command=""),
    )
    analyze.add_argument("--audit-report", required=True, type=Path, help="Audit JSON report path to analyze.")
    analyze.add_argument("--output", type=Path, help="Optional JSON output path (default: stdout).")
    analyze.add_argument("--budget", type=Path, help="Optional budget JSON file to evaluate against the report.")

    record = commands.add_parser(
        "record",
        help="measure a command and optionally its audit report",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("perf record", env_command=""),
    )
    record.add_argument("--output", required=True, type=Path, help="Output JSON measurement path.")
    record.add_argument("--audit-report", type=Path, help="Audit JSON report produced by the wrapped command.")
    record.add_argument("--budget", type=Path, help="Optional budget JSON file to check after recording.")
    record.add_argument(
        "--sample-interval-ms",
        type=float,
        default=50.0,
        help="Resource sampling interval in milliseconds (>0; default: 50.0).",
    )
    record.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Command to measure (pass after '--').",
    )

    check = commands.add_parser(
        "check",
        help="check a saved measurement or audit report against a budget",
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=format_command_epilog("perf check", env_command=""),
    )
    check_input = check.add_mutually_exclusive_group(required=True)
    check_input.add_argument("--measurement", type=Path, help="Saved measurement JSON file to check.")
    check_input.add_argument("--audit-report", type=Path, help="Audit JSON report to analyze and check.")
    check.add_argument("--budget", required=True, type=Path, help="Budget JSON file defining performance limits.")
    check.add_argument("--output", type=Path, help="Optional JSON output path for check results (default: stdout).")
    parser._subparsers_map = {  # type: ignore[attr-defined]
        "analyze": analyze,
        "record": record,
        "check": check,
    }
    return parser


def main(argv: Sequence[str] | None = None, prog: str | None = None) -> int:
    parser = _parser(prog=prog)
    args, unknown = parser.parse_known_args(argv)
    if unknown:
        subparsers_map = getattr(parser, "_subparsers_map", {})
        owner = subparsers_map.get(getattr(args, "action", None), parser)
        owner.error(f"unrecognized arguments: {' '.join(unknown)}")
    try:
        if args.action == "check":
            if args.measurement is not None:
                measurement = _load_object(args.measurement, "measurement")
            else:
                audit = analyze_audit_report(
                    _load_object(args.audit_report, "audit report")
                )
                measurement = _measurement(None, audit)
            budget = _load_object(args.budget, "budget")
            result = check_budget(measurement, budget)
            _write_json(args.output, result)
            return 0 if result["passed"] else 1

        audit = None
        process = None
        if args.action == "record":
            command = list(args.command)
            if command and command[0] == "--":
                command = command[1:]
            audit_version_before = (
                _file_version(args.audit_report)
                if args.audit_report is not None
                else None
            )
            process = record_command(command, args.sample_interval_ms / 1000.0)
            if args.audit_report is not None:
                audit_version_after = _file_version(args.audit_report)
                if audit_version_after is None:
                    raise PerformanceError(
                        "wrapped command did not produce audit report {}".format(
                            args.audit_report
                        )
                    )
                if (
                    audit_version_before is not None
                    and audit_version_after == audit_version_before
                ):
                    raise PerformanceError(
                        "wrapped command did not refresh audit report {}".format(
                            args.audit_report
                        )
                    )
                audit = analyze_audit_report(_load_object(args.audit_report, "audit report"))
            payload = _measurement(process, audit)
            output = args.output
        else:
            audit = analyze_audit_report(_load_object(args.audit_report, "audit report"))
            payload = _measurement(None, audit)
            output = args.output

        budget_path = getattr(args, "budget", None)
        budget_result = None
        if budget_path is not None:
            budget_result = check_budget(payload, _load_object(budget_path, "budget"))
            payload["budget"] = budget_result
        _write_json(output, payload)
        if process is not None and process["exit_code"] != 0:
            return int(process["exit_code"])
        if budget_result is not None and not budget_result["passed"]:
            return 1
        return 0
    except PerformanceError as exc:
        print("{} {}: performance error: {}".format(parser.prog, args.action, exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

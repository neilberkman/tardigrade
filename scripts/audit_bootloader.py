#!/usr/bin/env python3
"""Profile-driven bootloader audit via runtime fault sweep.

Loads a declarative YAML profile, runs fault injection at every NVM write
point during an OTA update, and reports which fault points result in a
bricked device.

Usage::

    python3 scripts/audit_bootloader.py \\
        --profile profiles/naive_bare_copy.yaml \\
        --output results/naive_audit.json

    python3 scripts/audit_bootloader.py \\
        --profile profiles/mcuboot_swap_current.yaml \\
        --output results/mcuboot_audit.json \\
        --quick
"""

from __future__ import annotations

import argparse
import base64
import copy
import datetime as dt
import hashlib
import json
import math
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from fault_inject import (
    MultiFaultPlan,
    multi_fault_plan_summary,
)
from partial_staging import (
    generate_truncation_points,
    parse_partial_staging_config,
    summarize_partial_staging,
)
from point_counts import (
    build_point_counts,
    merge_point_counts,
    render_point_counts_text,
)
from trace_utils import (
    annotate_clean_trace,
    flash_base_for_profile,
    load_normalized_write_spans,
    summarize_calibration_coverage,
)
from trigger_discovery import (
    TriggerDiscoveryResult,
    discover_update_trigger,
    should_auto_discover_trigger,
    validate_compiled_flash_map,
)
from audit_exit_codes import (
    EXIT_ASSERTION_FAILURE,
    EXIT_INFRA_FAILURE,
    EXIT_TIMEOUT,
    EXIT_USAGE_OR_PROFILE_ERROR,
)
from audit_report import (
    _VerdictState,
    _apply_authorization_review,
    _apply_ownership_assessment,
    _apply_unclassified_finding_policy,
    _verdict_cause,
    assemble_audit_verdict,
    complete_state_search_policy_cause,
    finalize_runtime_sweep_summary,
    git_metadata,
    non_ignored_issue_counts,
    normalize_expect_fault_type,
    ownership_plan_for_report,
    qualify_ownership_verdict,
    report_skip_reasons,
    require_clean_bounded_state_search_evidence,
    required_issue_reasons_missing,
    summarize_runtime_sweep,
)
from recovery_checkpoint import (
    cleanup_checkpoint_journal,
    compact_checkpoint_file,
    json_digest,
    validate_checkpoint,
)
from chain_corpus import (
    DELTA_AUDIT_STATUSES,
    POINT_BUDGET_REPLAY_REASON,
    SIGNED_DELTA_AUDIT_STATUSES,
    ChainCorpusError,
    CorpusSizeLimitError,
    corpus_history_refusals,
    corpus_policy_failure,
    corpus_refusal_message,
    corpus_summary,
    corpus_text,
    count_approximate_records,
    create_umask_temp_file,
    delta_payload_sha256,
    discovery_candidates_with_stats,
    load_corpus,
    make_delta,
    replay_order,
    replay_schedule_order,
    update_corpus,
    write_corpus_atomic,
    write_delta_atomic,
    write_delta_atomic_if_unchanged,
)
from result_checks import annotate_result_checks
from state_fuzz import (
    derive_default_metadata_base,
    extract_state_fuzz_result,
    generate_state_scenarios,
    resolve_metadata_model,
    summarize_state_campaign,
)
from fuzz_corpus import convert_corpus
from renode_runner import (
    DEFAULT_ROBOT_SUITE,
    PERIPHERAL_CACHE_DISABLE_ENV,
    PERIPHERAL_COMPILE_ROBOT_VARS,
    attach_peripheral_compile_vars,
    calibrate_flash_timing,
    cleanup_transient_runtime_dirs,
    CalibrationResult,
    _progress,
    ensure_tool,
    merge_robot_vars,
    parse_robot_vars,
    run_calibration,
    run_single_point,
    RenodeCommandError,
    retain_command_failure,
    set_debug_diagnostics,
    validate_calibration_bound,
)
from calibration_inputs import calibration_dependencies
from peripheral_sources import UnresolvedInclude
from calibration_cache import (
    compute_cache_key,
    get_local_calibration_hmac_key,
    load_calibration,
    save_calibration,
)
from fault_plan import (
    CalibrationInputs,
    FaultPlan,
    build_fault_plan,
    cut_rotation_kind,
)
from fault_types import (
    EXECUTE_ONLY_FAULT_TYPES,
    TRACE_COVERAGE_FAULT_TYPES,
    TRACE_REPLAY_FAULT_TYPES,
    operation_kind_for_fault_type,
)
from security_state_layout import analyze_persistent_state_layout
from finding_validator import validate_runtime_findings
from authorization_review_analyzer import analyze_authorization_review, load_trace
from audit_session import PersistentAuditSession
from memory_telemetry import (
    DEFAULT_MEMORY_GROWTH_FACTOR,
    DEFAULT_MEMORY_HEADROOM,
    RunMemoryTracker,
    WorkerSizingDecision,
    merge_memory_snapshots,
    resolve_memory_limit,
    resolve_worker_count,
    tree_rss_bytes,
)
import renode_runner as _renode_runner_mod
import sweep as _sweep_mod
from sweep import (
    CleanControlFailedError,
    MultiFaultPhaseResult,
    _format_budget_seconds,
    build_fault_robot_vars,
    evaluate_config_checks,
    run_multi_component_sweep,
    run_multi_fault_phase,
    run_partial_staging_sweep,
    run_runtime_sweep,
    secondary_stage_measurer,
    validate_runtime_fault_mode_compat,
)

_ORIG_RUN_CALIBRATION = run_calibration
_ORIG_RUN_RUNTIME_SWEEP = run_runtime_sweep
_ORIG_RUN_SINGLE_POINT = run_single_point
_ORIG_SWEEP_RUN_SINGLE_POINT = _sweep_mod.run_single_point
_ORIG_SWEEP_RUN_BATCHES_CHUNKED = _sweep_mod._run_batches_chunked
_ORIG_RENODE_RUN_BATCH = _renode_runner_mod.run_batch
_ORIG_RENODE_RUN_SINGLE_POINT = _renode_runner_mod.run_single_point


def _should_reuse_single_worker_audit_session(
    profile: ProfileConfig,
    eval_mode: str,
    args: argparse.Namespace,
    effective_workers: int,
) -> bool:
    if effective_workers < 1 or eval_mode != "execute":
        return False
    fault_sweep = getattr(profile, "fault_sweep", None)
    search_cfg = getattr(
        getattr(fault_sweep, "phase2_fault", None),
        "state_search",
        None,
    )
    search_enabled = bool(search_cfg is not None and getattr(search_cfg, "enabled", False))
    if not search_enabled and effective_workers > 1:
        # For parallel non-state-search sweeps, reuse a persistent session only
        # when both calibration and the clean control will run before workers
        # start (it closes before ProcessPoolExecutor launches).
        if getattr(args, "no_control", False) or getattr(args, "reuse_calibration", None):
            return False
        max_writes_raw = getattr(fault_sweep, "max_writes", "auto")
        if str(max_writes_raw).strip().lower() != "auto":
            return False
        if (
            getattr(fault_sweep, "fault_types", None) is not None
            and _can_skip_auto_calibration(profile, eval_mode)
        ):
            return False
    if getattr(args, "explain_multi_fault_plan", False):
        return False
    from env_options import parse_env_bool

    if parse_env_bool("TARDIGRADE_DISABLE_SESSION_REUSE", default=False):
        return False
    if (
        run_calibration is not _ORIG_RUN_CALIBRATION
        or run_runtime_sweep is not _ORIG_RUN_RUNTIME_SWEEP
        or run_single_point is not _ORIG_RUN_SINGLE_POINT
        or _sweep_mod.run_runtime_sweep is not _ORIG_RUN_RUNTIME_SWEEP
        or _sweep_mod.run_single_point is not _ORIG_SWEEP_RUN_SINGLE_POINT
        or _sweep_mod._run_batches_chunked is not _ORIG_SWEEP_RUN_BATCHES_CHUNKED
        or _renode_runner_mod.run_batch is not _ORIG_RENODE_RUN_BATCH
        or _renode_runner_mod.run_single_point is not _ORIG_RENODE_RUN_SINGLE_POINT
    ):
        return False
    return True
from profile_loader import (
    ExpectConfig,
    HeuristicConfig,
    PreBootWrite,
    ProfileConfig,
    ProfileError,
    TargetSourceConfig,
    format_profile_warnings_as_lines,
    load_profile,
    load_profile_raw,
    validate_profile_runtime_inputs,
    validate_runtime_observation_compat,
    validate_word_wear_campaign,
    validate_effective_fault_settings,
)
from process_cleanup import (
    PGID_REGISTRY_ENV,
    terminate_registered_process_groups,
)
from terminal_error_escape import (
    discover_terminal_error_paths,
    evaluate_terminal_error_differential,
)
from boundary_campaigns import aggregate_boundary_results, boundary_campaign_dict
from report_enums import REPORT_SCHEMA_VERSION
from report_formats import (
    FORMATS, add_report_options, profile_run, requested, validate_report_paths, write_audit_report,
)
from report_security_status import attach_security_aggregate
from verdicts import (
    EXPECTATION_MODES,
    SEARCH_BOUND_VERDICT_CLASSES,
    classify_failed_verdict_causes,
    expectation_requires_findings,
    is_exploratory_expectation,
    is_pass_verdict,
    verdict_cause_ids,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RENODE_TEST = os.environ.get("RENODE_TEST", "renode-test")


def _resolved_runtime_profile(profile: Any) -> Optional[Dict[str, Any]]:
    """Return the profile parameters consumed by runtime scripts and probes."""
    phases = list(getattr(profile, "update_sequence", None) or ())
    probe_config = dict(
        getattr(getattr(profile, "state_probe", None), "config", None) or {}
    )
    if not any(
        (
            getattr(profile, "setup_args", None),
            getattr(profile, "stimulus_frames", None),
            probe_config,
            any(
                getattr(phase, "setup_args", None)
                or getattr(phase, "stimulus_frames", None)
                for phase in phases
            ),
        )
    ):
        return None
    return {
        "setup_args": dict(getattr(profile, "setup_args", None) or {}),
        "stimulus_frames": list(
            getattr(profile, "stimulus_frames", None) or ()
        ),
        "state_probe": (
            {
                "config": probe_config
            }
            if getattr(profile, "state_probe", None) is not None
            else None
        ),
        "update_sequence": [
            {
                "name": phase.name,
                "setup_args": {
                    **dict(getattr(profile, "setup_args", None) or {}),
                    **dict(getattr(phase, "setup_args", None) or {}),
                },
                "stimulus_frames": (
                    list(getattr(profile, "stimulus_frames", None) or ())
                    + list(getattr(phase, "stimulus_frames", None) or ())
                ),
            }
            for phase in phases
        ],
    }


def _calibrated_program_operation_count(
    *,
    calibration: Optional[CalibrationResult],
    planned_program_operations: int,
    heuristic_summary: Optional[Dict[str, Any]],
) -> int:
    """Return the complete calibrated program domain used for accounting."""
    if calibration is not None:
        return int(calibration.total_writes)
    if isinstance(heuristic_summary, dict):
        try:
            heuristic_total = int(heuristic_summary.get("total_writes", 0) or 0)
        except (TypeError, ValueError):
            heuristic_total = 0
        if heuristic_total > 0:
            return heuristic_total
    return int(planned_program_operations)


def _calibration_point_coverage(
    *,
    profile: ProfileConfig,
    fault_points: List[int],
    planned_fault_types: List[str],
    calibrated_program_operations: int,
    planned_program_operations: int,
    calibrated_erases: int,
    fault_start: Optional[int],
    fault_end: Optional[int],
    quick: bool,
    heuristic_used: bool,
    first_cut_states_summary: Optional[Dict[str, Any]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Describe calibrated operations cut, represented, or outside the plan."""
    def representative_groups(
        representatives: List[int], start: int, end: int
    ) -> Dict[str, int]:
        selected = sorted(
            {
                int(value)
                for value in representatives
                if start <= int(value) < end
            }
        )
        if not selected or end <= start:
            return {}
        groups: Dict[str, int] = {}
        for index, representative in enumerate(selected):
            group_start = start
            if index > 0:
                group_start = (selected[index - 1] + representative) // 2 + 1
            group_end = end
            if index + 1 < len(selected):
                group_end = (representative + selected[index + 1]) // 2 + 1
            groups[str(representative)] = max(0, group_end - group_start)
        return groups

    def base_fault_type_code(value: Any) -> str:
        return str(value or "w").strip().lower().split(":", 1)[0]

    def state_search_selected_count(
        total: int, all_limit: Optional[int] = None
    ) -> int:
        state_search = profile.fault_sweep.phase2_fault.state_search
        if state_search.first_cut_mode in ("all", "distinct_states"):
            return min(
                int(total),
                int(total if all_limit is None else all_limit),
            )
        if state_search.first_cut_mode == "ranges":
            return len(
                {
                    index
                    for start, end in state_search.first_cut_ranges
                    for index in range(max(0, int(start)), int(end) + 1)
                    if index < total
                }
            )
        return min(3, int(total))

    phase2_first_codes = []
    for fault_type in planned_fault_types:
        parts = str(fault_type).split(":")
        if parts[0] == "p2":
            phase2_first_codes.append(parts[3] if len(parts) > 3 else "w")
    planned_base_codes = {
        str(value or "w").split(":", 1)[0]
        for value in planned_fault_types
    }
    direct_program_codes = {"w", "b", "s", "g", "x", "d", "l", "r"}
    has_direct_program_plan = bool(
        planned_base_codes.intersection(direct_program_codes)
    )
    if has_direct_program_plan:
        if heuristic_used:
            # Active heuristic selection classifies the complete calibrated
            # trace, even when max_writes bounds an exhaustive fallback.
            planned_program_range = int(calibrated_program_operations)
        else:
            planned_program_start = max(0, int(fault_start or 0))
            planned_program_end = min(
                int(planned_program_operations),
                int(fault_end)
                if fault_end is not None
                else int(planned_program_operations),
            )
            planned_program_range = max(
                0, planned_program_end - planned_program_start
            )
    elif "p2" in planned_base_codes:
        planned_program_range = len(
            {
                int(point)
                for point, fault_type in zip(fault_points, planned_fault_types)
                if str(fault_type).split(":", 1)[0] == "p2"
                and (
                    len(str(fault_type).split(":")) <= 3
                    or str(fault_type).split(":")[3] not in {"e", "a"}
                )
                and 0 <= int(point) < calibrated_program_operations
            }
        )
    elif "rs" in planned_base_codes:
        planned_program_range = (
            state_search_selected_count(
                calibrated_program_operations,
                all_limit=planned_program_operations,
            )
            if "power_loss"
            in profile.fault_sweep.phase2_fault.first_fault_types
            else 0
        )
    elif planned_base_codes.intersection({"mf", "c"}):
        planned_program_range = len(
            {
                int(point)
                for point in fault_points
                if 0 <= int(point) < calibrated_program_operations
            }
        )
    else:
        planned_program_range = 0

    distinct_strategy = (
        getattr(profile.fault_sweep, "sweep_strategy", "heuristic")
        == "distinct_states"
    )
    program_representation: List[str] = []
    if heuristic_used and has_direct_program_plan:
        program_representation.append("heuristic")
    if distinct_strategy and has_direct_program_plan:
        program_representation.append("distinct_states")
    if (
        quick
        and has_direct_program_plan
        and not (bool(profile.fault_sweep.quick_use_heuristic) and heuristic_used)
    ):
        program_representation.append("quick")
    erase_representation: List[str] = []
    if distinct_strategy and planned_base_codes.intersection({"e", "a"}):
        erase_representation.append("distinct_states")
    if (
        quick
        and not (bool(profile.fault_sweep.quick_use_heuristic) and heuristic_used)
        and planned_base_codes.intersection({"e", "a"})
    ):
        erase_representation.append("quick")
    if "p2" in planned_base_codes and any(
        code in {"e", "a"} for code in phase2_first_codes
    ):
        planned_erase_range = len(
            {
                int(point)
                for point, fault_type in zip(fault_points, planned_fault_types)
                if str(fault_type).split(":", 1)[0] == "p2"
                and len(str(fault_type).split(":")) > 3
                and str(fault_type).split(":")[3] in {"e", "a"}
                and 0 <= int(point) < calibrated_erases
            }
        )
    elif "rs" in planned_base_codes:
        planned_erase_range = (
            state_search_selected_count(calibrated_erases)
            if "interrupted_erase"
            in profile.fault_sweep.phase2_fault.first_fault_types
            else 0
        )
    elif planned_base_codes.intersection({"e", "a"}):
        planned_erase_start = max(0, int(fault_start or 0))
        planned_erase_end = min(
            int(calibrated_erases),
            int(fault_end)
            if fault_end is not None
            else int(calibrated_erases),
        )
        planned_erase_range = max(0, planned_erase_end - planned_erase_start)
    else:
        planned_erase_range = 0
    program_row = {
        "calibrated": int(calibrated_program_operations),
        "planned_range": planned_program_range,
        "representation": program_representation,
    }
    erase_row = {
        "calibrated": int(calibrated_erases),
        "planned_range": planned_erase_range,
        "representation": erase_representation,
    }
    if program_representation:
        fcs_prog_groups = (
            ((first_cut_states_summary or {}).get("program") or {}).get(
                "representative_groups"
            )
            if distinct_strategy and not quick
            else None
        )
        if isinstance(fcs_prog_groups, dict):
            program_row["representative_groups"] = dict(fcs_prog_groups)
        else:
            program_start = 0 if heuristic_used else max(0, int(fault_start or 0))
            program_end = min(
                int(calibrated_program_operations),
                program_start + int(planned_program_range),
            )
            program_representatives = [
                int(point)
                for point, fault_type in zip(fault_points, planned_fault_types)
                if base_fault_type_code(fault_type) in direct_program_codes
            ]
            program_row["representative_groups"] = representative_groups(
                program_representatives, program_start, program_end
            )
    if erase_representation:
        fcs_erase_groups = (
            ((first_cut_states_summary or {}).get("erase") or {}).get(
                "representative_groups"
            )
            if distinct_strategy and not quick
            else None
        )
        if isinstance(fcs_erase_groups, dict):
            erase_row["representative_groups"] = dict(fcs_erase_groups)
        else:
            erase_start = max(0, int(fault_start or 0))
            erase_end = min(
                int(calibrated_erases),
                erase_start + int(planned_erase_range),
            )
            erase_representatives = [
                int(point)
                for point, fault_type in zip(fault_points, planned_fault_types)
                if base_fault_type_code(fault_type) in {"e", "a"}
            ]
            erase_row["representative_groups"] = representative_groups(
                erase_representatives, erase_start, erase_end
            )
    coverage_out: Dict[str, Dict[str, Any]] = {
        "program": program_row,
        "erase": erase_row,
    }
    if isinstance(first_cut_states_summary, dict):
        fcs_copy = dict(first_cut_states_summary)
        fcs_copy.setdefault(
            "strategy", getattr(profile.fault_sweep, "sweep_strategy", None)
        )
        coverage_out["first_cut_states"] = fcs_copy
    return coverage_out


def _calibration_stop_summary(
    profile: ProfileConfig,
    calibration: Optional[CalibrationResult],
) -> Dict[str, Any]:
    configured_address = profile.fault_sweep.calibration_stop.address
    stop_reason = calibration.stop_reason if calibration is not None else None
    return {
        "configured_symbol": profile.fault_sweep.calibration_stop.symbol,
        "configured_address": (
            "0x{:08X}".format(int(configured_address))
            if configured_address is not None
            else None
        ),
        "success_criteria": bool(
            profile.fault_sweep.calibration_stop.success_criteria
        ),
        "address_reached": bool(
            configured_address is not None
            and str(stop_reason or "").startswith("calibration_stop_address(")
        ),
        "success_before_address": bool(
            configured_address is not None
            and stop_reason == "calibration_stop_success_criteria"
        ),
        "success_reset_gate_required": bool(
            profile.fault_sweep.calibration_stop.success_criteria
            and profile.success_criteria.terminal_after_reset
        ),
    }


def _trace_replay_eligible_fault_types(fault_types: List[str]) -> bool:
    normalized = {
        str(ft or "power_loss").split(":", 1)[0]
        for ft in fault_types or ["power_loss"]
    }
    return bool(normalized.intersection(TRACE_REPLAY_FAULT_TYPES))


def _first_cut_accounting_needs_erase_trace(
    profile: ProfileConfig,
    eval_mode: str,
    fault_types: List[str],
) -> bool:
    """Return whether host first-cut state accounting needs erase provenance."""
    if str(eval_mode or "").strip().lower() != "execute":
        return False
    durability = str(
        getattr(profile.fault_sweep, "durability_model", "direct") or "direct"
    ).strip().lower()
    if durability != "direct":
        return False

    phase2 = profile.fault_sweep.phase2_fault
    if phase2.enabled and phase2.state_search.enabled:
        # Recovery-state search reports generation-1 accounting itself.
        return False
    if phase2.enabled and phase2.chains:
        first_types = [chain[0][1] for chain in phase2.chains if chain]
    elif phase2.enabled and phase2.pairs:
        first_types = phase2.first_fault_types
    else:
        first_types = fault_types or ["power_loss"]
    normalized = {
        str(fault_type or "power_loss").split(":", 1)[0]
        for fault_type in first_types
    }
    return bool(
        normalized.intersection(
            {"power_loss", "swap_progress", "interrupted_erase"}
        )
    )


def _can_skip_auto_calibration(profile: ProfileConfig, eval_mode: str) -> bool:
    """Return whether auto-calibration can be skipped for this execute sweep."""
    if eval_mode != "execute":
        return False

    fault_types = {str(ft or "").strip() for ft in profile.fault_sweep.fault_types or []}
    fault_types.discard("")
    if not fault_types:
        return False

    calibration_dependent_faults = {
        "power_loss",
        "swap_progress",
        "security_state_erase",
        "bit_corruption",
        "interrupted_erase",
        "multi_sector_atomicity",
        "silent_write_failure",
        "driver_error",
        "rc_injection",
        "write_disturb",
        "wear_leveling_corruption",
        "write_rejection",
        "reset_at_time",
        "command_drop",
    }
    if fault_types.intersection(calibration_dependent_faults):
        return False
    if any(ft.startswith("i2c_") or ft.startswith("otp_") for ft in fault_types):
        return False
    if profile.fault_sweep.metadata_fault.enabled:
        return False
    if profile.fault_sweep.phase2_fault.enabled:
        return False
    if profile.fault_sweep.multi_fault.enabled:
        return False

    return fault_types.issubset({"instruction_skip", "read_bit_flip", "nvs_corruption"})


def _can_fallback_to_control_only_calibration(
    profile: ProfileConfig,
    exc: Exception,
) -> bool:
    """Return whether a calibration failure can fall back to control-only reporting."""
    expect = getattr(profile, "expect", None)
    if expect is None:
        return False
    if not bool(getattr(expect, "allow_control_only_issues", False)):
        return False
    expected_outcome = str(getattr(expect, "control_outcome", "success") or "success")
    if expected_outcome == "success":
        return False
    message = str(exc)
    if "reason='runfor_infrastructure_error'" in message:
        return False
    return (
        "Calibration did not complete cleanly" in message
        and "writes=0, erases=0" in message
    )


def _allow_expected_control_only_issues(profile: ProfileConfig) -> bool:
    """Return whether control-path issue counts are an expected broken baseline."""
    expect = getattr(profile, "expect", None)
    if expect is None:
        return False
    return bool(getattr(expect, "allow_control_only_issues", False))


def _multi_component_base_verdict(
    result: Dict[str, Any],
    profile: ProfileConfig,
) -> _VerdictState:
    """Derive one fail-closed verdict from every observed component run.

    The returned state carries the cause that decided the verdict, as the
    single-component base verdict does.
    """
    per_component = result.get("per_component") or {}
    combined = result.get("combined_summary") or {}

    def _decided(
        status: str,
        cause_id: str,
        body: str,
        *,
        missing_findings_only: bool = False,
        **details: Any
    ) -> _VerdictState:
        return _VerdictState(
            status,
            body,
            cause=_verdict_cause(cause_id, body, **details),
            missing_findings_only=missing_findings_only,
        )

    if not isinstance(per_component, dict) or not per_component:
        return _decided(
            "INCONCLUSIVE",
            "component_results",
            "multi-component campaign produced no component results",
        )

    issue_points = 0
    unreliable_points = 0
    control_failures: List[str] = []
    total_planned = 0
    # expect.ignored_issue_fault_types and expect.required_issue_reasons apply
    # as in a single-component audit: issue points of an ignored fault type do
    # not gate the verdict, and required reasons are counted over the rest.
    ignored_fault_types = (
        getattr(profile.expect, "ignored_issue_fault_types", None) or ()
    )
    ignored_set = {
        normalize_expect_fault_type(item)
        for item in ignored_fault_types
        if str(item or "").strip()
    }
    component_ignored_points = 0
    ignored_by_type: Dict[str, int] = {}
    counted_reasons: Optional[Dict[str, int]] = {}
    component_profiles = {
        component.name: component.to_profile_config(profile)
        for component in profile.multi_component.components
    }
    configured_names = set(component_profiles)
    observed_names = set(per_component)
    if observed_names != configured_names:
        differences: List[str] = []
        missing = sorted(configured_names - observed_names)
        unexpected = sorted(observed_names - configured_names)
        if missing:
            differences.append("missing {}".format(", ".join(missing)))
        if unexpected:
            differences.append("unexpected {}".format(", ".join(unexpected)))
        return _decided(
            "INCONCLUSIVE",
            "component_results",
            "multi-component results did not match configured "
            "components ({})".format("; ".join(differences)),
        )
    for name, data in per_component.items():
        if not isinstance(data, dict):
            return _decided(
                "INCONCLUSIVE",
                "component_results",
                "component '{}' result was malformed".format(name),
                component=name,
            )
        summary = data.get("summary")
        if not isinstance(summary, dict):
            return _decided(
                "INCONCLUSIVE",
                "component_results",
                "component '{}' summary was malformed".format(name),
                component=name,
            )
        if summary.get("expected_points_error"):
            return _decided(
                "FAIL",
                "expected_points_mismatch",
                "component '{}' {}".format(name, summary["expected_points_error"]),
                component=name,
            )
        if summary.get("campaign_complete") is not True:
            return _decided(
                "INCONCLUSIVE",
                "coverage_incomplete",
                "component '{}' campaign was incomplete".format(name),
                component=name,
            )
        component_planned = int(data.get("fault_points_tested", 0) or 0)
        if component_planned <= 0:
            return _decided(
                "INCONCLUSIVE",
                "no_points_executed",
                "component '{}' planned no fault points".format(name),
                component=name,
            )
        total_planned += component_planned
        counted = non_ignored_issue_counts(summary, ignored_fault_types)
        issue_points += int(counted["issue_points"])
        component_ignored_points += int(counted["ignored_issue_points"])
        for fault_type, count in counted["ignored_by_type"].items():
            ignored_by_type[fault_type] = ignored_by_type.get(fault_type, 0) + int(count)
        if counted["issue_reasons"] is None:
            counted_reasons = None
        elif counted_reasons is not None:
            for reason, count in counted["issue_reasons"].items():
                counted_reasons[reason] = counted_reasons.get(reason, 0) + int(count or 0)
        unreliable_points += sum(
            int(summary.get(key, 0) or 0)
            for key in (
                "infrastructure_error_points",
                "timeout_points",
                "discarded_no_fault_fired",
                "missing_result_points",
                "extra_result_points",
            )
        )
        control = summary.get("control") or {}
        expected = component_profiles[name].expect.control_outcome
        actual = (
            control.get("effective_outcome")
            or control.get("final_boot_outcome")
            or control.get("boot_outcome")
        )
        if actual != expected or int(control.get("issue_count", 0) or 0) > 0:
            control_failures.append(
                "{} expected {} but observed {}".format(name, expected, actual or "missing")
            )

    canonical_issue_points = combined.get("security_issue_points")
    if canonical_issue_points is None:
        # Legacy reports did not preserve point-level union accounting.  Keep
        # the security gate fail-closed without double-counting overlapping
        # component, combined-outcome, and relation observations.
        adverse_combined = sum(
            int(combined.get(key, 0) or 0)
            for key in ("split_brain", "all_failed", "degraded")
        )
        relation_findings = int(
            combined.get("state_relation_violations", 0) or 0
        )
        canonical_issue_points = max(
            issue_points, adverse_combined, relation_findings
        )
    else:
        canonical_issue_points = int(canonical_issue_points or 0)
        if ignored_set:
            combined_rows = result.get("combined_results")
            if isinstance(combined_rows, list):
                # The union count is per combined point; drop the points
                # whose injected fault type is ignored.
                ignored_union_points = sum(
                    1
                    for row in combined_rows
                    if isinstance(row, dict)
                    and row.get("security_issue") is True
                    and normalize_expect_fault_type(row.get("fault_type")) in ignored_set
                )
            else:
                ignored_union_points = component_ignored_points
            canonical_issue_points = max(
                0, canonical_issue_points - ignored_union_points
            )
    control_security_issue_points = int(
        combined.get("control_security_issue_points", 0) or 0
    )
    if result.get("control_invariant_violations") and not control_security_issue_points:
        # Backward-compatible fallback for an older in-memory producer.
        control_security_issue_points = 1
    found_issues = canonical_issue_points > 0
    if control_failures:
        return _decided(
            "FAIL",
            "control_checks",
            "component control checks failed: {}".format("; ".join(control_failures)),
        )
    if control_security_issue_points:
        return _decided(
            "FAIL",
            "control_checks",
            "component control state relation checks failed",
            kind="state_relation",
        )
    if total_planned <= 0:
        return _decided(
            "INCONCLUSIVE",
            "no_points_executed",
            "multi-component campaign planned no fault points",
        )
    if unreliable_points:
        return _decided(
            "INCONCLUSIVE",
            "infrastructure",
            "{} component fault results were incomplete".format(unreliable_points),
            kind="incomplete_results",
        )
    if expectation_requires_findings(profile.expect) and not found_issues:
        return _decided(
            "FAIL",
            "expected_findings_missing",
            "expected to find multi-component issues but found none",
            missing_findings_only=True,
        )
    if expectation_requires_findings(profile.expect):
        missing_reasons = required_issue_reasons_missing(
            getattr(profile.expect, "required_issue_reasons", None), counted_reasons
        )
        if len(missing_reasons) == 1:
            return _decided(
                "FAIL",
                "required_issue_reason_missing",
                "required issue reason {} not found".format(missing_reasons[0]),
                reasons=list(missing_reasons),
            )
        if missing_reasons:
            return _decided(
                "FAIL",
                "required_issue_reason_missing",
                "required issue reasons not found: {}".format(
                    ", ".join(missing_reasons)
                ),
                reasons=list(missing_reasons),
            )
    if (
        not is_exploratory_expectation(profile.expect)
        and not profile.expect.should_find_issues
        and found_issues
    ):
        return _decided(
            "FAIL",
            "sweep_findings",
            "found {} component issues".format(canonical_issue_points),
            issue_points=canonical_issue_points,
        )
    if not found_issues and component_ignored_points > 0:
        return _VerdictState(
            "PASS",
            "0 non-ignored issue points ({} ignored)".format(
                ", ".join(
                    "{} {}".format(count, fault_type)
                    for fault_type, count in sorted(ignored_by_type.items())
                )
                or component_ignored_points
            ),
        )
    return _VerdictState("PASS")


def _multi_component_verdict(
    result: Dict[str, Any],
    profile: ProfileConfig,
) -> str:
    """Return the verdict text of :func:`_multi_component_base_verdict`."""
    return _multi_component_base_verdict(result, profile).text


def assemble_multi_component_verdict(
    result: Dict[str, Any],
    profile: ProfileConfig,
    *,
    fail_on_unclassified_findings: bool = False,
    require_complete_state_search: bool = False,
    allow_empty_corpus: bool = False,
    allow_deferred_corpus_replay: bool = False,
    authorization_review_analysis: Optional[Dict[str, Any]] = None,
    ownership_plan: Any = None,
) -> Tuple[str, List[Dict[str, Any]]]:
    """Assemble a multi-component verdict and the causes that make it non-PASS.

    The component verdict is combined with the same command-line policies,
    authorization review and ownership assessment as a single-component
    audit (``audit_report.assemble_audit_verdict``).
    """
    state = _multi_component_base_verdict(result, profile)
    per_component = result.get("per_component")
    component_summaries = (
        {
            name: data["summary"]
            for name, data in per_component.items()
            if isinstance(data, dict) and isinstance(data.get("summary"), dict)
        }
        if isinstance(per_component, dict)
        else {}
    )
    if fail_on_unclassified_findings:
        _apply_unclassified_finding_policy(
            state,
            sum(
                int(
                    summary.get(
                        "unclassified_findings", summary.get("issue_points", 0)
                    )
                    or 0
                )
                for summary in component_summaries.values()
            ),
        )
    if require_complete_state_search:
        for component_name, summary in sorted(component_summaries.items()):
            cause = complete_state_search_policy_cause(
                summary,
                allow_empty_corpus=allow_empty_corpus,
                allow_deferred_corpus_replay=allow_deferred_corpus_replay,
                component=component_name,
            )
            if cause is None:
                continue
            gated = "FAIL \u2014 complete state-search policy: {}".format(
                cause["reason"]
            )
            if state.status == "PASS":
                state.status = "FAIL"
                state.text = "{} (component {})".format(gated, component_name)
            else:
                state.text = "{} (component {}: {})".format(
                    state.text, component_name, gated
                )
            state.missing_findings_only = False
            state.causes.append(cause)
            break
    _apply_authorization_review(state, authorization_review_analysis)
    _apply_ownership_assessment(state, ownership_plan)
    return state.text, state.causes




def _merge_calibration_expected_exec_hash(
    robot_vars: List[str],
    calibration_exec_hash: str,
    calibration_boot_outcome: Optional[str] = None,
) -> Tuple[List[str], bool]:
    """Use calibration ground-truth exec hash as the expected hash.

    The calibration runs the bootloader cleanly (no faults) and hashes
    the exec slot after boot.  This is the empirical ground truth for
    what a correct operation produces — bootloaders legitimately modify
    the data region during swap (headers, TLVs, status bytes), so the
    file-based hash from ``expected_image`` will not match.

    Only override when the calibration control boot actually succeeded
    (``boot_outcome == 'success'``).  If the calibration boot itself
    was broken (wrong_image, no_boot), the hash reflects incorrect
    behavior and must NOT replace the profile's expected hash.
    """
    if not calibration_exec_hash:
        return robot_vars, False
    # Only trust the calibration hash when the control boot explicitly
    # succeeded.  Missing outcome data is not evidence of a clean baseline.
    if calibration_boot_outcome != "success":
        return robot_vars, False
    # Check whether the profile already declared an expected hash.
    profile_declared = False
    for var in robot_vars:
        key, sep, value = var.partition(":")
        if key == "EXPECTED_EXEC_SHA256" and sep and value:
            profile_declared = True
            break
    if profile_declared:
        return robot_vars, False
    # Populate only an otherwise-undeclared expectation.
    return merge_robot_vars(
        robot_vars,
        ["EXPECTED_EXEC_SHA256:{}".format(calibration_exec_hash)],
    ), True


def _without_hash_bypass(robot_vars: List[str]) -> List[str]:
    """Return clean-control variables with all bypass inputs removed."""
    return [
        value
        for value in robot_vars
        if not value.startswith("HASH_BYPASS_SYMBOLS:")
    ]


def _validate_profile_asset_containment(
    profile: ProfileConfig,
    repo_root: Path,
) -> None:
    """Require every strict-profile runtime asset to stay under repo_root (or built-in runtime)."""
    root = repo_root.resolve(strict=True)
    builtin_root = REPO_ROOT.resolve()

    def validate(raw_path: Optional[str], label: str) -> None:
        if not raw_path:
            return
        with _profile_input_errors():
            candidate = Path(profile.resolve_path(root, raw_path)).resolve(strict=True)
        in_allowed_root = False
        for allowed_root in (root, builtin_root):
            try:
                candidate.relative_to(allowed_root)
                in_allowed_root = True
                break
            except ValueError:
                continue
        if not in_allowed_root:
            raise ProfileError(
                "strict profile asset escapes repository root: {}={}".format(
                    label, raw_path
                )
            )
        if not candidate.is_file():
            raise ProfileError(
                "strict profile asset is not a file: {}={}".format(label, raw_path)
            )

    def validate_one(current: ProfileConfig, prefix: str) -> None:
        validate(current.platform, prefix + "platform")
        validate(current.bootloader_elf, prefix + "bootloader.elf")
        validate(current.firmware_elf, prefix + "firmware_elf")
        validate(current.setup_script, prefix + "setup_script")
        for name, path in current.images.items():
            validate(path, prefix + "images." + name)
        for index, path in enumerate(current.extra_peripherals):
            validate(path, prefix + "extra_peripherals[{}]".format(index))
        if current.state_probe is not None:
            validate(current.state_probe.script, prefix + "state_probe.script")
        for index, path in enumerate(current.invariant_providers):
            validate(path, prefix + "invariant_providers[{}]".format(index))
        validate(current.fuzz_corpus, prefix + "fuzz_corpus")
        if current.residual_image is not None:
            validate(
                current.residual_image.prior_image,
                prefix + "residual_image.prior_image",
            )
        if current.nvs_region is not None:
            validate(current.nvs_region.snapshot, prefix + "nvs_region.snapshot")
        for index, region in enumerate(current.memory.volatile_regions):
            validate(
                region.fill_file,
                prefix + "memory.volatile_regions[{}].fill_file".format(index),
            )
        validate(
            current.fault_sweep.boot_cycle_hook,
            prefix + "fault_sweep.boot_cycle_hook",
        )
        partial_staging = current.fault_sweep.partial_staging
        if isinstance(partial_staging, dict):
            validate(
                partial_staging.get("staging_image"),
                prefix + "fault_sweep.partial_staging.staging_image",
            )
        for phase_index, phase in enumerate(current.update_sequence):
            phase_prefix = prefix + "update_sequence[{}].".format(phase_index)
            validate(phase.setup_script, phase_prefix + "setup_script")
            validate(phase.boot_cycle_hook, phase_prefix + "boot_cycle_hook")
            for name, path in phase.images.items():
                validate(path, phase_prefix + "images." + name)
            for name, path in phase.start_images.items():
                validate(path, phase_prefix + "start_images." + name)

    validate_one(profile, "")
    for index, component in enumerate(profile.component_profiles()):
        validate_one(component, "multi_component[{}].".format(index))


def _requested_zero_fault_points(args: argparse.Namespace) -> bool:
    """Return whether CLI bounds request a zero-point execute sweep."""
    if args.fault_end is None:
        return False
    start = 0 if args.fault_start is None else int(args.fault_start)
    end = int(args.fault_end)
    return end <= start


def _expected_points_outside_requested_range(
    profile: Any,
    fault_start: Optional[int],
    fault_end: Optional[int],
    planned_point_ids: Optional[set[str]] = None,
    requested_point_ids: Optional[set[str]] = None,
    request_narrowed: Optional[bool] = None,
) -> List[str]:
    """Return configured exact cuts omitted by an explicitly narrowed request."""
    expectations = getattr(getattr(profile, "expect", None), "points", {}) or {}
    if request_narrowed is None:
        request_narrowed = fault_start is not None or fault_end is not None
    if not expectations or not request_narrowed:
        return []
    if requested_point_ids is not None:
        universe = set(planned_point_ids or ())
        requested = set(requested_point_ids)
        return sorted(
            str(point_id)
            for point_id in expectations
            if str(point_id) in universe and str(point_id) not in requested
        )
    start = 0 if fault_start is None else int(fault_start)
    end = None if fault_end is None else int(fault_end)
    excluded = []
    for point_id in expectations:
        if planned_point_ids is not None and str(point_id) not in planned_point_ids:
            continue
        match = re.fullmatch(r"[we]\[([0-9]+)\]", str(point_id))
        if match is None:
            continue
        index = int(match.group(1))
        if index < start or (end is not None and index >= end):
            excluded.append(str(point_id))
    return sorted(excluded)


def _assert_expected_points_failed(
    args: argparse.Namespace, summaries: Iterable[Dict[str, Any]]
) -> bool:
    """Return whether exact-cut failures must force an assertion exit."""
    if not bool(vars(args).get("assert_expected_points", False)):
        return False
    return any(
        isinstance(summary, dict)
        and bool(summary.get("expected_points_error"))
        for summary in summaries
    )


def _fault_plan_exact_point_ids(plan: Any) -> set[str]:
    fault_points = list(getattr(plan, "fault_points", ()) or ())
    fault_types = getattr(plan, "fault_types_list", None)
    if fault_types is None:
        fault_types = ["w"] * len(fault_points)
    result = set()
    for point, fault_type in zip(fault_points, fault_types):
        operation = operation_kind_for_fault_type(fault_type) or "program"
        if operation in ("program", "erase"):
            result.add("{}[{}]".format("e" if operation == "erase" else "w", int(point)))
    return result


def _profile_requests_zero_fault_points(max_writes: object) -> bool:
    """Return whether the profile explicitly requests a control-only execute run."""
    if isinstance(max_writes, str):
        if max_writes.strip().lower() == "auto":
            return False
        try:
            return int(max_writes, 0) <= 0
        except ValueError:
            return False
    try:
        return int(max_writes) <= 0
    except (TypeError, ValueError):
        return False


def _observed_image_loads(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    loads: List[Dict[str, Any]] = []
    for row in rows:
        for entry in row.pop("image_loads", []):
            if entry not in loads:
                loads.append(entry)
    return loads


def _report_provenance(profile: ProfileConfig, repo_root: Path) -> Dict[str, Any]:
    """Return report provenance, including only explicitly declared target data.

    ``git_metadata`` identifies the audit tool checkout.  Target source
    provenance is separate because the target artifact may have been built in
    another checkout (or before a containerized run); never derive it from a
    runtime path.
    """
    metadata = git_metadata(repo_root)
    result: Dict[str, Any] = {"git": metadata}
    profile_fields = getattr(profile, "__dict__", None)
    resolved_bases = getattr(profile, "resolved_base_profiles", None)
    if (
        isinstance(profile_fields, dict)
        and "resolved_base_profiles" not in profile_fields
    ):
        resolved_bases = None
    if isinstance(resolved_bases, list) and resolved_bases:
        result["resolved_base_profiles"] = [dict(item) for item in resolved_bases]
    target_revision_override = getattr(profile, "_target_revision_override", None)
    if (
        isinstance(profile_fields, dict)
        and "_target_revision_override" not in profile_fields
    ):
        target_revision_override = None
    if target_revision_override is not None:
        result["target_source"] = {"revision": str(target_revision_override)}
        result["target_revision"] = str(target_revision_override)
        return result
    target_source = getattr(profile, "target_source", None)
    # Bare mocks synthesize every missing attribute. Treat one of those as
    # absent, while rejecting an explicitly assigned malformed value on a
    # real profile object instead of silently dropping provenance.
    if target_source is None or (
        isinstance(profile_fields, dict) and "target_source" not in profile_fields
    ):
        if isinstance(profile, ProfileConfig):
            revision = metadata.get("commit")
            if revision and revision != "unavailable":
                if metadata.get("dirty") == "true":
                    revision += "-dirty"
                result["target_source"] = {"revision": revision}
                result["target_revision"] = revision
        return result
    if isinstance(target_source, TargetSourceConfig):
        result["target_source"] = target_source.to_dict()
        return result
    if isinstance(target_source, dict):
        if not target_source or set(target_source) - {"name", "repository", "revision"}:
            raise TypeError("profile.target_source must be a valid target-source mapping")
        if not isinstance(target_source.get("revision"), str) or not target_source["revision"].strip():
            raise TypeError("profile.target_source.revision must be a non-empty string")
        for field_name in ("name", "repository"):
            if field_name in target_source and not isinstance(target_source[field_name], str):
                raise TypeError("profile.target_source.{} must be a string".format(field_name))
        result["target_source"] = dict(target_source)
        return result
    raise TypeError("profile.target_source must be TargetSourceConfig or mapping")


def _report_emulation_provenance(
    profile: ProfileConfig,
    evaluation_mode: Optional[str] = None,
) -> Dict[str, bool]:
    eff_mode = (
        str(evaluation_mode).strip().lower()
        if evaluation_mode
        else str(getattr(getattr(profile, "fault_sweep", None), "evaluation_mode", "") or "execute").strip().lower()
    )
    adv = bool(
        eff_mode == "execute"
        and getattr(profile, "emulation_advance_immediately", True)
    )
    return {"advance_immediately": adv}


def _write_trigger_discovery_failure(
    *,
    args: argparse.Namespace,
    profile: ProfileConfig,
    repo_root: Path,
    report_artifacts_dir: str,
    discovery: TriggerDiscoveryResult,
) -> bool:
    uniform_err = discovery.uniform_infrastructure_error()
    if uniform_err is not None:
        print("ERROR: {}".format(uniform_err), file=sys.stderr)
        verdict = "ERROR \u2014 {}".format(uniform_err)
        checks: List[str] = []
    else:
        verdict = "INCONCLUSIVE — could not trigger firmware update."
        checks = [
            "Is the staging image valid for this bootloader? (header, signature, version)",
            "Do the declared slots match the bootloader's compiled flash map and erase-sector layout?",
            "Does the bootloader require a different trigger mechanism?",
        ]
    payload: Dict[str, Any] = {
        "engine": "renode-test",
        "profile": profile.name,
        "profile_path": str(profile.profile_path) if profile.profile_path else None,
        "project_root": str(Path(repo_root).resolve()),
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "schema_version": profile.schema_version,
        "verdict": verdict,
        **(
            {
                "error": {
                    "message": uniform_err,
                    "exit_status": None,
                    "log_path": None,
                }
            }
            if uniform_err is not None
            else {}
        ),
        "summary": {
            "trigger_discovery": discovery.to_summary(),
            **({"verdict_status": "error"} if uniform_err is not None else {}),
        },
        "expect": {
            "should_find_issues": profile.expect.should_find_issues,
            "mode": profile.expect.mode,
        },
        "calibration": {
            "performed": False,
            "source": "trigger_discovery_failed",
            "writes": 0,
            "erases": 0,
            "coverage": None,
        },
        "trigger_discovery": {
            **discovery.to_summary(),
            "checks": checks,
        },
        "execution": {
            "run_utc": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "campaign_command": " ".join(shlex.quote(a) for a in (["python3"] + sys.argv)),
            "artifacts_dir": report_artifacts_dir,
            "workers": _resolve_effective_workers(args, profile),
        },
        "emulation": _report_emulation_provenance(profile),
        **_report_provenance(profile, repo_root),
    }
    attach_security_aggregate(payload)
    write_audit_report(args, payload, profile, repo_root)
    _emit_audit_output(
        args,
        profile.name,
        verdict,
        {
            "profile": profile.name,
            "verdict": verdict,
            "summary": payload["summary"],
        },
    )
    return uniform_err is not None


def _selected_trigger_target_boot_evidence(
    discovery: Optional[TriggerDiscoveryResult],
) -> Optional[Dict[str, Any]]:
    """Return selected trace-less target-boot evidence for the final report.

    Trigger discovery may select a calibration that proves the configured
    target boot from halted-state content/signals without a bounded NVM trace.
    Keep that evidence distinct from the report's trace coverage field: a
    target-boot proof does not imply that write/erase addresses were traced.
    """
    if discovery is None:
        return None
    for attempt in getattr(discovery, "attempts", []) or []:
        if not getattr(attempt, "selected", False):
            continue
        coverage = getattr(attempt, "coverage", None)
        if not isinstance(coverage, dict):
            return None
        if coverage.get("status") != "verified_target_boot":
            return None
        # Preserve the discovery record verbatim, including the original
        # trace status/reason, while publishing it under an explicitly
        # separate calibration-report field.
        return dict(coverage)
    return None


def _write_geometry_preflight_failure(
    *,
    args: argparse.Namespace,
    profile: ProfileConfig,
    repo_root: Path,
    geometry: Dict[str, Any],
) -> None:
    reason = "geometry preflight mismatch: {}".format(
        geometry.get("reason") or "compiled map differs from profile"
    )
    verdict = "INCONCLUSIVE — {}".format(reason)
    payload = {
        "engine": "renode-test",
        "profile": profile.name,
        "profile_path": str(profile.profile_path) if profile.profile_path else None,
        "project_root": str(Path(repo_root).resolve()),
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "schema_version": profile.schema_version,
        "verdict": verdict,
        "summary": {
            "verdict_causes": [_verdict_cause("geometry_preflight", reason)],
            "geometry_preflight": geometry,
        },
        "expect": {
            "should_find_issues": profile.expect.should_find_issues,
            "mode": profile.expect.mode,
        },
        "execution": {
            "run_utc": dt.datetime.now(dt.timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
        },
        "emulation": _report_emulation_provenance(profile),
        **_report_provenance(profile, repo_root),
    }
    attach_security_aggregate(payload)
    write_audit_report(args, payload, profile, repo_root)
    _emit_audit_output(
        args,
        profile.name,
        verdict,
        {
            "profile": profile.name,
            "verdict": verdict,
            "summary": payload["summary"],
        },
    )


def _mark_path_action(action: argparse.Action) -> argparse.Action:
    """Tag a string-typed parser option as accepting a filesystem path."""
    setattr(action, "_tardigrade_is_path", True)
    return action


def path_option_strings(
    parser: Optional[argparse.ArgumentParser] = None,
) -> set[str]:
    """Return every option string on the audit parser whose value is a filesystem path."""
    target = parser if parser is not None else build_arg_parser()
    options: set[str] = set()
    for action in target._actions:
        if not action.option_strings:
            continue
        if action.type is Path or getattr(action, "_tardigrade_is_path", False):
            options.update(action.option_strings)
    return options


def build_arg_parser(prog: Optional[str] = None) -> argparse.ArgumentParser:
    from cli_option_specs import SHARED_AUDIT_OPTION_HELP, format_command_epilog

    parser = argparse.ArgumentParser(
        prog=prog,
        description="Profile-driven bootloader fault-injection audit.",
        allow_abbrev=False,
        epilog=format_command_epilog("audit"),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--check-only", action="store_true",
        help="Validate the effective audit inputs without starting Renode or writing files.",
    )
    _mark_path_action(
        parser.add_argument(
            "--profile", action="append", required=True,
            help=SHARED_AUDIT_OPTION_HELP["--profile"],
        )
    )
    _mark_path_action(
        parser.add_argument(
            "--output", action="append", default=None,
            help=SHARED_AUDIT_OPTION_HELP["--output"],
        )
    )
    parser.add_argument(
        "--output-dir", type=Path, default=None,
        help=SHARED_AUDIT_OPTION_HELP["--output-dir"],
    )
    parser.add_argument(
        "--peripheral-cache-dir", type=Path, default=None,
        help=SHARED_AUDIT_OPTION_HELP["--peripheral-cache-dir"],
    )
    parser.add_argument(
        "--resume-state-search", metavar="CHECKPOINT", type=Path,
        help=SHARED_AUDIT_OPTION_HELP["--resume-state-search"],
    )
    parser.add_argument(
        "--corpus", type=Path,
        help=SHARED_AUDIT_OPTION_HELP["--corpus"],
    )
    parser.add_argument(
        "--corpus-output", type=Path, default=None,
        help=SHARED_AUDIT_OPTION_HELP["--corpus-output"],
    )
    from clause_mapping import load_mapping
    parser.add_argument(
        "--clause-map", type=Path,
        help=SHARED_AUDIT_OPTION_HELP["--clause-map"],
    )
    add_report_options(parser)
    parser.add_argument(
        "--evaluation-mode",
        choices=("state", "execute"),
        default=None,
        help=(
            "Fault evaluation mode: state (fast Python simulation) or execute (CPU boot). "
            "Overrides profile fault_sweep.evaluation_mode. Default: the profile's "
            "evaluation_mode, else execute on executable platforms and state on pure "
            "NVMemory platforms."
        ),
    )
    parser.add_argument(
        "--renode-test",
        default=DEFAULT_RENODE_TEST,
        help=SHARED_AUDIT_OPTION_HELP["--renode-test"],
    )
    _mark_path_action(
        parser.add_argument(
            "--renode-remote-server-dir", default=None,
            help=(
                "Optional directory containing the renode remote-server binary "
                "(default from RENODE_REMOTE_SERVER_DIR if set)."
            ),
        )
    )
    _mark_path_action(
        parser.add_argument("--robot-suite", help="Robot suite path. Defaults to the bundled OTA suite.")
    )
    parser.add_argument(
        "--robot-var", action="append", default=[], metavar="KEY:VALUE",
        help="Extra Robot variable (repeatable).",
    )
    parser.add_argument(
        "--quick", action="store_true",
        help="Run a smoke subset (first, middle, last distinct first-cut states where modeled).",
    )
    parser.add_argument(
        "--fault-step", type=int, default=1,
        help="Step between fault points (default: 1 = test every write).",
    )
    parser.add_argument(
        "--fault-start", type=int, default=None,
        help="First fault point to test (default: 0).",
    )
    parser.add_argument(
        "--fault-end", type=int, default=None,
        help="Stop before this fault point (exclusive; default: max_writes).",
    )
    parser.add_argument(
        "--max-cuts",
        type=int,
        default=None,
        help=SHARED_AUDIT_OPTION_HELP["--max-cuts"],
    )
    parser.add_argument(
        "--full-first-cut-states",
        action="store_true",
        default=False,
        help=(
            "Include full candidate representatives and cut maps in "
            "report['first_cut_states'] even when --max-cuts samples a subset."
        ),
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=None,
        help=SHARED_AUDIT_OPTION_HELP["--results-dir"],
    )
    parser.add_argument(
        "--point-budget-s",
        type=float,
        default=None,
        help=SHARED_AUDIT_OPTION_HELP["--point-budget-s"],
    )
    parser.add_argument(
        "--control-budget-s",
        type=float,
        default=None,
        help=SHARED_AUDIT_OPTION_HELP["--control-budget-s"],
    )
    parser.add_argument(
        "--sweep-deadline-s",
        type=float,
        default=None,
        help=(
            "Optional shared wall-clock budget in seconds across sweep chunks "
            "and fallback retries (falls back to OTA_SWEEP_DEADLINE_S)."
        ),
    )
    parser.add_argument(
        "--sweep-deadline-reserve-s",
        type=float,
        default=None,
        help=(
            "Seconds reserved from --sweep-deadline-s for report assembly and "
            "serialization (default: 30s; falls back to OTA_SWEEP_DEADLINE_RESERVE_S)."
        ),
    )
    parser.add_argument(
        "--target-revision",
        default=None,
        help=SHARED_AUDIT_OPTION_HELP["--target-revision"],
    )
    parser.add_argument(
        "--fail-on-unclassified-findings",
        action="store_true",
        help=SHARED_AUDIT_OPTION_HELP["--fail-on-unclassified-findings"],
    )
    parser.add_argument(
        "--require-complete-state-search",
        action="store_true",
        help=SHARED_AUDIT_OPTION_HELP["--require-complete-state-search"],
    )
    parser.add_argument(
        "--allow-empty-corpus",
        action="store_true",
        help=SHARED_AUDIT_OPTION_HELP["--allow-empty-corpus"],
    )
    parser.add_argument(
        "--allow-deferred-corpus-replay",
        action="store_true",
        help=SHARED_AUDIT_OPTION_HELP["--allow-deferred-corpus-replay"],
    )
    parser.add_argument(
        "--require-expected-points",
        action="store_true",
        help=SHARED_AUDIT_OPTION_HELP["--require-expected-points"],
    )
    parser.add_argument(
        "--assert-expected-points",
        action="store_true",
        help=SHARED_AUDIT_OPTION_HELP["--assert-expected-points"],
    )
    parser.add_argument(
        "--keep-run-artifacts",
        action="store_true",
        help="Retain per-run Renode logs and Robot artifacts under <--results-dir, else <repo-root>/results>/audit_runs/.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Print full Python tracebacks on profile or infrastructure errors.",
    )
    parser.add_argument(
        "--summary-json",
        action="store_true",
        help="Print the run summary JSON block to stdout after writing --output.",
    )
    parser.add_argument(
        "--no-control", action="store_true",
        help="Skip automatic unfaulted control run.",
    )
    parser.add_argument(
        "--no-assert-control-boots", action="store_true",
        help=(
            "Disable the post-sweep control-boot exit assertion (does not "
            "disable the pre-sweep clean-control outcome gate that aborts "
            "fault dispatch when the clean control fails)."
        ),
    )
    parser.add_argument(
        "--no-assert-verdict", action="store_true",
        help="Disable verdict assertion (still writes summary and report).",
    )
    class _ExplicitWorkersAction(argparse.Action):
        def __call__(self, parser_obj, namespace, values, option_string=None):
            raw = str(values).strip().lower()
            if raw in ("profile", "auto"):
                setattr(namespace, self.dest, 1)
                setattr(namespace, "_workers_explicit", False)
                setattr(namespace, "_workers_sentinel", raw)
                return
            try:
                parsed = int(raw, 10)
            except ValueError:
                parser_obj.error(
                    "--workers must be an integer between 1 and 64, or 'profile'/'auto'"
                )
            setattr(namespace, self.dest, parsed)
            setattr(namespace, "_workers_explicit", True)
            setattr(namespace, "_workers_sentinel", None)

    parser.add_argument(
        "--workers", default=1, action=_ExplicitWorkersAction,
        help=(
            "Number of parallel Renode instances (1-64), 'auto' for memory-aware sizing "
            "(caps to floor(limit * 0.85 / per-worker calibration peak)), or 'profile' to "
            "defer to the profile setting (default: the profile's workers, else 1)."
        ),
    )
    parser.add_argument(
        "--torn-word-mode",
        action="append",
        default=[],
        metavar="MODE[,MODE...]",
        help=(
            "Override the profile's torn-word mode (repeatable or comma-separated, "
            "for example --torn-word-mode untouched or --torn-word-mode untouched,corrupted)."
        ),
    )
    parser.add_argument(
        "--shard-count",
        type=int,
        default=None,
        help="Override fault_sweep.phase2_fault.state_search.shard_count.",
    )
    parser.add_argument(
        "--shard-index",
        type=int,
        default=None,
        help="Override fault_sweep.phase2_fault.state_search.shard_index.",
    )
    parser.add_argument(
        "--rotation-count",
        type=int,
        default=None,
        help=(
            "Override fault_sweep.cut_rotation.count: the number of runs that "
            "together take every program and erase cut under every torn-word mode."
        ),
    )
    parser.add_argument(
        "--rotation-index",
        type=int,
        default=None,
        help=(
            "Override fault_sweep.cut_rotation.index: which run of the rotation "
            "this is (0 to count-1)."
        ),
    )
    parser.add_argument(
        "--replay-only",
        action="store_true",
        help="Override fault_sweep.phase2_fault.state_search.replay_only=true (sets samples=0).",
    )
    parser.add_argument(
        "--plan-only",
        action="store_true",
        help="Override fault_sweep.phase2_fault.state_search.plan_only=true.",
    )
    parser.add_argument(
        "--max-batch-points",
        type=int,
        default=None,
        help=(
            "Maximum fault points per Renode batch session (0 = auto; "
            "default from OTA_MAX_BATCH_POINTS or 0). "
            "For execute mode without trace replay, auto defaults to 4."
        ),
    )
    parser.add_argument(
        "--no-trace-replay", action="store_true",
        help="Disable trace replay optimization; force full CPU execution for every fault point.",
    )
    parser.add_argument(
        "--allow-mcuboot-state-evaluator",
        action="store_true",
        help=(
            "Opt into the experimental MCUboot bulk-write state evaluator. "
            "Disabled by default; use real CPU execution unless explicitly enabled."
        ),
    )
    parser.add_argument(
        "--no-hash-bypass", action="store_true",
        help="Disable sweep-only hash validation bypass; run full crypto in emulation (slower but hyper-realistic).",
    )
    parser.add_argument(
        "--progress-stall-timeout-s",
        type=float,
        default=None,
        help=(
            "No-progress timeout forwarded to runtime .resc. "
            "Set <=0 to disable. Overrides profile fault_sweep.progress_stall_timeout_s; "
            "otherwise falls back to OTA_PROGRESS_STALL_TIMEOUT_S or 20."
        ),
    )
    parser.add_argument(
        "--explain-multi-fault-plan",
        action="store_true",
        help=(
            "Explain the generated multi-fault plan and skip executing the "
            "multi-fault sweep."
        ),
    )
    _mark_path_action(
        parser.add_argument(
            "--fuzz-crash-dir",
            default="",
            help=(
                "Directory of fuzzer crash inputs to auto-convert into regression "
                "profiles and audit alongside the main profile."
            ),
        )
    )
    _mark_path_action(
        parser.add_argument(
            "--repo-root",
            default="",
            help=SHARED_AUDIT_OPTION_HELP["--repo-root"],
        )
    )
    parser.add_argument(
        "--strict-profile",
        action="store_true",
        help="Reject unknown profile fields, unsafe paths, and missing observable success criteria.",
    )
    _mark_path_action(
        parser.add_argument(
            "--authorization-review-trace", "--trace",
            dest="authorization_review_traces", action="append", default=[],
            metavar="PATH",
            help="Authorization-review trace JSON (repeatable; requires authorization_review).",
        )
    )
    _mark_path_action(
        parser.add_argument(
            "--reuse-calibration",
            default="",
            metavar="PATH",
            help=(
                "Reuse a matching calibration cache JSON file or save a fresh "
                "calibration. The key covers platform descriptions reached through "
                "using and script includes. The runner identity covers installed "
                "files. If the audit cannot determine an input path, it skips "
                "caching or refuses a pinned cache."
            ),
        )
    )
    parser.add_argument(
        "--reuse-calibration-sha256",
        default="",
        metavar="SHA256",
        help=(
            "Require --reuse-calibration to match this exact SHA-256 before "
            "loading it. Use this when the cache crosses a trust boundary."
        ),
    )
    parser.add_argument(
        "--trust-unsigned-calibration-cache",
        action="store_true",
        help=(
            "Load an existing cache without a trusted digest. Only use for a "
            "local cache that untrusted writers cannot modify."
        ),
    )
    parser.add_argument(
        "--recalibrate-on-unauthenticated-cache",
        action="store_true",
        help=(
            "When --reuse-calibration points to an existing cache whose HMAC "
            "cannot be verified (for example across disposable containers with "
            "an ephemeral HOME) and --reuse-calibration-sha256 is not set, "
            "warn, discard the unauthenticated cache, and run a fresh "
            "calibration instead of aborting. Never trusts unverified cache "
            "contents and never overrides --reuse-calibration-sha256."
        ),
    )
    parser.add_argument(
        "--initial-state",
        default="",
        help=argparse.SUPPRESS,
    )
    return parser


def validate_parsed_args(
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
) -> argparse.Namespace:
    from clause_mapping import load_mapping

    raw_profiles = (
        list(args.profile)
        if isinstance(args.profile, list)
        else ([args.profile] if args.profile else [])
    )
    raw_outputs = (
        list(args.output)
        if isinstance(args.output, list)
        else ([args.output] if args.output else [])
    )
    args.profiles = [str(p) for p in raw_profiles]
    args.outputs = [str(o) for o in raw_outputs] if raw_outputs else None
    if args.outputs and args.output_dir is not None:
        parser.error("--output and --output-dir are mutually exclusive")
    if not args.outputs and args.output_dir is None and not args.check_only:
        parser.error("either --output or --output-dir is required")
    if args.outputs:
        if len(args.outputs) != len(args.profiles):
            parser.error(
                "--output must be specified once per --profile "
                "(got {} output(s) for {} profile(s))".format(
                    len(args.outputs), len(args.profiles)
                )
            )
        seen_outputs = set()
        for out_path in args.outputs:
            resolved_out = Path(out_path).resolve()
            if resolved_out in seen_outputs:
                parser.error("--output paths must be distinct: {}".format(out_path))
            seen_outputs.add(resolved_out)
    if len(args.profiles) > 1:
        if args.resume_state_search:
            parser.error(
                "--resume-state-search cannot be combined with multiple --profile flags"
            )
        if args.initial_state:
            parser.error(
                "--initial-state cannot be combined with multiple --profile flags"
            )
        for fmt in FORMATS:
            if getattr(args, fmt, None):
                parser.error(
                    "--{} cannot be combined with multiple --profile flags".format(fmt)
                )
    args.profile = args.profiles[0]
    args.output = args.outputs[0] if (args.outputs and len(args.outputs) == 1) else None

    validate_report_paths(
        parser,
        args,
        [*args.profiles, args.resume_state_search, args.clause_map, args.corpus, args.corpus_output],
    )
    output_resolved_set = {Path(o).resolve() for o in (args.outputs or ())}
    if args.clause_map:
        if args.clause_map.resolve() in output_resolved_set:
            parser.error("--output must be distinct from --clause-map")
        try:
            args.clause_mapping = load_mapping(args.clause_map)
        except ValueError as exc:
            parser.error(str(exc))
    if args.resume_state_search and args.resume_state_search.resolve() in output_resolved_set:
        parser.error("--output must be distinct from --resume-state-search")
    if args.corpus and args.corpus.resolve() in output_resolved_set:
        parser.error("--output must be distinct from --corpus")
    if args.corpus_output and args.corpus_output.resolve() in output_resolved_set:
        parser.error("--output must be distinct from --corpus-output")
    if args.workers < 1 or args.workers > 64:
        parser.error("--workers must be between 1 and 64, or 'profile'/'auto'")
    if args.shard_count is not None and args.shard_count < 1:
        parser.error("--shard-count must be positive")
    if args.shard_index is not None and args.shard_index < 0:
        parser.error("--shard-index must be non-negative")
    if (
        args.shard_count is not None
        and args.shard_index is not None
        and args.shard_index >= args.shard_count
    ):
        parser.error("--shard-index must be less than --shard-count")
    if args.rotation_count is not None and args.rotation_count < 1:
        parser.error("--rotation-count must be positive")
    if args.rotation_index is not None and args.rotation_index < 0:
        parser.error("--rotation-index must be non-negative")
    if (
        args.rotation_count is not None
        and args.rotation_index is not None
        and args.rotation_index >= args.rotation_count
    ):
        parser.error("--rotation-index must be less than --rotation-count")
    if args.fault_step < 1:
        parser.error("--fault-step must be at least 1")
    from env_options import (
        EnvOptionError,
        parse_env_float,
        parse_env_int,
        validate_command_env,
    )
    from renode_runner import (
        parse_sweep_deadline_reserve_seconds,
        parse_sweep_deadline_seconds,
        validate_sweep_deadline_budget,
    )

    try:
        validate_command_env("audit")
        if args.max_batch_points is None:
            args.max_batch_points = parse_env_int(
                "OTA_MAX_BATCH_POINTS", default=0, min_value=0
            )
        args._progress_stall_explicit = args.progress_stall_timeout_s is not None
        if args.progress_stall_timeout_s is None:
            env_stall_timeout = parse_env_float(
                "OTA_PROGRESS_STALL_TIMEOUT_S", default=None
            )
            args._progress_stall_env_explicit = env_stall_timeout is not None
            args.progress_stall_timeout_s = (
                env_stall_timeout if env_stall_timeout is not None else 20.0
            )
        else:
            args._progress_stall_env_explicit = False
        if args.renode_remote_server_dir is None:
            args.renode_remote_server_dir = os.environ.get(
                "RENODE_REMOTE_SERVER_DIR", ""
            )
    except (EnvOptionError, RuntimeError, ValueError) as exc:
        parser.error(str(exc))

    if args.max_batch_points < 0 or args.max_batch_points > 100000:
        parser.error("--max-batch-points must be between 0 and 100000")
    if args.fault_start is not None and args.fault_start < 0:
        parser.error("--fault-start must be non-negative")
    if args.fault_end is not None and args.fault_end < 0:
        parser.error("--fault-end must be non-negative")
    if args.max_cuts is not None and args.max_cuts < 1:
        parser.error("--max-cuts must be positive")
    if args.point_budget_s is not None and (
        not math.isfinite(args.point_budget_s) or args.point_budget_s <= 0
    ):
        parser.error("--point-budget-s must be a finite positive number")
    if args.control_budget_s is not None and (
        not math.isfinite(args.control_budget_s) or args.control_budget_s <= 0
    ):
        parser.error("--control-budget-s must be a finite positive number")
    if args.sweep_deadline_s is not None and (
        not math.isfinite(args.sweep_deadline_s) or args.sweep_deadline_s <= 0
    ):
        parser.error("--sweep-deadline-s must be a finite positive number")
    if args.sweep_deadline_reserve_s is not None and (
        not math.isfinite(args.sweep_deadline_reserve_s)
        or args.sweep_deadline_reserve_s < 0
    ):
        parser.error("--sweep-deadline-reserve-s must be a finite non-negative number")
    try:
        effective_deadline_s = (
            float(args.sweep_deadline_s)
            if args.sweep_deadline_s is not None
            else parse_sweep_deadline_seconds()
        )
        effective_reserve_s = (
            float(args.sweep_deadline_reserve_s)
            if args.sweep_deadline_reserve_s is not None
            else parse_sweep_deadline_reserve_seconds()
        )
        validate_sweep_deadline_budget(effective_deadline_s, effective_reserve_s)
    except (EnvOptionError, RuntimeError, ValueError) as exc:
        parser.error(str(exc))
    if not math.isfinite(args.progress_stall_timeout_s):
        parser.error("--progress-stall-timeout-s must be a finite number")
    if args.target_revision is not None and not args.target_revision.strip():
        parser.error("--target-revision must not be empty")
    if args.reuse_calibration_sha256:
        digest = args.reuse_calibration_sha256.strip().lower()
        if not args.reuse_calibration:
            parser.error("--reuse-calibration-sha256 requires --reuse-calibration")
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            parser.error("--reuse-calibration-sha256 must be 64 hexadecimal characters")
        args.reuse_calibration_sha256 = digest
    if args.trust_unsigned_calibration_cache and not args.reuse_calibration:
        parser.error(
            "--trust-unsigned-calibration-cache requires --reuse-calibration"
        )
    if (
        args.recalibrate_on_unauthenticated_cache
        and not args.reuse_calibration
    ):
        parser.error(
            "--recalibrate-on-unauthenticated-cache requires --reuse-calibration"
        )
    return args


def parse_args(
    argv: Optional[List[str]] = None,
    prog: Optional[str] = None,
) -> argparse.Namespace:
    parser = build_arg_parser(prog=prog)
    args = parser.parse_args(argv)
    return validate_parsed_args(parser, args)


def _resolve_worker_request(
    args: argparse.Namespace,
    profile: ProfileConfig,
) -> Tuple[str, Optional[int]]:
    """Return ``(mode, requested_workers)`` before memory-limit capping."""
    if getattr(args, "_workers_explicit", False):
        return "explicit", max(1, int(args.workers))
    search_cfg = profile.fault_sweep.phase2_fault.state_search
    if search_cfg.enabled and (search_cfg.replay_only or search_cfg.plan_only):
        return "explicit", 1

    sentinel = getattr(args, "_workers_sentinel", None)
    if sentinel == "auto":
        if search_cfg.enabled:
            raw_ss = getattr(search_cfg, "workers", 1)
            if isinstance(raw_ss, str) and raw_ss.strip().lower() == "auto":
                return "auto", None
            ss_int = max(1, int(raw_ss or 1))
            return "auto", (ss_int if ss_int > 1 else None)
        fs_workers = getattr(profile.fault_sweep, "workers", None)
        if isinstance(fs_workers, str) and fs_workers.strip().lower() == "auto":
            return "auto", None
        if fs_workers is not None:
            fs_int = max(1, int(fs_workers))
            return "auto", (fs_int if fs_int > 1 else None)
        return "auto", None

    if search_cfg.enabled:
        raw_ss = getattr(search_cfg, "workers", 1)
        if isinstance(raw_ss, str) and raw_ss.strip().lower() == "auto":
            return "auto", None
        return "explicit", max(1, int(raw_ss or 1))
    fs_workers = getattr(profile.fault_sweep, "workers", None)
    if isinstance(fs_workers, str) and fs_workers.strip().lower() == "auto":
        return "auto", None
    if fs_workers is not None:
        return "explicit", max(1, int(fs_workers))
    return "explicit", max(1, int(args.workers))


def _resolve_worker_sizing_policy(
    args: argparse.Namespace,
    profile: ProfileConfig,
) -> Tuple[str, Optional[int], Optional[int], float, float]:
    """Return ``(mode, requested_workers, profile_max_workers, headroom, growth_factor)``."""
    mode, requested = _resolve_worker_request(args, profile)
    search_cfg = profile.fault_sweep.phase2_fault.state_search
    if search_cfg.enabled and (search_cfg.replay_only or search_cfg.plan_only):
        return (
            mode,
            requested,
            None,
            DEFAULT_MEMORY_HEADROOM,
            DEFAULT_MEMORY_GROWTH_FACTOR,
        )

    active_cfg = search_cfg if search_cfg.enabled else profile.fault_sweep
    raw_headroom = getattr(active_cfg, "worker_memory_headroom", None)
    headroom = (
        float(raw_headroom)
        if raw_headroom is not None
        else DEFAULT_MEMORY_HEADROOM
    )
    raw_growth = getattr(active_cfg, "worker_memory_growth_factor", None)
    growth_factor = (
        float(raw_growth)
        if raw_growth is not None
        else DEFAULT_MEMORY_GROWTH_FACTOR
    )
    if getattr(args, "_workers_explicit", False) or mode != "auto":
        return mode, requested, None, headroom, growth_factor

    raw_max = getattr(active_cfg, "max_workers", None)
    profile_max = (
        int(raw_max)
        if (isinstance(raw_max, int) and not isinstance(raw_max, bool) and raw_max >= 1)
        else None
    )
    return mode, requested, profile_max, headroom, growth_factor


def _reused_worker_session_resident_bytes(
    *,
    audit_session: Optional[Any],
    use_persistent_session: bool,
    zero_point_execute_request: bool,
    search_config: Any,
    fault_types_list: Optional[List[str]],
) -> Optional[int]:
    """Return live process-tree RSS of a calibration session reused as worker 0."""
    if (
        not use_persistent_session
        or zero_point_execute_request
        or audit_session is None
        or not bool(getattr(audit_session, "is_alive", False))
        or search_config is None
        or not bool(getattr(search_config, "enabled", False))
        or bool(getattr(search_config, "plan_only", False))
        or bool(getattr(search_config, "replay_only", False))
        or fault_types_list != ["rs"]
        or not (
            hasattr(audit_session, "enter_rs_worker")
            and hasattr(audit_session, "finish_rs_worker")
        )
    ):
        return None
    reader = getattr(audit_session, "current_rss_bytes", None)
    if callable(reader):
        rss = reader()
    else:
        proc = getattr(audit_session, "_proc", None)
        pid = getattr(proc, "pid", None)
        rss = (
            tree_rss_bytes(pid)
            if (isinstance(pid, int) and not isinstance(pid, bool) and pid > 0)
            else 0
        )
    if isinstance(rss, int) and not isinstance(rss, bool) and rss > 0:
        return int(rss)
    return None


def _resolve_effective_workers_decision(
    args: argparse.Namespace,
    profile: ProfileConfig,
    *,
    per_worker_peak_bytes: Optional[int] = None,
    headroom: Optional[float] = None,
    growth_factor: Optional[float] = None,
    cgroup_dir: Optional[Path] = None,
    cpu_count: Optional[int] = None,
    available_memory_bytes: Optional[int] = None,
    reused_worker_resident_bytes: Optional[int] = None,
    missing_calibration_peak: bool = False,
) -> WorkerSizingDecision:
    mode, requested, profile_max, profile_headroom, profile_growth = (
        _resolve_worker_sizing_policy(args, profile)
    )
    effective_headroom = profile_headroom if headroom is None else float(headroom)
    effective_growth = profile_growth if growth_factor is None else float(growth_factor)
    return resolve_worker_count(
        mode=mode,
        requested_workers=requested,
        profile_max_workers=profile_max,
        per_worker_peak_bytes=per_worker_peak_bytes,
        headroom=effective_headroom,
        growth_factor=effective_growth,
        cgroup_dir=cgroup_dir,
        cpu_count=cpu_count,
        available_memory_bytes=available_memory_bytes,
        reused_worker_resident_bytes=reused_worker_resident_bytes,
        missing_calibration_peak=missing_calibration_peak,
    )


def _should_recalibrate_peakless_cache(
    args: argparse.Namespace,
    profile: ProfileConfig,
    cal: Any,
    cache_path: str,
) -> Tuple[bool, bool]:
    """Decide how to handle a reused calibration cache that lacks ``peak_rss_bytes``.

    Returns ``(should_recalibrate, missing_peak_fallback)``.
    - Only applies when ``workers: auto`` is active and a memory limit is known.
    - When unpinned (no ``--reuse-calibration-sha256``) and the cache path is
      writable, recalibrate so the refreshed cache records ``peak_rss_bytes``.
    - When pinned or unwritable, keep the cached traces and signal
      ``missing_peak_fallback=True`` so ``resolve_worker_count`` sizes safely
      to 1 worker with an explicit warning.
    """
    if cal is None:
        return False, False
    peak = getattr(cal, "peak_rss_bytes", None)
    if isinstance(peak, int) and not isinstance(peak, bool) and peak > 0:
        return False, False
    mode, _req, _prof_max, _hr, _gf = _resolve_worker_sizing_policy(args, profile)
    if mode != "auto":
        return False, False
    limit_bytes, _limit_src = resolve_memory_limit()
    if limit_bytes is None:
        return False, False
    if getattr(args, "reuse_calibration_sha256", ""):
        return False, True
    target = Path(cache_path).resolve()
    writable = (
        os.access(str(target), os.W_OK)
        if target.exists()
        else os.access(str(target.parent), os.W_OK)
    )
    if writable:
        return True, False
    return False, True


def _resolve_effective_workers(
    args: argparse.Namespace,
    profile: ProfileConfig,
    *,
    per_worker_peak_bytes: Optional[int] = None,
    headroom: Optional[float] = None,
    growth_factor: Optional[float] = None,
    cgroup_dir: Optional[Path] = None,
    cpu_count: Optional[int] = None,
    available_memory_bytes: Optional[int] = None,
    reused_worker_resident_bytes: Optional[int] = None,
) -> int:
    return _resolve_effective_workers_decision(
        args,
        profile,
        per_worker_peak_bytes=per_worker_peak_bytes,
        headroom=headroom,
        growth_factor=growth_factor,
        cgroup_dir=cgroup_dir,
        cpu_count=cpu_count,
        available_memory_bytes=available_memory_bytes,
        reused_worker_resident_bytes=reused_worker_resident_bytes,
    ).effective_workers


def _parse_cli_torn_word_modes(raw_values: Iterable[str]) -> List[Any]:
    from profile_loader import ProfileError

    parsed: List[Any] = []
    for entry in raw_values:
        for token in str(entry).split(","):
            text = token.strip()
            if not text:
                continue
            if ":" in text:
                mode_part, weight_part = text.split(":", 1)
                mode_name = mode_part.strip()
                try:
                    weight = int(weight_part.strip(), 10)
                except ValueError as exc:
                    raise ProfileError(
                        "--torn-word-mode weight in {!r} must be a positive integer".format(
                            text
                        )
                    ) from exc
                parsed.append({mode_name: weight})
            else:
                parsed.append(text)
    if not parsed:
        raise ProfileError("--torn-word-mode requires at least one mode name")
    return parsed


def _apply_cli_profile_overrides(
    profile: ProfileConfig,
    args: argparse.Namespace,
    repo_root: Path,
) -> None:
    from profile_loader import (
        ProfileError,
        _is_mram_backend,
        _parse_mram_torn_word,
        _parse_torn_word,
        _validate_mram_torn_word_backend,
        _validate_torn_word_backend,
    )

    fs = profile.fault_sweep
    raw_modes = list(getattr(args, "torn_word_mode", None) or ())
    if raw_modes:
        modes_spec = _parse_cli_torn_word_modes(raw_modes)
        value_spec: Any = modes_spec[0] if (len(modes_spec) == 1 and isinstance(modes_spec[0], str)) else modes_spec
        is_mram = _is_mram_backend(
            profile.platform,
            profile.flash_backend,
            profile.extra_peripherals,
            profile_path=profile.profile_path,
            repo_root=repo_root,
        )
        if is_mram:
            mode, choices = _parse_mram_torn_word(value_spec)
            fs.mram_torn_word = mode
            fs.mram_torn_word_choices = choices
            fs.mram_torn_word_explicit = True
            fs.torn_word_choices = ()
            fs.torn_word_explicit = False
            _validate_mram_torn_word_backend(
                fs,
                profile.platform,
                profile.flash_backend,
                profile.extra_peripherals,
                profile_path=profile.profile_path,
            )
        else:
            mode, choices = _parse_torn_word(value_spec)
            fs.torn_word = mode
            fs.torn_word_choices = choices
            fs.torn_word_explicit = True
            fs.mram_torn_word_choices = ()
            fs.mram_torn_word_explicit = False
            _validate_torn_word_backend(
                fs,
                profile.platform,
                profile.flash_backend,
                profile.extra_peripherals,
                profile_path=profile.profile_path,
            )

    search = fs.phase2_fault.state_search
    shard_count = getattr(args, "shard_count", None)
    shard_index = getattr(args, "shard_index", None)
    replay_only = bool(getattr(args, "replay_only", False))
    plan_only = bool(getattr(args, "plan_only", False))
    if shard_count is not None or shard_index is not None:
        if not search.enabled:
            raise ProfileError(
                "--shard-count and --shard-index require "
                "fault_sweep.phase2_fault.state_search.enabled: true"
            )
        new_count = int(shard_count) if shard_count is not None else int(search.shard_count)
        new_index = int(shard_index) if shard_index is not None else int(search.shard_index)
        if new_count < 1:
            raise ProfileError("--shard-count must be positive")
        if new_index < 0 or new_index >= new_count:
            raise ProfileError(
                "effective shard_index ({}) must be in [0, {}) for shard_count={}".format(
                    new_index, new_count, new_count
                )
            )
        search.shard_count = new_count
        search.shard_index = new_index
    rotation_count = getattr(args, "rotation_count", None)
    rotation_index = getattr(args, "rotation_index", None)
    if rotation_count is not None or rotation_index is not None:
        configured = fs.cut_rotation or {}
        new_rotation_count = (
            int(rotation_count) if rotation_count is not None else configured.get("count")
        )
        if new_rotation_count is None:
            raise ProfileError(
                "--rotation-index requires --rotation-count or "
                "fault_sweep.cut_rotation.count"
            )
        new_rotation_index = (
            int(rotation_index)
            if rotation_index is not None
            else int(configured.get("index", 0))
        )
        if new_rotation_count < 1 or not 0 <= new_rotation_index < new_rotation_count:
            raise ProfileError(
                "effective cut rotation index ({}) must be in [0, {})".format(
                    new_rotation_index, new_rotation_count
                )
            )
        fs.cut_rotation = {
            "count": int(new_rotation_count),
            "index": int(new_rotation_index),
        }
    if profile.is_multi_component and (
        fs.cut_rotation
        or any(
            getattr(getattr(component, "fault_sweep", None), "cut_rotation", None)
            for component in profile.multi_component.components
        )
    ):
        # Each component plans its own sweep and its report nests the rows
        # per component, so neither the slice nor its coverage would carry.
        raise ProfileError(
            "cut rotation is not supported for a multi-component profile; "
            "rotate each component's own profile"
        )
    if replay_only and plan_only:
        raise ProfileError("--replay-only and --plan-only cannot both be enabled")
    if replay_only:
        if not search.enabled:
            raise ProfileError(
                "--replay-only requires fault_sweep.phase2_fault.state_search.enabled: true"
            )
        search.plan_only = False
        search.replay_only = True
        if not getattr(search, "determinism_preflight_explicit", False):
            search.determinism_preflight = 0
        if not getattr(search.corpus, "_error_on_deferred_explicit", False):
            search.corpus.error_on_deferred = True
    if plan_only:
        if not search.enabled:
            raise ProfileError(
                "--plan-only requires fault_sweep.phase2_fault.state_search.enabled: true"
            )
        search.replay_only = False
        search.plan_only = True
        if not getattr(search, "determinism_preflight_explicit", False):
            search.determinism_preflight = 0


def _resolved_image_files(profile: ProfileConfig, repo_root: Path) -> Dict[str, str]:
    resolved_images = {
        name: profile.resolve_path(repo_root, path)
        for name, path in profile.images.items()
    }
    if profile.firmware_elf:
        resolved_images["firmware_elf"] = profile.resolve_path(
            repo_root, profile.firmware_elf
        )
    if profile.symbols_elf:
        resolved_images["symbols_elf"] = profile.resolve_path(
            repo_root, profile.symbols_elf
        )
    if profile.nvs_region is not None and profile.nvs_region.snapshot:
        resolved_images["nvs_region_snapshot"] = profile.resolve_path(
            repo_root, profile.nvs_region.snapshot
        )
    if (
        profile.residual_image is not None
        and profile.residual_image.prior_image
    ):
        resolved_images["residual_image_prior"] = profile.resolve_path(
            repo_root, profile.residual_image.prior_image
        )
    for index, phase in enumerate(profile.update_sequence):
        for name, path in sorted(phase.images.items()):
            resolved_images["phase{}:{}".format(index, name)] = profile.resolve_path(
                repo_root, path
            )
        for name, path in sorted(phase.start_images.items()):
            resolved_images["phase{}:start:{}".format(index, name)] = profile.resolve_path(
                repo_root, path
            )
    return resolved_images


_FAULT_PHASE_ONLY_CALIBRATION_ROBOT_VARS = frozenset((
    "BOOT_CYCLES",
    "BOOT_CYCLE_HOOK",
    "BOOT_CYCLE_HOOK_SKIP_ON_TERMINAL_FAULT",
    "CALIBRATION_TRACE_REQUIRED",
    "CHAIN_CORPUS_FILE",
    "CONFIRM_CYCLE_ASSERTIONS",
    "CONFIRM_CYCLE_ENABLED",
    "CONFIRM_CYCLE_FUNCTION",
    "CONFIRM_CYCLE_MAX_POINTS",
    "CONFIRM_CYCLE_RATCHET_VERSION",
    "EXPECTED_ROLLBACK_AT_CYCLE",
    "EXPECT_CONTROL_OUTCOME",
    "FAULT_HANDLER_EARLY_STOP_B64",
    "FAULT_TYPES",
    "FUNCTION_RETURN_PROBES",
    "HASH_BYPASS_SYMBOLS",
    "HEURISTIC_TRACE_REQUIRED",
    "I2C_FAULT_AT_TRANSACTION",
    "I2C_FAULT_SEED",
    "I2C_FAULT_TYPES",
    "I2C_FAULT_TYPE_CODES",
    "INCLUDE_ERASE_FAULT_POINTS",
    "INSTRUCTION_SKIP_COUNT",
    "INSTRUCTION_SKIP_REGIONS",
    "MARGINAL_OPERATIONS_B64",
    "METADATA_DELTA_FIELDS",
    "METADATA_FAULT_REGIONS",
    "MRAM_TORN_WORD",
    "MRAM_TORN_WORD_ADJACENT",
    "MRAM_TORN_WORD_CHOICES",
    "MRAM_TORN_WORD_SEED",
    "NVS_CORRUPTION_MODES",
    "NVS_CORRUPTION_SEED",
    "NVS_CORRUPTION_VARIANTS_B64",
    "PERIPHERAL_CACHE_DIR",
    "PERIPHERAL_CACHE_ENABLED",
    "PERIPHERAL_COMPILER_OPTIONS",
    "PERIPHERAL_SOURCES",
    "PHASE2_FAULT_ENABLED",
    "PHASE2_FAULT_MAX_POINTS",
    "PHASE2_STATE_SEARCH_B64",
    "PHASE2_STATE_SEARCH_FILE",
    "PHASE2_TIME_SLICE",
    "PHASE2_WALL_TIMEOUT_S",
    "POSTMORTEM_LAYOUT_B64",
    "PROGRESS_STALL_TIMEOUT_S",
    "PROGRESS_STALL_TIMEOUT_CONFIGURED",
    "RC_INJECTION_REQUIRE_APPLIED",
    "RC_INJECTION_RETURN_REGISTER",
    "RC_INJECTION_RETURN_VALUE",
    "RC_INJECTION_SYMBOLS",
    "READ_FAULT_BIT_FLIPS",
    "READ_FAULT_PROBABILITY",
    "READ_FAULT_REGIONS",
    "READ_FAULT_SEED",
    "RECOVERY_COVERAGE_B64",
    "RECOVERY_COVERAGE_FILE",
    "RECOVERY_SYMBOLS_B64",
    "RECOVERY_SYMBOLS_FILE",
    "RECOVERY_TRACKING_START_ADDRESS",
    "SECURITY_ANTI_ROLLBACK",
    "SECURITY_MINIMUM_VERSION",
    "SECURITY_TOCTOU_PROTECTION",
    "SETUP_ON_RECOVERY",
    "SKIP_FOLLOWUP_ON_TERMINAL_FAULT",
    "STATE_PROBE",
    "STATE_PROBE_CONFIG_B64",
    "STATE_PROBE_CONFIG_FILE",
    "STATE_SEARCH_CHECKPOINT",
    "STATE_SEARCH_GUARD_TIMEOUT_S",
    "STATE_SEARCH_PARTIAL_REPORT",
    "STATE_SEARCH_RESUME",
    "SUCCESS_CRITERIA_OVERRIDES",
    "SUCCESS_CRITERIA_OVERRIDES_FILE",
    "TERMINAL_ERROR_ARTIFACT_HASH",
    "TERMINAL_ERROR_PATHS_B64",
    "TERMINAL_ERROR_SNAPSHOT_HASH",
    "TORN_WORD",
    "TORN_WORD_CHOICES",
    "TORN_WORD_EXPLICIT",
    "TORN_WORD_POINT_MODES_B64",
    "TORN_WORD_POINT_MODES_FILE",
    "REQUIRE_TRACE_REPLAY",
    "TORN_WORD_SEED",
    "TRACE_REPLAY_CROSS_CHECK_CUTS_B64",
    "TRACE_REPLAY_CROSS_CHECK_EVERY",
    "REPORT_UNCORRECTABLE_MARKS",
    "VERIFICATION_PROBES",
))


def _calibration_trace_requirements(
    profile: ProfileConfig,
    robot_vars: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Return the effective calibration trace/counter capture requirements.

    Normalizes fault-type, sweep-strategy, and state-search settings down to
    only the capture modes that change what the unfaulted calibration run
    records, so single-cut sweeps and state searches sharing the same
    calibration window produce the same cache key.
    """
    fs = profile.fault_sweep
    cal_stop = getattr(fs, "calibration_stop", None)
    bounded = bool(
        cal_stop is not None
        and (
            getattr(cal_stop, "address", None) is not None
            or bool(getattr(cal_stop, "success_criteria", False))
        )
    )
    durability_writeback = (
        str(getattr(fs, "durability_model", "direct") or "direct").strip().lower()
        == "writeback"
    )
    fault_types = list(getattr(fs, "fault_types", None) or [])
    normalized_ft = {
        str(ft or "power_loss").split(":", 1)[0]
        for ft in fault_types
    }
    search_cfg = getattr(getattr(fs, "phase2_fault", None), "state_search", None)
    search_enabled = bool(search_cfg is not None and getattr(search_cfg, "enabled", False))
    sweep_strategy = str(getattr(fs, "sweep_strategy", "heuristic") or "heuristic")
    sweep_strategy_explicit = bool(getattr(fs, "sweep_strategy_explicit", False))
    distinct_states = bool(
        sweep_strategy == "distinct_states"
        or (
            search_cfg is not None
            and str(getattr(search_cfg, "first_cut_mode", "quick") or "quick")
            == "distinct_states"
        )
    )
    marginal_enabled = bool(
        getattr(getattr(fs, "marginal_operations", None), "enabled", False)
    )
    include_erase_points = bool(getattr(fs, "include_erase_fault_points", False))
    erase_trace_needed = bool(
        bounded
        or durability_writeback
        or include_erase_points
        or search_enabled
        or distinct_states
        or bool(
            normalized_ft
            & {
                "interrupted_erase",
                "multi_sector_atomicity",
                "swap_progress",
                "security_state_erase",
                "power_loss",
            }
        )
    )
    fine_trace_needed = bool(
        bounded
        or durability_writeback
        or erase_trace_needed
        or search_enabled
        or distinct_states
        or marginal_enabled
        or bool(normalized_ft & TRACE_COVERAGE_FAULT_TYPES)
        or (sweep_strategy == "heuristic" and sweep_strategy_explicit)
    )
    for raw in robot_vars or ():
        key, sep, val = str(raw).partition(":")
        if not sep:
            continue
        upper = key.strip().upper()
        lower_val = val.strip().lower()
        if upper in ("CALIBRATION_TRACE_REQUIRED", "HEURISTIC_TRACE_REQUIRED") and lower_val in ("1", "true", "yes"):
            fine_trace_needed = True
        elif upper == "INCLUDE_ERASE_FAULT_POINTS" and lower_val in ("1", "true", "yes"):
            erase_trace_needed = True
            fine_trace_needed = True
        elif upper == "FAULT_TYPES" and lower_val in ("erase", "both"):
            erase_trace_needed = True
            fine_trace_needed = True
    i2c_calibration = None
    if any(str(ft).startswith("i2c_") for ft in fault_types):
        ifc = getattr(fs, "i2c_fault_config", None)
        if ifc is not None:
            i2c_calibration = {
                "peripheral_name": getattr(ifc, "peripheral_name", None),
                "target_address": getattr(ifc, "target_address", None),
            }
    return {
        "bounded_calibration": bounded,
        "fine_trace_needed": fine_trace_needed,
        "erase_trace_needed": erase_trace_needed,
        "i2c_calibration": i2c_calibration,
    }


def _calibration_fault_sweep_material(profile: ProfileConfig) -> Dict[str, Any]:
    """Return only the fault_sweep fields that affect the unfaulted calibration run."""
    fs = profile.fault_sweep
    ses = getattr(fs, "stimulus_early_stop", None)
    active_ses = (
        dict(ses)
        if isinstance(ses, dict)
        and str(ses.get("mode", "off") or "off").strip().lower() != "off"
        else None
    )
    has_update_sequence = bool(getattr(profile, "update_sequence", None))
    return {
        "mode": fs.mode,
        "evaluation_mode": fs.evaluation_mode,
        # Only automatic bounds require agreement between calibration passes.
        "automatic_bound": fs.max_writes == "auto",
        "max_writes_cap": fs.max_writes_cap,
        "max_step_limit": fs.max_step_limit,
        "run_duration": fs.run_duration,
        "calibration_time_slice": fs.calibration_time_slice,
        "phase1_time_slice": fs.phase1_time_slice if has_update_sequence else None,
        "phase1_wall_timeout_s": fs.phase1_wall_timeout_s,
        "runfor_watchdog_timeout_s": fs.runfor_watchdog_timeout_s,
        "firmware_reset_symbol": fs.firmware_reset_symbol,
        "stimulus_tick_counter_symbol": fs.stimulus_tick_counter_symbol,
        "stimulus_scheduler_state_symbol": fs.stimulus_scheduler_state_symbol,
        "setup_once_per_machine": fs.setup_once_per_machine,
        "vtor_settle_iters": fs.vtor_settle_iters,
        "tracking_start_address": fs.tracking_start_address,
        "tracking_start_symbol": fs.tracking_start_symbol,
        "calibration_stop": fs.calibration_stop,
        "boot_registers": fs.boot_registers,
        "reset_mode": fs.reset_mode,
        "durability_model": fs.durability_model,
        "writeback": fs.writeback,
        "stimulus_early_stop": active_ses,
    }


def _calibration_update_sequence_material(profile: ProfileConfig) -> List[Dict[str, Any]]:
    """Return calibration-relevant update_sequence fields (excluding fault-only knobs)."""
    phases: List[Dict[str, Any]] = []
    for phase in getattr(profile, "update_sequence", None) or ():
        is_fault_phase = bool(getattr(phase, "fault_injection", False))
        phases.append({
            "name": phase.name,
            "images": dict(phase.images or {}),
            "start_images": dict(phase.start_images or {}),
            "setup_script": phase.setup_script,
            "setup_phases": list(phase.setup_phases or ()),
            "setup_args": dict(phase.setup_args or {}),
            "stimulus_frames": list(phase.stimulus_frames or ()),
            "pre_boot_state": list(phase.pre_boot_state or ()),
            "success_criteria": phase.success_criteria,
            "fault_injection": is_fault_phase,
            "boot_cycles": 1 if is_fault_phase else phase.boot_cycles,
            "boot_cycle_hook": None if is_fault_phase else phase.boot_cycle_hook,
        })
    return phases


_RUNTIME_IMPORT_RE = re.compile(
    r"^\s*(?:from\s+([A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z0-9_]+)*\s+import\b"
    r"|import\s+([A-Za-z_][A-Za-z0-9_]*(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?"
    r"(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?)*))"
)


def _calibration_runtime_helper_files(scripts_dir: Path) -> Dict[str, str]:
    """Return local scripts/*.py helpers transitively imported by the runtime."""
    entry_name = "run_runtime_fault_sweep.py"
    entry_path = scripts_dir / entry_name
    if not entry_path.is_file():
        return {}
    visited = set()
    queue = [entry_name]
    while queue:
        name = queue.pop(0)
        if name in visited:
            continue
        path = scripts_dir / name
        if not path.is_file():
            continue
        visited.add(name)
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            match = _RUNTIME_IMPORT_RE.match(line)
            if not match:
                continue
            if match.group(1):
                mods = [match.group(1)]
            else:
                mods = [
                    part.strip().split()[0].split(".", 1)[0]
                    for part in match.group(2).split(",")
                    if part.strip()
                ]
            for mod in mods:
                candidate = "{}.py".format(mod)
                if candidate not in visited and (scripts_dir / candidate).is_file():
                    queue.append(candidate)
    return {
        "runtime_helper:{}".format(name): str((scripts_dir / name).resolve())
        for name in sorted(visited)
        if name != entry_name
    }


def _compute_calibration_cache_key(
    profile: ProfileConfig,
    repo_root: Path,
    renode_test: str = "",
    robot_suite: str = "",
    robot_vars: Optional[List[str]] = None,
    renode_remote_server_dir: str = "",
) -> str:
    """Compute a cache key for calibration based on calibration-affecting inputs."""
    has_update_sequence = bool(getattr(profile, "update_sequence", None))
    calibration_robot_vars: List[str] = []
    for value in robot_vars or []:
        key, sep, _val = str(value).partition(":")
        if sep:
            upper = key.strip().upper()
            if upper in _FAULT_PHASE_ONLY_CALIBRATION_ROBOT_VARS:
                continue
            if upper == "UPDATE_SEQUENCE_FILE" and _val:
                # Hash the calibration inputs in the manifest below.
                continue
            if upper == "PHASE1_TIME_SLICE" and not has_update_sequence:
                continue
        calibration_robot_vars.append(value)

    resolved_images = _resolved_image_files(profile, repo_root)

    # The audit has already attached these paths. Direct callers can omit
    # them, in which case use the same resolver without creating a cache.
    variables = dict(v.split(":", 1) for v in robot_vars or [] if ":" in v)
    if "PERIPHERAL_SOURCES" not in variables:
        effective = attach_peripheral_compile_vars(
            robot_vars or [], profile, repo_root, None,
            env={**os.environ, PERIPHERAL_CACHE_DISABLE_ENV: "1"},
        )
        variables = dict(v.split(":", 1) for v in effective if ":" in v)
    variables.setdefault("BOOTLOADER_ELF", profile.resolve_path(repo_root, profile.bootloader_elf))
    platform = repo_root / (
        variables.get("PLATFORM_REPL") or profile.resolve_path(repo_root, profile.platform)
    )
    suite = (repo_root / robot_suite).resolve() if robot_suite else None
    # The runtime suite sets ROOT to its parent checkout. A standalone
    # suite can use the installed runtime or supply its own ROOT.
    runtime_root = suite.parent.parent if suite else REPO_ROOT
    if not (runtime_root / "scripts").is_dir():
        runtime_root = REPO_ROOT
    if variables.get("ROOT"):
        runtime_root = (repo_root / variables["ROOT"]).resolve()
    setup_files: Dict[str, str] = {}
    hook_files: Dict[str, str] = {}
    if variables.get("SETUP_SCRIPT") or profile.setup_script:
        setup_files["profile"] = str(repo_root / (
            variables.get("SETUP_SCRIPT") or profile.resolve_path(repo_root, profile.setup_script)
        ))
    clean_cycles = []
    for index, phase in enumerate(profile.update_sequence):
        if phase.setup_script:
            setup_files[f"phase{index}"] = profile.resolve_path(repo_root, phase.setup_script)
        if not phase.fault_injection:
            clean_cycles.append(phase.boot_cycles)
            if phase.boot_cycle_hook:
                hook_files[f"phase{index}"] = profile.resolve_path(repo_root, phase.boot_cycle_hook)

    platform_files: Dict[str, str] = {}
    scripts = [Path(p) for p in (*setup_files.values(), *hook_files.values())]
    manifest = None
    if variables.get("UPDATE_SEQUENCE_FILE"):
        # A Robot override can supply a different manifest from the profile.
        manifest = json.loads((repo_root / variables["UPDATE_SEQUENCE_FILE"]).read_bytes())
        clean_cycles = []
        for index, phase in enumerate(manifest["phases"]):
            if phase.get("fault_injection"):
                # The baseline stops before this phase's follow-up boots.
                # Exclude the hook from both traversal and manifest hashing.
                phase.pop("boot_cycle_hook", None)
            else:
                clean_cycles.append(int(phase.get("boot_cycles", 1)))
            for field in ("setup_script", "boot_cycle_hook"):
                if phase.get(field):
                    scripts.append(repo_root / phase[field])
            for field in ("images", "start_images"):
                for slot, path in phase.get(field, {}).items():
                    resolved_images[f"manifest:{index}:{field}:{slot}"] = str(repo_root / path)

    # Only clean update phases collect semantic state during calibration.
    if clean_cycles:
        probe = variables.get("STATE_PROBE")
        if probe is None and profile.state_probe:
            probe = profile.resolve_path(repo_root, profile.state_probe.script)
        if probe:
            scripts.append(repo_root / probe)
        if max(clean_cycles) > 1:
            scripts.append(runtime_root / "scripts/boot_cycle_analysis.py")

    # The suite loads the sweep through a monitor script. Persistent sessions
    # also read its defaults from the profile repository when available.
    scripts_dir = runtime_root / "scripts"
    if not (scripts_dir / "run_runtime_fault_sweep.py").is_file():
        scripts_dir = REPO_ROOT / "scripts"
    platform_files['elf_symbol_reader'] = str(Path(__file__).with_name('elf_symbols.py'))
    platform_files["runtime_fault_sweep"] = str(scripts_dir / "run_runtime_fault_sweep.py")
    platform_files.update(_calibration_runtime_helper_files(scripts_dir))
    for path in (
        runtime_root / "scripts/load_peripherals.py",
        runtime_root / "scripts/run_runtime_fault_sweep.resc",
        repo_root / "scripts/run_runtime_fault_sweep.resc",
    ):
        if path.is_file():
            scripts.append(path)
    for index, path in enumerate(calibration_dependencies(
        repo_root, runtime_root, platform, scripts, suite, variables,
    )):
        platform_files[f"dependency:{index}"] = str(path)

    for peripheral_path in sorted((runtime_root / "peripherals").glob("*.cs")):
        platform_files[f"builtin:{peripheral_path.name}"] = str(peripheral_path.resolve())
    for index, peripheral in enumerate(profile.extra_peripherals):
        platform_files[f"peripheral{index}"] = profile.resolve_path(repo_root, peripheral)
    for key in ("PERIPHERAL_SOURCES", "EXTRA_PERIPHERALS"):
        for index, value in enumerate(variables.get(key, "").split(",")):
            if value.strip():
                platform_files[f"{key}:{index}"] = str((repo_root / value.strip()).resolve())

    renode_identity = _renode_cache_identity(
        renode_test,
        renode_remote_server_dir=renode_remote_server_dir,
        checkout_root=repo_root,
    )
    trace_requirements = _calibration_trace_requirements(profile, robot_vars)
    return compute_cache_key(
        bootloader_elf=profile.resolve_path(repo_root, profile.bootloader_elf),
        images=resolved_images,
        fault_types=[],
        flash_backend=profile.flash_backend,
        memory_slots=profile.memory.slots,
        pre_boot_state=list(profile.pre_boot_state),
        hash_bypass_symbols=[],
        write_granularity=profile.memory.write_granularity,
        platform_files=platform_files,
        setup_files=setup_files,
        hook_files=hook_files,
        entry_point=profile.bootloader_entry,
        image_load_addresses=profile.effective_image_load_addresses(),
        tool_versions={"renode": renode_identity},
        runtime_config={
            "fault_sweep": _calibration_fault_sweep_material(profile),
            "calibration_trace_requirements": trace_requirements,
            # Keep the activation boundary explicit in the cache material even
            # when callers omit the generated Robot variable list.
            "tracking_start_address": profile.fault_sweep.tracking_start_address,
            "memory": profile.memory,
            "machine_properties": dict(getattr(profile, "machine_properties", None) or {}),
            "setup_args": dict(getattr(profile, "setup_args", None) or {}),
            "setup_phases": list(getattr(profile, "setup_phases", None) or ()),
            "stimulus_frames": list(getattr(profile, "stimulus_frames", None) or ()),
            "stimulus_config": dict(getattr(profile, "stimulus_config", None) or {}),
            "success_criteria": profile.success_criteria,
            "bootloader_region": profile.bootloader_region,
            "update_trigger": profile.update_trigger,
            "update_sequence": _calibration_update_sequence_material(profile),
            "update_sequence_manifest": _cache_manifest_material(manifest, repo_root),
            "extra_peripherals": profile.extra_peripherals,
            "nvm_controller": profile.nvm_controller,
            "otp_peripheral": profile.otp_peripheral,
            "boot_register_pre_writes": profile.boot_register_pre_writes,
            "residual_image": profile.residual_image,
            "nvs_region": profile.nvs_region,
            "boundary_campaign": (
                {
                    "name": profile.boundary_campaign.name,
                    "parameter": profile.boundary_campaign.parameter,
                    "setup_environment": profile.boundary_campaign.setup_environment,
                    "value": profile.boundary_value,
                    "previous_value": profile.boundary_previous_value,
                }
                if getattr(profile, "boundary_campaign", None) is not None
                else None
            ),
            "boundary_campaigns": [
                boundary_campaign_dict(item)
                for item in getattr(profile, "boundary_campaigns", [])
            ],
            "effective_calibration_robot_vars": _cache_robot_var_material(
                calibration_robot_vars,
                checkout_root=repo_root,
            ),
        },
    )


def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _checkpoint_header(path: Optional[Path]) -> Optional[Dict[str, Any]]:
    if path is None:
        return None
    with path.open() as stream:
        saved = json.load(stream)
    if saved.get("final"):
        raise ValueError("state search checkpoint is final")
    header = {key: saved[key] for key in ("version", "inputs", "limits", "elapsed_s")}
    if "notices" in saved:
        header["notices"] = saved["notices"]
    if "chain_corpus_write" in saved:
        header["chain_corpus_write"] = saved["chain_corpus_write"]
    return header


def _state_search_artifacts(profile: ProfileConfig, repo_root: Path) -> Dict[str, str]:
    with _profile_input_errors():
        images = _resolved_image_files(profile, repo_root)
        firmware = {
            "images": {name: _sha256_path(Path(path)) for name, path in images.items()},
            "bootloader": _sha256_path(Path(profile.resolve_path(repo_root, profile.bootloader_elf))),
        }
    if (REPO_ROOT / ".git").exists():
        revision = git_metadata(REPO_ROOT)["commit"]
        if revision == "unavailable":
            raise ValueError("cannot identify Tardigrade revision for state search")
    else:
        # Installed wheels have no .git directory. Identify the shipped runtime.
        revision = "source-sha256:" + json_digest({
            str(path.relative_to(REPO_ROOT)): _sha256_path(path)
            for directory in ("scripts", "peripherals", "platforms", "tests")
            for path in (REPO_ROOT / directory).glob("*")
            if path.is_file() and path.suffix in (".py", ".resc", ".cs", ".repl", ".robot")
        })
    return {
        "firmware_sha256": json_digest(firmware),
        "tardigrade_revision": revision,
    }


def _state_search_inputs(profile: ProfileConfig, repo_root: Path) -> Dict[str, Any]:
    raw = load_profile_raw(profile.profile_path)
    for scope in [raw] + raw.get("multi_component", {}).get("components", []):
        search = (scope.get("fault_sweep") or {}).get("phase2_fault", {}).get("state_search", {})
        for key in ("max_new_states", "max_wall_time_s"):
            search.pop(key, None)
    config = profile.fault_sweep.phase2_fault.state_search
    return {
        **_state_search_artifacts(profile, repo_root),
        "profile_sha256": json_digest(raw),
        "shard_index": config.shard_index,
        "shard_count": config.shard_count,
        "initial_state": profile.resolved_initial_state_name,
        "search_profile": profile.name,
    }


def _state_search_report_coverage_scope(profile: ProfileConfig) -> Optional[Dict[str, Any]]:
    """Return coverage metadata that is stable across isolated shard roots."""
    coverage = getattr(profile.fault_sweep, "recovery_coverage", None)
    if (
        coverage is None
        or not coverage.enabled
        or not isinstance(coverage.scope, dict)
    ):
        return None
    scope = copy.deepcopy(coverage.scope)
    # The resolved ELF path points into the shard's disposable repository.
    # Coverage summarization only needs the discovered functions, blocks, and
    # intervals, so retaining this path makes otherwise identical shards
    # impossible to merge and leaves a dead path in the reporting context.
    scope.pop("elf_path", None)
    return scope


def _known_finding_report_context(profile: ProfileConfig) -> Dict[str, Any]:
    """Serialize the profile evidence needed for offline shard classification."""
    context: Dict[str, Any] = {}
    if getattr(profile, "known_findings", None):
        context["known_findings"] = profile.known_findings
    if getattr(profile, "metadata_fault_regions", None):
        context["metadata_fault_regions"] = [
            {
                "name": region.name,
                "start": region.start,
                "end": region.end,
                "parent": region.parent,
            }
            for region in profile.metadata_fault_regions
        ]
    return context


def _state_search_shard_inputs(profile, repo_root, robot_overrides=(), no_hash_bypass=False,
                               previous=None):
    raw = load_profile_raw(profile.profile_path)
    search = raw["fault_sweep"]["phase2_fault"]["state_search"]
    search.pop("shard_count", None)
    search.pop("shard_index", None)
    search.pop("workers", None)
    search.pop("max_workers", None)
    search.pop("worker_memory_headroom", None)
    search.pop("worker_memory_growth_factor", None)
    # The corpus input and output locations are runner-local paths. Input
    # corpus bytes are bound separately when the shard delta campaign is
    # claimed, and where a shard publishes does not affect what it searched or
    # found, so retaining either path here would make equivalent isolated
    # runners disagree merely because they used different directories.
    corpus = search.get("corpus")
    if isinstance(corpus, dict):
        corpus.pop("path", None)
        corpus.pop("output_path", None)
    config = profile.fault_sweep.phase2_fault.state_search
    for key in ("max_new_states", "max_wall_time_s"):
        search[key] = getattr(config, key) + (previous["limits"][key] if previous else 0)
    overrides = {item["key"]: item.get("file_sha256", item["value"])
                 for item in _cache_robot_var_material(robot_overrides)}
    return {
        **_state_search_artifacts(profile, repo_root),
        "profile_sha256": json_digest([raw, profile.resolved_initial_state_name,
                                      profile.boundary_value, profile.boundary_previous_value,
                                      overrides, no_hash_bypass]),
    }


def _state_search_checkpoint_paths(args, component=None):
    """Validate checkpoint destinations without creating their directories."""
    report = Path(args.output).resolve()
    stem = report.stem if component is None else "{}.component-{}".format(report.stem, component)
    output = report.with_name(stem + ".checkpoint.json")
    partial_report = report.with_name(stem + ".partial.json")
    reserved_paths = [args.profile, report] + [getattr(args, fmt, None) for fmt in FORMATS]
    if any(output == Path(path).resolve() for path in reserved_paths if path):
        raise ProfileError("state search checkpoint must be distinct from the profile and report outputs")
    reserved_paths.append(args.resume_state_search)
    if any(partial_report == Path(path).resolve() for path in reserved_paths if path):
        raise ProfileError("state search partial report must be distinct from the profile, resume source and report outputs")
    return output, partial_report


def _state_search_checkpoint_vars(
    profile: ProfileConfig, repo_root: Path, args: argparse.Namespace,
    robot_vars: List[str], previous: Optional[Dict[str, Any]] = None,
    component: Optional[int] = None,
    chain_corpus_context: Optional[Dict[str, Any]] = None,
) -> List[str]:
    prefix = "PHASE2_STATE_SEARCH_B64:"
    payload = next(v[len(prefix):] for v in robot_vars if v.startswith(prefix))
    config = json.loads(base64.b64decode(payload))
    non_resumable_mode = (
        "plan_only" if config.get("plan_only")
        else "replay_only" if config.get("replay_only")
        else None
    )
    if non_resumable_mode is not None:
        if previous is not None:
            raise ValueError(
                "{} cannot resume a state search checkpoint".format(
                    non_resumable_mode
                )
            )
        return robot_vars
    settings = _cache_robot_var_material(
        [v for v in robot_vars if not v.startswith(prefix)], checkout_root=repo_root,
    )
    for item in settings:
        if "file_sha256" in item:
            item.pop("value", None)
    inputs = _state_search_inputs(profile, repo_root)
    inputs["runtime_options_sha256"] = json_digest({
        "vars": settings,
        "search": {key: value for key, value in config.items()
                   if key not in ("max_new_states", "max_wall_time_s")},
        "hash_bypass": not args.no_hash_bypass,
        "suite": _sha256_path(repo_root / (args.robot_suite or DEFAULT_ROBOT_SUITE)),
    })
    if chain_corpus_context is not None:
        inputs["chain_corpus_sha256"] = chain_corpus_context["input_sha256"]
    config["checkpoint_inputs"] = inputs
    output, partial_report = _state_search_checkpoint_paths(args, component)
    output.parent.mkdir(parents=True, exist_ok=True)
    additions = [
        "STATE_SEARCH_CHECKPOINT:" + str(output),
        "STATE_SEARCH_PARTIAL_REPORT:" + str(partial_report),
    ]
    if previous is not None:
        source = args.resume_state_search.resolve(strict=True)
        validate_checkpoint(previous, config["checkpoint_inputs"], host_only=True)
        additions.append("STATE_SEARCH_RESUME:" + str(source))
    if chain_corpus_context is not None:
        chain_corpus_context["checkpoint_path"] = output
    additions.append(prefix + base64.b64encode(json.dumps(config).encode()).decode())
    return merge_robot_vars(robot_vars, additions)


def _checkout_relative_value(value: str, checkout_root: Path) -> str:
    if os.path.isabs(value):
        path = Path(value)
        for root, prefix in ((checkout_root, "assets"), (REPO_ROOT, "tool")):
            if path.is_relative_to(root):
                return "<{}>/{}".format(prefix, path.relative_to(root).as_posix())
    return value


def _cache_manifest_material(value: Any, checkout_root: Path) -> Any:
    if isinstance(value, str):
        relative = _checkout_relative_value(value, checkout_root)
        if relative != value and Path(value).is_file():
            return {"path": relative, "sha256": _sha256_path(Path(value))}
        return relative
    if isinstance(value, list):
        return [_cache_manifest_material(item, checkout_root) for item in value]
    if isinstance(value, dict):
        return {key: _cache_manifest_material(item, checkout_root) for key, item in value.items()}
    return value


def _cache_robot_var_material(
    robot_vars: List[str], *, checkout_root: Optional[Path] = None,
) -> List[Dict[str, str]]:
    """Normalize effective Robot variables, hashing every file-valued input."""
    generated_file_keys = {
        "CHAIN_CORPUS_FILE",
        "PRE_BOOT_STATE_BIN",
        "UPDATE_SEQUENCE_FILE",
        "SUCCESS_CRITERIA_OVERRIDES_FILE",
        "ELF_SYMBOLS_FILE",
        "RECOVERY_SYMBOLS_FILE",
    }
    material: List[Dict[str, str]] = []
    for raw in robot_vars:
        key, separator, value = str(raw).partition(":")
        entry = {
            "key": key,
            "value": value if separator else "",
        }
        if not separator:
            entry["raw"] = str(raw)
            material.append(entry)
            continue
        if key in ("NOTICE_DIR", "MULTI_MOUNT_NOTICES"):
            # Notice transport locations do not change the emulated input.
            continue
        if key in PERIPHERAL_COMPILE_ROBOT_VARS:
            # Peripheral compilation lists and per-work-dir cache directories
            # are derived from platform/extra_peripherals (already hashed
            # separately) and must not perturb calibration or campaign digests.
            continue
        try:
            candidate = Path(value)
            if checkout_root is not None and not candidate.is_absolute():
                candidate = checkout_root / candidate
            if value and candidate.is_file():
                entry["file_sha256"] = _sha256_path(candidate.resolve())
                # Generated temp names vary on every invocation; their bytes
                # are the semantic input and therefore the stable identity.
                if key in generated_file_keys:
                    entry["value"] = "<generated-file>"
        except OSError:
            # The raw value remains in the key and runtime will report an
            # unreadable input if it is intended to be a file.
            pass
        if checkout_root is not None:
            entry["value"] = _checkout_relative_value(entry["value"], checkout_root)
            if key == "EXTRA_PERIPHERALS":
                entry["value"] = json_digest(_cache_manifest_material(value.split(","), checkout_root))
            if key in ("ELF_SYMBOLS_FILE", "RECOVERY_SYMBOLS_FILE") and "file_sha256" in entry:
                envelope = json.loads(candidate.read_bytes())
                sources = json.loads(base64.b64decode(envelope['payload_b64']))
                entry['file_sha256'] = json_digest(_cache_manifest_material(sources, checkout_root))
            if key == "UPDATE_SEQUENCE_FILE" and "file_sha256" in entry:
                # Keep the manifest and its file references stable across checkouts.
                manifest = json.loads(candidate.read_bytes())
                entry["file_sha256"] = json_digest(_cache_manifest_material(manifest, checkout_root))
        material.append(entry)
    return material


def _renode_cache_identity(
    renode_test: str,
    *,
    renode_remote_server_dir: str = "",
    checkout_root: Optional[Path] = None,
) -> str:
    """Return a fail-closed identity for the Renode implementation in use."""
    spec = str(renode_test or "unspecified")
    if spec.startswith("docker://"):
        image = spec[len("docker://"):]
        if not image:
            raise RuntimeError("Docker Renode runner is missing an image reference")
        if "@sha256:" in image:
            return "docker:{}".format(image)
        try:
            inspected = subprocess.run(
                ["docker", "image", "inspect", "--format", "{{.Id}}", image],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(
                "calibration reuse with a mutable Docker tag requires a locally "
                "inspectable image ID or an @sha256 digest"
            ) from exc
        image_id = inspected.stdout.strip() if inspected.returncode == 0 else ""
        if not image_id.startswith("sha256:"):
            raise RuntimeError(
                "calibration reuse with Docker tag {!r} requires a locally "
                "inspectable image ID or an @sha256 digest".format(image)
            )
        return "docker:{}@{}".format(image, image_id)

    identity: Dict[str, Any] = {
        "command": spec if checkout_root is None else _checkout_relative_value(spec, checkout_root),
    }
    runner = Path(spec)
    if runner.is_file():
        resolved_runner = runner.resolve()
        identity["runner_sha256"] = _sha256_path(resolved_runner)
        candidate_roots = [
            resolved_runner.parent,
            resolved_runner.parent / "bin",
            resolved_runner.parent.parent / "bin",
            resolved_runner.parent / "lib" / "renode",
        ]
        if renode_remote_server_dir:
            candidate_roots.append(Path(renode_remote_server_dir))
        core_digests: Dict[str, str] = {}
        seen_paths: set[Path] = set()
        for root in candidate_roots:
            for name in ("Renode.dll", "Renode.exe"):
                candidate = root / name
                try:
                    resolved = candidate.resolve(strict=True)
                except (OSError, FileNotFoundError):
                    continue
                if resolved in seen_paths or not resolved.is_file():
                    continue
                seen_paths.add(resolved)
                core_digests["{}:{}".format(name, len(core_digests))] = _sha256_path(
                    resolved
                )
        if core_digests:
            identity["core_sha256"] = core_digests

    if spec != "unspecified":
        try:
            version_proc = subprocess.run(
                [spec, "--version"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            version_text = (version_proc.stdout or version_proc.stderr).strip()
            if version_proc.returncode == 0 and version_text:
                identity["version"] = version_text.splitlines()[0]
        except (OSError, subprocess.SubprocessError):
            pass
    return json.dumps(identity, sort_keys=True, separators=(",", ":"))


def _needs_trace_calibration(args, profile, eval_mode):
    fs = profile.fault_sweep
    distinct = fs.sweep_strategy == "distinct_states" or fs.phase2_fault.state_search.first_cut_mode == "distinct_states"
    return eval_mode == "execute" and (
        (not args.no_trace_replay and _trace_replay_eligible_fault_types(fs.fault_types))
        or distinct or _first_cut_accounting_needs_erase_trace(profile, eval_mode, fs.fault_types)
        or fs.phase2_fault.state_search.enabled
    )


def _prepare_uncalibrated_fault_plan(args, profile, repo_root, eval_mode, *, component=False):
    """Run the canonical planner when its inputs need no emulator observations."""
    if profile.is_multi_component:
        for candidate in profile.component_profiles():
            _prepare_uncalibrated_fault_plan(
                args, candidate, repo_root, candidate.fault_sweep.evaluation_mode or eval_mode,
                component=True,
            )
        return
    if profile.memory.flash_timing:
        return
    zero = not component and eval_mode == "execute" and (
        _requested_zero_fault_points(args)
        or _profile_requests_zero_fault_points(profile.fault_sweep.max_writes)
    )
    if not component and not zero and (
        should_auto_discover_trigger(profile, eval_mode)
        or _needs_trace_calibration(args, profile, eval_mode)
    ):
        return
    count = profile.fault_sweep.max_writes
    if count == "auto":
        if zero:
            count = profile.fault_sweep.max_writes_cap
        elif eval_mode == "state" and "exec" in profile.memory.slots:
            count = profile.memory.slots["exec"].size // profile.memory.write_granularity
        elif not component and _can_skip_auto_calibration(profile, eval_mode):
            count = 0
        else:
            return
    count = min(int(count), profile.fault_sweep.max_writes_cap)
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        build_fault_plan(
            profile=profile, calibration=CalibrationInputs(max_writes=count, backend_name=profile.flash_backend),
            quick=args.quick, fault_step=args.fault_step,
            fault_start=0 if zero else args.fault_start,
            fault_end=0 if zero else args.fault_end,
            max_cuts=args.max_cuts, repo_root=repo_root,
        )


def _uses_calibration_cache(args, profile, eval_mode):
    """Whether this run reaches cache loading before its first calibration."""
    fs = profile.fault_sweep
    if not args.reuse_calibration or profile.is_multi_component:
        return False
    zero = eval_mode == "execute" and (
        _requested_zero_fault_points(args) or _profile_requests_zero_fault_points(fs.max_writes)
    )
    if zero or should_auto_discover_trigger(profile, eval_mode):
        return False
    if fs.max_writes == "auto":
        return not (eval_mode == "state" and "exec" in profile.memory.slots) and not _can_skip_auto_calibration(profile, eval_mode)
    return _needs_trace_calibration(args, profile, eval_mode)


def _load_calibration_cache(args, profile, repo_root, renode_test, robot_vars, work_dir):
    suite = args.robot_suite or DEFAULT_ROBOT_SUITE
    variables = _without_hash_bypass(robot_vars)
    try:
        key = _compute_calibration_cache_key(
            profile, repo_root, renode_test, suite, variables, args.renode_remote_server_dir,
        )
    except UnresolvedInclude as exc:
        if args.reuse_calibration_sha256:
            raise ValueError(f"--reuse-calibration-sha256 requires a complete cache key: {exc}") from exc
        print(f"Skipping calibration cache: {exc}", file=sys.stderr)
        return None, None
    local_hmac_key = (
        None
        if args.reuse_calibration_sha256
        else get_local_calibration_hmac_key(create=False)
    )
    calibration = load_calibration(
        args.reuse_calibration, key, work_dir,
        expected_sha256=args.reuse_calibration_sha256 or None,
        allow_unsigned=args.trust_unsigned_calibration_cache,
        hmac_key=local_hmac_key,
        recalibrate_on_unauthenticated=bool(
            getattr(args, "recalibrate_on_unauthenticated_cache", False)
        ),
    )
    if calibration is not None:
        validate_calibration_bound(profile, calibration.calibration_capped)
        print("Loaded calibration from cache: {}".format(args.reuse_calibration), file=sys.stderr)
    return key, calibration


def _cleanup_generated_robot_files(robot_vars: List[str]) -> None:
    for prefix in (
        "CHAIN_CORPUS_FILE:",
        "PRE_BOOT_STATE_BIN:",
        "UPDATE_SEQUENCE_FILE:",
    ):
        for entry in robot_vars:
            if not entry.startswith(prefix):
                continue
            path = entry.split(":", 1)[1]
            if path:
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass


def _resolve_progress_stall_timeout(
    args: argparse.Namespace,
    profile: ProfileConfig,
    argv: Optional[Iterable[str]] = None,
) -> Tuple[float, bool]:
    """Return ``(stall_timeout_s, configured)`` with precedence CLI > profile > env > default."""
    cli_argv = sys.argv if argv is None else argv
    cli_explicitly_set = bool(
        getattr(args, "_progress_stall_explicit", False)
        or any(str(a).startswith("--progress-stall-timeout") for a in cli_argv)
    )
    if cli_explicitly_set:
        return float(args.progress_stall_timeout_s), True
    profile_stall = profile.fault_sweep.progress_stall_timeout_s
    if profile_stall is not None:
        return float(profile_stall), True
    env_explicitly_set = bool(getattr(args, "_progress_stall_env_explicit", False))
    if env_explicitly_set:
        return float(args.progress_stall_timeout_s), True
    return float(args.progress_stall_timeout_s), False


def _common_robot_vars(
    profile: ProfileConfig,
    repo_root: Path,
    *,
    evaluation_mode: str,
    stall_timeout: float,
    stall_timeout_configured: Optional[bool] = None,
    extra_robot_vars: List[str],
) -> List[str]:
    # Overlay child-run variables by key so a follow-up's N-1 transport value
    # replaces the resolved candidate default rather than relying on Robot's
    # duplicate-variable precedence.
    if stall_timeout_configured is None:
        stall_timeout_configured = (
            profile.fault_sweep.progress_stall_timeout_s is not None
        )
    robot_vars = merge_robot_vars(profile.robot_vars(repo_root), list(extra_robot_vars))
    robot_vars = merge_robot_vars(
        robot_vars,
        [
            "EVALUATION_MODE:{}".format(evaluation_mode),
            "PROGRESS_STALL_TIMEOUT_S:{:.6f}".format(stall_timeout),
            "PROGRESS_STALL_TIMEOUT_CONFIGURED:{}".format(
                "true" if stall_timeout_configured else "false"
            ),
            "EXPECT_CONTROL_OUTCOME:{}".format(profile.expect.control_outcome),
        ],
    )
    return robot_vars


def _multi_component_campaign_robot_vars(
    extra_robot_vars: List[str],
    stall_timeout: float,
    stall_timeout_configured: bool = False,
) -> List[str]:
    """Return only profile-independent variables for component overlays."""
    overlay = ["PROGRESS_STALL_TIMEOUT_S:{:.6f}".format(stall_timeout)]
    if stall_timeout_configured:
        overlay.append("PROGRESS_STALL_TIMEOUT_CONFIGURED:true")
    return merge_robot_vars(extra_robot_vars, overlay)


def run_state_fuzz_campaign(
    profile: ProfileConfig,
    *,
    repo_root: Path,
    renode_test: str,
    robot_suite: str,
    work_dir: Path,
    renode_remote_server_dir: str,
    evaluation_mode: str,
    stall_timeout: float,
    stall_timeout_configured: Optional[bool] = None,
    extra_robot_vars: List[str],
    keep_run_artifacts: bool,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    default_base = derive_default_metadata_base(profile.memory.slots)
    model = resolve_metadata_model(profile.state_fuzzer.metadata_model, default_base)
    scenarios = generate_state_scenarios(
        model,
        iterations=profile.state_fuzzer.iterations,
        seed=profile.state_fuzzer.seed,
    )
    results: List[Dict[str, Any]] = []
    state_fuzz_dir = work_dir / "state_fuzz"
    state_fuzz_dir.mkdir(parents=True, exist_ok=True)

    _progress(
        "State fuzzer: {} scenarios from {} model".format(
            len(scenarios),
            "legacy" if isinstance(profile.state_fuzzer.metadata_model, str) else "structured",
        )
    )

    for scenario in scenarios:
        scenario_profile = copy.deepcopy(profile)
        scenario_profile.name = "{}_statefuzz_{:03d}".format(
            profile.name,
            int(scenario["index"]),
        )
        scenario_profile.pre_boot_state = list(profile.pre_boot_state) + [
            PreBootWrite(address=addr, u32=value)
            for addr, value in scenario["pre_boot_state"]
        ]
        robot_vars = _common_robot_vars(
            scenario_profile,
            repo_root,
            evaluation_mode=evaluation_mode,
            stall_timeout=stall_timeout,
            stall_timeout_configured=stall_timeout_configured,
            extra_robot_vars=extra_robot_vars,
        )
        try:
            data = run_single_point(
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                profile=scenario_profile,
                fault_at=0,
                robot_vars=robot_vars,
                work_dir=state_fuzz_dir,
                renode_remote_server_dir=renode_remote_server_dir,
                is_control=True,
                keep_run_artifacts=keep_run_artifacts,
            )
        finally:
            _cleanup_generated_robot_files(robot_vars)
        data["is_control"] = True
        annotate_result_checks([data], scenario_profile, repo_root=repo_root)
        results.append(
            extract_state_fuzz_result(
                scenario=scenario,
                result=data,
                expected_outcome=profile.expect.control_outcome,
                metadata_model=model,
            )
        )

    summary = summarize_state_campaign(
        results,
        expected_outcome=profile.expect.control_outcome,
        metadata_model=profile.state_fuzzer.metadata_model,
        iterations=profile.state_fuzzer.iterations,
    )
    for warning in summary.get("warnings") or []:
        _progress("state_fuzz WARNING: {}".format(warning))
    return results, summary


def _build_fuzz_audit_command(
    script_path: Path,
    generated_profile_path: Path,
    output_path: Path,
    args: argparse.Namespace,
) -> List[str]:
    cmd = [
        sys.executable,
        str(script_path),
        "--profile",
        str(generated_profile_path),
        "--output",
        str(output_path),
        *(["--evaluation-mode", args.evaluation_mode] if args.evaluation_mode else []),
        "--renode-test",
        args.renode_test,
        "--fault-step",
        str(args.fault_step),
        "--workers",
        str(getattr(args, "_workers_sentinel", None) or args.workers),
        "--max-batch-points",
        str(args.max_batch_points),
        *(
            ["--progress-stall-timeout-s", str(args.progress_stall_timeout_s)]
            if getattr(args, "_progress_stall_explicit", False)
            else []
        ),
        "--no-assert-verdict",
        "--no-assert-control-boots",
    ]
    if args.robot_suite:
        cmd.extend(["--robot-suite", args.robot_suite])
    if args.quick:
        cmd.append("--quick")
    if args.keep_run_artifacts:
        cmd.append("--keep-run-artifacts")
    if args.no_trace_replay:
        cmd.append("--no-trace-replay")
    if args.allow_mcuboot_state_evaluator:
        cmd.append("--allow-mcuboot-state-evaluator")
    if args.no_hash_bypass:
        cmd.append("--no-hash-bypass")
    if args.renode_remote_server_dir:
        cmd.extend(["--renode-remote-server-dir", args.renode_remote_server_dir])
    if args.repo_root:
        cmd.extend(["--repo-root", args.repo_root])
    if args.fault_start is not None:
        cmd.extend(["--fault-start", str(args.fault_start)])
    if args.fault_end is not None:
        cmd.extend(["--fault-end", str(args.fault_end)])
    for robot_var in args.robot_var:
        cmd.extend(["--robot-var", robot_var])
    for mode_spec in (getattr(args, "torn_word_mode", None) or ()):
        cmd.extend(["--torn-word-mode", str(mode_spec)])
    if getattr(args, "shard_count", None) is not None:
        cmd.extend(["--shard-count", str(args.shard_count)])
    if getattr(args, "shard_index", None) is not None:
        cmd.extend(["--shard-index", str(args.shard_index)])
    if getattr(args, "rotation_count", None) is not None:
        cmd.extend(["--rotation-count", str(args.rotation_count)])
    if getattr(args, "rotation_index", None) is not None:
        cmd.extend(["--rotation-index", str(args.rotation_index)])
    if getattr(args, "replay_only", False):
        cmd.append("--replay-only")
    if getattr(args, "plan_only", False):
        cmd.append("--plan-only")
    return cmd


def run_fuzz_crash_campaign(
    profile: ProfileConfig,
    *,
    repo_root: Path,
    args: argparse.Namespace,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    if profile.profile_path is None:
        raise RuntimeError("--fuzz-crash-dir requires a profile loaded from disk")
    crash_dir = Path(args.fuzz_crash_dir)
    if not crash_dir.is_dir():
        raise RuntimeError("fuzz crash dir does not exist: {}".format(crash_dir))

    with tempfile.TemporaryDirectory(prefix="fuzz_crash_regressions_") as td:
        output_dir = Path(td)
        convert_summary = convert_corpus(
            crash_dir=crash_dir,
            base_profile=Path(profile.profile_path),
            output_dir=output_dir,
            skip_existing=False,
        )
        results: List[Dict[str, Any]] = []
        for generated in convert_summary["generated"]:
            generated_profile_path = Path(generated["profile_path"])
            audit_output_path = output_dir / "{}.json".format(generated_profile_path.stem)
            cmd = _build_fuzz_audit_command(
                Path(__file__),
                generated_profile_path,
                audit_output_path,
                args,
            )
            proc = subprocess.run(
                cmd,
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                check=False,
            )
            if audit_output_path.exists():
                audit_payload = json.loads(
                    audit_output_path.read_text(encoding="utf-8")
                )
            else:
                audit_payload = {}
            child_verdict = audit_payload.get("verdict")
            child_passed = is_pass_verdict(child_verdict)
            child_expect = audit_payload.get("expect", {})
            child_security_status = (
                audit_payload.get("security_aggregate", {}).get("status")
                if isinstance(audit_payload.get("security_aggregate"), dict)
                else None
            )
            security_finding = bool(
                proc.returncode == 0
                and child_passed
                and (
                    child_security_status == "FINDINGS"
                    or expectation_requires_findings(child_expect)
                )
            )
            result_entry: Dict[str, Any] = {
                "crash_file": generated["crash_file"],
                "sha256": generated["sha256"],
                "generated_profile": generated_profile_path.name,
                "returncode": proc.returncode,
                "verdict": audit_payload.get("verdict"),
                "security_finding": security_finding,
            }
            if audit_payload:
                result_entry["summary"] = audit_payload.get("summary", {})
            if proc.returncode != 0:
                result_entry["error"] = proc.stderr.strip() or proc.stdout.strip()
            results.append(result_entry)

    summary = {
        "status": "completed",
        "crash_dir": str(crash_dir),
        "generated_profiles": int(convert_summary.get("generated_count", 0)),
        "security_findings": sum(1 for entry in results if entry.get("security_finding")),
        "results": len(results),
    }
    return results, summary



def _chain_corpus_file_sha256(path):
    try:
        return _sha256_path(path)
    except FileNotFoundError:
        return None


def _check_nonempty_required_corpus(
    args,
    path: Path,
    corpus: Mapping[str, Any],
    *,
    replay_only: bool = False,
) -> None:
    """Refuse an empty configured corpus when complete state search or replay_only requires one."""
    if (
        (bool(getattr(args, "require_complete_state_search", False)) or bool(replay_only))
        and not bool(getattr(args, "allow_empty_corpus", False))
        and not (corpus.get("entries") or ())
    ):
        raise ChainCorpusError(
            "recovery_state_search.corpus.entries_available must be nonzero "
            "when corpus.configured is true (corpus: {})".format(path)
        )


def _preflight_nonempty_chain_corpus(args, profile, repo_root, previous=None) -> None:
    """Fail fast before calibration on chain-corpus configuration or emptiness refusals."""
    if profile.is_multi_component:
        if (
            getattr(args, "corpus", None) is not None
            or any(
                component.to_profile_config(profile).fault_sweep.phase2_fault.state_search.corpus.enabled
                for component in profile.multi_component.components
            )
        ):
            raise ProfileError(
                "chain corpus does not support multi-component state searches"
            )
        return
    search = profile.fault_sweep.phase2_fault.state_search
    configured = search.corpus
    raw_path = (
        getattr(args, "corpus", None)
        if getattr(args, "corpus", None) is not None
        else configured.path
    )
    if raw_path is None:
        if bool(getattr(search, "replay_only", False)):
            raise ProfileError(
                "state_search.replay_only requires corpus.path or --corpus"
            )
        return
    if not search.enabled:
        raise ProfileError("--corpus requires an enabled phase2_fault.state_search")
    path = (
        Path(raw_path).expanduser().resolve()
        if getattr(args, "corpus", None) is not None
        else Path(profile.resolve_path(repo_root, str(raw_path))).resolve()
    )
    checkpoint_write = (
        previous.get("chain_corpus_write") if previous is not None else None
    )
    if checkpoint_write is not None:
        corpus = checkpoint_write["base"]
    else:
        corpus = load_corpus(path, seeds=configured.seed_chains)
    _check_nonempty_required_corpus(
        args, path, corpus, replay_only=bool(getattr(search, "replay_only", False))
    )


def _record_rotation_scalar_mode(
    rows: List[Dict[str, Any]],
    profile: ProfileConfig,
    cut_rotation_summary: Optional[Dict[str, Any]],
) -> None:
    """Record the single torn-word mode in force on each row of a rotated run.

    A run without a mode list draws nothing per cut, so its rows would not say
    which mode cut them: a later debug or export would take the profile's
    mode, and the coverage merge could not tell one single mode from another.
    """
    scalar_mode = (cut_rotation_summary or {}).get("scalar_mode")
    if not scalar_mode:
        return
    mode_field = (
        "torn_word" if profile.fault_sweep.torn_word_explicit else "mram_torn_word"
    )
    for row in rows:
        if (
            isinstance(row, dict)
            and not row.get("is_control")
            and cut_rotation_kind(row.get("fault_type")) is not None
        ):
            row.setdefault(mode_field, str(scalar_mode))


def _validate_pre_calibration_profile(
    profile: ProfileConfig,
    repo_root: Path,
    *,
    eval_mode: str,
    strict: bool,
    no_control: bool = False,
    args: Any = None,
    previous: Optional[Dict[str, Any]] = None,
) -> None:
    """Run every host-side refusal that the audit enforces before calibration."""
    validate_runtime_observation_compat(profile, eval_mode)
    if strict:
        _validate_profile_asset_containment(profile, repo_root)
    try:
        validate_runtime_fault_mode_compat(profile, eval_mode)
    except RuntimeError as exc:
        raise ProfileError(str(exc)) from exc
    if profile.memory.flash_wear and (eval_mode != "execute" or no_control):
        raise ProfileError("flash wear requires an execute control")
    if getattr(profile.memory, "word_wear", None) and eval_mode != "execute":
        # The profile's own mode was checked at load; this is the effective one.
        raise ProfileError(
            "memory.word_wear requires evaluation mode 'execute': state "
            "evaluation does not execute the programs that wear a word"
        )
    # The command line can change the fault types and add a rotation after
    # the profile was validated, and a variable can reach the runtime without
    # passing any of the profile's checks.
    validate_word_wear_campaign(profile)
    user_robot_vars = [str(item) for item in (getattr(args, "robot_var", None) or ())]
    # Robot Framework resolves a variable name without regard to case, spaces
    # or underscores, so WORDWEAR and "word wear" set the same variable.
    if any(
        "".join(
            ch for ch in item.split(":", 1)[0].lower() if ch != "_" and not ch.isspace()
        ) == "wordwear"
        for item in user_robot_vars
    ):
        raise ProfileError(
            "WORD_WEAR cannot be set with --robot-var: set memory.word_wear in "
            "the profile, where its combinations are checked"
        )
    if getattr(profile.memory, "word_wear", None) and user_robot_vars:
        raise ProfileError(
            "memory.word_wear cannot be combined with --robot-var: a variable "
            "set outside the profile is not covered by the checks wear needs"
        )
    if getattr(profile.fault_sweep, "mram_torn_word_adjacent", False):
        # Checked on the effective settings: the command line can replace the
        # mode list and the evaluation mode after the profile was validated.
        adjacent_context = "fault_sweep.mram_torn_word_adjacent"
        if eval_mode != "execute":
            raise ProfileError(
                "{} requires evaluation mode 'execute'".format(adjacent_context)
            )
        if (
            profile.fault_sweep.torn_word_explicit
            or len(profile.fault_sweep.mram_torn_word_choices or ()) < 2
        ):
            raise ProfileError(
                "{} requires a list of at least two mram_torn_word modes; the "
                "effective setting is a single mode".format(adjacent_context)
            )
    if getattr(profile.fault_sweep, "cut_rotation", None):
        # Checked on the effective settings, after command-line overrides.
        if eval_mode != "execute":
            raise ProfileError(
                "cut rotation requires evaluation mode 'execute': state "
                "evaluation does not apply the torn-word mode of a cut"
            )
        if list(getattr(args, "robot_var", None) or ()):
            raise ProfileError(
                "cut rotation cannot be combined with --robot-var: a variable "
                "set outside the profile is not part of the rotation's identity"
            )
        # A rotated run is credited for the calibrated operations, which only
        # a cut state rebuilt from the calibration trace is known to follow.
        # These settings make every cut run live instead.
        live_cuts = None
        if getattr(args, "no_trace_replay", False):
            live_cuts = "--no-trace-replay"
        elif getattr(profile.memory, "retained_regions", None):
            live_cuts = "memory.retained_regions"
        elif getattr(profile.memory, "vbat_present", None) is not None:
            live_cuts = "memory.vbat_present"
        if live_cuts is not None:
            raise ProfileError(
                "cut rotation is not supported with {}: its cuts run live, and a "
                "live cut cannot be checked against the calibrated operations "
                "the rotation is credited for".format(live_cuts)
            )
    storage_variables = {
        "platformrepl", "flashbackend", "nvmcontroller", "otpperipheral",
        "faulttypecsv", "i2cfaultperipheral", "evaluationmode", "flashtiming",
        "machinepropertiesb64", "bootcycles", "bootcyclehook",
    }
    for item in user_robot_vars:
        key = item.split(":", 1)[0]
        normalized = "".join(ch for ch in key.lower() if ch != "_" and not ch.isspace())
        if normalized in storage_variables:
            raise ProfileError(
                "--robot-var {} bypasses the profile's fault_sweep.fault_types "
                "and flash_backend model checks, including success_criteria, "
                "memory.flash_timing and fault_sweep.boot_cycles/boot_cycle_hook; "
                "select these settings in the profile".format(key)
            )
    _preflight_nonempty_chain_corpus(args, profile, repo_root, previous)
    with _profile_input_errors():
        validate_profile_runtime_inputs(profile, repo_root, evaluation_mode=eval_mode)


def _chain_corpus_context(args, profile, repo_root, robot_vars, previous=None, *, materialize=True):
    search = profile.fault_sweep.phase2_fault.state_search
    configured = search.corpus
    raw_path = args.corpus if args.corpus is not None else configured.path
    previous_inputs = previous["inputs"] if previous is not None else {}
    if raw_path is None:
        if "chain_corpus_sha256" in previous_inputs:
            raise ValueError("state search checkpoint mismatch: chain corpus path is missing")
        return None
    if not search.enabled:
        raise ProfileError("--corpus requires an enabled phase2_fault.state_search")
    path = (
        Path(raw_path).expanduser().resolve()
        if args.corpus is not None
        else Path(profile.resolve_path(repo_root, str(raw_path))).resolve()
    )
    raw_output_path = getattr(args, "corpus_output", None)
    if raw_output_path is not None:
        output_path = Path(raw_output_path).expanduser().resolve()
    elif getattr(configured, "output_path", None):
        output_path = Path(
            profile.resolve_path(repo_root, str(configured.output_path))
        ).resolve()
    else:
        output_path = path
    file_sha256 = _chain_corpus_file_sha256(path)
    input_sha256 = previous_inputs.get("chain_corpus_sha256", file_sha256)
    checkpoint_write = previous.get("chain_corpus_write") if previous is not None else None
    accepted = ((checkpoint_write["before_sha256"], checkpoint_write["after_sha256"])
                if checkpoint_write is not None else (input_sha256,))
    if file_sha256 not in accepted:
        raise ValueError("state search checkpoint mismatch: chain corpus contents changed ({})".format(path))
    if checkpoint_write is None:
        corpus = load_corpus(path, seeds=configured.seed_chains)
        if _chain_corpus_file_sha256(path) != file_sha256:
            raise ValueError("chain corpus changed while being read ({})".format(path))
    else:
        # Replay rows in the saved search describe this original corpus. Apply
        # them once to that base even when the previous leg already wrote YAML.
        corpus = checkpoint_write["base"]
    _check_nonempty_required_corpus(
        args, path, corpus, replay_only=bool(getattr(search, "replay_only", False))
    )
    named_ranges = []
    seen_range_names = set()
    for region in getattr(profile, "metadata_fault_regions", ()) or ():
        name = str(region.name)
        seen_range_names.add(name)
        named_ranges.append({
            "name": name, "start": int(region.start), "end": int(region.end),
        })
    for name, slot in sorted(profile.memory.slots.items()):
        name_s = str(name)
        if name_s not in seen_range_names:
            seen_range_names.add(name_s)
            named_ranges.append({
                "name": name_s, "start": int(slot.base), "end": int(slot.base + slot.size),
            })
    for pr in getattr(profile.memory, "persistent_ranges", ()) or ():
        pr_name = str(getattr(pr, "name", "") or "").strip()
        if pr_name and pr_name not in seen_range_names:
            seen_range_names.add(pr_name)
            named_ranges.append({
                "name": pr_name, "start": int(pr.base), "end": int(pr.base + pr.size),
            })
    replays_here = (
        configured.replay_shard == "all"
        or search.shard_index == configured.replay_shard
    )
    envelope = {
        "entries": replay_schedule_order(corpus["entries"]) if search.plan_only or replays_here else [],
        "config": configured.to_runtime_dict(),
        "named_ranges": named_ranges,
    }
    if profile.driver_functions and getattr(search, "strip_driver_functions", True):
        envelope["driver_functions"] = list(profile.driver_functions)
    from profile_loader import recovery_symbol_table
    symbols = recovery_symbol_table(profile, repo_root, corpus_setting=(
        "--corpus" if args.corpus is not None else "state_search.corpus"
    ))
    encoded_symbols = base64.b64encode(json.dumps(
        symbols, sort_keys=True, separators=(",", ":")
    ).encode()).decode("ascii")
    context = {
        "path": path, "output_path": output_path, "base": corpus, "config": configured,
        "file_sha256": file_sha256, "input_sha256": input_sha256,
    }
    if search.shard_count > 1 and not search.plan_only:
        producer_run_id = secrets.token_hex(16)
        provenance = {
            # Effective identities are bound after calibration, immediately
            # before the sweep. Zeros keep this early crash marker valid but
            # unpublishable while avoiding artifact reads during setup.
            "firmware_sha256": "0" * 64,
            "campaign_sha256": "0" * 64,
            "shard_index": search.shard_index,
            "shard_count": search.shard_count,
            "producer_run_id": producer_run_id,
            "audit": {"status": "pending"},
        }
        with _profile_input_errors():
            delta_path = output_path.with_name(
                output_path.name + ".shard-{}.delta.yaml".format(search.shard_index)
            )
        # Invalidate any successful delta left by an earlier run before this
        # audit starts. A timeout or crash can then leave only an explicitly
        # unpublishable pending delta behind.
        pending = make_delta(
            corpus,
            [],
            [],
            getattr(profile.expect, "control_outcome", "success") or "success",
            provenance=provenance,
        )
        context.update({
            "delta": pending,
            "delta_path": delta_path,
            "provenance": provenance,
            "producer_run_id": producer_run_id,
            "delta_phase": "pending_claimed",
        })
    if not materialize:
        return context
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", suffix=".json",
        prefix="tardigrade_chain_corpus_", delete=False,
    ) as stream:
        envelope_path = Path(stream.name)
        json.dump(envelope, stream, sort_keys=True, separators=(",", ":"))
    robot_vars[:] = merge_robot_vars(robot_vars, [
        "CHAIN_CORPUS_FILE:" + str(envelope_path),
        "RECOVERY_SYMBOLS_B64:" + encoded_symbols,
    ])
    if "delta" in context:
        context["delta_path"].parent.mkdir(parents=True, exist_ok=True)
        _write_owned_chain_corpus_delta(context, context["delta"], claim=True)
    return context


def _write_owned_chain_corpus_delta(
    context,
    delta,
    *,
    claim=False,
    expected_phases=(),
    next_phase=None,
):
    """Atomically claim or advance one producer's shard delta."""
    path = Path(context["delta_path"])
    if expected_phases and context.get("delta_phase") not in expected_phases:
        raise ValueError(
            "invalid chain corpus delta transition from {!r}".format(
                context.get("delta_phase")
            )
        )
    if claim:
        written = write_delta_atomic(path, delta)
    else:
        expected_bytes = context.get("delta_bytes")
        if expected_bytes is not None:
            written = write_delta_atomic_if_unchanged(
                path, delta, expected_bytes=expected_bytes
            )
        else:
            written = write_delta_atomic_if_unchanged(path, delta, context["delta"])
    context["delta"] = delta
    context["delta_bytes"] = written
    if next_phase is not None:
        context["delta_phase"] = next_phase


def _bounded_search_evidence_error(summary):
    """Return why a sweep is incomplete beyond its new-state bound, or None."""
    try:
        require_clean_bounded_state_search_evidence(summary.get("runtime_sweep"))
    except ValueError as exc:
        return str(exc)
    return None


def _chain_corpus_delta_audit_status(summary):
    """Return the audit status a shard delta records for a non-PASS verdict.

    The decision is made from ``summary.verdict_causes``.  ``failed_findings``
    needs a FAIL verdict whose every cause is a finding of the sweep.
    ``failed_search_bound`` needs one cause to be the state search stopping
    at its configured ``max_new_states`` bound, every other cause to be a
    sweep finding, and sweep evidence that is incomplete for no other reason.
    Any other cause, a cause that is not recognized, and a missing or empty
    cause list give ``failed``.
    """
    if not isinstance(summary, dict) or summary.get("verdict_status") != "fail":
        return "failed"
    rests_on = classify_failed_verdict_causes(summary.get("verdict_causes"))
    if rests_on == "findings":
        return "failed_findings"
    if (
        rests_on in SEARCH_BOUND_VERDICT_CLASSES
        and _bounded_search_evidence_error(summary) is None
    ):
        return "failed_search_bound"
    return "failed"


def _record_failed_verdict_on_chain_corpus_delta(context, report_path, summary):
    """Record the publishable status a non-PASS verdict allows on a shard delta.

    The delta is already ``failed``.  It becomes ``failed_findings`` or
    ``failed_search_bound`` when the verdict rests on nothing else.
    """
    if context is None or context.get("delta_path") is None:
        return
    status = _chain_corpus_delta_audit_status(summary)
    if status != "failed":
        _record_chain_corpus_delta_audit(context, report_path, status)
    elif (
        classify_failed_verdict_causes(summary.get("verdict_causes"))
        in SEARCH_BOUND_VERDICT_CLASSES
    ):
        print(
            "Chain corpus shard delta stays failed: the state search stopped at "
            "max_new_states, and {}".format(
                _bounded_search_evidence_error(summary)
                or "the verdict status is not fail"
            ),
            file=sys.stderr,
        )


# Verdict causes that report an incomplete or unusable campaign, by ``kind``.
# A non-PASS verdict carrying one exits EXIT_INFRA_FAILURE; a FAIL without one
# exits EXIT_ASSERTION_FAILURE.
_INCOMPLETE_CAMPAIGN_CAUSE_KINDS = {
    "infrastructure": frozenset({
        "result_cardinality",
        "protocol_errors",
        "malformed_results",
        "oom_kills",
        "infrastructure_errors",
        "timeouts",
    }),
    "coverage_incomplete": frozenset({"skipped_points", "not_injected", "stopped"}),
    "no_points_executed": frozenset({"none_requested"}),
    "auxiliary_infrastructure": frozenset({"infrastructure_errors", "timeouts"}),
}


def _verdict_reports_incomplete_campaign(causes):
    """Whether a verdict cause says a campaign did not produce its evidence."""
    for cause in causes or ():
        if not isinstance(cause, dict):
            continue
        cause_id = cause.get("id")
        if cause_id == "terminal_error_infrastructure":
            return True
        if cause.get("kind") not in _INCOMPLETE_CAMPAIGN_CAUSE_KINDS.get(cause_id, ()):
            continue
        if (
            cause_id == "no_points_executed"
            and cause.get("campaign") == "partial_staging"
        ):
            # A partial-staging campaign that planned no points is a profile
            # expectation failure, as before.
            continue
        return True
    return False


def _chain_corpus_delta_audit_record(report_path, status):
    """Return the ``provenance.audit`` block of a result, bound to its report.

    Every result but ``passed`` lists the identifiers of the report's
    ``summary.verdict_causes``, which publication reads to tell a search
    stopped only by its new-state bound from one that also has findings.
    """
    report_bytes = Path(report_path).read_bytes()
    try:
        report = json.loads(report_bytes)
    except (TypeError, ValueError) as exc:
        raise ValueError("chain corpus shard audit report is not valid JSON") from exc
    if not isinstance(report, dict):
        raise ValueError("chain corpus shard audit report must be a JSON object")
    if status == "passed" and not is_pass_verdict(report.get("verdict")):
        raise ValueError(
            "chain corpus shard audit report does not contain a passing verdict"
        )
    if status in SIGNED_DELTA_AUDIT_STATUSES and status != "passed" and is_pass_verdict(
        report.get("verdict")
    ):
        raise ValueError(
            "chain corpus shard audit report with {} must not contain a "
            "passing verdict".format(status)
        )
    record = {
        "status": status,
        "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
    }
    if status != "passed":
        summary = report.get("summary")
        record["verdict_cause_ids"] = verdict_cause_ids(
            summary.get("verdict_causes") if isinstance(summary, dict) else None
        )
    return record


def _record_chain_corpus_delta_audit(context, report_path, status):
    """Record a durable audit result on a shard delta."""
    if context is None or context.get("delta_path") is None:
        return
    if status not in DELTA_AUDIT_STATUSES or status == "pending":
        raise ValueError("invalid chain corpus shard audit status {!r}".format(status))
    delta = copy.deepcopy(context.get("delta"))
    if not isinstance(delta, dict):
        raise ValueError("chain corpus shard delta was not completed")
    provenance = copy.deepcopy(delta.get("provenance") or {})
    provenance["audit"] = _chain_corpus_delta_audit_record(report_path, status)
    delta["provenance"] = provenance
    if status in SIGNED_DELTA_AUDIT_STATUSES:
        provenance["audit"]["delta_sha256"] = delta_payload_sha256(delta)
    expected_phases = (
        ("completed_pending",)
        if status == "failed"
        else ("failed",)
    )
    _write_owned_chain_corpus_delta(
        context,
        delta,
        expected_phases=expected_phases,
        next_phase=status,
    )


def _fail_unfinished_chain_corpus_delta(context, report_path):
    """Record a failed audit on a shard delta the audit ended without completing.

    An audit that stops before the sweep, or on an infrastructure error,
    still writes a verdict report.  The claimed delta is bound to that report
    as failed, so publication refuses it as a failed audit and not as one
    that never finished.  A delta that already carries a result is left as
    it is.
    """
    if context is None or context.get("delta_path") is None:
        return
    phase = context.get("delta_phase")
    if phase == "completed_pending":
        _record_chain_corpus_delta_audit(context, report_path, "failed")
        return
    if phase not in ("pending_claimed", "campaign_bound"):
        return
    delta = copy.deepcopy(context["delta"])
    provenance = copy.deepcopy(delta.get("provenance") or {})
    provenance["audit"] = _chain_corpus_delta_audit_record(report_path, "failed")
    delta["provenance"] = provenance
    _write_owned_chain_corpus_delta(
        context,
        delta,
        expected_phases=("pending_claimed", "campaign_bound"),
        next_phase="failed",
    )


def _bind_chain_corpus_delta_campaign(context, profile, shard_inputs):
    """Bind a pending delta to the effective inputs shared by all shards."""
    if context is None or context.get("delta_path") is None:
        return
    provenance = copy.deepcopy(context["provenance"])
    provenance["firmware_sha256"] = shard_inputs["firmware_sha256"]
    # Firmware is an independently reported identity. Keeping it out of the
    # campaign digest lets a mixed-image refusal name the direct cause while
    # the remaining effective audit inputs still have to agree.
    campaign_inputs = {
        key: value
        for key, value in shard_inputs.items()
        if key != "firmware_sha256"
    }
    # Bind the source corpus bytes without binding their runner-local path.
    # This keeps independently staged copies compatible while ensuring a
    # shard generated from a different corpus cannot enter the campaign.
    campaign_inputs["chain_corpus_sha256"] = context["input_sha256"]
    provenance["campaign_sha256"] = json_digest(campaign_inputs)
    pending = make_delta(
        context["base"],
        [],
        [],
        getattr(profile.expect, "control_outcome", "success") or "success",
        provenance=provenance,
    )
    context["provenance"] = provenance
    _write_owned_chain_corpus_delta(
        context,
        pending,
        expected_phases=("pending_claimed",),
        next_phase="campaign_bound",
    )


def _write_chain_corpus(context, corpus, saved_checkpoint):
    path = context["path"]
    target = Path(context.get("output_path") or path)
    before = context["file_sha256"]
    if _chain_corpus_file_sha256(path) != before:
        raise ValueError("chain corpus contents changed during the state search ({})".format(path))
    checkpoint_path = context.get("checkpoint_path")
    if checkpoint_path is not None and saved_checkpoint == checkpoint_path.name:
        after = hashlib.sha256(corpus_text(corpus).encode("utf-8")).hexdigest()
        if after == before and target == path:
            return
        with checkpoint_path.open(encoding="utf-8") as stream:
            checkpoint = json.load(stream)
        checkpoint["chain_corpus_write"] = {
            "base": context["base"], "before_sha256": before, "after_sha256": after,
        }
        # Publish the checkpoint before the corpus. A resume can recognize the
        # file on either side of the atomic corpus replacement.
        descriptor, temporary_name = create_umask_temp_file(
            checkpoint_path.parent,
            prefix="." + checkpoint_path.name + ".",
            suffix=".tmp",
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(checkpoint, stream, separators=(",", ":"))
                stream.flush()
                os.fsync(stream.fileno())
            temporary.replace(checkpoint_path)
        finally:
            temporary.unlink(missing_ok=True)
        if _chain_corpus_file_sha256(path) != before:
            raise ValueError("chain corpus contents changed during the state search ({})".format(path))
    target.parent.mkdir(parents=True, exist_ok=True)
    write_corpus_atomic(target, corpus)
    rejected_path = target.with_name(target.stem + ".rejected.yaml")
    rejected_path.unlink(missing_ok=True)


def _search_corpus_records(rows):
    for row in rows:
        summary = row.get("recovery_state_search_summary")
        if isinstance(summary, dict) and isinstance(summary.get("corpus"), dict):
            return summary["corpus"], summary.get("checkpoint")
    return {
        "entries_available": 0, "entries_replayed": 0, "entries_approximate": 0,
        "entries_not_found": 0, "entries_deferred": 0, "replay_boots": 0,
        "exploration_boots": 0, "replay_elapsed_s": 0.0,
    }, None


def _finish_chain_corpus(context, profile, rows):
    if context is None:
        return None, None
    budget, saved_checkpoint = _search_corpus_records(rows)
    records = budget.get("records") or []
    config = context["config"]
    expected = getattr(profile.expect, "control_outcome", "success") or "success"
    search = profile.fault_sweep.phase2_fault.state_search
    base = context["base"]
    # The runtime sees only the entries assigned to this shard. Preserve the
    # configured corpus and committed-entry count in every shard report so
    # its complete-search gate can distinguish an empty corpus from a shard
    # that intentionally did not replay it.
    budget["configured"] = True
    budget["entries_available"] = len(base.get("entries") or ())
    budget["entry_cut_counts"] = {
        str(entry["id"]): len(entry.get("keys") or entry.get("point_ids") or ())
        for entry in base.get("entries") or ()
        if entry.get("id")
    }
    policy = {
        "error_on_regression": config.error_on_regression,
        "error_on_different_failure": config.error_on_different_failure,
        "error_on_not_found": config.error_on_not_found,
        "error_on_deferred": config.error_on_deferred,
        "error_on_approximate": config.error_on_approximate,
        "accept_group_size_change": bool(
            getattr(config, "accept_group_size_change", False)
        ),
    }
    # A group_size-only replay that accept_group_size_change accepts is exact
    # for the corpus update, so the count the complete-search policy reads
    # leaves it out as well.
    entries_approximate = count_approximate_records(
        records, policy=policy, entries=base.get("entries") or ()
    )
    budget["entries_approximate"] = entries_approximate
    entries_not_found = int(budget.get("entries_not_found", 0) or 0)
    budget["entries_not_found"] = entries_not_found
    budget["replayed_here"] = bool(
        search.shard_count <= 1
        or config.replay_shard == "all"
        or search.shard_index == config.replay_shard
    )
    refusal = None
    structured_refusals = None
    policy_error = None
    rejected_update = None
    if search.plan_only:
        summary = corpus_summary(base["entries"])
        summary["not_found"] = entries_not_found
        summary["entries_not_found"] = entries_not_found
        summary["entries_approximate"] = entries_approximate
        return {
            **budget,
            "entries_approximate": entries_approximate,
            "entries_not_found": entries_not_found,
            "file": context["path"].name,
            "plan_only": True,
            "policy": policy,
            "summary": summary,
        }, None
    stopped_before_replay = any(
        isinstance(row, dict)
        and isinstance(row.get("recovery_state_search_summary"), dict)
        and str(row["recovery_state_search_summary"].get("stopped_reason") or "").strip()
        == "first_cut_selection_error"
        for row in rows
    )
    target_corpus_path = Path(context.get("output_path") or context["path"])
    if stopped_before_replay:
        delta_name = None
        if search.shard_count > 1:
            # Complete the claimed shard delta with empty rows and replay
            # records so _record_chain_corpus_delta_audit can durably mark it
            # 'failed' (audit_failed rather than crashing from campaign_bound).
            delta = make_delta(
                base,
                [],
                [],
                expected,
                provenance=context.get("provenance"),
            )
            path = context.get("delta_path") or target_corpus_path.with_name(
                target_corpus_path.name + ".shard-{}.delta.yaml".format(search.shard_index)
            )
            if context.get("delta_path") is None:
                context["delta_bytes"] = write_delta_atomic(path, delta)
                context["delta"] = delta
            else:
                _write_owned_chain_corpus_delta(
                    context,
                    delta,
                    expected_phases=(
                        "pending_claimed", "campaign_bound", "completed_pending"
                    ),
                    next_phase="completed_pending",
                )
            delta_name = path.name
        summary = corpus_summary(base["entries"])
        summary["not_found"] = 0
        summary["entries_not_found"] = 0
        summary["entries_approximate"] = 0
        report = {
            **budget,
            "replayed_here": False,
            "skipped_reason": "first_cut_selection_error",
            "entries_approximate": 0,
            "entries_not_found": 0,
            "file": context["path"].name,
            "policy": policy,
            "summary": summary,
        }
        if delta_name is not None:
            report["delta"] = delta_name
            report["replay_shard"] = config.replay_shard
            report["base_sha256"] = json_digest(base)
        return report, None
    if search.shard_count > 1:
        delta = make_delta(
            base,
            rows,
            records,
            expected,
            provenance=context.get("provenance"),
        )
        path = context.get("delta_path") or target_corpus_path.with_name(
            target_corpus_path.name + ".shard-{}.delta.yaml".format(search.shard_index)
        )
        if context.get("delta_path") is None:
            context["delta_bytes"] = write_delta_atomic(path, delta)
            context["delta"] = delta
        else:
            _write_owned_chain_corpus_delta(
                context,
                delta,
                expected_phases=(
                    "pending_claimed", "campaign_bound", "completed_pending"
                ),
                next_phase="completed_pending",
            )
        replay_rows = [
            row for row in rows
            if isinstance(row.get("corpus_replay"), dict)
            and row["corpus_replay"].get("final", True) is not False
        ]
        # This summary covers replay only; `tardigrade corpus merge` applies
        # the size limit, including its refusal, to the combined deltas.
        _, summary = update_corpus(
            base, replay_rows, records, expected_outcome=expected,
            retain_not_found_runs=config.retain_not_found_runs, max_entries=config.max_entries,
            refuse_protected_overflow=False,
        )
        report = {
            **budget,
            "entries_available": len(base["entries"]),
            "delta": path.name,
            "replay_shard": config.replay_shard,
            "replayed_here": (
                config.replay_shard == "all"
                or search.shard_index == config.replay_shard
            ),
            "base_sha256": json_digest(base),
            "policy": policy,
            "summary": summary,
            "entry_cut_counts": {
                str(entry["id"]): len(entry.get("keys") or entry.get("point_ids") or ())
                for entry in base.get("entries") or ()
                if entry.get("id")
            },
        }
    else:
        try:
            updated, summary = update_corpus(
                base, rows, records, expected_outcome=expected,
                retain_not_found_runs=config.retain_not_found_runs, max_entries=config.max_entries,
                exact_replay_keys_only=search.replay_only,
            )
        except CorpusSizeLimitError as exc:
            structured_refusals = copy.deepcopy(list(exc.report.get("refused") or []))
            # The verdict renders the stored refusal list, so the message
            # returned here is rendered from the same list.
            refusal = (
                corpus_refusal_message(structured_refusals)
                if structured_refusals
                else str(exc)
            )
            summary = exc.summary
        else:
            structured_refusals = corpus_history_refusals(
                base,
                updated,
                records,
                exact_replay_keys_only=search.replay_only,
            )
            if structured_refusals:
                refusal = corpus_refusal_message(structured_refusals)
            elif "records" in budget:
                policy_error = corpus_policy_failure(
                    summary,
                    policy,
                    records,
                    entries=base.get("entries") or (),
                )
                if policy_error:
                    rejected_path = target_corpus_path.with_name(
                        target_corpus_path.stem + ".rejected.yaml"
                    )
                    rejected_path.parent.mkdir(parents=True, exist_ok=True)
                    write_corpus_atomic(rejected_path, updated)
                    rejected_update = rejected_path.name
                else:
                    _write_chain_corpus(context, updated, saved_checkpoint)
        report = {
            **budget,
            "file": context["path"].name,
            "replay_only": bool(search.replay_only),
            "policy": policy,
            "summary": summary,
            "entry_cut_counts": {
                str(entry["id"]): len(entry.get("keys") or entry.get("point_ids") or ())
                for entry in base.get("entries") or ()
                if entry.get("id")
            },
        }
        report["entries_approximate"] = entries_approximate
        report["entries_not_found"] = entries_not_found
        summary["entries_approximate"] = entries_approximate
        summary["entries_not_found"] = entries_not_found
        if target_corpus_path != context["path"]:
            report["output_file"] = target_corpus_path.name
        if refusal:
            report["refused"] = structured_refusals or [
                {"rule": "corpus_refused", "reason": refusal}
            ]
        if policy_error:
            report["policy_failure"] = policy_error
            report["rejected_update"] = rejected_update
    report["entries_approximate"] = entries_approximate
    report["entries_not_found"] = entries_not_found
    entries_cut_off_by_point_budget = sum(
        1
        for rec in records
        if isinstance(rec, dict)
        and rec.get("status") == "budget_exhausted"
        and rec.get("reason") == POINT_BUDGET_REPLAY_REASON
    )
    entries_deferred = sum(
        1
        for rec in records
        if isinstance(rec, dict)
        and rec.get("status") in {"deferred", "budget_exhausted"}
    ) - entries_cut_off_by_point_budget
    if entries_deferred > 0:
        noun = "entry" if entries_deferred == 1 else "entries"
        print(
            "WARNING: chain corpus replay deferred {} {} "
            "(next run rotates least-recently-replayed entries first; "
            "raise corpus.replay_max_entries or corpus.replay_max_wall_time_s "
            "to replay all entries in one run).".format(entries_deferred, noun),
            file=sys.stderr,
        )
    if entries_cut_off_by_point_budget > 0:
        noun = "entry" if entries_cut_off_by_point_budget == 1 else "entries"
        print(
            "WARNING: chain corpus replay of {} {} was cut off by the point "
            "budget before the last cut; the corpus history of those entries "
            "is unchanged (raise --point-budget-s to replay them to the "
            "end).".format(entries_cut_off_by_point_budget, noun),
            file=sys.stderr,
        )
    _, candidates_without_keys = discovery_candidates_with_stats(
        rows, expected_outcome=expected
    )
    report["candidates_without_keys"] = candidates_without_keys
    if candidates_without_keys > 0:
        noun = "candidate" if candidates_without_keys == 1 else "candidates"
        print(
            "WARNING: {} corpus {} had no call-context keys; "
            "build the bootloader with debug info (-g).".format(
                candidates_without_keys, noun
            ),
            file=sys.stderr,
        )
    if isinstance(report.get("summary"), dict):
        report["summary"]["entries_approximate"] = entries_approximate
        report["summary"]["entries_not_found"] = entries_not_found
    details_by_id = {item["entry_id"]: item for item in summary["entries"]}
    for row in rows:
        replay = row.get("corpus_replay")
        if not isinstance(replay, dict):
            continue
        if replay.get("final", True) is False:
            continue
        detail = details_by_id.get(str(replay.get("entry_id") or ""))
        if detail:
            replay.update(copy.deepcopy(detail))
    if policy_error is None and report.get("replayed_here", True):
        policy_error = corpus_policy_failure(
            summary, policy, records, entries=base.get("entries") or ()
        )
        if policy_error:
            # A shard, and an update without replay records, reach the policy
            # only here.  The report carries the failure so the verdict can
            # be assembled, and rejudged, from the report alone.
            report["policy_failure"] = policy_error
    return report, refusal or policy_error


def _is_within_directory(candidate: Path, parent: Path) -> bool:
    try:
        candidate.resolve().relative_to(parent.resolve())
        return True
    except (OSError, ValueError):
        return False


def _materialize_fault_snapshot_files(
    *roots: Any,
    report_output_path: Optional[Union[str, Path]],
    temp_root: Optional[Union[str, Path]],
    keep_run_artifacts: bool,
) -> Optional[Path]:
    """Ensure every ``fault_snapshot_file`` in a finished report exists on disk.

    When ``keep_run_artifacts`` is False, Renode's temporary working directory
    is deleted at exit; copy any snapshot files referenced inside ``temp_root``
    beside ``report_output_path`` in ``<report>.snapshots/`` and rewrite the
    recorded paths. Remove any dangling ``fault_snapshot_file`` entries whose
    backing file does not exist.
    """
    out_path = Path(report_output_path).resolve() if report_output_path else None
    temp_dir = Path(temp_root).resolve() if temp_root else None
    snapshot_dir = (
        Path(str(out_path) + ".snapshots")
        if out_path is not None
        else None
    )
    copied_map: Dict[Path, Path] = {}
    used_names: Dict[str, int] = {}
    materialized_dir: Optional[Path] = None

    def _visit(node: Any) -> None:
        nonlocal materialized_dir
        if isinstance(node, list):
            for item in node:
                _visit(item)
            return
        if not isinstance(node, dict):
            return
        raw_path = node.get("fault_snapshot_file")
        if isinstance(raw_path, str) and raw_path.strip():
            src = Path(raw_path)
            if not src.is_file():
                node.pop("fault_snapshot_file", None)
            elif not keep_run_artifacts and (
                temp_dir is None or _is_within_directory(src, temp_dir)
            ):
                if snapshot_dir is None:
                    node.pop("fault_snapshot_file", None)
                else:
                    resolved_src = src.resolve()
                    dest = copied_map.get(resolved_src)
                    if dest is None:
                        snapshot_dir.mkdir(parents=True, exist_ok=True)
                        base_name = src.name or "snapshot.bin"
                        count = used_names.get(base_name, 0)
                        used_names[base_name] = count + 1
                        if count > 0:
                            stem = Path(base_name).stem
                            suffix = Path(base_name).suffix
                            dest_name = "{}_{}{}".format(stem, count, suffix)
                        else:
                            dest_name = base_name
                        dest = snapshot_dir / dest_name
                        shutil.copy2(resolved_src, dest)
                        copied_map[resolved_src] = dest
                        materialized_dir = snapshot_dir
                    node["fault_snapshot_file"] = str(dest)
        for value in list(node.values()):
            if isinstance(value, (dict, list)):
                _visit(value)

    for root in roots:
        _visit(root)
    return materialized_dir


def _cleanup_state_search_sidecars(args, sweep_summary: Optional[Dict[str, Any]]) -> None:
    """Remove superseded partial report and completed state-search checkpoints."""
    output_arg = getattr(args, "output", None)
    if not output_arg:
        return
    report_out = Path(output_arg).resolve()
    partial_path = report_out.with_name(report_out.stem + ".partial.json")
    try:
        partial_path.unlink(missing_ok=True)
    except OSError:
        pass
    rs_summary = (
        sweep_summary.get("recovery_state_search")
        if isinstance(sweep_summary, dict)
        else None
    )
    search_complete = isinstance(rs_summary, dict) and (
        rs_summary.get("complete") is True
        or rs_summary.get("stopped_reason") == "complete"
    )
    if search_complete and not getattr(args, "keep_run_artifacts", False):
        checkpoint_path = report_out.with_name(report_out.stem + ".checkpoint.json")
        try:
            cleanup_checkpoint_journal(str(checkpoint_path))
        except OSError:
            pass
        try:
            checkpoint_path.unlink(missing_ok=True)
        except OSError:
            pass


def _clear_stale_output_report(output_path: Optional[Union[str, Path]]) -> None:
    """Remove a prior report file before starting a new audit run."""
    if not output_path:
        return
    try:
        Path(output_path).unlink(missing_ok=True)
    except OSError:
        pass


def _retained_audit_runs_dir(
    results_dir: Optional[Path], repo_root: Path
) -> Path:
    """Return an absolute root so Renode can lock generated config files."""
    root = results_dir if results_dir is not None else repo_root / "results"
    return root.resolve() / "audit_runs"


def _emit_audit_output(
    args: argparse.Namespace,
    profile_name: str,
    verdict: str,
    summary_payload: Dict[str, Any],
) -> None:
    """Print concise verdict + report path by default, or full JSON with --summary-json."""
    if getattr(args, "summary_json", False):
        print(json.dumps(summary_payload, indent=2, sort_keys=True))
        return
    print("Verdict: {}".format(verdict))
    print("Report: {}".format(args.output))


def _preserve_failure_artifacts(
    work_dir: Optional[Path],
    args: argparse.Namespace,
    repo_root: Path,
) -> Optional[Path]:
    """Copy non-transient failure logs out of a temporary work directory so they survive exit."""
    if work_dir is None or not work_dir.is_dir():
        return None
    cleanup_transient_runtime_dirs(work_dir)
    if args.keep_run_artifacts:
        return work_dir
    has_files = any(p.is_file() for p in work_dir.rglob("*"))
    if not has_files:
        return None
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest_name = "failed_{}_{}".format(stamp, os.getpid())
    dest_dir: Optional[Path] = None
    try:
        runs_dir = _retained_audit_runs_dir(args.results_dir, repo_root)
        runs_dir.mkdir(parents=True, exist_ok=True)
        candidate = runs_dir / dest_name
        shutil.copytree(work_dir, candidate, dirs_exist_ok=True)
        dest_dir = candidate
    except OSError:
        try:
            fallback = Path(tempfile.mkdtemp(prefix="ota_audit_failed_"))
            shutil.copytree(work_dir, fallback, dirs_exist_ok=True)
            dest_dir = fallback
        except OSError:
            dest_dir = None
    return dest_dir


class AuditPreflightRefusal(ProfileError):
    """A compiled flash-map mismatch found while checking a profile."""

    def __init__(self, profile, geometry):
        self.profile = profile
        self.geometry = geometry
        super().__init__("geometry preflight mismatch: {}".format(
            geometry.get("reason") or "compiled map differs from profile"
        ))


@contextmanager
def _profile_input_errors():
    """Translate failures while reading the profile, its assets or audit options."""
    try:
        yield
    except (OSError, ValueError) as exc:
        raise ProfileError(str(exc)) from exc


AUDIT_REFUSALS = (ProfileError, OSError, ValueError, RuntimeError, TypeError)


def report_audit_refusal(exc, *, profile_path=None, debug=False) -> int:
    """Print an audit or check diagnostic and return its exit status."""
    if isinstance(exc, ProfileError):
        label, status = "PROFILE ERROR", EXIT_USAGE_OR_PROFILE_ERROR
    else:
        label, status = "INFRASTRUCTURE FAILURE", EXIT_INFRA_FAILURE
    if profile_path is not None:
        label += " ({})".format(profile_path)
    print("{}: {}".format(label, exc), file=sys.stderr)
    if debug:
        import traceback
        traceback.print_exc(file=sys.stderr)
    return status


def _prepare_audit_profile(args, repo_root, *, preloaded_profile=None):
    """Prepare effective inputs through the last read-only host preflight."""
    strict_root = repo_root if args.repo_root else None
    if preloaded_profile is not None:
        profile = preloaded_profile
    else:
        load_kwargs: Dict[str, Any] = {
            "strict": args.strict_profile,
            "strict_root": strict_root,
            "repo_root": repo_root,
        }
        if args.evaluation_mode is not None:
            load_kwargs["evaluation_mode"] = args.evaluation_mode
        with _profile_input_errors(), format_profile_warnings_as_lines():
            profile = load_profile(args.profile, **load_kwargs)
    from input_digests import validate_pinned_inputs
    validate_pinned_inputs(profile, repo_root, args.robot_var)
    if args.target_revision is not None:
        profile._target_revision_override = args.target_revision
    _apply_cli_profile_overrides(profile, args, repo_root)
    previous = _checkpoint_header(args.resume_state_search)
    restoring_state = bool(previous and profile.initial_states and not args.initial_state)
    if restoring_state:
        args.initial_state = previous["inputs"].get("initial_state")
        if not args.initial_state:
            raise ValueError("state search checkpoint mismatch: initial_state")
    if args.initial_state:
        matches = [
            state
            for state in profile.initial_states
            if state.name == args.initial_state
        ]
        if len(matches) != 1:
            error = ValueError if restoring_state else ProfileError
            raise error(
                "initial state {!r} was not declared exactly once by {}".format(
                    args.initial_state, args.profile
                )
            )
        profile = profile.resolve_initial_state(matches[0])
    if args.target_revision is not None:
        profile._target_revision_override = args.target_revision
    _apply_cli_profile_overrides(profile, args, repo_root)
    if args.strict_profile:
        _validate_profile_asset_containment(profile, repo_root)
    if previous:
        target = profile
        if profile.is_multi_component:
            target = next((p for p in profile.component_profiles()
                           if p.name == previous["inputs"].get("search_profile")), None)
            if target is None:
                raise ValueError("state search checkpoint mismatch: search_profile")
        validate_checkpoint(previous, _state_search_inputs(target, repo_root), host_only=True)
        if not target.fault_sweep.phase2_fault.state_search.enabled:
            raise ProfileError("--resume-state-search requires an enabled phase2_fault.state_search")
    authorization_review_analysis = None
    if getattr(profile, "authorization_review", None) is not None:
        with _profile_input_errors():
            authorization_traces = [load_trace(path) for path in args.authorization_review_traces]
        authorization_review_analysis = analyze_authorization_review(
            profile.authorization_review, authorization_traces
        )
    elif args.authorization_review_traces:
        raise ProfileError("authorization-review traces were provided but profile has no authorization_review block")

    # Resolve evaluation mode: CLI override, else profile default.
    eval_mode = args.evaluation_mode or profile.fault_sweep.evaluation_mode or "state"
    effective_stall_s, _ = _resolve_progress_stall_timeout(args, profile)
    validate_effective_fault_settings(
        profile, repo_root, evaluation_mode=eval_mode,
        progress_stall_timeout_s=effective_stall_s,
    )
    for key in getattr(profile, "input_sha256", {}):
        if key.startswith("offset_image.") and (
            not should_auto_discover_trigger(profile, eval_mode)
            or _requested_zero_fault_points(args)
            or _profile_requests_zero_fault_points(profile.fault_sweep.max_writes)
        ):
            raise ProfileError(
                "input_sha256.{} requires update_trigger: auto discovery in execute mode "
                "with a nonempty fault range and no pre_boot_state".format(key)
            )
    _validate_pre_calibration_profile(
        profile,
        repo_root,
        eval_mode=eval_mode,
        strict=bool(args.strict_profile),
        no_control=bool(args.no_control),
        args=args,
        previous=previous,
    )
    # Render the same inputs without creating the runtime transport files.
    # Rendering validates reset regions, image hashes and phase payloads too.
    for candidate in profile.component_profiles() or [profile]:
        candidate_mode = (
            candidate.fault_sweep.evaluation_mode or eval_mode
            if profile.is_multi_component else eval_mode
        )
        if profile.is_multi_component:
            _validate_pre_calibration_profile(
                candidate, repo_root, eval_mode=candidate_mode,
                strict=bool(args.strict_profile), no_control=bool(args.no_control),
                args=args, previous=previous,
            )
        with _profile_input_errors():
            candidate.robot_vars(repo_root, materialize=False)
    if profile.is_multi_component and args.no_control:
        raise ProfileError("multi-component sweeps require observed clean controls for every component")
    for index, candidate in enumerate(profile.component_profiles() or [profile]):
        search = candidate.fault_sweep.phase2_fault.state_search
        if search.enabled:
            mode = "plan_only" if search.plan_only else "replay_only" if search.replay_only else None
            if mode and previous is not None:
                raise ProfileError("{} cannot resume a state search checkpoint".format(mode))
            if not mode and args.output:
                with _profile_input_errors():
                    _state_search_checkpoint_paths(args, index if profile.is_multi_component else None)
    from renode_runner import validate_runner_spec
    validate_runner_spec(args.renode_test)
    with _profile_input_errors():
        parse_robot_vars(args.robot_var)
    _resolve_progress_stall_timeout(args, profile)
    if profile.is_multi_component and (
        args.corpus is not None
        or any(p.fault_sweep.phase2_fault.state_search.corpus.enabled
               for p in profile.component_profiles())
    ):
        raise ProfileError("chain corpus does not support multi-component state searches")
    context = None if profile.is_multi_component else _chain_corpus_context(
        args, profile, repo_root, [], previous, materialize=False
    )
    if profile.fault_sweep.phase2_fault.state_search.replay_only and context is None:
        raise ProfileError("state_search.replay_only requires corpus.path or --corpus")
    if previous is not None and previous.get("notices") is not None:
        from script_notices import merge_notices
        merge_notices(previous["notices"])
    if not profile.is_multi_component and (
        not should_auto_discover_trigger(profile, eval_mode)
        or _requested_zero_fault_points(args)
        or _profile_requests_zero_fault_points(profile.fault_sweep.max_writes)
    ):
        geometry = validate_compiled_flash_map(profile, repo_root)
        profile._geometry_preflight = geometry
        if geometry.get("status") == "mismatch" and args.check_only:
            raise AuditPreflightRefusal(profile, geometry)
    if _uses_calibration_cache(args, profile, eval_mode):
        import contextlib
        import io
        diagnostics = contextlib.nullcontext() if args.check_only else contextlib.redirect_stderr(io.StringIO())
        with diagnostics:
            load_calibration(
                args.reuse_calibration, "", repo_root,
                expected_sha256=args.reuse_calibration_sha256 or None,
                allow_unsigned=args.trust_unsigned_calibration_cache,
                hmac_key=None if args.reuse_calibration_sha256 else get_local_calibration_hmac_key(create=False),
                recalibrate_on_unauthenticated=args.recalibrate_on_unauthenticated_cache,
                validate_only=True,
            )
    _prepare_uncalibrated_fault_plan(args, profile, repo_root, eval_mode)
    return profile, previous, authorization_review_analysis, eval_mode


def _prepare_audit_campaign(args, profile, repo_root):
    """Validate every initial-state child before any campaign starts."""
    if profile.initial_states and not (args.initial_state or args.resume_state_search):
        for index, state in enumerate(profile.initial_states):
            child_args = copy.copy(args)
            child_args.initial_state = state.name
            search_profiles = profile.component_profiles() or [profile]
            if args.output and any(p.fault_sweep.phase2_fault.state_search.enabled for p in search_profiles):
                with _profile_input_errors():
                    child_args.output = str(Path(args.output).resolve().with_suffix(".state-{:04d}.json".format(index)))
            _prepare_audit_profile(child_args, repo_root, preloaded_profile=profile)
    else:
        _prepare_audit_profile(args, repo_root, preloaded_profile=profile)


def _main_single(
    parsed_args: Optional[argparse.Namespace] = None,
    *,
    preloaded_profile: Optional[ProfileConfig] = None,
    shared_session_holder: Optional[Dict[str, Any]] = None,
) -> int:
    run_started_monotonic = time.monotonic()
    args = parsed_args if parsed_args is not None else parse_args()
    repo_root = Path(args.repo_root) if args.repo_root else REPO_ROOT
    strict_root = repo_root if args.repo_root else None
    temp_ctx: Optional[tempfile.TemporaryDirectory[str]] = None
    notice_ctx = None
    point_budget_env_was_set = "OTA_RENODE_POINT_TIMEOUT_S" in os.environ
    previous_point_budget_env = os.environ.get("OTA_RENODE_POINT_TIMEOUT_S")
    control_budget_env_was_set = "OTA_RENODE_CONTROL_TIMEOUT_S" in os.environ
    previous_control_budget_env = os.environ.get("OTA_RENODE_CONTROL_TIMEOUT_S")
    periph_cache_env_was_set = "TARDIGRADE_PERIPHERAL_CACHE_DIR" in os.environ
    previous_periph_cache_env = os.environ.get("TARDIGRADE_PERIPHERAL_CACHE_DIR")
    pgid_registry_owned = False
    pgid_registry_dir: Optional[Path] = None
    if os.environ.get(PGID_REGISTRY_ENV, "").strip():
        pgid_registry_dir = Path(os.environ[PGID_REGISTRY_ENV])
    interrupted_signal: List[int] = []
    prev_sigterm = None
    installed_sigterm = False
    prev_debug_diagnostics = set_debug_diagnostics(bool(getattr(args, "debug", False)))

    def _handle_sigterm(signum: int, _frame: Any) -> None:
        interrupted_signal.append(signum)
        raise KeyboardInterrupt()

    try:
        try:
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)
            installed_sigterm = True
        except (ValueError, OSError):
            installed_sigterm = False
        profile, previous, authorization_review_analysis, eval_mode = _prepare_audit_profile(
            args, repo_root, preloaded_profile=preloaded_profile
        )
        if getattr(args, "check_only", False):
            print("OK {}".format(profile.name))
            return 0
        if args.point_budget_s is not None:
            os.environ["OTA_RENODE_POINT_TIMEOUT_S"] = str(args.point_budget_s)
        if args.control_budget_s is not None:
            os.environ["OTA_RENODE_CONTROL_TIMEOUT_S"] = str(args.control_budget_s)
        if getattr(args, "peripheral_cache_dir", None) is not None:
            os.environ["TARDIGRADE_PERIPHERAL_CACHE_DIR"] = str(
                Path(args.peripheral_cache_dir).expanduser().resolve()
            )
        robot_suite = args.robot_suite or DEFAULT_ROBOT_SUITE
        if not os.environ.get(PGID_REGISTRY_ENV, "").strip():
            pgid_registry_dir = Path(tempfile.mkdtemp(prefix="tardigrade_pgids_"))
            os.environ[PGID_REGISTRY_ENV] = str(pgid_registry_dir)
            pgid_registry_owned = True
        if profile.success_criteria.image_hash:
            print("Discovery mode: image hash validation enabled.", file=sys.stderr)
        if profile.update_trigger:
            print(
                "Update trigger: {} on slot '{}' ({} pre_boot writes generated).".format(
                    profile.update_trigger.type,
                    profile.update_trigger.slot,
                    len(profile.pre_boot_state),
                ),
                file=sys.stderr,
            )
        if eval_mode == "state":
            print(
                "Evaluation mode: state (models a direct staging-to-exec copy; "
                "the bootloader is not run after the cut).",
                file=sys.stderr,
            )
        else:
            print(
                "Evaluation mode: {} (resets and runs the bootloader CPU on each "
                "faulted state).".format(eval_mode),
                file=sys.stderr,
            )
        renode_test = ensure_tool(args.renode_test)

        # Stall timeout: CLI overrides profile, profile overrides env/default.
        stall_timeout, stall_timeout_configured = _resolve_progress_stall_timeout(
            args, profile
        )
        campaign_stall_configured = bool(
            getattr(args, "_progress_stall_explicit", False)
            or any(a.startswith("--progress-stall-timeout") for a in sys.argv)
            or getattr(args, "_progress_stall_env_explicit", False)
        )
        from script_notices import merge_notices
        notice_parent = (
            Path(shared_session_holder["work_dir"]).resolve()
            if shared_session_holder is not None and shared_session_holder.get("work_dir")
            else None
        )
        if notice_parent is None:
            notice_ctx = tempfile.TemporaryDirectory(prefix="tardigrade_notices_")
        else:
            notice_ctx = tempfile.TemporaryDirectory(prefix="tardigrade_notices_", dir=notice_parent)
        args._notice_dir = str(Path(notice_ctx.name).resolve())
        if previous is not None and previous.get("notices") is not None:
            seed = merge_notices(previous["notices"])
            Path(notice_ctx.name, "resumed.json").write_text(json.dumps(seed), encoding="utf-8")
        extra_robot_vars = parse_robot_vars(args.robot_var)
        extra_robot_vars.append("NOTICE_DIR:" + args._notice_dir)
        if notice_parent is not None:
            extra_robot_vars.append("MULTI_MOUNT_NOTICES:" + str(notice_parent))
        robot_vars = _common_robot_vars(
            profile,
            repo_root,
            evaluation_mode=eval_mode,
            stall_timeout=stall_timeout,
            stall_timeout_configured=stall_timeout_configured,
            extra_robot_vars=extra_robot_vars,
        )
        chain_corpus_context = (
            None if profile.is_multi_component else
            _chain_corpus_context(args, profile, repo_root, robot_vars, previous)
        )
        _clear_stale_output_report(args.output)
        # Follow-up children intentionally reuse the candidate initial-state
        # profile while overriding only the fixed transport value.  Echo the
        # effective value in the report, rather than the profile's original N,
        # so the host can prove that the child actually ran N-1.
        boundary_report_value = getattr(profile, "boundary_value", None)
        for robot_var in robot_vars:
            key, separator, raw_value = str(robot_var).partition(":")
            if key == "BOUNDARY_VALUE" and separator:
                try:
                    boundary_report_value = int(raw_value, 10)
                except (TypeError, ValueError):
                    boundary_report_value = None
                break

        # Write success_criteria_overrides to a temp file so the .resc can
        # read it directly, bypassing Robot→Renode variable escaping issues.
        _overrides_file = None
        _overrides_prefix = "SUCCESS_CRITERIA_OVERRIDES:"
        for rv in robot_vars:
            if rv.startswith(_overrides_prefix):
                b64_val = rv[len(_overrides_prefix):]
                padded = b64_val + "=" * (-len(b64_val) % 4)
                raw_json = base64.b64decode(padded).decode()
                _overrides_file = tempfile.NamedTemporaryFile(
                    mode="w", suffix=".json", prefix="tardigrade_overrides_",
                    delete=False,
                )
                _overrides_file.write(raw_json)
                _overrides_file.close()
                robot_vars = [
                    v for v in robot_vars if not v.startswith(_overrides_prefix)
                ]
                robot_vars.append(
                    "SUCCESS_CRITERIA_OVERRIDES_FILE:{}".format(_overrides_file.name)
                )
                break

        run_memory = RunMemoryTracker()
        run_memory_ctx = run_memory.track()
        run_memory_ctx.__enter__()
        # -------------------------------------------------------------------
        # Multi-component dispatch
        # -------------------------------------------------------------------
        if profile.is_multi_component:
            _progress(
                "Multi-component profile detected: {} components.".format(
                    len(profile.multi_component.components)
                )
            )

            # Work directory for multi-component run.
            if args.keep_run_artifacts:
                execution_dir = _retained_audit_runs_dir(
                    args.results_dir, repo_root
                )
                execution_dir.mkdir(parents=True, exist_ok=True)
                work_dir = execution_dir / dt.datetime.now(dt.timezone.utc).strftime(
                    "%Y%m%dT%H%M%SZ"
                )
                work_dir.mkdir(parents=True, exist_ok=True)
            else:
                temp_ctx = tempfile.TemporaryDirectory(prefix="ota_audit_")
                work_dir = Path(temp_ctx.name)

            def component_checkpoint(index, component, variables):
                resume = previous
                if resume and resume["inputs"]["search_profile"] != component.name:
                    resume = None
                return _state_search_checkpoint_vars(component, repo_root, args, variables, resume, index)

            not_requested_expected_points = _expected_points_outside_requested_range(
                profile, args.fault_start, args.fault_end
            )
            mc_result = run_multi_component_sweep(
                checkpoint_vars=component_checkpoint,
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                profile=profile,
                # Only campaign-level CLI values belong in the base layer.
                # Passing the parent's fully rendered profile variables here
                # lets conditional settings (for example image hashing or a
                # structured success-check contract) leak into components that
                # intentionally omit them.
                robot_vars_base=_multi_component_campaign_robot_vars(
                    extra_robot_vars,
                    stall_timeout,
                    stall_timeout_configured=campaign_stall_configured,
                ),
                work_dir=work_dir,
                renode_remote_server_dir=args.renode_remote_server_dir,
                evaluation_mode=eval_mode,
                quick=args.quick,
                fault_step=args.fault_step,
                fault_start=args.fault_start,
                fault_end=args.fault_end,
                max_cuts=args.max_cuts,
                num_workers=_resolve_effective_workers(args, profile),
                max_batch_points=args.max_batch_points,
                no_trace_replay=args.no_trace_replay,
                no_hash_bypass=args.no_hash_bypass,
                keep_run_artifacts=args.keep_run_artifacts,
                no_control=args.no_control,
                allow_state_evaluator=args.allow_mcuboot_state_evaluator,
                profile_strict=args.strict_profile,
                profile_strict_root=strict_root,
                not_requested_expected_points=not_requested_expected_points,
                require_expected_points=bool(args.require_expected_points),
            )

            # Determine a verdict from all per-component controls, fault
            # results, and combined outcomes.
            combined_summary = mc_result["combined_summary"]
            ownership_plan = ownership_plan_for_report(
                getattr(profile, "ownership_plan", None)
            )
            mc_verdict, mc_verdict_causes = assemble_multi_component_verdict(
                mc_result,
                profile,
                fail_on_unclassified_findings=bool(
                    args.fail_on_unclassified_findings
                ),
                require_complete_state_search=bool(
                    args.require_complete_state_search
                ),
                allow_empty_corpus=bool(args.allow_empty_corpus),
                allow_deferred_corpus_replay=bool(
                    getattr(args, "allow_deferred_corpus_replay", False)
                ),
                authorization_review_analysis=authorization_review_analysis,
                ownership_plan=ownership_plan,
            )

            payload: Dict[str, Any] = {
                "engine": "renode-test",
                "profile": profile.name,
                "profile_path": str(profile.profile_path) if profile.profile_path else None,
                "project_root": str(Path(repo_root).resolve()),
                "report_schema_version": REPORT_SCHEMA_VERSION,
                "schema_version": profile.schema_version,
                "multi_component": True,
                "image_loads_by_component": {
                    name: _observed_image_loads(data.get("results", []))
                    for name, data in mc_result["per_component"].items()
                },
                "verdict": mc_verdict,
                "summary": {
                    "verdict_causes": mc_verdict_causes,
                    "combined": combined_summary,
                    "ownership_layout": ownership_plan,
                    "per_component": {
                        name: data["summary"]
                        for name, data in mc_result["per_component"].items()
                    },
                },
                "combined_results": mc_result["combined_results"],
                "control_combined_result": mc_result.get(
                    "control_combined_result"
                ),
                "control_state": mc_result.get("control_state"),
                "control_invariant_violations": mc_result.get(
                    "control_invariant_violations", []
                ),
                "authorization_review_analysis": authorization_review_analysis,
                "expect": {
                    "should_find_issues": profile.expect.should_find_issues,
                    "mode": profile.expect.mode,
                    "control_outcome": profile.expect.control_outcome,
                    "allow_control_only_issues": bool(profile.expect.allow_control_only_issues),
                    "required_issue_reasons": list(profile.expect.required_issue_reasons),
                    "ignored_issue_fault_types": list(profile.expect.ignored_issue_fault_types),
                    "points": profile.expect.points,
                },
                "execution": {
                    "run_utc": dt.datetime.now(dt.timezone.utc).replace(
                        microsecond=0
                    ).isoformat().replace("+00:00", "Z"),
                    "workers": _resolve_effective_workers(args, profile),
                    "not_requested_expected_points": list(
                        not_requested_expected_points
                    ),
                    "require_expected_points": bool(args.require_expected_points),
                    "assert_expected_points": bool(args.assert_expected_points),
                },
                "emulation": _report_emulation_provenance(profile, eval_mode),
                "memory": merge_memory_snapshots(
                    run_memory.snapshot(),
                    *(
                        data["summary"].get("memory")
                        for data in mc_result["per_component"].values()
                        if isinstance(data, dict) and isinstance(data.get("summary"), dict)
                    ),
                ),
                **_report_provenance(profile, repo_root),
            }
            from input_digests import loaded_pin_errors
            input_pin_errors, _ = loaded_pin_errors(profile, repo_root, payload)
            if input_pin_errors:
                mc_verdict = "ERROR — " + "; ".join(input_pin_errors)
                payload["verdict"] = mc_verdict
                payload["summary"]["verdict_status"] = "error"
                payload["summary"]["verdict_causes"].extend(
                    _verdict_cause("infrastructure", message) for message in input_pin_errors
                )
            resolved_runtime_profile = _resolved_runtime_profile(profile)
            if resolved_runtime_profile is not None:
                payload["resolved_profile"] = resolved_runtime_profile

            _materialize_fault_snapshot_files(
                payload,
                mc_result.get("per_component"),
                report_output_path=args.output,
                temp_root=work_dir if temp_ctx is not None else None,
                keep_run_artifacts=bool(args.keep_run_artifacts),
            )
            attach_security_aggregate(payload)
            runs = None
            if requested(args):
                parent = profile_run(args, payload, profile, repo_root)
                components = []
                for component in profile.multi_component.components:
                    child = component.to_profile_config(profile)
                    evidence = mc_result["per_component"][component.name]
                    data = {"runtime_sweep_results": evidence["results"], "summary": {"runtime_sweep": evidence["summary"]},
                            "expect": {"control_outcome": child.expect.control_outcome}}
                    components.append(profile_run(args, data, child, repo_root, component.name))
                parent.components = tuple(components)
                runs = [parent]
            write_audit_report(args, payload, profile, repo_root, runs)

            _emit_audit_output(
                args,
                profile.name,
                mc_verdict,
                {
                    "profile": profile.name,
                    "verdict": mc_verdict,
                    "summary": payload["summary"],
                },
            )

            if input_pin_errors:
                return EXIT_INFRA_FAILURE
            if _assert_expected_points_failed(
                args,
                (
                    data["summary"]
                    for data in mc_result["per_component"].values()
                ),
            ):
                return EXIT_ASSERTION_FAILURE
            if not is_pass_verdict(mc_verdict) and not args.no_assert_verdict:
                if mc_verdict.strip().upper().startswith(("INCONCLUSIVE", "ERROR")):
                    return EXIT_INFRA_FAILURE
                return EXIT_ASSERTION_FAILURE
            return 0

        # Work directory.
        if args.keep_run_artifacts:
            execution_dir = _retained_audit_runs_dir(args.results_dir, repo_root)
            execution_dir.mkdir(parents=True, exist_ok=True)
            work_dir = execution_dir / dt.datetime.now(dt.timezone.utc).strftime(
                "%Y%m%dT%H%M%SZ"
            )
            work_dir.mkdir(parents=True, exist_ok=True)
            try:
                report_artifacts_dir = str(work_dir.relative_to(repo_root))
            except ValueError:
                report_artifacts_dir = str(work_dir)
        else:
            temp_ctx = tempfile.TemporaryDirectory(prefix="ota_audit_")
            work_dir = Path(temp_ctx.name)
            report_artifacts_dir = "temporary"

        robot_vars = attach_peripheral_compile_vars(
            robot_vars, profile, repo_root, work_dir
        )
        from renode_runner import prepare_elf_symbol_table
        symbol_input_dir = work_dir / 'symbol_inputs'
        if shared_session_holder is not None and shared_session_holder.get('work_dir'):
            symbol_input_dir = (Path(shared_session_holder['work_dir']) / 'symbol_inputs'
                                / hashlib.sha256(str(work_dir).encode('utf-8')).hexdigest())
        robot_vars = prepare_elf_symbol_table(robot_vars, symbol_input_dir, input_root=repo_root)

        timing_budget = None
        discovery: Optional[TriggerDiscoveryResult] = None
        geometry_preflight: Optional[Dict[str, Any]] = None
        max_writes = profile.fault_sweep.max_writes
        zero_point_execute_request = eval_mode == "execute" and (
            _requested_zero_fault_points(args)
            or _profile_requests_zero_fault_points(max_writes)
        )
        if zero_point_execute_request:
            robot_vars = merge_robot_vars(
                robot_vars,
                ["ZERO_POINT_EXECUTE_CONTROL:true"],
            )

        if should_auto_discover_trigger(profile, eval_mode) and not zero_point_execute_request:
            discovery = discover_update_trigger(
                profile,
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                work_dir=work_dir,
                renode_remote_server_dir=args.renode_remote_server_dir,
                keep_run_artifacts=args.keep_run_artifacts,
                robot_vars_factory=lambda candidate: _common_robot_vars(
                    candidate,
                    repo_root,
                    evaluation_mode=eval_mode,
                    stall_timeout=min(float(stall_timeout), 10.0),
                    stall_timeout_configured=(
                        stall_timeout_configured or float(stall_timeout) > 10.0
                    ),
                    extra_robot_vars=extra_robot_vars,
                ),
            )
            if not discovery.succeeded:
                is_infra_error = _write_trigger_discovery_failure(
                    args=args,
                    profile=profile,
                    repo_root=repo_root,
                    report_artifacts_dir=report_artifacts_dir,
                    discovery=discovery,
                )
                _fail_unfinished_chain_corpus_delta(chain_corpus_context, args.output)
                if args.no_assert_verdict:
                    return 0
                return EXIT_INFRA_FAILURE if is_infra_error else EXIT_ASSERTION_FAILURE
            profile = discovery.selected_profile or profile
            robot_vars = discovery.selected_robot_vars or robot_vars
            robot_vars = attach_peripheral_compile_vars(
                [
                    v
                    for v in robot_vars
                    if not v.startswith(("PERIPHERAL_SOURCES:",))
                ],
                profile,
                repo_root,
                work_dir,
            )
            print(
                "Trigger discovery selected '{}' for '{}'.".format(
                    discovery.selected_strategy,
                    profile.name,
                ),
                file=sys.stderr,
            )
        else:
            geometry_preflight = profile._geometry_preflight
            if geometry_preflight.get("status") == "mismatch":
                _write_geometry_preflight_failure(
                    args=args,
                    profile=profile,
                    repo_root=repo_root,
                    geometry=geometry_preflight,
                )
                _fail_unfinished_chain_corpus_delta(chain_corpus_context, args.output)
                return 0 if args.no_assert_verdict else EXIT_ASSERTION_FAILURE

            robot_vars, timing_budget = calibrate_flash_timing(
                robot_vars=robot_vars, profile=profile, repo_root=repo_root,
                renode_test=renode_test, robot_suite=robot_suite, work_dir=work_dir,
                renode_remote_server_dir=args.renode_remote_server_dir,
                keep_run_artifacts=args.keep_run_artifacts,
            )

        # -------------------------------------------------------------------
        # Calibration
        # -------------------------------------------------------------------
        cal: Optional[CalibrationResult] = (
            discovery.selected_calibration if discovery is not None else None
        )
        trace_file: Optional[str] = None
        program_trace_file: Optional[str] = None
        erase_trace_file: Optional[str] = None
        trace_file_bin: Optional[str] = None
        erase_trace_file_bin: Optional[str] = None
        total_erases: int = 0
        total_i2c_transactions: int = 0
        total_otp_blows: int = 0
        setup_writes: int = 0
        calibration_source_override: Optional[str] = (
            "trigger_discovery" if cal is not None else None
        )
        calibration_performed = cal is not None
        control_only_calibration_fallback: Optional[str] = None
        # Determine whether erase-trace capture is needed during calibration.
        fault_types = profile.fault_sweep.fault_types
        include_erase_fault_points = bool(
            getattr(profile.fault_sweep, "include_erase_fault_points", False)
        )
        include_erases = (
            "interrupted_erase" in fault_types
            or "multi_sector_atomicity" in fault_types
            or include_erase_fault_points
        )
        distinct_states_active = (
            getattr(profile.fault_sweep, "sweep_strategy", "heuristic")
            == "distinct_states"
            or getattr(
                profile.fault_sweep.phase2_fault.state_search,
                "first_cut_mode",
                "quick",
            )
            == "distinct_states"
        )
        first_cut_accounting_active = _first_cut_accounting_needs_erase_trace(
            profile,
            eval_mode,
            fault_types,
        )
        include_erase_trace = (
            include_erases
            or "swap_progress" in fault_types
            or "security_state_erase" in fault_types
            or distinct_states_active
            or first_cut_accounting_active
            or profile.fault_sweep.phase2_fault.state_search.enabled
        )

        # Pass fault_types to calibration so erase trace is captured.
        if include_erase_trace:
            robot_vars.append("FAULT_TYPES:both")

        should_calibrate_for_trace = _needs_trace_calibration(args, profile, eval_mode)
        # Prepare hash bypass for faulted sweep runs only.  Calibration and
        # clean controls always execute without bypass so they remain a
        # trustworthy baseline.
        # Auto-disable when instruction_skip is a fault type — hash bypass
        # patches SHA-256 to return 0, which breaks image validation and
        # makes instruction_skip findings meaningless.
        effective_no_hash_bypass = bool(args.no_hash_bypass)
        if not effective_no_hash_bypass:
            bypass_syms = list(profile.fault_sweep.sweep_hash_bypass_symbols or [])
            if bypass_syms and "instruction_skip" in fault_types:
                print(
                    "WARNING: sweep_hash_bypass_symbols disabled — "
                    "incompatible with instruction_skip fault type",
                    file=sys.stderr,
                )
                bypass_syms = []
                effective_no_hash_bypass = True
            if bypass_syms:
                robot_vars.append(
                    "HASH_BYPASS_SYMBOLS:{}".format(",".join(bypass_syms))
                )

        _session_workers = _resolve_effective_workers(args, profile)
        _use_persistent_session = _should_reuse_single_worker_audit_session(
            profile, eval_mode, args, _session_workers
        )
        audit_session: Optional[PersistentAuditSession] = None
        _session_configured_for_profile = False
        session_command_errors = []

        def _ensure_audit_session(extra_mount_vars: Optional[List[str]] = None) -> PersistentAuditSession:
            nonlocal audit_session, _session_configured_for_profile
            if audit_session is not None and _session_configured_for_profile:
                return audit_session
            mount_vars: List[str] = []
            if shared_session_holder is not None and shared_session_holder.get("mount_vars"):
                mount_vars.extend(shared_session_holder["mount_vars"])
            if args.output:
                report_out = Path(args.output).resolve()
                mount_vars.append(
                    "STATE_SEARCH_CHECKPOINT:{}".format(
                        report_out.with_name(report_out.stem + ".checkpoint.json")
                    )
                )
                mount_vars.append(
                    "STATE_SEARCH_PARTIAL_REPORT:{}".format(
                        report_out.with_name(report_out.stem + ".partial.json")
                    )
                )
            if args.resume_state_search:
                mount_vars.append(
                    "STATE_SEARCH_RESUME:{}".format(
                        Path(args.resume_state_search).resolve()
                    )
                )
            if extra_mount_vars:
                mount_vars.extend(extra_mount_vars)
            session_startup_vars = build_fault_robot_vars(
                robot_vars,
                profile,
                no_hash_bypass=effective_no_hash_bypass,
            )
            if shared_session_holder is not None:
                existing_session = shared_session_holder.get("session")
                if existing_session is not None and getattr(existing_session, "is_alive", False):
                    try:
                        reconf_resp = existing_session.reconfigure(
                            profile=profile,
                            robot_vars=session_startup_vars,
                            repo_root=repo_root,
                            work_dir=work_dir,
                        )
                    except RenodeCommandError as exc:
                        session_command_errors.append(exc)
                        existing_session.close()
                        shared_session_holder.pop('session', None)
                        return _ensure_audit_session(extra_mount_vars)
                    shared_session_holder["platform_reloads"] = int(
                        getattr(existing_session, "platform_reloads", 0)
                    )
                    shared_session_holder["reconfigure_count"] = int(
                        getattr(existing_session, "reconfigure_count", 0)
                    )
                    print(
                        "[audit] Reusing persistent emulator session for '{}' "
                        "(platform_reloaded={}).".format(
                            profile.name,
                            bool(reconf_resp.get("platform_reloaded", False)),
                        ),
                        file=sys.stderr,
                    )
                    audit_session = existing_session
                    _session_configured_for_profile = True
                    return audit_session
            session_work_dir = (
                Path(shared_session_holder["work_dir"]).resolve()
                if shared_session_holder is not None and shared_session_holder.get("work_dir")
                else work_dir
            )
            audit_session = PersistentAuditSession(
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                profile=profile,
                robot_vars=session_startup_vars,
                work_dir=session_work_dir,
                renode_remote_server_dir=args.renode_remote_server_dir,
                mount_vars=mount_vars,
                keep_run_artifacts=args.keep_run_artifacts,
            )
            audit_session.start()
            _session_configured_for_profile = True
            if shared_session_holder is not None:
                shared_session_holder["session"] = audit_session
                shared_session_holder["session_starts"] = (
                    int(shared_session_holder.get("session_starts", 0)) + 1
                )
            return audit_session

        calibration_cache_missing_peak = False
        if max_writes == "auto":
            if zero_point_execute_request:
                max_writes = int(profile.fault_sweep.max_writes_cap)
                calibration_source_override = "skipped_control_only"
                print(
                    "Skipping calibration for '{}' — zero fault points requested; "
                    "using control budget {} writes.".format(
                        profile.name,
                        max_writes,
                    ),
                    file=sys.stderr,
                )
            elif eval_mode == "state" and "exec" in profile.memory.slots:
                # State mode: compute write count from slot geometry.
                exec_slot = profile.memory.slots["exec"]
                max_writes = exec_slot.size // profile.memory.write_granularity
                print("Computed write count from slot geometry: {} writes.".format(max_writes), file=sys.stderr)
            elif _can_skip_auto_calibration(profile, eval_mode):
                max_writes = 0
                print(
                    "Skipping calibration for '{}' — fault points derive from "
                    "configured regions/symbols without write-count tracing.".format(
                        profile.name
                    ),
                    file=sys.stderr,
                )
            else:
                # Try loading from calibration cache.
                _cal_cache_path = args.reuse_calibration
                _cal_cache_key = ""
                if _cal_cache_path:
                    _cal_cache_key, cal = _load_calibration_cache(
                        args, profile, repo_root, renode_test, robot_vars, work_dir,
                    )
                    if cal is not None:
                        _recal_peak, _peak_fallback = _should_recalibrate_peakless_cache(
                            args, profile, cal, _cal_cache_path
                        )
                        if _recal_peak:
                            print(
                                "Reused calibration cache {} has no peak_rss_bytes for workers: auto; "
                                "recalibrating to measure per-worker peak memory and refresh cache.".format(
                                    _cal_cache_path
                                ),
                                file=sys.stderr,
                            )
                            cal = None
                        else:
                            calibration_cache_missing_peak = _peak_fallback
                            calibration_source_override = "cache"
                            calibration_performed = False

                if cal is None:
                    print("Calibrating write count for '{}'...".format(profile.name), file=sys.stderr)
                    try:
                        if _use_persistent_session:
                            cal = _ensure_audit_session().run_calibration(
                                profile=profile,
                                robot_vars=_without_hash_bypass(robot_vars),
                            )
                        else:
                            cal = run_calibration(
                                repo_root=repo_root,
                                renode_test=renode_test,
                                robot_suite=robot_suite,
                                profile=profile,
                                robot_vars=_without_hash_bypass(robot_vars),
                                work_dir=work_dir,
                                renode_remote_server_dir=args.renode_remote_server_dir,
                                keep_run_artifacts=args.keep_run_artifacts,
                            )
                        calibration_performed = True
                    except RuntimeError as exc:
                        if not _can_fallback_to_control_only_calibration(profile, exc):
                            raise
                        control_only_calibration_fallback = str(exc)
                        calibration_source_override = "control_only_fallback"
                        max_writes = 0
                        total_erases = 0
                        setup_writes = 0
                        total_i2c_transactions = 0
                        total_otp_blows = 0
                        trace_file = None
                        program_trace_file = None
                        erase_trace_file = None
                        trace_file_bin = None
                        erase_trace_file_bin = None
                        cal = None
                        print(
                            "Calibration fallback: {}. Proceeding with control-only execute report.".format(
                                exc
                            ),
                            file=sys.stderr,
                        )
                    if _cal_cache_key and cal is not None:
                        save_calibration(
                            _cal_cache_path,
                            cal,
                            _cal_cache_key,
                            hmac_key=get_local_calibration_hmac_key(create=True),
                        )
                        print(
                            "Saved calibration to cache: {}".format(_cal_cache_path),
                            file=sys.stderr,
                        )
                if cal is not None:
                    max_writes = cal.total_writes
                    total_erases = cal.total_erases
                    trace_file = cal.trace_file
                    program_trace_file = cal.program_trace_file
                    erase_trace_file = cal.erase_trace_file
                    trace_file_bin = cal.trace_file_bin
                    erase_trace_file_bin = cal.erase_trace_file_bin
                    # For image hash discovery mode: use calibration-computed
                    # exec hash as the ground truth for what a successful
                    # operation produces.
                    if cal.calibration_exec_hash:
                        robot_vars, discovered_hash_used = _merge_calibration_expected_exec_hash(
                            robot_vars,
                            cal.calibration_exec_hash,
                            cal.calibration_boot_outcome,
                        )
                        message = (
                            "Calibration: populated undeclared exec slot hash = {}..."
                            if discovered_hash_used
                            else "Calibration: retained declared exec slot hash; observed {}..."
                        )
                        print(
                            message.format(cal.calibration_exec_hash[:16]),
                            file=sys.stderr,
                        )
                    setup_writes = cal.setup_writes
                    total_i2c_transactions = cal.total_i2c_transactions
                    total_otp_blows = cal.total_otp_blows
                    cal_parts = ["{} NVM writes".format(max_writes)]
                    if include_erase_trace:
                        cal_parts.append("{} page erases".format(total_erases))
                    if total_i2c_transactions > 0:
                        cal_parts.append("{} I2C transactions".format(total_i2c_transactions))
                    if total_otp_blows > 0:
                        cal_parts.append("{} OTP blows".format(total_otp_blows))
                    print("Calibration: {}.".format(", ".join(cal_parts)), file=sys.stderr)
        else:
            max_writes = int(max_writes)
            if zero_point_execute_request:
                calibration_source_override = "skipped_control_only"
                print(
                    "Skipping trace calibration for '{}' — zero fault points requested.".format(
                        profile.name
                    ),
                    file=sys.stderr,
                )
            elif should_calibrate_for_trace:
                # Try loading from calibration cache.
                _cal_cache_path = args.reuse_calibration
                _cal_cache_key = ""
                if _cal_cache_path:
                    _cal_cache_key, cal = _load_calibration_cache(
                        args, profile, repo_root, renode_test, robot_vars, work_dir,
                    )
                    if cal is not None:
                        _recal_peak, _peak_fallback = _should_recalibrate_peakless_cache(
                            args, profile, cal, _cal_cache_path
                        )
                        if _recal_peak:
                            print(
                                "Reused calibration cache {} has no peak_rss_bytes for workers: auto; "
                                "recalibrating to measure per-worker peak memory and refresh cache.".format(
                                    _cal_cache_path
                                ),
                                file=sys.stderr,
                            )
                            cal = None
                        else:
                            calibration_cache_missing_peak = _peak_fallback
                            calibration_source_override = "cache"
                            calibration_performed = False

                if cal is None:
                    print(
                        "Calibrating trace for bounded execute-mode sweep '{}'...".format(
                            profile.name
                        ),
                        file=sys.stderr,
                    )
                    try:
                        if _use_persistent_session:
                            cal = _ensure_audit_session().run_calibration(
                                profile=profile,
                                robot_vars=_without_hash_bypass(robot_vars),
                            )
                        else:
                            cal = run_calibration(
                                repo_root=repo_root,
                                renode_test=renode_test,
                                robot_suite=robot_suite,
                                profile=profile,
                                robot_vars=_without_hash_bypass(robot_vars),
                                work_dir=work_dir,
                                renode_remote_server_dir=args.renode_remote_server_dir,
                                keep_run_artifacts=args.keep_run_artifacts,
                            )
                        calibration_performed = True
                    except RuntimeError as exc:
                        if not _can_fallback_to_control_only_calibration(profile, exc):
                            raise
                        control_only_calibration_fallback = str(exc)
                        calibration_source_override = "control_only_fallback"
                        max_writes = 0
                        total_erases = 0
                        setup_writes = 0
                        total_i2c_transactions = 0
                        total_otp_blows = 0
                        trace_file = None
                        program_trace_file = None
                        erase_trace_file = None
                        trace_file_bin = None
                        erase_trace_file_bin = None
                        cal = None
                        print(
                            "Calibration fallback: {}. Proceeding with control-only execute report.".format(
                                exc
                            ),
                            file=sys.stderr,
                        )
                    if _cal_cache_key and cal is not None:
                        save_calibration(
                            _cal_cache_path,
                            cal,
                            _cal_cache_key,
                            hmac_key=get_local_calibration_hmac_key(create=True),
                        )
                        print(
                            "Saved calibration to cache: {}".format(_cal_cache_path),
                            file=sys.stderr,
                        )
                if cal is not None:
                    total_erases = cal.total_erases
                    trace_file = cal.trace_file
                    program_trace_file = cal.program_trace_file
                    erase_trace_file = cal.erase_trace_file
                    trace_file_bin = cal.trace_file_bin
                    erase_trace_file_bin = cal.erase_trace_file_bin
                    if cal.calibration_exec_hash:
                        robot_vars, discovered_hash_used = _merge_calibration_expected_exec_hash(
                            robot_vars,
                            cal.calibration_exec_hash,
                            cal.calibration_boot_outcome,
                        )
                        message = (
                            "Calibration: exec slot hash = {}..."
                            if discovered_hash_used
                            else "Calibration: overriding profile EXPECTED_EXEC_SHA256 with ground-truth; exec slot hash = {}..."
                        )
                        print(
                            message.format(cal.calibration_exec_hash[:16]),
                            file=sys.stderr,
                        )
                    setup_writes = cal.setup_writes
                    total_i2c_transactions = cal.total_i2c_transactions
                    total_otp_blows = cal.total_otp_blows
                    cal_parts = ["{} NVM writes (trace source)".format(cal.total_writes)]
                    if include_erases:
                        cal_parts.append("{} page erases".format(total_erases))
                    if total_i2c_transactions > 0:
                        cal_parts.append(
                            "{} I2C transactions".format(total_i2c_transactions)
                        )
                    if total_otp_blows > 0:
                        cal_parts.append("{} OTP blows".format(total_otp_blows))
                    print("Calibration: {}.".format(", ".join(cal_parts)), file=sys.stderr)
                    print(
                        "Bounded execute-mode sweep: limiting tested write indices to first {} writes.".format(
                            max_writes
                        ),
                        file=sys.stderr,
                    )

        if calibration_source_override == "cache" and cal is not None:
            Path(args._notice_dir, "cached-calibration.json").write_text(
                json.dumps(merge_notices(cal.notices)), encoding="utf-8"
            )

        # Apply safety cap.
        reported_writes = (
            int(cal.total_writes) if cal is not None else int(max_writes)
        )
        cap = profile.fault_sweep.max_writes_cap
        writes_cap_truncation = None
        if max_writes > cap:
            print(
                "Capping max_writes from {} to {}".format(max_writes, cap),
                file=sys.stderr,
            )
            writes_cap_truncation = {
                "calibrated": int(max_writes),
                "cap": int(cap),
            }
            max_writes = cap

        fault_start = args.fault_start
        fault_end = args.fault_end
        if zero_point_execute_request:
            fault_start = 0
            fault_end = 0
        # -------------------------------------------------------------------
        # Build fault point list
        # -------------------------------------------------------------------
        calibration_inputs = CalibrationInputs(
            max_writes=max_writes,
            total_erases=total_erases,
            total_i2c_transactions=total_i2c_transactions,
            total_otp_blows=total_otp_blows,
            setup_writes=setup_writes,
            trace_file=trace_file,
            erase_trace_file=erase_trace_file,
            program_trace_file=program_trace_file,
            backend_name=profile.flash_backend,
            writeback_capacity=cal.writeback_capacity if cal is not None else None,
        )
        prefix_mode_plan = None
        if (profile.fault_sweep.phase2_fault.enabled
                and not profile.fault_sweep.phase2_fault.state_search.enabled
                and (profile.fault_sweep.torn_word_choices or profile.fault_sweep.mram_torn_word_choices)):
            prefix_mode_plan = build_fault_plan(
                profile, calibration_inputs, quick=args.quick,
                fault_step=args.fault_step, fault_start=fault_start,
                fault_end=fault_end, max_cuts=args.max_cuts, repo_root=repo_root,
            )
        stage_measurements = {}
        plan = build_fault_plan(
            profile=profile,
            calibration=calibration_inputs,
            quick=args.quick,
            fault_step=args.fault_step,
            fault_start=fault_start,
            fault_end=fault_end,
            max_cuts=args.max_cuts,
            repo_root=repo_root,
            reuse_plan=prefix_mode_plan,
            measure_stage=secondary_stage_measurer(
                planned_fault_plan=prefix_mode_plan,
                cache=stage_measurements,
                session_factory=_ensure_audit_session if _use_persistent_session else None,
                repo_root=repo_root, renode_test=renode_test, robot_suite=robot_suite,
                profile=profile, robot_vars=robot_vars,
                evaluation_mode=eval_mode,
                work_dir=work_dir / "secondary_calibration",
                renode_remote_server_dir=args.renode_remote_server_dir,
                no_hash_bypass=effective_no_hash_bypass,
                keep_run_artifacts=args.keep_run_artifacts,
                profile_initial_state_name=args.initial_state or None,
                profile_strict=args.strict_profile, profile_strict_root=strict_root,
            ),
        )
        unbounded_point_ids: Optional[set[str]] = None
        request_narrowed = bool(
            fault_start is not None
            or fault_end is not None
            or args.quick
            or int(args.fault_step) != 1
            or args.max_cuts is not None
            or getattr(profile.fault_sweep, "points", None)
            or getattr(profile.fault_sweep, "cut_rotation", None)
        )
        if profile.expect.points and request_narrowed:
            unbounded_profile = copy.deepcopy(profile)
            unbounded_profile.fault_sweep.points = None
            unbounded_plan = build_fault_plan(
                profile=unbounded_profile,
                calibration=calibration_inputs,
                quick=False,
                fault_step=1,
                fault_start=None,
                fault_end=None,
                max_cuts=None,
                repo_root=repo_root,
                point_ids_only=True,
                reuse_plan=plan,
            )
            unbounded_point_ids = _fault_plan_exact_point_ids(unbounded_plan)
        requested_point_ids = _fault_plan_exact_point_ids(plan)
        not_requested_expected_points = _expected_points_outside_requested_range(
            profile,
            fault_start,
            fault_end,
            planned_point_ids=unbounded_point_ids,
            requested_point_ids=requested_point_ids,
            request_narrowed=request_narrowed,
        )
        fault_points = plan.fault_points
        fault_types_list = plan.fault_types_list
        point_mode_map: Dict[str, str] = {}
        planned_torn_word_modes = getattr(plan, "torn_word_modes", None)
        if planned_torn_word_modes:
            planned_types_for_modes = (
                list(fault_types_list)
                if fault_types_list is not None
                else ["w"] * len(fault_points)
            )
            point_mode_map = {
                "{}:{}".format(
                    operation_kind_for_fault_type(fault_type) or "program",
                    int(point),
                ): str(mode)
                for point, fault_type, mode in zip(
                    fault_points, planned_types_for_modes, planned_torn_word_modes
                )
                if mode is not None
            }
        fault_sweep = profile.fault_sweep
        configured_point_overrides = (
            getattr(fault_sweep, "torn_word_overrides", {})
            if getattr(fault_sweep, "torn_word_explicit", False)
            else getattr(fault_sweep, "mram_torn_word_overrides", {})
        ) or {}
        for (operation_kind, point), mode in configured_point_overrides.items():
            point_mode_map[
                "{}:{}".format(str(operation_kind), int(point))
            ] = str(mode)
        if point_mode_map:
            encoded_point_modes = base64.b64encode(
                json.dumps(
                    point_mode_map, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
            ).decode("ascii")
            robot_vars = [
                item
                for item in robot_vars
                if not item.startswith("TORN_WORD_POINT_MODES_B64:")
            ]
            robot_vars.append(
                "TORN_WORD_POINT_MODES_B64:{}".format(encoded_point_modes)
            )
        trace_replay_cross_check_plan = getattr(
            plan, "trace_replay_cross_check_plan", None
        )
        if trace_replay_cross_check_plan is None:
            from replay_cross_check import select_replay_cross_check_cuts

            trace_replay_cross_check_plan = select_replay_cross_check_cuts(
                fault_points=fault_points,
                fault_types_list=fault_types_list,
                every=getattr(
                    profile.fault_sweep, "trace_replay_cross_check_every", 100
                ),
                config=getattr(
                    profile.fault_sweep, "trace_replay_cross_check", None
                ),
            )
        if isinstance(trace_replay_cross_check_plan, dict):
            cc_program = list(trace_replay_cross_check_plan.get("program") or ())
            cc_erase = list(trace_replay_cross_check_plan.get("erase") or ())
            cc_mode = str(trace_replay_cross_check_plan.get("mode") or "")
            if (
                cc_mode in ("position", "interval_with_later_cut_fallback", "disabled")
                or (len(cc_program) + len(cc_erase) <= 2048)
            ):
                encoded_cross_check_cuts = base64.b64encode(
                    json.dumps(
                        {"program": cc_program, "erase": cc_erase},
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).decode("ascii")
                robot_vars = [
                    item
                    for item in robot_vars
                    if not item.startswith("TRACE_REPLAY_CROSS_CHECK_CUTS_B64:")
                ]
                robot_vars.append(
                    "TRACE_REPLAY_CROSS_CHECK_CUTS_B64:{}".format(
                        encoded_cross_check_cuts
                    )
                )
        heuristic_summary = plan.heuristic_summary
        first_cut_states_summary = getattr(plan, "first_cut_states_summary", None)
        swap_progress_summary = getattr(plan, "swap_progress_summary", None)
        cut_rotation_summary = getattr(plan, "cut_rotation_summary", None)
        if cut_rotation_summary is not None:
            # The settings known to make cuts run live were refused before
            # calibration; whether this backend's cuts are rebuilt from the
            # trace is known only to the runtime, which refuses the run here.
            robot_vars = [
                item for item in robot_vars
                if not item.startswith("REQUIRE_TRACE_REPLAY:")
            ]
            robot_vars.append("REQUIRE_TRACE_REPLAY:true")
        security_state_erase_summary = getattr(plan, "security_state_erase_summary", None)
        clustered_bit_count = plan.clustered_bit_count
        multi_fault_plan: Optional[MultiFaultPlan] = None

        # -------------------------------------------------------------------
        # Fault sweep
        # -------------------------------------------------------------------
        import time as _time_mod
        sweep_wall_t0 = _time_mod.time()

        search_config = profile.fault_sweep.phase2_fault.state_search
        shard_inputs = None
        if search_config.enabled and search_config.shard_count > 1:
            shard_inputs = _state_search_shard_inputs(
                profile, repo_root, extra_robot_vars, effective_no_hash_bypass, previous,
            )
            _bind_chain_corpus_delta_campaign(
                chain_corpus_context, profile, shard_inputs
            )
        if search_config.enabled:
            robot_vars = _state_search_checkpoint_vars(
                profile, repo_root, args, robot_vars, previous,
                chain_corpus_context=chain_corpus_context,
            )
        use_calibration_traces = search_config.enabled or not args.no_trace_replay
        cal_peak_rss_for_workers = (
            int(cal.peak_rss_bytes)
            if (
                cal is not None
                and isinstance(getattr(cal, "peak_rss_bytes", None), int)
                and not isinstance(getattr(cal, "peak_rss_bytes", None), bool)
                and int(cal.peak_rss_bytes) > 0
            )
            else None
        )
        reused_worker_resident_bytes = _reused_worker_session_resident_bytes(
            audit_session=audit_session,
            use_persistent_session=_use_persistent_session,
            zero_point_execute_request=zero_point_execute_request,
            search_config=search_config,
            fault_types_list=fault_types_list,
        )
        worker_sizing_decision = _resolve_effective_workers_decision(
            args,
            profile,
            per_worker_peak_bytes=cal_peak_rss_for_workers,
            reused_worker_resident_bytes=reused_worker_resident_bytes,
            missing_calibration_peak=calibration_cache_missing_peak,
        )
        effective_workers = worker_sizing_decision.effective_workers
        if worker_sizing_decision.warning:
            print(worker_sizing_decision.warning, file=sys.stderr)
        _active_audit_session = None
        if _use_persistent_session and not zero_point_execute_request:
            _should_start_session_for_sweep = bool(
                audit_session is not None
                or search_config.enabled
                or (
                    effective_workers == 1
                    and (not args.no_control or bool(fault_points))
                )
            )
            if _should_start_session_for_sweep:
                _trace_mount_vars = []
                for _mk, _mv in (
                    ("TRACE_FILE", trace_file if use_calibration_traces else None),
                    ("PROGRAM_TRACE_FILE", program_trace_file if use_calibration_traces else None),
                    ("ERASE_TRACE_FILE", erase_trace_file if use_calibration_traces else None),
                    ("TRACE_FILE_BIN", trace_file_bin if use_calibration_traces else None),
                    ("ERASE_TRACE_FILE_BIN", erase_trace_file_bin if use_calibration_traces else None),
                ):
                    if _mv:
                        _trace_mount_vars.append("{}:{}".format(_mk, _mv))
                _active_audit_session = _ensure_audit_session(extra_mount_vars=_trace_mount_vars)
        from renode_runner import (
            parse_sweep_deadline_reserve_seconds,
            parse_sweep_deadline_seconds,
            validate_sweep_deadline_budget,
        )

        effective_sweep_deadline_s = (
            float(args.sweep_deadline_s)
            if getattr(args, "sweep_deadline_s", None) is not None
            else parse_sweep_deadline_seconds()
        )
        effective_sweep_deadline_reserve_s = (
            float(args.sweep_deadline_reserve_s)
            if getattr(args, "sweep_deadline_reserve_s", None) is not None
            else parse_sweep_deadline_reserve_seconds()
        )
        validate_sweep_deadline_budget(
            effective_sweep_deadline_s, effective_sweep_deadline_reserve_s
        )
        sweep_deadline_kwargs: Dict[str, Any] = {}
        if effective_sweep_deadline_s is not None:
            sweep_deadline_kwargs["deadline_monotonic"] = (
                run_started_monotonic + effective_sweep_deadline_s
            )
            sweep_deadline_kwargs["deadline_reserve_s"] = (
                effective_sweep_deadline_reserve_s
            )
        clean_control_failure: Optional[CleanControlFailedError] = None
        try:
            sweep_results = run_runtime_sweep(
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                profile=profile,
                fault_points=fault_points,
                robot_vars=robot_vars,
                work_dir=work_dir,
                renode_remote_server_dir=args.renode_remote_server_dir,
                include_control=not args.no_control,
                num_workers=effective_workers,
                evaluation_mode=eval_mode,
                max_batch_points=args.max_batch_points,
                trace_file=trace_file if use_calibration_traces else None,
                program_trace_file=program_trace_file if use_calibration_traces else None,
                erase_trace_file=erase_trace_file if use_calibration_traces else None,
                trace_file_bin=trace_file_bin if use_calibration_traces else None,
                erase_trace_file_bin=erase_trace_file_bin if use_calibration_traces else None,
                fault_types_list=fault_types_list,
                keep_run_artifacts=args.keep_run_artifacts,
                no_hash_bypass=effective_no_hash_bypass,
                # The MCUboot state evaluator is experimental and requires an
                # explicit CLI opt-in. Direct API callers retain their existing
                # ``allow_state_evaluator`` default for focused tools/tests.
                allow_state_evaluator=bool(args.allow_mcuboot_state_evaluator),
                profile_initial_state_name=args.initial_state or None,
                profile_strict=args.strict_profile,
                profile_strict_root=strict_root,
                audit_session=_active_audit_session,
                calibration_elapsed_s=(
                    float(cal.elapsed_s)
                    if (cal is not None and cal.elapsed_s is not None and float(cal.elapsed_s) > 0.0)
                    else (
                        float((cal.boot_time_breakdown or {}).get("cut_boot_s") or 0.0) or None
                        if cal is not None and isinstance(cal.boot_time_breakdown, dict)
                        else None
                    )
                ),
                calibration_total_writes=(
                    int(cal.total_writes) if cal is not None else None
                ),
                calibration_total_erases=(
                    int(cal.total_erases) if cal is not None else None
                ),
                **sweep_deadline_kwargs,
            )
        except CleanControlFailedError as ctrl_exc:
            clean_control_failure = ctrl_exc
            ctrl_row = (
                dict(ctrl_exc.control_result)
                if isinstance(ctrl_exc.control_result, dict)
                else {}
            )
            ctrl_row["is_control"] = True
            ctrl_row.setdefault("fault_injected", False)
            if ctrl_exc.is_timeout:
                ctrl_row["infrastructure_error"] = True
                ctrl_row.setdefault("error_kind", "control_timeout")
                ctrl_row.setdefault("error", str(ctrl_exc))
            sweep_results = [ctrl_row]
        finally:
            if audit_session is not None:
                if (not getattr(audit_session, "is_alive", False)
                        or (shared_session_holder is None
                            and not profile.fault_sweep.multi_fault.enabled)):
                    audit_session.close()
                    if (shared_session_holder is not None
                            and shared_session_holder.get("session") is audit_session):
                        shared_session_holder["session"] = None
                    audit_session = None
        # Compact any incremental journal_v1 checkpoint in CPython so the
        # persisted artifact is a single canonical version-1 JSON file.
        for _rv in robot_vars:
            if isinstance(_rv, str) and _rv.startswith("STATE_SEARCH_CHECKPOINT:"):
                _ckpt_dest = _rv.split(":", 1)[1].strip()
                if _ckpt_dest and os.path.isfile(_ckpt_dest):
                    try:
                        compact_checkpoint_file(_ckpt_dest)
                    except Exception:
                        pass
                break
        if point_mode_map:
            mode_field = (
                "torn_word"
                if profile.fault_sweep.torn_word_explicit
                else "mram_torn_word"
            )
            for row in sweep_results:
                if not isinstance(row, dict) or row.get("is_control"):
                    continue
                try:
                    point = int(row.get("fault_at"))
                except (TypeError, ValueError):
                    continue
                kind = operation_kind_for_fault_type(
                    row.get("fault_type")
                ) or str(row.get("operation_kind") or "program")
                planned_mode = point_mode_map.get(
                    "{}:{}".format(kind, point)
                )
                if planned_mode is not None:
                    observed_mode = row.get(mode_field)
                    if (
                        observed_mode is not None
                        and str(observed_mode) != planned_mode
                    ):
                        raise RuntimeError(
                            "runtime torn-word mode {!r} disagrees with planned "
                            "mode {!r} for {} cut {}".format(
                                observed_mode, planned_mode, kind, point
                            )
                        )
                    row[mode_field] = planned_mode
        _record_rotation_scalar_mode(sweep_results, profile, cut_rotation_summary)

        wear_evidence = next((row["flash_wear"] for row in sweep_results if "flash_wear" in row), None)
        if wear_evidence is not None:
            from flash_wear import resolve_wear_issuers
            from source_locations import SourceLocations

            elf = Path(profile.symbol_source_path(repo_root))
            resolve_wear_issuers(wear_evidence, SourceLocations(elf, repo_root).resolve_pc)

        sweep_wall_s = _time_mod.time() - sweep_wall_t0
        print(
            "Main runtime sweep completed: {} requested points in {:.1f}s "
            "({:.0f}ms/requested point avg)".format(
                len(fault_points), sweep_wall_s,
                (sweep_wall_s * 1000 / len(fault_points)) if fault_points else 0,
            ),
            file=sys.stderr,
        )

        # Binary-driven terminal-error escape campaign.  Its control and
        # instruction-skip runs intentionally use the same profile inputs,
        # while the skip points come only from the emitted ELF callsites.
        terminal_error_results = None
        terminal_error_summary = None
        if clean_control_failure is None and getattr(profile, "terminal_error_paths", None):
            terminal_discovery = discover_terminal_error_paths(
                profile.resolve_path(repo_root, profile.bootloader_elf),
                profile.terminal_error_paths,
            )
            terminal_points = [item.callsite_address for item in terminal_discovery.candidates]
            terminal_types = ["i:0x{:X}".format(item) for item in terminal_points]
            if terminal_points and not terminal_discovery.infrastructure_errors:
                terminal_robot_vars = [
                    item for item in robot_vars
                    if not item.startswith((
                        "EVALUATION_MODE:",
                        "INSTRUCTION_SKIP_COUNT:",
                    ))
                ]
                terminal_robot_vars.append("EVALUATION_MODE:execute")
                # Terminal candidates are single-instruction experiments even
                # when the parent profile requests a wider ordinary skip.
                terminal_robot_vars.append("INSTRUCTION_SKIP_COUNT:1")
                terminal_error_results = run_runtime_sweep(
                    repo_root=repo_root,
                    renode_test=renode_test,
                    robot_suite=robot_suite,
                    profile=profile,
                    fault_points=terminal_points,
                    robot_vars=terminal_robot_vars,
                    work_dir=work_dir / "terminal_error_escape",
                    renode_remote_server_dir=args.renode_remote_server_dir,
                    include_control=True,
                    num_workers=effective_workers,
                    evaluation_mode="execute",
                    max_batch_points=args.max_batch_points,
                    trace_file=None,
                    erase_trace_file=None,
                    trace_file_bin=None,
                    erase_trace_file_bin=None,
                    fault_types_list=terminal_types,
                    keep_run_artifacts=args.keep_run_artifacts,
                    no_hash_bypass=True,
                    allow_state_evaluator=False,
                    profile_initial_state_name=args.initial_state or None,
                    profile_strict=args.strict_profile,
                    profile_strict_root=strict_root,
                )
                terminal_control = next(
                    (item for item in terminal_error_results if item.get("is_control")),
                    {},
                )
                terminal_faults = [
                    item for item in terminal_error_results if not item.get("is_control")
                ]
                terminal_error_summary = evaluate_terminal_error_differential(
                    terminal_discovery, terminal_control, terminal_faults
                )
            else:
                terminal_error_summary = {
                    "candidates": len(terminal_discovery.candidates),
                    "unresolved_candidates": terminal_discovery.unresolved_candidates,
                    "infrastructure_errors": terminal_discovery.infrastructure_errors,
                    "results": [],
                    "findings": [],
                }

        flash_base = flash_base_for_profile(profile, repo_root)
        runtime_write_spans = load_normalized_write_spans(
            trace_file,
            flash_base,
            profile.memory.write_granularity,
            getattr(profile.memory, "trace_address_map", None),
        )
        clean_trace_meta = annotate_clean_trace(
            sweep_results, trace_file, erase_trace_file, flash_base,
            trace_address_map=getattr(profile.memory, "trace_address_map", None),
        )
        calibration_coverage = summarize_calibration_coverage(
            trace_file=trace_file,
            erase_trace_file=erase_trace_file,
            flash_base=flash_base,
            slots=profile.memory.slots,
            page_size=getattr(profile.memory, "page_size", 4096),
            metadata_regions=getattr(profile, "metadata_fault_regions", None),
            trace_address_map=getattr(profile.memory, "trace_address_map", None),
            program_trace_file=program_trace_file,
            erase_regions=profile._slot_erase_geometry()[0],
        )
        if clean_trace_meta is not None:
            clean_trace_meta["coverage"] = calibration_coverage

        annotate_result_checks(
            sweep_results,
            profile,
            repo_root=repo_root,
            write_spans=runtime_write_spans,
        )
        if clean_control_failure is None:
            validate_runtime_findings(
                results=sweep_results,
                profile=profile,
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                robot_vars=robot_vars,
                work_dir=work_dir,
                renode_remote_server_dir=args.renode_remote_server_dir,
                no_hash_bypass=effective_no_hash_bypass,
                keep_run_artifacts=args.keep_run_artifacts,
                expected_outcome=getattr(profile.expect, "control_outcome", "success") or "success",
            )
        from recovery_explanation import explain_profile_recovery_failures
        explain_profile_recovery_failures(
            sweep_results, profile,
            Path(profile.symbol_source_path(repo_root)) if profile.symbol_source_path(repo_root) else None,
            repo_root,
            trace_file=trace_file,
            erase_trace_file=erase_trace_file,
            program_trace_file=program_trace_file,
        )
        chain_corpus_report, _ = _finish_chain_corpus(
            chain_corpus_context, profile, sweep_results
        )
        for row in sweep_results:
            if row.get("recovery_trace_comparison"):
                print(row["error"], file=sys.stderr)
        planned_fault_types = (
            list(fault_types_list)
            if fault_types_list is not None
            else ["w"] * len(fault_points)
        )
        calibrated_program_operations = _calibrated_program_operation_count(
            calibration=cal,
            planned_program_operations=int(max_writes),
            heuristic_summary=heuristic_summary,
        )
        if isinstance(first_cut_states_summary, dict):
            rep_by_key: Dict[Tuple[str, int], Tuple[Dict[str, Any], Dict[str, Any]]] = {}
            cut_to_torn_word_map = (
                first_cut_states_summary.get("cut_to_torn_word")
                if isinstance(first_cut_states_summary.get("cut_to_torn_word"), dict)
                else {}
            )
            for rep in first_cut_states_summary.get("representatives") or ():
                if isinstance(rep, dict):
                    rep_op = (
                        "erase"
                        if str(rep.get("operation")) == "erase"
                        else "program"
                    )
                    rep_idx = int(rep.get("operation_index", -1))
                    rep_by_key[(rep_op, rep_idx)] = (rep, rep)
                    for cut in rep.get("represented_cuts") or ():
                        if not isinstance(cut, dict):
                            continue
                        c_op = (
                            "erase"
                            if str(cut.get("operation") or rep_op) == "erase"
                            else "program"
                        )
                        try:
                            c_idx = int(cut.get("operation_index"))
                        except (TypeError, ValueError):
                            continue
                        rep_by_key.setdefault((c_op, c_idx), (rep, cut))
            for row in sweep_results:
                if not isinstance(row, dict) or row.get("is_control"):
                    continue
                ft_base = str(row.get("fault_type") or "w").split(":", 1)[0]
                if ft_base in ("rs", "p2", "pc"):
                    continue
                op_domain = (
                    "erase"
                    if (
                        str(row.get("operation_kind") or "") == "erase"
                        or ft_base in ("e", "a")
                    )
                    else "program"
                )
                try:
                    f_at = int(row.get("fault_at"))
                except (TypeError, ValueError):
                    continue
                matched = rep_by_key.get((op_domain, f_at))
                if matched is not None:
                    matched_rep, matched_cut = matched
                    cut_label = "{}:{}".format(
                        "e" if op_domain == "erase" else "w", f_at
                    )
                    cut_torn_word = (
                        cut_to_torn_word_map.get(cut_label)
                        or matched_cut.get("torn_word")
                        or matched_rep.get("torn_word")
                    )
                    row["first_cut_state"] = {
                        "state_identity": matched_rep.get("state_identity"),
                        "torn_word": cut_torn_word,
                        "phase_index": matched_cut.get(
                            "phase_index", matched_rep.get("phase_index")
                        ),
                        "region": matched_cut.get(
                            "region", matched_rep.get("region")
                        ),
                        "duplicate_count": matched_rep.get("duplicate_count", 0),
                        "duplicate_cuts": list(
                            matched_rep.get("duplicate_cuts") or ()
                        ),
                    }
        report_first_cut_states = first_cut_states_summary
        if isinstance(first_cut_states_summary, dict):
            from first_cut_states import format_first_cut_states_for_report

            planned_single_cut_keys: set[Tuple[str, int]] = set()
            for f_pt, f_type in zip(fault_points, planned_fault_types):
                ft_base = str(f_type or "w").split(":", 1)[0]
                if ft_base in ("rs", "p2", "pc"):
                    continue
                op_kind = "erase" if ft_base in ("e", "a") else "write"
                try:
                    planned_single_cut_keys.add((op_kind, int(f_pt)))
                except (TypeError, ValueError):
                    continue
            executed_cut_keys: set[Tuple[str, int]] = set()
            for row in sweep_results:
                if (
                    not isinstance(row, dict)
                    or row.get("is_control")
                    or row.get("fault_injected") is not True
                ):
                    continue
                ft_base = str(row.get("fault_type") or "w").split(":", 1)[0]
                if ft_base in ("rs", "p2", "pc"):
                    continue
                op_kind = (
                    "erase"
                    if (
                        str(row.get("operation_kind") or "") == "erase"
                        or ft_base in ("e", "a")
                    )
                    else "write"
                )
                try:
                    executed_cut_keys.add((op_kind, int(row.get("fault_at"))))
                except (TypeError, ValueError):
                    continue
            from env_options import parse_env_bool

            full_tables_env = parse_env_bool(
                "TARDIGRADE_FULL_FIRST_CUT_STATES", default=False
            )
            include_full_tables = bool(
                getattr(args, "full_first_cut_states", False) or full_tables_env
            )
            total_distinct = int(first_cut_states_summary.get("distinct_states", 0) or 0)
            total_candidates = int(first_cut_states_summary.get("candidate_cuts", 0) or 0)
            sampled_first_cuts = bool(
                args.max_cuts is not None
                and (
                    len(executed_cut_keys) < total_distinct
                    or len(executed_cut_keys) < total_candidates
                )
            )
            unexecuted_planned_cuts = bool(
                planned_single_cut_keys - executed_cut_keys
            )
            report_first_cut_states = format_first_cut_states_for_report(
                first_cut_states_summary,
                executed_cuts=executed_cut_keys,
                sampled=sampled_first_cuts,
                include_full_tables=include_full_tables,
                restrict_to_executed=unexecuted_planned_cuts,
            )
        calibration_point_coverage = _calibration_point_coverage(
            profile=profile,
            fault_points=fault_points,
            planned_fault_types=planned_fault_types,
            calibrated_program_operations=calibrated_program_operations,
            planned_program_operations=int(max_writes),
            calibrated_erases=int(total_erases),
            fault_start=fault_start,
            fault_end=fault_end,
            quick=bool(args.quick),
            heuristic_used=heuristic_summary is not None,
            first_cut_states_summary=report_first_cut_states,
        )
        for exc in session_command_errors:
            retain_command_failure(sweep_results, exc, fault_points, planned_fault_types)
        sweep_summary = summarize_runtime_sweep(
            sweep_results,
            total_writes=max_writes,
            profile=profile,
            calibration_coverage=calibration_coverage,
            expected_fault_points=len(fault_points),
            expected_control_points=0 if args.no_control else 1,
            planned_fault_types=planned_fault_types,
            planned_torn_word_modes=planned_torn_word_modes,
            calibration_point_coverage=calibration_point_coverage,
            repo_root=repo_root,
            not_requested_expected_points=not_requested_expected_points,
            require_expected_points=bool(args.require_expected_points),
            trace_replay_cross_check_plan=trace_replay_cross_check_plan,
        )
        sweep_summary["wall_time_s"] = round(sweep_wall_s, 3)
        if writes_cap_truncation is not None:
            sweep_summary["writes_cap"] = dict(writes_cap_truncation)
        if getattr(profile, "dropped_fault_types", None):
            from fault_types import _fault_type_label

            planned_labels = set()
            for planned_ft in (planned_fault_types or ()):
                raw_ft = str(planned_ft or "").strip().lower()
                if not raw_ft:
                    continue
                planned_labels.add(raw_ft)
                planned_labels.add(_fault_type_label(raw_ft).lower())
                for prefix in ("m:", "h:", "p2:", "cc:", "c:"):
                    if raw_ft.startswith(prefix):
                        leaf = raw_ft.rsplit(":", 1)[-1]
                        planned_labels.add(leaf)
                        planned_labels.add(_fault_type_label(leaf).lower())
            still_dropped = [
                dict(item)
                for item in profile.dropped_fault_types
                if str(item.get("fault_type", "")).strip().lower() not in planned_labels
            ]
            if still_dropped:
                sweep_summary["dropped_fault_types"] = still_dropped
        cal_peak_rss = (
            int(cal.peak_rss_bytes)
            if (
                cal is not None
                and isinstance(getattr(cal, "peak_rss_bytes", None), int)
                and not isinstance(getattr(cal, "peak_rss_bytes", None), bool)
                and int(cal.peak_rss_bytes) > 0
            )
            else None
        )
        sweep_memory_snapshot = merge_memory_snapshots(
            sweep_summary.get("memory"),
            run_memory.snapshot(calibration_peak_rss_bytes=cal_peak_rss),
            calibration_peak_rss_bytes=cal_peak_rss,
        )
        sweep_memory_snapshot["memory_limit_bytes"] = worker_sizing_decision.memory_limit_bytes
        sweep_memory_snapshot["memory_limit_source"] = worker_sizing_decision.memory_limit_source
        sweep_summary["memory"] = sweep_memory_snapshot
        if isinstance(sweep_summary.get("recovery_state_search"), dict):
            rs_mem = sweep_summary["recovery_state_search"].get("memory")
            if isinstance(rs_mem, dict):
                sweep_summary["recovery_state_search"]["memory"] = merge_memory_snapshots(
                    rs_mem,
                    calibration_peak_rss_bytes=cal_peak_rss,
                )
            else:
                sweep_summary["recovery_state_search"]["memory"] = dict(sweep_memory_snapshot)

        if clean_control_failure is not None:
            sweep_summary["control_error"] = {
                "message": str(clean_control_failure),
                "is_timeout": bool(clean_control_failure.is_timeout),
                "expected_outcome": clean_control_failure.expected_outcome,
                "observed_outcome": clean_control_failure.observed_outcome,
                "stop_phase": clean_control_failure.stop_phase,
                "stop_reason": clean_control_failure.stop_reason,
                "budget_s": clean_control_failure.budget_s,
                "budget_kind": clean_control_failure.budget_kind,
            }

        report_skip_reasons(sweep_summary, _progress)

        # -------------------------------------------------------------------
        # Multi-fault plan (opt-in)
        # -------------------------------------------------------------------
        if clean_control_failure is None:
            mf_phase = run_multi_fault_phase(
                profile=profile,
                sweep_results=sweep_results,
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                robot_vars=robot_vars,
                work_dir=work_dir,
                renode_remote_server_dir=args.renode_remote_server_dir,
                num_workers=effective_workers,
                max_batch_points=args.max_batch_points,
                max_writes=max_writes,
                evaluation_mode=eval_mode,
                no_hash_bypass=effective_no_hash_bypass,
                explain_only=args.explain_multi_fault_plan,
                keep_run_artifacts=args.keep_run_artifacts,
                profile_initial_state_name=args.initial_state or None,
                trace_file=trace_file,
                profile_strict=args.strict_profile,
                profile_strict_root=strict_root,
                stage_measurements=stage_measurements,
                audit_session=(audit_session if audit_session is not None
                               and getattr(audit_session, "is_alive", False) else None),
            )
            multi_fault_plan: Optional[MultiFaultPlan] = mf_phase.plan
            multi_fault_plan_data = mf_phase.plan_data
            multi_fault_results = mf_phase.results
            multi_fault_summary = mf_phase.summary
        else:
            multi_fault_plan = None
            multi_fault_plan_data = None
            multi_fault_results = None
            multi_fault_summary = None

        # -------------------------------------------------------------------
        # State fuzzer (opt-in)
        # -------------------------------------------------------------------
        state_fuzz_results: Optional[List[Dict[str, Any]]] = None
        state_fuzz_summary: Optional[Dict[str, Any]] = None

        if clean_control_failure is None and profile.state_fuzzer.enabled:
            state_fuzz_results, state_fuzz_summary = run_state_fuzz_campaign(
                profile,
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                work_dir=work_dir,
                renode_remote_server_dir=args.renode_remote_server_dir,
                evaluation_mode=eval_mode,
                stall_timeout=stall_timeout,
                stall_timeout_configured=stall_timeout_configured,
                extra_robot_vars=extra_robot_vars,
                keep_run_artifacts=args.keep_run_artifacts,
            )

        # -------------------------------------------------------------------
        # Partial staging sweep (opt-in)
        # -------------------------------------------------------------------
        partial_staging_results: Optional[List[Dict[str, Any]]] = None
        partial_staging_summary: Optional[Dict[str, Any]] = None
        fuzz_crash_results: Optional[List[Dict[str, Any]]] = None
        fuzz_crash_summary: Optional[Dict[str, Any]] = None

        ps_raw = profile.fault_sweep.partial_staging
        if clean_control_failure is None and ps_raw is not None:
            ps_config = parse_partial_staging_config(
                ps_raw,
                images=profile.images,
                slots=profile.memory.slots,
                sector_size=profile.memory.write_granularity or 4096,
            )
            if ps_config is not None:
                staging_image_path = profile.resolve_path(
                    repo_root, ps_config.staging_image_path
                )
                if not os.path.exists(staging_image_path):
                    raise RuntimeError(
                        "configured partial_staging image not found: {}".format(
                            staging_image_path
                        )
                    )
                else:
                    with open(staging_image_path, "rb") as fh:
                        original_image = fh.read()
                    image_size = len(original_image)

                    trunc_points = generate_truncation_points(
                        image_size=image_size,
                        strategy=ps_config.truncation_points,
                        header_size=ps_config.header_size,
                        sector_size=ps_config.sector_size,
                        trailer_size=ps_config.trailer_size,
                        explicit_offsets=ps_config.explicit_offsets,
                        max_points=ps_config.max_points,
                    )
                    if not trunc_points:
                        raise RuntimeError(
                            "configured partial_staging campaign produced no truncation points"
                        )
                    _progress(
                        "Partial staging: {} truncation points for {}-byte image".format(
                            len(trunc_points), image_size
                        )
                    )

                    ps_results_typed, partial_staging_results = (
                        run_partial_staging_sweep(
                            repo_root=repo_root,
                            renode_test=renode_test,
                            robot_suite=robot_suite,
                            profile=profile,
                            ps_config=ps_config,
                            original_image=original_image,
                            trunc_points=trunc_points,
                            robot_vars=robot_vars,
                            work_dir=work_dir,
                            renode_remote_server_dir=args.renode_remote_server_dir,
                            num_workers=effective_workers,
                            keep_run_artifacts=args.keep_run_artifacts,
                            profile_initial_state_name=args.initial_state or None,
                            profile_strict=args.strict_profile,
                            profile_strict_root=strict_root,
                        )
                    )

                    partial_staging_summary = summarize_partial_staging(
                        ps_results_typed,
                        image_size=image_size,
                        expected_points=len(trunc_points),
                    )

                    _progress(
                        "Partial staging complete: {} points, {} issues "
                        "({} bricks, {} partial boots)".format(
                            partial_staging_summary["total_points"],
                            partial_staging_summary["issue_count"],
                            partial_staging_summary.get("brick", 0),
                            partial_staging_summary.get(
                                "partial_image_booted", 0
                            ),
                        )
                    )

        # -------------------------------------------------------------------
        # Fuzzer crash regression campaign (opt-in)
        # -------------------------------------------------------------------
        if clean_control_failure is None and args.fuzz_crash_dir:
            fuzz_crash_results, fuzz_crash_summary = run_fuzz_crash_campaign(
                profile,
                repo_root=repo_root,
                args=args,
            )

        # -------------------------------------------------------------------
        # Verdict
        # -------------------------------------------------------------------
        if clean_control_failure is not None:
            if clean_control_failure.is_timeout:
                ctrl_parts: List[str] = []
                if (
                    clean_control_failure.budget_s is not None
                    and clean_control_failure.budget_kind
                ):
                    ctrl_budget_label = (
                        "point budget"
                        if clean_control_failure.budget_kind == "point_budget"
                        else "control budget"
                    )
                    ctrl_parts.append(
                        "exceeded {} {}".format(
                            _format_budget_seconds(clean_control_failure.budget_s),
                            ctrl_budget_label,
                        )
                    )
                if clean_control_failure.stop_reason:
                    phase_prefix = (
                        "{} ".format(clean_control_failure.stop_phase)
                        if clean_control_failure.stop_phase
                        else ""
                    )
                    ctrl_parts.append(
                        "{}stop={!r}".format(
                            phase_prefix, clean_control_failure.stop_reason
                        )
                    )
                if ctrl_parts:
                    clean_control_reason = "clean control timed out ({})".format(
                        "; ".join(ctrl_parts)
                    )
                else:
                    clean_control_reason = "clean control timed out"
            else:
                clean_control_reason = str(clean_control_failure)
            verdict = "ERROR \u2014 {}".format(clean_control_reason)
            verdict_causes = [_verdict_cause("clean_control", clean_control_reason)]
            ownership_plan = ownership_plan_for_report(
                getattr(profile, "ownership_plan", None)
            )
        else:
            ownership_plan = ownership_plan_for_report(
                getattr(profile, "ownership_plan", None)
            )
            # Every argument is persisted in the report, so
            # ``tardigrade report --rejudge`` reaches the same verdict.
            verdict, verdict_causes = assemble_audit_verdict(
                sweep_summary,
                profile.expect,
                multi_fault_summary=multi_fault_summary,
                partial_staging_summary=partial_staging_summary,
                fail_on_unclassified_findings=bool(
                    args.fail_on_unclassified_findings
                ),
                require_complete_state_search=bool(
                    args.require_complete_state_search
                ),
                allow_empty_corpus=bool(args.allow_empty_corpus),
                allow_deferred_corpus_replay=bool(
                    getattr(args, "allow_deferred_corpus_replay", False)
                ),
                state_fuzz_summary=state_fuzz_summary,
                state_fuzz_results=state_fuzz_results,
                fuzz_crash_summary=fuzz_crash_summary,
                fuzz_crash_results=fuzz_crash_results,
                geometry_preflight=geometry_preflight,
                terminal_error_summary=terminal_error_summary,
                authorization_review_analysis=authorization_review_analysis,
                chain_corpus=chain_corpus_report,
                ownership_plan=ownership_plan,
            )

        finalize_runtime_sweep_summary(
            sweep_summary,
            multi_fault_summary=multi_fault_summary,
            terminal_error_results=terminal_error_results,
            terminal_types=(terminal_types if terminal_error_results is not None else None),
            profile=profile,
        )

        # -------------------------------------------------------------------
        # Build output
        # -------------------------------------------------------------------
        if Path(sys.argv[0]).suffix == ".py":
            command_parts = ["python3"] + sys.argv
        else:
            command_parts = sys.argv

        from replay_cross_check import summarize_checked_replay_cross_check_indices

        observed_cross_checks = summarize_checked_replay_cross_check_indices(
            sweep_results
        )
        trace_replay_cross_check_report: Optional[Dict[str, Any]] = None
        if isinstance(trace_replay_cross_check_plan, dict):
            cc_eval_summary = sweep_summary.get("trace_replay_cross_check") or {}
            trace_replay_cross_check_report = {
                "applicable": bool(cc_eval_summary.get("applicable", False)),
                "status": cc_eval_summary.get("status"),
                **(
                    {"reason": cc_eval_summary["reason"]}
                    if cc_eval_summary.get("reason")
                    else {}
                ),
                "mode": trace_replay_cross_check_plan.get("mode"),
                "config": dict(trace_replay_cross_check_plan.get("config") or {}),
                "replayed_cuts": int(cc_eval_summary.get("replayed_cuts", 0) or 0),
                "selected": int(cc_eval_summary.get("selected", 0) or 0),
                "checked": int(cc_eval_summary.get("checked", 0) or 0),
                "matched": int(cc_eval_summary.get("matched", 0) or 0),
                "failed": int(cc_eval_summary.get("failed", 0) or 0),
                "planned_indices": {
                    "program": list(trace_replay_cross_check_plan.get("program") or ()),
                    "erase": list(trace_replay_cross_check_plan.get("erase") or ()),
                },
                "planned_positions": {
                    "program": list(
                        trace_replay_cross_check_plan.get("program_positions") or ()
                    ),
                    "erase": list(
                        trace_replay_cross_check_plan.get("erase_positions") or ()
                    ),
                },
                "checked_indices": observed_cross_checks["checked"],
                "not_run_indices": observed_cross_checks["not_run"],
                "missing_cuts": list(cc_eval_summary.get("missing_cuts") or ()),
                "point_budget_skipped_cuts": list(
                    cc_eval_summary.get("point_budget_skipped_cuts") or ()
                ),
                "deadline_skipped_cuts": list(
                    cc_eval_summary.get("deadline_skipped_cuts") or ()
                ),
                "failed_cuts": list(cc_eval_summary.get("failed_cuts") or ()),
                "error_kind": cc_eval_summary.get("error_kind"),
                "error": cc_eval_summary.get("error"),
            }

        _has_rc_injection = bool(
            profile.fault_sweep.has_rc_injection()
            or any(
                isinstance(item, dict) and isinstance(item.get("rc_injection"), dict)
                for item in (sweep_results or ())
            )
        )
        payload: Dict[str, Any] = {
            "engine": "renode-test",
            "profile": profile.name,
            "profile_path": str(profile.profile_path) if profile.profile_path else None,
            "project_root": str(Path(repo_root).resolve()),
            "report_schema_version": REPORT_SCHEMA_VERSION,
            "schema_version": profile.schema_version,
            **(
                {"rc_injection_config": profile.fault_sweep.rc_injection_config.to_dict()}
                if _has_rc_injection
                else {}
            ),
            "calibrated_writes": reported_writes,
            "calibrated_erases": total_erases,
            "setup_writes": setup_writes,
            "fault_points_tested": len(fault_points),
            "fault_points_tested_scope": (
                "requested main-runtime plan entries before result validation; "
                "excludes the clean control and follow-on campaigns"
            ),
            "quick": bool(args.quick),
            "heuristic": heuristic_summary,
            "first_cut_states": report_first_cut_states,
            "trace_replay_cross_check": trace_replay_cross_check_report,
            "heuristic_config": (
                profile.fault_sweep.heuristic_config.to_dict()
                if profile.fault_sweep.heuristic_config is not None
                else HeuristicConfig().to_dict()
            ),
            "multi_fault": multi_fault_plan_summary(multi_fault_plan),
            "verdict": verdict,
            "summary": {
                "verdict_causes": verdict_causes,
                "runtime_sweep": sweep_summary,
                **({"secondary_stage_bounds": plan.secondary_stage_bounds}
                   if plan.secondary_stage_bounds else {}),
                **({"chain_corpus": chain_corpus_report} if chain_corpus_report else {}),
            },
            "expect": {
                "should_find_issues": profile.expect.should_find_issues,
                "mode": profile.expect.mode,
                "control_outcome": profile.expect.control_outcome,
                "allow_control_only_issues": bool(profile.expect.allow_control_only_issues),
                "required_issue_reasons": list(profile.expect.required_issue_reasons),
                "ignored_issue_fault_types": list(profile.expect.ignored_issue_fault_types),
                "findings_per_mode": profile.expect.findings_per_mode,
                "points": profile.expect.points,
            },
            "boundary_campaign": (
                {
                    "name": profile.boundary_campaign.name,
                    "parameter": profile.boundary_campaign.parameter,
                    "setup_environment": profile.boundary_campaign.setup_environment,
                    "resolved_value": boundary_report_value,
                    "previous_value": profile.boundary_previous_value,
                    "follow_up": (
                        {
                            "parameter_value": profile.boundary_campaign.follow_up.parameter_value,
                            "expect": profile.boundary_campaign.follow_up.expect,
                        }
                        if profile.boundary_campaign.follow_up is not None
                        else None
                    ),
                }
                if getattr(profile, "boundary_campaign", None) is not None
                else None
            ),
            "security_policy": {
                "anti_rollback": profile.security_policy.anti_rollback,
                "minimum_version": profile.security_policy.minimum_version,
                "toctou_protection": profile.security_policy.toctou_protection,
            },
            "authorization_review_analysis": authorization_review_analysis,
            "image_loads": _observed_image_loads(sweep_results),
            "runtime_sweep_plan": [
                {
                    "fault_at": int(point),
                    "fault_type": str(fault_type),
                    "torn_word_mode": (
                        planned_torn_word_modes[index]
                        if planned_torn_word_modes is not None
                        else None
                    ),
                }
                for index, (point, fault_type) in enumerate(
                    zip(fault_points, planned_fault_types)
                )
            ],
            "runtime_sweep_results": sweep_results,
            "execution": {
                "run_utc": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                "campaign_command": " ".join(shlex.quote(a) for a in command_parts),
                "artifacts_dir": report_artifacts_dir,
                "workers": effective_workers,
                "worker_sizing": worker_sizing_decision.to_dict(),
                **(
                    {
                        "worker_utilization": copy.deepcopy(
                            sweep_summary["recovery_state_search"]["worker_utilization"]
                        )
                    }
                    if isinstance(sweep_summary.get("recovery_state_search"), dict)
                    and isinstance(
                        sweep_summary["recovery_state_search"].get("worker_utilization"),
                        dict,
                    )
                    else {}
                ),
                "not_requested_expected_points": list(
                    not_requested_expected_points
                ),
                "require_expected_points": bool(args.require_expected_points),
                "assert_expected_points": bool(args.assert_expected_points),
                "fail_on_unclassified_findings": bool(
                    args.fail_on_unclassified_findings
                ),
                "require_complete_state_search": bool(
                    args.require_complete_state_search
                ),
                "allow_empty_corpus": bool(args.allow_empty_corpus),
                "allow_deferred_corpus_replay": bool(
                    getattr(args, "allow_deferred_corpus_replay", False)
                ),
                "tracking_boundaries": {
                    "tracking_start_symbol": profile.fault_sweep.tracking_start_symbol,
                    "tracking_start_address": "0x{:08X}".format(
                        int(profile.fault_sweep.tracking_start_address)
                    ),
                    "recovery_tracking_start_symbol": (
                        profile.fault_sweep.recovery_tracking_start_symbol
                    ),
                    "recovery_tracking_start_address": (
                        "0x{:08X}".format(
                            int(profile.fault_sweep.recovery_tracking_start_address)
                        )
                        if profile.fault_sweep.recovery_tracking_start_address
                        is not None
                        else None
                    ),
                },
            },
            "emulation": _report_emulation_provenance(profile, eval_mode),
            "memory": {
                **merge_memory_snapshots(
                    sweep_summary.get("memory"),
                    run_memory.snapshot(calibration_peak_rss_bytes=cal_peak_rss),
                    calibration_peak_rss_bytes=cal_peak_rss,
                ),
                "memory_limit_bytes": worker_sizing_decision.memory_limit_bytes,
                "memory_limit_source": worker_sizing_decision.memory_limit_source,
            },
            **_report_provenance(profile, repo_root),
        }
        if shard_inputs:
            for row in sweep_results:
                if "state_search_shard" in row:
                    payload["state_search_shard"] = row.pop("state_search_shard")
                    payload["state_search_shard"].update(shard_inputs)
                    # Reporting context travels with the shard so merging
                    # does not require the profile or firmware on disk.
                    payload["state_search_shard"]["report_context"] = {
                        "expect": {k: getattr(profile.expect, k) for k in ExpectConfig.__slots__},
                        "require_complete_state_search": bool(
                            args.require_complete_state_search
                        ),
                        "allow_empty_corpus": bool(args.allow_empty_corpus),
                        "allow_deferred_corpus_replay": bool(
                            getattr(args, "allow_deferred_corpus_replay", False)
                        ),
                        "mram_torn_word_choices": [
                            list(item)
                            for item in profile.fault_sweep.mram_torn_word_choices
                        ],
                        "torn_word_choices": [
                            list(item) for item in profile.fault_sweep.torn_word_choices
                        ],
                        "require_judged_points_per_mode": bool(
                            profile.fault_sweep.require_judged_points_per_mode
                        ),
                        "require_evaluated_points_per_kind": bool(
                            profile.fault_sweep.require_evaluated_points_per_kind
                        ),
                        "not_requested_expected_points": list(
                            not_requested_expected_points
                        ),
                        "require_expected_points": bool(args.require_expected_points),
                        "page_size": profile.memory.page_size,
                        "erase_regions": [
                            region if isinstance(region, dict) else
                            {"base": region.base, "size": region.size, "sector_size": region.sector_size}
                            for region in profile._slot_erase_geometry()[0]],
                        "slots": {name: {"base": slot.base, "size": slot.size}
                                  for name, slot in profile.memory.slots.items()},
                        "planned_fault_types": planned_fault_types,
                        "planned_torn_word_modes": list(
                            planned_torn_word_modes or ()
                        ),
                        "calibration_point_coverage": calibration_point_coverage,
                        "total_writes": max_writes,
                        **_known_finding_report_context(profile),
                        **(
                            {"recovery_coverage_scope": coverage_scope}
                            if (
                                coverage_scope := _state_search_report_coverage_scope(
                                    profile
                                )
                            )
                            is not None
                            else {}
                        ),
                        **(
                            {
                                **(
                                    {
                                        "critical_regions": [
                                            {"start": r.start, "end": r.end}
                                            for r in profile.fault_sweep.critical_regions
                                        ]
                                    }
                                    if getattr(profile.fault_sweep, "critical_regions", None)
                                    else {}
                                ),
                                **(
                                    {
                                        "metadata_regions": [
                                            {"start": r.start, "end": r.end}
                                            for r in profile.memory.metadata_regions
                                        ]
                                    }
                                    if getattr(profile.memory, "metadata_regions", None)
                                    else {}
                                ),
                            }
                            if (
                                profile.fault_sweep.phase2_fault is not None
                                and profile.fault_sweep.phase2_fault.state_search is not None
                                and profile.fault_sweep.phase2_fault.state_search.order == "best_first"
                            )
                            else {}
                        ),
                    }
                    break
        dist = profile.fault_sweep.fault_distribution
        if dist is not None and dist.mode != "uniform":
            payload["fault_distribution"] = {
                "mode": dist.mode,
                "cluster_start": "0x{:X}".format(dist.cluster_start),
                "cluster_end": "0x{:X}".format(dist.cluster_end),
                "flip_probability_in_cluster": dist.flip_probability_in_cluster,
                "flip_probability_outside": dist.flip_probability_outside,
                "seed": dist.seed,
                "clustered_bit_corruption_points": clustered_bit_count,
            }
        if geometry_preflight is not None:
            payload["summary"]["geometry_preflight"] = geometry_preflight
        payload["summary"]["ownership_layout"] = ownership_plan
        if swap_progress_summary is not None:
            payload["summary"]["swap_progress_inference"] = swap_progress_summary
        if cut_rotation_summary is not None:
            payload["summary"]["cut_rotation"] = cut_rotation_summary
        if profile.persistent_state_layout is not None:
            payload["summary"]["persistent_state_layout"] = analyze_persistent_state_layout(
                profile.persistent_state_layout
            )
        if security_state_erase_summary is not None:
            payload["summary"]["security_state_erase"] = security_state_erase_summary
        if isinstance(sweep_summary.get("recovery_coverage"), dict):
            payload["recovery_coverage"] = sweep_summary["recovery_coverage"]
        payload["contracts"] = {
            "state_probe": (
                {
                    "script": profile.state_probe.script,
                    "format": profile.state_probe.format,
                    "contract_version": profile.state_probe.contract_version,
                    "required_paths": profile.state_probe.required_paths,
                    **(
                        {"config": profile.state_probe.config}
                        if profile.state_probe.config
                        else {}
                    ),
                }
                if getattr(profile, "state_probe", None) is not None
                else None
            ),
            "invariant_providers": list(getattr(profile, "invariant_providers", []) or []),
        }
        resolved_runtime_profile = _resolved_runtime_profile(profile)
        if resolved_runtime_profile is not None:
            payload["resolved_profile"] = resolved_runtime_profile
        calibration_source = calibration_source_override or "executed"
        if calibration_source_override is None and cal is None:
            if profile.fault_sweep.max_writes == "auto" and eval_mode == "state":
                calibration_source = "derived"
            else:
                calibration_source = "profile"
        payload["calibration"] = {
            "performed": calibration_performed,
            "source": calibration_source,
            "writes": reported_writes,
            "erases": total_erases,
            "coverage": calibration_coverage,
            "stop_reason": cal.stop_reason if cal is not None else None,
            "matched_image": (
                cal.calibration_matched_image if cal is not None else None
            ),
            "emulated_s": cal.emulated_s if cal is not None else None,
            "elapsed_s": cal.elapsed_s if cal is not None else None,
            "pc": cal.pc if cal is not None else None,
            "executed_instructions": (
                cal.executed_instructions if cal is not None else None
            ),
            "wall_time_breakdown": (
                cal.wall_time_breakdown if cal is not None else None
            ),
            "boot_time_breakdown": (
                cal.boot_time_breakdown if cal is not None else None
            ),
            "peak_rss_bytes": cal_peak_rss,
            "program_trace_file": program_trace_file,
            "barrier_audit": cal.barrier_audit if cal is not None else None,
        }
        if wear_evidence is not None:
            payload["flash_wear"] = wear_evidence
        if timing_budget is not None:
            payload["calibration"]["flash_timing_budget"] = timing_budget
        payload["calibration"]["stop"] = _calibration_stop_summary(
            profile, cal
        )
        selected_target_boot_evidence = _selected_trigger_target_boot_evidence(discovery)
        if selected_target_boot_evidence is not None:
            # This is intentionally separate from ``coverage`` above.  The
            # latter reports observed write/erase trace coverage; this field
            # reports the independent halted-state target-boot proof used by
            # trace-less trigger discovery.
            payload["calibration"]["target_boot_evidence"] = selected_target_boot_evidence
        if control_only_calibration_fallback:
            payload["calibration"]["fallback_reason"] = control_only_calibration_fallback
        if clean_trace_meta is not None:
            payload["clean_trace"] = clean_trace_meta
        if discovery is not None:
            payload["trigger_discovery"] = discovery.to_summary()
            payload["summary"]["trigger_discovery"] = {
                "selected_strategy": discovery.selected_strategy,
                "flash_map_check": discovery.flash_map_check,
            }
        if getattr(profile, "terminal_error_paths", None):
            terminal_discovery = discover_terminal_error_paths(
                profile.resolve_path(repo_root, profile.bootloader_elf),
                profile.terminal_error_paths,
            )
            payload["terminal_error_paths"] = {
                "declarations": [item.to_dict() for item in profile.terminal_error_paths],
                "discovery": terminal_discovery.to_dict(),
            }
            payload["summary"]["terminal_error_paths"] = {
                "candidates": len(terminal_discovery.candidates),
                "unresolved_candidates": len(terminal_discovery.unresolved_candidates),
                "infrastructure_errors": len(terminal_discovery.infrastructure_errors),
            }
            if terminal_error_results is not None:
                payload["terminal_error_results"] = terminal_error_results
            if terminal_error_summary is not None:
                payload["summary"]["terminal_error_campaign"] = terminal_error_summary

        if state_fuzz_results is not None:
            payload["state_fuzz_results"] = state_fuzz_results
            payload["summary"]["state_fuzz"] = state_fuzz_summary

        if multi_fault_plan_data is not None:
            payload["summary"]["multi_fault_plan"] = multi_fault_plan_data
        if multi_fault_results is not None:
            payload["multi_fault_results"] = multi_fault_results
        if multi_fault_summary is not None:
            payload["summary"]["multi_fault_runtime_sweep"] = multi_fault_summary

        if partial_staging_results is not None:
            payload["partial_staging_results"] = partial_staging_results
        if partial_staging_summary is not None:
            payload["summary"]["partial_staging"] = partial_staging_summary
        if fuzz_crash_results is not None:
            payload["fuzz_crash_results"] = fuzz_crash_results
        if fuzz_crash_summary is not None:
            payload["summary"]["fuzz_crash"] = fuzz_crash_summary

        _materialize_fault_snapshot_files(
            payload,
            report_output_path=args.output,
            temp_root=work_dir if temp_ctx is not None else None,
            keep_run_artifacts=bool(args.keep_run_artifacts),
        )
        from input_digests import loaded_pin_errors
        input_pin_errors, _ = loaded_pin_errors(profile, repo_root, payload)
        if input_pin_errors:
            verdict = "ERROR — " + "; ".join(input_pin_errors)
            payload["verdict"] = verdict
            payload["summary"]["verdict_status"] = "error"
            payload["summary"]["verdict_causes"].extend(
                _verdict_cause("infrastructure", message) for message in input_pin_errors
            )
        attach_security_aggregate(payload)
        write_audit_report(args, payload, profile, repo_root)
        _cleanup_state_search_sidecars(args, sweep_summary)
        # A durable report alone is not publishable evidence. Mark it failed
        # until every assertion below has passed, then flip the same delta to
        # passed immediately before the successful return.
        _record_chain_corpus_delta_audit(
            chain_corpus_context, args.output, "failed"
        )

        # Print summary.
        print(
            render_point_counts_text(sweep_summary["point_counts"]),
            file=sys.stderr,
        )
        _emit_audit_output(
            args,
            profile.name,
            verdict,
            {
                "profile": profile.name,
                "verdict": verdict,
                "point_counts": sweep_summary["point_counts"],
                "summary": payload["summary"],
            },
        )

        # -------------------------------------------------------------------
        # Assertions
        # -------------------------------------------------------------------
        if input_pin_errors:
            return EXIT_INFRA_FAILURE
        if clean_control_failure is not None:
            print(
                "CLEAN CONTROL FAILED: {}".format(clean_control_failure),
                file=sys.stderr,
            )
            return EXIT_INFRA_FAILURE
        control_assert = (not args.no_control) and (not args.no_assert_control_boots)
        expected_control = profile.expect.control_outcome
        allow_control_only_issues = _allow_expected_control_only_issues(profile)
        if control_assert and "control" in sweep_summary:
            ctrl = sweep_summary["control"]
            ctrl_effective = ctrl.get("effective_outcome", ctrl.get("boot_outcome"))
            if ctrl_effective != expected_control:
                print(
                    "ASSERTION FAILED: control point outcome '{}' != expected '{}'"
                    " (raw boot_outcome='{}')".format(
                        ctrl_effective, expected_control, ctrl.get("boot_outcome")
                    ),
                    file=sys.stderr,
                )
                return EXIT_ASSERTION_FAILURE
            if ctrl.get("issue_count", 0):
                if allow_control_only_issues and ctrl_effective == expected_control:
                    ctrl["control_only_issue_baseline"] = True
                else:
                    print(
                        "ASSERTION FAILED: control checks reported {} issue(s)".format(
                            ctrl.get("issue_count", 0)
                        ),
                        file=sys.stderr,
                    )
                    return EXIT_ASSERTION_FAILURE

        if _assert_expected_points_failed(args, [sweep_summary]):
            return EXIT_ASSERTION_FAILURE
        if not is_pass_verdict(verdict):
            _record_failed_verdict_on_chain_corpus_delta(
                chain_corpus_context, args.output, payload["summary"]
            )
            if not args.no_assert_verdict:
                # ``verdict_status`` is "error" for an ERROR or INCONCLUSIVE
                # verdict and for one with infrastructure error points.
                if payload["summary"].get(
                    "verdict_status"
                ) == "error" or _verdict_reports_incomplete_campaign(verdict_causes):
                    return EXIT_INFRA_FAILURE
                return EXIT_ASSERTION_FAILURE
            # Exit suppression does not turn failed audit evidence into a
            # publishable shard delta.
            return 0

        _record_chain_corpus_delta_audit(
            chain_corpus_context, args.output, "passed"
        )

        return 0

    except KeyboardInterrupt:
        session_stopped = 0
        active_session = locals().get("audit_session")
        if active_session is not None:
            try:
                if active_session.close(force=True):
                    session_stopped = 1
            except Exception:
                pass
            if shared_session_holder is not None and shared_session_holder.get("session") is active_session:
                shared_session_holder["session"] = None
            audit_session = None
        stopped = session_stopped + terminate_registered_process_groups(
            pgid_registry_dir, grace_s=2.0
        )
        timeout_marker = (
            pgid_registry_dir is not None and (pgid_registry_dir / ".timeout").exists()
        )
        if not timeout_marker:
            noun = "process" if stopped == 1 else "processes"
            print(
                "interrupted; stopped {} Renode {}".format(stopped, noun),
                file=sys.stderr,
            )
        if getattr(args, "debug", False):
            import traceback
            traceback.print_exc(file=sys.stderr)
        sig = interrupted_signal[0] if interrupted_signal else signal.SIGINT
        return 128 + int(sig)
    except Exception as exc:
        status = report_audit_refusal(exc, debug=getattr(args, "debug", False))
        loaded_profile = locals().get("profile")
        if status == EXIT_USAGE_OR_PROFILE_ERROR or loaded_profile is None:
            return status
        active_work_dir_exc = locals().get("work_dir")
        saved_logs = _preserve_failure_artifacts(
            Path(active_work_dir_exc) if active_work_dir_exc is not None else None,
            args,
            repo_root,
        )
        if saved_logs is not None:
            print(
                "Run logs saved to: {} (rerun with --keep-run-artifacts to retain all run files)".format(
                    saved_logs
                ),
                file=sys.stderr,
            )
        elif not args.keep_run_artifacts:
            print(
                "Rerun with --keep-run-artifacts to retain Renode and Robot logs.",
                file=sys.stderr,
            )
        if active_work_dir_exc is not None and getattr(args, "output", None):
            try:
                err_msg = str(exc).strip() or exc.__class__.__name__
                first_line = err_msg.splitlines()[0].strip() if err_msg else exc.__class__.__name__
                err_exit_status = getattr(exc, "returncode", None)
                error_payload: Dict[str, Any] = {
                    "engine": "renode-test",
                    "profile": loaded_profile.name,
                    "profile_path": (
                        str(loaded_profile.profile_path)
                        if loaded_profile.profile_path
                        else None
                    ),
                    "project_root": str(Path(repo_root).resolve()),
                    "report_schema_version": REPORT_SCHEMA_VERSION,
                    "schema_version": loaded_profile.schema_version,
                    "verdict": "ERROR \u2014 {}".format(first_line),
                    "error": {
                        "message": err_msg,
                        "exit_status": (
                            int(err_exit_status)
                            if isinstance(err_exit_status, int)
                            and not isinstance(err_exit_status, bool)
                            else None
                        ),
                        "log_path": str(saved_logs) if saved_logs is not None else None,
                    },
                    "expect": {
                        "should_find_issues": loaded_profile.expect.should_find_issues,
                        "mode": loaded_profile.expect.mode,
                        "control_outcome": loaded_profile.expect.control_outcome,
                        "allow_control_only_issues": bool(
                            loaded_profile.expect.allow_control_only_issues
                        ),
                        "required_issue_reasons": list(
                            loaded_profile.expect.required_issue_reasons
                        ),
                        "ignored_issue_fault_types": list(
                            loaded_profile.expect.ignored_issue_fault_types
                        ),
                        "findings_per_mode": loaded_profile.expect.findings_per_mode,
                        "points": loaded_profile.expect.points,
                    },
                    "summary": {
                        "verdict_status": "error",
                        "has_warnings": False,
                    },
                    "emulation": _report_emulation_provenance(loaded_profile),
                    **_report_provenance(loaded_profile, repo_root),
                }
                attach_security_aggregate(error_payload)
                write_audit_report(args, error_payload, loaded_profile, repo_root)
            except Exception as report_exc:
                print(
                    "WARNING: could not write error report: {}".format(report_exc),
                    file=sys.stderr,
                )
            else:
                try:
                    _fail_unfinished_chain_corpus_delta(
                        locals().get("chain_corpus_context"), args.output
                    )
                except (ChainCorpusError, OSError, ValueError) as delta_exc:
                    # The delta stays unpublishable in the phase it reached.
                    print(
                        "WARNING: could not record the failed audit on the "
                        "chain corpus shard delta: {}".format(delta_exc),
                        file=sys.stderr,
                    )
        return status
    finally:
        set_debug_diagnostics(prev_debug_diagnostics)
        if installed_sigterm:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (ValueError, OSError):
                pass
        active_session = locals().get("audit_session")
        if active_session is not None:
            if shared_session_holder is None:
                try:
                    active_session.close()
                except Exception:
                    pass
            elif not getattr(active_session, "is_alive", False):
                try:
                    active_session.close()
                except Exception:
                    pass
                if shared_session_holder.get("session") is active_session:
                    shared_session_holder["session"] = None
        if shared_session_holder is None and not getattr(args, "check_only", False):
            terminate_registered_process_groups(pgid_registry_dir, grace_s=1.0)
        if pgid_registry_owned and pgid_registry_dir is not None:
            os.environ.pop(PGID_REGISTRY_ENV, None)
            shutil.rmtree(pgid_registry_dir, ignore_errors=True)
        active_memory_ctx = locals().get("run_memory_ctx")
        if active_memory_ctx is not None:
            try:
                active_memory_ctx.__exit__(None, None, None)
            except Exception:
                pass
        active_work_dir = locals().get("work_dir")
        if active_work_dir is not None:
            try:
                cleanup_transient_runtime_dirs(Path(active_work_dir))
            except Exception:
                pass
        generated_robot_vars = locals().get("robot_vars")
        if isinstance(generated_robot_vars, list):
            _cleanup_generated_robot_files(generated_robot_vars)
        generated_overrides = locals().get("_overrides_file")
        generated_overrides_name = getattr(generated_overrides, "name", "")
        if generated_overrides_name:
            try:
                os.unlink(generated_overrides_name)
            except FileNotFoundError:
                pass
        if notice_ctx is not None:
            try:
                notice_ctx.cleanup()
            except OSError as exc:
                print("WARNING: could not remove temporary notice directory {}: {}".format(
                    notice_ctx.name, exc
                ), file=sys.stderr)
            vars(args).pop("_notice_dir", None)
        vars(args).pop("_printed_notice_lines", None)
        if temp_ctx is not None:
            try:
                temp_ctx.cleanup()
            except OSError as exc:
                print(
                    "WARNING: could not remove temporary directory {}: {}".format(
                        temp_ctx.name, exc
                    ),
                    file=sys.stderr,
                )
        if args.point_budget_s is not None:
            if point_budget_env_was_set:
                os.environ["OTA_RENODE_POINT_TIMEOUT_S"] = str(
                    previous_point_budget_env
                )
            else:
                os.environ.pop("OTA_RENODE_POINT_TIMEOUT_S", None)
        if args.control_budget_s is not None:
            if control_budget_env_was_set:
                os.environ["OTA_RENODE_CONTROL_TIMEOUT_S"] = str(
                    previous_control_budget_env
                )
            else:
                os.environ.pop("OTA_RENODE_CONTROL_TIMEOUT_S", None)
        if getattr(args, "peripheral_cache_dir", None) is not None:
            if periph_cache_env_was_set:
                os.environ["TARDIGRADE_PERIPHERAL_CACHE_DIR"] = str(
                    previous_periph_cache_env
                )
            else:
                os.environ.pop("TARDIGRADE_PERIPHERAL_CACHE_DIR", None)


def _initial_state_child_command(
    state_name: str,
    output_path: Path,
    extra_robot_vars: Optional[List[str]] = None,
) -> List[str]:
    """Rebuild the current CLI for one resolved initial-state child run."""
    filtered: List[str] = []
    argv = list(sys.argv[1:])
    index = 0
    replaced = {"--output", "--initial-state", *("--" + name for name in FORMATS)}
    while index < len(argv):
        token = argv[index]
        if token == "--assert-expected-points":
            index += 1
            continue
        if token in replaced:
            index += 2
            continue
        if token.partition("=")[0] in replaced:
            index += 1
            continue
        filtered.append(token)
        index += 1
    filtered.extend(["--output", str(output_path), "--initial-state", state_name])
    for robot_var in extra_robot_vars or []:
        filtered.extend(["--robot-var", robot_var])
    if "--no-assert-verdict" not in filtered:
        filtered.append("--no-assert-verdict")
    if "--no-assert-control-boots" not in filtered:
        filtered.append("--no-assert-control-boots")
    return [sys.executable, str(Path(__file__).resolve())] + filtered


def _boundary_result_control(payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return the single clean control observation from a child report."""
    results = payload.get("runtime_sweep_results")
    if not isinstance(results, list):
        return None
    controls = [item for item in results if isinstance(item, dict) and item.get("is_control")]
    return controls[0] if len(controls) == 1 else None


def _boundary_state_value(result: Dict[str, Any], parameter: str) -> Any:
    """Resolve a declared parameter from semantic post-state telemetry."""
    state = result.get("semantic_state")
    if not isinstance(state, dict):
        return None
    current: Any = state
    for token in str(parameter).split("."):
        if not isinstance(current, dict) or token not in current:
            current = None
            break
        current = current[token]
    return current


def _boundary_acceptance_status(result: Dict[str, Any]) -> Optional[str]:
    """Read the setup/update action's explicit acceptance contract."""
    raw = result.get("boundary_acceptance_status")
    if raw is None and isinstance(result.get("signals"), dict):
        raw = result["signals"].get("boundary_acceptance_status")
    return raw if isinstance(raw, str) and raw in {"accepted", "rejected"} else None


def _boundary_observation(
    payload: Dict[str, Any],
    campaign: Any,
    value: int,
    *,
    phase: str = "candidate",
    candidate_value: Optional[int] = None,
) -> Dict[str, Any]:
    """Build a strict boundary observation from a child control report."""
    # The runner transports the expected value into the child, and the child
    # must echo the resolved value in its signed/report payload.  Otherwise a
    # stale or mis-overridden follow-up could be reported as N-1 merely because
    # the parent intended to pass N-1 on the command line.
    metadata = payload.get("boundary_campaign") if isinstance(payload, dict) else None
    metadata_value = metadata.get("resolved_value") if isinstance(metadata, dict) else None
    metadata_value_ok = (
        isinstance(metadata, dict)
        and metadata.get("name") == campaign.name
        and isinstance(metadata_value, int)
        and not isinstance(metadata_value, bool)
        and metadata_value == value
    )
    if not metadata_value_ok:
        if phase == "follow_up":
            return {
                "resolved_value": value if candidate_value is None else candidate_value,
                "follow_up_value": value,
                "follow_up_status": "infrastructure/setup failure",
                "infrastructure_failure": True,
            }
        return {
            "resolved_value": value,
            "candidate_status": "infrastructure/setup failure",
            "infrastructure_failure": True,
        }
    control = _boundary_result_control(payload)
    if control is None:
        return {
            "resolved_value": value,
            "infrastructure_failure": True,
            "candidate_status": "infrastructure/setup failure",
        }
    outcome = str(control.get("final_boot_outcome", control.get("boot_outcome", ""))).strip().lower()
    status = _boundary_acceptance_status(control)
    state_value = _boundary_state_value(control, campaign.parameter)
    control_signals = control.get("signals") if isinstance(control.get("signals"), dict) else {}
    if phase == "follow_up":
        row = {
            "resolved_value": value if candidate_value is None else candidate_value,
            "follow_up_value": value,
            "follow_up_status": status or "infrastructure/setup failure",
            "infrastructure_failure": status is None or outcome in {
                "", "unknown", "infra_error", "timeout", "error",
                "infrastructure/setup failure", "infrastructure_failure", "setup_failure",
            },
        }
        if control_signals.get("boundary_snapshot_restore") is not None:
            row["boundary_snapshot_restore"] = control_signals["boundary_snapshot_restore"]
        return row
    row: Dict[str, Any] = {
        "resolved_value": value,
        "candidate_status": status or "infrastructure/setup failure",
    }
    if status is None or outcome in {
        "", "unknown", "infra_error", "timeout", "error",
        "infrastructure/setup failure", "infrastructure_failure", "setup_failure",
    }:
        row["infrastructure_failure"] = True
    # A rejected candidate is a valid outcome before persistence, so it does
    # not need semantic post-state telemetry.  Accepted candidates do: absent
    # state would make the persistence claim unverifiable.
    if state_value is not None:
        row["persisted_value"] = state_value
    elif status == "accepted":
        row["infrastructure_failure"] = True
    if control_signals.get("boundary_snapshot_capture") is not None:
        row["boundary_snapshot_capture"] = control_signals["boundary_snapshot_capture"]
    return row


def _is_pass_verdict(value: Any) -> bool:
    """Accept only the report protocol's PASS token or PASS plus details."""
    return is_pass_verdict(value)


def _run_initial_state_matrix(
    args: argparse.Namespace,
    profile: ProfileConfig,
    per_state_reports: bool = False,
) -> int:
    """Run and aggregate every declared initial state through the real CLI."""
    repo_root = Path(args.repo_root).resolve() if args.repo_root else REPO_ROOT
    entries: List[Dict[str, Any]] = []
    notice_sources = []
    runs = []
    with tempfile.TemporaryDirectory(prefix="tardigrade_initial_states_") as td:
        temp_root = Path(td)
        for index, state in enumerate(profile.initial_states):
            child_output = temp_root / "state_{:04d}.json".format(index)
            if per_state_reports:
                # Each independently resumable search needs a durable report sibling.
                child_output = Path(args.output).resolve().with_suffix(".state-{:04d}.json".format(index))
            campaign = getattr(state, "boundary_campaign", None)
            candidate_vars: List[str] = []
            candidate_state_file = temp_root / "state_{:04d}_durable.bin".format(index)
            if campaign is not None and campaign.follow_up is not None:
                candidate_vars.append(
                    "BOUNDARY_DURABLE_STATE_FILE:{}".format(candidate_state_file)
                )
            command = _initial_state_child_command(
                state.name, child_output, candidate_vars
            )
            proc = subprocess.run(
                command,
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                check=False,
            )
            child_payload: Dict[str, Any] = {}
            parse_error = ""
            if child_output.exists():
                try:
                    loaded = json.loads(child_output.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        child_payload = loaded
                    else:
                        parse_error = "child report was not a JSON object"
                except (OSError, ValueError) as exc:
                    parse_error = str(exc)
            else:
                parse_error = "child report was not created"

            notice_sources.append(child_payload.get("notices"))
            if requested(args):
                state_profile = profile.resolve_initial_state(state)
                name = f"{profile.name}/{state.name}"
                evidence = child_payload or {"verdict": "INCONCLUSIVE", "error": parse_error}
                runs.append(profile_run(args, evidence, state_profile, repo_root, name))
            # Boundary campaigns are intentionally runner-owned two-phase
            # relations.  The first child performs the ordinary update
            # sequence for N; its semantic post-state is handed to the
            # follow-up setup script, which performs the existing update
            # sequence for N-1.  No update execution logic is duplicated here.
            if campaign is not None:
                boundary_observation = _boundary_observation(
                    child_payload, campaign, int(state.boundary_value or 0)
                )
                if proc.returncode != 0:
                    boundary_observation["infrastructure_failure"] = True
                if campaign.follow_up is not None:
                    if candidate_state_file.is_file():
                        state_file = candidate_state_file
                        previous = state.boundary_previous_value
                        if previous is not None:
                            follow_output = child_output.with_name(child_output.stem + "_followup.json")
                            follow_vars = [
                                "BOUNDARY_VALUE:{}".format(int(previous)),
                                "BOUNDARY_PHASE:follow_up",
                                "BOUNDARY_DURABLE_STATE_FILE:{}".format(state_file),
                            ]
                            follow_command = _initial_state_child_command(
                                state.name, follow_output, follow_vars
                            )
                            follow_proc = subprocess.run(
                                follow_command,
                                cwd=str(repo_root),
                                capture_output=True,
                                text=True,
                                check=False,
                            )
                            follow_payload: Dict[str, Any] = {}
                            if follow_output.exists():
                                try:
                                    loaded_follow = json.loads(
                                        follow_output.read_text(encoding="utf-8")
                                    )
                                    if isinstance(loaded_follow, dict):
                                        follow_payload = loaded_follow
                                except (OSError, ValueError):
                                    pass
                            notice_sources.append(follow_payload.get("notices"))
                            if requested(args):
                                evidence = follow_payload or {"verdict": "INCONCLUSIVE", "error": "missing follow-up report"}
                                runs.append(profile_run(args, evidence, state_profile, repo_root, name + "/follow_up"))
                            follow_observation = _boundary_observation(
                                follow_payload,
                                campaign,
                                int(previous),
                                phase="follow_up",
                                candidate_value=int(state.boundary_value or 0),
                            )
                            boundary_observation.update(follow_observation)
                            if follow_proc.returncode != 0:
                                boundary_observation["infrastructure_failure"] = True
                        else:
                            boundary_observation["infrastructure_failure"] = True
                    else:
                        boundary_observation["infrastructure_failure"] = True
                child_payload["boundary_observation"] = boundary_observation
            entry: Dict[str, Any] = {
                "state": state.name,
                "description": state.description,
                "returncode": proc.returncode,
                "verdict": child_payload.get("verdict"),
                "summary": child_payload.get("summary", {}),
                "profile": child_payload.get("profile"),
                "_child_payload": child_payload,
            }
            for key in ("image_loads", "image_loads_by_component"):
                if key in child_payload:
                    entry[key] = child_payload[key]
            # Preserve canonical multi-component point evidence in the
            # wrapper; the validator cannot verify a child's aggregate after
            # the private payload is discarded below without these fields.
            if isinstance(child_payload.get("summary"), dict) and isinstance(
                child_payload.get("summary", {}).get("combined"), dict
            ) and "security_issue_points" in child_payload["summary"]["combined"]:
                for evidence_key in (
                    "combined_results",
                    "control_combined_result",
                    "control_state",
                    "control_invariant_violations",
                ):
                    if evidence_key in child_payload:
                        entry[evidence_key] = child_payload[evidence_key]
            if parse_error:
                entry["error"] = parse_error
            if proc.returncode != 0:
                entry["stderr"] = (proc.stderr or proc.stdout).strip()[-4000:]
            entries.append(entry)

    missing_or_infra = [
        entry
        for entry in entries
        if (
            entry.get("returncode") != 0
            or not isinstance(entry.get("verdict"), str)
            or not entry["verdict"].strip()
        )
    ]
    nonpassing = [
        entry
        for entry in entries
        if (
            isinstance(entry.get("verdict"), str)
            and entry["verdict"].strip()
            and not _is_pass_verdict(entry["verdict"])
        )
    ]
    expected_point_summaries = []
    for entry in entries:
        summary = entry.get("summary")
        if not isinstance(summary, dict):
            continue
        runtime_summary = summary.get("runtime_sweep")
        expected_point_summaries.append(
            runtime_summary if isinstance(runtime_summary, dict) else summary
        )
    if missing_or_infra:
        verdict = "INCONCLUSIVE — {}/{} initial-state runs failed infrastructure checks".format(
            len(missing_or_infra), len(entries)
        )
    elif nonpassing:
        verdict = "FAIL — {}/{} initial-state runs did not pass".format(
            len(nonpassing), len(entries)
        )
    else:
        verdict = "PASS"

    boundary_reports: List[Dict[str, Any]] = []
    boundary_by_campaign: Dict[str, List[Dict[str, Any]]] = {}
    for entry in entries:
        child = entry.get("_child_payload")
        boundary = child.get("boundary_campaign") if isinstance(child, dict) else None
        if not isinstance(boundary, dict) or not boundary.get("name"):
            continue
        observation = child.get("boundary_observation", {}) if isinstance(child, dict) else {}
        row = {
            "resolved_value": boundary.get("resolved_value"),
            **(observation if isinstance(observation, dict) else {}),
        }
        boundary_by_campaign.setdefault(str(boundary["name"]), []).append(row)
    for campaign in getattr(profile, "boundary_campaigns", []):
        report = aggregate_boundary_results(campaign, boundary_by_campaign.get(campaign.name, []))
        boundary_reports.append(report)
        if report.get("verdict") == "FAIL":
            verdict = "FAIL — boundary campaign '{}' failed".format(campaign.name)
        elif report.get("verdict") == "INCONCLUSIVE" and is_pass_verdict(verdict):
            verdict = "INCONCLUSIVE — boundary campaign '{}' lacked reliable observations".format(campaign.name)
    boundary_infra = any(
        report.get("verdict") == "INCONCLUSIVE" for report in boundary_reports
    )
    boundary_failed = any(
        report.get("verdict") == "FAIL" for report in boundary_reports
    )
    ownership_plan = ownership_plan_for_report(
        getattr(profile, "ownership_plan", None)
    )
    verdict = qualify_ownership_verdict(verdict, ownership_plan)
    from script_notices import merge_notices
    notices = merge_notices(*notice_sources)
    for entry in entries:
        entry.pop("_child_payload", None)

    expect_mode = getattr(getattr(profile, "expect", None), "mode", "regression")
    if not isinstance(expect_mode, str) or expect_mode.strip().lower() not in EXPECTATION_MODES:
        expect_mode = "regression"
    if expect_mode.strip().lower() == "hunt":
        expect_mode = "exploratory"
    payload: Dict[str, Any] = {
        "engine": "renode-test",
        "profile": profile.name,
        "profile_path": str(profile.profile_path) if profile.profile_path else None,
        "project_root": str(Path(repo_root).resolve()),
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "schema_version": profile.schema_version,
        "initial_states": True,
        "verdict": verdict,
        "expect": {
            "should_find_issues": bool(
                getattr(getattr(profile, "expect", None), "should_find_issues", False)
            ),
            "mode": expect_mode,
        },
        "summary": {
            "ownership_layout": ownership_plan,
            "initial_states": {
                "requested": len(profile.initial_states),
                "completed": len(entries) - len(missing_or_infra),
                "passed": sum(
                    1
                    for entry in entries
                    if _is_pass_verdict(entry.get("verdict"))
                ),
            }
        },
        "initial_state_results": entries,
        "boundary_campaign_results": boundary_reports,
        "execution": {
            "run_utc": dt.datetime.now(dt.timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z"),
        },
        "emulation": _report_emulation_provenance(profile),
        **_report_provenance(profile, repo_root),
    }
    if notices["entries"] or notices["omitted_calls"]:
        payload["notices"] = notices
    attach_security_aggregate(payload)
    write_audit_report(args, payload, profile, repo_root, runs)
    _emit_audit_output(
        args,
        profile.name,
        verdict,
        {
            "profile": profile.name,
            "verdict": verdict,
            "summary": payload["summary"],
        },
    )
    if missing_or_infra or boundary_infra:
        return EXIT_INFRA_FAILURE
    if _assert_expected_points_failed(args, expected_point_summaries):
        return EXIT_ASSERTION_FAILURE
    # --no-assert-verdict suppresses assertion failures, including boundary
    # FAIL verdicts. Infrastructure remains a hard exit because it means the
    # campaign did not produce trustworthy observations.
    if (boundary_failed and not args.no_assert_verdict) or (
        nonpassing and not args.no_assert_verdict
    ):
        return EXIT_ASSERTION_FAILURE
    return 0


def check_profile(
    profile_path: Union[str, Path],
    *,
    repo_root: Optional[Union[str, Path]] = None,
    strict: bool = False,
    strict_root: Optional[Union[str, Path]] = None,
    require_complete_state_search: bool = False,
    allow_empty_corpus: bool = False,
) -> ProfileConfig:
    """Run the audit's pre-Renode profile load and runtime-input checks without booting Renode.

    Validates profile YAML, optional strict rules and asset containment,
    resolved initial states, evaluation-mode compatibility, flash wear mode,
    runtime input paths, platform .repl backend and slot bounds, fault-type
    compatibility, multi-component / replay-only constraints, and audit-start
    chain-corpus preflight refusals. Writes no files and never checks for or
    launches Renode.
    """
    resolved_repo_root = Path(repo_root) if repo_root else REPO_ROOT
    resolved_strict_root = Path(strict_root) if strict_root is not None else None
    load_kwargs: Dict[str, Any] = {
        "strict": bool(strict),
        "strict_root": resolved_strict_root,
        "repo_root": resolved_repo_root,
    }
    with _profile_input_errors():
        profile = load_profile(profile_path, **load_kwargs)
    args = parse_args(["--profile", str(profile_path), "--check-only"])
    args.repo_root = str(resolved_repo_root) if resolved_strict_root is not None else None
    args.strict_profile = bool(strict)
    args.require_complete_state_search = bool(require_complete_state_search)
    args.allow_empty_corpus = bool(allow_empty_corpus)
    _prepare_audit_campaign(args, profile, resolved_repo_root)
    return profile


def _collect_multi_profile_mount_vars(
    profiles: Sequence[ProfileConfig],
    output_paths: Sequence[Path],
    repo_root: Path,
) -> List[str]:
    """Collect absolute path mount vars across all profiles for docker:// sessions."""
    mounts: List[str] = []
    seen_dirs = set()

    def _add(tag: str, raw_path: Optional[Any]) -> None:
        if not raw_path:
            return
        try:
            p = Path(str(raw_path)).expanduser().resolve()
        except OSError:
            return
        target_dir = p if p.is_dir() else p.parent
        key = str(target_dir)
        if key in seen_dirs:
            return
        seen_dirs.add(key)
        mounts.append("{}:{}".format(tag, p))

    for idx, prof in enumerate(profiles):
        if getattr(prof, "platform", None):
            _add("MULTI_MOUNT_PLATFORM_{}".format(idx), prof.resolve_path(repo_root, prof.platform))
        if getattr(prof, "bootloader_elf", None):
            _add("MULTI_MOUNT_ELF_{}".format(idx), prof.resolve_path(repo_root, prof.bootloader_elf))
        for s_idx, (_slot_name, img_rel) in enumerate(sorted((getattr(prof, "images", None) or {}).items())):
            if img_rel:
                _add("MULTI_MOUNT_IMG_{}_{}".format(idx, s_idx), prof.resolve_path(repo_root, img_rel))
        for e_idx, extra_p in enumerate(getattr(prof, "extra_peripherals", None) or ()):
            _add("MULTI_MOUNT_PERIPH_{}_{}".format(idx, e_idx), prof.resolve_path(repo_root, extra_p))
        if getattr(prof, "setup_script", None):
            _add("MULTI_MOUNT_SETUP_{}".format(idx), prof.resolve_path(repo_root, prof.setup_script))
    for idx, out_p in enumerate(output_paths):
        _add("MULTI_MOUNT_OUT_{}".format(idx), out_p.parent)
    return mounts


def _combine_multi_profile_exit_codes(codes: Sequence[int]) -> int:
    """Return the highest-severity exit code across multiple audited profiles."""
    for rc in codes:
        if rc >= 128:
            return int(rc)
    if EXIT_USAGE_OR_PROFILE_ERROR in codes:
        return EXIT_USAGE_OR_PROFILE_ERROR
    if EXIT_INFRA_FAILURE in codes:
        return EXIT_INFRA_FAILURE
    if EXIT_ASSERTION_FAILURE in codes:
        return EXIT_ASSERTION_FAILURE
    for rc in codes:
        if rc != 0:
            return int(rc)
    return 0


def _run_multi_profile_audit(
    args: argparse.Namespace,
    *,
    session_holder: Optional[Dict[str, Any]] = None,
) -> int:
    """Audit multiple profiles sequentially while reusing one PersistentAuditSession."""
    repo_root = Path(args.repo_root) if args.repo_root else REPO_ROOT
    strict_root = Path(args.repo_root) if args.repo_root else None
    load_kwargs: Dict[str, Any] = {
        "strict": args.strict_profile,
        "strict_root": strict_root,
        "repo_root": repo_root,
    }
    if args.evaluation_mode is not None:
        load_kwargs["evaluation_mode"] = args.evaluation_mode

    loaded_profiles: List[Tuple[str, ProfileConfig]] = []
    for raw_profile in args.profiles:
        try:
            with _profile_input_errors(), format_profile_warnings_as_lines():
                prof = load_profile(raw_profile, **load_kwargs)
        except AUDIT_REFUSALS as exc:
            return report_audit_refusal(exc, debug=args.debug)
        loaded_profiles.append((raw_profile, prof))

    output_paths: List[Path] = []
    if args.outputs:
        output_paths = [Path(o) for o in args.outputs]
    else:
        assert args.output_dir is not None or args.check_only
        out_dir = Path(args.output_dir or ".").expanduser()
        seen_names = set()
        for raw_profile, prof in loaded_profiles:
            if prof.name in seen_names:
                return report_audit_refusal(ProfileError(
                    "--output-dir cannot write duplicate profile name {!r} "
                    "({}): pass explicit --output paths instead".format(prof.name, raw_profile)
                ))
            seen_names.add(prof.name)
            output_paths.append(out_dir / "{}.json".format(prof.name))

    for (raw_profile, prof), output_path in zip(loaded_profiles, output_paths):
        per_args = copy.copy(args)
        per_args.profile = raw_profile
        per_args.output = str(output_path)
        try:
            _prepare_audit_campaign(per_args, prof, repo_root)
        except AUDIT_REFUSALS as exc:
            return report_audit_refusal(exc, debug=args.debug)

    if args.check_only:
        print("OK {} profile(s)".format(len(loaded_profiles)))
        return 0

    periph_cache_env_was_set = "TARDIGRADE_PERIPHERAL_CACHE_DIR" in os.environ
    previous_periph_cache_env = os.environ.get("TARDIGRADE_PERIPHERAL_CACHE_DIR")
    if getattr(args, "peripheral_cache_dir", None) is not None:
        os.environ["TARDIGRADE_PERIPHERAL_CACHE_DIR"] = str(
            Path(args.peripheral_cache_dir).expanduser().resolve()
        )

    pgid_registry_owned = False
    pgid_registry_dir: Optional[Path] = None
    if not os.environ.get(PGID_REGISTRY_ENV, "").strip():
        pgid_registry_dir = Path(tempfile.mkdtemp(prefix="tardigrade_pgids_"))
        os.environ[PGID_REGISTRY_ENV] = str(pgid_registry_dir)
        pgid_registry_owned = True
    else:
        pgid_registry_dir = Path(os.environ[PGID_REGISTRY_ENV])

    session_temp_ctx: Optional[tempfile.TemporaryDirectory[str]] = None
    if args.keep_run_artifacts:
        runs_dir = _retained_audit_runs_dir(args.results_dir, repo_root)
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        session_work_dir = (
            runs_dir / "multi_session_{}_{}".format(stamp, os.getpid())
        ).resolve()
        session_work_dir.mkdir(parents=True, exist_ok=True)
    else:
        session_temp_ctx = tempfile.TemporaryDirectory(prefix="ota_audit_multi_session_")
        session_work_dir = Path(session_temp_ctx.name).resolve()

    holder: Dict[str, Any] = session_holder if session_holder is not None else {}
    holder.setdefault("session", None)
    holder["work_dir"] = session_work_dir
    holder["mount_vars"] = _collect_multi_profile_mount_vars(
        [p for _, p in loaded_profiles], output_paths, repo_root
    )
    holder.setdefault("session_starts", 0)
    holder.setdefault("platform_reloads", 0)
    holder.setdefault("reconfigure_count", 0)

    exit_codes: List[int] = []
    total = len(loaded_profiles)
    try:
        for idx, ((raw_profile, prof), out_path) in enumerate(
            zip(loaded_profiles, output_paths), start=1
        ):
            print(
                "[audit {}/{}] Auditing profile '{}' -> {}".format(
                    idx, total, prof.name, out_path
                ),
                file=sys.stderr,
            )
            per_args = copy.copy(args)
            per_args.profile = raw_profile
            per_args.profiles = [raw_profile]
            per_args.output = str(out_path)
            per_args.outputs = [str(out_path)]
            per_args.output_dir = None
            if getattr(prof, "initial_states", None):
                search_profiles = prof.component_profiles() or [prof]
                per_state_reports = any(
                    p.fault_sweep.phase2_fault.state_search.enabled
                    for p in search_profiles
                )
                rc = _run_initial_state_matrix(per_args, prof, per_state_reports)
            else:
                rc = _main_single(
                    per_args,
                    preloaded_profile=prof,
                    shared_session_holder=holder,
                )
            exit_codes.append(int(rc))
            if rc >= 128:
                return int(rc)
        return _combine_multi_profile_exit_codes(exit_codes)
    finally:
        active = holder.get("session")
        if active is not None:
            try:
                active.close()
            except Exception:
                pass
            holder["session"] = None
        terminate_registered_process_groups(pgid_registry_dir, grace_s=1.0)
        if pgid_registry_owned and pgid_registry_dir is not None:
            os.environ.pop(PGID_REGISTRY_ENV, None)
            shutil.rmtree(pgid_registry_dir, ignore_errors=True)
        if session_temp_ctx is not None:
            try:
                session_temp_ctx.cleanup()
            except OSError:
                pass
        if getattr(args, "peripheral_cache_dir", None) is not None:
            if periph_cache_env_was_set:
                os.environ["TARDIGRADE_PERIPHERAL_CACHE_DIR"] = str(
                    previous_periph_cache_env
                )
            else:
                os.environ.pop("TARDIGRADE_PERIPHERAL_CACHE_DIR", None)


def main() -> int:
    args = parse_args()
    if len(getattr(args, "profiles", ())) > 1:
        return _run_multi_profile_audit(args)
    if args.initial_state or args.resume_state_search:
        if args.output is None and args.output_dir is not None:
            repo_root = Path(args.repo_root) if args.repo_root else REPO_ROOT
            strict_root = Path(args.repo_root) if args.repo_root else None
            load_kwargs_tmp: Dict[str, Any] = {
                "strict": args.strict_profile,
                "strict_root": strict_root,
                "repo_root": repo_root,
            }
            if args.evaluation_mode is not None:
                load_kwargs_tmp["evaluation_mode"] = args.evaluation_mode
            try:
                with _profile_input_errors(), format_profile_warnings_as_lines():
                    prof_tmp = load_profile(args.profile, **load_kwargs_tmp)
            except AUDIT_REFUSALS as exc:
                return report_audit_refusal(exc, debug=args.debug)
            args.output = str(
                (Path(args.output_dir).expanduser() / "{}.json".format(prof_tmp.name)).resolve()
            )
            args.outputs = [args.output]
        return _main_single(args)
    repo_root = Path(args.repo_root) if args.repo_root else REPO_ROOT
    strict_root = Path(args.repo_root) if args.repo_root else None
    try:
        load_kwargs: Dict[str, Any] = {
            "strict": args.strict_profile,
            "strict_root": strict_root,
            "repo_root": repo_root,
        }
        if args.evaluation_mode is not None:
            load_kwargs["evaluation_mode"] = args.evaluation_mode
        with _profile_input_errors(), format_profile_warnings_as_lines():
            profile = load_profile(args.profile, **load_kwargs)
    except AUDIT_REFUSALS as exc:
        return report_audit_refusal(exc, debug=args.debug)
    except Exception:
        return _main_single(args)
    if args.output is None and args.output_dir is not None:
        args.output = str(
            (Path(args.output_dir).expanduser() / "{}.json".format(profile.name)).resolve()
        )
        args.outputs = [args.output]
    if not getattr(profile, "initial_states", None):
        return _main_single(args, preloaded_profile=profile)
    try:
        _prepare_audit_campaign(args, profile, repo_root)
    except AUDIT_REFUSALS as exc:
        return report_audit_refusal(exc, debug=args.debug)
    if args.check_only:
        print("OK {}".format(profile.name))
        return 0
    search_profiles = profile.component_profiles() or [profile]
    per_state_reports = any(p.fault_sweep.phase2_fault.state_search.enabled for p in search_profiles)
    return _run_initial_state_matrix(args, profile, per_state_reports)


if __name__ == "__main__":
    raise SystemExit(main())

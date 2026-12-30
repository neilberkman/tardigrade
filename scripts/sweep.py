"""Sweep orchestration for runtime, partial-staging, and multi-component fault injection.

Extracted from audit_bootloader.py to isolate sweep execution logic from
the CLI entry point.
"""

from __future__ import annotations

import base64
import copy
import inspect
import os
import re
import sys
import importlib.util
from concurrent.futures import ProcessPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import dataclasses
import json
import time as _time_mod

from audit_report import describe_hard_fault_signal, summarize_runtime_sweep
from fault_plan import CalibrationInputs, build_fault_plan
from memory_telemetry import (
    RunMemoryTracker,
    format_oom_kill_error,
    merge_memory_snapshots,
    read_cgroup_oom_kill_count,
    read_worker_memory_peak,
    write_worker_memory_peak,
)
from fault_classification import (
    _effective_boot_result,
    _interesting_multi_fault_points,
    finding_validation_disposition,
    finding_validation_stage,
    result_issue_reasons,
    result_is_timeout,
)
from fault_inject import (
    AnnotatedSequence,
    MultiFaultPlan,
    assign_multi_fault_stage_types,
    classify_multi_component_outcome,
    decode_multi_fault_sequence,
    decode_multi_fault_stage_types,
    encode_multi_fault_sequence,
    generate_multi_fault_sequences,
    multi_fault_plan_summary,
)
from invariants import check_state_relations, default_invariants, run_invariants
from fault_types import (
    EXECUTE_ONLY_FAULT_TYPES,
    TRACE_REPLAY_WIRE_CODES,
    _fault_type_label,
    multi_fault_stage_code,
    operation_kind_for_fault_type,
)
from partial_staging import (
    PartialStagingConfig,
    PartialStagingResult,
    TruncationPoint,
    classify_partial_staging_outcome,
    write_partial_image_to_temp,
)
from point_counts import merge_point_counts
from profile_loader import (
    ProfileConfig,
    ProfileError,
    format_profile_warnings_as_lines,
    load_profile,
)
from renode_runner import (
    calibrate_flash_timing,
    cleanup_transient_runtime_dirs,
    RenodeOomKillError,
    RenodeCommandError,
    retain_command_failure,
    RenodeProtocolError,
    RenodeTimeoutError,
    _group_fault_plan_by_type,
    _progress,
    _relative_tool_diagnostic,
    _run_batch_with_fallback,
    _run_batches_chunked,
    _split_batch_plan,
    _base_fault_type_code,
    _synthetic_deadline_exceeded_results,
    _synthetic_failed_batch_results,
    _validate_batch_results,
    configured_renode_control_budget,
    configured_renode_point_budget,
    merge_robot_vars,
    quick_subset,
    remaining_deadline_seconds,
    run_calibration,
    run_single_point,
)
from result_checks import annotate_result_checks
from trace_utils import (
    flash_base_for_profile,
    load_clean_erase_trace,
    load_clean_write_trace,
    load_normalized_write_spans,
)


def _cleanup_generated_robot_vars(robot_vars: List[str]) -> None:
    """Remove temp files created by ProfileConfig.robot_vars()."""
    for entry in robot_vars:
        if not entry.startswith(("PRE_BOOT_STATE_BIN:", "UPDATE_SEQUENCE_FILE:")):
            continue
        path = entry.split(":", 1)[1]
        if not path:
            continue
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def _with_sweep_hash_bypass(
    robot_vars: List[str],
    profile: ProfileConfig,
    *,
    enabled: bool,
) -> List[str]:
    """Scope hash-bypass patches to faulted sweep runs only."""
    filtered_vars = [
        rv
        for rv in robot_vars
        if not rv.startswith("HASH_BYPASS_SYMBOLS:")
    ]
    if not enabled:
        return filtered_vars

    symbols: List[str] = []
    seen: set[str] = set()
    for rv in robot_vars:
        if not rv.startswith("HASH_BYPASS_SYMBOLS:"):
            continue
        for symbol in rv.split(":", 1)[1].split(","):
            cleaned = symbol.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                symbols.append(cleaned)
    for symbol in getattr(profile.fault_sweep, "sweep_hash_bypass_symbols", []) or []:
        cleaned = str(symbol).strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            symbols.append(cleaned)

    if symbols:
        filtered_vars.append("HASH_BYPASS_SYMBOLS:{}".format(",".join(symbols)))
    return filtered_vars


def build_fault_robot_vars(
    robot_vars: List[str],
    profile: ProfileConfig,
    *,
    no_hash_bypass: bool = False,
) -> List[str]:
    """Return the robot vars for faulted runs, including sweep hash-bypass."""
    return _with_sweep_hash_bypass(
        robot_vars,
        profile,
        enabled=not no_hash_bypass,
    )


def build_control_robot_vars(
    robot_vars: List[str],
    profile: ProfileConfig,
    *,
    no_hash_bypass: bool = False,
) -> List[str]:
    """Return the robot vars for clean/control runs."""
    return _with_sweep_hash_bypass(
        robot_vars,
        profile,
        enabled=False,
    )


_CONTROL_BUDGET_TIMEOUT_RE = re.compile(
    r"wall_timeout\(\s*([0-9]+(?:\.[0-9]+)?)s\s*;\s*(point_budget|control_budget)\s*\)"
)


class CleanControlFailedError(RuntimeError):
    """Raised when the clean control fails validation before fault dispatch."""

    def __init__(
        self,
        message: str,
        *,
        control_result: Optional[Dict[str, Any]] = None,
        expected_outcome: Optional[str] = None,
        observed_outcome: Optional[str] = None,
        is_timeout: bool = False,
        stop_reason: Optional[str] = None,
        stop_phase: Optional[str] = None,
        budget_s: Optional[float] = None,
        budget_kind: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.control_result = (
            dict(control_result) if isinstance(control_result, dict) else None
        )
        self.expected_outcome = expected_outcome
        self.observed_outcome = observed_outcome
        self.is_timeout = bool(is_timeout)
        self.stop_reason = stop_reason
        self.stop_phase = stop_phase
        self.budget_s = budget_s
        self.budget_kind = budget_kind


def _format_budget_seconds(budget_s: float) -> str:
    val = float(budget_s)
    if val.is_integer():
        return "{}s".format(int(val))
    return "{:g}s".format(round(val, 3))


def _callable_accepts_kwarg(fn: Any, kwarg_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == kwarg_name and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _resolve_control_budget_s(
    *,
    profile: ProfileConfig,
    explicit_control_budget_s: Optional[float] = None,
    point_budget_s: Optional[float] = None,
    calibration_elapsed_s: Optional[float] = None,
) -> Optional[float]:
    """Resolve the clean control's wall-clock budget separately from per-cut point_budget_s."""
    if explicit_control_budget_s is not None:
        return float(explicit_control_budget_s)
    env_control = configured_renode_control_budget(os.environ)
    if env_control is not None:
        return env_control
    if (
        point_budget_s is not None
        and calibration_elapsed_s is not None
        and float(calibration_elapsed_s) > 0.0
    ):
        fault_sweep = getattr(profile, "fault_sweep", None)
        cal_stop = getattr(fault_sweep, "calibration_stop", None)
        cal_stopped_early = bool(
            cal_stop is not None
            and (
                getattr(cal_stop, "address", None) is not None
                or getattr(cal_stop, "success_criteria", False)
            )
        )
        wear = getattr(getattr(profile, "memory", None), "flash_wear", None)
        multi_cycle_wear = bool(
            isinstance(wear, dict) and int(wear.get("cycles", 1) or 1) > 1
        )
        if not cal_stopped_early and not multi_cycle_wear:
            boot_cycles = max(1, int(getattr(fault_sweep, "boot_cycles", 1) or 1))
            derived = max(
                30.0,
                float(point_budget_s),
                float(calibration_elapsed_s) * (2.0 + float(boot_cycles)) + 10.0,
            )
            return round(derived, 1)
    return None


def _extract_control_timeout_details(
    result: Dict[str, Any],
    *,
    observed_outcome: str,
    control_budget_s: Optional[float] = None,
    point_budget_s: Optional[float] = None,
) -> Tuple[bool, Optional[str], Optional[str], Optional[float], Optional[str]]:
    """Return (is_timeout, stop_phase, stop_reason, budget_s, budget_kind) for a failed control."""
    observations = [("control", result.get("signals"))]
    for cycle in result.get("boot_cycles") or []:
        if isinstance(cycle, dict):
            observations.append(
                ("cycle {}".format(cycle.get("cycle")), cycle.get("signals"))
            )
    stop_phase: Optional[str] = None
    stop_reason: Optional[str] = None
    budget_kind: Optional[str] = None
    budget_s: Optional[float] = None
    point_budget_flag = bool(result.get("point_budget_exceeded") is True)
    for _label, signals in observations:
        if not isinstance(signals, dict):
            continue
        if signals.get("point_budget_exceeded") is True:
            point_budget_flag = True
        for prefix in ("phase1", "phase2", "phase_followup"):
            reason = str(signals.get(prefix + "_stop_reason") or "").strip()
            if not reason:
                continue
            if stop_reason is None or "wall_timeout" in reason or "budget" in reason:
                stop_phase = prefix
                stop_reason = reason
            match = _CONTROL_BUDGET_TIMEOUT_RE.search(reason)
            if match:
                budget_kind = match.group(2)
                elapsed_from_reason = float(match.group(1))
                if budget_kind == "point_budget":
                    raw_b = (
                        point_budget_s
                        if point_budget_s is not None
                        else result.get("point_budget_s")
                    )
                else:
                    raw_b = (
                        control_budget_s
                        if control_budget_s is not None
                        else (
                            result.get("control_budget_s")
                            if result.get("control_budget_s") is not None
                            else result.get("point_budget_s")
                        )
                    )
                try:
                    budget_s = float(raw_b) if raw_b is not None else elapsed_from_reason
                except (TypeError, ValueError):
                    budget_s = elapsed_from_reason
                break
        if budget_kind is not None:
            break

    is_timeout = bool(
        observed_outcome == "timeout"
        or point_budget_flag
        or (stop_reason is not None and stop_reason.startswith("wall_timeout"))
    )
    if is_timeout and budget_kind is None:
        if point_budget_flag:
            if control_budget_s is not None:
                budget_kind = "control_budget"
                budget_s = float(control_budget_s)
            elif point_budget_s is not None:
                budget_kind = "point_budget"
                budget_s = float(point_budget_s)
            elif result.get("point_budget_s") is not None:
                budget_kind = "point_budget"
                try:
                    budget_s = float(result["point_budget_s"])
                except (TypeError, ValueError):
                    budget_s = None
        elif control_budget_s is not None:
            budget_kind = "control_budget"
            budget_s = float(control_budget_s)
    return is_timeout, stop_phase, stop_reason, budget_s, budget_kind


def _validate_runtime_control_result(
    profile: ProfileConfig,
    result: Dict[str, Any],
    *,
    control_budget_s: Optional[float] = None,
    point_budget_s: Optional[float] = None,
) -> None:
    """Fail closed when the clean control does not meet its profile contract."""
    expect = getattr(profile, "expect", None)
    expected_outcome = str(
        getattr(expect, "control_outcome", "success") or "success"
    ).strip().lower()
    observed_outcome, observed_slot = _effective_boot_result(result)
    observed_outcome = str(observed_outcome or "unknown").strip().lower()
    observed_slot_name = str(observed_slot or "").strip().lower()

    for prefix in ('phase1', 'phase2'):
        stall = (result.get('signals') or {}).get(prefix + '_progress_stall')
        if isinstance(stall, dict) and stall.get('stalled') is True:
            raise CleanControlFailedError(
                'Profile budget error: fault_sweep.progress_stall_timeout_s={} stopped '
                'the clean control after {}s observed silent time; raise '
                'fault_sweep.progress_stall_timeout_s. Fault dispatch was aborted.'.format(
                    stall.get('limit_s'), stall.get('longest_silent_s')),
                control_result=result, expected_outcome=expected_outcome,
                observed_outcome=observed_outcome,
            )
    if observed_outcome != expected_outcome:
        limit_detail = ""
        observations = [("control", result.get("signals"))]
        for cycle in result.get("boot_cycles") or []:
            if isinstance(cycle, dict):
                observations.append(
                    ("cycle {}".format(cycle.get("cycle")), cycle.get("signals"))
                )
        for label, signals in observations:
            if not isinstance(signals, dict):
                continue
            for prefix in ("phase1", "phase2", "phase_followup"):
                reason = str(signals.get(prefix + "_stop_reason") or "")
                if reason:
                    limit_detail += " {} {} stop={!r}, emulated_s={}.".format(
                        label, prefix, reason, signals.get(prefix + "_emulated_s")
                    )
            for prefix in ("phase1", "phase2"):
                reason = str(signals.get(prefix + "_stop_reason") or "")
                if reason.startswith("instruction_limit"):
                    limit_detail += (
                        " fault_sweep.max_step_limit={}."
                    ).format(signals.get(prefix + "_instruction_limit"))
                    break
        (
            is_timeout,
            stop_phase,
            stop_reason,
            budget_s,
            budget_kind,
        ) = _extract_control_timeout_details(
            result,
            observed_outcome=observed_outcome,
            control_budget_s=control_budget_s,
            point_budget_s=point_budget_s,
        )
        budget_note = ""
        if is_timeout and budget_s is not None and budget_kind:
            budget_label = (
                "point budget" if budget_kind == "point_budget" else "control budget"
            )
            budget_note = " (exceeded {} {})".format(
                _format_budget_seconds(budget_s), budget_label
            )
        hard_fault_note = ""
        if observed_outcome == "hard_fault":
            hf_signal = describe_hard_fault_signal(result.get("signals"))
            if not hf_signal:
                for _lbl, _sigs in observations[1:]:
                    hf_signal = describe_hard_fault_signal(_sigs)
                    if hf_signal:
                        break
            if hf_signal:
                hard_fault_note = " Triggered by: {}.".format(hf_signal)
        raise CleanControlFailedError(
            "Clean control failed: expected outcome {!r}, observed {!r}. "
            "Fault dispatch was aborted.{}{}{}".format(
                expected_outcome,
                observed_outcome,
                budget_note,
                hard_fault_note,
                limit_detail,
            ),
            control_result=result,
            expected_outcome=expected_outcome,
            observed_outcome=observed_outcome,
            is_timeout=is_timeout,
            stop_reason=stop_reason,
            stop_phase=stop_phase,
            budget_s=budget_s,
            budget_kind=budget_kind,
        )

    # Slot and marker checks describe successful application handoff.  They do
    # not apply to profiles whose clean control intentionally expects no boot
    # or another non-success outcome.
    if expected_outcome != "success":
        return

    criteria = getattr(profile, "success_criteria", None)
    if criteria is None:
        return

    def _raise_control_error(msg: str) -> None:
        raise CleanControlFailedError(
            msg,
            control_result=result,
            expected_outcome=expected_outcome,
            observed_outcome=observed_outcome,
            is_timeout=False,
        )

    for criterion_name in ("pc_in_slot", "vtor_in_slot"):
        expected_slot = str(
            getattr(criteria, criterion_name, "") or ""
        ).strip().lower()
        if (
            expected_slot
            and expected_slot != "any"
            and observed_slot_name != expected_slot
        ):
            _raise_control_error(
                "Clean control failed: success_criteria.{} requires slot {!r}, "
                "observed {!r}. Fault dispatch was aborted.".format(
                    criterion_name,
                    expected_slot,
                    observed_slot_name or None,
                )
            )

    # State mode copies the staging slot itself and judges the result by its
    # vector table alone, so it never produces image_hash evidence.  The
    # digest contract is enforced when the bootloader executed, and also when
    # the profile object carries no evaluation_mode at all, so an unknown mode
    # fails closed rather than skipping the check.
    fault_sweep = getattr(profile, "fault_sweep", None)
    if fault_sweep is None or not hasattr(fault_sweep, "evaluation_mode"):
        hash_evidence_expected = True
    else:
        hash_evidence_expected = (
            str(getattr(fault_sweep, "evaluation_mode", None) or "state")
            .strip()
            .lower()
            == "execute"
        )
    if bool(getattr(criteria, "image_hash", False)) and hash_evidence_expected:
        expected_hash_slot = str(
            getattr(criteria, "image_hash_slot", "") or ""
        ).strip().lower()
        if (
            expected_hash_slot
            and expected_hash_slot != "any"
            and observed_slot_name != expected_hash_slot
        ):
            _raise_control_error(
                "Clean control failed: success_criteria.image_hash_slot requires slot {!r}, "
                "observed {!r}. Fault dispatch was aborted.".format(
                    expected_hash_slot,
                    observed_slot_name or None,
                )
            )

        signals = result.get("signals")
        if not isinstance(signals, dict) or signals.get("marker_ok") is not True:
            _raise_control_error(
                "Clean control failed: configured image_hash was not confirmed. "
                "Fault dispatch was aborted."
            )

        hash_match = str(signals.get("image_hash_match") or "").strip().lower()
        matched_image = str(signals.get("matched_image") or "").strip()
        hash_actual = str(signals.get("image_hash_actual") or "").strip().lower()
        has_valid_digest = len(hash_actual) == 64 and all(
            ch in "0123456789abcdef" for ch in hash_actual
        )
        if hash_match in ("unknown", "skipped") or (
            hash_match not in ("exec_image", "staging_image", "expected_image")
            and not matched_image
            and not has_valid_digest
        ):
            _raise_control_error(
                "Clean control failed: configured image_hash was not confirmed. "
                "Fault dispatch was aborted."
            )

        inferred_image = matched_image or {
            "exec_image": "exec",
            "staging_image": "staging",
        }.get(hash_match, "")
        allowed_images = [
            str(name).strip()
            for name in (getattr(criteria, "allowed_images", None) or ())
            if str(name).strip()
        ]
        expected_image = str(getattr(criteria, "expected_image", "") or "").strip()
        if allowed_images:
            if inferred_image and inferred_image not in allowed_images:
                _raise_control_error(
                    "Clean control failed: expected image in {!r}, observed {!r}. "
                    "Fault dispatch was aborted.".format(
                        allowed_images,
                        inferred_image,
                    )
                )
        elif expected_image:
            if inferred_image and inferred_image != expected_image:
                _raise_control_error(
                    "Clean control failed: expected image {!r}, observed {!r}. "
                    "Fault dispatch was aborted.".format(
                        expected_image,
                        inferred_image,
                    )
                )

    approved_running = getattr(criteria, "approved_image_running", None)
    if approved_running is not None:
        if not hash_evidence_expected:
            _raise_control_error(
                "Clean control failed: success_criteria.approved_image_running "
                "requires evaluation_mode 'execute'. Fault dispatch was aborted."
            )
        expected_approved_slot = str(
            getattr(approved_running, "slot", "") or ""
        ).strip().lower()
        if (
            expected_approved_slot
            and expected_approved_slot != "any"
            and observed_slot_name != expected_approved_slot
        ):
            _raise_control_error(
                "Clean control failed: success_criteria.approved_image_running.slot "
                "requires slot {!r}, observed {!r}. Fault dispatch was aborted.".format(
                    expected_approved_slot,
                    observed_slot_name or None,
                )
            )
        signals = result.get("signals")
        approved_sig = (
            signals.get("approved_image_running")
            if isinstance(signals, dict)
            else None
        )
        if (
            not isinstance(approved_sig, dict)
            or approved_sig.get("ok") is not True
            or approved_sig.get("failed_part") is not None
        ):
            failed_part = (
                approved_sig.get("failed_part")
                if isinstance(approved_sig, dict)
                else None
            )
            detail = (
                " (failed_part={!r})".format(failed_part)
                if failed_part is not None
                else ""
            )
            _raise_control_error(
                "Clean control failed: configured approved_image_running was not "
                "confirmed{}. Fault dispatch was aborted.".format(detail)
            )
        approved_images = [
            str(name).strip()
            for name in (getattr(approved_running, "images", None) or ())
            if str(name).strip()
        ]
        matched_image = str(
            approved_sig.get("matched_image")
            or (signals.get("matched_image") if isinstance(signals, dict) else "")
            or ""
        ).strip()
        if not matched_image or (
            approved_images and matched_image not in approved_images
        ):
            _raise_control_error(
                "Clean control failed: expected approved image in {!r}, observed {!r}. "
                "Fault dispatch was aborted.".format(
                    approved_images,
                    matched_image or None,
                )
            )

    marker_address = getattr(criteria, "marker_address", None)
    if marker_address in (None, 0):
        return

    marker_value = getattr(criteria, "marker_value", None)
    try:
        expected_marker = int(str(marker_value), 0)
    except (TypeError, ValueError):
        expected_marker = 0
    if expected_marker == 0:
        _raise_control_error(
            "Clean control failed: a configured success marker must use a "
            "non-zero sentinel. Fault dispatch was aborted."
        )

    signals = result.get("signals")
    if not isinstance(signals, dict) or signals.get("marker_ok") is not True:
        _raise_control_error(
            "Clean control failed: configured success marker was not confirmed. "
            "Fault dispatch was aborted."
        )

    marker_actual_raw = signals.get("marker_actual")
    try:
        marker_actual = int(str(marker_actual_raw), 0)
    except (TypeError, ValueError):
        marker_actual = None
    if marker_actual != expected_marker:
        _raise_control_error(
            "Clean control failed: expected marker {}, observed {}. "
            "Fault dispatch was aborted.".format(
                _fmt_u32(expected_marker),
                marker_actual_raw,
            )
        )


def _fmt_u32(value: int) -> str:
    return "0x{0:08X}".format(int(value) & 0xFFFFFFFF)


def _load_mcuboot_state_evaluator(repo_root: Path) -> Any:
    module_path = repo_root / "targets" / "mcuboot" / "state_evaluator.py"
    spec = importlib.util.spec_from_file_location(
        "__tardigrade_mcuboot_state_evaluator__",
        module_path,
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to load MCUboot state evaluator from {}".format(module_path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _looks_like_mcuboot_profile(profile: ProfileConfig) -> bool:
    state_probe = getattr(profile, "state_probe", None)
    script = str(getattr(state_probe, "script", "") or "")
    if script.replace("\\", "/").endswith("targets/mcuboot/probe.py"):
        return True
    name = str(getattr(profile, "name", "") or "").lower()
    return "mcuboot" in name


def _build_mcuboot_state_slot_config(
    profile: ProfileConfig,
    repo_root: Path,
) -> Dict[str, Any]:
    slots = profile.memory.slots
    flash_base = flash_base_for_profile(profile)
    flash_ends = [
        int(slot.base) + int(slot.size)
        for slot in slots.values()
    ]
    flash_ends.extend(
        int(region.base) + int(region.size)
        for region in getattr(profile.memory, "erase_regions", ()) or ()
    )
    flash_ends.extend(
        int(region.base) + int(region.size)
        for region in getattr(profile.memory, "postmortem_partitions", ()) or ()
    )
    flash_end = max(flash_ends)
    if profile.pre_boot_state:
        flash_base = min(
            flash_base,
            min(int(write.address) for write in profile.pre_boot_state),
        )
        flash_end = max(
            flash_end,
            max(int(write.address) + 4 for write in profile.pre_boot_state),
        )
    criteria_runtime = profile._success_criteria_runtime_dict(  # type: ignore[attr-defined]
        repo_root,
        profile.success_criteria,
        profile.images,
    )
    erase_regions = [
        {
            "base": int(region.base),
            "size": int(region.size),
            "sector_size": int(region.sector_size),
        }
        for region in getattr(profile.memory, "erase_regions", ()) or ()
        if getattr(region, "sector_size", None) is not None
    ]
    declared_sector_size: Optional[int] = (
        int(profile.memory.page_size)
        if getattr(profile.memory, "page_size_explicit", False)
        else None
    )
    if not erase_regions and declared_sector_size is None:
        plat_fn = getattr(profile, "_platform_erase_geometry", None)
        if callable(plat_fn):
            plat_regions, plat_page_size = plat_fn(repo_root)
            erase_regions = list(plat_regions or [])
            declared_sector_size = plat_page_size
    return {
        "flash_base": int(flash_base),
        "flash_end": int(flash_end),
        "slots": {
            name: {"base": int(slot.base), "size": int(slot.size)}
            for name, slot in slots.items()
        },
        "sram_start": int(profile.memory.sram_start),
        "sram_end": int(profile.memory.sram_end),
        "vector_table_offset": int(profile.success_criteria.vector_table_offset),
        "trailer_align": 8,
        "trailer_window": int(getattr(profile.memory, "page_size", 4096) or 4096),
        "page_size": int(getattr(profile.memory, "page_size", 4096) or 4096),
        "erase_regions": erase_regions,
        "declared_sector_size": declared_sector_size,
        "pad_byte": (
            profile.image_pad_byte(repo_root)
            if callable(getattr(profile, "image_pad_byte", None))
            else (
                0x00
                if str(getattr(profile, "flash_backend", "") or "").strip().lower() == "mram"
                else 0xFF
            )
        ),
        "marker_address": profile.success_criteria.marker_address,
        "marker_value": profile.success_criteria.marker_value,
        "image_hash": bool(profile.success_criteria.image_hash),
        "image_hash_slot": profile.success_criteria.image_hash_slot or "",
        "image_hash_extents": dict(criteria_runtime.get("image_hash_extents") or {}),
        "image_exec_sha256": str(criteria_runtime.get("image_exec_sha256", "") or ""),
        "image_staging_sha256": str(criteria_runtime.get("image_staging_sha256", "") or ""),
        "expected_exec_sha256": str(criteria_runtime.get("expected_exec_sha256", "") or ""),
        "expected_image": str(criteria_runtime.get("expected_image", "") or ""),
        "allowed_image_hashes": list(
            criteria_runtime.get("allowed_image_hashes", []) or []
        ),
    }


def _build_mcuboot_initial_flash(
    profile: ProfileConfig,
    repo_root: Path,
    slot_config: Dict[str, Any],
) -> bytearray:
    flash_base = int(slot_config["flash_base"])
    flash_end = int(slot_config["flash_end"])
    fill = int(slot_config.get("pad_byte", 0xFF)) & 0xFF
    flash = bytearray([fill] * max(0, flash_end - flash_base))

    for slot_name, image_path in profile.images.items():
        if slot_name not in slot_config["slots"]:
            continue
        resolved = Path(profile.resolve_path(repo_root, image_path))
        if not resolved.exists():
            continue
        slot_info = slot_config["slots"][slot_name]
        slot_offset = int(slot_info["base"]) - flash_base
        slot_size = int(slot_info["size"])
        raw = resolved.read_bytes()
        payload = raw[:slot_size]
        flash[slot_offset:slot_offset + len(payload)] = payload

    for write in profile.pre_boot_state:
        offset = int(write.address) - flash_base
        if offset < 0 or offset + 4 > len(flash):
            continue
        flash[offset:offset + 4] = int(write.u32).to_bytes(4, "little")

    return flash


class _MCUbootTraceCursor:
    def __init__(
        self,
        base_flash: bytearray,
        *,
        flash_base: int,
        write_entries: List[Dict[str, int]],
        erase_entries: List[Dict[str, Any]],
        page_size: int,
        erase_fill: int = 0xFF,
    ) -> None:
        self.flash = bytearray(base_flash)
        self.flash_base = int(flash_base)
        self.write_entries = sorted(
            (
                {
                    "write_index": int(entry["write_index"]),
                    "kind": entry.get("kind", "write"),
                    "width": int(entry.get("width", 4)),
                    "erases_at": int(entry.get("erases_at", 0)),
                    "flash_offset": int(entry["flash_offset"]),
                    "value": int(entry["value"]),
                }
                for entry in write_entries
            ),
            key=lambda entry: entry["write_index"],
        )
        self.erase_entries = sorted(
            (
                {
                    "flash_offset": int(entry["flash_offset"]),
                    "writes_at_this_point": (
                        None
                        if entry.get("writes_at_this_point") is None
                        else int(entry["writes_at_this_point"])
                    ),
                }
                for entry in erase_entries
            ),
            key=lambda entry: (
                entry["writes_at_this_point"] is None,
                entry["writes_at_this_point"]
                if entry["writes_at_this_point"] is not None
                else 0,
            ),
        )
        self.page_size = max(1, int(page_size))
        self.erase_fill = int(erase_fill) & 0xFF
        self._write_pos = 0
        self._erase_pos = 0
        self._committed_writes = 0
        self._last_fault_at = -1

    def _apply_write(self, entry: Dict[str, int]) -> None:
        off = int(entry["flash_offset"])
        width = int(entry.get("width", 4))
        self.flash[off:off + width] = int(entry["value"]).to_bytes(width, "little")
        self._committed_writes += int(entry.get("kind") != "store")

    def _apply_erase(self, entry: Dict[str, Any]) -> None:
        off = int(entry["flash_offset"])
        end = min(len(self.flash), off + self.page_size)
        if off < 0 or off >= len(self.flash):
            return
        self.flash[off:end] = bytes([self.erase_fill]) * (end - off)

    def advance_to_fault_point(self, fault_at: int) -> int:
        if int(fault_at) < self._last_fault_at:
            raise RuntimeError("trace cursor fault points must be monotonic")

        while self._write_pos < len(self.write_entries):
            entry = self.write_entries[self._write_pos]
            write_index = int(entry["write_index"])
            if write_index > int(fault_at):
                break
            if entry.get('kind') == 'store':
                while self._erase_pos < entry['erases_at']:
                    self._apply_erase(self.erase_entries[self._erase_pos])
                    self._erase_pos += 1
                self._apply_write(entry)
                self._write_pos += 1
                continue
            while self._erase_pos < len(self.erase_entries):
                erase_entry = self.erase_entries[self._erase_pos]
                writes_at = erase_entry["writes_at_this_point"]
                if writes_at is None or int(writes_at) >= write_index:
                    break
                self._apply_erase(erase_entry)
                self._erase_pos += 1
            self._apply_write(entry)
            self._write_pos += 1

        while self._erase_pos < len(self.erase_entries):
            erase_entry = self.erase_entries[self._erase_pos]
            writes_at = erase_entry["writes_at_this_point"]
            if writes_at is None or int(writes_at) > int(fault_at):
                break
            self._apply_erase(erase_entry)
            self._erase_pos += 1

        self._last_fault_at = int(fault_at)
        return int(self._committed_writes)

    def target_fault_address(self, fault_at: int) -> Optional[int]:
        target_write_index = int(fault_at) + 1
        entry_idx = self._write_pos
        while entry_idx < len(self.write_entries):
            entry = self.write_entries[entry_idx]
            if entry.get("kind") != "store" and int(entry["write_index"]) == target_write_index:
                return self.flash_base + int(entry["flash_offset"])
            if int(entry["write_index"]) > target_write_index:
                break
            entry_idx += 1
        for entry in self.write_entries:
            if entry.get("kind") != "store" and int(entry["write_index"]) == target_write_index:
                return self.flash_base + int(entry["flash_offset"])
        return None


def _is_trace_replay_execute_batch(
    *,
    trace_file: Optional[str],
    trace_file_bin: Optional[str],
    fault_types_list: Optional[List[str]],
    program_trace_file: Optional[str] = None,
    erase_trace_file: Optional[str] = None,
    erase_trace_file_bin: Optional[str] = None,
    calibration_total_writes: Optional[int] = None,
) -> bool:
    # Writeback power-loss points use Python trace reconstruction followed by
    # recovery/follow-up boots.  They remain trace-replay batches, but their
    # expensive runtime is handled explicitly by the planner below.
    if not (trace_file or trace_file_bin or program_trace_file):
        # An erase trace on its own rebuilds an erase cut only when no write
        # completed before it.  Unless calibration counted zero writes, those
        # cuts run live, and so does every program cut.
        if not (erase_trace_file or erase_trace_file_bin):
            return False
        if calibration_total_writes is None or int(calibration_total_writes) != 0:
            return False
    if not fault_types_list:
        return True
    return all(_base_fault_type_code(ft) in TRACE_REPLAY_WIRE_CODES for ft in fault_types_list)


def _auto_execute_batch_points(
    *,
    profile: ProfileConfig,
    evaluation_mode: str,
    fault_points: List[int],
    fault_types_list: Optional[List[str]],
    max_batch_points: int,
    trace_file: Optional[str],
    trace_file_bin: Optional[str],
    program_trace_file: Optional[str] = None,
    erase_trace_file: Optional[str] = None,
    erase_trace_file_bin: Optional[str] = None,
    calibration_elapsed_s: Optional[float] = None,
    calibration_total_writes: Optional[int] = None,
    calibration_total_erases: Optional[int] = None,
) -> int:
    if max_batch_points > 0 or not fault_points:
        return max_batch_points

    eval_mode = str(evaluation_mode)
    if eval_mode not in {"execute", "state"}:
        return max_batch_points

    if eval_mode == "execute" and fault_types_list and all(
        _base_fault_type_code(ft) == "i" for ft in fault_types_list
    ):
        _progress(
            "Execute mode instruction-skip: forcing 1 pt/batch to avoid batch fallback churn "
            "({} requested runtime plan entries).".format(len(fault_points))
        )
        return 1

    has_full_execute_only_points = bool(
        fault_types_list
        and any(
            _base_fault_type_code(ft) not in TRACE_REPLAY_WIRE_CODES
            for ft in fault_types_list
        )
    )
    writeback_durability = str(
        getattr(getattr(profile, "fault_sweep", None), "durability_model", "direct")
    ).strip().lower() == "writeback"
    update_sequence_overhead_s = (
        12.0 if getattr(profile, "has_update_sequence", False) else 0.0
    )

    if eval_mode == "execute" and writeback_durability:
        _progress(
            "Writeback recovery replay: forcing 1 pt/batch until measured timing "
            "can be used safely ({} requested runtime plan entries).".format(
                len(fault_points)
            )
        )
        return 1

    if eval_mode == "execute" and _is_trace_replay_execute_batch(
        trace_file=trace_file,
        trace_file_bin=trace_file_bin,
        program_trace_file=program_trace_file,
        erase_trace_file=erase_trace_file,
        erase_trace_file_bin=erase_trace_file_bin,
        fault_types_list=fault_types_list,
        calibration_total_writes=calibration_total_writes,
    ) and not has_full_execute_only_points:
        platform = str(getattr(profile, "platform", "") or "").lower()
        is_stm32f4 = "stm32f4" in platform
        batch_budget_s = 180.0
        point_budget_s = max(30.0, batch_budget_s - update_sequence_overhead_s)
        point_cost_s = 1.25 if is_stm32f4 else 0.9
        raw_duration = str(
            getattr(getattr(profile, "fault_sweep", None), "run_duration", "") or ""
        ).strip()
        try:
            run_duration_s = float(raw_duration) if raw_duration else 0.0
        except ValueError:
            run_duration_s = 0.0
        if run_duration_s > 5.0:
            point_cost_s = max(point_cost_s, 2.75 + run_duration_s * 0.1375)
        max_per_batch = 192 if is_stm32f4 else 128
        computed = max(8, int(point_budget_s // point_cost_s))
        chosen = max(1, min(max_per_batch, computed, len(fault_points)))
        est_batches = (len(fault_points) + chosen - 1) // chosen
        total_est_s = (len(fault_points) * point_cost_s) + (est_batches * update_sequence_overhead_s)
        _progress(
            "Execute mode with trace replay: ~{} batches, {} pts/batch "
            "({}s budget, up to {} ceiling, {} requested runtime plan entries).".format(
                est_batches,
                chosen,
                int(batch_budget_s),
                format_duration_estimate(total_est_s),
                len(fault_points),
            )
        )
        if est_batches <= 1:
            _warn_if_long_sweep_estimate(total_est_s)
        return chosen

    # Full sweeps without trace replay are memory-heavy in long single Renode
    # sessions. Late fault points (high fp value) are much more expensive than
    # early ones because Phase 1 must emulate up to fp writes. Use a
    # time-budget approach calibrated from measured calibration speed when
    # available so each Renode session completes within ~180s.
    if has_full_execute_only_points or (
        not trace_file and not trace_file_bin and not program_trace_file
    ):
        batch_time_budget_s = 180.0
        base_cost_s = 2.0
        default_per_write_cost_s = 0.012
        cal_ops = max(0, int(calibration_total_writes or 0)) + max(
            0, int(calibration_total_erases or 0)
        )
        if (
            calibration_elapsed_s is not None
            and float(calibration_elapsed_s) > 0.0
            and cal_ops > 0
        ):
            measured_per_op_s = float(calibration_elapsed_s) / float(cal_ops)
            # Apply a 1.5x safety factor and 0.1ms/op floor over raw measured speed.
            per_write_cost_s = max(0.0001, measured_per_op_s * 1.5)
        else:
            per_write_cost_s = default_per_write_cost_s
        max_per_batch = 64
        point_budget_s = max(30.0, batch_time_budget_s - update_sequence_overhead_s)
        sequential_faults = {"w", "b", "e", "a", "s", "g", "x", "d", "l", "r", "k"}

        def point_cost(idx: int, fp: int) -> float:
            ft = (
                fault_types_list[idx]
                if fault_types_list and idx < len(fault_types_list)
                else None
            )
            if ft is None or _base_fault_type_code(ft) in sequential_faults:
                return base_cost_s + abs(fp) * per_write_cost_s
            return 5.0

        point_costs = [
            point_cost(idx, fp) for idx, fp in enumerate(fault_points)
        ]
        # Size batches from actual per-cut costs: find the largest batch size k
        # such that even the k most expensive points in the plan fit within
        # point_budget_s, guaranteeing every chunk stays inside the budget while
        # avoiding unnecessary 1 pt/batch collapse when only a few cuts are late.
        sorted_desc = sorted(point_costs, reverse=True)
        chosen = 0
        running_cost = 0.0
        max_k = min(max_per_batch, len(sorted_desc))
        for cost in sorted_desc[:max_k]:
            if running_cost + cost > point_budget_s:
                break
            running_cost += cost
            chosen += 1
        chosen = max(1, chosen)
        est_batches = (len(fault_points) + chosen - 1) // chosen
        total_est_s = (
            sum(point_costs)
            + est_batches * update_sequence_overhead_s
        )
        mode_label = (
            "Execute mode without trace replay"
            if eval_mode == "execute"
            else "State mode without trace replay"
        )
        print(
            "{}: ~{} batches, safe {} pts/batch "
            "({}s budget, up to {} ceiling, {} requested runtime plan entries, "
            "max fp={}).".format(
                mode_label,
                est_batches,
                chosen,
                int(batch_time_budget_s),
                format_duration_estimate(total_est_s),
                len(fault_points),
                max(fault_points) if fault_points else 0,
            ),
            file=sys.stderr,
        )
        if est_batches <= 1:
            _warn_if_long_sweep_estimate(total_est_s)
        return chosen

    return max_batch_points


def format_duration_estimate(seconds: float) -> str:
    """Format an estimated sweep runtime in human-readable s / m / h / d units."""
    total = max(0.0, float(seconds))
    if total < 60.0:
        return "{:.0f}s".format(total)
    if total < 3600.0:
        mins, secs = divmod(int(round(total)), 60)
        return "{}m {}s".format(mins, secs) if secs else "{}m".format(mins)
    if total < 86400.0:
        total_mins = int(round(total / 60.0))
        hours, mins = divmod(total_mins, 60)
        return "{}h {}m".format(hours, mins) if mins else "{}h".format(hours)
    days = total / 86400.0
    hours = int(round(total / 3600.0))
    return "{:.1f}d ({}h)".format(days, hours)


def _warn_if_long_sweep_estimate(total_est_s: float) -> None:
    if float(total_est_s) > 3600.0:
        print(
            "WARNING: Estimated sweep runtime ({}) exceeds 1 hour; consider "
            "--workers N, --fault-start/--fault-end, --quick, or a heuristic "
            "profile.".format(format_duration_estimate(total_est_s)),
            file=sys.stderr,
        )


def _auto_execute_batch_points_by_type(
    *,
    profile: ProfileConfig,
    evaluation_mode: str,
    fault_points: List[int],
    fault_types_list: Optional[List[str]],
    max_batch_points: int,
    trace_file: Optional[str],
    trace_file_bin: Optional[str],
    program_trace_file: Optional[str] = None,
    erase_trace_file: Optional[str] = None,
    erase_trace_file_bin: Optional[str] = None,
    calibration_elapsed_s: Optional[float] = None,
    calibration_total_writes: Optional[int] = None,
    calibration_total_erases: Optional[int] = None,
) -> Optional[Dict[str, int]]:
    if max_batch_points > 0 or not fault_points or not fault_types_list:
        return None
    runs = _group_fault_plan_by_type(fault_points, fault_types_list)
    if len(runs) <= 1:
        return None
    by_type: Dict[str, int] = {}
    for base_ft, run_points, run_types in runs:
        chosen = _auto_execute_batch_points(
            profile=profile,
            evaluation_mode=evaluation_mode,
            fault_points=run_points,
            fault_types_list=run_types,
            max_batch_points=0,
            trace_file=trace_file,
            trace_file_bin=trace_file_bin,
            program_trace_file=program_trace_file,
            erase_trace_file=erase_trace_file,
            erase_trace_file_bin=erase_trace_file_bin,
            calibration_elapsed_s=calibration_elapsed_s,
            calibration_total_writes=calibration_total_writes,
            calibration_total_erases=calibration_total_erases,
        )
        if base_ft in by_type:
            by_type[base_ft] = min(by_type[base_ft], chosen)
        else:
            by_type[base_ft] = chosen
    return by_type


def _select_mcuboot_state_evaluator_points(
    *,
    repo_root: Path,
    profile: ProfileConfig,
    evaluation_mode: str,
    fault_points: List[int],
    fault_types_list: Optional[List[str]],
    trace_file: Optional[str],
) -> Optional[Dict[str, Any]]:
    if str(evaluation_mode) != "execute":
        return None
    if not _looks_like_mcuboot_profile(profile):
        return None
    # Shared/aliased backing stores need inverse address translation before a
    # byte-level state reconstruction can be sound.  Keep those points on the
    # real execute path until the evaluator supports that mapping explicitly.
    if getattr(profile.memory, "trace_address_map", None):
        return None
    if not trace_file or not os.path.exists(trace_file):
        return None
    if getattr(profile, "has_update_sequence", False):
        return None
    if (
        getattr(
            getattr(profile, "success_criteria", None),
            "approved_image_running",
            None,
        )
        is not None
    ):
        return None
    if "exec" not in profile.memory.slots or "staging" not in profile.memory.slots:
        return None

    evaluator = _load_mcuboot_state_evaluator(repo_root)
    slot_config = _build_mcuboot_state_slot_config(profile, repo_root)
    write_entries = load_clean_write_trace(trace_file)
    if not write_entries:
        return None

    target_addr_by_fault_at: Dict[int, int] = {}
    for entry in write_entries:
        if entry.get("kind") == "store":
            return None
        target_addr_by_fault_at[int(entry["write_index"]) - 1] = (
            int(slot_config["flash_base"]) + int(entry["flash_offset"])
        )

    evaluate_points: List[int] = []
    evaluate_types: List[str] = []
    execute_points: List[int] = []
    execute_types: List[str] = []

    for idx, fault_at in enumerate(fault_points):
        fault_type = fault_types_list[idx] if fault_types_list and idx < len(fault_types_list) else "w"
        original_fault_type = str(fault_type or "w")
        fault_address = target_addr_by_fault_at.get(int(fault_at))
        if original_fault_type == "w" and fault_address is not None and not evaluator.should_use_execute_mode(
            fault_address,
            slot_config,
        ):
            evaluate_points.append(int(fault_at))
            evaluate_types.append(original_fault_type)
            continue
        execute_points.append(int(fault_at))
        execute_types.append(str(fault_type))

    if not evaluate_points:
        return None

    return {
        "module": evaluator,
        "slot_config": slot_config,
        "evaluate_points": evaluate_points,
        "evaluate_types": evaluate_types,
        "execute_points": execute_points,
        "execute_types": execute_types,
        "write_entries": write_entries,
    }


def _run_mcuboot_state_evaluator_points(
    *,
    repo_root: Path,
    profile: ProfileConfig,
    trace_file: str,
    erase_trace_file: Optional[str],
    selection: Dict[str, Any],
) -> List[Dict[str, Any]]:
    base_flash = _build_mcuboot_initial_flash(profile, repo_root, selection["slot_config"])
    cursor = _MCUbootTraceCursor(
        base_flash,
        flash_base=int(selection["slot_config"]["flash_base"]),
        write_entries=selection["write_entries"],
        erase_entries=load_clean_erase_trace(erase_trace_file),
        page_size=int(selection["slot_config"].get("page_size", 4096)),
        erase_fill=int(selection["slot_config"].get("pad_byte", 0xFF)),
    )
    evaluator = selection["module"]
    results: List[Dict[str, Any]] = []
    evaluate_types = selection.get("evaluate_types", [])
    evaluate_pairs = sorted(
        (
            int(point),
            str(
                evaluate_types[idx]
                if idx < len(evaluate_types) and evaluate_types[idx]
                else "w"
            ),
        )
        for idx, point in enumerate(selection["evaluate_points"])
    )
    for fault_at, fault_type in evaluate_pairs:
        committed_writes = cursor.advance_to_fault_point(fault_at)
        prediction = evaluator.predict_boot_outcome(cursor.flash, selection["slot_config"])
        signals = dict(prediction.get("signals", {}) or {})
        signals["state_evaluator_used"] = True
        op_kind = operation_kind_for_fault_type(fault_type) or "program"
        signals["operation_kind"] = op_kind
        result: Dict[str, Any] = {
            "fault_at": int(fault_at),
            "fault_requested": int(fault_at),
            "fault_type": fault_type,
            "operation_kind": op_kind,
            "fault_injected": True,
            "fault_address": _fmt_u32(cursor.target_fault_address(fault_at) or 0),
            "boot_outcome": prediction.get("boot_outcome", "unknown"),
            "boot_slot": prediction.get("boot_slot"),
            "actual_writes": int(committed_writes),
            "signals": signals,
        }
        results.append(result)
    return results


def _inherit_environment(environment: Dict[str, str]) -> None:
    """Pool initializer: run each worker with the caller's current environment.

    With the forkserver start method (the Linux default from Python 3.14),
    workers are forked from a server started by an earlier pool; updating
    ``os.environ`` ensures workers inherit changes such as cgroup paths,
    process-group registries, or budget settings added after server startup.
    """
    os.environ.clear()
    os.environ.update(environment)


def _run_batch_worker(
    repo_root_str: str,
    renode_test: str,
    robot_suite: str,
    profile_path: str,
    fault_points: List[int],
    robot_vars: List[str],
    work_dir_str: str,
    renode_remote_server_dir: str,
    worker_id: int,
    trace_file: Optional[str] = None,
    program_trace_file: Optional[str] = None,
    erase_trace_file: Optional[str] = None,
    trace_file_bin: Optional[str] = None,
    erase_trace_file_bin: Optional[str] = None,
    fault_types_list: Optional[List[str]] = None,
    max_batch_points: int = 0,
    max_batch_points_by_type: Optional[Dict[str, int]] = None,
    keep_run_artifacts: bool = False,
    profile_component_name: Optional[str] = None,
    profile_initial_state_name: Optional[str] = None,
    profile_strict: bool = False,
    profile_strict_root: Optional[str] = None,
    deadline_monotonic: Optional[float] = None,
    deadline_reserve_s: float = 0.0,
    min_retry_budget_s: float = 0.0,
) -> List[Dict[str, Any]]:
    """Worker function for parallel batch execution.

    Runs in a subprocess via ProcessPoolExecutor.  Reloads the profile
    from disk so everything is picklable.
    """
    repo_root = Path(repo_root_str)
    work_dir = Path(work_dir_str)
    worker_dir = work_dir / "worker_{}".format(worker_id)
    worker_dir.mkdir(parents=True, exist_ok=True)
    # Share a single .NET bundle dir across all workers to avoid 160MB× N duplication.
    shared_bundle = work_dir / ".dotnet_bundle"
    shared_bundle.mkdir(parents=True, exist_ok=True)
    _progress(
        "worker {} starting: {} requested runtime plan entries.".format(
            worker_id, len(fault_points)
        )
    )

    # Re-create the renode config for this worker's directory.
    renode_config = worker_dir / "renode.config"
    renode_config.write_text(
        "[general]\n"
        "terminal = Termsharp\n"
        "compiler-cache-enabled = False\n"
        "serialization-mode = Generated\n"
        "use-synchronous-logging = False\n"
        "always-log-machine-name = False\n"
        "collapse-repeated-log-entries = True\n"
        "log-history-limit = 1000\n"
        "store-table-bits = 41\n"
        "[monitor]\n"
        "consume-exceptions-from-command = True\n"
        "break-script-on-exception = True\n"
        "number-format = Hexadecimal\n"
        "[plugins]\n"
        "enabled-plugins = \n"
        "[translation]\n"
        "min-tb-size = 33554432\n"
        "max-tb-size = 536870912\n",
        encoding="utf-8",
    )

    load_kwargs: Dict[str, Any] = {
        "strict": profile_strict,
        "strict_root": profile_strict_root,
        "repo_root": repo_root,
    }
    with format_profile_warnings_as_lines(suppress=True):
        profile = load_profile(profile_path, **load_kwargs)
    if profile_initial_state_name:
        state_matches = [
            state
            for state in profile.initial_states
            if state.name == profile_initial_state_name
        ]
        if len(state_matches) != 1:
            raise RuntimeError(
                "parallel worker could not resolve initial state {!r} from {}".format(
                    profile_initial_state_name, profile_path
                )
            )
        profile = profile.resolve_initial_state(state_matches[0])
    if profile_component_name:
        matches = [
            component
            for component in profile.multi_component.components
            if component.name == profile_component_name
        ] if profile.multi_component is not None else []
        if len(matches) != 1:
            raise RuntimeError(
                "parallel worker could not resolve component {!r} from {}".format(
                    profile_component_name, profile_path
                )
            )
        profile = matches[0].to_profile_config(profile)

    chunk_kwargs: Dict[str, Any] = {}
    if max_batch_points_by_type is not None:
        chunk_kwargs["max_batch_points_by_type"] = max_batch_points_by_type
    if deadline_monotonic is not None:
        chunk_kwargs["deadline_monotonic"] = deadline_monotonic
        chunk_kwargs["deadline_reserve_s"] = deadline_reserve_s
        chunk_kwargs["min_retry_budget_s"] = min_retry_budget_s

    worker_memory = RunMemoryTracker(default_worker_id=str(worker_id))
    with worker_memory.track():
        try:
            results = _run_batches_chunked(
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                profile=profile,
                fault_points=fault_points,
                robot_vars=robot_vars,
                work_dir=worker_dir,
                renode_remote_server_dir=renode_remote_server_dir,
                trace_file=trace_file,
                program_trace_file=program_trace_file,
                erase_trace_file=erase_trace_file,
                trace_file_bin=trace_file_bin,
                erase_trace_file_bin=erase_trace_file_bin,
                fault_types_list=fault_types_list,
                max_batch_points=max_batch_points,
                keep_run_artifacts=keep_run_artifacts,
                progress_label="worker {}".format(worker_id),
                shared_bundle_dir=shared_bundle,
                **chunk_kwargs,
            )
        finally:
            try:
                write_worker_memory_peak(
                    worker_dir,
                    worker_id,
                    worker_memory.run_peak_rss_bytes,
                )
            except OSError:
                pass
    _progress("worker {} complete: {} results.".format(worker_id, len(results)))
    return results


def _run_partial_staging_worker(
    repo_root_str: str,
    renode_test: str,
    robot_suite: str,
    profile_path: str,
    original_image: bytes,
    image_size: int,
    trunc_points_dicts: List[Dict[str, Any]],
    base_robot_vars: List[str],
    staging_slot_name: str,
    exec_slot_name: str,
    fill_pattern: int,
    work_dir_str: str,
    renode_remote_server_dir: str,
    worker_id: int,
    keep_run_artifacts: bool = False,
    profile_initial_state_name: Optional[str] = None,
    profile_strict: bool = False,
    profile_strict_root: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Worker function for parallel partial staging execution.

    Runs in a subprocess via ProcessPoolExecutor.  Reloads the profile
    from disk so everything is picklable.  Each worker gets its own
    work_dir and temp files to avoid collisions.
    """
    repo_root = Path(repo_root_str)
    work_dir = Path(work_dir_str)
    worker_dir = work_dir / "partial_staging" / "worker_{}".format(worker_id)
    worker_dir.mkdir(parents=True, exist_ok=True)

    # Re-create the renode config for this worker's directory.
    renode_config = worker_dir / "renode.config"
    renode_config.write_text(
        "[general]\n"
        "terminal = Termsharp\n"
        "compiler-cache-enabled = False\n"
        "serialization-mode = Generated\n"
        "use-synchronous-logging = False\n"
        "always-log-machine-name = False\n"
        "collapse-repeated-log-entries = True\n"
        "log-history-limit = 1000\n"
        "store-table-bits = 41\n"
        "[monitor]\n"
        "consume-exceptions-from-command = True\n"
        "break-script-on-exception = True\n"
        "number-format = Hexadecimal\n"
        "[plugins]\n"
        "enabled-plugins = \n"
        "[translation]\n"
        "min-tb-size = 33554432\n"
        "max-tb-size = 536870912\n",
        encoding="utf-8",
    )

    load_kwargs: Dict[str, Any] = {
        "strict": profile_strict,
        "strict_root": profile_strict_root,
        "repo_root": repo_root,
    }
    with format_profile_warnings_as_lines(suppress=True):
        profile = load_profile(profile_path, **load_kwargs)
    if profile_initial_state_name:
        state_matches = [
            state
            for state in profile.initial_states
            if state.name == profile_initial_state_name
        ]
        if len(state_matches) != 1:
            raise RuntimeError(
                "partial-staging worker could not resolve initial state {!r}".format(
                    profile_initial_state_name
                )
            )
        profile = profile.resolve_initial_state(state_matches[0])
    staging_key = "IMAGE_{}_PATH".format(staging_slot_name.upper())
    staging_var = "IMAGE_{}".format(staging_slot_name.upper())

    results: List[Dict[str, Any]] = []
    temp_files: List[str] = []

    for tp_dict in trunc_points_dicts:
        tp = TruncationPoint(
            offset=tp_dict["offset"],
            label=tp_dict["label"],
            description=tp_dict["description"],
        )
        # Write temp image with worker_id in the label to avoid collisions.
        temp_path = write_partial_image_to_temp(
            original_image,
            tp.offset,
            fill=fill_pattern,
            label="w{}_{}".format(worker_id, tp.label),
        )
        temp_files.append(temp_path)

        # Build robot vars with the truncated staging image.
        ps_robot_vars = [
            rv
            for rv in base_robot_vars
            if not rv.startswith(staging_key + ":")
            and not rv.startswith(staging_var + ":")
            and not rv.startswith("HASH_BYPASS_SYMBOLS:")
        ]
        ps_robot_vars.append("{}:{}".format(staging_var, temp_path))
        ps_robot_vars.append("{}:{}".format(staging_key, temp_path))

        try:
            data = run_single_point(
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                profile=profile,
                fault_at=-1,
                robot_vars=ps_robot_vars,
                work_dir=worker_dir,
                renode_remote_server_dir=renode_remote_server_dir,
                is_control=True,
                keep_run_artifacts=keep_run_artifacts,
            )
            boot_outcome = str(data.get("boot_outcome", "unknown"))
            boot_slot = data.get("boot_slot")
        except Exception as exc:
            _progress(
                "PS worker {} point {} (offset=0x{:X}) failed: {}".format(
                    worker_id, tp.label, tp.offset, exc
                )
            )
            boot_outcome = (
                "timeout" if isinstance(exc, RenodeTimeoutError) else "infra_error"
            )
            boot_slot = None
            data = None

        classification = classify_partial_staging_outcome(
            boot_outcome=boot_outcome,
            boot_slot=boot_slot,
            truncation_offset=tp.offset,
            image_size=image_size,
            expected_exec_slot=exec_slot_name,
        )

        results.append({
            "truncation_point": tp.as_dict,
            "boot_outcome": boot_outcome,
            "boot_slot": boot_slot,
            "classification": classification,
        })
        _progress(
            "  PS w{}: {} (0x{:X}): {} -> {}".format(
                worker_id, tp.label, tp.offset, boot_outcome, classification
            )
        )

    # Clean up temp files.
    for tf in temp_files:
        try:
            os.unlink(tf)
        except OSError:
            pass

    _progress("PS worker {} complete: {} results.".format(worker_id, len(results)))
    return results


def run_partial_staging_sweep(
    repo_root: Path,
    renode_test: str,
    robot_suite: str,
    profile: ProfileConfig,
    ps_config: PartialStagingConfig,
    original_image: bytes,
    trunc_points: List[TruncationPoint],
    robot_vars: List[str],
    work_dir: Path,
    renode_remote_server_dir: str,
    num_workers: int = 1,
    keep_run_artifacts: bool = False,
    profile_initial_state_name: Optional[str] = None,
    profile_strict: bool = False,
    profile_strict_root: Optional[Path] = None,
) -> Tuple[List[PartialStagingResult], List[Dict[str, Any]]]:
    """Run the partial staging sweep, optionally in parallel.

    Returns a tuple of (typed results, serializable dicts).
    """
    image_size = len(original_image)

    # Determine exec slot name.
    exec_slot_name = "exec"
    for sn in profile.memory.slots:
        if sn in {"exec", "primary", "slot_a", "slot0"}:
            exec_slot_name = sn
            break

    if num_workers > 1 and len(trunc_points) > 1:
        # Parallel: distribute points across workers via round-robin interleave.
        n = min(num_workers, len(trunc_points))
        chunks = [trunc_points[i::n] for i in range(n)]

        _progress(
            "Parallel partial staging: {} workers, ~{} points each".format(
                len(chunks), len(chunks[0])
            )
        )

        # Serialize truncation points as dicts for pickling.
        chunks_dicts = [[tp.as_dict for tp in chunk] for chunk in chunks]

        all_result_dicts: List[Dict[str, Any]] = []
        with ProcessPoolExecutor(
            max_workers=len(chunks),
            initializer=_inherit_environment,
            initargs=(dict(os.environ),),
        ) as pool:
            futures = {}
            for wid, chunk_dicts in enumerate(chunks_dicts):
                f = pool.submit(
                    _run_partial_staging_worker,
                    repo_root_str=str(repo_root),
                    renode_test=renode_test,
                    robot_suite=robot_suite,
                    profile_path=str(profile.profile_path),
                    original_image=original_image,
                    image_size=image_size,
                    trunc_points_dicts=chunk_dicts,
                    base_robot_vars=robot_vars,
                    staging_slot_name=ps_config.staging_slot_name,
                    exec_slot_name=exec_slot_name,
                    fill_pattern=ps_config.fill_pattern,
                    work_dir_str=str(work_dir),
                    renode_remote_server_dir=renode_remote_server_dir,
                    worker_id=wid,
                    keep_run_artifacts=keep_run_artifacts,
                    profile_initial_state_name=profile_initial_state_name,
                    profile_strict=profile_strict,
                    profile_strict_root=(
                        str(profile_strict_root)
                        if profile_strict_root is not None
                        else None
                    ),
                )
                futures[f] = wid

            for f in as_completed(futures):
                wid = futures[f]
                try:
                    worker_results = f.result()
                    all_result_dicts.extend(worker_results)
                    _progress(
                        "PS worker {} finished: {} results".format(
                            wid, len(worker_results)
                        )
                    )
                except Exception as exc:
                    _progress("PS worker {} FAILED: {}".format(wid, exc))
                    raise

        # Sort by offset for deterministic output.
        all_result_dicts.sort(key=lambda r: r["truncation_point"]["offset"])

        # Reconstruct typed results from dicts.
        ps_results_typed = []
        for rd in all_result_dicts:
            tp_d = rd["truncation_point"]
            ps_results_typed.append(
                PartialStagingResult(
                    truncation_point=TruncationPoint(
                        offset=tp_d["offset"],
                        label=tp_d["label"],
                        description=tp_d["description"],
                    ),
                    boot_outcome=rd["boot_outcome"],
                    boot_slot=rd["boot_slot"],
                    classification=rd["classification"],
                )
            )

        return ps_results_typed, all_result_dicts

    # Serial path (single worker).
    staging_key = "IMAGE_{}_PATH".format(ps_config.staging_slot_name.upper())
    staging_var = "IMAGE_{}".format(ps_config.staging_slot_name.upper())

    ps_results_typed: List[PartialStagingResult] = []
    temp_files: List[str] = []

    for tp in trunc_points:
        temp_path = write_partial_image_to_temp(
            original_image,
            tp.offset,
            fill=ps_config.fill_pattern,
            label=tp.label,
        )
        temp_files.append(temp_path)

        ps_robot_vars = [
            rv
            for rv in robot_vars
            if not rv.startswith(staging_key + ":")
            and not rv.startswith(staging_var + ":")
            and not rv.startswith("HASH_BYPASS_SYMBOLS:")
        ]
        ps_robot_vars.append("{}:{}".format(staging_var, temp_path))
        ps_robot_vars.append("{}:{}".format(staging_key, temp_path))

        try:
            data = run_single_point(
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                profile=profile,
                fault_at=-1,
                robot_vars=ps_robot_vars,
                work_dir=work_dir / "partial_staging",
                renode_remote_server_dir=renode_remote_server_dir,
                is_control=True,
                keep_run_artifacts=keep_run_artifacts,
            )
            boot_outcome = str(data.get("boot_outcome", "unknown"))
            boot_slot = data.get("boot_slot")
        except Exception as exc:
            _progress(
                "Partial staging point {} (offset=0x{:X}) failed: {}".format(
                    tp.label, tp.offset, exc
                )
            )
            boot_outcome = (
                "timeout" if isinstance(exc, RenodeTimeoutError) else "infra_error"
            )
            boot_slot = None
            data = None

        classification = classify_partial_staging_outcome(
            boot_outcome=boot_outcome,
            boot_slot=boot_slot,
            truncation_offset=tp.offset,
            image_size=image_size,
            expected_exec_slot=exec_slot_name,
        )

        ps_results_typed.append(
            PartialStagingResult(
                truncation_point=tp,
                boot_outcome=boot_outcome,
                boot_slot=boot_slot,
                classification=classification,
                temp_image_path=temp_path,
                raw_result=data,
            )
        )
        _progress(
            "  {} (0x{:X}): {} -> {}".format(
                tp.label, tp.offset, boot_outcome, classification
            )
        )

    # Clean up temp files.
    for tf in temp_files:
        try:
            os.unlink(tf)
        except OSError:
            pass

    serial_dicts = [
        {
            "truncation_point": r.truncation_point.as_dict,
            "boot_outcome": r.boot_outcome,
            "boot_slot": r.boot_slot,
            "classification": r.classification,
        }
        for r in ps_results_typed
    ]

    return ps_results_typed, serial_dicts


def _run_batches_in_audit_session(
    *,
    audit_session: Any,
    repo_root: Path,
    renode_test: str,
    robot_suite: str,
    profile: ProfileConfig,
    fault_points: List[int],
    robot_vars: List[str],
    work_dir: Path,
    renode_remote_server_dir: str,
    trace_file: Optional[str] = None,
    program_trace_file: Optional[str] = None,
    erase_trace_file: Optional[str] = None,
    trace_file_bin: Optional[str] = None,
    erase_trace_file_bin: Optional[str] = None,
    fault_types_list: Optional[List[str]] = None,
    max_batch_points: int = 0,
    max_batch_points_by_type: Optional[Dict[str, int]] = None,
    keep_run_artifacts: bool = False,
    no_hash_bypass: bool = False,
    deadline_monotonic: Optional[float] = None,
    deadline_reserve_s: float = 0.0,
    min_retry_budget_s: float = 0.0,
) -> List[Dict[str, Any]]:
    """Run ordinary execute-mode fault batches in a persistent audit session.

    Splits work with the same chunk plan as ``_run_batches_chunked``.  If a
    chunk fails or times out, falls back to ``_run_batch_with_fallback`` for
    isolated bisection (and for any subsequent chunks if the session exited).
    When ``deadline_monotonic`` is set, the remaining wall-clock budget before
    ``deadline_reserve_s`` is shared across all chunks and fallback retries.
    """
    plan = _split_batch_plan(
        fault_points=fault_points,
        fault_types_list=fault_types_list,
        max_batch_points=max_batch_points,
        max_batch_points_by_type=max_batch_points_by_type,
    )
    if len(plan) > 1:
        max_chunk_points = (
            max(len(cp) for cp, _ in plan)
            if max_batch_points_by_type
            else max_batch_points
        )
        _progress(
            "Persistent audit session sub-batching {} requested runtime plan entries "
            "into {} chunks (max {} requested entries/chunk).".format(
                len(fault_points), len(plan), max_chunk_points
            )
        )

    def _remaining_plan_entries(start_idx: int) -> Tuple[List[int], Optional[List[str]]]:
        rem_pts: List[int] = []
        rem_fts: List[str] = []
        has_types = any(rt is not None for _rp, rt in plan[start_idx:])
        for rem_points, rem_types in plan[start_idx:]:
            rem_pts.extend(rem_points)
            if has_types:
                rem_fts.extend(
                    list(rem_types)
                    if rem_types is not None
                    else ["w"] * len(rem_points)
                )
        return rem_pts, (rem_fts if has_types else None)

    min_budget = max(0.0, float(min_retry_budget_s))
    fallback_deadline_kwargs: Dict[str, Any] = {}
    if deadline_monotonic is not None:
        fallback_deadline_kwargs["deadline_monotonic"] = deadline_monotonic
        fallback_deadline_kwargs["deadline_reserve_s"] = deadline_reserve_s
        fallback_deadline_kwargs["min_retry_budget_s"] = min_retry_budget_s

    shared_bundle_dir: Optional[Path] = None
    combined: List[Dict[str, Any]] = []
    failed_commands = []
    for idx, (chunk_points, chunk_types) in enumerate(plan):
        remaining_chunk_s = remaining_deadline_seconds(
            deadline_monotonic, reserve_s=deadline_reserve_s
        )
        if remaining_chunk_s is not None and remaining_chunk_s <= min_budget:
            rem_points, rem_types = _remaining_plan_entries(idx)
            _progress(
                "Shared sweep deadline reached before session chunk {}/{} "
                "({} remaining point(s), remaining={:.2f}s); recording incomplete results.".format(
                    idx + 1,
                    len(plan),
                    len(rem_points),
                    max(0.0, remaining_chunk_s),
                )
            )
            combined.extend(
                _synthetic_deadline_exceeded_results(
                    fault_points=rem_points,
                    fault_types_list=rem_types,
                    context="persistent session wall-clock deadline",
                    remaining_s=remaining_chunk_s,
                )
            )
            break
        span = (
            "{}..{}".format(chunk_points[0], chunk_points[-1])
            if chunk_points
            else "empty"
        )
        session_alive = bool(getattr(audit_session, "is_alive", True))
        if session_alive:
            chunk_start = _time_mod.monotonic()
            _progress(
                "session chunk {}/{} start: {} requested runtime plan entries "
                "(faults {}).".format(idx + 1, len(plan), len(chunk_points), span)
            )
            try:
                effective_types = (
                    list(chunk_types)
                    if chunk_types is not None
                    else ["w"] * len(chunk_points)
                )
                session_deadline_kwargs: Dict[str, Any] = {}
                if deadline_monotonic is not None:
                    session_deadline_kwargs["deadline_monotonic"] = deadline_monotonic
                    session_deadline_kwargs["deadline_reserve_s"] = deadline_reserve_s
                    session_deadline_kwargs["max_timeout_s"] = remaining_chunk_s
                chunk_results = audit_session.run_batch(
                    fault_points=chunk_points,
                    fault_types=effective_types,
                    robot_vars=robot_vars,
                    trace_file=trace_file,
                    program_trace_file=program_trace_file,
                    erase_trace_file=erase_trace_file,
                    trace_file_bin=trace_file_bin,
                    erase_trace_file_bin=erase_trace_file_bin,
                    hash_bypass=not no_hash_bypass,
                    **session_deadline_kwargs,
                )
                chunk_results = _validate_batch_results(
                    chunk_results,
                    chunk_points,
                    fault_types_list=chunk_types,
                )
                elapsed = _time_mod.monotonic() - chunk_start
                _progress(
                    "session chunk {}/{} complete in {:.1f}s ({} results).".format(
                        idx + 1, len(plan), elapsed, len(chunk_results)
                    )
                )
                combined.extend(chunk_results)
                continue
            except RenodeOomKillError as exc:
                _progress(
                    "Persistent audit session chunk {}/{} killed by OOM; "
                    "recording infrastructure errors. {}".format(
                        idx + 1, len(plan), exc
                    )
                )
                remaining_points, remaining_types = _remaining_plan_entries(idx)
                combined.extend(
                    _synthetic_failed_batch_results(
                        fault_points=remaining_points,
                        fault_types_list=remaining_types,
                        error=_relative_tool_diagnostic(str(exc)),
                        timeout=False,
                        error_kind="worker_oom_kill",
                        oom_kill_workers=exc.num_workers or 1,
                    )
                )
                break
            except Exception as exc:
                if isinstance(exc, RenodeCommandError):
                    failed_commands.append((exc, list(chunk_points), chunk_types))
                recovered_rows: List[Dict[str, Any]] = []
                raw_partial = getattr(exc, "partial_results", None)
                if (
                    isinstance(raw_partial, list)
                    and raw_partial
                    and len(raw_partial) <= len(chunk_points)
                ):
                    try:
                        recovered_rows = _validate_batch_results(
                            raw_partial,
                            chunk_points[: len(raw_partial)],
                            fault_types_list=(
                                chunk_types[: len(raw_partial)]
                                if chunk_types is not None
                                else None
                            ),
                        )
                    except Exception:
                        recovered_rows = []
                rem_chunk_points = chunk_points[len(recovered_rows) :]
                rem_chunk_types = (
                    chunk_types[len(recovered_rows) :]
                    if chunk_types is not None
                    else None
                )
                if recovered_rows:
                    _progress(
                        "Recovered {} completed checkpointed result(s) from "
                        "persistent audit session chunk {}/{}.".format(
                            len(recovered_rows), idx + 1, len(plan)
                        )
                    )
                    combined.extend(recovered_rows)
                    if not rem_chunk_points:
                        continue
                remaining_after_session_s = remaining_deadline_seconds(
                    deadline_monotonic, reserve_s=deadline_reserve_s
                )
                if (
                    remaining_after_session_s is not None
                    and remaining_after_session_s <= min_budget
                ):
                    rem_points = list(rem_chunk_points)
                    later_points, later_types = _remaining_plan_entries(idx + 1)
                    rem_points.extend(later_points)
                    has_types = rem_chunk_types is not None or later_types is not None
                    rem_types: Optional[List[str]]
                    if has_types:
                        rem_types = (
                            list(rem_chunk_types)
                            if rem_chunk_types is not None
                            else ["w"] * len(rem_chunk_points)
                        )
                        if later_points:
                            rem_types.extend(
                                list(later_types)
                                if later_types is not None
                                else ["w"] * len(later_points)
                            )
                    else:
                        rem_types = None
                    _progress(
                        "Persistent audit session chunk {}/{} failed and shared deadline "
                        "is exhausted (remaining={:.2f}s); recording {} incomplete result(s). {}".format(
                            idx + 1,
                            len(plan),
                            max(0.0, remaining_after_session_s),
                            len(rem_points),
                            exc,
                        )
                    )
                    combined.extend(
                        _synthetic_deadline_exceeded_results(
                            fault_points=rem_points,
                            fault_types_list=rem_types,
                            context="persistent session wall-clock deadline",
                            remaining_s=remaining_after_session_s,
                        )
                    )
                    break
                if (
                    len(chunk_points) == 1
                    and len(rem_chunk_points) == 1
                    and isinstance(exc, RenodeTimeoutError)
                ):
                    _progress(
                        "Persistent audit session point {} exceeded the verified "
                        "wall timeout; recording an incomplete result. {}".format(
                            rem_chunk_points[0], exc
                        )
                    )
                    combined.extend(
                        _synthetic_failed_batch_results(
                            fault_points=rem_chunk_points,
                            fault_types_list=rem_chunk_types,
                            error=_relative_tool_diagnostic(str(exc)),
                            timeout=True,
                            error_kind="wall_timeout",
                        )
                    )
                    continue
                _progress(
                    "Persistent audit session chunk {}/{} failed ({} remaining points); "
                    "falling back to isolated batch execution. {}".format(
                        idx + 1, len(plan), len(rem_chunk_points), exc
                    )
                )
                chunk_points = rem_chunk_points
                chunk_types = rem_chunk_types

        if shared_bundle_dir is None:
            shared_bundle_dir = work_dir / ".dotnet_bundle"
            shared_bundle_dir.mkdir(parents=True, exist_ok=True)
        chunk_dir = work_dir / "chunk_{:04d}".format(idx)
        chunk_dir.mkdir(parents=True, exist_ok=True)
        combined.extend(
            _run_batch_with_fallback(
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                profile=profile,
                fault_points=chunk_points,
                robot_vars=robot_vars,
                work_dir=chunk_dir,
                renode_remote_server_dir=renode_remote_server_dir,
                trace_file=trace_file,
                program_trace_file=program_trace_file,
                erase_trace_file=erase_trace_file,
                trace_file_bin=trace_file_bin,
                erase_trace_file_bin=erase_trace_file_bin,
                fault_types_list=chunk_types,
                bundle_dir=shared_bundle_dir,
                keep_run_artifacts=keep_run_artifacts,
                **fallback_deadline_kwargs,
            )
        )
    for exc, points, types in failed_commands:
        retain_command_failure(combined, exc, points, types)
    return combined


_run_persistent_session_batches = _run_batches_in_audit_session


def secondary_stage_measurer(planned_fault_plan=None, *, cache=None, session_factory=None, **sweep_kwargs):
    """Measure each distinct cut prefix once, outside campaign fault results."""
    from stage_measurements import (
        completed_stage_measurement, reusable_stage_measurement, stage_measurement_context,
    )
    cache = {} if cache is None else cache
    point_modes = {}
    for variable in sweep_kwargs["robot_vars"]:
        if variable.startswith("TORN_WORD_POINT_MODES_B64:"):
            point_modes.update(json.loads(base64.b64decode(variable.split(":", 1)[1])))
    if planned_fault_plan is not None and planned_fault_plan.torn_word_modes:
        point_modes.update(_planned_torn_word_point_modes(
            planned_fault_plan.fault_points,
            planned_fault_plan.fault_types_list or ["w"] * len(planned_fault_plan.fault_points),
            planned_fault_plan.torn_word_modes,
        ))
    point_modes.update(_configured_torn_word_point_modes(sweep_kwargs["profile"]))
    if point_modes:
        sweep_kwargs["robot_vars"] = merge_robot_vars(
            sweep_kwargs["robot_vars"], [_torn_word_point_modes_robot_var(point_modes)],
        )

    def measure(request):
        family = request.split(":", 1)[0]
        phase = "initial" if request == "mf" else (family if family in ("h", "cc") else "recovery")
        # Profiles and their rendered baseline inputs are fixed within an audit.
        # The request includes every preceding index and fault type.
        context = stage_measurement_context(
            request, sweep_kwargs.get("evaluation_mode", "execute"), phase,
            (id(sweep_kwargs["profile"]),
             sweep_kwargs.get("profile_component_name"),
             sweep_kwargs.get("profile_initial_state_name"), sweep_kwargs.get("no_hash_bypass"),
             tuple(sorted(sweep_kwargs["robot_vars"]))),
            tuple(sorted(point_modes.items())),
        )
        if not reusable_stage_measurement(cache.get(request), context):
            kwargs = dict(sweep_kwargs)
            point = int(request.split(":", 2)[1].split("@", 1)[0]) if request.startswith("mf:") else 0
            kwargs.update(
                fault_points=[point], fault_types_list=["measure:" + request],
                include_control=False, num_workers=1,
                evaluation_mode=sweep_kwargs.get("evaluation_mode", "execute"),
                work_dir=sweep_kwargs["work_dir"] / ("stage_{}".format(len(cache))),
            )
            if session_factory is not None:
                kwargs["audit_session"] = session_factory()
            rows = run_runtime_sweep(**kwargs)
            if (not isinstance(rows, list) or len(rows) != 1
                    or not isinstance(rows[0], dict)
                    or not isinstance(rows[0].get("stage_measurement"), dict)):
                raise ProfileError("{}: secondary-stage measurement is missing".format(request))
            counts = rows[0]["stage_measurement"]
            unsupported_hook = request == "h" and counts.get("unsupported_fast_path_required") is True
            if not unsupported_hook and any(type(counts.get(kind)) is not int or counts[kind] < 0
                                            for kind in ("program", "erase")):
                raise ProfileError("{}: invalid secondary-stage measurement".format(request))
            cache[request] = completed_stage_measurement(context, counts)
            if unsupported_hook:
                return counts
        return cache[request]["counts"]

    return measure


def run_runtime_sweep(
    repo_root: Path,
    renode_test: str,
    robot_suite: str,
    profile: ProfileConfig,
    fault_points: List[int],
    robot_vars: List[str],
    work_dir: Path,
    renode_remote_server_dir: str,
    include_control: bool,
    num_workers: int = 1,
    evaluation_mode: str = "state",
    max_batch_points: int = 0,
    trace_file: Optional[str] = None,
    program_trace_file: Optional[str] = None,
    erase_trace_file: Optional[str] = None,
    trace_file_bin: Optional[str] = None,
    erase_trace_file_bin: Optional[str] = None,
    fault_types_list: Optional[List[str]] = None,
    keep_run_artifacts: bool = False,
    no_hash_bypass: bool = False,
    allow_state_evaluator: bool = False,
    profile_component_name: Optional[str] = None,
    profile_initial_state_name: Optional[str] = None,
    profile_strict: bool = False,
    profile_strict_root: Optional[Path] = None,
    audit_session: Optional[Any] = None,
    calibration_elapsed_s: Optional[float] = None,
    calibration_total_writes: Optional[int] = None,
    calibration_total_erases: Optional[int] = None,
    deadline_monotonic: Optional[float] = None,
    deadline_reserve_s: float = 0.0,
    min_retry_budget_s: float = 0.0,
    control_budget_s: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """Run the full runtime fault sweep.

    Runs and validates the clean control first, then uses batch mode for all
    fault points.  The returned control remains last for report compatibility.
    When num_workers > 1, fault points are split across parallel Renode
    instances.

    If trace_file is provided, uses trace-replay mode: reconstructs
    flash state from the calibration trace instead of re-emulating
    Phase 1.  This eliminates the O(N^2) prefix cost.

    fault_types_list: parallel list of per-point fault type codes.
    allow_state_evaluator: explicit opt-in to the experimental MCUboot
    reconstructed-state evaluator; disabled by default.
    """
    from renode_runner import prepare_elf_symbol_table
    robot_vars = prepare_elf_symbol_table(robot_vars, work_dir / 'symbol_inputs', input_root=repo_root)

    control_robot_vars = build_control_robot_vars(
        robot_vars,
        profile,
        no_hash_bypass=no_hash_bypass,
    )
    fault_robot_vars = build_fault_robot_vars(
        robot_vars,
        profile,
        no_hash_bypass=no_hash_bypass,
    )

    sweep_memory = RunMemoryTracker(
        default_worker_id=("0" if int(num_workers) <= 1 else None)
    )
    sweep_memory_ctx = sweep_memory.track()
    sweep_memory_ctx.__enter__()
    try:
        return _run_runtime_sweep_body(
            repo_root=repo_root,
            renode_test=renode_test,
            robot_suite=robot_suite,
            profile=profile,
            fault_points=fault_points,
            robot_vars=robot_vars,
            control_robot_vars=control_robot_vars,
            fault_robot_vars=fault_robot_vars,
            work_dir=work_dir,
            renode_remote_server_dir=renode_remote_server_dir,
            include_control=include_control,
            num_workers=num_workers,
            evaluation_mode=evaluation_mode,
            max_batch_points=max_batch_points,
            trace_file=trace_file,
            program_trace_file=program_trace_file,
            erase_trace_file=erase_trace_file,
            trace_file_bin=trace_file_bin,
            erase_trace_file_bin=erase_trace_file_bin,
            fault_types_list=fault_types_list,
            keep_run_artifacts=keep_run_artifacts,
            no_hash_bypass=no_hash_bypass,
            allow_state_evaluator=allow_state_evaluator,
            profile_component_name=profile_component_name,
            profile_initial_state_name=profile_initial_state_name,
            profile_strict=profile_strict,
            profile_strict_root=profile_strict_root,
            audit_session=audit_session,
            calibration_elapsed_s=calibration_elapsed_s,
            calibration_total_writes=calibration_total_writes,
            calibration_total_erases=calibration_total_erases,
            sweep_memory=sweep_memory,
            deadline_monotonic=deadline_monotonic,
            deadline_reserve_s=deadline_reserve_s,
            min_retry_budget_s=min_retry_budget_s,
            control_budget_s=control_budget_s,
        )
    finally:
        if audit_session is not None:
            session_peak = getattr(audit_session, "peak_rss_bytes", None)
            if isinstance(session_peak, int) and not isinstance(session_peak, bool) and session_peak > 0:
                sweep_memory.record_worker_peak("0", session_peak)
        sweep_memory_ctx.__exit__(None, None, None)


def _run_runtime_sweep_body(
    *,
    repo_root: Path,
    renode_test: str,
    robot_suite: str,
    profile: ProfileConfig,
    fault_points: List[int],
    robot_vars: List[str],
    control_robot_vars: List[str],
    fault_robot_vars: List[str],
    work_dir: Path,
    renode_remote_server_dir: str,
    include_control: bool,
    num_workers: int,
    evaluation_mode: str,
    max_batch_points: int,
    trace_file: Optional[str],
    program_trace_file: Optional[str],
    erase_trace_file: Optional[str],
    trace_file_bin: Optional[str],
    erase_trace_file_bin: Optional[str],
    fault_types_list: Optional[List[str]],
    keep_run_artifacts: bool,
    no_hash_bypass: bool,
    allow_state_evaluator: bool,
    profile_component_name: Optional[str],
    profile_initial_state_name: Optional[str],
    profile_strict: bool,
    profile_strict_root: Optional[Path],
    audit_session: Optional[Any] = None,
    calibration_elapsed_s: Optional[float],
    calibration_total_writes: Optional[int],
    calibration_total_erases: Optional[int],
    sweep_memory: RunMemoryTracker,
    deadline_monotonic: Optional[float] = None,
    deadline_reserve_s: float = 0.0,
    min_retry_budget_s: float = 0.0,
    control_budget_s: Optional[float] = None,
) -> List[Dict[str, Any]]:
    control_result: Optional[Dict[str, Any]] = None
    if include_control:
        max_fp = max(fault_points) if fault_points else 999999
        control_at = max(999999, max_fp) + 1
        active_point_budget_s = configured_renode_point_budget(os.environ)
        effective_control_budget_s = _resolve_control_budget_s(
            profile=profile,
            explicit_control_budget_s=control_budget_s,
            point_budget_s=active_point_budget_s,
            calibration_elapsed_s=calibration_elapsed_s,
        )
        if audit_session is not None:
            expected_hash = next(
                (
                    v.split(":", 1)[1]
                    for v in control_robot_vars
                    if isinstance(v, str) and v.startswith("EXPECTED_EXEC_SHA256:")
                ),
                None,
            )
            run_ctrl_kwargs: Dict[str, Any] = {
                "fault_at": control_at,
                "expected_exec_sha256": expected_hash,
            }
            if (
                effective_control_budget_s is not None
                and _callable_accepts_kwarg(audit_session.run_control, "control_budget_s")
            ):
                run_ctrl_kwargs["control_budget_s"] = effective_control_budget_s
            control_result = audit_session.run_control(**run_ctrl_kwargs)
        else:
            single_ctrl_kwargs: Dict[str, Any] = {
                "repo_root": repo_root,
                "renode_test": renode_test,
                "robot_suite": robot_suite,
                "profile": profile,
                "fault_at": control_at,
                "robot_vars": control_robot_vars,
                "work_dir": work_dir,
                "renode_remote_server_dir": renode_remote_server_dir,
                "is_control": True,
                "keep_run_artifacts": keep_run_artifacts,
            }
            if (
                effective_control_budget_s is not None
                and _callable_accepts_kwarg(run_single_point, "control_budget_s")
            ):
                single_ctrl_kwargs["control_budget_s"] = effective_control_budget_s
            control_result = run_single_point(**single_ctrl_kwargs)
        control_result["is_control"] = True
        wear = control_result.get("flash_wear") or {}
        failure = wear.get("first_failure") or {}
        if fault_points or (failure.get("cycle"), failure.get("phase")) != (1, "upgrade"):
            _validate_runtime_control_result(
                profile,
                control_result,
                control_budget_s=effective_control_budget_s,
                point_budget_s=active_point_budget_s,
            )

    if control_result is not None and 'instruction_skip' in getattr(profile.fault_sweep, 'fault_types', ()):
        measurement = (control_result.get('signals') or {}).get('phase1_instruction_skip_control_measurement')
        if isinstance(measurement, dict):
            encoded = base64.b64encode(json.dumps(measurement).encode('utf-8')).decode('ascii')
            fault_robot_vars = merge_robot_vars(
                fault_robot_vars, ['INSTRUCTION_SKIP_CONTROL_B64:' + encoded]
            )

    hybrid_eval_results: List[Dict[str, Any]] = []
    hybrid_selection = None
    if allow_state_evaluator:
        hybrid_selection = _select_mcuboot_state_evaluator_points(
            repo_root=repo_root,
            profile=profile,
            evaluation_mode=evaluation_mode,
            fault_points=fault_points,
            fault_types_list=fault_types_list,
            trace_file=trace_file,
        )
    execute_fault_points = list(fault_points)
    execute_fault_types_list = list(fault_types_list) if fault_types_list is not None else None
    if hybrid_selection is not None:
        hybrid_eval_results = _run_mcuboot_state_evaluator_points(
            repo_root=repo_root,
            profile=profile,
            trace_file=str(trace_file),
            erase_trace_file=erase_trace_file,
            selection=hybrid_selection,
        )
        execute_fault_points = list(hybrid_selection["execute_points"])
        execute_fault_types_list = list(hybrid_selection["execute_types"])
        _progress(
            "MCUboot hybrid sweep: {} fast state-evaluator points, {} execute-mode points.".format(
                len(hybrid_eval_results),
                len(execute_fault_points),
            )
        )

    max_batch_points_by_type = _auto_execute_batch_points_by_type(
        profile=profile,
        evaluation_mode=evaluation_mode,
        fault_points=execute_fault_points,
        fault_types_list=execute_fault_types_list,
        max_batch_points=max_batch_points,
        trace_file=trace_file,
        trace_file_bin=trace_file_bin,
        program_trace_file=program_trace_file,
        erase_trace_file=erase_trace_file,
        erase_trace_file_bin=erase_trace_file_bin,
        calibration_elapsed_s=calibration_elapsed_s,
        calibration_total_writes=calibration_total_writes,
        calibration_total_erases=calibration_total_erases,
    )
    if max_batch_points_by_type is None:
        max_batch_points = _auto_execute_batch_points(
            profile=profile,
            evaluation_mode=evaluation_mode,
            fault_points=execute_fault_points,
            fault_types_list=execute_fault_types_list,
            max_batch_points=max_batch_points,
            trace_file=trace_file,
            trace_file_bin=trace_file_bin,
            program_trace_file=program_trace_file,
            erase_trace_file=erase_trace_file,
            erase_trace_file_bin=erase_trace_file_bin,
            calibration_elapsed_s=calibration_elapsed_s,
            calibration_total_writes=calibration_total_writes,
            calibration_total_erases=calibration_total_erases,
        )
    elif max_batch_points <= 0:
        max_batch_points = max(max_batch_points_by_type.values())

    _ss_cfg = getattr(
        getattr(getattr(profile, "fault_sweep", None), "phase2_fault", None),
        "state_search",
        None,
    )
    _is_concurrent_state_search = bool(
        execute_fault_types_list == ["rs"]
        and num_workers > 1
        and _ss_cfg is not None
        and not bool(getattr(_ss_cfg, "plan_only", False))
        and not bool(getattr(_ss_cfg, "replay_only", False))
    )
    if _is_concurrent_state_search:
        from concurrent_state_search import run_concurrent_state_search

        _progress(
            "Concurrent recovery state search: {} emulator workers".format(
                num_workers
            )
        )
        try:
            batch_results = run_concurrent_state_search(
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                profile=profile,
                robot_vars=fault_robot_vars,
                work_dir=work_dir,
                renode_remote_server_dir=renode_remote_server_dir,
                num_workers=num_workers,
                trace_file=trace_file,
                program_trace_file=program_trace_file,
                erase_trace_file=erase_trace_file,
                trace_file_bin=trace_file_bin,
                erase_trace_file_bin=erase_trace_file_bin,
                keep_run_artifacts=keep_run_artifacts,
                audit_session=audit_session,
                no_hash_bypass=no_hash_bypass,
            )
        except Exception as exc:
            is_oom_kill = (
                isinstance(exc, RenodeOomKillError)
                or getattr(exc, "error_kind", None) == "worker_oom_kill"
            )
            verified_timeout = (
                isinstance(exc, RenodeTimeoutError)
                or getattr(exc, "error_kind", None) == "worker_timeout"
            )
            error_kind = (
                "worker_oom_kill"
                if is_oom_kill
                else "worker_cross_check_timeout"
                if getattr(exc, "error_kind", None) == "worker_cross_check_timeout"
                else "wall_timeout"
                if verified_timeout
                else "protocol_error"
                if getattr(exc, "error_kind", None) == "worker_protocol_error"
                else "runner_error"
            )
            _progress(
                "Concurrent state search worker failed; recording an infrastructure error. {}".format(
                    exc
                )
            )
            batch_results = _synthetic_failed_batch_results(
                fault_points=execute_fault_points,
                fault_types_list=execute_fault_types_list,
                error=_relative_tool_diagnostic(str(exc)),
                timeout=verified_timeout,
                error_kind=error_kind,
                oom_kill_workers=num_workers if is_oom_kill else None,
            )
            if error_kind == "worker_cross_check_timeout" and batch_results:
                batch_results[0]["recovery_state_search_summary"] = {
                    "complete": False,
                    "stopped_reason": "worker_cross_check_timeout",
                    "error": _relative_tool_diagnostic(str(exc)),
                }
            worker_util = getattr(exc, "worker_utilization", None)
            if isinstance(worker_util, dict) and batch_results:
                batch_results[0].setdefault("recovery_state_search_summary", {}).update({
                    "workers": int(worker_util.get("workers", num_workers) or num_workers),
                    "worker_utilization": copy.deepcopy(worker_util),
                })
    elif (
        audit_session is not None
        and execute_fault_points
        and execute_fault_types_list == ["rs"]
        and (
            num_workers == 1
            or bool(getattr(_ss_cfg, "plan_only", False))
            or bool(getattr(_ss_cfg, "replay_only", False))
        )
    ):
        try:
            batch_results = audit_session.run_batch(
                fault_points=execute_fault_points,
                fault_types=execute_fault_types_list,
                robot_vars=fault_robot_vars,
                trace_file=trace_file,
                program_trace_file=program_trace_file,
                erase_trace_file=erase_trace_file,
                trace_file_bin=trace_file_bin,
                erase_trace_file_bin=erase_trace_file_bin,
                hash_bypass=not no_hash_bypass,
            )
        except Exception as exc:
            is_oom_kill = (
                isinstance(exc, RenodeOomKillError)
                or getattr(exc, "error_kind", None) == "worker_oom_kill"
            )
            verified_timeout = isinstance(exc, RenodeTimeoutError)
            _progress(
                "Persistent audit session batch failed; recording an infrastructure error. {}".format(
                    exc
                )
            )
            batch_results = _synthetic_failed_batch_results(
                fault_points=execute_fault_points,
                fault_types_list=execute_fault_types_list,
                error=_relative_tool_diagnostic(str(exc)),
                timeout=verified_timeout,
                error_kind=(
                    "worker_oom_kill"
                    if is_oom_kill
                    else "wall_timeout"
                    if verified_timeout
                    else "runner_error"
                ),
                oom_kill_workers=num_workers if is_oom_kill else None,
            )
    elif (
        audit_session is not None
        and execute_fault_points
        and num_workers == 1
    ):
        session_batch_deadline_kwargs: Dict[str, Any] = {}
        if deadline_monotonic is not None:
            session_batch_deadline_kwargs["deadline_monotonic"] = deadline_monotonic
            session_batch_deadline_kwargs["deadline_reserve_s"] = deadline_reserve_s
            session_batch_deadline_kwargs["min_retry_budget_s"] = min_retry_budget_s
        batch_results = _run_batches_in_audit_session(
            audit_session=audit_session,
            repo_root=repo_root,
            renode_test=renode_test,
            robot_suite=robot_suite,
            profile=profile,
            fault_points=execute_fault_points,
            robot_vars=fault_robot_vars,
            work_dir=work_dir,
            renode_remote_server_dir=renode_remote_server_dir,
            trace_file=trace_file,
            program_trace_file=program_trace_file,
            erase_trace_file=erase_trace_file,
            trace_file_bin=trace_file_bin,
            erase_trace_file_bin=erase_trace_file_bin,
            fault_types_list=execute_fault_types_list,
            max_batch_points=max_batch_points,
            max_batch_points_by_type=max_batch_points_by_type,
            keep_run_artifacts=keep_run_artifacts,
            no_hash_bypass=no_hash_bypass,
            **session_batch_deadline_kwargs,
        )
    elif execute_fault_points and num_workers > 1:
        if audit_session is not None:
            # Close the pre-worker calibration/control session before spawning
            # parallel Renode workers so no idle emulator process holds RAM.
            try:
                audit_session.close()
            except Exception:
                pass
        # Interleave fault points across workers for load balancing.
        # High-index fault points take 10-100x longer (more Phase 2 emulation).
        # Round-robin interleaving gives each worker a mix of fast and slow points.
        n = min(num_workers, len(execute_fault_points))
        chunks = [execute_fault_points[i::n] for i in range(n)]
        ft_chunks: List[Optional[List[str]]] = []
        if execute_fault_types_list:
            ft_chunks = [execute_fault_types_list[i::n] for i in range(n)]
        else:
            ft_chunks = [None] * len(chunks)

        _progress(
            "Parallel sweep: {} workers, ~{} points each (interleaved)".format(
                len(chunks), len(chunks[0])
            )
        )

        batch_results: List[Dict[str, Any]] = []
        pool_oom_before = read_cgroup_oom_kill_count()
        with ProcessPoolExecutor(
            max_workers=len(chunks),
            initializer=_inherit_environment,
            initargs=(dict(os.environ),),
        ) as pool:
            futures = {}
            for wid, chunk in enumerate(chunks):
                f = pool.submit(
                    _run_batch_worker,
                    repo_root_str=str(repo_root),
                    renode_test=renode_test,
                    robot_suite=robot_suite,
                    profile_path=str(profile.profile_path),
                    fault_points=chunk,
                    robot_vars=fault_robot_vars,
                    work_dir_str=str(work_dir),
                    renode_remote_server_dir=renode_remote_server_dir,
                    worker_id=wid,
                    trace_file=trace_file,
                    program_trace_file=program_trace_file,
                    erase_trace_file=erase_trace_file,
                    trace_file_bin=trace_file_bin,
                    erase_trace_file_bin=erase_trace_file_bin,
                    fault_types_list=ft_chunks[wid] if wid < len(ft_chunks) else None,
                    max_batch_points=max_batch_points,
                    max_batch_points_by_type=max_batch_points_by_type,
                    keep_run_artifacts=keep_run_artifacts,
                    profile_component_name=profile_component_name,
                    profile_initial_state_name=profile_initial_state_name,
                    profile_strict=profile_strict,
                    profile_strict_root=(
                        str(profile_strict_root)
                        if profile_strict_root is not None
                        else None
                    ),
                    **(
                        {
                            "deadline_monotonic": deadline_monotonic,
                            "deadline_reserve_s": deadline_reserve_s,
                            "min_retry_budget_s": min_retry_budget_s,
                        }
                        if deadline_monotonic is not None
                        else {}
                    ),
                )
                futures[f] = wid

            for f in as_completed(futures):
                wid = futures[f]
                try:
                    worker_results = f.result()
                    batch_results.extend(worker_results)
                    _progress(
                        "Worker {} finished: {} results".format(
                            wid, len(worker_results)
                        )
                    )
                except RenodeOomKillError as exc:
                    msg = format_oom_kill_error(
                        context="during parallel sweep",
                        returncode=exc.returncode,
                        oom_kill_delta=exc.oom_kill_delta,
                        num_workers=len(chunks),
                        worker_id=wid,
                    )
                    _progress("Worker {} OOM-killed: {}".format(wid, msg))
                    batch_results.extend(
                        _synthetic_failed_batch_results(
                            fault_points=chunks[wid],
                            fault_types_list=ft_chunks[wid] if wid < len(ft_chunks) else None,
                            error=_relative_tool_diagnostic(msg),
                            timeout=False,
                            error_kind="worker_oom_kill",
                            oom_kill_workers=len(chunks),
                        )
                    )
                except BrokenProcessPool as exc:
                    oom_after = read_cgroup_oom_kill_count()
                    if (
                        pool_oom_before is not None
                        and oom_after is not None
                        and oom_after > pool_oom_before
                    ):
                        delta = int(oom_after - pool_oom_before)
                        msg = format_oom_kill_error(
                            context="during parallel sweep",
                            returncode=-9,
                            oom_kill_delta=delta,
                            num_workers=len(chunks),
                            worker_id=wid,
                        )
                        _progress("Worker {} OOM-killed: {}".format(wid, msg))
                        batch_results.extend(
                            _synthetic_failed_batch_results(
                                fault_points=chunks[wid],
                                fault_types_list=ft_chunks[wid] if wid < len(ft_chunks) else None,
                                error=_relative_tool_diagnostic(msg),
                                timeout=False,
                                error_kind="worker_oom_kill",
                                oom_kill_workers=len(chunks),
                            )
                        )
                    else:
                        _progress("Worker {} FAILED: {}".format(wid, exc))
                        raise
                except Exception as exc:
                    _progress("Worker {} FAILED: {}".format(wid, exc))
                    raise
        for wid in range(len(chunks)):
            worker_dir = work_dir / "worker_{}".format(wid)
            worker_peak = read_worker_memory_peak(worker_dir)
            if worker_peak is not None:
                sweep_memory.record_worker_peak(wid, worker_peak)
            if not keep_run_artifacts:
                try:
                    (worker_dir / "memory_peak.json").unlink()
                except OSError:
                    pass
    elif execute_fault_points:
        chunk_kwargs: Dict[str, Any] = {}
        if max_batch_points_by_type is not None:
            chunk_kwargs["max_batch_points_by_type"] = max_batch_points_by_type
        if deadline_monotonic is not None:
            chunk_kwargs["deadline_monotonic"] = deadline_monotonic
            chunk_kwargs["deadline_reserve_s"] = deadline_reserve_s
            chunk_kwargs["min_retry_budget_s"] = min_retry_budget_s
        try:
            batch_results = _run_batches_chunked(
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                profile=profile,
                fault_points=execute_fault_points,
                robot_vars=fault_robot_vars,
                work_dir=work_dir,
                renode_remote_server_dir=renode_remote_server_dir,
                trace_file=trace_file,
                program_trace_file=program_trace_file,
                erase_trace_file=erase_trace_file,
                trace_file_bin=trace_file_bin,
                erase_trace_file_bin=erase_trace_file_bin,
                fault_types_list=execute_fault_types_list,
                max_batch_points=max_batch_points,
                keep_run_artifacts=keep_run_artifacts,
                **chunk_kwargs,
            )
        except RenodeOomKillError as exc:
            msg = format_oom_kill_error(
                context="during batch sweep",
                returncode=exc.returncode,
                oom_kill_delta=exc.oom_kill_delta,
                num_workers=num_workers,
            )
            _progress("Batch worker OOM-killed: {}".format(msg))
            batch_results = _synthetic_failed_batch_results(
                fault_points=execute_fault_points,
                fault_types_list=execute_fault_types_list,
                error=_relative_tool_diagnostic(msg),
                timeout=False,
                error_kind="worker_oom_kill",
                oom_kill_workers=num_workers,
            )
    else:
        batch_results = []

    if (
        batch_results
        and isinstance(batch_results[0], dict)
        and isinstance(batch_results[0].get("recovery_state_search_summary"), dict)
        and not isinstance(
            batch_results[0]["recovery_state_search_summary"].get("memory"), dict
        )
    ):
        if audit_session is not None:
            session_peak = getattr(audit_session, "peak_rss_bytes", None)
            if isinstance(session_peak, int) and not isinstance(session_peak, bool) and session_peak > 0:
                sweep_memory.record_worker_peak("0", session_peak)
        batch_results[0]["recovery_state_search_summary"]["memory"] = (
            sweep_memory.snapshot()
        )

    results: List[Dict[str, Any]] = []
    results.extend(hybrid_eval_results)
    for data in batch_results:
        data["is_control"] = False
        results.append(data)

    if control_result is not None:
        results.append(control_result)

    if fault_types_list is not None:
        original_order = {
            (int(fp), str(ft)): idx
            for idx, (fp, ft) in enumerate(zip(fault_points, fault_types_list))
        }
        sortable_results = results[:-1] if include_control else list(results)
        sorted_fault_results = sorted(
            sortable_results,
            key=lambda item: original_order.get(
                (int(item.get("fault_at", -1)), str(item.get("fault_type", "w"))),
                len(original_order),
            ),
        )
        if include_control:
            results = sorted_fault_results + [results[-1]]
        else:
            results = sorted_fault_results

    # Clean up bulky worker temp artifacts (robot logs, .NET bundles) after
    # sweep completes.  The result JSON has all the data; per-chunk robot
    # output and .dotnet_bundle copies waste 2-5GB per sweep.
    #
    # When keep_run_artifacts is False, always clean.  When True, still
    # clean the .dotnet_bundle and .tmp dirs (pure waste) but preserve worker
    # chunks (robot logs, fault snapshots) and finding_validation regardless
    # of finding kind.
    import shutil
    cleanup_transient_runtime_dirs(work_dir)
    if not keep_run_artifacts:
        for pattern in ("worker_*/chunk_*", "finding_validation"):
            for target in work_dir.glob(pattern):
                shutil.rmtree(target, ignore_errors=True)

    if "rs" in (fault_types_list or ()) and any(
        v.startswith("STATE_SEARCH_RESUME:") for v in robot_vars
    ) and not any("recovery_state_search_summary" in r for r in results):
        error = next((r.get("error") for r in results if r.get("fault_type") == "rs"), None)
        raise ValueError(error or "resume produced no recovery state search")
    return results


def evaluate_config_checks(result: Dict[str, Any], profile: "ProfileConfig") -> Optional[str]:
    """Evaluate config checks against a boot result."""
    config_checks = getattr(profile.success_criteria, "config_checks", None)
    if not config_checks:
        return None
    eff_outcome, _ = _effective_boot_result(result)
    outcome = str(eff_outcome or "unknown").strip().lower()
    nvs_corruption_active = result.get("nvs_corruption_mode") is not None
    if outcome in {"no_boot", "hard_fault", "wrong_pc", "misaligned_vtor"}:
        if nvs_corruption_active:
            return "config_crash"
        return None
    if outcome != "success":
        return None
    config_values = result.get("config_values", {})
    if not isinstance(config_values, dict):
        return None
    signals = result.get("signals") if isinstance(result.get("signals"), dict) else {}
    matched_image = (
        result.get("matched_allowed_image")
        or signals.get("matched_allowed_image")
        or result.get("matched_image")
        or signals.get("matched_image")
    )
    for check in config_checks:
        if getattr(check, "is_image_scoped", False):
            if matched_image is None:
                return "config_lost"
            address = check.address_for_image(matched_image)
            if address is None:
                continue
        else:
            address = check.address
        addr_key = "0x{:X}".format(address)
        if addr_key not in config_values:
            return "config_lost"
        actual = config_values[addr_key]
        if not isinstance(actual, int):
            try:
                actual = int(str(actual), 0)
            except (ValueError, TypeError):
                return "config_lost"
        if not check.evaluate(actual):
            return "config_lost"
    return None


def validate_runtime_fault_mode_compat(profile: "ProfileConfig", eval_mode: str) -> None:
    """Fail fast on profile/mode combinations the runtime runner cannot support."""
    recovery_coverage = getattr(profile.fault_sweep, "recovery_coverage", None)
    if (
        getattr(recovery_coverage, "enabled", False)
        and str(eval_mode or "").strip().lower() != "execute"
    ):
        raise RuntimeError(
            "fault_sweep.recovery_coverage requires evaluation_mode 'execute'."
        )
    if (
        str(getattr(profile.fault_sweep, "durability_model", "direct")).strip().lower()
        == "writeback"
        and str(eval_mode or "").strip().lower() != "execute"
    ):
        raise RuntimeError(
            "durability_model=writeback requires evaluation_mode 'execute'."
        )
    has_approved_running = (
        getattr(
            getattr(profile, "success_criteria", None),
            "approved_image_running",
            None,
        )
        is not None
        or any(
            getattr(
                getattr(phase, "success_criteria", None),
                "approved_image_running",
                None,
            )
            is not None
            for phase in (getattr(profile, "update_sequence", None) or ())
        )
    )
    if has_approved_running and str(eval_mode or "").strip().lower() != "execute":
        raise RuntimeError(
            "success_criteria.approved_image_running requires evaluation_mode 'execute'."
        )
    if (
        getattr(
            getattr(profile, "success_criteria", None), "boot_register_values", None
        )
        and str(eval_mode or "").strip().lower() != "execute"
    ):
        # The profile's own mode was checked at load; this is the effective one.
        raise RuntimeError(
            "success_criteria.boot_register_values requires evaluation_mode "
            "'execute': state evaluation captures no boot register."
        )
    if str(getattr(profile.fault_sweep, "mode", "runtime")) != "runtime":
        return
    if getattr(profile, "has_update_sequence", False) and str(eval_mode) != "execute":
        raise RuntimeError(
            "update_sequence profiles currently require evaluation_mode 'execute'."
        )
    if str(eval_mode) != "state":
        return

    platform = str(getattr(profile, "platform", "") or "")
    pure_nvm_platform = (
        "nvm" in platform
        and "flash_fast" not in platform
        and "hybrid" not in platform
    )
    if not pure_nvm_platform:
        return

    fault_types = list(getattr(profile.fault_sweep, "fault_types", []) or [])
    incompatible = sorted(set(fault_types) & EXECUTE_ONLY_FAULT_TYPES)
    if not incompatible:
        return

    raise RuntimeError(
        "evaluation_mode 'state' on pure NVMemory platform '{}' does not support "
        "fault type(s) {}. These faults currently use execute-mode handling in "
        "the runtime runner, and execute mode is intentionally unsupported on "
        "pure NVMemory platforms. Use power_loss only, move the target to a "
        "flash_fast/hybrid platform, or keep this profile out of generic "
        "self-test.".format(platform, ", ".join(incompatible))
    )


def _bounded_component_write_count(
    profile: ProfileConfig,
    write_count: int,
) -> int:
    """Apply the component profile's campaign ceiling to a derived count."""
    return min(int(write_count), int(profile.fault_sweep.max_writes_cap))


def _component_state_payload(result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Extract the final semantic state that a component reported."""
    cycles = result.get("boot_cycles")
    if isinstance(cycles, list) and cycles:
        last = cycles[-1]
        if isinstance(last, dict) and isinstance(last.get("semantic_state"), dict):
            return last["semantic_state"]
    for key in ("semantic_state", "nvm_state"):
        value = result.get(key)
        if isinstance(value, dict):
            return value
    signals = result.get("signals")
    if isinstance(signals, dict) and isinstance(signals.get("semantic_state"), dict):
        return signals["semantic_state"]
    return None


def _component_relation_record(
    result: Dict[str, Any], *, expected_outcome: Optional[str] = None
) -> Dict[str, Any]:
    """Retain state evidence alongside the boot outcome in combined reports."""
    record = {
        "boot_outcome": result.get("boot_outcome"),
        "boot_slot": result.get("boot_slot"),
    }
    if expected_outcome is not None:
        record["expected_outcome"] = str(expected_outcome)
    state = _component_state_payload(result)
    if state is not None:
        record["semantic_state"] = state
    if isinstance(result.get("pre_state"), dict):
        record["pre_state"] = result["pre_state"]
    if isinstance(result.get("nvm_state"), dict):
        record["nvm_state"] = result["nvm_state"]
    return record


def _non_reportable_multi_component_result(result: Dict[str, Any]) -> bool:
    """Return true for outcomes deliberately excluded from security findings."""
    fault_class = str(result.get("fault_class") or "").strip().lower()
    if fault_class in {"bus_fault", "dos_only", "safe_dos", "harness", "harness_artifact"}:
        return True
    if finding_validation_stage(result) in {"candidate", "dismissed"}:
        return True
    if finding_validation_disposition(result) in {
        "harness_artifact", "dos_only", "self_healed", "defense_in_depth",
        "no_verification_bypass", "low_confidence", "model_specific_candidate",
        "needs_mechanism_confirmation",
    }:
        return True
    return False


def _multi_component_issue_annotation(
    result: Dict[str, Any],
    *,
    expected_outcome: str,
    combined_outcome: str,
    combined_expected_outcome: str = "success",
    relation_violations: List[Dict[str, Any]],
    require_fault: bool,
    component_control_reliable: bool = True,
    supporting_controls_reliable: bool = True,
) -> Dict[str, Any]:
    """Return trustworthy, point-level issue accounting for one observation."""
    effective_outcome, _ = _effective_boot_result(result)
    effective = str(effective_outcome or "unknown").strip().lower()
    fault_flag = result.get("fault_injected")
    fault_state_valid = (
        fault_flag is True if require_fault else fault_flag is False
    )
    component_reliable = bool(
        fault_state_valid
        and component_control_reliable
        and not result.get("infrastructure_error")
        and not result.get("timeout")
        and effective not in {"infra_error", "timeout", "skipped", "unknown"}
    )
    non_reportable = _non_reportable_multi_component_result(result)
    relation_findings = [
        item
        for item in relation_violations
        if isinstance(item, dict) and item.get("name") == "state_relations"
    ]
    relation_errors = [item for item in relation_violations if item not in relation_findings]
    combined_reliable = bool(
        component_reliable
        and supporting_controls_reliable
        and not relation_errors
        and not non_reportable
    )
    component_reasons = result_issue_reasons(result, expected_outcome)
    sources: List[str] = []
    if component_reliable and component_reasons and not non_reportable:
        sources.append("component")
    if combined_reliable and combined_outcome != combined_expected_outcome:
        sources.append("combined_outcome")
    if combined_reliable and relation_findings:
        sources.append("state_relation")
    return {
        "fault_injected": fault_flag,
        "component_reliable": component_reliable,
        "reliable": combined_reliable,
        "component_issue": bool(component_reasons),
        "component_issue_reasons": component_reasons,
        "security_issue": bool(sources),
        "issue_sources": sources,
        "fault_class": result.get("fault_class"),
        "non_reportable": non_reportable,
    }


def _multi_component_security_counts(
    combined_results: List[Dict[str, Any]],
    control_record: Dict[str, Any],
) -> Dict[str, Any]:
    """Count the exact union of trustworthy fault and control observations."""
    reliable_fault_points = sum(
        1 for result in combined_results if result.get("reliable") is True
    )
    component_reliable_fault_points = sum(
        1
        for result in combined_results
        if result.get("component_reliable") is True
    )
    return {
        "component_reliable_fault_points": component_reliable_fault_points,
        "reliable_fault_points": reliable_fault_points,
        "unreliable_fault_points": len(combined_results) - reliable_fault_points,
        "control_reliable": control_record.get("reliable") is True,
        "security_issue_points": sum(
            1
            for result in combined_results
            if result.get("security_issue") is True
        ),
        "control_security_issue_points": int(
            control_record.get("security_issue") is True
        ),
    }


def _expected_combined_outcome(
    component_profiles: Dict[str, ProfileConfig],
) -> str:
    """Compute the combined baseline from each component's expected outcome."""
    return classify_multi_component_outcome(
        {
            name: {"boot_outcome": component.expect.control_outcome}
            for name, component in component_profiles.items()
        }
    )


def _evaluate_component_state_relations(
    combined: Dict[str, Any],
    profile: ProfileConfig,
) -> List[Dict[str, Any]]:
    """Evaluate parent-level relations over an atomic component snapshot."""
    configured_invariants = set(profile.invariants or [])
    if "state_relations" not in configured_invariants and "strict" not in configured_invariants:
        return []
    per_component = combined.get("per_component") or {}
    post_components: Dict[str, Any] = {}
    pre_components: Dict[str, Any] = {}
    for name, item in per_component.items():
        if not isinstance(item, dict):
            continue
        state = item.get("semantic_state")
        if isinstance(state, dict):
            post_components[name] = state
        pre = item.get("pre_state")
        if not isinstance(pre, dict):
            # A clean control's semantic state is the pre-update baseline for
            # the faulted component when no explicit pre-state was emitted.
            pre = state
        if isinstance(pre, dict):
            pre_components[name] = pre
    from fault_inject import FaultResult

    aggregate = FaultResult(
        fault_at=int(combined.get("fault_at", 0) or 0),
        boot_outcome=str(combined.get("combined_outcome", "unknown")),
        boot_slot=None,
        nvm_state={"components": post_components},
        raw_log="",
        is_control=bool(combined.get("is_control", False)),
    )
    try:
        violations = run_invariants(
            aggregate,
            [check_state_relations],
            pre_state={"components": pre_components},
            invariant_config=getattr(profile, "invariant_config", {}) or {},
        )
    except (TypeError, ValueError, KeyError) as exc:
        return [{
            "name": "state_relations_error",
            "description": "State relation evaluation failed: {}".format(exc),
            "infrastructure_error": True,
        }]
    return [
        {
            "name": (
                "state_relations_error"
                if violation.invariant_name == "invariant_evaluation_error"
                and (violation.details or {}).get("check") == "check_state_relations"
                else violation.invariant_name
            ),
            "description": violation.description,
            "details": violation.details,
            "finding": (violation.details or {}).get("finding_code"),
            "infrastructure_error": bool(
                violation.invariant_name == "invariant_evaluation_error"
                and (violation.details or {}).get("check") == "check_state_relations"
            ),
        }
        for violation in violations
    ]


def _planned_torn_word_point_modes(
    fault_points: List[int],
    fault_types: List[str],
    torn_word_modes: List[Optional[str]],
) -> Dict[str, str]:
    """Build the runtime's operation-qualified per-point mode map."""
    return {
        "{}:{}".format(
            operation_kind_for_fault_type(fault_type) or "program",
            int(point),
        ): str(mode)
        for point, fault_type, mode in zip(
            fault_points, fault_types, torn_word_modes
        )
        if mode is not None
    }


def _configured_torn_word_point_modes(profile: ProfileConfig) -> Dict[str, str]:
    """Return every profile pin needed by runtime state-search planning."""
    fault_sweep = profile.fault_sweep
    overrides = (
        fault_sweep.torn_word_overrides
        if fault_sweep.torn_word_explicit
        else fault_sweep.mram_torn_word_overrides
    )
    return {
        "{}:{}".format(str(kind), int(point)): str(mode)
        for (kind, point), mode in overrides.items()
    }


def _fault_plan_exact_point_ids(plan: Any) -> set[str]:
    points = list(getattr(plan, "fault_points", ()) or ())
    fault_types = getattr(plan, "fault_types_list", None)
    if fault_types is None:
        fault_types = ["w"] * len(points)
    return {
        "{}[{}]".format(
            "e" if operation_kind_for_fault_type(fault_type) == "erase" else "w",
            int(point),
        )
        for point, fault_type in zip(points, fault_types)
        if (operation_kind_for_fault_type(fault_type) or "program")
        in ("program", "erase")
    }


def _not_requested_expected_points_for_plans(
    profile: ProfileConfig,
    available_plan: Any,
    requested_plan: Any,
    *,
    request_narrowed: bool,
) -> List[str]:
    """Return expected cuts omitted by a component's requested fault plan."""
    expectations = getattr(getattr(profile, "expect", None), "points", {}) or {}
    if not expectations or not request_narrowed:
        return []
    available_ids = _fault_plan_exact_point_ids(available_plan)
    requested_ids = _fault_plan_exact_point_ids(requested_plan)
    return sorted(
        point_id
        for point_id in expectations
        if point_id in available_ids and point_id not in requested_ids
    )


def _torn_word_point_modes_robot_var(point_modes: Dict[str, str]) -> str:
    encoded = base64.b64encode(
        json.dumps(
            point_modes, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).decode("ascii")
    return "TORN_WORD_POINT_MODES_B64:{}".format(encoded)


def run_multi_component_sweep(
    repo_root: Path,
    renode_test: str,
    robot_suite: str,
    profile: ProfileConfig,
    robot_vars_base: List[str],
    work_dir: Path,
    renode_remote_server_dir: str,
    evaluation_mode: str = "state",
    quick: bool = False,
    fault_step: int = 1,
    fault_start: Optional[int] = None,
    fault_end: Optional[int] = None,
    max_cuts: Optional[int] = None,
    num_workers: int = 1,
    max_batch_points: int = 0,
    no_trace_replay: bool = False,
    no_hash_bypass: bool = False,
    keep_run_artifacts: bool = False,
    no_control: bool = False,
    allow_state_evaluator: bool = False,
    checkpoint_vars=None,
    profile_strict: bool = False,
    profile_strict_root: Optional[Path] = None,
    not_requested_expected_points: Optional[List[str]] = None,
    require_expected_points: bool = False,
) -> Dict[str, Any]:
    """Orchestrate fault injection across multiple components.

    For ``cross_product`` fault matrix: for each component, calibrate and
    sweep that component while running all other components cleanly.
    Classify combined results as ``split_brain`` when the faulted
    component fails but the others succeed.

    Returns a dict with per-component results and combined summary.
    """
    mc = profile.multi_component
    if mc is None:
        raise RuntimeError("run_multi_component_sweep called on single-component profile")
    if no_control:
        raise RuntimeError(
            "multi-component sweeps require observed clean controls for every component"
        )

    component_profiles = profile.component_profiles()
    _progress(
        "Multi-component sweep: {} components, fault_matrix={}".format(
            len(component_profiles), mc.fault_matrix
        )
    )

    per_component_data: Dict[str, Dict[str, Any]] = {}
    combined_results: List[Dict[str, Any]] = []

    for comp_idx, comp_profile in enumerate(component_profiles):
        comp_name = mc.components[comp_idx].name
        comp_dir = work_dir / "component_{}".format(comp_name)
        comp_dir.mkdir(parents=True, exist_ok=True)

        _progress(
            "Component '{}' ({}/{}): starting calibration and sweep.".format(
                comp_name, comp_idx + 1, len(component_profiles)
            )
        )

        # Build robot vars for this component.  ``robot_vars_base`` contains
        # campaign-only values (CLI additions and stall timeouts), never the
        # parent profile's rendered variables.  Layer the component-specific
        # profile vars on top so optional parent settings cannot bleed into a
        # component that omitted them.
        # Determine eval mode from component or parent.
        comp_eval_mode = evaluation_mode
        if comp_profile.fault_sweep.evaluation_mode:
            comp_eval_mode = comp_profile.fault_sweep.evaluation_mode
        component_owned_robot_vars = comp_profile.robot_vars(repo_root)
        comp_robot_vars = merge_robot_vars(
            merge_robot_vars(
                robot_vars_base,
                component_owned_robot_vars,
            ),
            [
                "EVALUATION_MODE:{}".format(comp_eval_mode),
                "EXPECT_CONTROL_OUTCOME:{}".format(
                    comp_profile.expect.control_outcome
                ),
            ],
        )

        from renode_runner import prepare_elf_symbol_table
        comp_robot_vars = prepare_elf_symbol_table(
            comp_robot_vars, comp_dir / 'symbol_inputs', input_root=repo_root)

        comp_robot_vars, _ = calibrate_flash_timing(
            robot_vars=comp_robot_vars, profile=comp_profile, repo_root=repo_root,
            renode_test=renode_test, robot_suite=robot_suite, work_dir=comp_dir,
            renode_remote_server_dir=renode_remote_server_dir,
            keep_run_artifacts=keep_run_artifacts,
        )

        # Calibrate this component.
        comp_max_writes = comp_profile.fault_sweep.max_writes
        trace_file: Optional[str] = None
        program_trace_file: Optional[str] = None
        erase_trace_file: Optional[str] = None
        trace_file_bin: Optional[str] = None
        erase_trace_file_bin: Optional[str] = None
        total_erases = 0
        total_i2c_transactions = 0
        total_otp_blows = 0
        setup_writes = 0
        writeback_capacity = None

        if comp_max_writes == "auto":
            if comp_eval_mode == "state" and "exec" in comp_profile.memory.slots:
                exec_slot = comp_profile.memory.slots["exec"]
                comp_max_writes = exec_slot.size // comp_profile.memory.write_granularity
                _progress(
                    "Component '{}': computed {} writes from slot geometry.".format(
                        comp_name, comp_max_writes
                    )
                )
            else:
                _progress(
                    "Component '{}': calibrating write count...".format(comp_name)
                )
                cal = run_calibration(
                    repo_root=repo_root,
                    renode_test=renode_test,
                    robot_suite=robot_suite,
                    profile=comp_profile,
                    robot_vars=comp_robot_vars,
                    work_dir=comp_dir,
                    renode_remote_server_dir=renode_remote_server_dir,
                    keep_run_artifacts=keep_run_artifacts,
                )
                comp_max_writes = cal.total_writes
                total_erases = cal.total_erases
                total_i2c_transactions = cal.total_i2c_transactions
                total_otp_blows = cal.total_otp_blows
                setup_writes = cal.setup_writes
                writeback_capacity = cal.writeback_capacity
                trace_file = cal.trace_file
                program_trace_file = cal.program_trace_file
                erase_trace_file = cal.erase_trace_file
                trace_file_bin = cal.trace_file_bin
                erase_trace_file_bin = cal.erase_trace_file_bin
                _progress(
                    "Component '{}': calibrated to {} writes.".format(
                        comp_name, comp_max_writes
                    )
                )
        else:
            comp_max_writes = int(comp_max_writes)

        comp_max_writes = int(comp_max_writes)
        bounded_write_count = _bounded_component_write_count(
            comp_profile,
            comp_max_writes,
        )
        if bounded_write_count < comp_max_writes:
            _progress(
                "Component '{}': capping writes from {} to {}.".format(
                    comp_name,
                    comp_max_writes,
                    bounded_write_count,
                )
            )
            comp_max_writes = bounded_write_count

        # Use the canonical planner so component-local erase, OTP, I2C,
        # instruction, metadata, and other declared fault types retain their
        # runtime wire encodings.
        component_calibration = CalibrationInputs(
            max_writes=int(comp_max_writes),
            total_erases=total_erases,
            total_i2c_transactions=total_i2c_transactions,
            total_otp_blows=total_otp_blows,
            setup_writes=setup_writes,
            trace_file=trace_file,
            erase_trace_file=erase_trace_file,
            program_trace_file=program_trace_file,
            backend_name=comp_profile.flash_backend,
            writeback_capacity=writeback_capacity,
        )
        if getattr(comp_profile.fault_sweep, "cut_rotation", None):
            raise ProfileError(
                "cut rotation is not supported for a multi-component profile; "
                "rotate each component's own profile"
            )
        prefix_mode_plan = None
        if (comp_profile.fault_sweep.phase2_fault.enabled
                and not comp_profile.fault_sweep.phase2_fault.state_search.enabled
                and (comp_profile.fault_sweep.torn_word_choices or comp_profile.fault_sweep.mram_torn_word_choices)):
            prefix_mode_plan = build_fault_plan(
                comp_profile, component_calibration, quick=quick,
                fault_step=max(1, fault_step), fault_start=fault_start,
                fault_end=fault_end, max_cuts=max_cuts, repo_root=repo_root,
            )
        component_plan = build_fault_plan(
            comp_profile,
            component_calibration,
            quick=quick,
            fault_step=max(1, fault_step),
            fault_start=fault_start,
            fault_end=fault_end,
            max_cuts=max_cuts,
            repo_root=repo_root,
            reuse_plan=prefix_mode_plan,
            measure_stage=secondary_stage_measurer(
                planned_fault_plan=prefix_mode_plan,
                repo_root=repo_root, renode_test=renode_test, robot_suite=robot_suite,
                profile=comp_profile, robot_vars=comp_robot_vars,
                evaluation_mode=comp_eval_mode,
                work_dir=comp_dir / "secondary_calibration",
                renode_remote_server_dir=renode_remote_server_dir,
                no_hash_bypass=no_hash_bypass,
                keep_run_artifacts=keep_run_artifacts,
                profile_component_name=comp_name,
                profile_strict=profile_strict,
                profile_strict_root=profile_strict_root,
            ),
        )
        component_not_requested_expected_points = list(
            not_requested_expected_points or ()
        )
        request_narrowed = bool(
            fault_start is not None
            or fault_end is not None
            or quick
            or int(fault_step) != 1
            or max_cuts is not None
            or getattr(comp_profile.fault_sweep, "points", None)
            or getattr(comp_profile.fault_sweep, "cut_rotation", None)
        )
        if comp_profile.expect.points and request_narrowed:
            unbounded_profile = copy.deepcopy(comp_profile)
            unbounded_profile.fault_sweep.points = None
            unbounded_component_plan = build_fault_plan(
                unbounded_profile,
                component_calibration,
                quick=False,
                fault_step=1,
                fault_start=None,
                fault_end=None,
                max_cuts=None,
                repo_root=repo_root,
                point_ids_only=True,
                reuse_plan=component_plan,
            )
            component_not_requested_expected_points = (
                _not_requested_expected_points_for_plans(
                    comp_profile,
                    unbounded_component_plan,
                    component_plan,
                    request_narrowed=request_narrowed,
                )
            )
        fault_points = component_plan.fault_points
        fault_types_list = component_plan.fault_types_list
        point_mode_map: Dict[str, str] = {}
        if component_plan.torn_word_modes:
            planned_types = (
                list(fault_types_list)
                if fault_types_list is not None
                else ["w"] * len(fault_points)
            )
            point_mode_map = _planned_torn_word_point_modes(
                fault_points,
                planned_types,
                component_plan.torn_word_modes,
            )
        point_mode_map.update(_configured_torn_word_point_modes(comp_profile))
        if point_mode_map:
            comp_robot_vars = merge_robot_vars(
                comp_robot_vars,
                [_torn_word_point_modes_robot_var(point_mode_map)],
            )

        _progress(
            "Component '{}': sweeping {} requested runtime plan entries.".format(
                comp_name, len(fault_points)
            )
        )

        if checkpoint_vars and comp_profile.fault_sweep.phase2_fault.state_search.enabled:
            comp_robot_vars = checkpoint_vars(comp_idx, comp_profile, comp_robot_vars)
        use_calibration_traces = (
            comp_profile.fault_sweep.phase2_fault.state_search.enabled or not no_trace_replay
        )
        # Sweep this component.
        comp_memory = RunMemoryTracker()
        with comp_memory.track():
            comp_results = run_runtime_sweep(
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                profile=comp_profile,
                fault_points=fault_points,
                robot_vars=comp_robot_vars,
                work_dir=comp_dir,
                renode_remote_server_dir=renode_remote_server_dir,
                include_control=not no_control,
                num_workers=num_workers,
                evaluation_mode=comp_eval_mode,
                max_batch_points=max_batch_points,
                trace_file=trace_file if use_calibration_traces else None,
                program_trace_file=program_trace_file if use_calibration_traces else None,
                erase_trace_file=erase_trace_file if use_calibration_traces else None,
                trace_file_bin=trace_file_bin if use_calibration_traces else None,
                erase_trace_file_bin=erase_trace_file_bin if use_calibration_traces else None,
                fault_types_list=fault_types_list,
                keep_run_artifacts=keep_run_artifacts,
                no_hash_bypass=no_hash_bypass,
                allow_state_evaluator=allow_state_evaluator,
                profile_component_name=comp_name,
                profile_strict=profile_strict,
                profile_strict_root=profile_strict_root,
            )
        if point_mode_map:
            mode_field = (
                "torn_word"
                if comp_profile.fault_sweep.torn_word_explicit
                else "mram_torn_word"
            )
            for row in comp_results:
                if not isinstance(row, dict) or row.get("is_control"):
                    continue
                try:
                    point = int(row.get("fault_at"))
                except (TypeError, ValueError):
                    continue
                kind = operation_kind_for_fault_type(
                    row.get("fault_type")
                ) or str(row.get("operation_kind") or "program")
                planned_mode = point_mode_map.get("{}:{}".format(kind, point))
                if planned_mode is None:
                    continue
                observed_mode = row.get(mode_field)
                if observed_mode is not None and str(observed_mode) != planned_mode:
                    raise RuntimeError(
                        "runtime torn-word mode {!r} disagrees with planned mode "
                        "{!r} for component {!r} {} cut {}".format(
                            observed_mode,
                            planned_mode,
                            comp_name,
                            kind,
                            point,
                        )
                    )
                row[mode_field] = planned_mode

        # Parent-level state relations consume an aggregate ``components``
        # snapshot.  Keep them out of component-local checks; they are
        # evaluated after controls and faulted component states are joined.
        original_invariants = comp_profile.invariants
        relation_enabled = (
            "state_relations" in original_invariants
            or "strict" in original_invariants
        )
        component_invariants: List[str] = []
        for invariant in original_invariants:
            if invariant == "state_relations":
                continue
            if invariant == "strict" and relation_enabled:
                component_invariants.extend(
                    fn.__name__.replace("check_", "", 1)
                    for fn in default_invariants("strict")
                    if fn is not check_state_relations
                )
            else:
                component_invariants.append(invariant)
        comp_profile.invariants = component_invariants
        try:
            annotate_result_checks(
                comp_results,
                comp_profile,
                repo_root=repo_root,
                write_spans=load_normalized_write_spans(
                    trace_file,
                    flash_base_for_profile(comp_profile),
                    comp_profile.memory.write_granularity,
                    getattr(comp_profile.memory, "trace_address_map", None),
                ),
            )
        finally:
            comp_profile.invariants = original_invariants

        # Store per-component summary.
        comp_summary = summarize_runtime_sweep(
            comp_results,
            total_writes=comp_max_writes,
            profile=comp_profile,
            expected_fault_points=len(fault_points),
            planned_fault_types=(
                list(fault_types_list)
                if fault_types_list is not None
                else ["w"] * len(fault_points)
            ),
            planned_torn_word_modes=component_plan.torn_word_modes,
            not_requested_expected_points=component_not_requested_expected_points,
            require_expected_points=require_expected_points,
        )
        comp_summary["memory"] = merge_memory_snapshots(
            comp_summary.get("memory"),
            comp_memory.snapshot(),
        )
        if component_plan.secondary_stage_bounds:
            comp_summary["secondary_stage_bounds"] = component_plan.secondary_stage_bounds
        per_component_data[comp_name] = {
            "calibrated_writes": comp_max_writes,
            "fault_points_tested": len(fault_points),
            "fault_types_list": fault_types_list,
            "heuristic": component_plan.heuristic_summary,
            "summary": comp_summary,
            "results": comp_results,
        }
        _cleanup_generated_robot_vars(component_owned_robot_vars)

    # Combine each faulted component with independently observed clean
    # controls from every other component.  This remains a cross-run model,
    # but no outcome is fabricated from profile expectations.
    component_profiles_by_name = {
        config.name: component_profile
        for config, component_profile in zip(mc.components, component_profiles)
    }
    expected_combined_outcome = _expected_combined_outcome(component_profiles_by_name)
    observed_controls: Dict[str, Dict[str, Any]] = {}
    for comp_name, data in per_component_data.items():
        controls = [r for r in data["results"] if r.get("is_control")]
        if len(controls) != 1:
            raise RuntimeError(
                "component '{}' produced {} clean controls; exactly one is required".format(
                    comp_name, len(controls)
                )
            )
        outcome, slot = _effective_boot_result(controls[0])
        control_annotation = _multi_component_issue_annotation(
            controls[0],
            expected_outcome=component_profiles_by_name[comp_name].expect.control_outcome,
            combined_outcome="success",
            # Control findings are accounted for per component; do not turn
            # the parent classifier into a second control finding.
            combined_expected_outcome="success",
            relation_violations=[],
            require_fault=False,
        )
        observed_controls[comp_name] = {
            **_component_relation_record(
                controls[0],
                expected_outcome=component_profiles_by_name[comp_name].expect.control_outcome,
            ),
            **control_annotation,
            "boot_outcome": outcome,
            "boot_slot": slot,
            "faulted": False,
            "observed_control": True,
        }

    control_relation_record = {
        "combined_outcome": classify_multi_component_outcome(
            {
                name: {"boot_outcome": control.get("boot_outcome")}
                for name, control in observed_controls.items()
            }
        ),
        "per_component": observed_controls,
        "is_control": True,
        "expected_outcomes": {
            name: component_profiles_by_name[name].expect.control_outcome
            for name in observed_controls
        },
        "expected_combined_outcome": expected_combined_outcome,
    }
    control_relation_violations = _evaluate_component_state_relations(
        control_relation_record, profile
    )
    control_components_reliable = bool(
        observed_controls
        and all(item.get("reliable") is True for item in observed_controls.values())
    )
    control_component_issue = any(
        item.get("component_reliable") is True
        and item.get("component_issue") is True
        for item in observed_controls.values()
    )
    control_relation_findings = [
        item
        for item in control_relation_violations
        if isinstance(item, dict) and item.get("name") == "state_relations"
    ]
    control_relation_errors = [
        item
        for item in control_relation_violations
        if item not in control_relation_findings
    ]
    control_reliable = bool(
        control_components_reliable and not control_relation_errors
    )
    control_issue_sources = (
        (["component"] if control_component_issue else [])
        + (
            ["state_relation"]
            if control_reliable and control_relation_findings
            else []
        )
    )
    control_relation_record.update({
        "fault_injected": False,
        "component_reliable": control_components_reliable,
        "reliable": control_reliable,
        "component_issue": control_component_issue,
        "security_issue": bool(control_issue_sources),
        "issue_sources": control_issue_sources,
    })
    supporting_controls_reliable = bool(
        control_reliable
        and not control_component_issue
        and not control_relation_findings
    )

    for comp_name, data in per_component_data.items():
        for result in data["results"]:
            if result.get("is_control") or result.get("fault_injected") is not True:
                continue
            faulted_outcome, faulted_slot = _effective_boot_result(result)
            per_comp_outcomes = {
                name: dict(control)
                for name, control in observed_controls.items()
            }
            per_comp_outcomes[comp_name] = {
                **_component_relation_record(
                    result,
                    expected_outcome=component_profiles_by_name[comp_name].expect.control_outcome,
                ),
                "boot_outcome": faulted_outcome,
                "boot_slot": faulted_slot,
                "fault_at": result.get("fault_at"),
                "faulted": True,
                "observed_control": False,
            }
            combined_record = {
                    "faulted_component": comp_name,
                    "fault_at": result.get("fault_at"),
                    "fault_type": result.get("fault_type"),
                    "combined_outcome": classify_multi_component_outcome(
                        per_comp_outcomes
                    ),
                    "per_component": per_comp_outcomes,
                    "is_control": False,
                    "expected_outcomes": {
                        name: component_profiles_by_name[name].expect.control_outcome
                        for name in per_comp_outcomes
                    },
                    "expected_combined_outcome": expected_combined_outcome,
                }
            relation_violations = _evaluate_component_state_relations(
                combined_record, profile
            )
            if relation_violations:
                combined_record["invariant_violations"] = relation_violations
            combined_record.update(
                _multi_component_issue_annotation(
                    result,
                    expected_outcome=(
                        component_profiles_by_name[comp_name].expect.control_outcome
                    ),
                    combined_outcome=combined_record["combined_outcome"],
                    relation_violations=relation_violations,
                    require_fault=True,
                    component_control_reliable=bool(
                        observed_controls[comp_name].get("reliable") is True
                        and observed_controls[comp_name].get("component_issue") is False
                    ),
                    supporting_controls_reliable=supporting_controls_reliable,
                )
            )
            combined_results.append(combined_record)

    # Compute multi-component combined summary.
    total_combined = len(combined_results)
    split_brain_count = sum(
        1 for r in combined_results if r.get("combined_outcome") == "split_brain"
    )
    all_failed_count = sum(
        1 for r in combined_results if r.get("combined_outcome") == "all_failed"
    )
    success_count = sum(
        1 for r in combined_results if r.get("combined_outcome") == "success"
    )
    degraded_count = sum(
        1 for r in combined_results if r.get("combined_outcome") == "degraded"
    )
    state_relation_violation_count = sum(
        1
        for item in combined_results
        if any(
            isinstance(violation, dict)
            and violation.get("name") == "state_relations"
            for violation in (item.get("invariant_violations") or [])
        )
    )
    state_relation_control_violation_count = len(control_relation_findings)
    security_counts = _multi_component_security_counts(
        combined_results, control_relation_record
    )

    combined_summary = {
        "total_fault_points": total_combined,
        "total_fault_points_scope": (
            "reliable and unreliable combined component observations, one per "
            "injected component point; excludes the combined clean control"
        ),
        **security_counts,
        "split_brain": split_brain_count,
        "all_failed": all_failed_count,
        "success": success_count,
        "degraded": degraded_count,
        "state_relation_violations": state_relation_violation_count,
        "state_relation_control_violations": state_relation_control_violation_count,
        "split_brain_rate": (
            float(split_brain_count) / float(total_combined)
        ) if total_combined > 0 else 0.0,
    }
    combined_summary["point_counts"] = merge_point_counts(
        *(
            data.get("summary", {}).get("point_counts")
            for data in per_component_data.values()
        )
    )
    combined_summary["point_counts"]["sources"] = [
        "component:{}.runtime_sweep".format(name)
        for name in sorted(per_component_data)
    ]

    _progress(
        "Multi-component sweep complete: {} combined injected component points, "
        "{} split-brain combined outcomes ({:.1%})".format(
            total_combined,
            split_brain_count,
            combined_summary["split_brain_rate"],
        )
    )

    return {
        "multi_component": True,
        "fault_matrix": mc.fault_matrix,
        "components": [c.name for c in mc.components],
        "per_component": per_component_data,
        "combined_results": combined_results,
        "control_combined_result": control_relation_record,
        "control_state": observed_controls,
        "control_invariant_violations": control_relation_violations,
        "combined_summary": combined_summary,
    }


@dataclasses.dataclass
class MultiFaultPhaseResult:
    """Aggregated outputs from the multi-fault planning and execution phase."""
    plan: Optional[MultiFaultPlan] = None
    plan_data: Optional[Dict[str, Any]] = None
    results: Optional[List[Dict[str, Any]]] = None
    summary: Optional[Dict[str, Any]] = None


def bound_multi_fault_plan(plan, measure_stage, *, explicit, cap):
    """Resolve stage-relative indices before requesting any sequence."""
    sequences = []
    bounds = []
    seen = set()
    for sequence in plan.sequences:
        points = list(sequence)
        codes = list(getattr(sequence, "fault_types", None) or ["w"] * len(points))
        prefix = []
        for stage, (point, code) in enumerate(zip(points, codes), 1):
            kind = operation_kind_for_fault_type(code)
            if kind in ("program", "erase"):
                request = "mf" + "".join(":{}@{}".format(p, c) for p, c in prefix)
                measured = int(measure_stage(request)[kind])
                stage_cap = cap[kind] if isinstance(cap, dict) else cap
                limit = measured if explicit or stage == 1 else min(measured, stage_cap)
                bound = {
                    "stage": stage, "prefix": request, "operation": kind,
                    "measured": measured, "cap": None if explicit or stage == 1 else stage_cap,
                    "planned_range": limit,
                }
                if bound not in bounds:
                    bounds.append(bound)
                if explicit and point >= measured:
                    raise ProfileError(
                        "multi-fault stage {}: {} index {} is outside measured count {}".format(
                            stage, kind, point, measured
                        )
                    )
                if not explicit:
                    if stage == 1 and point >= measured:
                        raise ProfileError(
                            "multi-fault stage 1: {} index {} is outside measured count {}".format(
                                kind, point, measured
                            )
                        )
                    if limit == 0:
                        break
                    points[stage - 1] = min(point, limit - 1)
            prefix.append((points[stage - 1], code))
        else:
            key = (tuple(points), tuple(codes))
            if key not in seen:
                seen.add(key)
                sequences.append(AnnotatedSequence(
                    fault_points=points,
                    fault_types=codes,
                    rationale=getattr(sequence, "rationale", ""),
                    selection_basis=getattr(sequence, "selection_basis", None),
                ))
    diagnostics = dict(plan.diagnostics)
    diagnostics["secondary_stage_bounds"] = bounds
    return dataclasses.replace(plan, sequences=sequences, diagnostics=diagnostics)


def run_multi_fault_phase(
    *,
    profile: ProfileConfig,
    sweep_results: List[Dict[str, Any]],
    repo_root: Path,
    renode_test: str,
    robot_suite: str,
    robot_vars: List[str],
    work_dir: Path,
    renode_remote_server_dir: Optional[str],
    num_workers: int,
    max_batch_points: int,
    max_writes: int,
    no_hash_bypass: bool = False,
    explain_only: bool = False,
    keep_run_artifacts: bool = False,
    profile_initial_state_name: Optional[str] = None,
    trace_file: Optional[str] = None,
    profile_strict: bool = False,
    profile_strict_root: Optional[Path] = None,
    evaluation_mode: Optional[str] = None,
    stage_measurements: Optional[Dict[str, Any]] = None,
    audit_session: Optional[Any] = None,
) -> MultiFaultPhaseResult:
    """Plan and optionally execute multi-fault sequences.

    Returns a :class:`MultiFaultPhaseResult` with plan, execution results,
    and summary.  If the multi-fault config is disabled, returns an empty
    result with all fields ``None``.
    """
    from result_checks import annotate_result_checks  # avoid circular import

    out = MultiFaultPhaseResult()
    mf_config = profile.fault_sweep.multi_fault
    if not mf_config.enabled:
        return out
    stage_mode = evaluation_mode or profile.fault_sweep.evaluation_mode or "execute"

    expected_outcome = "success"
    if getattr(profile.expect, "control_outcome", None):
        expected_outcome = profile.expect.control_outcome
    interesting_pts = _interesting_multi_fault_points(
        sweep_results, expected_outcome
    )
    interesting_fps = [p.fault_at for p in interesting_pts]
    point_provenance: Dict[int, Dict[str, Any]] = {
        p.fault_at: {
            "reason": p.reason,
            "boot_outcome": p.boot_outcome,
            "fault_address": p.fault_address,
        }
        for p in interesting_pts
    }
    print(
        "Multi-fault: {} interesting points from single-fault sweep "
        "(strategy={}, max_pairs={}).".format(
            len(interesting_fps), mf_config.strategy, mf_config.max_pairs,
        ),
        file=sys.stderr,
    )

    mf_plan = generate_multi_fault_sequences(
        strategy=mf_config.strategy,
        interesting_points=interesting_fps,
        max_faults_per_run=mf_config.max_faults_per_run,
        max_pairs=mf_config.max_pairs,
        explicit_sequences=mf_config.sequences or None,
        explicit_stage_types=getattr(mf_config, "sequence_stage_types", None),
        seed=mf_config.seed,
        fallback_strategy=mf_config.fallback_strategy,
        fallback_points=[
            int(r.get("fault_at", 0))
            for r in sweep_results
            if r.get("fault_injected", False) and not r.get("is_control", False)
        ],
        point_provenance=point_provenance,
    )
    if mf_config.strategy != "explicit":
        # Each stage runs as the fault type of the single-fault result(s)
        # that selected its point.  Explicit sequences name no type and stay
        # power loss.
        point_fault_types: Dict[int, set] = {}
        if mf_plan.diagnostics.get("fallback_used"):
            for r in sweep_results:
                if r.get("fault_injected", False) and not r.get("is_control", False):
                    point_fault_types.setdefault(int(r.get("fault_at", 0)), set()).add(
                        multi_fault_stage_code(r.get("fault_type"))
                    )
        else:
            for p in interesting_pts:
                point_fault_types.setdefault(p.fault_at, set()).update(p.fault_types)
        mf_plan = assign_multi_fault_stage_types(
            mf_plan, point_fault_types, mf_config.max_pairs,
        )
    if not explain_only:
        stage_measurements = {} if stage_measurements is None else stage_measurements
        stage_caps = {"program": max_writes, "erase": 0}
        for row in sweep_results:
            if row.get("fault_injected") and not row.get("is_control"):
                kind = operation_kind_for_fault_type(multi_fault_stage_code(row.get("fault_type")))
                if kind in stage_caps:
                    stage_caps[kind] = max(stage_caps[kind], int(row["fault_at"]) + 1)
        mf_plan = bound_multi_fault_plan(
            mf_plan,
            secondary_stage_measurer(
                cache=stage_measurements, audit_session=audit_session,
                repo_root=repo_root, renode_test=renode_test, robot_suite=robot_suite,
                profile=profile, robot_vars=robot_vars,
                work_dir=work_dir / "multi_fault_calibration",
                renode_remote_server_dir=renode_remote_server_dir,
                evaluation_mode=stage_mode,
                no_hash_bypass=no_hash_bypass,
                profile_initial_state_name=profile_initial_state_name,
                profile_strict=profile_strict, profile_strict_root=profile_strict_root,
            ),
            explicit=mf_config.strategy == "explicit", cap=stage_caps,
        )
    out.plan = mf_plan
    out.plan_data = multi_fault_plan_summary(mf_plan)
    print(
        "Multi-fault plan: {} sequences generated.".format(
            len(mf_plan.sequences)
        ),
        file=sys.stderr,
    )

    if explain_only and out.plan_data is not None:
        out.plan_data["execution_skipped"] = True
        out.plan_data["interesting_point_provenance"] = [
            dataclasses.asdict(p) for p in interesting_pts
        ]
        print(
            json.dumps(
                {"multi_fault_plan": out.plan_data}, indent=2, sort_keys=True,
            ),
            file=sys.stderr,
        )
        return out

    if not mf_plan.sequences:
        out.results = []
        out.summary = summarize_runtime_sweep(
            [],
            total_writes=max_writes,
            profile=profile,
            expected_fault_points=0,
            expected_control_points=0,
        )
        out.summary["plan_empty"] = True
        out.summary["plan_empty_reason"] = (
            mf_plan.diagnostics.get("reason")
            or mf_plan.diagnostics.get("primary_reason")
            or "multi-fault planner generated no sequences"
        )
        return out

    multi_fault_points = [seq[0] for seq in mf_plan.sequences]
    multi_fault_types = [
        encode_multi_fault_sequence(seq) for seq in mf_plan.sequences
    ]
    _mf_rationale_lookup: Dict[str, str] = {}
    for _seq_obj in mf_plan.sequences:
        if isinstance(_seq_obj, AnnotatedSequence):
            _mf_key = encode_multi_fault_sequence(_seq_obj)
            _mf_rationale_lookup[_mf_key] = _seq_obj.rationale

    mf_wall_t0 = _time_mod.time()
    out.results = run_runtime_sweep(
        repo_root=repo_root,
        renode_test=renode_test,
        robot_suite=robot_suite,
        profile=profile,
        fault_points=multi_fault_points,
        robot_vars=robot_vars,
        work_dir=work_dir / "multi_fault",
        renode_remote_server_dir=renode_remote_server_dir,
        include_control=False,
        num_workers=num_workers,
        evaluation_mode=stage_mode,
        audit_session=audit_session,
        max_batch_points=max_batch_points,
        trace_file=None,
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        fault_types_list=multi_fault_types,
        keep_run_artifacts=keep_run_artifacts,
        no_hash_bypass=no_hash_bypass,
        profile_initial_state_name=profile_initial_state_name,
        profile_strict=profile_strict,
        profile_strict_root=profile_strict_root,
    )

    mf_wall_s = _time_mod.time() - mf_wall_t0

    for mf_r in out.results:
        ft = mf_r.get("fault_type", "")
        if isinstance(ft, str) and ft.startswith("mf:"):
            try:
                mf_r["fault_sequence"] = decode_multi_fault_sequence(ft)
                mf_r["fault_stage_types"] = [
                    _fault_type_label(code)
                    for code in decode_multi_fault_stage_types(ft)
                ]
            except (ValueError, TypeError):
                pass
            _rat = _mf_rationale_lookup.get(ft)
            if _rat:
                mf_r["sequence_rationale"] = _rat

    annotate_result_checks(
        out.results,
        profile,
        repo_root=repo_root,
        write_spans=load_normalized_write_spans(
            trace_file,
            flash_base_for_profile(profile),
            profile.memory.write_granularity,
            getattr(profile.memory, "trace_address_map", None),
        ),
    )
    out.summary = summarize_runtime_sweep(
        out.results,
        total_writes=max_writes,
        profile=profile,
        expected_fault_points=len(multi_fault_points),
        expected_control_points=0,
        planned_fault_types=multi_fault_types,
    )
    out.summary["wall_time_s"] = round(mf_wall_s, 1)
    print(
        "Multi-fault sweep completed: {} sequences in {:.1f}s "
        "({:.0f}ms/sequence avg)".format(
            len(multi_fault_points), mf_wall_s,
            (mf_wall_s * 1000 / len(multi_fault_points))
            if multi_fault_points else 0,
        ),
        file=sys.stderr,
    )
    return out

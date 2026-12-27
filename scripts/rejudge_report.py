# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Re-evaluate saved audit report rows against a profile without booting Renode."""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from audit_report import (
    assemble_audit_verdict,
    finalize_runtime_sweep_summary,
    normalize_legacy_mram_fault_evidence_row,
    ownership_plan_for_report,
    summarize_runtime_sweep,
)
from fault_classification import (
    classify_failure_class,
    result_has_initial_timeout,
    result_is_infrastructure_error,
    result_is_skipped,
)
from profile_loader import (
    ExpectConfig,
    ProfileConfig,
    format_profile_warnings_as_lines,
    load_profile,
)
from report_security_status import attach_security_aggregate
from result_checks import (
    UNCORRECTABLE_CUT_WORD_FINDING,
    _invariant_finding_codes,
    annotate_result_checks,
)


class RejudgeError(ValueError):
    """Raised when a saved report lacks the evidence required for rejudging."""


_BOOTED_OUTCOMES = frozenset({
    "success",
    "previous_image",
    "wrong_image",
    "checks_failed",
    "memory_checks_unmet",
})

_SEMANTIC_INVARIANTS = frozenset({
    "state_relations",
    "durable_records",
    "durable_monotonic",
    "durable_sequence",
    "atomic_commit",
    "no_partial_record",
    "state_continuity",
    "key_value_integrity",
})

_STALE_DERIVED_ROW_FIELDS = (
    "effective_outcome",
    "effective_failed_checks",
    "failed_checks_detail",
    "invariant_violations",
    "invariant_evaluation_errors",
    "semantic_assertion_failures",
    "semantic_observation_failures",
    "metadata_delta_violations",
    "known_finding",
    "known_findings",
    "known_finding_class",
    "known_finding_classes",
)


def _row_label(row: Any, index: int, *, section: str = "runtime_sweep_results") -> str:
    base = "{}[{}]".format(section, index)
    if not isinstance(row, Mapping):
        return base
    tags: List[str] = []
    point_id = row.get("point_id")
    if point_id:
        tags.append(str(point_id))
    elif row.get("is_control"):
        tags.append("control")
    elif row.get("fault_at") is not None:
        ft = str(row.get("fault_type") or "w")
        tags.append("{}[{}]".format(ft, row.get("fault_at")))
    state_id = row.get("state_identity")
    if not state_id and isinstance(row.get("recovery_state_search"), Mapping):
        state_id = row["recovery_state_search"].get("state_identity")
    if state_id:
        tags.append("state={}".format(str(state_id)[:12]))
    if tags:
        return "{} ({})".format(base, ", ".join(tags))
    return base


def _parse_int_value(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text, 0)
        except ValueError:
            return None
    return None


def _row_has_semantic_state(row: Mapping[str, Any]) -> bool:
    if isinstance(row.get("semantic_state"), Mapping):
        return True
    if isinstance(row.get("fault_semantic_state"), Mapping):
        return True
    cycles = row.get("boot_cycles")
    if isinstance(cycles, list):
        for cycle in cycles:
            if isinstance(cycle, Mapping) and isinstance(cycle.get("semantic_state"), Mapping):
                return True
    return False


def _memory_check_holds(actual: int, op: str, expected: Optional[int], mask: int) -> bool:
    masked = int(actual) & int(mask)
    if op == "nonzero":
        return masked != 0
    if expected is None:
        return False
    target = int(expected) & int(mask)
    if op == "eq":
        return masked == target
    if op == "ne":
        return masked != target
    if op == "ge":
        return masked >= target
    if op == "le":
        return masked <= target
    return False


def _match_observed_memory_check(
    check: Any,
    check_index: int,
    observed_list: List[Mapping[str, Any]],
) -> Optional[Mapping[str, Any]]:
    # Prefer exact address or symbol match; fall back to index match.
    target_addr = getattr(check, "address", None)
    target_sym = getattr(check, "symbol", None)
    for item in observed_list:
        if not isinstance(item, Mapping):
            continue
        if target_sym is not None and item.get("symbol") == target_sym:
            return item
        if target_addr is not None:
            obs_addr = _parse_int_value(item.get("address"))
            if obs_addr is not None and obs_addr == int(target_addr):
                return item
    for item in observed_list:
        if isinstance(item, Mapping) and item.get("index") == check_index:
            return item
    if 0 <= check_index < len(observed_list) and isinstance(observed_list[check_index], Mapping):
        return observed_list[check_index]
    return None


_PRESERVED_RUNTIME_FAULT_CLASSES = frozenset({
    "writeback_buffer_loss",
    "incomplete",
    "infrastructure_error",
    "skipped",
})


def _row_is_state_mode(
    row: Mapping[str, Any],
    *,
    report_state_mode: bool = False,
) -> bool:
    if report_state_mode:
        return True
    signals = row.get("signals")
    if not isinstance(signals, Mapping):
        return False
    has_state_keys = "vector_base" in signals and "vector_valid" in signals
    has_exec_keys = any(
        signals.get(k) is not None for k in ("vtor", "vtor_final", "vtor_ok", "pc", "pc_ok")
    )
    return has_state_keys and not has_exec_keys


def _sync_rejudged_outcome_fields(row: Dict[str, Any], new_outcome: str) -> None:
    """Propagate a rejudged ``boot_outcome`` to derived outcome fields on the row."""
    row["boot_outcome"] = new_outcome
    if "initial_boot_outcome" in row:
        row["initial_boot_outcome"] = new_outcome
    if "final_boot_outcome" in row:
        row["final_boot_outcome"] = new_outcome
    mba = row.get("multi_boot_analysis")
    if isinstance(mba, dict) and "final_outcome" in mba:
        mba["final_outcome"] = new_outcome


def _validate_and_reapply_row(
    row: Dict[str, Any],
    index: int,
    profile: ProfileConfig,
    *,
    section: str = "runtime_sweep_results",
    had_original_observation_failures: bool = False,
    report_state_mode: bool = False,
) -> bool:
    label = _row_label(row, index, section=section)
    if not isinstance(row, dict):
        raise RejudgeError("cannot rejudge {}: row must be a mapping".format(label))
    if "signals" not in row or not isinstance(row.get("signals"), dict):
        raise RejudgeError(
            "cannot rejudge {}: missing required field 'signals'".format(label)
        )
    if (
        result_is_skipped(row)
        or result_has_initial_timeout(row)
        or result_is_infrastructure_error(row)
    ):
        return False

    boot_outcome = row.get("boot_outcome")
    if not isinstance(boot_outcome, str) or not boot_outcome.strip():
        raise RejudgeError(
            "cannot rejudge {}: missing required field 'boot_outcome'".format(label)
        )
    orig_outcome_norm = boot_outcome.strip().lower()
    outcome_norm = orig_outcome_norm
    booted = outcome_norm in _BOOTED_OUTCOMES
    signals = row["signals"]
    sc = profile.success_criteria
    state_mode = _row_is_state_mode(row, report_state_mode=report_state_mode)

    # Re-apply success_criteria against recorded signals and refuse when required
    # evidence for an enabled criterion is absent.
    criteria_flipped_fail: List[str] = []
    criteria_checked: List[Tuple[str, bool, Optional[bool]]] = []

    if sc.marker_address is not None:
        has_marker_actual = "marker_actual" in signals and signals.get("marker_actual") is not None
        has_marker_ok = "marker_ok" in signals and signals.get("marker_ok") is not None
        if not has_marker_actual and not has_marker_ok:
            if not (state_mode and not booted):
                raise RejudgeError(
                    "cannot rejudge {}: missing required field 'signals.marker_ok' "
                    "(or 'signals.marker_actual') for success_criteria.marker_address".format(
                        label
                    )
                )
        else:
            prev_ok = bool(signals["marker_ok"]) if has_marker_ok else None
            if has_marker_actual and sc.marker_value is not None:
                actual_val = _parse_int_value(signals.get("marker_actual"))
                if actual_val is None:
                    raise RejudgeError(
                        "cannot rejudge {}: invalid 'signals.marker_actual' value {!r}".format(
                            label, signals.get("marker_actual")
                        )
                    )
                new_ok = actual_val == int(sc.marker_value)
                signals["marker_ok"] = new_ok
            else:
                new_ok = bool(signals["marker_ok"])
            criteria_checked.append(("marker", new_ok, prev_ok))
            if not new_ok:
                criteria_flipped_fail.append("marker")

    if sc.vtor_in_slot:
        has_vtor = (
            ("vtor_final" in signals and signals.get("vtor_final") is not None)
            or ("vtor" in signals and signals.get("vtor") is not None)
        )
        has_vtor_ok = "vtor_ok" in signals and signals.get("vtor_ok") is not None
        has_state_vector = (
            state_mode
            and signals.get("vector_base") is not None
            and "vector_valid" in signals
            and signals.get("vector_valid") is not None
        )
        if not has_vtor and not has_vtor_ok and not has_state_vector:
            raise RejudgeError(
                "cannot rejudge {}: missing required field 'signals.vtor_ok' "
                "(or 'signals.vtor') for success_criteria.vtor_in_slot".format(label)
            )
        if has_vtor:
            prev_ok = bool(signals["vtor_ok"]) if has_vtor_ok else None
            raw_vtor = signals.get("vtor_final")
            if raw_vtor is None:
                raw_vtor = signals.get("vtor")
            vtor_val = _parse_int_value(raw_vtor)
            if vtor_val is None:
                raise RejudgeError(
                    "cannot rejudge {}: invalid 'signals.vtor' value {!r}".format(
                        label, raw_vtor
                    )
                )
            slots = getattr(getattr(profile, "memory", None), "slots", {}) or {}
            if sc.vtor_in_slot == "any":
                new_ok = any(
                    slot.base <= vtor_val < slot.base + slot.size
                    for slot in slots.values()
                )
            elif sc.vtor_in_slot in slots:
                slot = slots[sc.vtor_in_slot]
                new_ok = slot.base <= vtor_val < slot.base + slot.size
                if new_ok and sc.vector_table_offset:
                    new_ok = (vtor_val - slot.base) == int(sc.vector_table_offset)
            else:
                new_ok = bool(signals.get("vtor_ok", False))
            signals["vtor_ok"] = new_ok
        elif has_vtor_ok:
            prev_ok = bool(signals["vtor_ok"])
            new_ok = prev_ok
        else:
            # State mode records vector_base / vector_valid rather than CPU VTOR.
            prev_ok = bool(signals.get("vector_valid"))
            vtor_val = _parse_int_value(signals.get("vector_base"))
            if vtor_val is None:
                raise RejudgeError(
                    "cannot rejudge {}: invalid 'signals.vector_base' value {!r}".format(
                        label, signals.get("vector_base")
                    )
                )
            slots = getattr(getattr(profile, "memory", None), "slots", {}) or {}
            if not prev_ok:
                new_ok = False
            elif sc.vtor_in_slot == "any":
                new_ok = any(
                    slot.base <= vtor_val < slot.base + slot.size
                    for slot in slots.values()
                )
            elif sc.vtor_in_slot in slots:
                slot = slots[sc.vtor_in_slot]
                new_ok = slot.base <= vtor_val < slot.base + slot.size
                if new_ok and sc.vector_table_offset:
                    new_ok = (vtor_val - slot.base) == int(sc.vector_table_offset)
            else:
                new_ok = False
        criteria_checked.append(("vtor", new_ok, prev_ok))
        if not new_ok:
            criteria_flipped_fail.append("vtor")

    if sc.pc_in_slot:
        has_pc = "pc" in signals and signals.get("pc") is not None
        has_pc_ok = "pc_ok" in signals and signals.get("pc_ok") is not None
        has_state_reset = (
            state_mode
            and signals.get("vector_reset") is not None
            and "vector_valid" in signals
            and signals.get("vector_valid") is not None
        )
        if not has_pc and not has_pc_ok and not has_state_reset:
            raise RejudgeError(
                "cannot rejudge {}: missing required field 'signals.pc_ok' "
                "(or 'signals.pc') for success_criteria.pc_in_slot".format(label)
            )
        if has_pc:
            prev_ok = bool(signals["pc_ok"]) if has_pc_ok else None
            pc_val = _parse_int_value(signals.get("pc"))
            slots = getattr(getattr(profile, "memory", None), "slots", {}) or {}
            if pc_val is not None and sc.pc_in_slot in slots:
                slot = slots[sc.pc_in_slot]
                new_ok = slot.base <= pc_val < slot.base + slot.size
                signals["pc_ok"] = new_ok
            else:
                new_ok = bool(signals.get("pc_ok", False))
        elif has_pc_ok:
            prev_ok = bool(signals["pc_ok"])
            new_ok = prev_ok
        else:
            # State mode records the reset vector entry rather than live CPU PC.
            prev_ok = bool(signals.get("vector_valid"))
            reset_vec = _parse_int_value(signals.get("vector_reset"))
            if reset_vec is None:
                raise RejudgeError(
                    "cannot rejudge {}: invalid 'signals.vector_reset' value {!r}".format(
                        label, signals.get("vector_reset")
                    )
                )
            reset_pc = reset_vec & ~1
            slots = getattr(getattr(profile, "memory", None), "slots", {}) or {}
            if not prev_ok:
                new_ok = False
            elif sc.pc_in_slot == "any":
                new_ok = any(
                    slot.base <= reset_pc < slot.base + slot.size
                    for slot in slots.values()
                )
            elif sc.pc_in_slot in slots:
                slot = slots[sc.pc_in_slot]
                new_ok = slot.base <= reset_pc < slot.base + slot.size
            else:
                new_ok = False
        criteria_checked.append(("pc", new_ok, prev_ok))
        if not new_ok:
            criteria_flipped_fail.append("pc")

    if sc.memory_checks:
        success_checks = signals.get("success_checks")
        if not isinstance(success_checks, dict):
            success_checks = row.get("success_checks")
        observed_mc = (
            success_checks.get("memory_checks")
            if isinstance(success_checks, dict)
            and isinstance(success_checks.get("memory_checks"), list)
            else None
        )
        has_mc_ok = "memory_checks_ok" in signals and signals.get("memory_checks_ok") is not None
        has_failed_mc = isinstance(signals.get("failed_memory_checks"), list) or isinstance(
            row.get("failed_memory_checks"), list
        )
        if observed_mc is None and not has_mc_ok and not has_failed_mc:
            raise RejudgeError(
                "cannot rejudge {}: missing required field 'signals.memory_checks_ok' "
                "(or 'success_checks.memory_checks') for success_criteria.memory_checks".format(
                    label
                )
            )
        prev_mc_ok = bool(signals["memory_checks_ok"]) if has_mc_ok else None
        if observed_mc is not None:
            recomputed_checks = []
            failed_mc = []
            for mc_idx, check in enumerate(sc.memory_checks):
                matched_obs = _match_observed_memory_check(check, mc_idx, observed_mc)
                if matched_obs is None or "actual" not in matched_obs or matched_obs.get("actual") is None:
                    raise RejudgeError(
                        "cannot rejudge {}: missing required field "
                        "'success_checks.memory_checks[{}].actual' for configured memory_check".format(
                            label, mc_idx
                        )
                    )
                actual_int = _parse_int_value(matched_obs.get("actual"))
                if actual_int is None:
                    raise RejudgeError(
                        "cannot rejudge {}: invalid 'success_checks.memory_checks[{}].actual' value {!r}".format(
                            label, mc_idx, matched_obs.get("actual")
                        )
                    )
                ok = _memory_check_holds(
                    actual_int,
                    str(check.op),
                    check.expected_value,
                    int(check.mask),
                )
                entry = dict(matched_obs)
                entry["index"] = mc_idx
                entry["op"] = str(check.op)
                entry["mask"] = int(check.mask)
                if check.expected_value is not None:
                    entry["expected"] = int(check.expected_value)
                entry["ok"] = ok
                recomputed_checks.append(entry)
                if not ok:
                    failed_mc.append(entry)
            if isinstance(success_checks, dict):
                success_checks["memory_checks"] = recomputed_checks
            signals["memory_checks_ok"] = len(failed_mc) == 0
            if failed_mc:
                signals["failed_memory_checks"] = failed_mc
                row["failed_memory_checks"] = failed_mc
            else:
                signals.pop("failed_memory_checks", None)
                row.pop("failed_memory_checks", None)
            new_mc_ok = len(failed_mc) == 0
        else:
            new_mc_ok = bool(signals.get("memory_checks_ok", not has_failed_mc))
        criteria_checked.append(("memory_checks", new_mc_ok, prev_mc_ok))
        if not new_mc_ok:
            criteria_flipped_fail.append("memory_checks")

    if sc.config_checks:
        success_checks = signals.get("success_checks") or row.get("success_checks")
        if (
            "config_checks_ok" not in signals
            and not (isinstance(success_checks, dict) and "config_checks" in success_checks)
        ):
            raise RejudgeError(
                "cannot rejudge {}: missing required field 'signals.config_checks_ok' "
                "(or 'success_checks.config_checks') for success_criteria.config_checks".format(
                    label
                )
            )

    if sc.bootloader_integrity and booted:
        success_checks = signals.get("success_checks") or row.get("success_checks")
        if (
            "bootloader_integrity_ok" not in signals
            and not (
                isinstance(success_checks, dict)
                and "bootloader_integrity" in success_checks
            )
        ):
            raise RejudgeError(
                "cannot rejudge {}: missing required field 'signals.bootloader_integrity_ok' "
                "for success_criteria.bootloader_integrity".format(label)
            )

    if (sc.image_hash or sc.allowed_images) and booted:
        image_keys = (
            "image_hash_actual",
            "image_hash_match",
            "matched_image",
            "matched_allowed_image",
            "content_criteria_ok",
        )
        if not any(signals.get(k) is not None for k in image_keys):
            raise RejudgeError(
                "cannot rejudge {}: missing required field 'signals.image_hash_match' "
                "(or 'signals.matched_image') for success_criteria.image_hash".format(
                    label
                )
            )
        matched_name = signals.get("matched_image") or signals.get("image_hash_match")
        if matched_name is not None and sc.allowed_images:
            allowed_set = set(sc.allowed_images)
            if sc.expected_image:
                allowed_set.add(sc.expected_image)
            matched_str = str(matched_name)
            if matched_str in allowed_set:
                signals["matched_allowed_image"] = matched_str
                signals["content_criteria_ok"] = True
                if outcome_norm in ("previous_image", "wrong_image"):
                    _sync_rejudged_outcome_fields(row, "success")
                    outcome_norm = "success"
            else:
                signals.pop("matched_allowed_image", None)
                signals["content_criteria_ok"] = False
                if outcome_norm == "success":
                    prev_img = sc.previous_image or "exec"
                    new_out = "previous_image" if matched_str == prev_img else "wrong_image"
                    _sync_rejudged_outcome_fields(row, new_out)
                    outcome_norm = new_out

    if sc.approved_image_running is not None and booted:
        if (
            signals.get("approved_image_running") is None
            and row.get("approved_image_running") is None
        ):
            raise RejudgeError(
                "cannot rejudge {}: missing required field 'signals.approved_image_running' "
                "for success_criteria.approved_image_running".format(label)
            )

    if sc.otadata_expect and booted and "otadata_expect_ok" not in signals:
        raise RejudgeError(
            "cannot rejudge {}: missing required field 'signals.otadata_expect_ok' "
            "for success_criteria.otadata_expect".format(label)
        )

    if getattr(profile.security_policy, "anti_rollback", False) and booted:
        if "anti_rollback_ok" not in signals and "anti_rollback" not in signals:
            raise RejudgeError(
                "cannot rejudge {}: missing required field 'signals.anti_rollback_ok' "
                "for security_policy.anti_rollback".format(label)
            )

    # Check metadata_delta evidence if configured on profile.
    md = getattr(getattr(profile, "memory", None), "metadata_delta", None)
    if md is not None and getattr(md, "fields", None) and booted:
        if not isinstance(signals.get("metadata_delta"), dict):
            raise RejudgeError(
                "cannot rejudge {}: missing required field 'signals.metadata_delta' "
                "for memory.metadata_delta".format(label)
            )

    # Check semantic_state evidence when semantic checks/invariants are configured
    # and the original report had no observation failures recorded for this row.
    needs_semantic = bool(profile.semantic_assertions) or any(
        inv in _SEMANTIC_INVARIANTS for inv in (profile.invariants or ())
    )
    if (
        needs_semantic
        and outcome_norm == "success"
        and not had_original_observation_failures
        and not _row_has_semantic_state(row)
    ):
        raise RejudgeError(
            "cannot rejudge {}: missing required field 'semantic_state' "
            "for configured semantic checks/invariants".format(label)
        )

    # Reconcile boot_outcome only when a re-evaluated criterion actually flipped.
    any_flipped = any(
        prev is not None and new != prev
        for _name, new, prev in criteria_checked
    )
    if any_flipped:
        if criteria_flipped_fail:
            if criteria_flipped_fail == ["memory_checks"] and outcome_norm == "success":
                _sync_rejudged_outcome_fields(row, "memory_checks_unmet")
                outcome_norm = "memory_checks_unmet"
            elif outcome_norm == "success":
                _sync_rejudged_outcome_fields(row, "criteria_unmet")
                outcome_norm = "criteria_unmet"
        elif outcome_norm in ("memory_checks_unmet", "criteria_unmet"):
            _sync_rejudged_outcome_fields(row, "success")
            outcome_norm = "success"

    # The boot_registers_match invariant is what compares the expected register
    # values, with signals.boot_register_snapshot and only on a row whose
    # boot_outcome is success.  The outcome as rejudged above therefore decides
    # whether the row has to hold the snapshot.  A profile that sets the values
    # loads only with that invariant selected, by name or by the strict preset.
    # The invariant compares each of the row's boot cycles the same way, by the
    # outcome the cycle recorded.
    if sc.boot_register_values:
        boots = [("signals", row.get("boot_outcome"), signals)]
        cycles = row.get("boot_cycles")
        if isinstance(cycles, list):
            boots.extend(
                (
                    "boot_cycles[{}].signals".format(cycle_index),
                    cycle.get("boot_outcome"),
                    cycle.get("signals"),
                )
                for cycle_index, cycle in enumerate(cycles)
                if isinstance(cycle, Mapping)
            )
        for field, outcome, boot_signals in boots:
            if str(outcome) == "success" and not (
                isinstance(boot_signals, Mapping)
                and isinstance(boot_signals.get("boot_register_snapshot"), dict)
            ):
                raise RejudgeError(
                    "cannot rejudge {}: missing required field "
                    "'{}.boot_register_snapshot' for "
                    "success_criteria.boot_register_values".format(label, field)
                )
    return outcome_norm != orig_outcome_norm


def _clear_stale_row_annotations(row: Dict[str, Any], *, outcome_changed: bool = False) -> bool:
    """Clear stale derived check annotations and return whether ``fault_class`` should be recomputed."""
    if not isinstance(row, dict):
        return False
    # Collect finding codes previously added by invariants or cut-word attribution
    # so re-running annotate_result_checks recomputes them cleanly without duplicates
    # or stale leftovers, while preserving any runtime-emitted codes.
    prior_derived_codes = set(_invariant_finding_codes(row))
    prior_derived_codes.add(UNCORRECTABLE_CUT_WORD_FINDING)
    if isinstance(row.get("finding_codes"), list):
        kept_codes = [
            code for code in row["finding_codes"]
            if str(code) not in prior_derived_codes
        ]
        if kept_codes:
            row["finding_codes"] = kept_codes
        else:
            row.pop("finding_codes", None)
    for field in _STALE_DERIVED_ROW_FIELDS:
        row.pop(field, None)
    had_fault_class = "fault_class" in row
    raw_fc = str(row.get("fault_class") or "").strip().lower()
    if outcome_changed or (had_fault_class and raw_fc not in _PRESERVED_RUNTIME_FAULT_CLASSES):
        row.pop("fault_class", None)
        return True
    return False


def _saved_mapping(container: Any, key: str) -> Optional[Dict[str, Any]]:
    value = container.get(key) if isinstance(container, Mapping) else None
    return dict(value) if isinstance(value, Mapping) else None


def _saved_rows(container: Any, key: str) -> Optional[List[Dict[str, Any]]]:
    value = container.get(key) if isinstance(container, Mapping) else None
    if not isinstance(value, list):
        return None
    return [dict(item) for item in value if isinstance(item, Mapping)]


def _unavailable_verdict_inputs(
    report_data: Mapping[str, Any],
    summary: Mapping[str, Any],
    profile: ProfileConfig,
) -> List[Dict[str, str]]:
    """Name the verdict inputs this saved report cannot supply.

    An audit stores every input of ``assemble_audit_verdict``.  A report
    written before an input was recorded, or stripped of one, leaves the
    matching check unknown; it is reported, never assumed to have passed.
    """
    unavailable: List[Dict[str, str]] = []

    def _missing(name: str, reason: str) -> None:
        unavailable.append({"input": name, "reason": reason})

    # A rejudged report keeps the inputs its source could not supply.
    saved_causes = summary.get("verdict_causes")
    carried = set()
    if isinstance(saved_causes, list):
        for cause in saved_causes:
            if isinstance(cause, Mapping) and cause.get("id") == "verdict_input_missing":
                carried.update(str(item) for item in cause.get("inputs") or ())

    for name, rows_key in (
        ("state_fuzz", "state_fuzz_results"),
        ("fuzz_crash", "fuzz_crash_results"),
    ):
        has_summary = isinstance(summary.get(name), Mapping)
        has_rows = isinstance(report_data.get(rows_key), list)
        if has_summary and not has_rows:
            _missing(rows_key, "summary.{} is present without its result rows".format(name))
        elif has_rows and not has_summary:
            _missing(
                "summary.{}".format(name),
                "{} is present without its summary".format(rows_key),
            )

    if getattr(profile, "terminal_error_paths", None) and not isinstance(
        summary.get("terminal_error_campaign"), Mapping
    ):
        _missing(
            "summary.terminal_error_campaign",
            "the profile declares terminal_error_paths and the report has no "
            "terminal-error campaign summary",
        )

    if getattr(profile, "authorization_review", None) is not None and not isinstance(
        report_data.get("authorization_review_analysis"), Mapping
    ):
        _missing(
            "authorization_review_analysis",
            "the profile declares authorization_review and the report has no analysis",
        )

    corpus = summary.get("chain_corpus")
    if isinstance(corpus, Mapping):
        policy_input = "summary.chain_corpus.policy_failure"
        recorded = bool(corpus.get("policy_failure") or corpus.get("refused"))
        # ``summary.verdict_causes`` is written by every audit that records a
        # corpus policy failure wherever it is detected.  Before that, only
        # an unsharded update with replay records recorded it; a shard's
        # replay, and an update without records, evaluated the policy
        # without storing the result.  A merged shard report has always
        # recorded the failure the merge computed.
        policy_was_evaluated = bool(
            not corpus.get("plan_only")
            and not corpus.get("skipped_reason")
            and corpus.get("replayed_here", True) is not False
        )
        always_recorded = bool(
            isinstance(report_data.get("state_search_merge"), Mapping)
            or ("delta" not in corpus and "records" in corpus)
        )
        if policy_input in carried or (
            not isinstance(saved_causes, list)
            and not recorded
            and policy_was_evaluated
            and not always_recorded
        ):
            _missing(
                policy_input,
                "the report does not record the outcome of the corpus replay policy",
            )
    for name in sorted(carried):
        if not any(item["input"] == name for item in unavailable):
            _missing(name, "not recorded in the report this one was rejudged from")
    return unavailable


def rejudge_report(
    report_data: Mapping[str, Any],
    profile: ProfileConfig,
    *,
    repo_root: Optional[Path] = None,
    fail_on_unclassified_findings: bool = False,
    require_complete_state_search: bool = False,
    allow_empty_corpus: bool = False,
    allow_deferred_corpus_replay: bool = False,
    require_expected_points: bool = False,
) -> Dict[str, Any]:
    """Re-apply profile criteria, invariants, known findings, and policies to a saved report."""
    if not isinstance(report_data, Mapping):
        raise RejudgeError("report must be a JSON object")
    raw_rows = report_data.get("runtime_sweep_results")
    if not isinstance(raw_rows, list):
        raise RejudgeError("report is missing required list field 'runtime_sweep_results'")

    from input_digests import loaded_pin_errors
    errors, unchecked = loaded_pin_errors(profile, repo_root or Path.cwd(), report_data)
    if unchecked:
        print("WARNING: input_sha256 pins not checked (no load record): " + ", ".join(unchecked), file=sys.stderr)
    if errors:
        raise RejudgeError("; ".join(errors))

    rejudged = copy.deepcopy(dict(report_data))
    rows: List[Dict[str, Any]] = rejudged["runtime_sweep_results"]
    for row in rows:
        normalize_legacy_mram_fault_evidence_row(row)
    if isinstance(rejudged.get("control_result"), dict):
        normalize_legacy_mram_fault_evidence_row(rejudged["control_result"])
    for extra_section in ("multi_fault_results", "terminal_error_results"):
        extra_rows = rejudged.get(extra_section)
        if isinstance(extra_rows, list):
            for row in extra_rows:
                normalize_legacy_mram_fault_evidence_row(row)

    orig_summary = report_data.get("summary") if isinstance(report_data.get("summary"), Mapping) else {}
    orig_rs = (
        orig_summary.get("runtime_sweep")
        if isinstance(orig_summary.get("runtime_sweep"), Mapping)
        else {}
    )

    execution = rejudged.get("execution") if isinstance(rejudged.get("execution"), Mapping) else {}
    report_state_mode = (
        str(execution.get("evaluation_mode") or "").strip().lower() == "state"
        or str(getattr(getattr(profile, "fault_sweep", None), "evaluation_mode", "") or "").strip().lower() == "state"
    )

    recompute_fc_ids: set[int] = set()

    # Track optional separate top-level control_result if not already present in rows.
    separate_control = None
    if isinstance(rejudged.get("control_result"), dict) and not any(
        isinstance(r, Mapping) and r.get("is_control") for r in rows
    ):
        separate_control = rejudged["control_result"]
        ctrl_changed = _validate_and_reapply_row(
            separate_control,
            0,
            profile,
            section="control_result",
            had_original_observation_failures=bool(
                separate_control.get("semantic_observation_failures")
            ),
            report_state_mode=report_state_mode,
        )
        if _clear_stale_row_annotations(separate_control, outcome_changed=ctrl_changed):
            recompute_fc_ids.add(id(separate_control))

    for idx, row in enumerate(rows):
        had_obs_failures = bool(
            isinstance(row, Mapping) and row.get("semantic_observation_failures")
        )
        row_changed = _validate_and_reapply_row(
            row,
            idx,
            profile,
            section="runtime_sweep_results",
            had_original_observation_failures=had_obs_failures,
            report_state_mode=report_state_mode,
        )
        if _clear_stale_row_annotations(row, outcome_changed=row_changed):
            recompute_fc_ids.add(id(row))

    annotation_targets = ([separate_control] + rows) if separate_control is not None else rows
    annotate_result_checks(
        annotation_targets,
        profile,
        repo_root=repo_root,
    )
    for row in annotation_targets:
        if isinstance(row, dict) and id(row) in recompute_fc_ids:
            row["fault_class"] = classify_failure_class(row)

    # Also rejudge multi-fault rows when present in the saved report.
    multi_fault_rows = rejudged.get("multi_fault_results")
    rejudged_mf_summary: Optional[Dict[str, Any]] = None
    if isinstance(multi_fault_rows, list) and multi_fault_rows:
        mf_recompute_ids: set[int] = set()
        for idx, row in enumerate(multi_fault_rows):
            if not isinstance(row, dict):
                continue
            had_obs_failures = bool(row.get("semantic_observation_failures"))
            row_changed = _validate_and_reapply_row(
                row,
                idx,
                profile,
                section="multi_fault_results",
                had_original_observation_failures=had_obs_failures,
                report_state_mode=report_state_mode,
            )
            if _clear_stale_row_annotations(row, outcome_changed=row_changed):
                mf_recompute_ids.add(id(row))
        annotate_result_checks(multi_fault_rows, profile, repo_root=repo_root)
        for row in multi_fault_rows:
            if isinstance(row, dict) and id(row) in mf_recompute_ids:
                row["fault_class"] = classify_failure_class(row)
        orig_mf = (
            orig_summary.get("multi_fault_runtime_sweep")
            if isinstance(orig_summary.get("multi_fault_runtime_sweep"), Mapping)
            else orig_summary.get("multi_fault")
            if isinstance(orig_summary.get("multi_fault"), Mapping)
            else {}
        )
        orig_mf_ci = (
            orig_mf.get("campaign_integrity")
            if isinstance(orig_mf.get("campaign_integrity"), Mapping)
            else {}
        )
        mf_expected_fault = (
            int(orig_mf_ci["expected_fault_points"])
            if isinstance(orig_mf_ci.get("expected_fault_points"), int)
            else sum(1 for r in multi_fault_rows if isinstance(r, Mapping) and not r.get("is_control"))
        )
        mf_expected_ctrl = (
            int(orig_mf_ci["expected_control_points"])
            if isinstance(orig_mf_ci.get("expected_control_points"), int)
            else (1 if any(isinstance(r, Mapping) and r.get("is_control") for r in multi_fault_rows) else 0)
        )
        mf_total_writes = orig_mf.get("total_writes")
        if mf_total_writes is None:
            mf_total_writes = rejudged.get("calibrated_writes")
        if mf_total_writes is None:
            mf_total_writes = 0
        rejudged_mf_summary = summarize_runtime_sweep(
            multi_fault_rows,
            total_writes=int(mf_total_writes),
            profile=profile,
            expected_fault_points=mf_expected_fault,
            expected_control_points=mf_expected_ctrl,
            repo_root=repo_root,
        )
        for preserve_key in ("wall_time_s", "memory", "dropped_fault_types", "writes_cap"):
            if preserve_key in orig_mf and preserve_key not in rejudged_mf_summary:
                rejudged_mf_summary[preserve_key] = copy.deepcopy(orig_mf[preserve_key])

    # Determine expected counts and plan metadata from the saved report so
    # summarize_runtime_sweep matches the audit's exact accounting.
    sweep_plan = rejudged.get("runtime_sweep_plan")
    planned_fault_types: Optional[List[str]] = None
    planned_torn_word_modes: Optional[List[Any]] = None
    if isinstance(sweep_plan, list) and sweep_plan:
        planned_fault_types = [
            str(item.get("fault_type") or "w")
            for item in sweep_plan
            if isinstance(item, Mapping)
        ]
        modes = [
            item.get("torn_word_mode")
            for item in sweep_plan
            if isinstance(item, Mapping)
        ]
        if any(m is not None for m in modes):
            planned_torn_word_modes = modes

    orig_ci = (
        orig_rs.get("campaign_integrity")
        if isinstance(orig_rs.get("campaign_integrity"), Mapping)
        else {}
    )
    if isinstance(sweep_plan, list):
        expected_fault_points = len(sweep_plan)
    elif isinstance(rejudged.get("fault_points_tested"), int):
        expected_fault_points = int(rejudged["fault_points_tested"])
    elif isinstance(orig_ci.get("expected_fault_points"), int):
        expected_fault_points = int(orig_ci["expected_fault_points"])
    else:
        expected_fault_points = sum(
            1 for r in rows if isinstance(r, Mapping) and not r.get("is_control")
        )

    has_control_row = any(
        isinstance(r, Mapping) and r.get("is_control") for r in annotation_targets
    )
    if isinstance(orig_ci.get("expected_control_points"), int):
        expected_control_points = int(orig_ci["expected_control_points"])
    else:
        expected_control_points = 1 if has_control_row else 0

    total_writes = rejudged.get("calibrated_writes")
    if total_writes is None:
        total_writes = orig_rs.get("total_writes")
    if total_writes is None:
        total_writes = 0

    not_requested_expected_points = execution.get("not_requested_expected_points")
    effective_require_expected = bool(
        require_expected_points or execution.get("require_expected_points", False)
    )

    sweep_summary = summarize_runtime_sweep(
        annotation_targets,
        total_writes=total_writes,
        profile=profile,
        calibration_coverage=orig_rs.get("calibration_coverage"),
        expected_fault_points=expected_fault_points,
        expected_control_points=expected_control_points,
        planned_fault_types=planned_fault_types,
        planned_torn_word_modes=planned_torn_word_modes,
        calibration_point_coverage=orig_rs.get("calibration_point_coverage"),
        repo_root=repo_root,
        not_requested_expected_points=not_requested_expected_points,
        require_expected_points=effective_require_expected,
    )

    # Preserve non-verdict telemetry and merged state-search metadata from the saved report.
    for preserve_key in ("wall_time_s", "memory", "dropped_fault_types", "writes_cap", "control_error"):
        if preserve_key in orig_rs and preserve_key not in sweep_summary:
            sweep_summary[preserve_key] = copy.deepcopy(orig_rs[preserve_key])
    if (
        isinstance(orig_rs.get("recovery_state_search"), Mapping)
        and "recovery_state_search" not in sweep_summary
    ):
        sweep_summary["recovery_state_search"] = copy.deepcopy(
            dict(orig_rs["recovery_state_search"])
        )
    elif isinstance(orig_rs.get("recovery_state_search"), Mapping) and isinstance(
        sweep_summary.get("recovery_state_search"), dict
    ):
        orig_rss = orig_rs["recovery_state_search"]
        new_rss = sweep_summary["recovery_state_search"]
        if isinstance(orig_rss.get("corpus"), Mapping) and isinstance(
            new_rss.get("corpus"), dict
        ):
            for k, v in orig_rss["corpus"].items():
                new_rss["corpus"].setdefault(k, copy.deepcopy(v))
        for k, v in orig_rss.items():
            new_rss.setdefault(k, copy.deepcopy(v))
    if (
        isinstance(orig_rs.get("trace_replay_cross_check"), Mapping)
        and "trace_replay_cross_check" not in sweep_summary
    ):
        sweep_summary["trace_replay_cross_check"] = copy.deepcopy(
            dict(orig_rs["trace_replay_cross_check"])
        )

    multi_fault_summary: Optional[Dict[str, Any]]
    if rejudged_mf_summary is not None:
        multi_fault_summary = rejudged_mf_summary
    elif isinstance(orig_summary.get("multi_fault_runtime_sweep"), Mapping):
        multi_fault_summary = copy.deepcopy(dict(orig_summary["multi_fault_runtime_sweep"]))
    elif isinstance(orig_summary.get("multi_fault"), Mapping):
        multi_fault_summary = copy.deepcopy(dict(orig_summary["multi_fault"]))
    else:
        multi_fault_summary = None
    partial_staging_summary = (
        orig_summary.get("partial_staging")
        if isinstance(orig_summary.get("partial_staging"), Mapping)
        else None
    )

    finalize_runtime_sweep_summary(
        sweep_summary,
        multi_fault_summary=multi_fault_summary,
        terminal_error_results=(
            rejudged.get("terminal_error_results")
            if isinstance(rejudged.get("terminal_error_results"), list)
            else None
        ),
        profile=profile,
    )

    # The verdict is assembled by the function the audit uses, from the inputs
    # the audit stored.  A policy the audit ran with stays in force; the
    # command line can add one.
    policy_options = {
        "fail_on_unclassified_findings": bool(
            fail_on_unclassified_findings
            or execution.get("fail_on_unclassified_findings", False)
        ),
        "require_complete_state_search": bool(
            require_complete_state_search
            or execution.get("require_complete_state_search", False)
        ),
        "allow_empty_corpus": bool(
            allow_empty_corpus or execution.get("allow_empty_corpus", False)
        ),
        "allow_deferred_corpus_replay": bool(
            allow_deferred_corpus_replay
            or execution.get("allow_deferred_corpus_replay", False)
        ),
    }
    ownership_plan = ownership_plan_for_report(getattr(profile, "ownership_plan", None))
    verdict, verdict_causes = assemble_audit_verdict(
        sweep_summary,
        profile.expect,
        multi_fault_summary=dict(multi_fault_summary) if multi_fault_summary else None,
        partial_staging_summary=dict(partial_staging_summary) if partial_staging_summary else None,
        **policy_options,
        state_fuzz_summary=_saved_mapping(orig_summary, "state_fuzz"),
        state_fuzz_results=_saved_rows(rejudged, "state_fuzz_results"),
        fuzz_crash_summary=_saved_mapping(orig_summary, "fuzz_crash"),
        fuzz_crash_results=_saved_rows(rejudged, "fuzz_crash_results"),
        geometry_preflight=_saved_mapping(orig_summary, "geometry_preflight"),
        terminal_error_summary=_saved_mapping(orig_summary, "terminal_error_campaign"),
        authorization_review_analysis=_saved_mapping(
            rejudged, "authorization_review_analysis"
        ),
        chain_corpus=_saved_mapping(orig_summary, "chain_corpus"),
        unavailable_inputs=_unavailable_verdict_inputs(
            report_data, orig_summary, profile
        ),
        ownership_plan=ownership_plan,
    )

    new_summary = copy.deepcopy(dict(orig_summary))
    new_summary["verdict_causes"] = verdict_causes
    new_summary["runtime_sweep"] = sweep_summary
    if rejudged_mf_summary is not None:
        new_summary["multi_fault_runtime_sweep"] = rejudged_mf_summary
    if getattr(profile, "unknown_profile_keys", None):
        new_summary["unknown_profile_keys"] = list(profile.unknown_profile_keys)
    from report_enums import REPORT_SCHEMA_VERSION

    rejudged["report_schema_version"] = REPORT_SCHEMA_VERSION
    rejudged["profile"] = profile.name
    if profile.profile_path is not None:
        rejudged["profile_path"] = str(profile.profile_path)
    if repo_root is not None:
        rejudged["project_root"] = str(Path(repo_root).expanduser().resolve())
    elif isinstance(report_data.get("project_root"), str) and report_data["project_root"].strip():
        rejudged["project_root"] = report_data["project_root"]
    rejudged["verdict"] = verdict
    # The rejudged report records the policies its verdict was assembled with.
    rejudged["execution"] = {**dict(execution), **policy_options}
    rejudged["expect"] = {
        "should_find_issues": profile.expect.should_find_issues,
        "mode": profile.expect.mode,
        "control_outcome": profile.expect.control_outcome,
        "allow_control_only_issues": bool(profile.expect.allow_control_only_issues),
        "required_issue_reasons": list(profile.expect.required_issue_reasons),
        "ignored_issue_fault_types": list(profile.expect.ignored_issue_fault_types),
        "findings_per_mode": profile.expect.findings_per_mode,
        "points": profile.expect.points,
    }
    rejudged["summary"] = new_summary

    attach_security_aggregate(rejudged)
    return rejudged


def rejudge_report_file(
    report_path: Path | str,
    profile_path: Optional[Path | str] = None,
    *,
    repo_root: Optional[Path] = None,
    fail_on_unclassified_findings: bool = False,
    require_complete_state_search: bool = False,
    allow_empty_corpus: bool = False,
    allow_deferred_corpus_replay: bool = False,
    require_expected_points: bool = False,
) -> Dict[str, Any]:
    """Load a saved audit report JSON and profile YAML and return the rejudged report dict."""
    import json

    src = Path(report_path).expanduser().resolve()
    try:
        report_data = json.loads(src.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RejudgeError("cannot read report {}: {}".format(src, exc)) from exc

    effective_root = repo_root
    if effective_root is None and isinstance(report_data, dict):
        recorded_root = report_data.get("project_root")
        if isinstance(recorded_root, str) and recorded_root.strip():
            effective_root = Path(recorded_root).expanduser().resolve()

    effective_profile: Optional[Path] = None
    if profile_path is not None:
        effective_profile = Path(profile_path).expanduser().resolve()
    elif isinstance(report_data, dict):
        recorded_profile = report_data.get("profile_path")
        if isinstance(recorded_profile, str) and recorded_profile.strip():
            cand = Path(recorded_profile).expanduser()
            if not cand.is_absolute():
                if effective_root is not None and (effective_root / cand).is_file():
                    cand = effective_root / cand
                elif (src.parent / cand).is_file():
                    cand = src.parent / cand
                elif effective_root is not None:
                    cand = effective_root / cand
            effective_profile = cand.resolve()
    if effective_profile is None:
        raise RejudgeError(
            "report {} does not record profile_path; pass --profile FILE".format(src)
        )

    with format_profile_warnings_as_lines():
        profile = load_profile(
            effective_profile,
            repo_root=effective_root,
        )
    return rejudge_report(
        report_data,
        profile,
        repo_root=effective_root,
        fail_on_unclassified_findings=fail_on_unclassified_findings,
        require_complete_state_search=require_complete_state_search,
        allow_empty_corpus=allow_empty_corpus,
        allow_deferred_corpus_replay=allow_deferred_corpus_replay,
        require_expected_points=require_expected_points,
    )

#!/usr/bin/env python3
"""Pure boot-cycle analysis helpers.

This module is intentionally free of Renode globals so the convergence /
rollback logic can be tested in isolation and reused by the runtime sweep.

It must remain compatible with Renode's embedded Python, so avoid modern
syntax features here.
"""

from boot_outcomes import count_followup_boot_cycles


_CONCRETE_TERMINAL_BOOT_OUTCOMES = frozenset(
    {
        "success",
        "wrong_image",
        "previous_image",
        "memory_checks_unmet",
        "hard_fault",
        "bus_fault",
        "wrong_pc",
        "misaligned_vtor",
        "config_crash",
        "config_lost",
        "rollback_accepted",
        "toctou_corruption",
    }
)

# Terminal boot failure outcomes that turn a successful initial boot into a
# failure when observed on a follow-up cycle. Image mismatches are
# intentionally excluded so an unconfirmed slot or image revert retains
# ``changed_unconfirmed`` / rollback treatment.
_FAILURE_BOOT_OUTCOMES = frozenset(
    {
        "no_boot",
        "hard_fault",
        "bus_fault",
        "wrong_pc",
        "misaligned_vtor",
        "config_crash",
        "config_lost",
        "memory_checks_unmet",
        "rollback_accepted",
        "toctou_corruption",
    }
)


def cycle_has_unresolved_timeout(record):
    """Return whether a cycle ended without a concrete terminal outcome.

    A wall-clock or emulation budget can expire during the emulator call that
    also captures a terminal CPU or boot result.  In that case the terminal
    observation is authoritative and the budget reason remains supporting
    telemetry.
    """
    outcome = str(record.get("boot_outcome") or "").strip().lower()
    if outcome == "timeout":
        return True
    reason = str(record.get("stop_reason") or "").strip()
    if (
        reason != "budget"
        and not reason.startswith("wall_timeout")
        and not reason.startswith("instruction_limit")
    ):
        return False
    return outcome not in _CONCRETE_TERMINAL_BOOT_OUTCOMES


def cycle_has_concrete_terminal_outcome(record):
    """Return whether a cycle contains a judged terminal boot observation."""
    outcome = str(record.get("boot_outcome") or "").strip().lower()
    return outcome in _CONCRETE_TERMINAL_BOOT_OUTCOMES


def cycle_has_infrastructure_error(record):
    """Return whether a required boot cycle ended in infrastructure failure."""
    outcome = str(record.get("boot_outcome") or "").strip().lower()
    reason = str(record.get("stop_reason") or "").strip().lower()
    return bool(
        record.get("infrastructure_error")
        or outcome in ("infra_error", "infrastructure_error")
        or reason == "runfor_infrastructure_error"
    )


def _pair_sequence(cycle_records):
    return [
        (record.get("boot_slot"), record.get("boot_outcome"))
        for record in cycle_records
    ]


def cycle_is_unresolved_automatic_followup(record):
    """An optional persistence retry without a terminal result judges nothing."""
    return (isinstance(record, dict) and record.get("automatic_followup") is True
            and cycle_has_unresolved_timeout(record)
            and not cycle_has_infrastructure_error(record))


def judged_boot_cycles(cycle_records):
    """Keep optional incomplete retries as telemetry, outside boot judgments."""
    return [record for record in (cycle_records or ())
            if not cycle_is_unresolved_automatic_followup(record)]


def analyze_boot_cycles(
    cycle_records,
    requested_cycles,
    target_slot=None,
    expected_rollback_at_cycle=None,
):
    cycle_records = judged_boot_cycles(cycle_records)
    if not cycle_records:
        return {
            "status": "not_run",
            "requested_cycles": int(requested_cycles),
            "completed_cycles": 0,
        }

    pairs = _pair_sequence(cycle_records)
    analysis = {
        "requested_cycles": int(requested_cycles),
        "completed_cycles": 1 + count_followup_boot_cycles(cycle_records),
        "initial_slot": cycle_records[0].get("boot_slot"),
        "initial_outcome": cycle_records[0].get("boot_outcome"),
        "final_slot": cycle_records[-1].get("boot_slot"),
        "final_outcome": cycle_records[-1].get("boot_outcome"),
        "slots_observed": [record.get("boot_slot") for record in cycle_records
                           if not record.get('skipped_due_to_point_budget')],
        "outcomes_observed": [record.get("boot_outcome") for record in cycle_records
                              if not record.get('skipped_due_to_point_budget')],
    }

    if expected_rollback_at_cycle is not None:
        analysis["expected_rollback_at_cycle"] = int(expected_rollback_at_cycle)
        if target_slot is not None:
            analysis["rollback_target_slot"] = target_slot

    infrastructure_error_records = [
        record for record in cycle_records
        if cycle_has_infrastructure_error(record)
    ]
    if infrastructure_error_records:
        first_error = infrastructure_error_records[0]
        analysis["infrastructure_error_cycles"] = [
            int(record.get("cycle", index))
            for index, record in enumerate(cycle_records)
            if cycle_has_infrastructure_error(record)
        ]
        analysis["infrastructure_error_cycle"] = int(
            first_error.get("cycle", analysis["infrastructure_error_cycles"][0])
        )
        analysis["infrastructure_error_slot"] = first_error.get("boot_slot")
        analysis["status"] = "infra_error"
        for field in ("error_kind", "error", "error_pc", "error_peripheral"):
            if first_error.get(field) is not None:
                analysis[field] = first_error[field]
        return analysis

    timeout_cycles = [
        int(record.get("cycle", index))
        for index, record in enumerate(cycle_records)
        if cycle_has_unresolved_timeout(record)
    ]
    if timeout_cycles:
        analysis["timeout_cycles"] = timeout_cycles
        analysis["status"] = "timeout"
        return analysis

    if len(cycle_records) == 1:
        analysis["status"] = "single_boot"
        return analysis

    initial_signals = cycle_records[0].get("signals") or {}
    initial_execution_observed = bool(initial_signals.get("execution_observed"))
    analysis["initial_execution_observed"] = initial_execution_observed

    if (
        analysis.get("initial_outcome") == "no_boot"
        and not initial_execution_observed
        and analysis.get("final_outcome") == "success"
    ):
        analysis["status"] = "initial_no_boot_recovered"
        # Record the first cycle that reached the rollback target slot so the
        # successful_rollback invariant can tell an on-time recovery from a
        # late one (the normal rollback scan below is skipped for this status).
        if target_slot is not None:
            for record in cycle_records[1:]:
                if (
                    record.get("boot_outcome") == "success"
                    and record.get("boot_slot") == target_slot
                ):
                    analysis["rollback_cycle"] = int(record.get("cycle", 0))
                    break
        return analysis

    transitions = sum(
        1 for index in range(1, len(pairs)) if pairs[index] != pairs[index - 1]
    )
    initial_outcome = str(analysis.get("initial_outcome") or "").strip().lower()
    final_outcome = str(analysis.get("final_outcome") or "").strip().lower()

    generic_status = "oscillating"
    converged_at_cycle = None
    recovered_at_cycle = None
    failed_at_cycle = None
    if transitions == 0:
        generic_status = "converged"
        converged_at_cycle = 0
    elif len(pairs) >= 3 and pairs[-1] == pairs[-2]:
        generic_status = "converged"
        converged_at = len(pairs) - 2
        final_pair = pairs[-1]
        for index in range(len(pairs) - 2, -1, -1):
            if pairs[index] == final_pair:
                converged_at = index
            else:
                break
        converged_at_cycle = converged_at
    elif transitions == 1:
        # Two observations (or a single change on the final observation) cannot
        # establish oscillation: report a failure-then-success transition
        # directly, report a success-then-failure transition as
        # failed_after_success, and mark other single transitions (such as an
        # unconfirmed slot or image revert) as changed_unconfirmed.
        if initial_outcome != "success" and final_outcome == "success":
            generic_status = "recovered_after_failure"
            recovered_at_cycle = int(
                cycle_records[-1].get("cycle", len(cycle_records) - 1)
            )
        elif initial_outcome == "success" and final_outcome in _FAILURE_BOOT_OUTCOMES:
            generic_status = "failed_after_success"
            failed_at_cycle = int(
                cycle_records[-1].get("cycle", len(cycle_records) - 1)
            )
        else:
            generic_status = "changed_unconfirmed"

    if converged_at_cycle is not None:
        analysis["converged_at_cycle"] = converged_at_cycle
    if recovered_at_cycle is not None:
        analysis["recovered_at_cycle"] = recovered_at_cycle
    if failed_at_cycle is not None and (
        expected_rollback_at_cycle is None
        or target_slot is None
        or target_slot == analysis.get("initial_slot")
    ):
        analysis["failed_at_cycle"] = failed_at_cycle

    if expected_rollback_at_cycle is None:
        analysis["status"] = generic_status
        return analysis

    rollback_cycle = None
    initial_slot = analysis.get("initial_slot")
    if target_slot is None:
        target_slot = initial_slot
    if target_slot == initial_slot:
        analysis["status"] = generic_status
        analysis["rollback_skipped"] = True
        analysis["rollback_skipped_reason"] = "initial_boot_already_on_target_slot"
        return analysis

    for record in cycle_records[1:]:
        if record.get("boot_outcome") != "success":
            continue
        if record.get("boot_slot") == target_slot:
            rollback_cycle = int(record.get("cycle", 0))
            break

    if rollback_cycle is None:
        analysis["status"] = "rollback_missing"
        return analysis

    analysis["rollback_cycle"] = rollback_cycle
    if rollback_cycle > int(expected_rollback_at_cycle):
        analysis["status"] = "rollback_late"
        return analysis

    if (
        generic_status == "converged"
        and analysis.get("final_outcome") == "success"
        and analysis.get("final_slot") == target_slot
    ):
        analysis["status"] = "rollback_converged"
        return analysis

    if generic_status == "recovered_after_failure":
        analysis["status"] = "recovered_after_failure"
        return analysis

    if generic_status == "changed_unconfirmed":
        analysis["status"] = "rollback_observed_unconfirmed"
        return analysis

    analysis["status"] = "rollback_observed_oscillating"
    return analysis

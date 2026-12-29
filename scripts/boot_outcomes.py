"""Canonical boot outcomes accepted at profile and runner boundaries."""

DEVICE_BOOT_OUTCOMES = frozenset(
    {
        "bus_fault",
        "hard_fault",
        "memory_checks_unmet",
        "misaligned_vtor",
        "no_boot",
        "previous_image",
        "success",
        "wrong_image",
        "wrong_pc",
    }
)
RUNNER_STATUS_OUTCOMES = frozenset({"infra_error", "skipped", "timeout"})
SUPPORTED_BOOT_OUTCOMES = DEVICE_BOOT_OUTCOMES | RUNNER_STATUS_OUTCOMES

# Cortex-M exception numbers (IPSR) treated as fault exceptions across the
# runtime sweep, standalone reproducer export, and failure explanations.
# Includes exception 2 (NMI) because ECC-double-bit flash controllers raise NMI.
FAULT_EXCEPTION_NUMBERS = (2, 3, 4, 5, 6)
FAULT_EXCEPTION_NAMES = {
    2: "NMI",
    3: "HardFault",
    4: "MemManage",
    5: "BusFault",
    6: "UsageFault",
}

PREVIOUS_IMAGE_EXPLANATION = (
    "The previous image booted intact. Include it in the profile's allowed images "
    "(success_criteria.allowed_images) to accept it."
)
PREVIOUS_IMAGE_VERDICT_NOTE = (
    "the previous image booted intact; include it in the profile's allowed images "
    "(success_criteria.allowed_images) to accept it"
)


def classify_combined_outcome(outcomes):
    """Classify normalised component boot outcomes, independent of their order."""
    values = set(outcomes)
    if not values:
        return "unknown"
    if values == {"success"}:
        return "success"
    failed = {
        "no_boot", "hard_fault", "wrong_pc", "misaligned_vtor",
        "wrong_image", "previous_image", "memory_checks_unmet",
    }
    if values <= failed:
        return "all_failed"
    if "success" in values and values & failed:
        return "split_brain"
    return "degraded"


def boot_outcome_after_stop(boot_outcome, stop_reason):
    """Promote an exhausted observation budget to the timeout status."""
    reason = str(stop_reason or "").strip()
    if (
        reason == "budget"
        or reason.startswith("wall_timeout")
        or reason.startswith("instruction_limit")
    ):
        return "timeout"
    return boot_outcome


def count_followup_boot_cycles(cycle_records):
    """Return follow-ups that supply evidence, excluding optional timeouts."""
    from boot_cycle_analysis import cycle_is_unresolved_automatic_followup
    if not isinstance(cycle_records, (list, tuple)):
        return 0
    return sum(1 for cycle in cycle_records[1:]
               if isinstance(cycle, dict) and not cycle.get('skipped_due_to_point_budget')
               and not cycle_is_unresolved_automatic_followup(cycle))


def followup_boot_observed(result):
    """Use recorded attempts, never a copied final outcome, as boot evidence."""
    cycles = result.get('boot_cycles')
    if isinstance(cycles, list):
        return count_followup_boot_cycles(cycles) > 0
    signals = result.get('signals') or {}
    count = signals.get('multiboot_cycles_run')
    if count is not None:
        try:
            return int(count) > 0
        except (TypeError, ValueError):
            return False
    analysis = result.get('multi_boot_analysis') or {}
    try:
        return int(analysis.get('completed_cycles') or 0) > 1
    except (TypeError, ValueError):
        return False


def fault_free_boot_failed(result):
    """Require a judged failure on a recorded follow-up, excluding timeouts."""
    from boot_cycle_analysis import _FAILURE_BOOT_OUTCOMES, cycle_has_unresolved_timeout
    if not followup_boot_observed(result):
        return False
    cycles = result.get('boot_cycles')
    final = cycles[-1] if isinstance(cycles, list) else {
        'boot_outcome': result.get('final_boot_outcome') or (result.get('multi_boot_analysis') or {}).get('final_outcome'),
    }
    return (not cycle_has_unresolved_timeout(final)
            and final.get('boot_outcome') in (
                _FAILURE_BOOT_OUTCOMES | {'wrong_image', 'previous_image'}
            ))


def is_canonical_boot_outcome(value):
    """Return whether *value* is an exact supported wire/profile token."""
    return isinstance(value, str) and value in SUPPORTED_BOOT_OUTCOMES

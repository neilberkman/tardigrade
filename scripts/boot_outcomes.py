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
    """Return recorded follow-up boot attempts, excluding the initial cycle."""
    if not isinstance(cycle_records, (list, tuple)):
        return 0
    return max(0, len(cycle_records) - 1)


def is_canonical_boot_outcome(value):
    """Return whether *value* is an exact supported wire/profile token."""
    return isinstance(value, str) and value in SUPPORTED_BOOT_OUTCOMES

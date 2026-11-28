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

PREVIOUS_IMAGE_EXPLANATION = (
    "The previous image booted intact. Include it in the profile's allowed images "
    "(success_criteria.allowed_images) to accept it."
)
PREVIOUS_IMAGE_VERDICT_NOTE = (
    "the previous image booted intact; include it in the profile's allowed images "
    "(success_criteria.allowed_images) to accept it"
)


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

# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Canonical enumeration constants for audit report rows, verdicts, and explanations.

This module intentionally stays compatible with both Python 3 host tooling and
IronPython 2.7 runtime scripts loaded inside Renode.
"""

# ---------------------------------------------------------------------------
# Report schema version (item 300)
# ---------------------------------------------------------------------------

REPORT_SCHEMA_VERSION = 1

# ---------------------------------------------------------------------------
# Verdict tokens & summary status enums (item 303)
# ---------------------------------------------------------------------------

VERDICT_PREFIXES = (
    "PASS",
    "FAIL",
    "INCONCLUSIVE",
    "ERROR",
)

VERDICT_SEPARATOR = u" \u2014 "

VERDICT_STATUSES = (
    "pass",
    "fail",
    "error",
)

SECURITY_AGGREGATE_STATUSES = (
    "CLEAN",
    "FINDINGS",
    "INCONCLUSIVE",
)

# Identifiers of ``summary.verdict_causes`` entries: one per independent
# source that can keep a verdict from being PASS.  An identifier never covers
# both a finding and an incomplete or failed check.
VERDICT_CAUSES = (
    # Main sweep, multi-fault and partial-staging campaigns.
    "expected_points_mismatch",
    "fault_kind_coverage",
    "infrastructure",
    "runner_command_failure",
    "trace_replay_cross_check",
    "coverage_incomplete",
    "no_points_executed",
    "per_mode_expectations",
    "snapshot_verification",
    "calibration_coverage",
    "control_checks",
    "clean_control",
    "expected_findings_missing",
    "required_issue_reason_missing",
    "sweep_findings",
    # Command-line policies.
    "unclassified_findings",
    "complete_search_unclassified_findings",
    "complete_state_search_policy",
    # Preflight and auxiliary campaigns.
    "geometry_preflight",
    "auxiliary_infrastructure",
    "auxiliary_findings",
    "fuzz_crash_regression",
    "terminal_error_infrastructure",
    "terminal_error",
    "authorization_review_incomplete",
    "authorization_review",
    # Chain corpus.
    "chain_corpus_refusal",
    "chain_corpus_policy",
    # Multi-component audits.
    "component_results",
    # tardigrade report --rejudge.
    "verdict_input_missing",
)

# ---------------------------------------------------------------------------
# Result-row field enums (item 306)
# ---------------------------------------------------------------------------

BOOT_OUTCOMES = (
    "bus_fault",
    "criteria_unmet",
    "hard_fault",
    "infra_error",
    "memory_checks_unmet",
    "misaligned_vtor",
    "no_boot",
    "previous_image",
    "skipped",
    "success",
    "timeout",
    "wrong_image",
    "wrong_pc",
)

# Internal checkpoint / boundary marker outcomes not emitted on finalized rows,
# kept separate so schemas validate finalized rows strictly while AST scans can
# distinguish internal markers.
INTERNAL_BOOT_OUTCOMES = (
    "checkpoint_pending",
    "checkpoint_snapshot",
    "pending_shard_merge",
    "power_loss_boundary",
)

EFFECTIVE_OUTCOMES = BOOT_OUTCOMES + (
    "checks_failed",
    "inconclusive",
    "unknown",
)

FAULT_CLASSES = (
    "boot_count_exhausted",
    "boot_count_suppressed",
    "candidate",
    "config_crash",
    "config_lost",
    "defense_in_depth",
    "harness_artifact",
    "incomplete",
    "infrastructure_error",
    "low_confidence",
    "memory_checks_unmet",
    "metadata_delta_violation",
    "previous_image",
    "recoverable",
    "resilient_rollback",
    "rollback_accepted",
    "rollback_floor_decreased",
    "safe_dos",
    "self_healed",
    "silent_corruption",
    "single_boot_failure",
    "skipped",
    "toctou_corruption",
    "unrecoverable",
    "writeback_buffer_loss",
    "wrong_image",
)

INTERNAL_FAULT_CLASSES = (
    "checkpoint_pending",
    "checkpoint_snapshot",
    "pending_shard_merge",
)

OPERATION_KINDS = (
    "program",
    "erase",
    "control",
    "other",
)

ROW_STATUSES = (
    "cut_and_judged",
    "not_cut",
    "infrastructure_failure",
    "skipped",
)

FAILURE_CATEGORIES = (
    "infra_error",
    "recovery_skipped_point_budget",
    "recovery_skipped",
    "initial_timeout",
    "followup_timeout",
    "invariant_violation",
    "fault_finding",
)

ROW_ERROR_KINDS = (
    "control_timeout",
    "first_cut_selection_error",
    "followup_timeout",
    "infra_error",
    "instruction_fetch_non_executable_peripheral",
    "interrupted_operation_diverged",
    "invalid_nvic_priority_write",
    "invariant_evaluation_error",
    "live_check_error",
    "live_cut_not_injected",
    "live_snapshot_unavailable",
    "machine_aborted",
    "missing_power_cut_snapshot",
    "mram_fault_evidence_incomplete",
    "multi_fault_stage_unsupported",
    "native_writeback_replay",
    "persistent_state_mismatch",
    "point_budget_timeout",
    "protocol_error",
    "rc_injection_not_applied",
    "recovery_coverage_parity",
    "recovery_marker_clear_unverified",
    "recovery_marker_preexisting",
    "recovery_marker_written_by_reset",
    "recovery_state_cross_check_cut_not_reached",
    "recovery_state_cross_check_mismatch",
    "recovery_state_determinism_preflight",
    "recovery_state_read_set_mismatch",
    "replay_state_error",
    "runfor_exception",
    "runfor_infrastructure_error",
    "runfor_watchdog",
    "runner_error",
    "sweep_deadline_exceeded",
    "test_runfor_error",
    "timeout",
    "trace_replay_cross_check_error",
    "trace_replay_cross_check_mismatch",
    "unmapped_fetch",
    "wall_timeout",
    "worker_boot_error",
    "worker_coverage_config_error",
    "worker_crash",
    "worker_cross_check_error",
    "worker_cross_check_timeout",
    "worker_oom_kill",
    "worker_preflight_error",
    "worker_protocol_error",
    "worker_startup_error",
    "worker_state_divergence",
    "worker_timeout",
    "writeback_reconstruction",
    "writeback_trace_validation",
    "writeback_unsupported_fault",
)

# ---------------------------------------------------------------------------
# Failure explanation enums (item 307)
# ---------------------------------------------------------------------------

STATE_COMPARISON_STATUSES = (
    "no_passing_sibling",
    "compared_persistent_state",
    "compared_identity_slot",
    "identical_snapshot_bytes",
    "no_complete_common_extent",
    "inconsistent_reference",
    "snapshots_unavailable",
)

EXECUTION_EVIDENCE_VALUES = (
    "observed",
    "simulated_copy",
    "unavailable",
)

LOCATION_RESOLUTION_VALUES = (
    "dwarf",
    "symbol_table",
    "address_only",
)

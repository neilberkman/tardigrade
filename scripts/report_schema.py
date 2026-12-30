# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Single source of truth for Tardigrade report and corpus JSON Schemas.

Builds Draft-07 JSON Schema documents directly from Tardigrade's canonical enum
modules (``report_enums``, ``chain_corpus``, ``recovery_search``,
``point_counts``) so schemas, runtime validators, and ``docs/report-fields.md``
cannot drift apart.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Sequence

import chain_corpus
import point_counts
import recovery_search
import report_enums


SCHEMA_DRAFT = "http://json-schema.org/draft-07/schema#"
SCHEMA_ID_BASE = "https://github.com/neilberkman/tardigrade/schemas"


def _prop(
    schema_type: Any,
    description: str,
    *,
    stability: str = "diagnostic",
    nullable: bool = False,
    **extra: Any,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if schema_type is not None:
        if nullable:
            if isinstance(schema_type, list):
                out["type"] = list(dict.fromkeys([*schema_type, "null"]))
            else:
                out["type"] = [schema_type, "null"]
        else:
            out["type"] = schema_type
    out["description"] = description
    out["x-stability"] = stability
    out.update(extra)
    return out


def _enum_prop(
    values: Sequence[Any],
    description: str,
    *,
    stability: str = "stable",
    nullable: bool = False,
    value_type: str = "string",
) -> Dict[str, Any]:
    enum_vals: List[Any] = list(dict.fromkeys(values))
    if nullable and None not in enum_vals:
        enum_vals.append(None)
    return _prop(
        value_type,
        description,
        stability=stability,
        nullable=nullable,
        enum=enum_vals,
    )


def _str_list(description: str, *, stability: str = "diagnostic", nullable: bool = False) -> Dict[str, Any]:
    return _prop(
        "array",
        description,
        stability=stability,
        nullable=nullable,
        items={"type": "string"},
    )


def _int_map(description: str, *, stability: str = "diagnostic") -> Dict[str, Any]:
    return _prop(
        "object",
        description,
        stability=stability,
        additionalProperties={"type": "integer", "minimum": 0},
    )


def _nonneg_int(description: str, *, stability: str = "diagnostic", nullable: bool = False) -> Dict[str, Any]:
    return _prop("integer", description, stability=stability, nullable=nullable, minimum=0)


def _retirement_reason_prop(description: str, *, nullable: bool = False) -> Dict[str, Any]:
    """A retirement reason: a fixed code, or a not-found reason naming its run count."""
    fixed: List[Any] = list(chain_corpus.RETIREMENT_REASONS)
    if nullable:
        fixed.append(None)
    return _prop(
        "string",
        description,
        stability="stable",
        nullable=nullable,
        anyOf=[
            {"enum": fixed},
            {"type": "string", "pattern": chain_corpus.NOT_FOUND_RETIREMENT_REASON_PATTERN},
        ],
    )


def _point_count_counters_props(*, stability: str = "stable") -> Dict[str, Any]:
    return {
        "requested": _nonneg_int(
            "Number of fault points requested in the campaign plan.",
            stability=stability,
        ),
        "run": _nonneg_int(
            "Number of points executed directly in Renode.",
            stability=stability,
        ),
        "evaluated": _nonneg_int(
            "Number of points that completed with a usable observation (excluding skips and infrastructure errors).",
            stability=stability,
        ),
        "skipped": _nonneg_int(
            "Number of requested points skipped before or during execution (accounted for in skip_reasons and excluded from missing).",
            stability=stability,
        ),
        "infrastructure_error": _nonneg_int(
            "Number of points that failed due to runner, timeout, or infrastructure errors.",
            stability=stability,
        ),
        "timeout": _nonneg_int(
            "Number of points that timed out during execution or follow-up.",
            stability=stability,
        ),
        "reused": _nonneg_int(
            "Number of planned points represented via deduplicated/reused state observations.",
            stability=stability,
        ),
        "missing": _nonneg_int(
            "Number of requested points unaccounted for after run, reused, and skipped counts.",
            stability=stability,
        ),
        "issues": _nonneg_int(
            "Number of evaluated points with one or more recorded findings.",
            stability=stability,
        ),
    }


def _point_counts_schema() -> Dict[str, Any]:
    return {
        "type": "object",
        "description": (
            "Canonical requested, executed, reused, skipped, missing, and issue point accounting. "
            "Missing points account for requested minus run, reused, and skipped."
        ),
        "x-stability": "stable",
        "additionalProperties": False,
        "required": ["schema_version", "totals", "kinds"],
        "properties": {
            "schema_version": _enum_prop(
                [point_counts.POINT_COUNT_SCHEMA_VERSION],
                "Version of the point_counts accounting block (currently 2).",
                stability="stable",
                value_type="integer",
            ),
            "totals": {
                "type": "object",
                "description": "Aggregate point counts summed across all non-control kinds.",
                "x-stability": "stable",
                "additionalProperties": False,
                "required": [
                    "requested",
                    "run",
                    "evaluated",
                    "skipped",
                    "infrastructure_error",
                    "timeout",
                    "reused",
                    "missing",
                    "issues",
                ],
                "properties": _point_count_counters_props(stability="stable"),
            },
            "kinds": {
                "type": "object",
                "description": "Per-kind accounting keyed by canonical point kind identifier.",
                "x-stability": "stable",
                "additionalProperties": False,
                "properties": {
                    kind: {"$ref": "#/definitions/point_count_kind"}
                    for kind in point_counts.POINT_KIND_ORDER
                },
            },
            "sources": _str_list(
                "Campaign sections contributing rows to this point_counts block (for example ['runtime_sweep']).",
                stability="stable",
            ),
            "configured_modes": _str_list(
                "Configured torn-word modes when multi-mode accounting is active.",
                stability="diagnostic",
            ),
            "modes": _prop(
                "object",
                "Per-torn-word-mode planned/evaluated/judged/findings breakdown.",
                stability="diagnostic",
                additionalProperties=True,
            ),
            "torn_word_modes": _prop(
                "object",
                "Legacy alias for per-torn-word-mode breakdown.",
                stability="diagnostic",
                additionalProperties=True,
            ),
            "trace_replay_cross_checks": _prop(
                "object",
                "Counts of trace-replay cross-checks run, passed, and failed.",
                stability="diagnostic",
                additionalProperties=False,
                properties={
                    "run": _nonneg_int("Cross-checks executed."),
                    "passed": _nonneg_int("Cross-checks matching full execution."),
                    "failed": _nonneg_int("Cross-checks disagreeing with full execution."),
                },
            ),
            "calibration": _prop(
                "object",
                "Calibration-to-plan coverage accounting for program and erase operations.",
                stability="diagnostic",
                additionalProperties=True,
                properties={
                    operation: _prop(
                        "object", "Coverage of calibrated {} operations.".format(operation),
                        additionalProperties=True,
                        properties={
                            field: _prop(
                                "array", description,
                                items={
                                    "type": "array", "minItems": 2, "maxItems": 2,
                                    "items": {"type": "integer", "minimum": 0},
                                },
                            )
                            for field, description in (
                                ("cut_ranges", "Sorted, disjoint half-open ranges [start, end) of zero-based cut indices where a fault fired."),
                                ("not_cut_ranges", "Complement of cut_ranges within [0, calibrated), including sampled, capped and unreached cuts."),
                            )
                        },
                    )
                    for operation in ("program", "erase")
                },
            ),
            "first_cut_states": _prop(
                "object",
                "First-cut state deduplication and sampling counts; writeback identities describe durable storage after FIFO eviction, barriers and erases.",
                stability="diagnostic",
                additionalProperties=True,
            ),
        },
    }


def _failure_explanation_schema() -> Dict[str, Any]:
    return {
        "type": "object",
        "description": "Structured root-cause explanation attached to failing rows.",
        "x-stability": "stable",
        "additionalProperties": False,
        "properties": {
            "kind": _prop(
                "string",
                "Primary failure explanation category (for example unrecoverable, wrong_image, previous_image, invariant_violation, semantic_assertion).",
                stability="stable",
            ),
            "message": _prop(
                "string",
                "Human-readable single-paragraph explanation of the failure and its cut sequence.",
                stability="stable",
            ),
            "cuts": _prop(
                "array",
                "Ordered list of cut descriptors with operation, index, fault_type, address, and optional source/call_chain.",
                stability="stable",
                items={"type": "object", "additionalProperties": True},
            ),
            "recovery": _prop(
                "object",
                "Recovery execution summary (boot_outcome, boot_slot, execution_evidence, last_function, fault_registers, stop_reason).",
                stability="stable",
                additionalProperties=True,
                properties={
                    "execution_evidence": _enum_prop(
                        report_enums.EXECUTION_EVIDENCE_VALUES,
                        "How recovery execution evidence was gathered.",
                        stability="stable",
                        nullable=True,
                    ),
                },
            ),
            "passing_sibling": _prop(
                "object",
                "Nearest passing sibling cut or state used for state comparison.",
                stability="stable",
                nullable=True,
                additionalProperties=True,
            ),
            "state_comparison": _prop(
                "object",
                "Persistent-state byte comparison between failing row and passing sibling.",
                stability="stable",
                nullable=True,
                additionalProperties=True,
                properties={
                    "status": _enum_prop(
                        report_enums.STATE_COMPARISON_STATUSES,
                        "Outcome of persistent-state comparison.",
                        stability="stable",
                    ),
                },
            ),
            "comparison_reference": _prop(
                "object",
                "Reference comparison summary against expected state or passing sibling.",
                stability="diagnostic",
                nullable=True,
                additionalProperties=True,
            ),
            "failed_checks": _prop(
                "array",
                "List of failed criteria/check summaries contributing to this failure.",
                stability="stable",
                items={"type": ["string", "object"]},
            ),
            "details": _prop(
                "object",
                "Additional target- or check-specific diagnostic metadata.",
                stability="diagnostic",
                additionalProperties=True,
            ),
        },
    }


def _control_summary_schema() -> Dict[str, Any]:
    return {
        "type": "object",
        "description": "Unfaulted clean-control baseline summary.",
        "x-stability": "stable",
        "additionalProperties": False,
        "properties": {
            "fault_at": _prop("integer", "Sentinel fault index used for the clean control.", stability="diagnostic", nullable=True),
            "boot_outcome": _enum_prop(
                [*report_enums.BOOT_OUTCOMES, *report_enums.INTERNAL_BOOT_OUTCOMES],
                "Raw boot outcome of the clean control.",
                stability="stable",
                nullable=True,
            ),
            "effective_outcome": _enum_prop(
                report_enums.EFFECTIVE_OUTCOMES,
                "Effective outcome after multi-boot promotion and check evaluation.",
                stability="stable",
                nullable=True,
            ),
            "initial_boot_outcome": _enum_prop(
                [*report_enums.BOOT_OUTCOMES, *report_enums.INTERNAL_BOOT_OUTCOMES],
                "Initial boot cycle outcome before follow-up boots.",
                stability="stable",
                nullable=True,
            ),
            "initial_boot_slot": _prop("string", "Slot booted on initial control cycle.", stability="diagnostic", nullable=True),
            "final_boot_outcome": _enum_prop(
                [*report_enums.BOOT_OUTCOMES, *report_enums.INTERNAL_BOOT_OUTCOMES],
                "Final boot cycle outcome when multiple boot cycles ran.",
                stability="stable",
                nullable=True,
            ),
            "final_boot_slot": _prop("string", "Slot booted on final control cycle.", stability="diagnostic", nullable=True),
            "boot_slot": _prop("string", "Booted slot name for the clean control.", stability="stable", nullable=True),
            "effective_slot": _prop("string", "Effective booted slot name after multi-boot evaluation.", stability="stable", nullable=True),
            "fault_class": _enum_prop(
                [*report_enums.FAULT_CLASSES, *report_enums.INTERNAL_FAULT_CLASSES],
                "Classification of the control boot.",
                stability="stable",
                nullable=True,
            ),
            "status": _enum_prop(
                report_enums.ROW_STATUSES,
                "Execution status of the clean control row.",
                stability="stable",
                nullable=True,
            ),
            "issue_count": _nonneg_int("Number of issue reasons observed on the clean control.", stability="stable"),
            "control_semantic_assertions_passed": _prop(
                "boolean",
                "True when configured semantic_assertions.control evaluated and passed on the clean control.",
                stability="diagnostic",
            ),
            "finding_codes": _prop(
                "array",
                "Finding codes recorded on the clean control.",
                stability="diagnostic",
                items={"type": "string"},
            ),
            "control_only_issue_baseline": _prop(
                "boolean",
                "True when allow_control_only_issues permitted non-zero control issues as expected.",
                stability="diagnostic",
            ),
            "hard_fault_reason": _prop(
                "string",
                "Decoded hard-fault signal summary appended to control-check failure verdicts.",
                stability="stable",
                nullable=True,
            ),
            "effective_failed_checks": _prop(
                "array",
                "Checks that failed on the effective boot cycle.",
                stability="stable",
                items={"type": "object", "additionalProperties": True},
            ),
            "failed_checks_detail": _prop(
                "array",
                "Detailed per-cycle failed check descriptors.",
                stability="stable",
                items={"type": "object", "additionalProperties": True},
            ),
            "reset_kind": _prop("string", "Reset classification recorded for the clean control.", stability="diagnostic", nullable=True),
            "boot_reset_kinds": _prop("array", "Per-cycle reset kinds.", stability="diagnostic", items={"type": ["string", "null"]}),
            "signals": _prop(
                "object",
                "Curated control boot telemetry including timing, criteria booleans, and recovery_execution.",
                stability="diagnostic",
                additionalProperties=True,
            ),
            "semantic_assertion_failures": _prop("array", "Failed semantic assertions on the clean control.", stability="stable", items={"type": ["object", "string"]}),
            "semantic_observation_failures": _prop("array", "Semantic observation failures on the clean control.", stability="diagnostic", items={"type": ["object", "string"]}),
            "invariant_violations": _prop("array", "Invariant violations observed on the clean control.", stability="stable", items={"type": ["object", "string"]}),
            "multi_boot_analysis": _prop("object", "Multi-boot summary across control boot cycles.", stability="diagnostic", nullable=True, additionalProperties=True),
            "fault_snapshot_file": _prop("string", "Materialized persistent-state snapshot path for control.", stability="diagnostic", nullable=True),
            "error_kind": _enum_prop(report_enums.ROW_ERROR_KINDS, "Error classification when the control failed with an error.", stability="stable", nullable=True),
            "error": _prop("string", "Error message if the clean control failed.", stability="stable", nullable=True),
            "boot_cycles": _prop("array", "Per-boot-cycle telemetry rows.", stability="diagnostic", items={"type": "object", "additionalProperties": True, "properties": {
                "automatic_followup": _prop("boolean", "True for a persistence retry added to boot_cycles: 1. An unresolved timeout on this cycle retains the initial judgment and supplies no persistence or point-timeout evidence.", stability="diagnostic"),
            }}),
            "failure_explanation": {"$ref": "#/definitions/failure_explanation"},
        },
    }


def _point_count_kind_schema() -> Dict[str, Any]:
    return {
        "type": "object",
        "description": "Per-kind point accounting row.",
        "additionalProperties": False,
        "required": [
            "label",
            "requested",
            "run",
            "evaluated",
            "skipped",
            "infrastructure_error",
            "timeout",
            "reused",
            "missing",
            "issues",
        ],
        "properties": {
            "label": _prop("string", "Human-readable label for this point kind.", stability="stable"),
            "configured": _prop(
                "boolean",
                "Whether the profile explicitly configured this point kind.",
                stability="diagnostic",
            ),
            **_point_count_counters_props(stability="stable"),
            "skip_reasons": _int_map(
                "Map of skip reason code (such as unspecified, computed_without_boot, not_booted, fault_index_beyond_total, probability_gate, coverage_plateau) to point count.",
                stability="stable",
            ),
        },
    }


def _runtime_sweep_summary_schema() -> Dict[str, Any]:
    return {
        "type": "object",
        "description": "Aggregated counts, integrity checks, control baseline, and diagnostics for a runtime fault sweep.",
        "x-stability": "stable",
        "additionalProperties": False,
        "properties": {
            "total_fault_points": _nonneg_int("Total fault points accounted for in this sweep (compatibility field).", stability="stable"),
            "requested_fault_points": _nonneg_int("Number of fault points requested by the sweep plan.", stability="stable"),
            "returned_fault_points": _nonneg_int("Number of non-control fault rows returned by the runner.", stability="stable"),
            "injected_fault_points": _nonneg_int("Number of fault points where the requested fault was injected.", stability="stable"),
            "bricks": _nonneg_int("Injected fault points with a failed recovery boot; transient instruction/read faults require a failing fault-free follow-up (compatibility field).", stability="stable"),
            "issue_points": _nonneg_int("Number of fault points with at least one finding (compatibility field).", stability="stable"),
            "brick_rate": _prop("number", "Bricks divided by injected fault points; one boot affected by a transient instruction/read fault cannot establish a brick (0.0-1.0, compatibility field).", stability="stable", minimum=0.0, maximum=1.0),
            "issue_rate": _prop("number", "Fraction of evaluated fault points with findings (0.0-1.0).", stability="stable", minimum=0.0, maximum=1.0),
            "campaign_complete": _prop("boolean", "True when every planned point returned without infrastructure/missing-result gaps.", stability="stable"),
            "campaign_integrity": _prop("object", "Detailed completeness and control-integrity checks.", stability="stable", additionalProperties=True),
            "campaign_intentionally_control_only": _prop("boolean", "True when the profile intentionally configured zero fault points.", stability="diagnostic"),
            "compatibility_field_scopes": _prop(
                "object",
                "Scope explanations for legacy top-level compatibility fields (total_fault_points, bricks, issue_points, brick_rate).",
                stability="stable",
                additionalProperties={"type": "string"},
            ),
            "infrastructure_error_points": _nonneg_int("Non-control points that hit runner or infrastructure errors.", stability="stable"),
            "missing_result_points": _nonneg_int("Planned points missing from returned results.", stability="stable"),
            "timeout_points": _nonneg_int("Non-control points that hit execution or requested follow-up timeouts; excludes unresolved automatic persistence retries with boot_cycles: 1.", stability="stable"),
            "point_budget_timeout_points": _nonneg_int("Timeout points caused specifically by --point-budget-s (drives verdict timeout hint).", stability="stable"),
            "instruction_limit_timeout_points": _nonneg_int("Timeout points with an instruction-limit stop in boot telemetry, excluding point-budget timeouts.", stability="stable"),
            "storage_active_instruction_limit_timeout_points": _nonneg_int("Instruction-limit timeout points with programs or erases observed in the final execution slice of a limited boot.", stability="stable"),
            "skipped_fault_points": _nonneg_int("Non-control points skipped without fault evaluation.", stability="stable"),
            "intentionally_skipped_fault_points": _nonneg_int("Points skipped by intentional configuration (for example probability gate or range limit).", stability="diagnostic"),
            "oom_kill_points": _nonneg_int("Points lost to kernel OOM-killer termination.", stability="stable"),
            "runner_error_points": _nonneg_int("Points failed due to runner subprocess exit errors.", stability="stable"),
            "runner_command_failures": _command_failure_field(),
            "protocol_error_points": _nonneg_int("Points failed due to persistent-session protocol errors.", stability="stable"),
            "semantic_issue_points": _nonneg_int("Points failing semantic assertions.", stability="stable"),
            "invariant_issue_points": _nonneg_int("Points violating profile invariants.", stability="stable"),
            "metadata_delta_issue_points": _nonneg_int("Points violating metadata-delta rules.", stability="stable"),
            "issue_reasons": _int_map("Count of fault points by issue reason code.", stability="stable"),
            "failure_classes": _int_map("Count of failing points by boot-level fault_class.", stability="stable"),
            "failure_outcomes": _int_map("Count of failing points by effective_outcome.", stability="stable"),
            "fault_type_points": _int_map("Total returned points by fault_type.", stability="stable"),
            "fault_type_issue_points": _int_map("Issue points by fault_type.", stability="stable"),
            "fault_type_issue_reasons": _prop(
                "object",
                "Issue reason counts by fault_type (the per-type split of issue_reasons).",
                stability="diagnostic",
                additionalProperties={
                    "type": "object",
                    "additionalProperties": {"type": "integer", "minimum": 0},
                },
            ),
            "fault_type_issue_breakdown": _prop(
                "object",
                "Issue category counts by fault_type (the per-type split of issue_breakdown).",
                stability="diagnostic",
                additionalProperties={
                    "type": "object",
                    "additionalProperties": {"type": "integer", "minimum": 0},
                },
            ),
            "fault_type_bricks": _int_map("Brick points by fault_type.", stability="diagnostic"),
            "operation_kind_points": _int_map("Total returned points by operation_kind.", stability="stable"),
            "operation_kind_issue_points": _int_map("Issue points by operation_kind.", stability="stable"),
            "operation_kind_bricks": _int_map("Brick points by operation_kind.", stability="diagnostic"),
            "control": _control_summary_schema(),
            "control_error": _prop(
                "object",
                "Structured diagnostic when clean control failed or timed out.",
                stability="stable",
                nullable=True,
                additionalProperties=True,
            ),
            "point_counts": _point_counts_schema(),
            "known_findings": _prop("object", "Matched and unclassified finding breakdown when known_findings is configured.", stability="stable", nullable=True, additionalProperties=True),
            "known_finding_counts": _int_map("Counts of matched known finding classes (omitted when known_findings is unconfigured).", stability="stable"),
            "unclassified_findings": _nonneg_int("Count of findings not matched by any configured known_findings class.", stability="stable"),
            "expected_points": _prop("object", "Evaluation summary for expect.points assertions.", stability="stable", nullable=True, additionalProperties=True),
            "expected_points_error": _prop("string", "Failure summary when expect.points did not match.", stability="stable", nullable=True),
            "failures": _prop("array", "Subset of result rows that recorded findings.", stability="stable", items={"type": "object", "additionalProperties": True}),
            "recoveries": _nonneg_int("Injected fault points with an observed acceptable boot and no issues or timeout; does not imply a later boot ran.", stability="stable"),
            "resilient_rollbacks": _nonneg_int("Count of injected fault points that rolled back cleanly to the previous image.", stability="stable"),
            # Diagnostic and feature-specific summary fields
            "allowed_images": _str_list("Allowed firmware image names declared by success_criteria.allowed_images.", stability="diagnostic", nullable=True),
            "boot_time_breakdown": _prop("object", "Aggregated per-phase boot wall-time breakdown.", stability="diagnostic", nullable=True, additionalProperties=True),
            "bus_fault_points": _nonneg_int("Points ending in bus_fault.", stability="diagnostic"),
            "calibration_coverage": _prop("object", "Calibration write/erase coverage summary.", stability="diagnostic", nullable=True, additionalProperties=True),
            "calibration_point_coverage": _prop("object", "Calibration point coverage metadata.", stability="diagnostic", nullable=True, additionalProperties=True),
            "candidate_findings": _nonneg_int("Candidate findings before validation disposition.", stability="diagnostic"),
            "configured_fault_types": _str_list("Fault types configured for this sweep.", stability="diagnostic"),
            "confirm_skip_reasons": _int_map("Reasons confirmation runs were skipped.", stability="diagnostic"),
            "control_infrastructure_error_points": _nonneg_int("Control rows with infrastructure errors.", stability="diagnostic"),
            "control_skipped_points": _nonneg_int("Control rows skipped.", stability="diagnostic"),
            "control_timeout_points": _nonneg_int("Control rows timed out.", stability="diagnostic"),
            "defense_in_depth_held": _nonneg_int("Points where defense-in-depth layers held.", stability="diagnostic"),
            "defense_in_depth_layers": _prop("object", "Per-layer defense-in-depth counts.", stability="diagnostic", additionalProperties=True),
            "discarded_no_fault_fired": _nonneg_int("Points discarded because no fault fired.", stability="diagnostic"),
            "dismissed_findings": _nonneg_int("Candidate findings dismissed by finding validation.", stability="diagnostic"),
            "dos_crash_points": _nonneg_int("Points classified as DoS crash.", stability="diagnostic"),
            "dos_persistent_points": _nonneg_int("Instruction-skip DoS points with a failed initial boot and a separately observed failed fault-free boot; diagnostic only and does not change verdict status.", stability="diagnostic"),
            "dos_recovery_points": _nonneg_int("Instruction-skip points whose initial denial of service was followed by an observed successful boot.", stability="diagnostic"),
            "dropped_fault_types": _prop(
                "array",
                "Fault types configured in the profile but dropped as inapplicable to the platform.",
                stability="diagnostic",
                items={"type": "object", "additionalProperties": True},
            ),
            "exact_mram_evidence_points": _nonneg_int("Single-cut MRAM points with complete tracked-word evidence.", stability="diagnostic"),
            "extra_result_points": _nonneg_int("Returned points beyond the requested plan.", stability="diagnostic"),
            "fault_evidence": _prop("array", "Aggregated per-point fault evidence summaries.", stability="diagnostic", items={"type": "object", "additionalProperties": True}),
            "faulted_control_points": _nonneg_int("Control rows that unexpectedly had fault_injected=true.", stability="diagnostic"),
            "finding_stages": _prop("object", "Counts of findings by finding_stage.", stability="diagnostic", additionalProperties=True),
            "finding_stages_summary": _prop("string", "Human-readable summary of staged finding counts.", stability="diagnostic"),
            "finding_stages_total": _nonneg_int("Total findings accounted across stages.", stability="diagnostic"),
            "validated_findings": _nonneg_int("Findings confirmed by finding validation.", stability="diagnostic"),
            "full_bypass_points": _prop(
                "array",
                "List of fault_at values (integer indices or null) for injected points with full verification bypass and reportable issues.",
                items={"type": ["integer", "null"]},
            ),
            "glitch_realism": _prop("object", "Glitch realism diagnostics.", stability="diagnostic", nullable=True, additionalProperties=True),
            "hook_skip_reasons": _int_map("Reasons hook evaluations were skipped.", stability="diagnostic"),
            "ignored_issue_fault_types": _prop(
                "array",
                "Fault types configured in expect.ignored_issue_fault_types and excluded from verdict gating.",
                stability="diagnostic",
                items={"type": "string"},
            ),
            "ignored_issue_points": _nonneg_int(
                "Count of issue points excluded from verdict gating by expect.ignored_issue_fault_types.",
                stability="diagnostic",
            ),
            "ignored_issue_points_by_type": _int_map(
                "Per-fault-type counts of issue points excluded by expect.ignored_issue_fault_types.",
                stability="diagnostic",
            ),
            "incomplete_fault_points": _nonneg_int("Points classified as incomplete.", stability="diagnostic"),
            "incomplete_mram_evidence_points": _nonneg_int("Single-cut MRAM points with incomplete tracked-word evidence.", stability="diagnostic"),
            "instruction_skip_points": _nonneg_int("Instruction-skip fault points.", stability="diagnostic"),
            "issue_breakdown": _prop("object", "Detailed breakdown of issues by category.", stability="diagnostic", additionalProperties=True),
            "malformed_control_points": _nonneg_int("Malformed control rows.", stability="diagnostic"),
            "malformed_result_points": _nonneg_int("Malformed fault rows.", stability="diagnostic"),
            "memory": _prop("object", "Peak memory usage telemetry for this sweep.", stability="diagnostic", nullable=True, additionalProperties=True),
            "mram_uncorrectable_reads": _prop(
                "object",
                "MRAM uncorrectable-word mark and read counters, with a list of per-point read observations.",
                additionalProperties=False,
                properties={
                    "marked_points": _nonneg_int("Injected points with uncorrectable words marked at the fault."),
                    "read_points": _nonneg_int("Injected points with an observed uncorrectable-word read."),
                    "handled_points": _nonneg_int("Observed read points whose recovery boot succeeded."),
                    "faulted_points": _nonneg_int("Observed read points whose recovery boot faulted."),
                    "stalled_points": _nonneg_int("Observed read points whose recovery boot stalled."),
                    "other_failed_points": _nonneg_int("Observed read points with another failed recovery outcome."),
                    "observations": _prop(
                        "array",
                        "Per-point uncorrectable-word read observations, including fault_at, point_id, operation_kind, word addresses, read count, handling status and boot outcome.",
                        items={"type": "object", "additionalProperties": True},
                    ),
                },
            ),
            "per_mode_coverage_error": _prop("string", "Error message when per-mode torn-word coverage failed.", stability="diagnostic", nullable=True),
            "per_mode_coverage_failures": _prop("array", "Per-mode coverage failure details.", stability="diagnostic", items={"type": ["string", "object"]}),
            "per_mode_finding_failures": _prop("array", "Per-mode finding assertion failure details.", stability="diagnostic", items={"type": ["string", "object"]}),
            "per_mode_findings_error": _prop("string", "Error message when per-mode finding expectations failed.", stability="diagnostic", nullable=True),
            "phase2_skip_reasons": _int_map("Reasons phase-2 cuts were skipped.", stability="diagnostic"),
            "rc_injection": _prop("object", "Return-code injection summary.", stability="diagnostic", nullable=True, additionalProperties=True),
            "read_fault": _prop("object", "Read-fault campaign summary.", stability="diagnostic", nullable=True, additionalProperties=True),
            "recovered_after_failure_points": _nonneg_int("Issue points whose effective boot passed although another boot cycle failed.", stability="diagnostic"),
            "recovery_coverage": _prop("object", "Recovery code-coverage summary.", stability="diagnostic", nullable=True, additionalProperties=True),
            "recovery_state_search": _prop("object", "Recovery state-search summary (including stopped_reason, states_booted, worker_utilization).", stability="diagnostic", nullable=True, additionalProperties=True),
            "region_breakdown": _prop("object", "Issue breakdown by flash/MRAM address region.", stability="diagnostic", nullable=True, additionalProperties=True),
            "resolved_volatile_regions": _prop("array", "Resolved volatile memory regions excluded from persistent-state hashing.", stability="diagnostic", items={"type": "object", "additionalProperties": True}),
            "security_bypass_points": _nonneg_int("Points classified as security_bypass.", stability="stable"),
            "semantic_observation_points": _nonneg_int("Points with semantic observation failures.", stability="diagnostic"),
            "skip_reasons": _int_map("Aggregated skip reasons across all kinds.", stability="diagnostic"),
            "state_comparison": _prop("object", "Summary of persistent-state comparisons.", stability="diagnostic", nullable=True, additionalProperties=True),
            "success_implies_effect_issue_points": _nonneg_int("Points failing success_implies_effect checks.", stability="diagnostic"),
            "success_implies_effect_points": _prop(
                "array",
                "List of fault_at values (integer indices or null) for injected points with a success_implies_effect invariant violation.",
                items={"type": ["integer", "null"]},
            ),
            "terminal_error_escape_points": _nonneg_int("Terminal-error points that escaped the expected terminal path.", stability="diagnostic"),
            "terminal_error_unresolved_points": _nonneg_int("Terminal-error points with unresolved observations.", stability="diagnostic"),
            "timing": _prop("object", "Aggregated per-step millisecond timing averages and maxima.", stability="diagnostic", nullable=True, additionalProperties=True),
            "tolerated_followup_timeouts": _prop("object", "Summary of tolerated follow-up timeouts.", stability="diagnostic", nullable=True, additionalProperties=True),
            "total_differing_bytes": _nonneg_int("Sum of differing bytes across snapshot comparisons.", stability="diagnostic"),
            "total_ranges": _nonneg_int("Total differing byte ranges across snapshot comparisons.", stability="diagnostic"),
            "total_writes": _nonneg_int("Total calibrated writes when recorded in summary.", stability="diagnostic"),
            "writes_cap": _prop(
                "object",
                "Single-profile enumeration truncated by fault_sweep.max_writes_cap: an explicit bound or a geometry-derived state-mode count ({calibrated, cap}). Execute-mode automatic calibration above the cap or truncated by it is refused instead.",
                stability="diagnostic",
                nullable=True,
                additionalProperties=False,
                properties={
                    "calibrated": _nonneg_int("Requested or geometry-derived write count before applying max_writes_cap; this need not be a measured calibration total.", stability="diagnostic"),
                    "cap": _nonneg_int("Applied fault_sweep.max_writes_cap limit.", stability="diagnostic"),
                },
                required=["calibrated", "cap"],
            ),
            "trace_replay_cross_check": _prop("object", "Trace-replay cross-check diagnostic summary.", stability="diagnostic", nullable=True, additionalProperties=True),
            "trace_replay_cross_check_checked_indices": _prop("object", "Write/erase indices verified by trace-replay cross-checks ({program: [...], erase: [...]}).", stability="diagnostic", nullable=True, additionalProperties=True),
            "truncated": _prop("boolean", "True when a diagnostic list was truncated.", stability="diagnostic"),
            "uncorrectable_read_of_cut_word_points": _nonneg_int("Points hitting an uncorrectable ECC read on the cut word.", stability="diagnostic"),
            "validation_dispositions": _int_map("Counts of finding validation dispositions.", stability="diagnostic"),
            "verification_bypass_points": _prop(
                "array",
                "List of fault_at values (integer indices or null) for injected points where the first verification layer was bypassed.",
                items={"type": ["integer", "null"]},
            ),
            "verification_probe_classes": _int_map("Counts of verification probe finding classes.", stability="diagnostic"),
            "wall_time_s": _prop(
                "number",
                "Total wall-clock seconds elapsed during the runtime sweep.",
                stability="diagnostic",
                minimum=0.0,
                nullable=True,
            ),
            "zero_evaluated_fault_kind_error": _prop("string", "Error when a configured fault kind evaluated zero points.", stability="diagnostic", nullable=True),
            "zero_evaluated_fault_kinds": _str_list("Configured fault kinds with zero evaluated points.", stability="diagnostic"),
            "zero_point_fault_kind_error": _prop("string", "Error when a configured fault kind produced zero points.", stability="diagnostic", nullable=True),
            "zero_point_fault_kind_statuses": _prop("object", "Per-fault-kind zero-point status map.", stability="diagnostic", additionalProperties=True),
            "zero_point_fault_kinds": _str_list("Configured fault kinds that produced zero points.", stability="diagnostic"),
        },
    }


def _chain_corpus_report_summary_schema() -> Dict[str, Any]:
    return {
        "type": "object",
        "description": "Recovery chain-corpus replay and update summary embedded under summary.chain_corpus.",
        "x-stability": "stable",
        "additionalProperties": False,
        "properties": {
            "path": _prop("string", "Configured input corpus path.", stability="stable", nullable=True),
            "output_path": _prop("string", "Configured output corpus path when distinct from path.", stability="stable", nullable=True),
            "file": _prop("string", "Input corpus file path recorded by the audit.", stability="stable", nullable=True),
            "output_file": _prop("string", "Output corpus file path written by the audit.", stability="stable", nullable=True),
            "delta": _prop("string", "Sharded corpus delta file path when running in sharded mode.", stability="stable", nullable=True),
            "base_sha256": _prop("string", "Canonical SHA-256 digest of the input corpus base.", stability="stable", nullable=True),
            "configured": _prop("boolean", "Whether a chain corpus was configured for this state search.", stability="stable"),
            "plan_only": _prop("boolean", "True when the state search only planned its states (state_search.plan_only), so no corpus update was applied.", stability="stable"),
            "replay_only": _prop("boolean", "Whether the state search ran in replay-only mode.", stability="stable"),
            "replay_shard": _prop(["integer", "string", "null"], "Configured replay shard index or 'all'.", stability="stable"),
            "replayed_here": _prop("boolean", "Whether this shard replayed the corpus.", stability="stable"),
            "skipped_reason": _prop("string", "Reason corpus replay was skipped before execution (for example first_cut_selection_error).", stability="stable", nullable=True),
            "entries_available": _nonneg_int("Active corpus and seed entries available to replay.", stability="stable"),
            "entries_replayed": _nonneg_int("Active corpus entries replayed in this run.", stability="stable"),
            "entries_deferred": _nonneg_int("Active corpus entries without a complete replay in this run: deferred by replay limits, or stopped by the point budget before their last cut.", stability="stable"),
            "replay_max_entries": _nonneg_int("Effective entry-count cap for this corpus replay.", stability="stable"),
            "replay_max_wall_time_s": _prop("number", "Configured wall-clock budget in seconds for this corpus replay; null when unset.", stability="stable", exclusiveMinimum=0.0, nullable=True),
            "entries_approximate": _nonneg_int("Replayed entries resolved via approximate key matching, without the group_size-only replays that corpus.accept_group_size_change accepts as exact.", stability="stable"),
            "entries_not_found": _nonneg_int("Replayed entries whose keys were not found.", stability="stable"),
            "entries_recorded": _nonneg_int("Entries recorded in merged shard corpus output.", stability="diagnostic"),
            "replay_boots": _nonneg_int("Recovery boots performed to replay corpus entries.", stability="stable"),
            "replay_boots_counted_in_states_booted": _prop("boolean", "Whether replay_boots are included in recovery_state_search.states_booted.", stability="stable"),
            "prefix_boots_reused": _nonneg_int("Replay boots avoided because an earlier replay in the same run had already booted the same chain prefix.", stability="diagnostic"),
            "exploration_boots": _nonneg_int("Additional exploration boots performed beyond corpus replay.", stability="stable"),
            "replay_elapsed_s": _prop("number", "Wall-clock seconds spent replaying corpus entries.", stability="diagnostic", minimum=0.0, nullable=True),
            "records": _prop("array", "Per-entry replay records produced during corpus replay.", stability="stable", items={"type": "object", "additionalProperties": True}),
            "policy": _prop(
                "object",
                "Active corpus policy gates (error_on_regression, error_on_different_failure, error_on_not_found, error_on_deferred, error_on_approximate, accept_group_size_change).",
                stability="stable",
                additionalProperties={"type": "boolean"},
            ),
            "policy_failure": _prop("string", "Joined reasons of the configured corpus policy gates that failed; absent when every gate passed.", stability="stable"),
            "policy_refusals": _prop("array", "Structured policy refusal objects.", stability="stable", items={"type": "object", "additionalProperties": True}),
            "refused": _prop(
                "array",
                "List of structured {rule, reason, ...} refusal objects when corpus update or policy failed.",
                stability="stable",
                items={
                    "type": "object",
                    "required": ["rule", "reason"],
                    "properties": {
                        "rule": _enum_prop(
                            chain_corpus.CORPUS_REFUSAL_RULES,
                            "Canonical corpus refusal rule code.",
                            stability="stable",
                        ),
                        "reason": _prop("string", "Human-readable refusal reason.", stability="stable"),
                    },
                    "additionalProperties": True,
                },
            ),
            "rejected_update": _prop("string", "Path to .rejected.yaml snapshot written when an unsharded corpus update was refused.", stability="stable", nullable=True),
            "summary": _prop("object", "Update counter summary (known_failing, fixed, regressed, new, not_found, classifications, entries, discoveries, rekeyed, group_size_refreshed, retired).", stability="stable", nullable=True, additionalProperties=True),
            "candidates_without_keys": _nonneg_int("Discovery candidates lacking stable firmware keys.", stability="diagnostic"),
            "entry_cut_counts": _prop("object", "Map of entry_id to cut count.", stability="diagnostic", additionalProperties={"type": "integer"}),
            "deferred_reason": _enum_prop(chain_corpus.DEFERRED_REPLAY_REASONS, "Replay cap that stopped replay and deferred remaining entries, including a partially replayed last entry; null when neither replay cap stopped replay. Also recorded beside the counts in summary.runtime_sweep.recovery_state_search.corpus.", stability="stable", nullable=True),
            "deferred_reasons": _prop("array", "Reasons replay deferred remaining entries.", stability="stable", items={"type": "string", "enum": list(chain_corpus.DEFERRED_REPLAY_REASONS)}),
            "deferred_entries": _str_list("Entry IDs deferred by replay limits.", stability="stable"),
            "warnings": _str_list("Non-fatal corpus diagnostics.", stability="diagnostic"),
            "status": _prop("string", "Optional corpus update status.", stability="diagnostic", nullable=True),
        },
    }


def _clause_evidence_schema() -> Dict[str, Any]:
    campaign_schema: Dict[str, Any] = {
        "type": "object",
        "description": "Per-campaign clause evidence accounting.",
        "x-stability": "stable",
        "additionalProperties": False,
        "required": [
            "campaign",
            "requested_fault_points",
            "returned_fault_points",
            "points_evaluated",
            "returned_points_omitted",
            "omission_reasons",
            "verdicts",
            "boot_outcomes",
            "criteria",
            "absent_criteria",
            "campaign_coverage",
            "gaps",
        ],
        "properties": {
            "campaign": _prop("string", "Campaign name (for example runtime_sweep, multi_fault_runtime_sweep).", stability="stable"),
            "requested_fault_points": _prop("integer", "Fault points requested in this campaign (null when unavailable).", stability="stable", minimum=0, nullable=True),
            "returned_fault_points": _nonneg_int("Fault points returned in this campaign.", stability="stable"),
            "points_evaluated": _nonneg_int("Returned fault points included as clause evidence.", stability="stable"),
            "returned_points_omitted": _nonneg_int("Returned fault points omitted from clause evidence.", stability="stable"),
            "omission_reasons": _str_list(
                "List of counted reasons explaining returned_points_omitted (their leading counts sum to returned_points_omitted).",
                stability="stable",
            ),
            "verdicts": _int_map("Count of observation vs finding verdicts among evaluated points.", stability="stable"),
            "boot_outcomes": _int_map("Count of effective outcomes among evaluated points.", stability="stable"),
            "criteria": _prop(
                "object",
                "Map of selected criterion name to observed value counts.",
                stability="stable",
                additionalProperties={"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}},
            ),
            "absent_criteria": _str_list("Selected criteria that recorded zero observations.", stability="stable"),
            "campaign_coverage": _prop("object", "Campaign write/erase calibration coverage context.", stability="diagnostic", additionalProperties=True),
            "gaps": _str_list("Integrity or evidence gaps preventing full clause coverage.", stability="stable"),
            "previous_image": _prop("string", "Explanation emitted when previous_image outcomes appear.", stability="diagnostic"),
        },
    }
    clause_definition: Dict[str, Any] = {
        "type": "object",
        "description": "Validated clause definition from the active clause-map YAML.",
        "x-stability": "stable",
        "additionalProperties": True,
        "required": ["regulation", "paragraph", "citation", "paraphrase", "fault_scope", "limit"],
        "properties": {
            "regulation": _prop("string", "Regulation or standard name.", stability="stable"),
            "paragraph": _prop("string", "Clause or paragraph identifier.", stability="stable"),
            "citation": _prop("string", "Canonical reference URL or citation.", stability="stable"),
            "paraphrase": _prop("string", "Plain-language summary of the clause requirement.", stability="stable"),
            "fault_scope": _prop("string", "Fault scope filter (for example interruption, any_injection).", stability="stable"),
            "limit": _prop("string", "Explicit scope boundary and non-claim statement.", stability="stable"),
            "campaigns": _str_list("Campaign names selected by this clause definition.", stability="stable"),
            "criteria": _str_list("Criteria names selected by this clause definition.", stability="stable"),
        },
    }
    clause_item: Dict[str, Any] = {
        "type": "object",
        "description": "Clause evidence entry mapped from the active clause-map YAML.",
        "x-stability": "stable",
        "additionalProperties": False,
        "required": ["title", "definition", "campaigns"],
        "properties": {
            "title": _prop("string", "Display title for this clause evidence entry.", stability="stable"),
            "definition": clause_definition,
            "campaigns": _prop("array", "Per-campaign evidence entries for this clause.", stability="stable", items=campaign_schema),
        },
    }
    return {
        "type": "object",
        "description": "Regulatory/standard clause evidence computed from observed fault records.",
        "x-stability": "stable",
        "additionalProperties": False,
        "required": ["schema_version", "mapping_version", "profile", "limit", "unmapped_campaigns", "clauses"],
        "properties": {
            "schema_version": _prop("integer", "Clause-map schema version.", stability="stable", minimum=1),
            "mapping_version": _prop("integer", "Clause-map content version.", stability="stable", minimum=1),
            "profile": _prop("string", "Profile identifier recorded for this clause-evidence section.", stability="stable"),
            "limit": _prop("string", "Top-level scope limit disclaimer.", stability="stable"),
            "unmapped_campaigns": _str_list("Report campaign result keys present outside this clause mapping.", stability="stable"),
            "clauses": _prop("array", "Mapped clause evidence entries.", stability="stable", items=clause_item),
        },
    }


def _security_aggregate_schema() -> Dict[str, Any]:
    return {
        "type": "object",
        "description": "Top-level security finding aggregate across all campaigns in the report.",
        "x-stability": "stable",
        "additionalProperties": False,
        "required": [
            "schema_version",
            "status",
            "issue_points",
            "security_bypass_points",
            "brick_rate",
            "finding_sources",
            "security_bypass_sources",
            "inconclusive_reasons",
        ],
        "properties": {
            "schema_version": _enum_prop([1], "Version of the security_aggregate object (currently 1).", stability="stable", value_type="integer"),
            "status": _enum_prop(report_enums.SECURITY_AGGREGATE_STATUSES, "Aggregate security status (CLEAN, FINDINGS, or INCONCLUSIVE).", stability="stable"),
            "issue_points": _nonneg_int("Total trustworthy finding points summed across all campaigns.", stability="stable"),
            "security_bypass_points": _nonneg_int("Total security-bypass finding points summed across all campaigns.", stability="stable"),
            "brick_rate": _prop("number", "Maximum brick rate observed across runtime campaigns (0.0-1.0).", stability="stable", minimum=0.0, maximum=1.0),
            "finding_sources": _int_map("Map of campaign source name to finding point count.", stability="stable"),
            "security_bypass_sources": _int_map("Map of campaign source name to security-bypass point count.", stability="stable"),
            "inconclusive_reasons": _str_list("Diagnostics explaining why evidence is incomplete or unassessed.", stability="stable"),
        },
    }


def _mram_fault_evidence_schema() -> Dict[str, Any]:
    return {
        "type": ["object", "null"],
        "description": "Tracked-word program or erase evidence emitted for single-cut MRAM rows.",
        "x-stability": "stable",
        "additionalProperties": False,
        "properties": {
            "contract_version": _prop(
                "integer",
                "Version of the MRAM fault evidence payload (currently 1).",
                stability="stable",
                minimum=1,
            ),
            "operation_kind": _enum_prop(
                ["program", "erase"],
                "Operation kind recorded in this MRAM evidence payload.",
                stability="stable",
            ),
            "selected_write_index": _nonneg_int(
                "0-based planned write index selected for the cut.",
                stability="stable",
            ),
            "backend_write_index": _prop(
                "integer",
                "1-based backend program index at the cut.",
                stability="stable",
                minimum=1,
            ),
            "selected_erase_index": _nonneg_int(
                "0-based planned erase index selected for the cut.",
                stability="stable",
            ),
            "backend_erase_index": _prop(
                "integer",
                "1-based backend erase index at the cut.",
                stability="stable",
                minimum=1,
            ),
            "program_address": _prop(
                "string",
                "Absolute bus address of the faulted program or erase operation.",
                stability="stable",
            ),
            "erase_address": _prop(
                "string",
                "Absolute bus address of the faulted erase operation.",
                stability="stable",
            ),
            "offset": _nonneg_int(
                "Byte offset within the MRAM region.",
                stability="stable",
            ),
            "program_width": _prop(
                "integer",
                "Positive byte width of the faulted program unit (or erase size for erase rows).",
                stability="stable",
                minimum=1,
            ),
            "erase_size": _prop(
                "integer",
                "Positive byte size of the faulted erase operation.",
                stability="stable",
                minimum=1,
            ),
            "intended_bytes": _prop(
                "string",
                "Hex-encoded bytes intended to be written or filled by the cut operation.",
                stability="stable",
            ),
            "pre_program_bytes": _prop(
                "string",
                "Hex-encoded bytes present immediately before the cut.",
                stability="stable",
            ),
            "pre_erase_bytes": _prop(
                "string",
                "Hex-encoded bytes present immediately before the interrupted erase.",
                stability="stable",
            ),
            "post_fault_bytes": _prop(
                "string",
                "Hex-encoded bytes present immediately after the cut.",
                stability="stable",
            ),
            "post_erase_bytes": _prop(
                "string",
                "Hex-encoded bytes present immediately after the interrupted erase.",
                stability="stable",
            ),
            "write_trace_count": _nonneg_int(
                "Number of program trace events recorded up to and including the cut.",
                stability="stable",
            ),
            "erase_trace_count": _nonneg_int(
                "Number of erase trace events recorded up to and including the cut. Saved trace-replay rows written before cut-prefix clamping carry the calibration erase total, which rejudge and merge preserve unchanged.",
                stability="stable",
            ),
            "write_trace": _prop(
                "array",
                "Full ordered program trace up to and including the cut when TARDIGRADE_EMBED_EVIDENCE_WRITE_TRACE=1 (emitted on both live execute and trace-replay program rows).",
                stability="diagnostic",
                items={"type": "object", "additionalProperties": True},
            ),
            "erase_trace": _prop(
                "array",
                "Full ordered erase trace up to and including the cut when TARDIGRADE_EMBED_EVIDENCE_WRITE_TRACE=1 on live execute erase rows only (omitted on trace-replay erase rows, which report erase_trace_count only).",
                stability="diagnostic",
                items={"type": "object", "additionalProperties": True},
            ),
            "exact": _prop(
                "boolean",
                "True when every required MRAM fault-evidence invariant matched.",
                stability="stable",
            ),
            "fault_pc": _prop(
                "string",
                "Hex CPU program counter at the cut when captured.",
                stability="stable",
                nullable=True,
            ),
            "fault_call_context": _prop(
                "string",
                "Call-context identifier at the cut when captured.",
                stability="diagnostic",
                nullable=True,
            ),
            "word_marked_uncorrectable": _prop(
                "boolean",
                "Program evidence: true only when the faulted program word itself is marked uncorrectable (omitted otherwise, even if unrelated inherited marks remain in MRAM). Erase evidence: true when any uncorrectable word mark is present in the post-cut MRAM state (including inherited pre-cut marks) or the backend fault-marked flag is set; omitted otherwise.",
                stability="stable",
            ),
            "uncorrectable_word_address": _prop(
                "string",
                "Program evidence: program_address of the faulted word when word_marked_uncorrectable is true (omitted otherwise). Erase evidence: first address in uncorrectable_words when word_marked_uncorrectable is true (omitted otherwise).",
                stability="stable",
            ),
            "uncorrectable_words": _str_list(
                "Erase evidence only (omitted on program evidence): all surviving uncorrectable word addresses in the post-cut MRAM state, including marks inherited from the pre-cut baseline.",
                stability="stable",
            ),
            "capability_error": _prop(
                "string",
                "Diagnostic error when the backend could not prove exact evidence.",
                stability="stable",
            ),
        },
    }


def _command_failure_field() -> Dict[str, Any]:
    return _prop(
        "array", "Completed runner command failures retained across isolation; each names its error and covered points.",
        stability="diagnostic", items={
            "type": "object", "required": ["error", "fault_points", "fault_types"],
            "additionalProperties": False, "properties": {
                "error": {"type": "string"},
                "fault_points": {"type": "array", "items": {"type": "integer"}},
                "fault_types": {"type": "array", "items": {"type": "string"}},
            },
        },
    )


def _result_row_schema() -> Dict[str, Any]:
    return {
        "type": "object",
        "description": (
            "Per-point observation row emitted in runtime_sweep_results, multi_fault_results, "
            "or terminal_error_results. Core outcome/classification keys are stable; backend- and "
            "feature-specific telemetry keys are diagnostic."
        ),
        "x-stability": "stable",
        "additionalProperties": True,
        "properties": {
            "runner_command_failures": _command_failure_field(),
            "is_control": _prop("boolean", "True when this row is the unfaulted clean control.", stability="stable"),
            "point_id": _prop("string", "Human-readable point label (for example 'clean control', 'w[0]', 'power_loss[0] -> power_loss[1]').", stability="stable"),
            "fault_at": _prop("integer", "Executed fault operation index (or control sentinel).", stability="stable", nullable=True),
            "fault_requested": _prop("integer", "Planned fault operation index requested by the host.", stability="stable", nullable=True),
            "fault_type": _prop("string", "Canonical wire/planner fault type code (for example w, e, control, rs, p2:..., mf:...).", stability="stable", nullable=True),
            "fault_requested_type": _prop("string", "Requested fault type code before runtime normalization.", stability="diagnostic", nullable=True),
            "fault_observed_type": _prop("string", "Runtime's own observed fault label.", stability="diagnostic", nullable=True),
            "cascade": _prop("object", "Cascading write/erase cut evidence; stage_bounds records the recovery erase operation, measured count, null cap, and planned_range.", stability="diagnostic", additionalProperties=True),
            "operation_kind": _enum_prop(
                report_enums.OPERATION_KINDS,
                "Operation domain of the row (program, erase, control, or other).",
                stability="stable",
                nullable=True,
            ),
            "fault_injected": _prop("boolean", "True when the configured fault was injected during execution.", stability="stable"),
            "boot_outcome": _enum_prop(
                [*report_enums.BOOT_OUTCOMES, *report_enums.INTERNAL_BOOT_OUTCOMES],
                "Raw boot outcome recorded by the evaluator.",
                stability="stable",
                nullable=True,
            ),
            "initial_boot_outcome": _enum_prop(
                [*report_enums.BOOT_OUTCOMES, *report_enums.INTERNAL_BOOT_OUTCOMES],
                "Initial boot outcome prior to follow-up recovery boots.",
                stability="stable",
                nullable=True,
            ),
            "final_boot_outcome": _enum_prop(
                [*report_enums.BOOT_OUTCOMES, *report_enums.INTERNAL_BOOT_OUTCOMES],
                "Last judged boot outcome; copies the initial outcome when no follow-up ran or an automatic persistence retry timed out.",
                stability="stable",
                nullable=True,
            ),
            "effective_outcome": _enum_prop(
                report_enums.EFFECTIVE_OUTCOMES,
                "Outcome used for verdicts and summaries after check evaluation and follow-up promotion.",
                stability="stable",
                nullable=True,
            ),
            "fault_class": _enum_prop(
                [*report_enums.FAULT_CLASSES, *report_enums.INTERNAL_FAULT_CLASSES],
                "Boot-level classification; single_boot_failure records a transient instruction/read fault without a failing fault-free follow-up, while unrecoverable requires that follow-up for those faults.",
                stability="stable",
                nullable=True,
            ),
            "status": _enum_prop(
                report_enums.ROW_STATUSES,
                "Point evaluation status (cut_and_judged, not_cut, infrastructure_failure, skipped).",
                stability="stable",
                nullable=True,
            ),
            "failure_category": _enum_prop(
                report_enums.FAILURE_CATEGORIES,
                "Structured category distinguishing fault findings, invariant violations, timeouts, skips, and infra errors.",
                stability="stable",
                nullable=True,
            ),
            "error_kind": _enum_prop(
                report_enums.ROW_ERROR_KINDS,
                "Specific runner, timeout, cross-check, or harness error kind.",
                stability="stable",
                nullable=True,
            ),
            "error": _prop("string", "Diagnostic error message when status is infrastructure_failure or skipped.", stability="stable", nullable=True),
            "finding_stage": _prop("string", "Execution stage where the finding was first detected.", stability="stable", nullable=True),
            "boot_slot": _prop("string", "Booted slot name (for example exec, staging, primary).", stability="stable", nullable=True),
            "boot_slot_comparison": _prop("object", "Diagnostic cycle-zero slots by pc and vtor, each with observed and control reference slots; this comparison does not decide findings.", stability="diagnostic", additionalProperties=True),
            "effective_failed_checks": _prop("array", "Checks failed on the effective boot cycle.", stability="stable", items={"type": "object", "additionalProperties": True}),
            "failed_checks_detail": _prop("array", "Per-cycle failed check descriptors.", stability="stable", items={"type": "object", "additionalProperties": True}),
            "closest_declared_image": _prop("string", "Closest declared firmware image name from snapshot comparison.", stability="stable", nullable=True),
            "differing_bytes": _nonneg_int("Byte difference count from closest declared image.", stability="stable", nullable=True),
            "fault_snapshot": _prop("object", "Persistent-state snapshot summary and image comparison.", stability="stable", nullable=True, additionalProperties=True),
            "fault_snapshot_file": _prop("string", "Path to materialized persistent-state snapshot binary (omitted if unavailable).", stability="stable", nullable=True),
            "mram_fault_evidence": {"$ref": "#/definitions/mram_fault_evidence"},
            "marginal_operations": _prop("object", "Marginal write/erase stress evidence when configured.", stability="stable", nullable=True, additionalProperties=True),
            "failure_explanation": {"$ref": "#/definitions/failure_explanation"},
            "corpus_replay": _prop("object", "Chain-corpus replay resolution record for this row.", stability="stable", nullable=True, additionalProperties=True),
            "corpus_replay_step": _prop("boolean", "True when the row is a recovery boot of a chain-corpus replay (a prefix step or the final cut of an entry).", stability="diagnostic", nullable=True),
            "signals": _prop("object", "Raw evaluator/emulator signals; pc_slot and vtor_slot identify each register's slot, pc_expected_slot records the PC slot criterion, vector_table_relocated states whether VTOR is in a declared slot, <phase>_operation_counts records observed program and erase counts with the phase stop reason, and <phase>_last_slice_operation_counts records their deltas in the final execution slice (empty when counters reset or the machine aborted).", stability="diagnostic", additionalProperties=True),
            "boot_cycles": _prop("array", "Per-boot-cycle observation list, including unresolved automatic persistence retries.", stability="diagnostic", items={"type": "object", "additionalProperties": True, "properties": {
                "automatic_followup": _prop("boolean", "True for a persistence retry added to boot_cycles: 1. An unresolved timeout on this cycle retains the initial judgment and supplies no persistence or point-timeout evidence.", stability="diagnostic"),
            }}),
        },
    }


def build_audit_report_schema() -> Dict[str, Any]:
    """Build the Draft-07 JSON Schema for Tardigrade audit/rejudge/merged JSON reports."""
    return {
        "$schema": SCHEMA_DRAFT,
        "$id": f"{SCHEMA_ID_BASE}/audit-report.schema.json",
        "title": "Tardigrade Audit Report",
        "description": (
            "Versioned JSON schema for audit, rejudged, and merged Tardigrade reports. "
            "Top-level report_schema_version versions this report format; top-level "
            "schema_version records the input profile's schema version."
        ),
        "type": "object",
        "additionalProperties": False,
        "required": ["profile", "verdict"],
        "definitions": {
            "point_count_kind": _point_count_kind_schema(),
            "failure_explanation": _failure_explanation_schema(),
            "mram_fault_evidence": _mram_fault_evidence_schema(),
            "runtime_sweep_summary": _runtime_sweep_summary_schema(),
            "result_row": _result_row_schema(),
        },
        "properties": {
            "notices": _prop(
                "object", "Informational script notices; absent when none were recorded. Does not set has_warnings or change the verdict.",
                stability="stable", required=["entries", "omitted_calls"], additionalProperties=False,
                properties={
                    "entries": _prop("array", "At most 64 distinct texts in Unicode order, independent of producer scheduling.", stability="stable", maxItems=64, items={
                        "type": "object", "required": ["text", "calls"], "additionalProperties": False,
                        "properties": {
                            "text": {"type": "string", "minLength": 1, "maxLength": 512},
                            "calls": {"type": "integer", "minimum": 1},
                        },
                    }),
                    "omitted_calls": _nonneg_int("Recording calls whose text is outside the retained 64; repeated omitted texts count on every call.", stability="stable"),
                },
            ),
            "report_schema_version": _enum_prop(
                [report_enums.REPORT_SCHEMA_VERSION],
                "Version of the audit report JSON format (independent of profile schema_version).",
                stability="stable",
                value_type="integer",
            ),
            "schema_version": _prop(
                "integer",
                "Profile schema version copied from the input profile YAML (profile.schema_version).",
                stability="stable",
                nullable=True,
                minimum=1,
            ),
            "engine": _prop("string", "Execution engine identifier (for example 'renode-test').", stability="stable", nullable=True),
            "profile": _prop("string", "Profile name from the input profile YAML.", stability="stable"),
            "profile_path": _prop("string", "Filesystem path to the input profile YAML.", stability="stable", nullable=True),
            "project_root": _prop("string", "Resolved project root directory used during the audit.", stability="stable", nullable=True),
            "verdict": _prop(
                "string",
                "Top-level audit verdict string starting with PASS, FAIL, INCONCLUSIVE, or ERROR (separated by ' — ').",
                stability="stable",
                pattern=r"^(PASS|FAIL|INCONCLUSIVE|ERROR)(?:$| )",
            ),
            "error": _prop(
                ["object", "string", "null"],
                "Structured pre-first-record failure object ({message, exit_status, log_path}) or legacy error string.",
                stability="stable",
                properties={
                    "message": _prop("string", "Runner or setup failure message.", stability="stable"),
                    "exit_status": _prop("integer", "Subprocess exit code when available.", stability="stable", nullable=True),
                    "log_path": _prop("string", "Saved run-log directory path when available.", stability="stable", nullable=True),
                },
                additionalProperties=False,
            ),
            "expect": _prop(
                "object",
                "Profile expectation contract serialized into the report for rejudging and security aggregation.",
                stability="stable",
                additionalProperties=False,
                properties={
                    "should_find_issues": _prop("boolean", "Whether findings are expected by this regression profile.", stability="stable"),
                    "mode": _enum_prop(["regression", "exploratory", "hunt"], "Expectation mode.", stability="stable", nullable=True),
                    "control_outcome": _prop("string", "Expected clean-control boot outcome and per-fault-point expected outcome (default: 'success').", stability="stable", nullable=True),
                    "allow_control_only_issues": _prop("boolean", "Whether control-only issues satisfy should_find_issues without fault cuts.", stability="stable"),
                    "required_issue_reasons": _prop("array", "Exact issue_reasons keys required to appear when should_find_issues is true.", stability="stable", items={"type": "string"}),
                    "ignored_issue_fault_types": _prop("array", "Fault types whose issue points are excluded from verdict gating.", stability="stable", items={"type": "string"}),
                    "findings_per_mode": _prop(["boolean", "array", "null"], "Per-torn-word-mode finding expectations (boolean or list of mode names).", stability="diagnostic"),
                    "points": _prop(["array", "object", "null"], "Configured expect.points cut assertions.", stability="stable"),
                },
            ),
            "summary": _prop(
                "object",
                "Structured top-level verdict metadata and per-campaign summary sections.",
                stability="stable",
                additionalProperties=False,
                properties={
                    "verdict_status": _enum_prop(report_enums.VERDICT_STATUSES, "Structured verdict status (pass, fail, or error).", stability="stable"),
                    "verdict_causes": _prop(
                        "array",
                        "Independent sources that keep the verdict from being PASS, each recorded where it is decided; empty for a PASS. A source is listed even when another source's text heads the verdict.",
                        stability="stable",
                        items={
                            "type": "object",
                            "required": ["id", "reason"],
                            "additionalProperties": True,
                            "properties": {
                                "id": _enum_prop(
                                    report_enums.VERDICT_CAUSES,
                                    "Stable identifier of the source. An identifier never covers both a finding and an incomplete or failed check.",
                                    stability="stable",
                                ),
                                "reason": _prop("string", "Text this source contributes to the verdict (for complete_state_search_policy and complete_search_unclassified_findings, the policy's own reason).", stability="stable"),
                                "kind": _prop("string", "Condition within the source (for example timeouts, result_cardinality, stopped).", stability="diagnostic"),
                                "campaign": _prop("string", "Campaign the cause belongs to when it is not the main sweep (multi_fault, partial_staging, state_fuzz, fuzz_crash).", stability="diagnostic"),
                                "stopped_reason": _prop("string", "State-search stopped_reason behind a coverage_incomplete cause.", stability="stable"),
                                "component": _prop("string", "Component a multi-component cause belongs to.", stability="diagnostic"),
                                "inputs": _prop("array", "Report fields a rejudge could not re-evaluate (verdict_input_missing).", stability="stable", items={"type": "string"}),
                            },
                        },
                    ),
                    "has_warnings": _prop("boolean", "True when timeouts, read-fault warnings, or verdict warnings occurred.", stability="stable"),
                    "unclassified_findings": _nonneg_int("Total findings not matched by configured known_findings.", stability="stable"),
                    "runtime_sweep": {"$ref": "#/definitions/runtime_sweep_summary"},
                    "secondary_stage_bounds": _prop("array", "Measured secondary-stage ranges: stage prefix, operation, measured count, configured cap, and planned_range before sampling.", stability="diagnostic", items={"type": "object", "additionalProperties": True}),
                    "multi_fault_plan": _prop("object", "Multi-fault sequence plan; diagnostics.secondary_stage_bounds records each stage and prefix, operation, measured count, cap (null for explicit sequences), and planned_range.", stability="diagnostic", additionalProperties=True),
                    "multi_fault_runtime_sweep": {"$ref": "#/definitions/runtime_sweep_summary"},
                    "terminal_error_campaign": _prop("object", "Summary for terminal-error-path campaign.", stability="diagnostic", additionalProperties=True),
                    "combined": _prop("object", "Combined summary for multi-component profiles.", stability="stable", additionalProperties=True),
                    "per_component": _prop("object", "Per-component summaries for multi-component profiles.", stability="stable", additionalProperties=True),
                    "initial_states": _prop("object", "Aggregated summary for initial-state matrix runs.", stability="stable", additionalProperties=True),
                    "boundary_campaign": _prop("object", "Summary for boundary-value campaigns.", stability="diagnostic", additionalProperties=True),
                    "partial_staging": _prop("object", "Summary for partial-staging campaigns.", stability="diagnostic", additionalProperties=True),
                    "state_fuzz": _prop("object", "Summary for persistent-state fuzzer campaigns.", stability="diagnostic", additionalProperties=True),
                    "fuzz_crash": _prop("object", "Summary for fuzzer crash regression campaigns.", stability="diagnostic", additionalProperties=True),
                    "ownership_layout": _prop("object", "Whole-device flash/MRAM ownership assessment summary.", stability="stable", additionalProperties=True),
                    "geometry_preflight": _prop("object", "Compiled ELF flash-map geometry preflight result.", stability="stable", additionalProperties=True),
                    "cut_rotation": _prop("object", "Cut rotation of this run: count, index, modes or scalar_mode, campaign_sha256, plan_sha256, and per operation kind its fault_type, every planned cut index (cuts) and the cuts this run took (selected), with operations_sha256, the digests of the calibrated programs and erases.", stability="stable", additionalProperties=True),
                    "chain_corpus": _chain_corpus_report_summary_schema(),
                    "trigger_discovery": _prop("object", "Update-trigger auto-discovery summary.", stability="diagnostic", additionalProperties=True),
                    "authorization_review": _prop("object", "Authorization-review trace analysis summary.", stability="diagnostic", additionalProperties=True),
                    "flash_wear": _prop("object", "Flash wear and sector endurance summary.", stability="diagnostic", additionalProperties=True),
                    "error": _prop(["object", "string", "null"], "Pre-first-record error summary mirror.", stability="stable"),
                },
            ),
            "security_aggregate": _security_aggregate_schema(),
            "clause_evidence": _clause_evidence_schema(),
            "runtime_sweep_results": _prop("array", "Per-point rows from the main runtime sweep (including clean control).", stability="stable", items={"$ref": "#/definitions/result_row"}),
            "multi_fault_results": _prop("array", "Per-point rows from multi-fault campaigns.", stability="stable", items={"$ref": "#/definitions/result_row"}),
            "terminal_error_results": _prop("array", "Per-point rows from terminal-error-path campaigns.", stability="stable", items={"$ref": "#/definitions/result_row"}),
            "combined_results": _prop("array", "Combined multi-component result rows.", stability="stable", items={"type": "object", "additionalProperties": True}),
            "partial_staging_results": _prop("array", "Partial-staging truncation rows.", stability="diagnostic", items={"type": "object", "additionalProperties": True}),
            "state_fuzz_results": _prop("array", "Persistent-state fuzzer scenario rows.", stability="diagnostic", items={"type": "object", "additionalProperties": True}),
            "fuzz_crash_results": _prop("array", "Auto-converted fuzzer crash regression rows.", stability="diagnostic", items={"type": "object", "additionalProperties": True}),
            "boundary_campaign_results": _prop("array", "Boundary campaign child results.", stability="diagnostic", items={"type": "object", "additionalProperties": True}),
            "initial_state_results": _prop("array", "Child audit summaries for initial-state matrix profiles.", stability="stable", items={"type": "object", "additionalProperties": True}),
            "authorization_review_analysis": _prop("object", "Authorization-review analysis payload.", stability="stable", nullable=True, additionalProperties=True),
            "flash_wear": _prop("object", "Run-level flash wear evidence.", stability="stable", nullable=True, additionalProperties=True),
            "target_revision": _prop("string", "Explicit or derived target firmware revision label.", stability="stable", nullable=True),
            "target_source": _prop("object", "Declared target source provenance ({name, repository, revision}).", stability="stable", nullable=True, additionalProperties=True),
            # Run bookkeeping and diagnostic top-level fields
            "calibrated_writes": _nonneg_int("Calibrated write operation count.", stability="diagnostic", nullable=True),
            "calibrated_erases": _nonneg_int("Calibrated erase operation count.", stability="diagnostic", nullable=True),
            "setup_writes": _nonneg_int("Pre-boot/setup write count.", stability="diagnostic", nullable=True),
            "fault_points_tested": _nonneg_int("Planned main-runtime fault point count.", stability="diagnostic", nullable=True),
            "fault_points_tested_scope": _prop("string", "Scope note for fault_points_tested.", stability="diagnostic", nullable=True),
            "quick": _prop("boolean", "Whether --quick mode was active.", stability="diagnostic"),
            "heuristic": _prop("object", "Heuristic sweep selection summary.", stability="diagnostic", nullable=True, additionalProperties=True),
            "heuristic_config": _prop("object", "Active heuristic configuration parameters.", stability="diagnostic", nullable=True, additionalProperties=True),
            "multi_fault": _prop("object", "Multi-fault plan/configuration metadata.", stability="diagnostic", nullable=True, additionalProperties=True),
            "security_policy": _prop("object", "Active security policy configuration.", stability="diagnostic", nullable=True, additionalProperties=True),
            "rc_injection_config": _prop("object", "Return-code injection configuration (present only when configured).", stability="diagnostic", nullable=True, additionalProperties=True),
            "runtime_sweep_plan": _prop("array", "Planned main-runtime cut list.", stability="diagnostic", items={"type": "object", "additionalProperties": True}),
            "calibration": _prop("object", "Calibration execution metadata and boot-time breakdown.", stability="diagnostic", nullable=True, additionalProperties=True),
            "clean_trace": _prop("object", "Calibration program/erase totals and the non-program persistent_stores count; timeline sequences include stores.", stability="diagnostic", nullable=True, additionalProperties=True),
            "contracts": _prop("object", "Serialized state-probe and success-check contracts.", stability="diagnostic", nullable=True, additionalProperties=True),
            "execution": _prop("object", "Run timestamps, worker sizing, CLI policy flags, and artifact paths.", stability="diagnostic", nullable=True, additionalProperties=True),
            "emulation": _prop(
                "object",
                "Effective emulation clock settings applied during execution (for example advance_immediately).",
                stability="diagnostic",
                nullable=True,
                properties={
                    "advance_immediately": _prop(
                        "boolean",
                        "Whether Renode SetGlobalAdvanceImmediately was enabled for execute-mode sessions.",
                        stability="diagnostic",
                    ),
                },
                additionalProperties=False,
            ),
            "memory": _prop("object", "Peak process/cgroup memory telemetry.", stability="diagnostic", nullable=True, additionalProperties=True),
            "git": _prop("object", "Tardigrade checkout git commit/dirty metadata.", stability="diagnostic", nullable=True, additionalProperties=True),
            "resolved_base_profiles": _prop("array", "Resolved base_profile inheritance chain.", stability="diagnostic", items={"type": "object", "additionalProperties": True}),
            "resolved_profile": _prop("object", "Resolved runtime profile parameters consumed by scripts/probes.", stability="diagnostic", nullable=True, additionalProperties=True),
            "first_cut_states": _prop("object", "First-cut state deduplication summary and representatives; writeback identities describe durable storage after FIFO eviction, barriers and erases.", stability="diagnostic", nullable=True, additionalProperties=True),
            "recovery_coverage": _prop("object", "Run-level recovery code coverage breakdown.", stability="diagnostic", nullable=True, additionalProperties=True),
            "state_search_shard": _prop("object", "Shard metadata for sharded recovery state searches.", stability="diagnostic", nullable=True, additionalProperties=True),
            "state_search_merge": _prop("object", "Offline merge metadata produced by tardigrade merge-state-search.", stability="diagnostic", nullable=True, additionalProperties=True),
            "trigger_discovery": _prop("object", "Detailed update-trigger auto-discovery probe results.", stability="diagnostic", nullable=True, additionalProperties=True),
            "boundary_campaign": _prop("object", "Boundary campaign descriptor.", stability="diagnostic", nullable=True, additionalProperties=True),
            "multi_component": _prop("boolean", "True for multi-component audit reports.", stability="diagnostic"),
            "image_loads": _prop("array", "Observed firmware file loads: each entry holds slot, path, sha256, and address when known.", stability="diagnostic", items={"type": "object", "additionalProperties": True}),
            "image_loads_by_component": _prop("object", "Per-component observed firmware file loads: each entry holds slot, path, sha256, and address when known.", stability="diagnostic", additionalProperties=True),
            "control_combined_result": _prop("object", "Combined clean-control row for multi-component profiles.", stability="diagnostic", nullable=True, additionalProperties=True),
            "control_state": _prop("object", "Per-component clean-control states for multi-component profiles.", stability="diagnostic", nullable=True, additionalProperties=True),
            "control_invariant_violations": _prop("array", "Clean-control cross-component invariant violations.", stability="diagnostic", items={"type": ["object", "string"]}),
            "initial_states": _prop(["boolean", "array"], "True (or list) for initial-state matrix reports.", stability="diagnostic"),
            "terminal_error_paths": _prop("object", "Configured terminal-error-path definitions.", stability="diagnostic", nullable=True, additionalProperties=True),
            "trace_replay_cross_check": _prop("object", "Top-level trace-replay cross-check diagnostic.", stability="diagnostic", nullable=True, additionalProperties=True),
            "fault_distribution": _prop("object", "Observed fault address/type distribution.", stability="diagnostic", nullable=True, additionalProperties=True),
        },
    }


def build_corpus_summary_schema() -> Dict[str, Any]:
    """Build the Draft-07 JSON Schema for ``tardigrade corpus * --summary`` JSON files."""
    retired_item: Dict[str, Any] = {
        "type": "object",
        "description": "Structured record for a retired corpus entry.",
        "x-stability": "stable",
        "additionalProperties": True,
        "required": ["entry_id", "reason"],
        "properties": {
            "entry_id": _prop("string", "Retired corpus entry ID.", stability="stable"),
            "reason": _retirement_reason_prop(
                "Canonical retirement reason, or not_found_for_N_runs where N counts the consecutive not-found replays.",
            ),
            "purposes": _str_list("Purposes recorded on the retired entry.", stability="stable"),
            "superseded_by": _prop("string", "Successor entry ID when retired by supersession.", stability="stable", nullable=True),
            "supersession_reason": _prop("string", "Audit reason supplied to corpus supersede.", stability="stable", nullable=True),
        },
    }
    refusal_item: Dict[str, Any] = {
        "type": "object",
        "description": "Structured refusal diagnostic emitted when corpus publication or policy fails.",
        "x-stability": "stable",
        "additionalProperties": True,
        "required": ["rule", "reason"],
        "properties": {
            "rule": _enum_prop(
                chain_corpus.CORPUS_REFUSAL_RULES,
                "Canonical corpus refusal rule code.",
                stability="stable",
            ),
            "reason": _prop("string", "Human-readable refusal explanation.", stability="stable"),
            "entry_id": _prop("string", "Single entry ID involved in the refusal, if applicable.", stability="stable", nullable=True),
            "entry_ids": _str_list("List of entry IDs involved in the refusal, if applicable.", stability="stable"),
            "shard": _prop("integer", "Shard index involved in the refusal, if applicable.", stability="stable", nullable=True),
        },
    }
    skipped_sibling_item: Dict[str, Any] = {
        "type": "object",
        "description": "Sibling delta skipped during publish-shard --siblings.",
        "x-stability": "stable",
        "additionalProperties": True,
        "required": ["path", "reason"],
        "properties": {
            "path": _prop("string", "Filesystem path of the skipped sibling delta.", stability="stable"),
            "reason": _enum_prop(
                chain_corpus.SKIPPED_SIBLING_REASONS,
                "Canonical reason this sibling delta was skipped.",
                stability="stable",
            ),
            "detail": _prop("string", "Optional diagnostic detail.", stability="diagnostic", nullable=True),
        },
    }
    return {
        "$schema": SCHEMA_DRAFT,
        "$id": f"{SCHEMA_ID_BASE}/corpus-summary.schema.json",
        "title": "Tardigrade Corpus Command Summary",
        "description": (
            "JSON schema for --summary output written by tardigrade corpus merge, "
            "publish-shard, and supersede."
        ),
        "type": "object",
        "additionalProperties": False,
        "required": ["status", "refused"],
        "properties": {
            "status": _enum_prop(
                chain_corpus.CORPUS_SUMMARY_STATUSES,
                "Publication or validation outcome (published, refused, or validated_exploration_shard).",
                stability="stable",
            ),
            "added": _str_list("Entry IDs newly added to the corpus.", stability="stable"),
            "discoveries": _str_list("Entry IDs discovered by the published delta(s).", stability="stable"),
            "rekeyed": _prop("array", "Entries whose canonical IDs changed upon rekeying.", stability="stable", items={"type": "object", "additionalProperties": True}),
            "group_size_refreshed": _prop("array", "Entries whose group_size_hint was refreshed by a group_size-only replay ({entry_id, cuts: [{cut_index, old_group_size, new_group_size}]}).", stability="stable", items={"type": "object", "additionalProperties": True}),
            "rekeyed_seeds": _prop("array", "Seed entries resolved to firmware-keyed chains.", stability="stable", items={"type": ["string", "object"]}),
            "retired": _prop("array", "Structured objects describing entries retired during this operation.", stability="stable", items=retired_item),
            "retired_ids": _str_list("Sorted list of retired entry ID strings.", stability="stable"),
            "superseded": _prop("array", "Supersession records emitted by corpus supersede.", stability="stable", items={"type": "object", "additionalProperties": True}),
            "kept": _str_list("Active entry IDs retained from before the operation.", stability="stable"),
            "refused": _prop("array", "Structured refusal diagnostics (empty on success).", stability="stable", items=refusal_item),
            "skipped_siblings": _prop("array", "Sibling deltas skipped by publish-shard --siblings.", stability="stable", items=skipped_sibling_item),
            "output_before": _str_list("Active entry IDs present in --output before publication.", stability="diagnostic"),
            "new_in_output": _str_list("Discovered entry IDs not already present in --output before publication.", stability="stable"),
            "siblings": _prop("array", "Per-sibling discovery breakdown emitted by publish-shard --siblings.", stability="diagnostic", items={"type": "object", "additionalProperties": True}),
            "merge_summary": _prop("object", "Detailed inner merge update counters and per-entry classifications.", stability="diagnostic", nullable=True, additionalProperties=True),
        },
    }


def build_corpus_schema() -> Dict[str, Any]:
    """Build the Draft-07 JSON Schema for recovery-chain corpus YAML/JSON files.

    The schema declares the fields ``chain_corpus.normalize_corpus`` accepts
    (``CORPUS_FIELDS``, ``ENTRY_FIELDS``, and the cut-key fields) and no
    others, so a file the schema accepts has no key the loader refuses.
    """
    key_props: Dict[str, Any] = {
        "kind": _enum_prop(["write", "erase"], "Persistent operation kind.", stability="stable"),
        "function": _prop("string", "DWARF function that performed the operation.", stability="stable", minLength=1),
        "call_chain": _prop("array", "Functions calling that function, nearest caller first.", stability="stable", items={"type": "string", "minLength": 1}),
        "target": _prop(
            "object",
            "Operation target: an absolute address, or a named range and the offset within it.",
            stability="stable",
            oneOf=[
                {
                    "required": ["address"],
                    "properties": {"address": {"type": "integer", "minimum": 0}},
                    "additionalProperties": False,
                },
                {
                    "required": ["range", "offset"],
                    "properties": {
                        "range": {"type": "string", "minLength": 1},
                        "offset": {"type": "integer", "minimum": 0},
                    },
                    "additionalProperties": False,
                },
            ],
        ),
        "occurrence": _prop("integer", "1-based occurrence among the boot trace's operations with the same kind, function, and target.", stability="stable", minimum=1),
        "index_hint": _nonneg_int("Operation index when the key was recorded (a hint, not part of the chain ID).", stability="stable"),
        "group_size_hint": _prop("integer", "Number of operations with the same kind, function, and target when the key was recorded (a hint, not part of the chain ID).", stability="stable", minimum=1),
        "call_chain_occurrence_hint": _prop("integer", "1-based occurrence among those operations that also share the call chain, when the key was recorded (a hint, not part of the chain ID).", stability="stable", minimum=1),
    }
    key_item: Dict[str, Any] = {
        "type": "object",
        "description": "Firmware-anchored cut key identifying one persistent operation in a recovery chain.",
        "x-stability": "stable",
        "additionalProperties": False,
        "required": [*chain_corpus.KEY_IDENTITY_FIELDS, "index_hint"],
        "properties": key_props,
    }
    entry_props: Dict[str, Any] = {
        "id": _prop("string", "Canonical deterministic chain ID (chain-... or seed-...).", stability="stable"),
        "keys": _prop("array", "Ordered list of firmware-anchored cut keys.", stability="stable", items=key_item),
        "point_ids": _str_list("Ordinal point IDs (for example ['w[1]', 'e[2]']) for unresolved seed entries.", stability="stable"),
        "purposes": _str_list("Protection and origin tags (for example failure, boundary, seed).", stability="stable"),
        "seed_ids": _str_list("Original seed IDs resolved into this keyed entry.", stability="stable"),
        "not_found_runs": _nonneg_int("Consecutive runs where this chain's keys were not found.", stability="stable"),
        "ever_passed": _prop("boolean", "True once this chain has passed on a replay (monotonically protected).", stability="stable"),
        "pass_streak": _nonneg_int("Consecutive replays that passed.", stability="stable"),
        "failure_streak": _nonneg_int("Consecutive replays that failed.", stability="stable"),
        "signature": _prop("object", "Recorded failure signature (fault_class, boot_outcome, failed_checks, affected_paths).", stability="stable", nullable=True, additionalProperties=True),
        "signature_version": _prop("integer", "Signature derivation version used when recording signature (omitted on legacy v1 entries).", stability="stable", minimum=1),
        "state_identity": _prop("string", "Identity of the persistent state the chain reached when its signature was recorded.", stability="stable", nullable=True),
        "coverage_signature": _prop("string", "Digest of the recovery coverage the chain first reached.", stability="diagnostic", nullable=True),
        "last_outcome": _prop("string", "Last observed effective outcome.", stability="stable", nullable=True),
        "last_classification": _enum_prop(
            chain_corpus.ENTRY_CLASSIFICATIONS,
            "Last corpus classification assigned to this entry.",
            stability="stable",
            nullable=True,
        ),
        "last_resolution": _prop("array", "Key resolution details from the latest replay.", stability="diagnostic", items={"type": "object", "additionalProperties": True}),
        "last_replayed_generation": _nonneg_int("Corpus replay_generation in which this entry was last replayed (absent until a capped replay).", stability="diagnostic"),
        "retired_reason": _retirement_reason_prop(
            "Reason this entry was moved to retired: a canonical reason, or not_found_for_N_runs where N counts the consecutive not-found replays.",
            nullable=True,
        ),
        "superseded_by": _prop("string", "Successor entry ID when retired_reason is superseded.", stability="stable"),
        "supersession_reason": _prop("string", "Auditable reason given to corpus supersede.", stability="stable"),
        "supersession_forced": _prop("boolean", "True when corpus supersede --force was used.", stability="stable"),
        "displaced_by": _prop("string", "Entry ID that displaced this entry.", stability="diagnostic"),
    }
    entry_item: Dict[str, Any] = {
        "type": "object",
        "description": "Recovery-chain corpus entry (active under entries, retired history under retired).",
        "x-stability": "stable",
        "additionalProperties": False,
        "required": ["id"],
        "properties": entry_props,
    }
    return {
        "$schema": SCHEMA_DRAFT,
        "$id": f"{SCHEMA_ID_BASE}/corpus.schema.json",
        "title": "Tardigrade Recovery-Chain Corpus",
        "description": "Versioned schema for recovery-chain corpus YAML/JSON files.",
        "type": "object",
        "additionalProperties": False,
        "required": ["schema_version", "entries", "retired"],
        "properties": {
            "schema_version": _enum_prop(
                [chain_corpus.SCHEMA_VERSION],
                "Chain-corpus file format version (currently 1).",
                stability="stable",
                value_type="integer",
            ),
            "entries": _prop("array", "Active corpus entries replayed by state searches.", stability="stable", items=entry_item),
            "retired": _prop("array", "Retired corpus entries retained for history protection.", stability="stable", items=entry_item),
            "replay_generation": _nonneg_int("Number of replay runs counted since a replay limit first deferred entries; entries record the generation they were last replayed in.", stability="diagnostic"),
        },
    }


def all_schemas() -> Dict[str, Dict[str, Any]]:
    """Return mapping from schema filename to Draft-07 schema dictionary."""
    return {
        "audit-report.schema.json": build_audit_report_schema(),
        "corpus-summary.schema.json": build_corpus_summary_schema(),
        "corpus.schema.json": build_corpus_schema(),
    }


def compatibility_contract_snapshot(schema: Mapping[str, Any]) -> Dict[str, Any]:
    """Extract required keys and enum sets for schema-version compatibility testing."""
    required_paths: Dict[str, List[str]] = {}
    enum_paths: Dict[str, List[Any]] = {}

    def _walk(node: Any, path: str) -> None:
        if not isinstance(node, Mapping):
            return
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/definitions/"):
            target_name = ref.split("/", 2)[2]
            resolved = (schema.get("definitions") or {}).get(target_name)
            if isinstance(resolved, Mapping):
                node = resolved
        req = node.get("required")
        if isinstance(req, list) and req:
            required_paths[path or "$"] = sorted(str(x) for x in req)
        enum = node.get("enum")
        if isinstance(enum, list):
            enum_paths[path or "$"] = list(enum)
        props = node.get("properties")
        if isinstance(props, Mapping):
            for key, sub in sorted(props.items()):
                sub_path = f"{path}.{key}" if path else str(key)
                _walk(sub, sub_path)
        items = node.get("items")
        if isinstance(items, Mapping):
            _walk(items, f"{path}[]" if path else "[]")

    _walk(schema, "")
    return {
        "report_schema_version": report_enums.REPORT_SCHEMA_VERSION,
        "required": required_paths,
        "enums": enum_paths,
    }

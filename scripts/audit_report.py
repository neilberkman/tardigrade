"""Sweep result summarization, failure categorization, and git metadata.

Extracted from audit_bootloader.py to provide a focused module for
post-sweep reporting and region enrichment logic.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from boot_outcomes import PREVIOUS_IMAGE_EXPLANATION, PREVIOUS_IMAGE_VERDICT_NOTE
from boot_time_breakdown import summarize_boot_time_breakdowns
from fault_classification import (
    _effective_boot_result,
    _effective_boot_signals,
    annotate_instruction_skip_severity,
    annotate_boot_slot_evidence,
    classify_failure_class,
    classify_instruction_skip_severity,
    classify_issue_category,
    finding_glitch_realism,
    finding_validation_stage,
    finding_validation_disposition,
    instruction_skip_severity_model,
    instruction_skip_dos_persisted,
    is_resilient_rollback,
    profile_allows_previous_image,
    result_has_initial_timeout,
    result_has_issues,
    result_is_brick,
    result_is_infrastructure_error,
    result_is_invalidated_finding,
    result_is_recovery,
    result_is_skipped,
    result_is_timeout,
    result_issue_reasons,
    result_recovered_after_failure,
    result_is_software_return_code_fault,
    writeback_reconstruction_is_valid,
)
from fault_inject import (
    BootloaderRegionConfig,
    MetadataFaultRegion,
    classify_fault_region,
    validate_bootloader_vector_table,
)
from bypass_probe import (
    CLASSIFICATION_NO_PROBES,
    build_defense_in_depth_layers,
    classify_probe_result,
)
from chain_keys import cut_identity, digest, entry_id
from fault_types import (
    TRACE_COVERAGE_FAULT_TYPES,
    _fault_type_label,
    operation_kind_for_fault_type,
    operation_kind_for_row,
)
from profile_loader import ExpectConfig, ProfileConfig
from erase_geometry import erase_geometry_at
from point_counts import (
    _result_torn_word_mode,
    build_point_counts,
    merge_point_counts,
    requested_point_kinds_for_profile,
)
from read_fault_translation import (
    ReadFaultStats,
    cpu_path_capability_warning,
    read_fault_warning,
)
from recovery_coverage import summarize_recovery_coverage
from report_integrity import RUNTIME_INTEGRITY_COUNTERS
from report_points import annotate_point_ids, point_label
from verdicts import (
    expectation_requires_findings,
    is_exploratory_expectation,
    is_new_state_bound_cause,
    is_pass_verdict,
)


MAIN_RUNTIME_COMPATIBILITY_FIELD_SCOPES = {
    "total_fault_points": (
        "injected points in the main runtime sweep across all configured "
        "fault mechanisms; excludes controls and follow-on campaigns"
    ),
    "issue_points": (
        "reportable issue points among injected main-runtime points; "
        "excludes controls and follow-on campaigns"
    ),
    "brick_rate": (
        "main-runtime bricks divided by injected main-runtime points"
    ),
    "fault_type_points": (
        "injected main-runtime points grouped by fault type"
    ),
    "operation_kind_points": (
        "injected main-runtime points grouped as program or erase"
    ),
}


def finalize_runtime_sweep_summary(
    sweep_summary: Dict[str, Any],
    *,
    multi_fault_summary: Optional[Dict[str, Any]] = None,
    terminal_error_results: Optional[List[Dict[str, Any]]] = None,
    terminal_types: Optional[List[str]] = None,
    profile: Optional[ProfileConfig] = None,
) -> Dict[str, Any]:
    """Attach merged campaign ``point_counts.sources`` and canonical scope texts.

    Shared by live audits and ``report --rejudge`` so both emit identical
    summary key paths and ``compatibility_field_scopes`` descriptions.
    """
    point_count_blocks = [sweep_summary.get("point_counts")]
    point_count_sources = ["runtime_sweep"]
    if isinstance(multi_fault_summary, dict):
        point_count_blocks.append(multi_fault_summary.get("point_counts"))
        point_count_sources.append("multi_fault_runtime_sweep")
    if isinstance(terminal_error_results, list):
        terminal_point_counts = build_point_counts(
            terminal_error_results,
            planned_fault_types=terminal_types,
            expected_control_points=1,
            profile=profile,
            issue_predicate=lambda result: bool(
                isinstance(result.get("signals"), dict)
                and result["signals"].get("terminal_error_escaped")
            ),
        )
        point_count_blocks.append(terminal_point_counts)
        point_count_sources.append("terminal_error_campaign")
    sweep_summary["point_counts"] = merge_point_counts(*point_count_blocks)
    sweep_summary["point_counts"]["sources"] = point_count_sources
    sweep_summary["compatibility_field_scopes"] = dict(
        MAIN_RUNTIME_COMPATIBILITY_FIELD_SCOPES
    )
    return sweep_summary


def apply_unclassified_finding_policy(verdict: str, unclassified: int) -> str:
    """Make a verdict stricter when unclassified findings remain.

    The policy is intentionally monotonic: enabling the command-line guard
    cannot turn an existing failure or incomplete campaign into a pass.
    """
    if int(unclassified or 0) <= 0:
        return verdict
    if is_pass_verdict(verdict):
        return "FAIL \u2014 {} unclassified finding state(s)".format(
            int(unclassified)
        )
    return verdict


def complete_state_search_policy_reason(
    sweep_summary: Dict[str, Any],
    *,
    allow_empty_corpus: bool = False,
    allow_deferred_corpus_replay: bool = False,
) -> Optional[str]:
    """Return the first failed complete-state-search requirement.

    This policy is deliberately separate from the ordinary campaign verdict:
    exploratory searches may legitimately stop at a configured bound, while a
    caller opting into this gate is asking for evidence that the entire search
    frontier was exhausted and checked.
    """
    return _complete_state_search_policy_check(
        sweep_summary,
        allow_empty_corpus=allow_empty_corpus,
        allow_deferred_corpus_replay=allow_deferred_corpus_replay,
    )


def _complete_state_search_policy_check(
    sweep_summary: Dict[str, Any],
    *,
    allow_empty_corpus: bool,
    allow_deferred_corpus_replay: bool,
    waive_unclassified_findings: bool = False,
) -> Optional[str]:
    """Check the complete-state-search requirements in order.

    With *waive_unclassified_findings*, a nonzero unclassified-finding count
    is not a failure, which tells a search that failed on those findings
    alone from one that also misses another requirement.
    """
    search = sweep_summary.get("recovery_state_search")
    if not isinstance(search, dict):
        return "recovery_state_search is missing"

    stopped_reason = search.get("stopped_reason")
    if stopped_reason != "complete":
        return "recovery_state_search.stopped_reason must be complete, got {!r}".format(
            stopped_reason
        )

    def _count(
        mapping: Dict[str, Any], field: str, path: str
    ) -> Tuple[Optional[int], Optional[str]]:
        value = mapping.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return None, "{}.{} must be a non-negative integer".format(path, field)
        return value, None

    computed, error = _count(
        search, "first_cut_states_computed", "recovery_state_search"
    )
    if error:
        return error
    selected, error = _count(search, "first_cuts_selected", "recovery_state_search")
    if error:
        return error
    if computed != selected:
        return (
            "recovery_state_search.first_cut_states_computed must equal "
            "first_cuts_selected ({} != {})"
        ).format(computed, selected)
    if selected == 0:
        return "recovery_state_search.first_cuts_selected must be nonzero"
    first_cut_mode = search.get("first_cut_mode")
    if isinstance(first_cut_mode, str) and first_cut_mode.strip().lower() == "quick":
        return (
            "recovery_state_search.first_cut_mode is 'quick' "
            "(first, middle, and last cuts only); configure first_cuts.mode "
            "(for example 'all') for --require-complete-state-search"
        )

    states_computed, error = _count(
        search, "states_computed", "recovery_state_search"
    )
    if error:
        return error
    states_booted, error = _count(
        search, "states_booted", "recovery_state_search"
    )
    if error:
        return error
    if states_booted == 0:
        return "recovery_state_search.states_booted must be nonzero"
    states_reused, error = _count(
        search, "states_reused", "recovery_state_search"
    )
    if error:
        return error
    if "states_reused_exact" in search or "states_reused_by_read_set" in search:
        reused_exact, error = _count(
            search, "states_reused_exact", "recovery_state_search"
        )
        if error:
            return error
        reused_read_set, error = _count(
            search, "states_reused_by_read_set", "recovery_state_search"
        )
        if error:
            return error
        if reused_exact + reused_read_set != states_reused:
            return (
                "recovery_state_search.states_reused must equal "
                "states_reused_exact plus states_reused_by_read_set "
                "({} != {} + {})"
            ).format(states_reused, reused_exact, reused_read_set)
    read_set_report = search.get("read_set_reuse")
    if isinstance(read_set_report, dict):
        failed_verifications = read_set_report.get("verifications_failed", 0)
        if (
            not isinstance(failed_verifications, int)
            or isinstance(failed_verifications, bool)
            or failed_verifications != 0
        ):
            return (
                "recovery_state_search.read_set_reuse.verifications_failed "
                "must be zero, got {!r}"
            ).format(failed_verifications)
    snapshot_report = search.get("snapshot_start")
    if isinstance(snapshot_report, dict):
        snap_failed = snapshot_report.get("verifications_failed", 0)
        if (
            not isinstance(snap_failed, int)
            or isinstance(snap_failed, bool)
            or snap_failed < 0
        ):
            return (
                "recovery_state_search.snapshot_start.verifications_failed "
                "must be a non-negative integer, got {!r}"
            ).format(snap_failed)
        if snap_failed > 0:
            if not bool(snapshot_report.get("fallback_to_cold")):
                return (
                    "recovery_state_search.snapshot_start.verifications_failed "
                    "must be zero, got {!r} (recorded verification failure "
                    "without falling back to cold boots)"
                ).format(snap_failed)
            return (
                "recovery_state_search.snapshot_start.verifications_failed "
                "must be zero, got {!r} (earlier snapshot-started boots are "
                "unverified)"
            ).format(snap_failed)
        fu_failed = snapshot_report.get("followup_verifications_failed", 0)
        if (
            not isinstance(fu_failed, int)
            or isinstance(fu_failed, bool)
            or fu_failed < 0
        ):
            return (
                "recovery_state_search.snapshot_start.followup_verifications_failed "
                "must be a non-negative integer, got {!r}"
            ).format(fu_failed)
        if fu_failed > 0:
            if not bool(snapshot_report.get("followup_fallback_to_cold")):
                return (
                    "recovery_state_search.snapshot_start.followup_verifications_failed "
                    "must be zero, got {!r} (recorded follow-up verification "
                    "failure without falling back follow-up cycles to cold boots)"
                ).format(fu_failed)
            return (
                "recovery_state_search.snapshot_start.followup_verifications_failed "
                "must be zero, got {!r} (earlier follow-up snapshot-started "
                "boots are unverified)"
            ).format(fu_failed)
    if "workers" in search:
        worker_count, error = _count(search, "workers", "recovery_state_search")
        if error:
            return error
        if worker_count < 1:
            return "recovery_state_search.workers must be at least 1"

    for field in (
        "first_cuts_out_of_range",
        "first_cut_programs_out_of_range",
        "first_cut_erases_out_of_range",
    ):
        count, error = _count(search, field, "recovery_state_search")
        if error:
            return error
        if count:
            return "recovery_state_search.{} must be zero, got {}".format(
                field, count
            )

    checks_run, error = _count(search, "cross_checks_run", "recovery_state_search")
    if error:
        return error
    checks_passed, error = _count(
        search, "cross_checks_passed", "recovery_state_search"
    )
    if error:
        return error
    if checks_passed != checks_run:
        return (
            "recovery_state_search.cross_checks_passed must equal "
            "cross_checks_run ({} != {})"
        ).format(checks_passed, checks_run)

    corpus = search.get("corpus")
    if not isinstance(corpus, dict):
        return "recovery_state_search.corpus is missing"
    available, error = _count(
        corpus, "entries_available", "recovery_state_search.corpus"
    )
    if error:
        return error
    configured = corpus.get("configured", False)
    if not isinstance(configured, bool):
        return "recovery_state_search.corpus.configured must be a boolean"
    if configured and available == 0 and not allow_empty_corpus:
        return (
            "recovery_state_search.corpus.entries_available must be nonzero "
            "when corpus.configured is true"
        )
    replayed, error = _count(
        corpus, "entries_replayed", "recovery_state_search.corpus"
    )
    if error:
        return error
    not_found, error = _count(
        corpus, "entries_not_found", "recovery_state_search.corpus"
    )
    if error:
        return error
    deferred, error = _count(
        corpus, "entries_deferred", "recovery_state_search.corpus"
    )
    if error:
        return error
    replayed_here = corpus.get("replayed_here")
    if replayed_here is not None and not isinstance(replayed_here, bool):
        return "recovery_state_search.corpus.replayed_here must be a boolean"
    if replayed_here is not False:
        entry_cut_counts = corpus.get("entry_cut_counts")
        if entry_cut_counts is None:
            chain_corpus_block = sweep_summary.get("chain_corpus")
            if isinstance(chain_corpus_block, dict):
                entry_cut_counts = chain_corpus_block.get("entry_cut_counts")
        if entry_cut_counts is not None and not isinstance(entry_cut_counts, dict):
            return "recovery_state_search.corpus.entry_cut_counts must be a mapping"
        records = corpus.get("records")
        if records is not None and not isinstance(records, list):
            return "recovery_state_search.corpus.records must be a list"
        if entry_cut_counts is not None or records:
            from chain_corpus import replay_record_coverage_issues

            coverage_issues = replay_record_coverage_issues(
                records or (),
                entry_cut_counts=entry_cut_counts,
            )
            if coverage_issues:
                return "recovery_state_search.corpus: " + "; ".join(
                    item["reason"] for item in coverage_issues
                )
    if replayed_here is not False and replayed + not_found + deferred != available:
        return (
            "recovery_state_search.corpus replay accounting must balance "
            "entries_available ({} + {} + {} != {})"
        ).format(replayed, not_found, deferred, available)
    if replayed_here is not False and not_found > 0:
        return (
            "recovery_state_search.corpus.entries_not_found must be zero, got {}"
        ).format(not_found)
    if "entries_approximate" in corpus:
        approximate, error = _count(
            corpus, "entries_approximate", "recovery_state_search.corpus"
        )
        if error:
            return error
    else:
        from chain_corpus import count_approximate_records
        approximate = count_approximate_records(corpus.get("records") or ())
    if replayed_here is not False and approximate > 0:
        return (
            "recovery_state_search.corpus.entries_approximate must be zero, got {}"
        ).format(approximate)
    if replayed_here is not False and deferred > 0 and not allow_deferred_corpus_replay:
        return (
            "recovery_state_search.corpus.entries_deferred must be zero, got {}"
        ).format(deferred)

    replay_boots, error = _count(
        corpus, "replay_boots", "recovery_state_search.corpus"
    )
    if error:
        return error
    replay_boots_counted = corpus.get(
        "replay_boots_counted_in_states_booted"
    )
    if not isinstance(replay_boots_counted, bool):
        return (
            "recovery_state_search.corpus."
            "replay_boots_counted_in_states_booted must be a boolean"
        )
    exploration_boots = states_booted - (
        replay_boots if replay_boots_counted else 0
    )
    if exploration_boots < 0:
        return (
            "recovery_state_search.states_booted minus corpus.replay_boots "
            "must be non-negative ({} - {})"
        ).format(states_booted, replay_boots)
    if states_computed != exploration_boots + states_reused:
        return (
            "recovery_state_search.states_computed must equal exploration "
            "states_booted plus states_reused ({} != {} + {})"
        ).format(states_computed, exploration_boots, states_reused)

    integrity = sweep_summary.get("campaign_integrity")
    if not isinstance(integrity, dict):
        return "campaign_integrity is missing"
    if integrity.get("complete") is not True:
        return "campaign_integrity.complete must be true"

    unclassified = sweep_summary.get("unclassified_findings")
    if (
        not isinstance(unclassified, int)
        or isinstance(unclassified, bool)
        or unclassified < 0
    ):
        known = sweep_summary.get("known_findings")
        unclassified = known.get("unclassified") if isinstance(known, dict) else None
    if (
        not isinstance(unclassified, int)
        or isinstance(unclassified, bool)
        or unclassified < 0
    ) and "known_findings" not in sweep_summary:
        # Profiles without finding classes intentionally omit the classified
        # summary.  In that case every issue is unclassified, including the
        # clean zero-issue case used by scheduled complete-search gates.
        unclassified = sweep_summary.get("issue_points")
    if (
        not isinstance(unclassified, int)
        or isinstance(unclassified, bool)
        or unclassified < 0
    ):
        return "unclassified_findings must be a non-negative integer"
    if unclassified and not waive_unclassified_findings:
        return "unclassified_findings must be zero, got {}".format(unclassified)

    preflight = search.get("determinism_preflight")
    preflight_passed = False
    if isinstance(preflight, list) and preflight:
        preflight_passed = all(
            isinstance(item, dict)
            and item.get("matched", True) is not False
            and item.get("ok", True) is not False
            for item in preflight
        )
    elif isinstance(preflight, dict):
        preflight_samples = int(
            preflight.get(
                "passed",
                preflight.get("samples_passed", preflight.get("samples", 0)),
            )
            or 0
        )
        preflight_failed = int(preflight.get("failed", 0) or 0)
        preflight_passed = preflight_samples > 0 and preflight_failed == 0
    if not preflight_passed and isinstance(read_set_report, dict):
        preflight_passed = read_set_report.get("determinism_verified") is True
    deeper_booted_raw = search.get("deeper_cut_states_booted")
    if isinstance(deeper_booted_raw, int) and not isinstance(deeper_booted_raw, bool):
        deeper_booted = deeper_booted_raw
    else:
        deeper_booted = max(0, states_booted - computed)
    cross_check_every_cfg = search.get("cross_check_every")
    cross_checks_disabled = (
        isinstance(cross_check_every_cfg, int)
        and not isinstance(cross_check_every_cfg, bool)
        and cross_check_every_cfg == 0
    )
    if (
        checks_run == 0
        and not preflight_passed
        and (deeper_booted > 0 or cross_checks_disabled)
    ):
        return (
            "recovery_state_search.cross_checks_run must be at least 1 "
            "(or a passing determinism_preflight must run)"
        )
    return None


def complete_state_search_policy_cause(
    sweep_summary: Dict[str, Any],
    *,
    allow_empty_corpus: bool = False,
    allow_deferred_corpus_replay: bool = False,
    **details: Any
) -> Optional[Dict[str, Any]]:
    """Return the verdict cause of a failed complete-state-search policy.

    A search that meets every requirement except zero unclassified findings
    failed on those findings, and its cause is
    ``complete_search_unclassified_findings``.  Any other failure is a
    ``complete_state_search_policy`` cause.  ``reason`` is the policy's own
    reason in both.
    """
    reason = complete_state_search_policy_reason(
        sweep_summary,
        allow_empty_corpus=allow_empty_corpus,
        allow_deferred_corpus_replay=allow_deferred_corpus_replay,
    )
    if reason is None:
        return None
    met_except_unclassified = (
        _complete_state_search_policy_check(
            sweep_summary,
            allow_empty_corpus=allow_empty_corpus,
            allow_deferred_corpus_replay=allow_deferred_corpus_replay,
            waive_unclassified_findings=True,
        )
        is None
    )
    return _verdict_cause(
        "complete_search_unclassified_findings"
        if met_except_unclassified
        else "complete_state_search_policy",
        reason,
        **details
    )


def apply_complete_state_search_policy(
    verdict: str,
    sweep_summary: Dict[str, Any],
    *,
    allow_empty_corpus: bool = False,
    allow_deferred_corpus_replay: bool = False,
) -> str:
    """Apply the opt-in complete-search gate without hiding prior failures."""
    reason = complete_state_search_policy_reason(
        sweep_summary,
        allow_empty_corpus=allow_empty_corpus,
        allow_deferred_corpus_replay=allow_deferred_corpus_replay,
    )
    if reason is None:
        return verdict
    detail = "complete state-search policy: {}".format(reason)
    normalized = str(verdict or "").strip()
    if is_pass_verdict(verdict):
        return "FAIL \u2014 " + detail
    if normalized.upper().startswith("FAIL"):
        return "{} ({})".format(verdict, detail)
    return "FAIL \u2014 {} (prior verdict: {})".format(detail, normalized or "unavailable")


def _result_is_point_budget_timeout(result: Dict[str, Any]) -> bool:
    """Return True when a timed-out result was cut short by --point-budget-s."""
    if result.get("point_budget_exceeded") is True:
        return True
    if str(result.get("skip_reason") or "").strip().lower() == "point_budget_exceeded":
        return True
    signals = result.get("signals")
    if isinstance(signals, dict):
        if signals.get("point_budget_exceeded") is True:
            return True
        if (
            str(signals.get("recovery_skipped_reason") or "").strip().lower()
            == "point_budget_exceeded"
        ):
            return True
    for cycle in result.get("boot_cycles") or ():
        if isinstance(cycle, dict):
            if cycle.get("point_budget_exceeded") is True:
                return True
            cs = cycle.get("signals")
            if isinstance(cs, dict) and cs.get("point_budget_exceeded") is True:
                return True
    return False


def _instruction_limit_timeout_evidence(result: Dict[str, Any]) -> Tuple[bool, bool]:
    """Read instruction stops and final-slice activity from boot telemetry."""
    containers = [result]
    containers.extend(
        cycle for cycle in result.get("boot_cycles") or ()
        if isinstance(cycle, dict) and cycle.get("boot_outcome") == "timeout"
    )
    limited = False
    storage_active = False
    for container in containers:
        signals = container.get("signals")
        if not isinstance(signals, dict):
            continue
        for key, reason in signals.items():
            if not key.endswith("_stop_reason"):
                continue
            if str(reason or "").partition("(")[0] != "instruction_limit":
                continue
            limited = True
            prefix = key[:-len("_stop_reason")]
            counts = signals.get(prefix + "_last_slice_operation_counts")
            if isinstance(counts, dict):
                storage_active |= any(
                    type(counts.get(kind)) is int and counts[kind] > 0
                    for kind in ("program", "erase")
                )
    return limited, storage_active


def describe_hard_fault_signal(signals: Any) -> str:
    """Return a concise description of the signal(s) that caused a hard_fault outcome."""
    if not isinstance(signals, dict):
        return ""
    reasons: List[str] = []

    def _add(text: str) -> None:
        if text and text not in reasons:
            reasons.append(text)

    exec_ev = signals.get("recovery_execution")
    if isinstance(exec_ev, dict):
        if exec_ev.get("lockup_observed"):
            _add("recovery_execution.lockup_observed=True")
        if exec_ev.get("hardfault_observed"):
            detail = "recovery_execution.hardfault_observed=True"
            extras = []
            for reg in ("cfsr", "hfsr", "ipsr", "exception_number"):
                val = exec_ev.get(reg)
                if val not in (None, 0, "0", "0x0", "0x00000000", ""):
                    extras.append("{}={}".format(reg, val))
            if exec_ev.get("fault_exception_active"):
                extras.append("fault_exception_active=True")
            if exec_ev.get("hardfault_handler_active"):
                if exec_ev.get("fault_exception_active"):
                    extras.append("hardfault_handler_active=True")
                elif exec_ev.get("hardfault_shares_reset_vector"):
                    extras.append(
                        "hardfault_handler_active=True (PC at HardFault entry sharing Reset entry; no exception active)"
                    )
                else:
                    extras.append(
                        "hardfault_handler_active=True (PC at distinct HardFault/BusFault vector entry)"
                    )
            if extras:
                detail += " ({})".format(", ".join(extras))
            _add(detail)
        if exec_ev.get("reset_vector_valid") is False:
            extra_rv = []
            for fld in ("reset_vector_sp", "reset_vector_pc"):
                if exec_ev.get(fld) is not None:
                    extra_rv.append("{}={}".format(fld, exec_ev.get(fld)))
            suffix = " ({})".format(", ".join(extra_rv)) if extra_rv else ""
            _add("recovery_execution.reset_vector_valid=False{}".format(suffix))
        ev_stop = str(exec_ev.get("stop_reason") or "").strip()
        if ev_stop and any(tok in ev_stop.lower() for tok in ("fault", "lockup")):
            _add("recovery_execution.stop_reason={!r}".format(ev_stop))

    for subkey in ("approved_image_running", "dwell"):
        sub = signals.get(subkey)
        if isinstance(sub, dict):
            fail_r = str(sub.get("failure_reason") or "").strip()
            if fail_r:
                _add("{}.failure_reason={!r}".format(subkey, fail_r))

    if signals.get("lockup_observed"):
        _add("lockup_observed=True")
    if signals.get("hardfault_observed"):
        _add("hardfault_observed=True")
    if signals.get("hardfault_handler_active"):
        _add("hardfault_handler_active=True")
    if signals.get("fault_exception_active"):
        _add("fault_exception_active=True")
    for reg in ("cfsr", "hfsr"):
        val = signals.get(reg)
        if val not in (None, 0, "0", "0x0", "0x00000000", ""):
            _add("{}={}".format(reg, val))
    for phase_key in ("phase2_stop_reason", "phase1_stop_reason", "phase_followup_stop_reason"):
        val = str(signals.get(phase_key) or "").strip()
        if val and any(tok in val.lower() for tok in ("fault", "lockup")):
            _add("{}={!r}".format(phase_key, val))
    top_reason = str(signals.get("failure_reason") or "").strip()
    if top_reason and not reasons:
        _add("failure_reason={!r}".format(top_reason))

    return ", ".join(reasons)


def summarize_expected_points(
    results: List[Dict[str, Any]],
    expectations: Dict[str, Dict[str, Any]],
    *,
    not_requested: Optional[List[str]] = None,
    require_not_requested: bool = False,
) -> Dict[str, Any]:
    """Compare exact-cut expectations with finalized runtime result fields."""
    by_id: Dict[str, List[Dict[str, Any]]] = {}
    for result in results:
        if result.get("is_control"):
            continue
        point_id = str(result.get("point_id") or point_label(result))
        by_id.setdefault(point_id, []).append(result)
    excluded = set(not_requested or ())
    records = []
    failures = []

    for point_id, required in expectations.items():
        matching = by_id.get(point_id) or []
        if not matching:
            status = "not_requested" if point_id in excluded else "missing"
            record = {
                "point_id": point_id,
                "status": status,
                "required": dict(required),
                "observed": {},
                "mismatches": [],
            }
            if status == "missing":
                record["mismatches"].append(
                    {"field": "result", "expected": "present", "actual": "missing"}
                )
                failures.append("{} field result is missing".format(point_id))
            elif require_not_requested:
                record["mismatches"].append(
                    {
                        "field": "request_range",
                        "expected": "requested",
                        "actual": "not_requested",
                    }
                )
                failures.append(
                    "{} field request_range is not_requested".format(point_id)
                )
            records.append(record)
            continue

        result = matching[0]
        signals = _effective_boot_signals(result)
        effective_outcome, _effective_slot = _effective_boot_result(result)
        observed_status = str(result.get("status") or "").strip()
        if not observed_status:
            if result_is_infrastructure_error(result) or result_has_initial_timeout(result):
                observed_status = "infrastructure_failure"
            elif result_is_skipped(result):
                observed_status = "skipped"
            elif result.get("fault_injected") is True:
                observed_status = "cut_and_judged"
            else:
                observed_status = "not_cut"
        success_checks = signals.get("success_checks")
        success_checks = success_checks if isinstance(success_checks, dict) else {}
        initial_boot_outcome = result.get("initial_boot_outcome")
        if initial_boot_outcome is None:
            initial_boot_outcome = result.get("boot_outcome")
        observed = {
            "status": observed_status,
            "effective_outcome": result.get("effective_outcome") or effective_outcome,
            "initial_boot_outcome": initial_boot_outcome,
            "fault_injected": result.get("fault_injected") is True,
            "torn_word_mode": _result_torn_word_mode(result),
            "matched_allowed_image": (
                signals.get("matched_allowed_image")
                if signals.get("matched_allowed_image") is not None
                else result.get("matched_allowed_image")
            ),
            "memory_checks_ok": (
                signals.get("memory_checks_ok")
                if signals.get("memory_checks_ok") is not None
                else success_checks.get("memory_checks_ok")
            ),
        }
        mismatches = []
        for field, expected in required.items():
            actual = observed.get(field)
            if actual != expected:
                mismatches.append(
                    {"field": field, "expected": expected, "actual": actual}
                )
                failures.append(
                    "{} field {} expected {!r}, got {!r}".format(
                        point_id, field, expected, actual
                    )
                )
        if len(matching) > 1:
            mismatches.append(
                {
                    "field": "result_count",
                    "expected": 1,
                    "actual": len(matching),
                }
            )
            failures.append(
                "{} field result_count expected 1, got {}".format(
                    point_id, len(matching)
                )
            )
        records.append(
            {
                "point_id": point_id,
                "status": "matched" if not mismatches else "mismatch",
                "required": dict(required),
                "observed": observed,
                "mismatches": mismatches,
            }
        )
    return {
        "configured": len(expectations),
        "matched": sum(record["status"] == "matched" for record in records),
        "not_requested": sum(
            record["status"] == "not_requested" for record in records
        ),
        "failed": len(failures),
        "records": records,
        "failures": failures,
    }


def ownership_assessment(plan: Any) -> Tuple[bool, str]:
    """Return whether whole-device ownership was assessed, including components."""
    if not isinstance(plan, dict):
        return False, "ownership plan is unavailable"
    if plan.get("status") != "assessed":
        return False, str(
            plan.get("reason") or "ownership manifest completeness was not asserted"
        )
    components = plan.get("components")
    if components is None:
        return True, ""
    if not isinstance(components, dict):
        return False, "component ownership plans are malformed"
    for name in sorted(components):
        assessed, reason = ownership_assessment(components[name])
        if not assessed:
            return False, "component {}: {}".format(name, reason)
    return True, ""


def ownership_plan_for_report(plan: Any) -> Dict[str, Any]:
    """Return a serializable ownership assessment for report-only callers."""
    if isinstance(plan, dict):
        return plan
    return {
        "version": 1,
        "complete": False,
        "status": "not_assessed",
        "reason": "ownership plan is unavailable",
        "bounds": [],
        "geometry": [],
        "regions": [],
        "write_ranges": [],
    }


def qualify_ownership_verdict(verdict: str, plan: Any) -> str:
    """Prevent a PASS label from implying unperformed whole-device analysis."""
    assessed, _reason = ownership_assessment(plan)
    if is_pass_verdict(verdict) and not assessed:
        return verdict + " — whole-device layout not assessed"
    return verdict


def _fault_type_base_code(fault_type: Any) -> str:
    raw = str(fault_type or "").strip().lower()
    if not raw:
        return ""
    return raw.split(":", 1)[0]


def enrich_results_with_fault_regions(
    results,  # type: List[Dict[str, Any]]
    metadata_regions,  # type: List[MetadataFaultRegion]
    bootloader_region=None,  # type: Optional[BootloaderRegionConfig]
):
    # type: (...) -> None
    """Annotate each result dict with a 'fault_region' classification."""
    if not metadata_regions and bootloader_region is None:
        return
    for r in results:
        if r.get("is_control", False):
            continue
        fault_addr = r.get("fault_address", "0x00000000")
        if isinstance(fault_addr, str):
            addr = int(fault_addr, 16)
        else:
            addr = int(fault_addr)
        r["fault_region"] = classify_fault_region(addr, metadata_regions, bootloader_region=bootloader_region)


def compute_region_breakdown(
    results,  # type: List[Dict[str, Any]]
    expected_outcome,  # type: str
):
    # type: (...) -> Dict[str, Dict[str, int]]
    """Compute per-region brick/issue/total counts from enriched results."""
    breakdown = {}  # type: Dict[str, Dict[str, int]]
    for r in results:
        if r.get("is_control", False):
            continue
        if not r.get("fault_injected", False):
            continue
        region = r.get("fault_region")
        if region is None:
            continue
        if region not in breakdown:
            breakdown[region] = {
                "total": 0,
                "bricks": 0,
                "issues": 0,
                "recoveries": 0,
                "timeouts": 0,
            }
        bucket = breakdown[region]
        bucket["total"] += 1
        if result_is_timeout(r):
            bucket["timeouts"] += 1
        if result_has_initial_timeout(r):
            continue
        if result_is_brick(r):
            bucket["bricks"] += 1
        if result_has_issues(r, expected_outcome):
            bucket["issues"] += 1
        elif result_is_recovery(r, expected_outcome):
            bucket["recoveries"] += 1
    return breakdown


def check_bootloader_integrity(
    flash_bytes: bytes,
    bootloader_region: BootloaderRegionConfig,
    sram_start: int = 0x20000000,
    sram_end: int = 0x30000000,
):
    # type: (...) -> Tuple[bool, str]
    """Validate the bootloader region's vector table."""
    region_offset = bootloader_region.base
    region_end = region_offset + bootloader_region.size
    if region_end > len(flash_bytes):
        return False, "flash snapshot too small for bootloader region"
    region_data = flash_bytes[region_offset:region_end]
    return validate_bootloader_vector_table(
        region_data,
        bootloader_region.base,
        bootloader_region.size,
        sram_start=sram_start,
        sram_end=sram_end,
    )


def categorize_failure(
    result: Dict[str, Any],
    total_writes: int,
    profile: ProfileConfig,
) -> Dict[str, Any]:
    """Classify a single failure by outcome type and fault region."""
    fp = result.get("fault_at", 0)
    eff_outcome, _ = _effective_boot_result(result)
    outcome = eff_outcome if eff_outcome is not None else "unknown"
    fault_addr = result.get("fault_address", "0x00000000")

    # Parse fault address.
    if isinstance(fault_addr, str):
        addr = int(fault_addr, 16)
    else:
        addr = int(fault_addr)

    # Determine which memory region the faulted write targeted.
    # MCUboot puts trailers at the end of each slot (last page), so
    # check trailer before data to get the more specific classification.
    region = "unknown"
    page_size = getattr(profile.memory, "page_size", 4096)
    if isinstance(profile, ProfileConfig):
        erase_regions, _ = profile._slot_erase_geometry()
    else:
        # Merged reports supply recorded memory geometry without a profile file.
        erase_regions = getattr(profile.memory, "erase_regions", ())
    for slot_name, slot_info in profile.memory.slots.items():
        slot_end = slot_info.base + slot_info.size
        _unit, trailer_start = erase_geometry_at(slot_end - 1, erase_regions, page_size, slot_info.base)
        if trailer_start <= addr < slot_end:
            region = slot_name + "_trailer"
            break
        if slot_info.base <= addr < slot_end:
            region = slot_name + "_data"
            break

    # Swap phase based on position.
    if total_writes and total_writes > 0:
        pct = fp / total_writes
    else:
        pct = 0.0
    if pct < 0.01:
        phase = "early"
    elif pct > 0.99:
        phase = "late"
    else:
        phase = "mid"

    payload = {
        "fault_at": fp,
        "point_id": result.get("point_id") or point_label(result),
        "outcome": outcome,
        "failure_class": classify_failure_class(result),
        "fault_address": fault_addr,
        "region": region,
        "phase": phase,
        "position_pct": round(pct * 100, 2),
    }
    recovery_search = result.get("recovery_state_search")
    state_identity = result.get("state_identity")
    if not state_identity and isinstance(recovery_search, dict):
        state_identity = recovery_search.get("state_identity")
    if state_identity:
        payload["state_identity"] = str(state_identity)
    payload["operation_kind"] = operation_kind_for_row(result)
    for field in (
        "status",
        "error_kind",
        "effective_outcome",
        "effective_failed_checks",
        "failed_checks_detail",
        "failure_category",
        "recovery_skipped_reason",
        "point_budget_exceeded",
        "closest_declared_image",
        "differing_bytes",
        "finding_class",
        "finding_address",
        "finding_codes",
        "followup_timeout",
        "followup_timeout_cycles",
        "followup_timeout_tolerated",
        "verified",
    ):
        if result.get(field) is not None:
            payload[field] = result.get(field)
    if result.get("mram_torn_word") is not None:
        payload["mram_torn_word"] = result["mram_torn_word"]
    if result.get("torn_word") is not None:
        payload["torn_word"] = result["torn_word"]
    issue_reasons = result_issue_reasons(
        result,
        getattr(profile.expect, "control_outcome", "success") if profile else "success",
    )
    if issue_reasons:
        payload["issue_reasons"] = issue_reasons
    if result.get("semantic_assertion_failures"):
        payload["semantic_assertion_failures"] = result.get("semantic_assertion_failures")
    if result.get("semantic_observation_failures"):
        payload["semantic_observation_failures"] = result.get(
            "semantic_observation_failures"
        )
    if result.get("invariant_violations"):
        payload["invariant_violations"] = result.get("invariant_violations")
    if result.get("metadata_delta_violations"):
        payload["metadata_delta_violations"] = result.get("metadata_delta_violations")
    if result.get("fault_sequence"):
        payload["fault_sequence"] = result["fault_sequence"]
    stages = result.get("per_fault_states")
    if isinstance(stages, list) and stages:
        payload["fault_stages"] = [
            {
                **{
                    key: stage.get(key)
                    for key in ("stage", "fault_at", "fault_type", "outcome")
                },
                "point_id": point_label(stage),
            }
            for stage in stages
            if isinstance(stage, dict)
        ]
    window = result.get("fault_window")
    if isinstance(window, dict):
        payload["fault_window"] = window
    validation = result.get("finding_validation")
    if isinstance(validation, dict):
        payload["finding_validation"] = validation
    finding_stage = finding_validation_stage(result)
    if finding_stage is not None:
        payload["finding_stage"] = finding_stage
    if result.get("glitch_models") is not None:
        payload["glitch_models"] = result.get("glitch_models")
    realism = finding_glitch_realism(result)
    if realism is not None:
        payload["glitch_realism"] = realism
    if result.get("severity") is not None:
        payload["severity"] = result.get("severity")
    if result.get("severity_rationale"):
        payload["severity_rationale"] = result.get("severity_rationale")
    mram_evidence = result.get("mram_fault_evidence")
    if isinstance(mram_evidence, dict):
        payload["mram_fault_evidence"] = {
            key: mram_evidence.get(key)
            for key in (
                "operation_kind",
                "selected_write_index",
                "backend_write_index",
                "selected_erase_index",
                "backend_erase_index",
                "program_address",
                "erase_address",
                "offset",
                "program_width",
                "erase_size",
                "intended_bytes",
                "pre_program_bytes",
                "pre_erase_bytes",
                "post_fault_bytes",
                "post_erase_bytes",
                "word_marked_uncorrectable",
                "uncorrectable_word_address",
                "uncorrectable_words",
                "exact",
                "capability_error",
            )
            if mram_evidence.get(key) is not None
        }
        trace = mram_evidence.get("write_trace")
        if isinstance(trace, list):
            payload["mram_fault_evidence"]["write_trace_events"] = len(trace)
        elif mram_evidence.get("write_trace_count") is not None:
            payload["mram_fault_evidence"]["write_trace_events"] = int(
                mram_evidence["write_trace_count"]
            )
        erase_trace = mram_evidence.get("erase_trace")
        if isinstance(erase_trace, list):
            payload["mram_fault_evidence"]["erase_trace_events"] = len(erase_trace)
        elif mram_evidence.get("erase_trace_count") is not None:
            payload["mram_fault_evidence"]["erase_trace_events"] = int(
                mram_evidence["erase_trace_count"]
            )
    marginal_evidence = result.get("marginal_operations")
    if isinstance(marginal_evidence, dict):
        payload["marginal_operations"] = marginal_evidence
    snapshot = result.get("fault_snapshot")
    if isinstance(snapshot, dict):
        payload["fault_snapshot"] = snapshot
    if result.get("fault_snapshot_file"):
        payload["fault_snapshot_file"] = result.get("fault_snapshot_file")
    signals = result.get("signals") or {}
    effective_signals = _effective_boot_signals(result)
    if effective_signals.get("previous_image_evidence") is not None:
        payload["previous_image_evidence"] = effective_signals["previous_image_evidence"]
    if outcome == "previous_image":
        payload["message"] = PREVIOUS_IMAGE_EXPLANATION
    if isinstance(signals, dict):
        if signals.get("uncorrectable_read") is not None:
            payload["uncorrectable_read"] = signals.get("uncorrectable_read")
        if signals.get("matched_image") is not None:
            payload["matched_image"] = signals.get("matched_image")
        if signals.get("matched_allowed_image") is not None:
            payload["matched_allowed_image"] = signals["matched_allowed_image"]
        for hash_key in (
            "image_hash_actual",
            "image_hash_slot",
            "image_hash_extent",
            "image_hash_extent_source",
        ):
            if signals.get(hash_key) is not None:
                payload[hash_key] = signals.get(hash_key)
        if isinstance(signals.get("success_checks"), dict):
            payload["success_checks"] = signals["success_checks"]
        if signals.get("unmet_memory_checks"):
            payload["unmet_memory_checks"] = signals.get("unmet_memory_checks")
        if signals.get("failed_memory_checks"):
            payload["failed_memory_checks"] = signals.get("failed_memory_checks")
        if signals.get("phase1_reset_observation") is not None:
            payload["phase1_reset_observation"] = signals.get(
                "phase1_reset_observation"
            )
        if signals.get("phase2_reset_observation") is not None:
            payload["phase2_reset_observation"] = signals.get(
                "phase2_reset_observation"
            )
        if signals.get("function_return_probes") is not None:
            payload["function_return_probes"] = signals.get("function_return_probes")
        if signals.get("verification_probe_classification") is not None:
            payload["verification_probe_classification"] = signals.get(
                "verification_probe_classification"
            )
        if signals.get("verification_defense_in_depth") is not None:
            payload["verification_defense_in_depth"] = signals.get(
                "verification_defense_in_depth"
            )
        if signals.get("verification_bypass_labels"):
            payload["verification_bypass_labels"] = signals.get(
                "verification_bypass_labels"
            )
        if signals.get("verification_probes"):
            payload["verification_probes"] = signals.get("verification_probes")
        if signals.get("verification_full_bypass") is not None:
            payload["verification_full_bypass"] = bool(
                signals.get("verification_full_bypass")
            )
    # Per-result defense-in-depth layer breakdown.
    probe_result = classify_probe_result(result)
    if probe_result["classification"] != CLASSIFICATION_NO_PROBES:
        payload["defense_in_depth_layers"] = {
            "classification": probe_result["classification"],
            "defense_in_depth": probe_result["defense_in_depth"],
            "layers": probe_result["layers"],
            "bypassed_labels": probe_result["bypassed_labels"],
            "full_bypass": probe_result["full_bypass"],
        }
    if isinstance(validation, dict):
        if validation.get("negative_evidence"):
            payload["negative_evidence"] = validation.get("negative_evidence")
        if validation.get("counterfactuals"):
            payload["counterfactuals"] = validation.get("counterfactuals")
        if validation.get("skeptical_summary"):
            payload["skeptical_summary"] = validation.get("skeptical_summary")
    confirm_meta = result.get("confirm_cycle")
    if isinstance(confirm_meta, dict):
        payload["confirm_cycle"] = {
            k: v for k, v in confirm_meta.items()
            if k in ("confirm_incomplete", "rollback_not_ratcheted",
                      "metadata_inconsistent_after_confirm", "assertion_results")
        }
    if isinstance(result.get("failure_explanation"), dict):
        payload["failure_explanation"] = _summarize_failure_explanation(
            result["failure_explanation"]
        )
    return payload


def _summarize_state_comparison(comparison: Dict[str, Any]) -> Dict[str, Any]:
    """Return compact state_comparison metadata for summary.failures (no ranges array)."""
    summary: Dict[str, Any] = {}
    for key in (
        "status",
        "base",
        "size",
        "total_ranges",
        "total_differing_bytes",
        "truncated",
        "uncorrectable_only_in_failing",
        "uncorrectable_only_in_passing",
        "persistent_values",
    ):
        if key in comparison:
            summary[key] = comparison[key]
    ranges = comparison.get("ranges")
    if isinstance(ranges, list):
        if "total_ranges" not in summary:
            summary["total_ranges"] = len(ranges)
        if "total_differing_bytes" not in summary:
            summary["total_differing_bytes"] = sum(
                int(span["length"])
                if (
                    isinstance(span.get("length"), int)
                    and not isinstance(span.get("length"), bool)
                    and span["length"] > 0
                )
                else (len(str(span.get("failing_hex") or "")) // 2)
                for span in ranges
                if isinstance(span, dict)
            )
        if "truncated" not in summary:
            summary["truncated"] = False
    return summary


def _summarize_failure_explanation(explanation: Dict[str, Any]) -> Dict[str, Any]:
    """Copy failure_explanation for summary/stdout without duplicating range arrays."""
    summary: Dict[str, Any] = {}
    for key in (
        "message",
        "cuts",
        "passing_sibling",
        "recovery",
        "failed_checks",
        "comparison_reference",
        "probe_ranges_error",
    ):
        if key in explanation:
            summary[key] = explanation[key]
    comparison = explanation.get("state_comparison")
    if isinstance(comparison, dict):
        summary["state_comparison"] = _summarize_state_comparison(comparison)
    return summary


def summarize_known_findings(
    results: List[Dict[str, Any]],
    failures: List[Dict[str, Any]],
    classes: List[Dict[str, Any]],
    named_ranges: Optional[Any] = None,
    driver_functions: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Classify each distinct failing state against exactly one known class."""
    from chain_keys import normalize_key_driver_functions

    declared_drivers = tuple(driver_functions or ())
    counts = {str(item["name"]): 0 for item in classes}
    named_range_bases: Dict[str, int] = {}
    if isinstance(named_ranges, dict):
        named_range_bases.update(
            (str(name), int(bounds[0] if isinstance(bounds, (list, tuple)) else bounds))
            for name, bounds in named_ranges.items()
        )
    else:
        for item in named_ranges or ():
            if isinstance(item, dict) and item.get("name") is not None:
                named_range_bases.setdefault(
                    str(item["name"]),
                    int(item.get("start", item.get("base"))),
                )
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                named_range_bases.setdefault(str(item[0]), int(item[1]))
    rows_by_state: Dict[str, List[Dict[str, Any]]] = {}
    failure_states: set[str] = set()
    point_states: Dict[str, str] = {}
    ambiguous_point_states: set[str] = set()
    ambiguous_points: set[str] = set()

    def intrinsic_state_id(row: Dict[str, Any]) -> Optional[str]:
        search = row.get("recovery_state_search") or {}
        value = row.get("state_identity") or (
            search.get("state_identity") if isinstance(search, dict) else None
        )
        return str(value) if value else None

    def state_id(row: Dict[str, Any]) -> str:
        intrinsic = intrinsic_state_id(row)
        if intrinsic:
            return intrinsic
        point = str(row.get("point_id") or point_label(row))
        return point_states.get(point, point)

    for row in results:
        intrinsic = intrinsic_state_id(row)
        point = str(row.get("point_id") or point_label(row))
        if intrinsic:
            previous = point_states.setdefault(point, intrinsic)
            if previous != intrinsic:
                ambiguous_points.add(point)
                ambiguous_point_states.update((previous, intrinsic))
    for row in results:
        rows_by_state.setdefault(state_id(row), []).append(row)
    for row in failures:
        point = str(row.get("point_id") or point_label(row))
        if intrinsic_state_id(row) is None and point in ambiguous_points:
            failure_states.update(
                identity
                for identity, rows in rows_by_state.items()
                if any(
                    str(result.get("point_id") or point_label(result)) == point
                    for result in rows
                )
            )
        else:
            failure_states.add(state_id(row))

    def _row_is_non_reportable_candidate(row: Dict[str, Any]) -> bool:
        if result_has_initial_timeout(row):
            return True
        # The finding validator records its stage as ``finding_stage`` and
        # ``finding_validation.stage``.
        return finding_validation_stage(row) == "dismissed"

    candidate_states = set(failure_states).union(ambiguous_point_states)
    for identity, rows in rows_by_state.items():
        if any(
            not _row_is_non_reportable_candidate(row)
            and (
                row.get("finding_codes")
                or row.get("finding_class")
                or row.get("effective_failed_checks")
                or row.get("invariant_violations")
                or row.get("semantic_assertion_failures")
                or row.get("semantic_observation_failures")
                or row.get("metadata_delta_violations")
                or any(
                    isinstance(evidence, dict)
                    and (
                        evidence.get("finding_code")
                        or evidence.get("finding")
                        or evidence.get("code")
                    )
                    for evidence in (row.get("fault_evidence") or ())
                )
            )
            for row in rows
        ):
            candidate_states.add(identity)

    def add_codes_and_checks(
        row: Dict[str, Any],
        codes: set[str],
        checks: set[str],
        memory_checks: Optional[set[str]] = None,
    ) -> None:
        from result_checks import _failed_memory_check_items, _memory_check_name

        codes.update(str(value) for value in (row.get("finding_codes") or ()))
        saw_memory_in_effective = False
        for failed in row.get("effective_failed_checks") or ():
            if isinstance(failed, dict):
                kind = str(failed.get("kind") or "").strip().lower()
                name = failed.get("name")
                if kind == "memory_check":
                    saw_memory_in_effective = True
                    if memory_checks is not None and name:
                        memory_checks.add(str(name))
                    continue
                if name:
                    checks.add(str(name))
            elif failed:
                checks.add(str(failed))
        if memory_checks is not None and not saw_memory_in_effective:
            for idx, item in enumerate(_failed_memory_check_items(row)):
                memory_checks.add(_memory_check_name(item, idx))
        for field in (
            "invariant_violations",
            "semantic_assertion_failures",
            "semantic_observation_failures",
            "metadata_delta_violations",
        ):
            for failed in row.get(field) or ():
                if not isinstance(failed, dict):
                    if failed:
                        checks.add(str(failed))
                    continue
                name = (
                    failed.get("name") or failed.get("path")
                    or failed.get("field") or failed.get("rule")
                )
                if name:
                    checks.add(str(name))
                details = failed.get("details")
                code = (
                    details.get("finding_code")
                    if isinstance(details, dict) else None
                ) or failed.get("finding_code") or failed.get("finding")
                if code:
                    codes.add(str(code))
                if isinstance(details, dict):
                    codes.update(
                        str(value) for value in (details.get("finding_codes") or ())
                    )
                codes.update(
                    str(value) for value in (failed.get("finding_codes") or ())
                )
        for evidence in row.get("fault_evidence") or ():
            if not isinstance(evidence, dict):
                continue
            code = (
                evidence.get("finding_code")
                or evidence.get("finding")
                or evidence.get("code")
            )
            if code:
                codes.add(str(code))
            codes.update(
                str(value) for value in (evidence.get("finding_codes") or ())
            )

    def canonical(value: Any) -> str:
        return json.dumps(value, sort_keys=True, separators=(",", ":"))

    def semantic_containers(row: Dict[str, Any]) -> List[Dict[str, Any]]:
        containers: List[Dict[str, Any]] = [row]
        signals = row.get("signals")
        if isinstance(signals, dict):
            containers.append(signals)
            if isinstance(signals.get("semantic_state"), dict):
                containers.append(signals["semantic_state"])
        if isinstance(row.get("semantic_state"), dict):
            containers.append(row["semantic_state"])
        return containers

    def selected_cycle_containers(
        row: Dict[str, Any], stage: str
    ) -> List[Dict[str, Any]]:
        cycles = row.get("boot_cycles")
        if not isinstance(cycles, list) or not cycles:
            return []
        cycle = cycles[0] if stage == "after_cut" else cycles[-1]
        return semantic_containers(cycle) if isinstance(cycle, dict) else []

    def failure_details(row: Dict[str, Any]) -> List[Dict[str, Any]]:
        details: List[Dict[str, Any]] = []
        for field in (
            "invariant_violations",
            "semantic_assertion_failures",
            "semantic_observation_failures",
            "metadata_delta_violations",
        ):
            for failure in row.get(field) or ():
                if isinstance(failure, dict) and isinstance(failure.get("details"), dict):
                    details.append(failure["details"])
        return details

    def stage_evidence(
        row: Dict[str, Any], stage: str
    ) -> Dict[str, Dict[str, Any]]:
        found: Dict[str, Dict[str, Any]] = {
            disposition: {"paths": set(), "values": {}}
            for disposition in ("unchanged", "lost", "changed")
        }
        observed_values: Dict[tuple[str, str], set[str]] = {}
        observed_dispositions: Dict[str, set[str]] = {}
        missing_actual: set[tuple[str, str]] = set()

        def add(disposition: str, path: Any, actual: Any, has_actual: bool) -> None:
            if disposition not in found or path is None:
                return
            normalized_path = str(path)
            found[disposition]["paths"].add(normalized_path)
            observed_dispositions.setdefault(normalized_path, set()).add(disposition)
            if has_actual:
                encoded = canonical(actual)
                observed_values.setdefault(
                    (disposition, normalized_path), set()
                ).add(encoded)
                found[disposition]["values"].setdefault(normalized_path, encoded)
            else:
                missing_actual.add((disposition, normalized_path))

        def collect_group(disposition: str, values: Any) -> None:
            if isinstance(values, dict):
                for path, actual in values.items():
                    add(disposition, path, actual, True)
                return
            if not isinstance(values, (list, tuple, set)):
                return
            for value in values:
                if isinstance(value, dict):
                    path = value.get("path", value.get("name", value.get("field")))
                    has_actual = any(
                        key in value for key in ("actual", "actual_value", "value")
                    )
                    actual = value.get(
                        "actual", value.get("actual_value", value.get("value"))
                    )
                    add(disposition, path, actual, has_actual)
                else:
                    add(disposition, value, None, False)

        def collect_diff_entries(values: Any) -> None:
            if isinstance(values, dict):
                disposition_keys = {
                    "unchanged": ("unchanged", "unchanged_paths"),
                    "lost": ("lost", "lost_paths"),
                    "changed": ("changed", "changed_paths"),
                }
                if any(
                    alias in values
                    for aliases in disposition_keys.values() for alias in aliases
                ):
                    for disposition, aliases in disposition_keys.items():
                        for alias in aliases:
                            if alias in values:
                                collect_group(disposition, values[alias])
                    return
                if any(key in values for key in ("path", "name", "field")):
                    values = [values]
                else:
                    return
            if not isinstance(values, (list, tuple, set)):
                return
            for value in values:
                if not isinstance(value, dict):
                    continue
                entry_stage = value.get("stage")
                if entry_stage is not None:
                    normalized_stage = {
                        "cut": "after_cut", "repeat": "after_repeat"
                    }.get(str(entry_stage), str(entry_stage))
                    if normalized_stage != stage:
                        continue
                path = value.get("path", value.get("name", value.get("field")))
                if path is None:
                    continue
                actual_present = any(
                    key in value for key in ("actual", "actual_value", "value")
                )
                actual = value.get(
                    "actual", value.get("actual_value", value.get("value"))
                )
                expected_present = any(
                    key in value for key in ("expected", "expected_value", "before")
                )
                expected = value.get(
                    "expected", value.get("expected_value", value.get("before"))
                )
                disposition = str(
                    value.get("disposition", value.get("status", value.get("kind", "")))
                ).lower()
                aliases = {
                    "same": "unchanged", "equal": "unchanged", "missing": "lost",
                    "cleared": "lost", "different": "changed", "corrupt": "changed",
                    "corrupted": "changed", "change": "changed",
                }
                disposition = aliases.get(disposition, disposition)
                if disposition not in found:
                    if actual_present and expected_present and actual == expected:
                        disposition = "unchanged"
                    elif actual_present and actual is None and expected_present:
                        disposition = "lost"
                    else:
                        disposition = "changed"
                add(disposition, path, actual, actual_present)

        def collect_container(container: Dict[str, Any], unqualified: bool) -> None:
            direct = container.get(stage)
            if direct is None:
                direct = container.get("paths_" + stage)
            if direct is not None:
                collect_diff_entries(direct)
            paths = container.get("paths")
            if isinstance(paths, dict) and stage in paths:
                collect_diff_entries(paths[stage])
            if unqualified:
                collect_diff_entries(container)
                if isinstance(paths, dict) and not any(
                    key in paths for key in ("after_cut", "after_repeat")
                ):
                    collect_diff_entries(paths)

        row_containers = semantic_containers(row)
        cycle_containers = selected_cycle_containers(row, stage)
        for container in row_containers + cycle_containers:
            collect_container(container, False)
        for container in cycle_containers or row_containers:
            collect_container(container, True)

        for details in failure_details(row):
            reference_atomicity = bool(
                "cut_observations" in details or "repeat_observations" in details
            )
            candidates: List[Any] = [] if reference_atomicity else [
                details.get(stage),
                details.get("paths_" + stage),
                details.get(stage + "_paths"),
                details.get(stage + "_diffs"),
            ]
            for key in ("path_diffs", "diffs", "paths"):
                nested = details.get(key)
                if isinstance(nested, dict):
                    candidates.append(nested.get(stage))
                elif isinstance(nested, list):
                    candidates.append(nested)
            reference_stage = "cut" if stage == "after_cut" else "repeat"
            if not reference_atomicity:
                candidates.append(
                    details.get(
                        "cut_observations"
                        if stage == "after_cut"
                        else "repeat_observations"
                    )
                )
            violations = details.get("violations")
            if isinstance(violations, list):
                changed_paths = set(details.get("changed_paths") or ())
                changed_paths.update(details.get("rewritten_paths") or ())
                candidates.append([
                    item for item in violations
                    if isinstance(item, dict)
                    and str(item.get("stage") or "") == reference_stage
                    and (
                        not reference_atomicity
                        or item.get("path") not in changed_paths
                    )
                ])
            for candidate in candidates:
                collect_diff_entries(candidate)
        value_conflicts = {
            key for key, values in observed_values.items() if len(values) > 1
        }
        disposition_conflicts = {
            path for path, dispositions in observed_dispositions.items()
            if len(dispositions) > 1
        }
        found["_conflicts"] = value_conflicts.union(disposition_conflicts)
        found["_missing_actual"] = missing_actual
        return found

    def legacy_written_values(row: Dict[str, Any]) -> set[str]:
        values: set[str] = set()
        containers = semantic_containers(row)
        for cycle in row.get("boot_cycles") or ():
            if isinstance(cycle, dict):
                containers.extend(semantic_containers(cycle))
        for container in containers:
            for key in ("written_values", "values_written"):
                observed = container.get(key)
                if isinstance(observed, (list, tuple, set)):
                    values.update(canonical(value) for value in observed)
                elif isinstance(observed, dict):
                    values.add(canonical(observed))
        for operation in row.get("write_log") or ():
            if not isinstance(operation, dict):
                continue
            value = operation.get("written_value")
            if value is None:
                value = operation.get("value", operation.get("intended_value"))
            if value is not None:
                values.add(canonical(value))
        return values

    def stage_written_values(
        row: Dict[str, Any], stage: str
    ) -> tuple[Dict[str, str], set[str], set[str]]:
        values: Dict[str, str] = {}
        observed_values: Dict[str, set[str]] = {}
        missing_actual: set[str] = set()

        def add(path: Any, actual: Any, has_actual: bool) -> None:
            if path is None:
                return
            normalized_path = str(path)
            if not has_actual:
                missing_actual.add(normalized_path)
                return
            encoded = canonical(actual)
            observed_values.setdefault(normalized_path, set()).add(encoded)
            values.setdefault(normalized_path, encoded)

        def collect(candidate: Any) -> None:
            if isinstance(candidate, dict):
                if any(key in candidate for key in ("path", "name", "field")):
                    candidate = [candidate]
                else:
                    for path, actual in candidate.items():
                        add(path, actual, True)
                    return
            if not isinstance(candidate, (list, tuple, set)):
                return
            for item in candidate:
                if not isinstance(item, dict):
                    continue
                item_stage = item.get("stage")
                if item_stage is not None:
                    normalized_stage = {
                        "cut": "after_cut", "repeat": "after_repeat"
                    }.get(str(item_stage), str(item_stage))
                    if normalized_stage != stage:
                        continue
                path = item.get("path", item.get("name", item.get("field")))
                has_actual = any(
                    key in item
                    for key in ("actual", "actual_value", "value", "written_value")
                )
                actual = item.get(
                    "actual",
                    item.get("actual_value", item.get("value", item.get("written_value"))),
                )
                add(path, actual, has_actual)

        row_containers = semantic_containers(row)
        cycle_containers = selected_cycle_containers(row, stage)
        for container in row_containers + cycle_containers:
            for key in (
                "written_path_values", "written_path_checks", "written_paths",
                "written_values",
            ):
                candidate = container.get(key)
                if isinstance(candidate, dict) and stage in candidate:
                    collect(candidate[stage])
            direct = container.get(stage)
            if isinstance(direct, dict):
                for key in (
                    "written_path_values", "written_path_checks", "written_paths",
                    "written_values",
                ):
                    collect(direct.get(key))
        for container in cycle_containers or row_containers:
            for key in (
                "written_path_values", "written_path_checks", "written_paths",
                "written_values",
            ):
                candidate = container.get(key)
                if isinstance(candidate, dict) and not any(
                    key in candidate for key in ("after_cut", "after_repeat")
                ):
                    collect(candidate)
        for details in failure_details(row):
            reference_atomicity = bool(
                "cut_observations" in details or "repeat_observations" in details
            )
            for key in (
                "written_path_values", "written_path_checks", "written_paths",
                "written_values",
            ):
                candidate = details.get(key)
                if isinstance(candidate, dict) and stage in candidate:
                    collect(candidate[stage])
                elif isinstance(candidate, list):
                    collect(candidate)
            direct = details.get(stage)
            if isinstance(direct, dict):
                for key in (
                    "written_path_values", "written_path_checks", "written_paths",
                    "written_values",
                ):
                    collect(direct.get(key))
            if not reference_atomicity:
                observations = details.get(
                    "cut_observations"
                    if stage == "after_cut"
                    else "repeat_observations"
                )
                if isinstance(observations, list):
                    collect([
                        item for item in observations
                        if isinstance(item, dict) and "written" in item
                    ])
            violations = details.get("violations")
            if isinstance(violations, list):
                reference_stage = "cut" if stage == "after_cut" else "repeat"
                collect([
                    item for item in violations
                    if isinstance(item, dict)
                    and str(item.get("stage") or "") == reference_stage
                    and "written" in item
                ])
        conflicts = {
            path for path, observed in observed_values.items() if len(observed) > 1
        }
        return values, conflicts, missing_actual

    def cycle_outcomes(row: Dict[str, Any]) -> List[str]:
        cycles = row.get("boot_cycles")
        if isinstance(cycles, list) and cycles:
            return [
                str(cycle.get("boot_outcome") or "")
                for cycle in cycles if isinstance(cycle, dict)
            ]
        return [str(row.get("effective_outcome") or row.get("boot_outcome") or "")]

    def operation_kind(value: Any) -> str:
        aliases = {"w": "program", "write": "program", "e": "erase"}
        normalized = str(value or "").lower()
        return aliases.get(normalized, normalized)

    def row_cut_chain(row: Dict[str, Any]) -> List[Dict[str, Any]]:
        search = row.get("recovery_state_search")
        chain = search.get("chain") if isinstance(search, dict) else None
        cuts = chain.get("cuts") if isinstance(chain, dict) else None
        if isinstance(cuts, list) and cuts:
            return [cut for cut in cuts if isinstance(cut, dict)]
        if not any(
            key in row for key in ("fault_at", "fault_type", "operation_kind")
        ):
            return []
        return [{
            "operation_kind": row.get("operation_kind"),
            "operation": operation_kind_for_fault_type(row.get("fault_type")),
            "operation_index": row.get("fault_at"),
        }]

    def cut_kind_and_index(cut: Dict[str, Any]) -> tuple[str, Optional[int]]:
        kind = operation_kind(
            cut.get("operation_kind") or cut.get("operation")
            or operation_kind_for_fault_type(cut.get("fault_type"))
        )
        raw_index = cut.get(
            "operation_index", cut.get("cut_index", cut.get("fault_at", cut.get("index")))
        )
        if isinstance(raw_index, bool):
            return kind, None
        try:
            return kind, int(raw_index)
        except (TypeError, ValueError):
            return kind, None

    def row_cut_range_match(row: Dict[str, Any], ranges: Dict[str, Any]) -> bool:
        chain = row_cut_chain(row)
        if not chain:
            return False
        kind, index = cut_kind_and_index(chain[0])
        return index is not None and kind in ranges and any(
            int(item["start"]) <= index <= int(item["end"])
            for item in ranges[kind]
        )

    def declared_chain_ids(row: Dict[str, Any]) -> set[str]:
        identities: set[str] = set()
        replay = row.get("corpus_replay")
        if isinstance(replay, dict):
            fields = (
                ("prefix_entry_id",)
                if replay.get("final") is False
                else ("entry_id", "prefix_entry_id")
            )
            for field in fields:
                if replay.get(field):
                    identities.add(str(replay[field]))
        search = row.get("recovery_state_search")
        chain = search.get("chain") if isinstance(search, dict) else None
        for container in (row, chain if isinstance(chain, dict) else {}):
            for key in (
                "stable_chain_id", "stable_chain_key", "chain_id", "entry_id", "id"
            ):
                if container.get(key):
                    identities.add(str(container[key]))
        return identities

    def valid_corpus_key(key: Any) -> bool:
        required = {
            "kind", "function", "call_chain", "target", "occurrence",
            "index_hint",
        }
        optional = {"group_size_hint", "call_chain_occurrence_hint"}
        if (
            not isinstance(key, dict)
            or not required.issubset(key)
            or not set(key).issubset(required | optional)
        ):
            return False
        if key.get("kind") not in ("write", "erase"):
            return False
        if not isinstance(key.get("function"), str) or not key["function"].strip():
            return False
        call_chain = key.get("call_chain")
        if not isinstance(call_chain, list) or not all(
            isinstance(member, str) and member.strip() for member in call_chain
        ):
            return False
        target = key.get("target")
        if not isinstance(target, dict) or set(target) not in (
            {"address"}, {"range", "offset"}
        ):
            return False
        if "address" in target:
            address = target["address"]
            if not isinstance(address, (int, str)) or isinstance(address, bool):
                return False
            try:
                if (int(address, 0) if isinstance(address, str) else int(address)) < 0:
                    return False
            except (TypeError, ValueError):
                return False
        else:
            if (
                not isinstance(target.get("range"), str)
                or not target["range"].strip()
                or isinstance(target.get("offset"), bool)
                or not isinstance(target.get("offset"), int)
                or target["offset"] < 0
            ):
                return False
        if (
            isinstance(key.get("occurrence"), bool)
            or not isinstance(key.get("occurrence"), int)
            or key["occurrence"] < 1
            or isinstance(key.get("index_hint"), bool)
            or not isinstance(key.get("index_hint"), int)
            or key["index_hint"] < 0
        ):
            return False
        for field in optional:
            if field in key and (
                isinstance(key[field], bool)
                or not isinstance(key[field], int)
                or key[field] < 1
            ):
                return False
        return True

    def valid_observed_key(key: Any, cut: Dict[str, Any]) -> bool:
        if not valid_corpus_key(key):
            return False
        raw_cut_index = cut.get(
            "operation_index",
            cut.get("cut_index", cut.get("fault_at", cut.get("index"))),
        )
        if raw_cut_index is None:
            return True
        if type(raw_cut_index) is not int:
            return False
        return raw_cut_index >= 0 and key["index_hint"] == raw_cut_index

    def recorded_replay_keys(
        row: Dict[str, Any], cuts: List[Dict[str, Any]]
    ) -> Optional[List[Dict[str, Any]]]:
        """Return independently verified configured keys for an exact replay."""
        replay = row.get("corpus_replay")
        if not isinstance(replay, dict):
            return None
        recorded = replay.get("recorded_keys")
        seed_replay = str(replay.get("entry_id") or "").startswith("seed-")
        resolutions = replay.get("resolutions")
        if not isinstance(resolutions, list) or len(resolutions) != len(cuts):
            return None
        observed = []
        for resolution in resolutions:
            if (
                not isinstance(resolution, dict)
                or str(resolution.get("status") or "").lower() != "exact"
                or not valid_corpus_key(resolution.get("observed_key"))
            ):
                return None
            observed.append(resolution["observed_key"])

        if seed_replay:
            raw_points = replay.get("recorded_point_ids")
            if not isinstance(raw_points, list) or not raw_points:
                return None
            point_ids = []
            points = []
            for raw_point in raw_points:
                if (
                    not isinstance(raw_point, str)
                    or len(raw_point) < 4
                    or raw_point[0] not in "we"
                    or raw_point[1] != "["
                    or raw_point[-1] != "]"
                    or not raw_point[2:-1].isdigit()
                ):
                    return None
                index = int(raw_point[2:-1])
                kind = "write" if raw_point[0] == "w" else "erase"
                normalized_point = (
                    "w" if kind == "write" else "e"
                ) + "[{}]".format(index)
                if raw_point != normalized_point:
                    return None
                point_ids.append(raw_point)
                points.append({"kind": kind, "index": index})
            if replay.get("entry_id") != "seed-" + digest(points)[:24]:
                return None
            if replay.get("final", True):
                if len(point_ids) != len(cuts):
                    return None
            elif len(cuts) >= len(point_ids):
                return None
            derived = []
            for position, (resolution, key) in enumerate(zip(resolutions, observed)):
                imported = resolution.get("imported_from")
                if imported != point_ids[position]:
                    return None
                point = points[position]
                if key.get("kind") != point["kind"]:
                    return None
                derived.append(dict(key, index_hint=point["index"]))
            if recorded is not None and recorded != derived:
                return None
            recorded = derived
        if (
            not isinstance(recorded, list)
            or len(recorded) != len(cuts)
            or not recorded
            or any(not valid_corpus_key(key) for key in recorded)
        ):
            return None
        if [canonical(cut_identity(key)) for key in recorded] != [
            canonical(cut_identity(key)) for key in observed
        ]:
            return None
        recorded_id = entry_id(recorded)
        if replay.get("final", True):
            if not seed_replay:
                declared_id = replay.get("entry_id")
                if not isinstance(declared_id, str) or declared_id != recorded_id:
                    return None
            prefix_id = replay.get("prefix_entry_id")
            if prefix_id is not None and prefix_id != recorded_id:
                return None
        else:
            prefix_id = replay.get("prefix_entry_id")
            if not isinstance(prefix_id, str) or prefix_id != recorded_id:
                return None
        return recorded

    def observed_chain_identity(
        row: Dict[str, Any], cuts: List[Dict[str, Any]]
    ) -> tuple[Optional[str], bool, bool]:
        """Return (canonical ID, invalid evidence, observation present)."""
        raw_replay = row.get("corpus_replay")
        if raw_replay is not None and not isinstance(raw_replay, dict):
            return None, True, True
        replay = raw_replay
        if (
            replay is not None
            and "final" in replay
            and not isinstance(replay.get("final"), bool)
        ):
            return None, True, True
        if replay is not None:
            replay_entry_id = replay.get("entry_id")
            if not isinstance(replay_entry_id, str) or not any(
                replay_entry_id.startswith(prefix)
                and len(replay_entry_id) > len(prefix)
                for prefix in ("chain-", "seed-")
            ):
                return None, True, True
        resolution_keys: Optional[List[Dict[str, Any]]] = None
        observation_present = False
        if replay is not None and "resolutions" not in replay:
            return None, True, True
        if replay is not None:
            observation_present = True
            resolutions = replay.get("resolutions")
            if not isinstance(resolutions, list) or len(resolutions) != len(cuts):
                return None, True, True
            resolution_keys = []
            for resolution in resolutions:
                if (
                    not isinstance(resolution, dict)
                    or str(resolution.get("status") or "").lower() != "exact"
                    or not isinstance(resolution.get("observed_key"), dict)
                ):
                    return None, True, True
                resolution_keys.append(resolution["observed_key"])

        cut_keys: Optional[List[Dict[str, Any]]] = None
        if any("corpus_key" in cut for cut in cuts):
            observation_present = True
            if not all(isinstance(cut.get("corpus_key"), dict) for cut in cuts):
                return None, True, True
            cut_keys = [cut["corpus_key"] for cut in cuts]

        keys = resolution_keys or cut_keys
        if resolution_keys is not None and cut_keys is not None:
            if [canonical(cut_identity(key)) for key in resolution_keys] != [
                canonical(cut_identity(key)) for key in cut_keys
            ]:
                return None, True, True
        if keys is None:
            # A replay request is not an observed identity. Missing resolution
            # evidence must not authorize either an ID match or a positional
            # fallback.
            if replay is not None and replay.get("entry_id"):
                return None, True, True
            return None, False, observation_present
        if len(keys) != len(cuts) or not keys:
            return None, True, True

        if any(
            not valid_observed_key(key, cut)
            for cut, key in zip(cuts, keys)
        ):
            return None, True, True
        if resolution_keys is not None and any(
            not valid_observed_key(key, cut)
            for cut, key in zip(cuts, resolution_keys)
        ):
            return None, True, True
        if cut_keys is not None and any(
            not valid_observed_key(key, cut)
            for cut, key in zip(cuts, cut_keys)
        ):
            return None, True, True

        for cut_index, (cut, key) in enumerate(zip(cuts, keys)):
            kind, _index = cut_kind_and_index(cut)
            key_kind = operation_kind(key.get("kind"))
            if kind not in ("", key_kind):
                return None, True, True
            target = key.get("target")
            expected_address: Optional[int] = None
            if isinstance(target, dict) and "address" in target:
                try:
                    expected_address = (
                        int(target["address"], 0)
                        if isinstance(target["address"], str)
                        else int(target["address"])
                    )
                except (TypeError, ValueError):
                    return None, True, True
            elif isinstance(target, dict) and "range" in target:
                range_name = str(target.get("range") or "")
                if range_name not in named_range_bases:
                    return None, True, True
                try:
                    expected_address = (
                        named_range_bases[range_name] + int(target["offset"])
                    )
                except (KeyError, TypeError, ValueError):
                    return None, True, True
            if expected_address is not None:
                addresses = []
                raw_address = cut.get("address", cut.get("fault_address"))
                if raw_address is not None:
                    addresses.append(raw_address)
                if cut_index == len(cuts) - 1 and row.get("fault_address") is not None:
                    addresses.append(row["fault_address"])
                for raw_address in addresses:
                    if (
                        not isinstance(raw_address, (int, str))
                        or isinstance(raw_address, bool)
                    ):
                        return None, True, True
                    try:
                        cut_address = (
                            int(raw_address, 0)
                            if isinstance(raw_address, str)
                            else int(raw_address)
                        )
                    except (TypeError, ValueError):
                        return None, True, True
                    if cut_address != expected_address:
                        return None, True, True

        canonical_id = entry_id(keys)
        if replay is not None:
            final = replay.get("final", True)
            entry_identity = replay.get("entry_id")
            prefix_identity = replay.get("prefix_entry_id")
            if final:
                if (
                    entry_identity is not None
                    and str(entry_identity).startswith("chain-")
                    and str(entry_identity) != canonical_id
                ) or (
                    prefix_identity is not None
                    and str(prefix_identity) != canonical_id
                ):
                    return None, True, True
            elif (
                not row.get("corpus_replay_step")
                or prefix_identity is None
                or str(prefix_identity) != canonical_id
                or (
                    entry_identity is not None
                    and str(entry_identity) == str(prefix_identity)
                )
            ):
                return None, True, True
        keyed_ids = {
            value for value in declared_chain_ids(row) if value.startswith("chain-")
        }
        if keyed_ids and keyed_ids != {canonical_id}:
            return None, True, True
        return canonical_id, False, True

    def resolved_target_address(target: Dict[str, Any]) -> Optional[int]:
        if "address" in target:
            try:
                return (
                    int(target["address"], 0)
                    if isinstance(target["address"], str)
                    else int(target["address"])
                )
            except (TypeError, ValueError):
                return None
        name = str(target.get("range") or "")
        if name not in named_range_bases:
            return None
        try:
            return named_range_bases[name] + int(target["offset"])
        except (KeyError, TypeError, ValueError):
            return None

    def position_has_site_constraint(expected: Dict[str, Any]) -> bool:
        if any(
            field in expected
            for field in (
                "function", "call_chain", "call_chains", "call_chain_contains",
                "cut_ids", "target", "target_ranges", "occurrence",
                "occurrence_range",
            )
        ):
            return True
        return any(
            position_has_site_constraint(branch)
            for branch in expected.get("any_of") or ()
            if isinstance(branch, dict)
        )

    def target_range_contains(bounds: Dict[str, Any], address: int) -> bool:
        if not isinstance(bounds, dict):
            return False
        try:
            if "range" in bounds:
                base = named_range_bases.get(str(bounds.get("range") or ""))
                if base is None:
                    return False
                start = base + int(bounds["start_offset"])
                end = base + int(bounds["end_offset"])
            else:
                start = int(bounds["start"])
                end = int(bounds["end"])
        except (KeyError, TypeError, ValueError):
            return False
        return start <= address <= end

    def position_match(
        cut: Dict[str, Any], expected: Dict[str, Any], key: Optional[Dict[str, Any]]
    ) -> bool:
        kind, index = cut_kind_and_index(cut)
        expected_kind = expected.get("operation_kind")
        if expected_kind is not None and kind != str(expected_kind):
            return False
        ranges = expected.get("ranges") or ()
        if ranges and (
            index is None
            or not any(
                int(item["start"]) <= index <= int(item["end"])
                for item in ranges
            )
        ):
            return False

        direct_site = any(
            field in expected
            for field in (
                "function", "call_chain", "call_chains", "call_chain_contains",
                "cut_ids", "target", "target_ranges", "occurrence",
                "occurrence_range",
            )
        )
        if direct_site and key is None:
            return False
        if key is not None:
            effective_key = (
                normalize_key_driver_functions(key, declared_drivers)
                if declared_drivers
                else key
            )
            expected_function = expected.get("function")
            if expected_function is not None and (
                effective_key.get("function") != expected_function
                and key.get("function") != expected_function
            ):
                return False
            actual_chain = effective_key.get("call_chain")
            raw_chain = key.get("call_chain")
            expected_chain = expected.get("call_chain")
            if expected_chain is not None and (
                actual_chain != expected_chain and raw_chain != expected_chain
            ):
                return False
            expected_chains = expected.get("call_chains") or ()
            if expected_chains and (
                actual_chain not in expected_chains
                and raw_chain not in expected_chains
            ):
                return False
            actual_members = set(actual_chain or ()) | set(raw_chain or ())
            if any(
                member not in actual_members
                for member in expected.get("call_chain_contains") or ()
            ):
                return False
            expected_ids = {str(value) for value in expected.get("cut_ids") or ()}
            if expected_ids and (
                entry_id([effective_key]) not in expected_ids
                and entry_id([key]) not in expected_ids
            ):
                return False
            expected_target = expected.get("target")
            if expected_target is not None:
                actual_target = key.get("target")
                if canonical(actual_target) != canonical(expected_target):
                    expected_address = resolved_target_address(expected_target)
                    actual_address = resolved_target_address(actual_target)
                    if (
                        expected_address is None
                        or actual_address is None
                        or expected_address != actual_address
                    ):
                        return False
            expected_target_ranges = expected.get("target_ranges") or ()
            if expected_target_ranges:
                actual_address = resolved_target_address(key.get("target") or {})
                if actual_address is None or not any(
                    target_range_contains(bounds, actual_address)
                    for bounds in expected_target_ranges
                ):
                    return False
            expected_occurrence = expected.get("occurrence")
            if (
                expected_occurrence is not None
                and key.get("occurrence") != expected_occurrence
            ):
                return False
            occurrence_range = expected.get("occurrence_range")
            if occurrence_range is not None:
                occurrence = key.get("occurrence")
                maximum = occurrence_range.get("max")
                if (
                    occurrence < int(occurrence_range["min"])
                    or (maximum is not None and occurrence > int(maximum))
                ):
                    return False

        branches = expected.get("any_of") or ()
        if branches and not any(position_match(cut, branch, key) for branch in branches):
            return False
        return True

    def verified_replay_observed_keys(
        row: Dict[str, Any], cuts: List[Dict[str, Any]]
    ) -> Optional[List[Dict[str, Any]]]:
        """Return verified exact observed keys from corpus_replay.resolutions."""
        replay = row.get("corpus_replay")
        if not isinstance(replay, dict):
            return None
        resolutions = replay.get("resolutions")
        if not isinstance(resolutions, list) or len(resolutions) != len(cuts):
            return None
        observed_keys: List[Dict[str, Any]] = []
        for cut, resolution in zip(cuts, resolutions):
            if (
                not isinstance(resolution, dict)
                or str(resolution.get("status") or "").lower() != "exact"
                or not valid_observed_key(resolution.get("observed_key"), cut)
            ):
                return None
            observed_keys.append(resolution["observed_key"])
        return observed_keys

    def positional_cut_chain_match(
        cuts: List[Dict[str, Any]], matcher: Dict[str, Any],
        recorded_keys: Optional[List[Dict[str, Any]]] = None,
        verified_observed_keys: Optional[List[Dict[str, Any]]] = None,
    ) -> bool:
        positions = matcher.get("positions") or {}
        if not positions:
            return True
        for raw_position, expected in positions.items():
            position = int(raw_position)
            if position >= len(cuts):
                lengths = matcher.get("lengths") or ()
                if lengths and len(cuts) in {int(value) for value in lengths}:
                    continue
                return False
            logical_cut = cuts[position]
            key: Optional[Dict[str, Any]] = None
            if recorded_keys is not None:
                key = recorded_keys[position]
                logical_cut = {
                    "operation_kind": key["kind"],
                    "operation_index": key["index_hint"],
                    "corpus_key": key,
                }
            if position_has_site_constraint(expected):
                if recorded_keys is None:
                    observed_key = cuts[position].get("corpus_key")
                    if observed_key is None and verified_observed_keys is not None:
                        observed_key = verified_observed_keys[position]
                    if not valid_observed_key(observed_key, cuts[position]):
                        return False
                    key = observed_key
            if not position_match(logical_cut, expected, key):
                return False
        return True

    def cut_chain_match(
        row: Dict[str, Any], matcher: Dict[str, Any],
        authorized_recorded_keys: Optional[List[Dict[str, Any]]] = None,
    ) -> bool:
        cuts = row_cut_chain(row)
        lengths = matcher.get("lengths")
        accepted_lengths = {int(value) for value in (lengths or ())}
        if accepted_lengths and len(cuts) not in accepted_lengths:
            return False
        accepted_ids = {str(value) for value in matcher.get("stable_chain_ids") or ()}
        observed_id, invalid_identity, observation_present = (
            observed_chain_identity(row, cuts)
        )
        if invalid_identity:
            return False
        obs_replay_keys = (
            verified_replay_observed_keys(row, cuts)
            if observed_id is not None
            else None
        )
        replay_pos_mode = matcher.get("replay_positions")
        replay_step = bool(row.get("corpus_replay_step")) or isinstance(
            row.get("corpus_replay"), dict
        )
        if accepted_ids:
            if observed_id is not None:
                # Verified key identity is authoritative and intentionally
                # survives operation-index drift.
                if observed_id in accepted_ids:
                    return True
                # Explored rows can carry newly observed keys that are not yet
                # members of the replay corpus. Their positional matcher is
                # still authoritative; exact replay rows remain ID-bound unless
                # replay_positions opts into positional matching.
                if not replay_step:
                    return bool(matcher.get("positions")) and positional_cut_chain_match(
                        cuts, matcher
                    )
                if replay_pos_mode == "recorded":
                    recorded = recorded_replay_keys(row, cuts)
                    return recorded is not None and positional_cut_chain_match(
                        cuts, matcher, recorded
                    )
                if replay_pos_mode == "observed":
                    return bool(matcher.get("positions")) and positional_cut_chain_match(
                        cuts, matcher, verified_observed_keys=obs_replay_keys
                    )
                if replay_pos_mode == "observed_or_recorded":
                    if bool(matcher.get("positions")) and positional_cut_chain_match(
                        cuts, matcher, verified_observed_keys=obs_replay_keys
                    ):
                        return True
                    recorded = recorded_replay_keys(row, cuts)
                    return recorded is not None and positional_cut_chain_match(
                        cuts, matcher, recorded
                    )
                return False
            if observation_present or replay_step:
                return False
            return bool(matcher.get("positions")) and positional_cut_chain_match(
                cuts, matcher
            )
        if replay_pos_mode == "recorded" and replay_step:
            if observed_id is None:
                return False
            recorded = recorded_replay_keys(row, cuts)
            return recorded is not None and positional_cut_chain_match(
                cuts, matcher, recorded
            )
        if replay_pos_mode == "observed" and replay_step:
            if observed_id is None:
                return False
            return positional_cut_chain_match(
                cuts, matcher, verified_observed_keys=obs_replay_keys
            )
        if replay_pos_mode == "observed_or_recorded" and replay_step:
            if observed_id is None:
                return False
            if positional_cut_chain_match(
                cuts, matcher, verified_observed_keys=obs_replay_keys
            ):
                return True
            recorded = recorded_replay_keys(row, cuts)
            return recorded is not None and positional_cut_chain_match(
                cuts, matcher, recorded
            )
        if (
            replay_pos_mode in ("recorded", "observed_or_recorded")
            and authorized_recorded_keys is not None
        ):
            if replay_pos_mode == "observed_or_recorded" and positional_cut_chain_match(
                cuts, matcher, verified_observed_keys=obs_replay_keys
            ):
                return True
            return positional_cut_chain_match(
                cuts, matcher, authorized_recorded_keys
            )
        return positional_cut_chain_match(
            cuts, matcher, verified_observed_keys=obs_replay_keys
        )

    def uncorrectable_cut_word_evidence_matches(row: Dict[str, Any]) -> bool:
        def address(value: Any) -> Optional[int]:
            if (
                value is None
                or isinstance(value, bool)
                or not isinstance(value, (int, str))
            ):
                return None
            try:
                return int(value, 0) if isinstance(value, str) else int(value)
            except (TypeError, ValueError):
                return None

        fault_address = address(row.get("fault_address"))
        if (
            fault_address is None
            or address(row.get("finding_address")) != fault_address
            or row.get("finding_class") != "uncorrectable_read_of_cut_word"
        ):
            return False
        if "recovery_state_search" in row:
            search = row.get("recovery_state_search")
            chain = search.get("chain") if isinstance(search, dict) else None
            raw_cuts = chain.get("cuts") if isinstance(chain, dict) else None
            if (
                not isinstance(search, dict)
                or not isinstance(chain, dict)
                or not isinstance(raw_cuts, list)
                or not raw_cuts
                or any(not isinstance(cut, dict) for cut in raw_cuts)
            ):
                return False
            final_cut = raw_cuts[-1]
            final_addresses = []
            for field in ("address", "fault_address"):
                if field not in final_cut:
                    continue
                parsed = address(final_cut[field])
                if parsed is None:
                    return False
                final_addresses.append(parsed)
            if (
                not final_addresses
                or len(set(final_addresses)) != 1
                or final_addresses[0] != fault_address
            ):
                return False
        cycles = row.get("boot_cycles")
        if "boot_cycles" in row and not isinstance(cycles, list):
            return False
        cycle_rows = cycles if isinstance(cycles, list) and cycles else [row]
        executed: List[tuple[int, Dict[str, Any]]] = []
        for index, cycle in enumerate(cycle_rows):
            if not isinstance(cycle, dict):
                return False
            outcome = str(cycle.get("boot_outcome") or "").strip().lower()
            if outcome in {"", "skipped", "unreached"}:
                continue
            if outcome != "hard_fault":
                return False
            raw_cycle = cycle.get("cycle", index)
            if type(raw_cycle) is not int or raw_cycle < 0:
                return False
            executed.append((raw_cycle, cycle))
        if not executed:
            return False
        claimed = row.get("uncorrectable_cut_word_cycles")
        if not isinstance(claimed, list) or any(
            type(value) is not int or value < 0
            for value in claimed
        ):
            return False
        executed_ids = [cycle_index for cycle_index, _cycle in executed]
        if (
            len(claimed) != len(set(claimed))
            or len(executed_ids) != len(set(executed_ids))
            or set(claimed) != set(executed_ids)
        ):
            return False
        return all(
            cycle.get("finding_class") == "uncorrectable_read_of_cut_word"
            and address(cycle.get("finding_address")) == fault_address
            for _cycle_index, cycle in executed
        )

    def row_matches(
        item: Dict[str, Any], row: Dict[str, Any],
        authorized_recorded_keys: Optional[List[Dict[str, Any]]] = None,
    ) -> bool:
        codes: set[str] = set()
        checks: set[str] = set()
        memory_checks: set[str] = set()
        add_codes_and_checks(row, codes, checks, memory_checks)
        legacy_codes = {str(value) for value in item.get("finding_codes") or ()}
        legacy_checks = {str(value) for value in item.get("failed_checks") or ()}
        legacy_memory_checks = {
            str(value) for value in item.get("failed_memory_checks") or ()
        }
        loose_codes = set(codes)
        if row.get("finding_class"):
            loose_codes.add(str(row["finding_class"]))
        if (legacy_codes or legacy_checks or legacy_memory_checks) and not (
            loose_codes.intersection(legacy_codes)
            or checks.intersection(legacy_checks)
            or memory_checks.intersection(legacy_memory_checks)
        ):
            return False
        exact_codes = {str(value) for value in item.get("exactly_finding_codes") or ()}
        if "exactly_finding_codes" in item and codes != exact_codes:
            return False
        cut_word_code = "uncorrectable_read_of_cut_word"
        requires_cut_word_evidence = (
            cut_word_code in exact_codes
            or (cut_word_code in legacy_codes and cut_word_code in loose_codes)
        )
        if (
            requires_cut_word_evidence
            and not uncorrectable_cut_word_evidence_matches(row)
        ):
            return False
        forbidden_codes = {str(value) for value in item.get("none_finding_codes") or ()}
        if codes.intersection(forbidden_codes):
            return False
        expected_fault_classes = {
            str(value) for value in item.get("fault_classes") or ()
        }
        if (
            expected_fault_classes
            and str(row.get("fault_class") or "") not in expected_fault_classes
        ):
            return False
        exact_checks = {str(value) for value in item.get("exactly_failed_checks") or ()}
        if "exactly_failed_checks" in item and checks != exact_checks:
            return False
        forbidden_checks = {str(value) for value in item.get("none_failed_checks") or ()}
        if checks.intersection(forbidden_checks):
            return False
        exact_memory_checks = {
            str(value) for value in item.get("exactly_failed_memory_checks") or ()
        }
        if (
            "exactly_failed_memory_checks" in item
            and memory_checks != exact_memory_checks
        ):
            return False
        forbidden_memory_checks = {
            str(value) for value in item.get("none_failed_memory_checks") or ()
        }
        if memory_checks.intersection(forbidden_memory_checks):
            return False
        ranges = item.get("cut_index_ranges") or {}
        if ranges and not row_cut_range_match(row, ranges):
            return False
        chain_matcher = item.get("cut_chain") or {}
        if chain_matcher and not cut_chain_match(
            row, chain_matcher, authorized_recorded_keys
        ):
            return False
        for stage in ("after_cut", "after_repeat"):
            expected = item.get("paths_" + stage) or {}
            if expected:
                actual = stage_evidence(row, stage)
                if actual["_conflicts"]:
                    return False
                for disposition in ("unchanged", "lost", "changed"):
                    if disposition not in expected:
                        continue
                    expected_paths = expected[disposition]
                    if isinstance(expected_paths, dict):
                        if any(
                            (disposition, str(path)) in actual["_missing_actual"]
                            for path in expected_paths
                        ):
                            return False
                        if actual[disposition]["paths"] != {
                            str(value) for value in expected_paths
                        } or actual[disposition]["values"] != {
                            str(path): canonical(value)
                            for path, value in expected_paths.items()
                        }:
                            return False
                    elif actual[disposition]["paths"] != {
                        str(value) for value in expected_paths
                    }:
                        return False
        expected_values = item.get("written_values")
        if expected_values is not None and legacy_written_values(row) != {
            canonical(value) for value in expected_values
        }:
            return False
        for stage, expected in (item.get("written_path_values") or {}).items():
            actual_values, conflicts, missing_actual = stage_written_values(row, stage)
            if conflicts or missing_actual or actual_values != {
                str(path): canonical(value) for path, value in expected.items()
            }:
                return False
        expected_outcomes = item.get("boot_outcomes")
        if isinstance(expected_outcomes, list) and cycle_outcomes(row) != [
            str(value) for value in expected_outcomes
        ]:
            return False
        if isinstance(expected_outcomes, dict):
            actual_outcomes = cycle_outcomes(row)
            for key, value in expected_outcomes.items():
                index = int(key)
                if index >= len(actual_outcomes) or actual_outcomes[index] != str(value):
                    return False
        return True

    def equivalent_non_position_evidence(
        first: Dict[str, Any], second: Dict[str, Any]
    ) -> bool:
        def evidence(row: Dict[str, Any]) -> Dict[str, Any]:
            codes: set[str] = set()
            checks: set[str] = set()
            memory_checks: set[str] = set()
            add_codes_and_checks(row, codes, checks, memory_checks)
            return {
                "codes": codes,
                "checks": checks,
                "memory_checks": memory_checks,
                "finding_class": row.get("finding_class"),
                "fault_class": row.get("fault_class"),
                "boot_outcomes": cycle_outcomes(row),
                "after_cut": stage_evidence(row, "after_cut"),
                "after_repeat": stage_evidence(row, "after_repeat"),
                "legacy_written_values": legacy_written_values(row),
                "after_cut_values": stage_written_values(row, "after_cut"),
                "after_repeat_values": stage_written_values(row, "after_repeat"),
            }

        return evidence(first) == evidence(second)

    def class_matches(item: Dict[str, Any], rows: List[Dict[str, Any]]) -> bool:
        if not rows:
            return False
        verified_replays = []
        for row in rows:
            replay = row.get("corpus_replay")
            if not isinstance(replay, dict) or replay.get("final") is not True:
                continue
            cuts = row_cut_chain(row)
            recorded = recorded_replay_keys(row, cuts)
            observed_id, invalid_identity, _present = observed_chain_identity(
                row, cuts
            )
            if recorded is None or observed_id is None or invalid_identity:
                continue
            verified_replays.append((row, observed_id, recorded))

        def authorization(row: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
            if bool(row.get("corpus_replay_step")) or isinstance(
                row.get("corpus_replay"), dict
            ):
                return None
            cuts = row_cut_chain(row)
            observed_id, invalid_identity, _present = observed_chain_identity(
                row, cuts
            )
            if observed_id is None or invalid_identity:
                return None
            candidates = [
                (replay_row, recorded)
                for replay_row, replay_id, recorded in verified_replays
                if replay_id == observed_id
            ]
            if not candidates or any(
                not equivalent_non_position_evidence(replay_row, row)
                for replay_row, _recorded in candidates
            ):
                return None
            identities = {
                canonical(recorded)
                for _replay_row, recorded in candidates
            }
            if len(identities) != 1:
                return None
            return candidates[0][1]

        return all(row_matches(item, row, authorization(row)) for row in rows)

    unclassified: List[Dict[str, Any]] = []
    for identity in sorted(candidate_states):
        rows = rows_by_state.get(identity) or []
        codes: set[str] = set()
        checks: set[str] = set()
        memory_checks: set[str] = set()
        for row in rows:
            add_codes_and_checks(row, codes, checks, memory_checks)
        matches = [
            str(item["name"])
            for item in classes
            if class_matches(item, rows)
        ]
        reason = None
        if identity in ambiguous_point_states:
            reason = "ambiguous_point_state"
        elif not rows:
            reason = "finding_without_result_row"
        elif identity not in failure_states:
            reason = "finding_without_failure"
        elif len(matches) == 0:
            reason = "no_matching_class"
        elif len(matches) > 1:
            reason = "multiple_matching_classes"
        if reason is None:
            counts[matches[0]] += 1
        else:
            unclassified_entry: Dict[str, Any] = {
                "state": identity,
                "reason": reason,
                "matches": matches,
                "finding_codes": sorted(codes),
                "failed_checks": sorted(checks),
            }
            if memory_checks:
                unclassified_entry["failed_memory_checks"] = sorted(memory_checks)
            unclassified.append(unclassified_entry)
    return {
        "counts": counts,
        "unclassified": len(unclassified),
        "unclassified_states": unclassified,
    }


def mram_fault_evidence_needs_normalization(row: Any) -> bool:
    """Return True when a saved row carries legacy uncorrectable_word_addresses."""
    if not isinstance(row, Mapping):
        return False
    evidence = row.get("mram_fault_evidence")
    return isinstance(evidence, Mapping) and "uncorrectable_word_addresses" in evidence


def normalize_legacy_mram_fault_evidence_row(row: Any) -> Any:
    """Rename legacy uncorrectable_word_addresses to uncorrectable_words in place."""
    if not isinstance(row, dict):
        return row
    evidence = row.get("mram_fault_evidence")
    if not isinstance(evidence, dict):
        return row
    if "uncorrectable_word_addresses" in evidence:
        legacy = evidence.pop("uncorrectable_word_addresses")
        if "uncorrectable_words" not in evidence and legacy is not None:
            evidence["uncorrectable_words"] = (
                list(legacy) if isinstance(legacy, (list, tuple)) else legacy
            )
    return row


def summarize_runtime_sweep(
    results: List[Dict[str, Any]],
    total_writes: int = 0,
    profile: Optional[ProfileConfig] = None,
    metadata_regions: Optional[List[MetadataFaultRegion]] = None,
    calibration_coverage: Optional[Dict[str, Any]] = None,
    expected_fault_points: Optional[int] = None,
    expected_control_points: int = 1,
    expected_outcome_override: Optional[str] = None,
    rc_injection_config_override: Optional[Dict[str, Any]] = None,
    planned_fault_types: Optional[List[str]] = None,
    planned_torn_word_modes: Optional[List[Optional[str]]] = None,
    calibration_point_coverage: Optional[Dict[str, Dict[str, Any]]] = None,
    recovery_coverage_scope: Optional[Dict[str, Any]] = None,
    repo_root: Optional[Path] = None,
    not_requested_expected_points: Optional[List[str]] = None,
    require_expected_points: bool = False,
    trace_replay_cross_check_plan: Optional[Dict[str, Any]] = None,
    expect: Optional[ExpectConfig] = None,
    configured_torn_word_modes: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Compute summary statistics from runtime sweep results."""
    if expect is None:
        expect = getattr(profile, "expect", None)
    annotate_point_ids(results)
    non_control = [r for r in results if not r.get("is_control", False)]
    control = [r for r in results if r.get("is_control", False)]
    rc_telemetry = [
        r.get("rc_injection") for r in results
        if str(r.get("fault_type", "") or "").split(":", 1)[0] == "x"
        and isinstance(r.get("rc_injection"), dict)
    ]
    rc_cfg = getattr(getattr(profile, "fault_sweep", None), "rc_injection_config", None)
    if rc_injection_config_override is not None:
        rc_require_applied = bool(
            rc_injection_config_override.get("require_applied", True)
        )
    else:
        rc_require_applied = bool(
            getattr(rc_cfg, "require_applied", True)
        ) if rc_cfg is not None else False
    if rc_require_applied:
        # Validate the runtime contract at the reporting boundary too.  This
        # protects callers that construct result dictionaries without using
        # the Renode epilogue and keeps a missing return hook fail-closed.
        for result in non_control:
            fault_type = str(result.get("fault_type", "") or "").split(":", 1)[0]
            telemetry = result.get("rc_injection")
            if (
                fault_type == "x"
                and result.get("fault_injected") is True
                and (not isinstance(telemetry, dict) or not telemetry.get("applied"))
            ):
                result["infrastructure_error"] = True
                result["error_kind"] = "rc_injection_not_applied"
                result["boot_outcome"] = "infra_error"
    returned_fault_points = len(non_control)
    recovery_state_search_summary = next(
        (
            result.get("recovery_state_search_summary")
            for result in non_control
            if isinstance(result.get("recovery_state_search_summary"), dict)
        ),
        None,
    )
    returned_state_search_points = sum(
        1 for result in non_control
        if str(result.get("fault_type") or "").split(":", 1)[0] == "rs"
    )
    recovery_state_search_batch = bool(
        recovery_state_search_summary is not None
        and returned_state_search_points > 0
    )
    planned_state_search_requests = sum(
        1 for fault_type in (planned_fault_types or ())
        if str(fault_type or "").split(":", 1)[0] == "rs"
    )
    if recovery_state_search_batch and planned_state_search_requests == 0:
        # Older callers do not provide the wire plan. A state-search summary
        # can only come from the one dynamic ``rs`` request in that batch.
        planned_state_search_requests = 1
    if expected_fault_points is None:
        planned_fault_points = returned_fault_points
        planner_count_supplied = False
    else:
        planned_fault_points = int(expected_fault_points)
        if planned_fault_points < 0:
            raise ValueError("expected_fault_points must be non-negative")
        planner_count_supplied = True
    if recovery_state_search_batch and expected_fault_points is not None:
        # Each ``rs`` planner point requests a dynamic number of evaluated
        # states. Preserve ordinary points that shared the sweep while
        # replacing only the state-search request cardinality.
        planned_fault_points += (
            returned_state_search_points - planned_state_search_requests
        )
    missing_result_points = max(0, planned_fault_points - returned_fault_points)
    extra_result_points = max(0, returned_fault_points - planned_fault_points)
    result_cardinality_mismatch = missing_result_points + extra_result_points

    # Fail-closed: a wire value such as the string ``"false"`` must never be
    # interpreted as a fired fault merely because it is truthy in Python.
    malformed_fault_injection_results = [
        r for r in non_control if type(r.get("fault_injected")) is not bool
    ]
    # Writeback power-loss results are valid only when the volatile overlay
    # was reconstructed, except for the runner's explicit no-snapshot cases
    # (controls, non-power faults, and points beyond the observed trace).
    # A disabled/not-applied reconstruction must never be counted as
    # direct-state security evidence.
    for result in non_control:
        if str(result.get("durability_model", "")).strip().lower() != "writeback":
            continue
        reconstruction = result.get("writeback_snapshot_reconstruction")
        if writeback_reconstruction_is_valid(result):
            continue
        reason = (
            str(reconstruction.get("reason") or "unknown reconstruction failure")
            if isinstance(reconstruction, dict)
            else "missing_reconstruction_status"
        )
        result["infrastructure_error"] = True
        result["error_kind"] = "writeback_reconstruction"
        result["error"] = "writeback durability observation incomplete: {}".format(reason)
        result["boot_outcome"] = "infra_error"
    injected_with_infrastructure = [
        r for r in non_control if r.get("fault_injected") is True
    ]
    timeout_results = [r for r in non_control if result_is_timeout(r)]
    infrastructure_errors = [
        r for r in non_control if result_is_infrastructure_error(r)
    ]
    skipped_results = [
        r for r in non_control if result_is_skipped(r)
    ]
    control_timeouts = [r for r in control if result_is_timeout(r)]
    control_infrastructure_errors = [
        r for r in control if result_is_infrastructure_error(r)
    ]
    control_skipped_results = [
        r for r in control if result_is_skipped(r)
    ]
    malformed_control_results = [
        r for r in control if type(r.get("fault_injected")) is not bool
    ]
    faulted_control_results = [
        r for r in control if r.get("fault_injected") is True
    ]
    timeout_result_ids = {id(r) for r in timeout_results}
    infrastructure_error_ids = {id(r) for r in infrastructure_errors}
    injected = [
        r for r in injected_with_infrastructure
        if id(r) not in infrastructure_error_ids
    ]
    skipped_result_ids = {id(r) for r in skipped_results}
    intentionally_skipped = [
        r for r in non_control
        if r.get("fault_injected") is False
        and str(r.get("skip_reason") or "").strip() == "probability_gate"
        and id(r) not in timeout_result_ids
        and id(r) not in infrastructure_error_ids
    ]
    intentionally_skipped_ids = {id(r) for r in intentionally_skipped}
    skipped_results = [
        r for r in skipped_results if id(r) not in intentionally_skipped_ids
    ]
    incomplete_result_ids = {
        id(r) for r in non_control
        if (
            type(r.get("fault_injected")) is not bool
            or (
                r.get("fault_injected") is not True
                and id(r) not in intentionally_skipped_ids
            )
            or id(r) in timeout_result_ids
            or id(r) in infrastructure_error_ids
            or (
                id(r) in skipped_result_ids
                and id(r) not in intentionally_skipped_ids
            )
        )
    }
    not_injected = [
        r for r in non_control
        if r.get("fault_injected") is False
        and id(r) not in intentionally_skipped_ids
        and id(r) not in timeout_result_ids
        and id(r) not in infrastructure_error_ids
    ]

    terminal_escape_results = [
        r for r in non_control
        if isinstance(r.get("signals"), dict)
        and r["signals"].get("terminal_error_escaped")
    ]
    terminal_unresolved_results = [
        r for r in non_control
        if isinstance(r.get("signals"), dict)
        and r["signals"].get("terminal_error_unresolved_candidates")
    ]

    total = len(injected)
    # Treat the profile's control outcome as the expected successful outcome.
    expected_outcome = str(expected_outcome_override or "").strip()
    if not expected_outcome:
        expected_outcome = "success"
    if expected_outcome_override is None and expect is not None:
        expected_outcome = getattr(expect, "control_outcome", "success") or "success"
    instruction_skip_model = "security"
    rc_injection_severity_model = None
    if rc_injection_config_override is not None:
        rc_injection_severity_model = str(
            rc_injection_config_override.get("severity_model") or "security"
        )
    if profile and getattr(profile, "fault_sweep", None):
        isc = getattr(profile.fault_sweep, "instruction_skip_config", None)
        if isc is not None:
            instruction_skip_model = getattr(isc, "severity_model", "security") or "security"
        rci = getattr(profile.fault_sweep, "rc_injection_config", None)
        if rci is not None and rc_injection_severity_model is None:
            rc_injection_severity_model = getattr(rci, "severity_model", "security") or "security"
    allow_prev_image = profile_allows_previous_image(profile) if profile is not None else None
    annotate_boot_slot_evidence(results, profile)
    for r in injected:
        if allow_prev_image is not None and r.get("previous_image_allowed") is None:
            eff_out_check, _ = _effective_boot_result(r)
            if str(eff_out_check or "").strip().lower() == "previous_image":
                eff_sigs = _effective_boot_signals(r)
                if isinstance(eff_sigs, dict) and eff_sigs.get("image_policy_rejected") is True:
                    r["previous_image_allowed"] = False
                else:
                    r["previous_image_allowed"] = bool(allow_prev_image)
        if result_is_software_return_code_fault(r):
            if rc_injection_severity_model is not None:
                r["rc_injection_severity_model"] = rc_injection_severity_model
            else:
                r.setdefault("rc_injection_severity_model", "security")
        annotate_instruction_skip_severity(
            r,
            expected_outcome=expected_outcome,
            default_model=instruction_skip_model,
        )
        if r.get('fault_class') == 'unrecoverable' or classify_instruction_skip_severity(r) is not None:
            r['fault_class'] = classify_failure_class(r)
    # A later follow-up timeout does not erase a concrete initial result; only
    # an initial timeout is excluded from security issue/failure points.
    reportable_injected = [r for r in injected if not result_has_initial_timeout(r)]
    boot_failures = [r for r in reportable_injected if result_is_brick(r)]
    failures = [r for r in reportable_injected if result_has_issues(r, expected_outcome)]
    recovered_after_failure_points = sum(
        1 for r in failures if result_recovered_after_failure(r, expected_outcome)
    )
    issue_breakdown: Dict[str, int] = {
        "boot_mismatch": 0,
        "recovered_after_failure": 0,
        "semantic": 0,
        "invariant": 0,
        "metadata_delta": 0,
        "confirm_cycle": 0,
        "terminal_error_escape": 0,
        "other": 0,
    }
    for r in failures:
        category = classify_issue_category(r, expected_outcome) or "other"
        issue_breakdown[category] = issue_breakdown.get(category, 0) + 1
    recoveries = sum(
        1 for r in injected
        if result_is_recovery(r, expected_outcome)
    )
    resilient_rollbacks = sum(1 for r in reportable_injected if is_resilient_rollback(r))
    semantic_issue_points = sum(1 for r in reportable_injected if r.get("semantic_assertion_failures"))
    semantic_observation_points = sum(
        1 for r in reportable_injected if r.get("semantic_observation_failures")
    )
    invariant_issue_points = sum(1 for r in reportable_injected if r.get("invariant_violations"))
    metadata_delta_issue_points = sum(1 for r in reportable_injected if r.get("metadata_delta_violations"))
    exact_mram_evidence_points = sum(
        1 for r in injected
        if isinstance(r.get("mram_fault_evidence"), dict)
        and r["mram_fault_evidence"].get("exact") is True
    )
    incomplete_mram_evidence_points = sum(
        1 for r in injected
        if isinstance(r.get("mram_fault_evidence"), dict)
        and r["mram_fault_evidence"].get("exact") is not True
    )
    success_effect_issue_points = sum(
        1 for r in reportable_injected
        if any(
            isinstance(v, dict) and v.get("name") == "success_implies_effect"
            for v in (r.get("invariant_violations") or [])
        )
    )
    bus_fault_points = sum(
        1 for r in reportable_injected
        if _effective_boot_result(r)[0] == "bus_fault"
    )
    timeout_points = len(timeout_results)
    point_budget_timeout_points = sum(
        1 for r in timeout_results if _result_is_point_budget_timeout(r)
    )
    instruction_limit_evidence = [
        _instruction_limit_timeout_evidence(r) for r in timeout_results
        if not _result_is_point_budget_timeout(r)
    ]
    instruction_limit_timeout_points = sum(limited for limited, _ in instruction_limit_evidence)
    storage_active_instruction_limit_timeout_points = sum(
        active for _, active in instruction_limit_evidence
    )
    protocol_error_points = sum(
        1 for r in infrastructure_errors
        if str(r.get("error_kind") or "") == "protocol_error"
    )
    runner_error_points = sum(
        1 for r in infrastructure_errors
        if str(r.get("error_kind") or "") == "runner_error"
    )
    oom_kill_results = [
        r for r in infrastructure_errors
        if str(r.get("error_kind") or "") == "worker_oom_kill"
    ]
    oom_kill_points = len(oom_kill_results)
    oom_kill_workers = next(
        (
            int(r["oom_kill_workers"])
            for r in oom_kill_results
            if isinstance(r.get("oom_kill_workers"), int)
            and not isinstance(r.get("oom_kill_workers"), bool)
            and int(r["oom_kill_workers"]) > 0
        ),
        None,
    )
    control_signals = control[-1].get("signals") if control else None
    explicit_zero_point_control = bool(
        isinstance(control_signals, dict)
        and control_signals.get("zero_point_execute_control") is True
    )
    allow_control_only = bool(getattr(expect, "allow_control_only_issues", False))
    profile_requests_zero_points = False
    if profile is not None and getattr(profile, "fault_sweep", None) is not None:
        configured_max_writes = getattr(profile.fault_sweep, "max_writes", None)
        if not (
            isinstance(configured_max_writes, str)
            and configured_max_writes.strip().lower() == "auto"
        ):
            try:
                configured_limit = (
                    int(configured_max_writes, 0)
                    if isinstance(configured_max_writes, str)
                    else int(configured_max_writes)
                )
                profile_requests_zero_points = configured_limit <= 0
            except (TypeError, ValueError):
                profile_requests_zero_points = False
    control_cardinality_ok = len(control) == int(expected_control_points)
    intentional_control_only = bool(
        planned_fault_points == 0
        and not non_control
        and control_cardinality_ok
        and bool(control)
        and not control_timeouts
        and not control_infrastructure_errors
        and not control_skipped_results
        and not malformed_control_results
        and not faulted_control_results
        and (
            explicit_zero_point_control
            or profile_requests_zero_points
            or allow_control_only
        )
    )
    campaign_complete = bool(
        intentional_control_only
        if planned_fault_points == 0 and not non_control
        else (
            bool(injected)
            and (recovery_state_search_summary or {}).get("complete", True)
            and not incomplete_result_ids
            and result_cardinality_mismatch == 0
            and control_cardinality_ok
            and not control_timeouts
            and not control_infrastructure_errors
            and not control_skipped_results
            and not malformed_control_results
            and not faulted_control_results
        )
    )

    # Categorize failures by outcome type.
    outcome_counts: Dict[str, int] = {}
    class_counts: Dict[str, int] = {}
    issue_reason_counts: Dict[str, int] = {}
    fault_type_counts: Dict[str, int] = {}
    fault_type_issue_counts: Dict[str, int] = {}
    fault_type_brick_counts: Dict[str, int] = {}
    operation_kind_counts: Dict[str, int] = {}
    operation_kind_issue_counts: Dict[str, int] = {}
    operation_kind_brick_counts: Dict[str, int] = {}
    validation_dispositions: Dict[str, int] = {}
    validation_stages = dict(validated=0, candidate=0, dismissed=0)
    glitch_realism_counts: Dict[str, int] = {}
    verification_probe_class_counts: Dict[str, int] = {}
    success_effect_points: List[Any] = []
    verification_bypass_points: List[Any] = []
    full_bypass_points: List[Any] = []
    defense_in_depth_held = 0
    security_bypass_points = 0
    dos_crash_points = 0
    dos_recovery_points = 0
    dos_persistent_points = 0
    instruction_skip_points = 0
    categorized_failures: List[Dict[str, Any]] = []
    uncorrectable_cut_word_points = 0
    for r in injected:
        if r.get("finding_class") == "uncorrectable_read_of_cut_word":
            uncorrectable_cut_word_points += 1
        if _fault_type_base_code(r.get("fault_type")) == "i":
            instruction_skip_points += 1
        ft_name = _fault_type_label(r.get("fault_type"))
        fault_type_counts[ft_name] = fault_type_counts.get(ft_name, 0) + 1
        op_kind = operation_kind_for_row(r)
        operation_kind_counts[op_kind] = operation_kind_counts.get(op_kind, 0) + 1
        if result_has_initial_timeout(r):
            continue
        iskip = classify_instruction_skip_severity(r, expected_outcome=expected_outcome)
        if iskip is not None:
            if iskip["severity"] == "security_bypass" and not result_is_invalidated_finding(r):
                security_bypass_points += 1
            elif iskip["severity"] == "dos_crash":
                dos_crash_points += 1
            elif iskip["severity"] == "dos_recovery":
                dos_recovery_points += 1
        if instruction_skip_dos_persisted(r):
            dos_persistent_points += 1
        signals = r.get("signals") or {}
        if any(
            isinstance(v, dict) and v.get("name") == "success_implies_effect"
            for v in (r.get("invariant_violations") or [])
        ):
            success_effect_points.append(r.get("fault_at"))
        if isinstance(signals, dict):
            probe_class = str(signals.get("verification_probe_classification") or "").strip()
            if probe_class:
                verification_probe_class_counts[probe_class] = (
                    verification_probe_class_counts.get(probe_class, 0) + 1
                )
            if signals.get("verification_bypass_detected"):
                verification_bypass_points.append(r.get("fault_at"))
            if signals.get("verification_full_bypass") and result_has_issues(r, expected_outcome):
                full_bypass_points.append(r.get("fault_at"))
            if signals.get("verification_defense_in_depth") == "held":
                defense_in_depth_held += 1
        validation_stage = finding_validation_stage(r)
        if validation_stage in validation_stages:
            validation_stages[validation_stage] += 1
        validation_disposition = finding_validation_disposition(r)
        if validation_disposition:
            validation_dispositions[validation_disposition] = (
                validation_dispositions.get(validation_disposition, 0) + 1
            )
        glitch_realism = finding_glitch_realism(r)
        if glitch_realism:
            glitch_realism_counts[glitch_realism] = (
                glitch_realism_counts.get(glitch_realism, 0) + 1
            )
        if result_is_brick(r):
            fault_type_brick_counts[ft_name] = fault_type_brick_counts.get(ft_name, 0) + 1
            operation_kind_brick_counts[op_kind] = operation_kind_brick_counts.get(op_kind, 0) + 1
        if result_has_issues(r, expected_outcome):
            fault_type_issue_counts[ft_name] = fault_type_issue_counts.get(ft_name, 0) + 1
            operation_kind_issue_counts[op_kind] = operation_kind_issue_counts.get(op_kind, 0) + 1
    # Reasons and categories are also kept per fault type, so a verdict that
    # excludes ``expect.ignored_issue_fault_types`` can count every figure
    # over the same non-ignored points.
    fault_type_issue_reason_counts: Dict[str, Dict[str, int]] = {}
    fault_type_issue_breakdown: Dict[str, Dict[str, int]] = {}
    for r in failures:
        eff_out, _ = _effective_boot_result(r)
        if eff_out != expected_outcome:
            outcome_counts[eff_out] = outcome_counts.get(eff_out, 0) + 1
        fclass = classify_failure_class(r)
        class_counts[fclass] = class_counts.get(fclass, 0) + 1
        failure_ft_name = _fault_type_label(r.get("fault_type"))
        type_reasons = fault_type_issue_reason_counts.setdefault(failure_ft_name, {})
        for reason in result_issue_reasons(r, expected_outcome):
            issue_reason_counts[reason] = issue_reason_counts.get(reason, 0) + 1
            type_reasons[reason] = type_reasons.get(reason, 0) + 1
        failure_category = classify_issue_category(r, expected_outcome) or "other"
        type_breakdown = fault_type_issue_breakdown.setdefault(failure_ft_name, {})
        type_breakdown[failure_category] = type_breakdown.get(failure_category, 0) + 1
        if profile:
            categorized_failures.append(
                categorize_failure(r, total_writes, profile)
            )

    # Break down skip reasons for discarded (non-injected) results.
    skip_reason_counts: Dict[str, int] = {}
    phase2_skip_reason_counts: Dict[str, int] = {}
    hook_skip_reason_counts: Dict[str, int] = {}
    confirm_skip_reason_counts: Dict[str, int] = {}
    for r in not_injected + intentionally_skipped:
        reason = r.get("skip_reason", "unknown")
        skip_reason_counts[reason] = skip_reason_counts.get(reason, 0) + 1
        if r.get("fault_type") == "p2":
            phase2_fault = r.get("phase2_fault")
            if isinstance(phase2_fault, dict):
                phase2_reason = str(phase2_fault.get("skip_reason") or "unknown")
                phase2_skip_reason_counts[phase2_reason] = (
                    phase2_skip_reason_counts.get(phase2_reason, 0) + 1
                )
        _ft = str(r.get("fault_type", ""))
        if _ft == "h" or _ft.startswith("h:"):
            hook_fault = r.get("hook_fault")
            if isinstance(hook_fault, dict):
                hook_reason = str(hook_fault.get("skip_reason") or "unknown")
                hook_skip_reason_counts[hook_reason] = (
                    hook_skip_reason_counts.get(hook_reason, 0) + 1
                )
        if _ft == "cc" or _ft.startswith("cc:"):
            confirm_meta = r.get("confirm_cycle")
            if isinstance(confirm_meta, dict):
                cc_reason = str(confirm_meta.get("skip_reason") or "unknown")
                confirm_skip_reason_counts[cc_reason] = (
                    confirm_skip_reason_counts.get(cc_reason, 0) + 1
                )

    from replay_cross_check import (
        evaluate_replay_cross_check_summary,
        select_replay_cross_check_cuts,
        summarize_checked_replay_cross_check_indices,
    )

    effective_cc_plan = trace_replay_cross_check_plan
    if effective_cc_plan is None and profile is not None:
        fs_cfg = getattr(profile, "fault_sweep", None)
        if fs_cfg is not None:
            derived_pts: List[int] = []
            derived_fts: List[str] = []
            for row in non_control:
                if not isinstance(row, dict):
                    continue
                try:
                    derived_pts.append(int(row.get("fault_at")))
                except (TypeError, ValueError):
                    continue
                derived_fts.append(str(row.get("fault_type") or "w"))
            if derived_pts:
                effective_cc_plan = select_replay_cross_check_cuts(
                    fault_points=derived_pts,
                    fault_types_list=derived_fts,
                    every=getattr(fs_cfg, "trace_replay_cross_check_every", 100),
                    config=getattr(fs_cfg, "trace_replay_cross_check", None),
                )
    trace_replay_cross_check_eval = evaluate_replay_cross_check_summary(
        non_control, cross_check_plan=effective_cc_plan
    )
    if trace_replay_cross_check_eval.get("error"):
        campaign_complete = False
    observed_cross_check_indices = summarize_checked_replay_cross_check_indices(
        non_control
    )
    summary: Dict[str, Any] = {
        "requested_fault_points": planned_fault_points,
        "returned_fault_points": returned_fault_points,
        "missing_result_points": missing_result_points,
        "extra_result_points": extra_result_points,
        "injected_fault_points": total,
        "total_fault_points": total,
        "bricks": len(boot_failures),
        "issue_points": len(failures),
        "recovered_after_failure_points": recovered_after_failure_points,
        "issue_breakdown": issue_breakdown,
        "semantic_issue_points": semantic_issue_points,
        "semantic_observation_points": semantic_observation_points,
        "invariant_issue_points": invariant_issue_points,
        "metadata_delta_issue_points": metadata_delta_issue_points,
        "exact_mram_evidence_points": exact_mram_evidence_points,
        "incomplete_mram_evidence_points": incomplete_mram_evidence_points,
        "success_implies_effect_issue_points": success_effect_issue_points,
        "bus_fault_points": bus_fault_points,
        "timeout_points": timeout_points,
        "point_budget_timeout_points": point_budget_timeout_points,
        "instruction_limit_timeout_points": instruction_limit_timeout_points,
        "storage_active_instruction_limit_timeout_points": storage_active_instruction_limit_timeout_points,
        "infrastructure_error_points": len(infrastructure_errors),
        "uncorrectable_read_of_cut_word_points": uncorrectable_cut_word_points,
        "skipped_fault_points": len(skipped_results),
        "protocol_error_points": protocol_error_points,
        "runner_error_points": runner_error_points,
        "oom_kill_points": oom_kill_points,
        "control_timeout_points": len(control_timeouts),
        "control_infrastructure_error_points": len(control_infrastructure_errors),
        "control_skipped_points": len(control_skipped_results),
        "malformed_result_points": len(malformed_fault_injection_results),
        "malformed_control_points": len(malformed_control_results),
        "faulted_control_points": len(faulted_control_results),
        "incomplete_fault_points": (
            len(incomplete_result_ids) + result_cardinality_mismatch
        ),
        "campaign_complete": campaign_complete,
        "campaign_intentionally_control_only": intentional_control_only,
        "recoveries": recoveries,
        "resilient_rollbacks": resilient_rollbacks,
        "brick_rate": (float(len(boot_failures)) / float(total)) if total else 0.0,
        "issue_rate": (float(len(failures)) / float(total)) if total else 0.0,
        "discarded_no_fault_fired": len(not_injected) + len(intentionally_skipped),
        "intentionally_skipped_fault_points": len(intentionally_skipped),
        "failure_outcomes": outcome_counts,
        "failure_classes": class_counts,
        "fault_type_points": fault_type_counts,
        "fault_type_issue_points": fault_type_issue_counts,
        "fault_type_issue_reasons": fault_type_issue_reason_counts,
        "fault_type_issue_breakdown": fault_type_issue_breakdown,
        "fault_type_bricks": fault_type_brick_counts,
        "operation_kind_points": operation_kind_counts,
        "operation_kind_issue_points": operation_kind_issue_counts,
        "operation_kind_bricks": operation_kind_brick_counts,
        "instruction_skip_points": instruction_skip_points,
        "security_bypass_points": security_bypass_points,
        "terminal_error_escape_points": len(terminal_escape_results),
        "terminal_error_unresolved_points": len(terminal_unresolved_results),
        "dos_crash_points": dos_crash_points,
        "dos_recovery_points": dos_recovery_points,
        "dos_persistent_points": dos_persistent_points,
        "trace_replay_cross_check": trace_replay_cross_check_eval,
        "trace_replay_cross_check_checked_indices": observed_cross_check_indices["checked"],
        **(
            {
                "trace_replay_cross_check_error": trace_replay_cross_check_eval["error"],
                "trace_replay_cross_check_error_kind": trace_replay_cross_check_eval["error_kind"],
            }
            if trace_replay_cross_check_eval.get("error")
            else {}
        ),
        "campaign_integrity": {
            "requested": planned_fault_points,
            "returned": returned_fault_points,
            "planner_count_supplied": planner_count_supplied,
            "missing_results": missing_result_points,
            "extra_results": extra_result_points,
            "injected": total,
            "not_injected": len(not_injected),
            "intentionally_skipped": len(intentionally_skipped),
            "timeouts": timeout_points,
            "infrastructure_errors": len(infrastructure_errors),
            "skipped_results": len(skipped_results),
            "protocol_errors": protocol_error_points,
            "runner_errors": runner_error_points,
            "oom_kills": oom_kill_points,
            **(
                {"oom_kill_workers": oom_kill_workers}
                if oom_kill_workers is not None
                else {}
            ),
            "control_timeouts": len(control_timeouts),
            "control_infrastructure_errors": len(control_infrastructure_errors),
            "control_skipped": len(control_skipped_results),
            "malformed_results": len(malformed_fault_injection_results),
            "malformed_controls": len(malformed_control_results),
            "faulted_controls": len(faulted_control_results),
            "incomplete": len(incomplete_result_ids) + result_cardinality_mismatch,
            "control_points": len(control),
            "expected_control_points": int(expected_control_points),
            "intentional_control_only": intentional_control_only,
            "complete": campaign_complete,
        },
        "compatibility_field_scopes": {
            "total_fault_points": (
                "injected non-control results in this summary component across "
                "all supplied fault mechanisms"
            ),
            "issue_points": (
                "reportable issue results among injected non-control results "
                "in this summary component"
            ),
            "brick_rate": (
                "bricks divided by injected non-control results in this summary component"
            ),
            "fault_type_points": (
                "injected non-control results grouped by fault type in this summary component"
            ),
            "operation_kind_points": (
                "injected non-control results grouped as program or erase in this summary component"
            ),
        },
    }
    if expect is not None:
        raw_ignored_fts = getattr(expect, "ignored_issue_fault_types", None) or ()
        ignored_fts = sorted(
            {
                normalize_expect_fault_type(ft)
                for ft in raw_ignored_fts
                if str(ft or "").strip()
            }
        )
        if ignored_fts:
            ignored_by_type: Dict[str, int] = {}
            for ft, cnt in fault_type_issue_counts.items():
                norm_ft = normalize_expect_fault_type(ft)
                if norm_ft in ignored_fts and int(cnt or 0) > 0:
                    ignored_by_type[norm_ft] = (
                        ignored_by_type.get(norm_ft, 0) + int(cnt or 0)
                    )
            summary["ignored_issue_fault_types"] = ignored_fts
            summary["ignored_issue_points"] = sum(ignored_by_type.values())
            if ignored_by_type:
                summary["ignored_issue_points_by_type"] = ignored_by_type
    resolved_volatile_regions = next(
        (
            result.get("resolved_volatile_regions")
            for result in results
            if isinstance(result.get("resolved_volatile_regions"), list)
        ),
        None,
    )
    if resolved_volatile_regions is not None:
        summary["resolved_volatile_regions"] = [
            dict(region)
            for region in resolved_volatile_regions
            if isinstance(region, dict)
        ]
    known_finding_classes = list(
        getattr(profile, "known_findings", []) or []
    ) if profile is not None else []
    if known_finding_classes:
        known_ranges: List[Dict[str, Any]] = []
        for region in getattr(profile, "metadata_fault_regions", ()) or ():
            known_ranges.append({
                "name": str(region.name),
                "start": int(region.start),
                "end": int(region.end),
            })
        memory = getattr(profile, "memory", None)
        known_range_names = {str(item["name"]) for item in known_ranges}
        for name, slot in sorted((getattr(memory, "slots", {}) or {}).items()):
            if str(name) not in known_range_names:
                known_range_names.add(str(name))
                known_ranges.append({
                    "name": str(name),
                    "start": int(slot.base),
                    "end": int(slot.base + slot.size),
                })
        for pr in getattr(memory, "persistent_ranges", ()) or ():
            pr_name = str(getattr(pr, "name", "") or "").strip()
            if pr_name and pr_name not in known_range_names:
                known_range_names.add(pr_name)
                known_ranges.append({
                    "name": pr_name,
                    "start": int(pr.base),
                    "end": int(pr.base + pr.size),
                })
        known_summary = summarize_known_findings(
            results,
            failures,
            known_finding_classes,
            named_ranges=known_ranges,
            driver_functions=getattr(profile, "driver_functions", ()),
        )
        summary["known_findings"] = known_summary
        summary["known_finding_counts"] = known_summary["counts"]
        summary["unclassified_findings"] = known_summary["unclassified"]
    else:
        failure_state_ids = set()
        for row in failures:
            search = row.get("recovery_state_search") or {}
            sid = row.get("state_identity") or (
                search.get("state_identity") if isinstance(search, dict) else None
            )
            failure_state_ids.add(
                str(sid) if sid else str(row.get("point_id") or point_label(row))
            )
        summary["unclassified_findings"] = len(failure_state_ids)
    if recovery_state_search_batch:
        summary["recovery_state_search"] = dict(recovery_state_search_summary)
        if isinstance(recovery_state_search_summary.get("memory"), dict):
            summary["memory"] = dict(recovery_state_search_summary["memory"])
        summary["campaign_integrity"]["batch_requests"] = (
            planned_state_search_requests
        )
    fault_evidence = []
    for result in injected_with_infrastructure:
        evidence = result.get("mram_fault_evidence")
        snapshot = result.get("fault_snapshot")
        marginal = result.get("marginal_operations")
        if (
            not isinstance(evidence, dict)
            and not isinstance(snapshot, dict)
            and not isinstance(marginal, dict)
        ):
            continue
        effective_outcome, _ = _effective_boot_result(result)
        ev_op_kind = operation_kind_for_row(result)
        item: Dict[str, Any] = {
            "fault_at": result.get("fault_at"),
            "point_id": result.get("point_id") or point_label(result),
            "operation_kind": str(ev_op_kind),
            "fault_address": result.get("fault_address"),
            "boot_outcome": effective_outcome,
        }
        if result.get("mram_torn_word") is not None:
            item["mram_torn_word"] = result["mram_torn_word"]
        if result.get("torn_word") is not None:
            item["torn_word"] = result["torn_word"]
        if isinstance(evidence, dict):
            item["exact"] = evidence.get("exact") is True
            item["program_width"] = (
                evidence.get("program_width")
                if evidence.get("program_width") is not None
                else evidence.get("erase_size")
            )
            if str(ev_op_kind) == "erase":
                if evidence.get("erase_address"):
                    item["erase_address"] = evidence.get("erase_address")
                if evidence.get("erase_size") is not None:
                    item["erase_size"] = evidence.get("erase_size")
                elif evidence.get("program_width") is not None:
                    item["erase_size"] = evidence.get("program_width")
                pre_erase = (
                    evidence.get("pre_erase_bytes")
                    if evidence.get("pre_erase_bytes") is not None
                    else evidence.get("pre_program_bytes")
                )
                if pre_erase is not None:
                    item["pre_erase_bytes"] = pre_erase
                post_erase = (
                    evidence.get("post_fault_bytes")
                    if evidence.get("post_fault_bytes") is not None
                    else evidence.get("post_erase_bytes")
                )
                if post_erase is not None:
                    item["post_fault_bytes"] = post_erase
                if evidence.get("intended_bytes") is not None:
                    item["intended_bytes"] = evidence.get("intended_bytes")
            if evidence.get("word_marked_uncorrectable") is True:
                item["word_marked_uncorrectable"] = True
            if evidence.get("uncorrectable_word_address"):
                item["uncorrectable_word_address"] = evidence.get(
                    "uncorrectable_word_address"
                )
            if evidence.get("uncorrectable_words"):
                item["uncorrectable_words"] = list(
                    evidence.get("uncorrectable_words")
                )
            if evidence.get("capability_error"):
                item["capability_error"] = evidence.get("capability_error")
        if isinstance(snapshot, dict):
            item["snapshot_sha256"] = snapshot.get("sha256")
            if snapshot.get("uncorrectable_words"):
                item["uncorrectable_words"] = list(snapshot.get("uncorrectable_words"))
            closest = snapshot.get("closest_declared_image")
            if isinstance(closest, dict):
                item["closest_declared_image"] = closest.get("name")
                item["differing_bytes"] = closest.get("differing_bytes")
                item["differing_ranges"] = closest.get("differing_ranges")
        if isinstance(marginal, dict):
            item["marginal_operations"] = marginal
            operations = marginal.get("operations") or []
            first_operation = operations[0] if operations else {}
            if isinstance(first_operation, dict):
                item["program_width"] = first_operation.get("width")
                item["pre_program_bytes"] = first_operation.get(
                    "pre_operation_bytes"
                )
                item["post_fault_bytes"] = first_operation.get("decayed_bytes")
                item["decay_trigger"] = first_operation.get("decay_trigger")
                item["decayed_at"] = first_operation.get("decayed_at")
                item["ecc_words"] = first_operation.get("ecc_words")
        fault_evidence.append(item)
    if fault_evidence:
        summary["fault_evidence"] = fault_evidence

    uncorr_marked_points = 0
    uncorr_read_points = 0
    uncorr_handled_points = 0
    uncorr_faulted_points = 0
    uncorr_stalled_points = 0
    uncorr_other_failed_points = 0
    uncorr_observations: List[Dict[str, Any]] = []
    for result in injected:
        signals = result.get("signals")
        if not isinstance(signals, dict):
            signals = {}
        evidence = result.get("mram_fault_evidence")
        if not isinstance(evidence, dict):
            evidence = {}
        marked_at_fault = bool(
            evidence.get("word_marked_uncorrectable")
            or signals.get("uncorrectable_words_at_fault")
        )
        if marked_at_fault:
            uncorr_marked_points += 1
        uncorr_read = signals.get("uncorrectable_read")
        if isinstance(uncorr_read, dict) and uncorr_read.get("read_observed"):
            uncorr_read_points += 1
            disp = str(uncorr_read.get("outcome") or "").strip().lower()
            if disp == "recovered":
                uncorr_handled_points += 1
            elif disp == "faulted":
                uncorr_faulted_points += 1
            elif disp == "stalled":
                uncorr_stalled_points += 1
            else:
                uncorr_other_failed_points += 1
            effective_outcome, _ = _effective_boot_result(result)
            obs_op_kind = operation_kind_for_row(result)
            obs_item: Dict[str, Any] = {
                "fault_at": result.get("fault_at"),
                "point_id": result.get("point_id") or point_label(result),
                "operation_kind": str(obs_op_kind),
                "word_address": uncorr_read.get("word_address"),
                "word_addresses": list(uncorr_read.get("word_addresses") or []),
                "read_count": int(uncorr_read.get("read_count") or 0),
                "outcome": disp,
                "handled": bool(uncorr_read.get("handled")),
                "boot_outcome": effective_outcome,
            }
            if uncorr_read.get("cleared_by_recovery") is not None:
                obs_item["cleared_by_recovery"] = bool(
                    uncorr_read.get("cleared_by_recovery")
                )
            uncorr_observations.append(obs_item)
    if uncorr_marked_points > 0 or uncorr_read_points > 0:
        summary["mram_uncorrectable_reads"] = {
            "marked_points": uncorr_marked_points,
            "read_points": uncorr_read_points,
            "handled_points": uncorr_handled_points,
            "faulted_points": uncorr_faulted_points,
            "stalled_points": uncorr_stalled_points,
            "other_failed_points": uncorr_other_failed_points,
            "observations": uncorr_observations,
        }
    if rc_telemetry:
        first_rc = rc_telemetry[0]
        summary["rc_injection"] = {
            "configured_symbols": list(first_rc.get("configured_symbols") or []),
            "resolved_symbols": first_rc.get("resolved_symbols") or {},
            "return_value": int(first_rc.get("return_value", 0)) & 0xFFFFFFFF,
            "return_register": int(first_rc.get("return_register", 0)),
            "entered_calls": sum(int(item.get("entered_calls", 0) or 0) for item in rc_telemetry),
            "applied_points": sum(1 for item in rc_telemetry if item.get("applied")),
        }
    if skip_reason_counts:
        summary["skip_reasons"] = skip_reason_counts
    if phase2_skip_reason_counts:
        summary["phase2_skip_reasons"] = phase2_skip_reason_counts
    if hook_skip_reason_counts:
        summary["hook_skip_reasons"] = hook_skip_reason_counts
    if confirm_skip_reason_counts:
        summary["confirm_skip_reasons"] = confirm_skip_reason_counts
    if issue_reason_counts:
        summary["issue_reasons"] = issue_reason_counts
    if validation_dispositions:
        summary["validation_dispositions"] = validation_dispositions
    staged_findings = sum(validation_stages.values())
    if staged_findings:
        summary["finding_stages"] = validation_stages
        summary["finding_stages_total"] = staged_findings
        summary["finding_stages_summary"] = (
            "The finding validator staged {} records: {} validated, {} candidate, {} dismissed. "
            "Each record is counted in exactly one stage; validated_findings, candidate_findings "
            "and dismissed_findings repeat these counts."
        ).format(staged_findings, *validation_stages.values())
        for stage, count in validation_stages.items():
            summary[stage + "_findings"] = count
    if glitch_realism_counts:
        summary["glitch_realism"] = glitch_realism_counts
    if verification_probe_class_counts:
        summary["verification_probe_classes"] = verification_probe_class_counts
        summary["verification_bypass_points"] = verification_bypass_points
        summary["defense_in_depth_held"] = defense_in_depth_held
        summary["full_bypass_points"] = full_bypass_points
    if success_effect_points:
        summary["success_implies_effect_points"] = success_effect_points
    if calibration_coverage is not None:
        summary["calibration_coverage"] = calibration_coverage
    if profile is not None and getattr(profile, "fault_sweep", None) is not None:
        # Keep the enabled selectors beside coverage diagnostics so report
        # consumers can tell an unavailable optional trace from a missing
        # result for a selector the profile actually requested.
        summary["configured_fault_types"] = [
            _fault_type_label(value)
            for value in (getattr(profile.fault_sweep, "fault_types", None) or [])
        ]
        profile_success_criteria = getattr(profile, "success_criteria", None)
        summary["allowed_images"] = list(
            getattr(profile_success_criteria, "allowed_images", []) or []
        )
    # Initial wall-clock timeouts are incomplete observations, not security
    # evidence.  Keep them out of the aggregate probe/layer counts just as
    # they are excluded from issue, brick, and validation aggregates above.
    did_layers = build_defense_in_depth_layers(reportable_injected)
    if did_layers is not None:
        summary["defense_in_depth_layers"] = did_layers

    if categorized_failures:
        summary["failures"] = categorized_failures

    if control:
        ctrl = control[-1]
        ctrl_eff_outcome, ctrl_eff_slot = _effective_boot_result(ctrl)
        control_summary: Dict[str, Any] = {
            "boot_outcome": ctrl.get("boot_outcome"),
            "boot_slot": ctrl.get("boot_slot"),
            "effective_outcome": ctrl.get("effective_outcome", ctrl_eff_outcome),
            "effective_slot": ctrl_eff_slot,
        }
        if ctrl.get("effective_failed_checks"):
            control_summary["effective_failed_checks"] = ctrl.get(
                "effective_failed_checks"
            )
        if ctrl.get("failed_checks_detail"):
            control_summary["failed_checks_detail"] = ctrl.get(
                "failed_checks_detail"
            )
        if "initial_boot_outcome" in ctrl:
            control_summary["initial_boot_outcome"] = ctrl.get("initial_boot_outcome")
            control_summary["initial_boot_slot"] = ctrl.get("initial_boot_slot")
        if "final_boot_outcome" in ctrl:
            control_summary["final_boot_outcome"] = ctrl.get("final_boot_outcome")
            control_summary["final_boot_slot"] = ctrl.get("final_boot_slot")
        if "reset_kind" in ctrl:
            control_summary["reset_kind"] = ctrl.get("reset_kind")
        if "boot_reset_kinds" in ctrl:
            control_summary["boot_reset_kinds"] = ctrl.get("boot_reset_kinds")
        ctrl_signals = ctrl.get("signals") or {}
        control_telemetry = {
            key: ctrl_signals.get(key)
            for key in (
                "phase1_stop_reason",
                "phase1_emulated_s",
                "phase1_reset_observation",
                "phase2_stop_reason",
                "phase2_emulated_s",
                "phase2_reset_observation",
                "phase3_stop_reason",
                "phase3_ms",
                "trace_replay_mode",
                "reload_ms",
                "replay_ms",
                "reset_ms",
                "setup_ms",
                "emulation_ms",
                "followup_ms",
                "total_ms",
                "p2_iters",
                "zero_point_execute_control",
                "vtor",
                "vtor_final",
                "pc",
                "marker_ok",
                "marker_actual",
                "content_criteria_ok",
                "content_mismatch",
                "memory_checks_ok",
                "unmet_memory_checks",
                "failed_memory_checks",
                "failure_reason",
                "expectations_met",
                "vtor_ok",
                "vtor_aligned",
                "pc_ok",
                "otadata_expect_ok",
                "anti_rollback_ok",
                "reset_vector_offset_ok",
                "matched_image",
                "matched_allowed_image",
                "previous_image_evidence",
                "success_checks",
                "image_hash_actual",
                "image_hash_slot",
                "image_hash_extent",
                "image_hash_extent_source",
                "approved_image_running",
                "recovery_execution",
            )
            if ctrl_signals.get(key) is not None
        }
        if control_telemetry:
            control_summary["signals"] = control_telemetry
        if control_summary.get("effective_outcome") == "hard_fault":
            hf_detail = describe_hard_fault_signal(ctrl_signals)
            if not hf_detail:
                for cyc in ctrl.get("boot_cycles") or ():
                    if isinstance(cyc, dict):
                        hf_detail = describe_hard_fault_signal(cyc.get("signals"))
                        if hf_detail:
                            break
            if hf_detail:
                control_summary["hard_fault_reason"] = hf_detail
        control_summary["issue_count"] = len(result_issue_reasons(ctrl, expected_outcome))
        if ctrl.get("finding_codes"):
            control_summary["finding_codes"] = list(ctrl.get("finding_codes") or ())
        profile_sa = getattr(profile, "semantic_assertions", None) if profile is not None else None
        control_sa = profile_sa.get("control") if isinstance(profile_sa, dict) else None
        if (
            isinstance(control_sa, dict)
            and bool(control_sa)
            and not ctrl.get("semantic_assertion_failures")
            and not ctrl.get("semantic_observation_failures")
        ):
            control_summary["control_semantic_assertions_passed"] = True
        if ctrl.get("semantic_assertion_failures"):
            control_summary["semantic_assertion_failures"] = ctrl.get(
                "semantic_assertion_failures"
            )
        if ctrl.get("semantic_observation_failures"):
            control_summary["semantic_observation_failures"] = ctrl.get(
                "semantic_observation_failures"
            )
        if ctrl.get("invariant_violations"):
            control_summary["invariant_violations"] = ctrl.get("invariant_violations")
        if ctrl.get("multi_boot_analysis"):
            control_summary["multi_boot_analysis"] = ctrl.get("multi_boot_analysis")
        if ctrl.get("fault_snapshot_file"):
            control_summary["fault_snapshot_file"] = ctrl.get("fault_snapshot_file")
        summary["control"] = control_summary

    tolerated_followup_rows = [
        r for r in injected if r.get("followup_timeout_tolerated") is True
    ]
    if tolerated_followup_rows:
        summary["tolerated_followup_timeouts"] = {
            "count": len(tolerated_followup_rows),
            "points": [
                {
                    "point_id": r.get("point_id"),
                    "fault_at": r.get("fault_at"),
                    "followup_timeout_cycles": list(
                        r.get("followup_timeout_cycles") or ()
                    ),
                }
                for r in tolerated_followup_rows
            ],
        }

    # Aggregate per-step timing from signals.
    timing_keys = [
        "reload_ms", "replay_ms", "reset_ms", "setup_ms",
        "emulation_ms", "followup_ms", "total_ms", "p2_iters",
    ]
    timing_sums: Dict[str, int] = {}
    timing_maxes: Dict[str, int] = {}
    timing_count = 0
    for r in injected:
        s = r.get("signals", {})
        if "total_ms" not in s:
            continue
        timing_count += 1
        for k in timing_keys:
            v = s.get(k, 0)
            timing_sums[k] = timing_sums.get(k, 0) + v
            timing_maxes[k] = max(timing_maxes.get(k, 0), v)
    if timing_count > 0:
        summary["timing"] = {
            "points": timing_count,
            "totals": {k: timing_sums.get(k, 0) for k in timing_keys},
            "averages": {k: timing_sums.get(k, 0) // timing_count for k in timing_keys},
            "maximums": {k: timing_maxes.get(k, 0) for k in timing_keys},
        }

    boot_time_summary = summarize_boot_time_breakdowns(results)
    if boot_time_summary.get("booted_states", 0) > 0:
        summary["boot_time_breakdown"] = boot_time_summary

    # Metadata fault region breakdown.
    regions = metadata_regions or []
    if not regions and profile is not None:
        regions = getattr(profile, "metadata_fault_regions", []) or []
    if regions:
        enrich_results_with_fault_regions(results, regions)
        region_breakdown = compute_region_breakdown(results, expected_outcome)
        if region_breakdown:
            summary["region_breakdown"] = region_breakdown

    # Read-fault accounting aggregated across batches.
    rf_aggregate = _aggregate_read_fault_summaries(results)
    if rf_aggregate is not None:
        summary["read_fault"] = rf_aggregate

    failure_ids = {id(result) for result in failures}

    def _point_has_issue(result: Dict[str, Any]) -> bool:
        if (
            result_has_initial_timeout(result)
            or result_is_infrastructure_error(result)
            or result_is_skipped(result)
        ):
            return False
        if result.get("is_control", False):
            return bool(result_issue_reasons(result, expected_outcome))
        return id(result) in failure_ids

    summary["point_counts"] = build_point_counts(
        results,
        planned_fault_types=planned_fault_types,
        planned_torn_word_modes=planned_torn_word_modes,
        configured_torn_word_modes=configured_torn_word_modes,
        expected_fault_points=planned_fault_points,
        expected_control_points=expected_control_points,
        profile=profile,
        issue_predicate=_point_has_issue,
        calibration=calibration_point_coverage,
    )
    zero_point_kinds = list(summary["point_counts"].get("zero_point_kinds") or [])
    if zero_point_kinds:
        summary["zero_point_fault_kinds"] = zero_point_kinds
        summary["zero_point_fault_kind_statuses"] = {
            kind: {
                "requested": 0,
                "planned_points": 0,
                "zero_planned_points": True,
                "status": "zero_planned_points",
                "note": "requested fault kind yielded zero planned points",
            }
            for kind in zero_point_kinds
        }
        if bool(
            getattr(
                getattr(profile, "fault_sweep", None),
                "require_planned_points_per_kind",
                False,
            )
        ):
            summary["zero_point_fault_kind_error"] = (
                "requested fault kind(s) yielded zero planned points: {}".format(
                    ", ".join(zero_point_kinds)
                )
            )
            summary["campaign_complete"] = False
            summary["campaign_integrity"]["complete"] = False
            summary["campaign_integrity"]["zero_point_fault_kinds"] = zero_point_kinds

    if profile is not None and bool(
        getattr(
            getattr(profile, "fault_sweep", None),
            "require_evaluated_points_per_kind",
            False,
        )
    ):
        requested_eval_kinds = requested_point_kinds_for_profile(profile)["kinds"]
        zero_evaluated_kinds = [
            kind
            for kind in requested_eval_kinds
            if int(
                (summary["point_counts"]["kinds"].get(kind) or {}).get("evaluated", 0)
                or 0
            )
            == 0
        ]
        if zero_evaluated_kinds:
            summary["zero_evaluated_fault_kinds"] = zero_evaluated_kinds
            summary["zero_evaluated_fault_kind_error"] = (
                "requested fault kind(s) had zero evaluated points: {}".format(
                    ", ".join(zero_evaluated_kinds)
                )
            )
            summary["campaign_complete"] = False
            summary["campaign_integrity"]["complete"] = False
            summary["campaign_integrity"]["zero_evaluated_fault_kinds"] = (
                zero_evaluated_kinds
            )

    configured_modes = list(summary["point_counts"].get("configured_modes") or [])
    if configured_modes and profile is not None:
        requested_kinds = requested_point_kinds_for_profile(profile)["kinds"]
        coverage_failures = []
        if bool(
            getattr(
                getattr(profile, "fault_sweep", None),
                "require_judged_points_per_mode",
                False,
            )
        ):
            for mode in configured_modes:
                for kind in requested_kinds:
                    kind_row = summary["point_counts"]["kinds"].get(kind) or {}
                    mode_row = (kind_row.get("modes") or {}).get(mode) or {}
                    if int(mode_row.get("judged", 0) or 0) == 0:
                        coverage_failures.append(
                            {
                                "mode": mode,
                                "kind": kind,
                                "label": kind_row.get("label", kind),
                            }
                        )
        if coverage_failures:
            detail = ", ".join(
                "{} / {}".format(item["mode"], item["label"])
                for item in coverage_failures
            )
            summary["per_mode_coverage_failures"] = coverage_failures
            summary["per_mode_coverage_error"] = (
                "torn-word mode(s) have no judged point for a requested kind: "
                + detail
            )
            summary["campaign_complete"] = False
            summary["campaign_integrity"]["complete"] = False

    if configured_modes:
        findings_policy = getattr(expect, "findings_per_mode", False)
        finding_modes = (
            configured_modes
            if findings_policy is True
            else list(findings_policy or [])
        )
        finding_failures = []
        for mode in finding_modes:
            findings = sum(
                int(
                    ((row.get("modes") or {}).get(mode) or {}).get(
                        "findings", 0
                    )
                    or 0
                )
                for row in summary["point_counts"]["kinds"].values()
            )
            if findings == 0:
                finding_failures.append(mode)
        if finding_failures:
            summary["per_mode_finding_failures"] = finding_failures
            summary["per_mode_findings_error"] = (
                "expected judged findings for torn-word mode(s): {}".format(
                    ", ".join(finding_failures)
                )
            )

    expected_points = getattr(expect, "points", {})
    if expected_points:
        expected_summary = summarize_expected_points(
            results,
            expected_points,
            not_requested=not_requested_expected_points,
            require_not_requested=require_expected_points,
        )
        summary["expected_points"] = expected_summary
        if expected_summary["failures"]:
            summary["expected_points_error"] = "; ".join(
                expected_summary["failures"]
            )

    resolved_cov_scope = recovery_coverage_scope
    if resolved_cov_scope is None and profile is not None:
        cov_cfg = getattr(
            getattr(profile, "fault_sweep", None), "recovery_coverage", None
        )
        if cov_cfg is not None and bool(getattr(cov_cfg, "enabled", False)):
            if isinstance(getattr(cov_cfg, "scope", None), dict):
                resolved_cov_scope = cov_cfg.scope
            else:
                scope_builder = getattr(
                    profile, "_recovery_coverage_runtime_dict", None
                )
                if callable(scope_builder):
                    resolved_cov_scope = scope_builder(
                        repo_root or Path(__file__).resolve().parents[1]
                    )
    if isinstance(resolved_cov_scope, dict) and resolved_cov_scope.get("enabled"):
        cov_report = summarize_recovery_coverage(
            results,
            resolved_cov_scope,
            state_search_summary=recovery_state_search_summary,
        )
        if cov_report is not None:
            summary["recovery_coverage"] = cov_report

    command_failures = []
    for row in results:
        for failure in row.get('runner_command_failures', []):
            if failure not in command_failures:
                command_failures.append(failure)
    if command_failures:
        summary['runner_command_failures'] = command_failures
        summary['campaign_complete'] = False
        summary['campaign_integrity']['complete'] = False
    return summary


def _aggregate_read_fault_summaries(
    results: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Combine per-batch read-fault sidecars into a single counter set.

    The per-batch counting, partition invariants, and warning text all live
    in read_fault_translation (the same module the harness writes the
    sidecars with), so this only merges the sidecars and asks that module for
    the verdict warning rather than re-deriving either.
    """
    requested = False
    seen_any = False
    merged = ReadFaultStats()
    for r in results:
        payload = r.get("read_fault_summary") if isinstance(r, dict) else None
        if not payload:
            continue
        seen_any = True
        if payload.get("requested"):
            requested = True
        merged.merge(ReadFaultStats.from_dict(payload.get("stats") or {}))
    if not seen_any:
        return None

    aggregate: Dict[str, Any] = dict(merged.as_dict())
    skip_reasons = aggregate.pop("skip_reasons", {})
    aggregate["requested"] = requested
    if skip_reasons:
        aggregate["skip_reasons"] = skip_reasons
    aggregate["coverage_validated"] = merged.coverage_validated()
    # Warning precedence matches the original inline order: not-planned and
    # not-armed first, then armed-but-CPU-bypassed-the-hook, then the generic
    # "armed but none fired". cpu_path_capability_warning only returns non-None
    # when armed > 0 with nothing validated (so nothing fired), which is
    # exactly the case where read_fault_warning would otherwise say "none
    # fired"; the CPU-bypass diagnosis is the more actionable one, so it wins.
    warning = cpu_path_capability_warning(merged) or read_fault_warning(merged, requested)
    if warning is not None:
        aggregate["warning"] = warning
    return aggregate


def _verdict_cause(cause_id: str, reason: Any, **details: Any) -> Dict[str, Any]:
    """Return one ``summary.verdict_causes`` entry.

    ``id`` is the stable identifier of the independent source
    (``report_enums.VERDICT_CAUSES``); ``reason`` is the text that source
    contributes to the verdict.  Extra details are kept when they are set.
    """
    cause: Dict[str, Any] = {"id": cause_id, "reason": str(reason)}
    for key, value in details.items():
        if value is not None:
            cause[key] = value
    return cause


class _VerdictState:
    """A verdict under assembly: status, rendered text, and its causes.

    ``missing_findings_only`` marks a FAIL whose text reports nothing but the
    absence of expected findings.  An incomplete auxiliary check replaces
    that verdict, like a PASS or an INCONCLUSIVE one, with its own reason;
    every other FAIL keeps its text and gains a note.  The decision is taken
    from this flag and ``status``, never from the rendered text.
    """

    __slots__ = ("status", "text", "warnings", "causes", "missing_findings_only")

    def __init__(
        self,
        status: str,
        body: str = "",
        *,
        annotation: str = "",
        warnings: str = "",
        cause: Optional[Dict[str, Any]] = None,
        missing_findings_only: bool = False,
    ) -> None:
        self.status = status
        self.warnings = warnings
        self.text = self._head(status, body) + annotation + warnings
        self.causes: List[Dict[str, Any]] = [cause] if cause else []
        self.missing_findings_only = bool(missing_findings_only)

    @staticmethod
    def _head(status: str, body: str) -> str:
        return "{} \u2014 {}".format(status, body) if body else status

    def keeps_failing(self) -> bool:
        """Whether this is a FAIL that an incomplete check must not displace."""
        return self.status == "FAIL" and not self.missing_findings_only

    def replace(self, status: str, body: str, cause: Optional[Dict[str, Any]] = None) -> None:
        """Substitute a new head; the sweep warnings stay in the text."""
        self.status = status
        self.text = self._head(status, body) + self.warnings
        self.missing_findings_only = False
        if cause:
            self.causes.append(cause)

    def fail(self, reason: str, cause: Dict[str, Any]) -> None:
        """Add a failing source: a note on a kept FAIL, else the new verdict."""
        if self.keeps_failing():
            self.text = "{}; {}".format(self.text.strip(), reason)
            self.causes.append(cause)
        else:
            self.replace("FAIL", reason, cause)

    def inconclusive(
        self,
        reason: str,
        cause: Dict[str, Any],
        fail_note: Optional[str] = None,
    ) -> None:
        """Add an incomplete check: a note on a kept FAIL, else INCONCLUSIVE."""
        if self.keeps_failing():
            self.text = "{}; {}".format(
                self.text.strip(), (fail_note or reason).strip()
            )
            self.causes.append(cause)
        else:
            self.replace("INCONCLUSIVE", reason, cause)


def _required_object(parent: Mapping[str, Any], key: str, path: str) -> Mapping[str, Any]:
    value = parent.get(key)
    if not isinstance(value, dict):
        raise ValueError("{}.{} must be an object".format(path, key))
    return value


def _required_int(
    parent: Mapping[str, Any], key: str, path: str, *, minimum: int = 0
) -> int:
    value = parent.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ValueError(
            "{}.{} must be an integer >= {}".format(path, key, minimum)
        )
    return value


def _require_zero(parent: Mapping[str, Any], key: str, path: str) -> None:
    value = _required_int(parent, key, path)
    if value != 0:
        raise ValueError("{}.{} must be zero, got {}".format(path, key, value))


def require_clean_bounded_state_search_evidence(runtime: Any) -> None:
    """Raise ``ValueError`` unless a sweep is incomplete only by its new-state bound.

    *runtime* is a report's ``summary.runtime_sweep``.  The state search must
    have stopped at ``max_new_states`` and nowhere else, every requested point
    must have been injected and judged, every skipped point must be one the
    bound excluded, the live cross-checks that ran must have passed, and the
    clean control must have booted with its expectations met.  The audit
    records a bounded search on a shard's chain-corpus delta only for such a
    sweep, and ``action_helpers.require_bounded_state_search_report`` applies
    the same conditions before its own.
    """
    if not isinstance(runtime, dict):
        raise ValueError("summary.runtime_sweep must be an object")
    if runtime.get("campaign_complete") is not False:
        raise ValueError("runtime_sweep.campaign_complete must be false")
    total_fault_points = _required_int(
        runtime, "total_fault_points", "runtime_sweep", minimum=1
    )

    integrity = _required_object(runtime, "campaign_integrity", "runtime_sweep")
    if integrity.get("complete") is not False:
        raise ValueError("campaign_integrity.complete must be false")
    if integrity.get("planner_count_supplied") is not True:
        raise ValueError("campaign_integrity.planner_count_supplied must be true")
    if integrity.get("intentional_control_only") is not False:
        raise ValueError("campaign_integrity.intentional_control_only must be false")
    requested = _required_int(integrity, "requested", "campaign_integrity", minimum=1)
    returned = _required_int(integrity, "returned", "campaign_integrity", minimum=1)
    injected = _required_int(integrity, "injected", "campaign_integrity", minimum=1)
    if requested != returned or returned != injected or injected != total_fault_points:
        raise ValueError("campaign integrity counts must equal total_fault_points")
    for field in ("control_points", "expected_control_points"):
        if _required_int(integrity, field, "campaign_integrity") != 1:
            raise ValueError("campaign_integrity.{} must equal one".format(field))
    for flat, nested, required in RUNTIME_INTEGRITY_COUNTERS:
        if nested and (required or nested in integrity):
            _require_zero(integrity, nested, "campaign_integrity")
        if flat and (required or flat in runtime):
            _require_zero(runtime, flat, "runtime_sweep")
    _require_zero(integrity, "intentionally_skipped", "campaign_integrity")
    for field in ("intentionally_skipped_fault_points", "discarded_no_fault_fired"):
        _require_zero(runtime, field, "runtime_sweep")

    search = _required_object(runtime, "recovery_state_search", "runtime_sweep")
    if search.get("complete") is not False:
        raise ValueError("recovery_state_search.complete must be false")
    if search.get("stopped_reason") != "max_new_states":
        raise ValueError("recovery_state_search must stop at max_new_states")
    _required_int(
        search, "states_excluded_by_max_new_states", "recovery_state_search", minimum=1
    )
    for field in (
        "states_excluded_by_wall_time", "states_excluded_by_coverage_plateau",
        "unexpanded_states_at_wall_time", "unexpanded_states_at_coverage_plateau",
        "first_cuts_out_of_range", "first_cut_programs_out_of_range",
        "first_cut_erases_out_of_range",
    ):
        _require_zero(search, field, "recovery_state_search")
    if "cross_checks_skipped_by_budget" in search:
        _require_zero(search, "cross_checks_skipped_by_budget", "recovery_state_search")
    cross_checks = _required_int(search, "cross_checks_run", "recovery_state_search")
    if _required_int(search, "cross_checks_passed", "recovery_state_search") != cross_checks:
        raise ValueError("all recovery state-search cross-checks must pass")

    point_counts = _required_object(runtime, "point_counts", "runtime_sweep")
    kinds = _required_object(point_counts, "kinds", "point_counts")
    bounded_skipped = 0
    for name, raw_counts in kinds.items():
        if not isinstance(name, str) or not isinstance(raw_counts, dict):
            raise ValueError("point_counts.kinds entries must be objects")
        path = "point_counts.kinds." + name
        for field in ("infrastructure_error", "timeout", "missing"):
            _require_zero(raw_counts, field, path)
        skipped = _required_int(raw_counts, "skipped", path)
        reasons = _required_object(raw_counts, "skip_reasons", path)
        if skipped:
            if set(reasons) != {"max_new_states"}:
                raise ValueError("{} must skip only max_new_states".format(path))
            if _required_int(reasons, "max_new_states", path + ".skip_reasons") != skipped:
                raise ValueError("{} max_new_states count must match skipped".format(path))
        elif reasons:
            raise ValueError("{} has skip reasons without skipped points".format(path))
        bounded_skipped += skipped
    totals = _required_object(point_counts, "totals", "point_counts")
    if _required_int(totals, "skipped", "point_counts.totals") != bounded_skipped:
        raise ValueError("point_counts skipped totals do not match")
    for field in ("infrastructure_error", "timeout", "missing"):
        _require_zero(totals, field, "point_counts.totals")
    control = _required_object(kinds, "control", "point_counts.kinds")
    for field in ("requested", "run", "evaluated"):
        if _required_int(control, field, "point_counts.kinds.control") != 1:
            raise ValueError("clean control {} must equal one".format(field))
    for field in ("issues", "infrastructure_error", "timeout", "missing", "skipped"):
        _require_zero(control, field, "point_counts.kinds.control")

    control_result = _required_object(runtime, "control", "runtime_sweep")
    for field in ("boot_outcome", "effective_outcome"):
        if control_result.get(field) != "success":
            raise ValueError("runtime_sweep.control.{} must be success".format(field))
    _require_zero(control_result, "issue_count", "runtime_sweep.control")
    control_signals = _required_object(control_result, "signals", "runtime_sweep.control")
    if control_signals.get("expectations_met") is not True:
        raise ValueError("runtime_sweep.control.signals.expectations_met must be true")


def _coverage_gate_reason(sweep_summary: Dict[str, Any]) -> Optional[str]:
    """Return a clean-verdict coverage failure reason, if any."""
    coverage = sweep_summary.get("calibration_coverage")
    if not isinstance(coverage, dict):
        return None
    status = str(coverage.get("status") or "").strip()
    if status not in {
        "unavailable",
        "metadata_only",
        "outside_slots_only",
        "no_nvm_activity",
    }:
        return None
    configured = sweep_summary.get("configured_fault_types")
    # Current reports carry selector metadata.  Preserve the historical
    # fail-closed behavior for imported reports that do not, while allowing
    # explicitly non-NVM selectors (such as instruction_skip or read_bit_flip)
    # to treat NVM trace coverage as an optional diagnostic.
    coverage_required = configured is None
    if isinstance(configured, list):
        coverage_required = bool(
            {
                _fault_type_label(value).strip().lower()
                for value in configured
                if isinstance(value, str) and value.strip()
            }
            & TRACE_COVERAGE_FAULT_TYPES
        )
    elif configured is not None:
        coverage_required = True
    if not coverage_required:
        return None
    reason = str(coverage.get("reason") or "").strip()
    if reason:
        return reason
    if status == "unavailable":
        return "Calibration trace coverage is unavailable."
    if status == "metadata_only":
        return "Calibration touched slot trailers/metadata but never moved slot data."
    if status == "outside_slots_only":
        return "Calibration touched flash but never touched declared slots."
    return "Calibration produced no NVM writes or erases."


STATE_SEARCH_STOPPED_REASON_OPTIONS = {
    "max_new_states": "fault_sweep.phase2_fault.state_search.max_new_states",
    "max_wall_time_s": "fault_sweep.phase2_fault.state_search.max_wall_time_s",
    "coverage_plateau": "fault_sweep.phase2_fault.state_search.max_boots_without_new_coverage",
}


def _campaign_integrity_gate(
    sweep_summary: Dict[str, Any],
    *,
    allow_control_only: bool = False,
) -> Optional[Dict[str, Any]]:
    """Return the verdict cause for an incomplete runtime campaign, if any.

    Older imported summaries do not contain ``campaign_integrity`` and keep
    their historical verdict behavior.  Every summary produced by
    ``summarize_runtime_sweep`` includes the block, which lets current runs
    distinguish an explicitly requested control-only run from an empty plan.

    The cause carries the fail-closed ``reason`` printed in the verdict, the
    ``id`` of the independent source it belongs to, and a ``kind`` naming the
    condition within that source.
    """
    integrity = sweep_summary.get("campaign_integrity")
    if not isinstance(integrity, dict):
        return None

    zero_kind_error = sweep_summary.get("zero_point_fault_kind_error")
    if isinstance(zero_kind_error, str) and zero_kind_error.strip():
        return _verdict_cause(
            "fault_kind_coverage", zero_kind_error.strip(), kind="zero_planned_points"
        )
    zero_eval_error = sweep_summary.get("zero_evaluated_fault_kind_error")
    if isinstance(zero_eval_error, str) and zero_eval_error.strip():
        return _verdict_cause(
            "fault_kind_coverage", zero_eval_error.strip(), kind="zero_evaluated_points"
        )
    per_mode_error = sweep_summary.get("per_mode_coverage_error")
    if isinstance(per_mode_error, str) and per_mode_error.strip():
        return _verdict_cause(
            "fault_kind_coverage", per_mode_error.strip(), kind="per_mode_coverage"
        )

    requested = int(integrity.get("requested", 0) or 0)
    returned = int(integrity.get("returned", requested) or 0)
    missing_results = int(integrity.get("missing_results", 0) or 0)
    extra_results = int(integrity.get("extra_results", 0) or 0)
    injected = int(integrity.get("injected", 0) or 0)
    not_injected = int(integrity.get("not_injected", 0) or 0)
    timeouts = int(integrity.get("timeouts", 0) or 0)
    infra_errors = int(integrity.get("infrastructure_errors", 0) or 0)
    oom_kills = int(integrity.get("oom_kills", 0) or 0)
    oom_kill_workers = integrity.get("oom_kill_workers")
    skipped_results = int(integrity.get("skipped_results", 0) or 0)
    protocol_errors = int(integrity.get("protocol_errors", 0) or 0)
    control_points = int(integrity.get("control_points", 0) or 0)
    expected_control_points = int(
        integrity.get("expected_control_points", 1) or 0
    )
    control_timeouts = int(integrity.get("control_timeouts", 0) or 0)
    control_infra_errors = int(
        integrity.get("control_infrastructure_errors", 0) or 0
    )
    control_skipped = int(integrity.get("control_skipped", 0) or 0)
    malformed_results = int(integrity.get("malformed_results", 0) or 0)
    malformed_controls = int(integrity.get("malformed_controls", 0) or 0)
    faulted_controls = int(integrity.get("faulted_controls", 0) or 0)
    intentional_control_only = bool(integrity.get("intentional_control_only"))

    if malformed_controls:
        return _verdict_cause(
            "infrastructure",
            "control run returned malformed fault-injection telemetry",
            kind="control_malformed",
        )
    if faulted_controls:
        return _verdict_cause(
            "infrastructure",
            "control run reported that fault injection fired",
            kind="control_fault_fired",
        )
    if control_infra_errors:
        return _verdict_cause(
            "infrastructure",
            "control run failed with an infrastructure error",
            kind="control_infrastructure_error",
        )
    if control_timeouts:
        return _verdict_cause(
            "infrastructure", "control run timed out", kind="control_timeout"
        )
    if control_skipped:
        return _verdict_cause(
            "infrastructure", "control run was skipped", kind="control_skipped"
        )
    if control_points != expected_control_points:
        return _verdict_cause(
            "infrastructure",
            "campaign requires {} clean control point(s), observed {}".format(
                expected_control_points, control_points
            ),
            kind="control_points",
        )
    if missing_results or extra_results:
        return _verdict_cause(
            "infrastructure",
            (
                "campaign incomplete: planner/result cardinality mismatch "
                "(requested {}, returned {}; {} missing, {} extra)"
            ).format(requested, returned, missing_results, extra_results),
            kind="result_cardinality",
        )
    if protocol_errors:
        return _verdict_cause(
            "infrastructure",
            "campaign incomplete: {} runner protocol/cardinality error(s)".format(
                protocol_errors
            ),
            kind="protocol_errors",
        )
    if malformed_results:
        return _verdict_cause(
            "infrastructure",
            "campaign incomplete: {} malformed fault result(s)".format(
                malformed_results
            ),
            kind="malformed_results",
        )
    if oom_kills:
        worker_count = (
            int(oom_kill_workers)
            if isinstance(oom_kill_workers, int) and oom_kill_workers > 0
            else (
                int((sweep_summary.get("recovery_state_search") or {}).get("workers"))
                if isinstance((sweep_summary.get("recovery_state_search") or {}).get("workers"), int)
                else None
            )
        )
        worker_clause = (
            " while running with {} worker(s)".format(worker_count)
            if worker_count is not None and worker_count > 0
            else ""
        )
        return _verdict_cause(
            "infrastructure",
            "campaign incomplete: {} worker OOM kill(s){}".format(
                oom_kills, worker_clause
            ),
            kind="oom_kills",
        )
    rs_summary = sweep_summary.get("recovery_state_search")
    if (
        isinstance(rs_summary, dict)
        and str(rs_summary.get("stopped_reason") or "").strip()
        == "first_cut_selection_error"
    ):
        selection_error = str(rs_summary.get("error") or "").strip()
        return _verdict_cause(
            "infrastructure",
            selection_error or "first-cut key selection failed",
            kind="first_cut_selection_error",
        )
    if (
        infra_errors
        and isinstance(rs_summary, dict)
        and rs_summary.get("stopped_reason") == "worker_cross_check_timeout"
    ):
        return _verdict_cause(
            "infrastructure",
            "campaign incomplete: state-search worker did not answer a cross-check",
            kind="worker_cross_check_timeout",
        )
    if infra_errors:
        return _verdict_cause(
            "infrastructure",
            "campaign incomplete: {} infrastructure error(s)".format(infra_errors),
            kind="infrastructure_errors",
        )
    cross_check_error = sweep_summary.get("trace_replay_cross_check_error")
    if isinstance(cross_check_error, str) and cross_check_error.strip():
        return _verdict_cause("trace_replay_cross_check", cross_check_error.strip())
    if timeouts:
        return _verdict_cause(
            "infrastructure",
            "campaign incomplete: {} fault point(s) timed out".format(timeouts),
            kind="timeouts",
        )
    if skipped_results:
        return _verdict_cause(
            "coverage_incomplete",
            "campaign incomplete: {} fault point(s) were skipped".format(
                skipped_results
            ),
            kind="skipped_points",
        )
    if requested == 0:
        if control_points and (intentional_control_only or allow_control_only):
            return None
        return _verdict_cause(
            "no_points_executed",
            "campaign executed no fault points",
            kind="none_requested",
        )
    if injected == 0:
        return _verdict_cause(
            "no_points_executed",
            "campaign injected none of {} requested fault point(s)".format(requested),
            kind="none_injected",
        )
    if not_injected:
        return _verdict_cause(
            "coverage_incomplete",
            "campaign incomplete: {} of {} requested fault(s) did not fire".format(
                not_injected, requested
            ),
            kind="not_injected",
        )
    if not bool(integrity.get("complete", False)):
        rs_summary = sweep_summary.get("recovery_state_search")
        stopped_reason = (
            str(rs_summary.get("stopped_reason") or "").strip()
            if isinstance(rs_summary, dict)
            else ""
        )
        if stopped_reason and stopped_reason != "complete":
            raise_opt = STATE_SEARCH_STOPPED_REASON_OPTIONS.get(stopped_reason)
            if raise_opt:
                return _verdict_cause(
                    "coverage_incomplete",
                    "campaign result coverage is incomplete "
                    "(stopped_reason={}; raise {})".format(stopped_reason, raise_opt),
                    kind="stopped",
                    stopped_reason=stopped_reason,
                )
            return _verdict_cause(
                "coverage_incomplete",
                "campaign result coverage is incomplete (stopped_reason={})".format(
                    stopped_reason
                ),
                kind="stopped",
                stopped_reason=stopped_reason,
            )
        return _verdict_cause(
            "coverage_incomplete",
            "campaign result coverage is incomplete",
            kind="stopped",
        )
    return None


def _campaign_integrity_gate_reason(
    sweep_summary: Dict[str, Any],
    *,
    allow_control_only: bool = False,
) -> Optional[str]:
    """Return a fail-closed reason for an incomplete runtime campaign."""
    cause = _campaign_integrity_gate(
        sweep_summary, allow_control_only=allow_control_only
    )
    return cause["reason"] if cause is not None else None


def _partial_staging_integrity_gate(
    partial_staging_summary: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Return the verdict cause when partial staging lacks conclusive results.

    The campaign needs a complete-image control and conclusive staging
    results.
    """
    if partial_staging_summary is None:
        return None
    total = int(partial_staging_summary.get("total_points", 0) or 0)
    missing_results = int(
        partial_staging_summary.get("missing_result_points", 0) or 0
    )
    extra_results = int(
        partial_staging_summary.get("extra_result_points", 0) or 0
    )
    partial_points_raw = partial_staging_summary.get("partial_image_points")
    complete_points_raw = partial_staging_summary.get("complete_image_points")
    infra_errors = int(
        partial_staging_summary.get("infrastructure_error", 0) or 0
    )
    timeouts = int(partial_staging_summary.get("timeout", 0) or 0)
    control_ok = int(partial_staging_summary.get("complete_image_ok", 0) or 0)
    control_failed = int(
        partial_staging_summary.get("complete_image_failed", 0) or 0
    )

    def _cause(cause_id: str, reason: str, kind: str) -> Dict[str, Any]:
        return _verdict_cause(cause_id, reason, kind=kind, campaign="partial_staging")

    if total == 0:
        return _cause(
            "no_points_executed",
            "partial-staging campaign executed no points",
            "none_requested",
        )
    if missing_results or extra_results:
        return _cause(
            "infrastructure",
            (
                "partial-staging campaign incomplete: {} missing and {} extra result(s)"
            ).format(missing_results, extra_results),
            "result_cardinality",
        )
    if partial_points_raw is not None and int(partial_points_raw or 0) < 1:
        return _cause(
            "no_points_executed",
            "partial-staging campaign executed no partial-image points",
            "none_requested",
        )
    if infra_errors:
        return _cause(
            "infrastructure",
            "partial-staging campaign incomplete: {} infrastructure error(s)".format(
                infra_errors
            ),
            "infrastructure_errors",
        )
    if timeouts:
        return _cause(
            "infrastructure",
            "partial-staging campaign incomplete: {} timeout(s)".format(timeouts),
            "timeouts",
        )
    if control_failed or control_ok < 1:
        return _cause(
            "control_checks",
            "partial-staging complete-image control did not succeed",
            "complete_image_control",
        )
    if complete_points_raw is not None and int(complete_points_raw or 0) != 1:
        return _cause(
            "infrastructure",
            "partial-staging campaign requires exactly one complete-image control",
            "control_points",
        )
    return None


def git_metadata(repo_root: Path) -> Dict[str, str]:
    def run_git(*args: str) -> str:
        proc = subprocess.run(
            ["git"] + list(args), cwd=str(repo_root),
            capture_output=True, text=True, check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else ""

    commit = run_git("rev-parse", "HEAD")
    short_commit = run_git("rev-parse", "--short", "HEAD")
    if not commit:
        commit = "unavailable"
    if not short_commit:
        short_commit = commit

    return {
        "commit": commit,
        "short_commit": short_commit,
        "dirty": "true" if run_git("status", "--porcelain") else "false",
    }


def normalize_expect_fault_type(name: Any) -> str:
    """Normalize a fault type name for ``expect.ignored_issue_fault_types``.

    A result row carries the wire code of its fault, which for some types has
    an address or parameter suffix (``i:0x8000`` for an instruction skip).
    Such a code is matched by the label of its base type.
    """
    value = _fault_type_label(name).strip().lower()
    if ":" in value:
        base = value.split(":", 1)[0]
        base_label = _fault_type_label(base).strip().lower()
        if base_label != base:
            value = base_label
    aliases = {
        "phase2_fault": "phase2",
        "phase2": "phase2",
        "power_loss": "power_loss",
    }
    return aliases.get(value, value)


def _ignored_fault_type_set(ignored_fault_types: Any) -> set:
    return {
        normalize_expect_fault_type(ft)
        for ft in (ignored_fault_types or ())
        if str(ft or "").strip()
    }


def _expect_ignored_fault_types(
    sweep_summary: Dict[str, Any], profile_expect: Any
) -> Any:
    raw_ignored = (
        profile_expect.get("ignored_issue_fault_types")
        if isinstance(profile_expect, dict)
        else getattr(profile_expect, "ignored_issue_fault_types", None)
    )
    if not raw_ignored:
        raw_ignored = sweep_summary.get("ignored_issue_fault_types")
    return raw_ignored or ()


def non_ignored_issue_counts(
    sweep_summary: Dict[str, Any],
    ignored_fault_types: Any,
) -> Dict[str, Any]:
    """Return the sweep issue counts left after ``ignored_issue_fault_types``.

    Every figure is taken over the same points: the issue points whose fault
    type is not ignored.  ``issue_reasons`` and ``issue_breakdown`` are
    ``None`` when points are ignored and the summary does not carry the
    per-fault-type maps needed to split them; ``bricks`` likewise.
    """
    total_issues = int(
        sweep_summary.get("issue_points", sweep_summary.get("bricks", 0)) or 0
    )
    raw_reasons = sweep_summary.get("issue_reasons")
    raw_breakdown = sweep_summary.get("issue_breakdown")
    security_bypass_points = int(sweep_summary.get("security_bypass_points", 0) or 0)
    dos_crash_points = int(sweep_summary.get("dos_crash_points", 0) or 0)
    dos_recovery_points = int(sweep_summary.get("dos_recovery_points", 0) or 0)
    dos_persistent_points = int(sweep_summary.get("dos_persistent_points", 0) or 0)
    counts: Dict[str, Any] = {
        "ignored_issue_points": 0,
        "ignored_by_type": {},
        "issue_points": total_issues,
        "bricks": int(sweep_summary.get("bricks", 0) or 0),
        "issue_reasons": dict(raw_reasons) if isinstance(raw_reasons, dict) else {},
        "issue_breakdown": (
            dict(raw_breakdown) if isinstance(raw_breakdown, dict) else None
        ),
        "security_bypass_points": security_bypass_points,
        "dos_crash_points": dos_crash_points,
        "dos_recovery_points": dos_recovery_points,
        "dos_persistent_points": dos_persistent_points,
        "instruction_skip_points": int(
            sweep_summary.get(
                "instruction_skip_points",
                security_bypass_points + dos_crash_points + dos_recovery_points,
            )
            or 0
        ),
    }
    ignored_set = _ignored_fault_type_set(ignored_fault_types)
    if not ignored_set:
        return counts

    ft_issues = sweep_summary.get("fault_type_issue_points")
    if not isinstance(ft_issues, dict):
        # A summary without per-type issue counts records only what it
        # excluded.
        stored_by_type = sweep_summary.get("ignored_issue_points_by_type")
        if isinstance(stored_by_type, dict):
            by_type = {
                normalize_expect_fault_type(ft): int(cnt or 0)
                for ft, cnt in stored_by_type.items()
                if int(cnt or 0) > 0
            }
            ignored_points = sum(by_type.values())
        else:
            by_type = {}
            ignored_points = int(sweep_summary.get("ignored_issue_points", 0) or 0)
        ignored_labels: List[str] = []
    else:
        by_type = {}
        ignored_labels = []
        for ft, count in ft_issues.items():
            norm = normalize_expect_fault_type(ft)
            cnt = int(count or 0)
            if norm in ignored_set:
                ignored_labels.append(ft)
                if cnt > 0:
                    by_type[norm] = by_type.get(norm, 0) + cnt
        ignored_points = sum(by_type.values())
    counts["ignored_issue_points"] = ignored_points
    counts["ignored_by_type"] = by_type
    counts["issue_points"] = max(0, total_issues - ignored_points)
    if "instruction_skip" in ignored_set:
        # Bypass and denial-of-service severities are assigned to
        # instruction-skip points only.
        for key in (
            "security_bypass_points",
            "dos_crash_points",
            "dos_recovery_points",
            "dos_persistent_points",
            "instruction_skip_points",
        ):
            counts[key] = 0
    if ignored_points <= 0:
        return counts

    def _without_ignored(totals: Any, per_type: Any) -> Optional[Dict[str, int]]:
        if not isinstance(totals, dict) or not isinstance(per_type, dict):
            return None
        remaining = {str(key): int(value or 0) for key, value in totals.items()}
        for label in ignored_labels:
            for key, value in (per_type.get(label) or {}).items():
                remaining[str(key)] = max(
                    0, remaining.get(str(key), 0) - int(value or 0)
                )
        return remaining

    counts["issue_reasons"] = _without_ignored(
        raw_reasons, sweep_summary.get("fault_type_issue_reasons")
    )
    counts["issue_breakdown"] = _without_ignored(
        raw_breakdown, sweep_summary.get("fault_type_issue_breakdown")
    )
    ft_bricks = sweep_summary.get("fault_type_bricks")
    if isinstance(ft_bricks, dict):
        counts["bricks"] = max(
            0,
            counts["bricks"]
            - sum(int(ft_bricks.get(label, 0) or 0) for label in ignored_labels),
        )
    else:
        counts["bricks"] = None
    return counts


def required_issue_reasons_missing(
    required_issue_reasons: Any,
    issue_reasons: Optional[Dict[str, int]],
) -> List[str]:
    """Return sorted required ``issue_reasons`` keys absent from *issue_reasons*.

    *issue_reasons* is the count over non-ignored issue points (see
    :func:`non_ignored_issue_counts`).  ``None`` means the reasons of the
    non-ignored points are unknown, so no required reason is established.
    """
    required = {
        str(reason).strip()
        for reason in (required_issue_reasons or ())
        if str(reason or "").strip()
    }
    if not required:
        return []
    if not isinstance(issue_reasons, dict):
        return sorted(required)
    return sorted(
        reason for reason in required if int(issue_reasons.get(reason, 0) or 0) <= 0
    )


def control_exhibits_finding(
    control_summary: Dict[str, Any],
    expected_control_outcome: str,
) -> bool:
    """Return True when the control summary carries concrete finding evidence.

    Matching a non-``success`` expected control outcome (such as
    ``wrong_image``, ``hard_fault``, or ``previous_image``) is itself a control
    finding.  When ``expected_control_outcome`` is ``"success"``, require
    explicit control finding evidence (non-zero ``issue_count``, failed checks,
    finding codes, or passing ``semantic_assertions.control`` assertions) so a
    completely clean control cannot satisfy ``allow_control_only_issues: true``.
    """
    if str(expected_control_outcome or "success").strip().lower() != "success":
        return True
    if not isinstance(control_summary, dict):
        return False
    if int(control_summary.get("issue_count", 0) or 0) > 0:
        return True
    if (
        control_summary.get("effective_failed_checks")
        or control_summary.get("failed_checks_detail")
        or control_summary.get("semantic_assertion_failures")
        or control_summary.get("invariant_violations")
        or control_summary.get("finding_codes")
    ):
        return True
    return control_summary.get("control_semantic_assertions_passed") is True


def _snapshot_start_mismatch_reason(sweep_summary: Dict[str, Any]) -> Optional[str]:
    """Return an INCONCLUSIVE reason when sampled snapshot verification disagreed."""
    search = sweep_summary.get("recovery_state_search")
    if not isinstance(search, dict):
        return None
    snapshot_report = search.get("snapshot_start")
    if not isinstance(snapshot_report, dict):
        return None
    snap_failed = int(snapshot_report.get("verifications_failed", 0) or 0)
    if snap_failed > 0:
        return (
            "snapshot_start verification mismatch "
            "(snapshot_start.verifications_failed={}): earlier snapshot-started "
            "boots are unverified"
        ).format(snap_failed)
    fu_failed = int(snapshot_report.get("followup_verifications_failed", 0) or 0)
    if fu_failed > 0:
        return (
            "snapshot_start follow-up verification mismatch "
            "(snapshot_start.followup_verifications_failed={}): earlier "
            "follow-up snapshot-started boots are unverified"
        ).format(fu_failed)
    return None


def _base_verdict(
    sweep_summary: Dict[str, Any],
    profile_expect: Any,
    multi_fault_summary: Optional[Dict[str, Any]] = None,
    partial_staging_summary: Optional[Dict[str, Any]] = None,
    *,
    auxiliary_findings: int = 0,
    _past_new_state_bound: bool = False,
) -> "_VerdictState":
    """Derive the verdict of the sweep campaigns, with the cause that decided it.

    *auxiliary_findings* is the number of findings from auxiliary campaigns
    (state fuzzing, fuzz-crash regressions).  It only answers the expectation
    that issues are found; see :func:`assemble_audit_verdict`.

    A state search that stopped at its configured ``max_new_states`` bound
    decides the verdict, and only exploration is truncated by it.  The cause
    the gathered evidence raises on its own is therefore listed after the
    bound; *_past_new_state_bound* is the internal pass that finds it.
    """
    control_summary = sweep_summary.get("control") or {}
    expected_control_outcome = str(
        getattr(profile_expect, "control_outcome", "success") or "success"
    )
    control_outcome = str(
        control_summary.get("effective_outcome")
        or control_summary.get("final_boot_outcome")
        or control_summary.get("boot_outcome")
        or ""
    )
    allow_control_only_issues = bool(
        getattr(profile_expect, "allow_control_only_issues", False)
    )
    control_only_issue = (
        allow_control_only_issues
        and control_outcome == expected_control_outcome
        and control_exhibits_finding(control_summary, expected_control_outcome)
    )
    sweep_issues = int(
        sweep_summary.get("issue_points", sweep_summary.get("bricks", 0)) or 0
    )
    mf_issues = (
        int(
            multi_fault_summary.get(
                "issue_points", multi_fault_summary.get("bricks", 0)
            )
            or 0
        )
        if multi_fault_summary is not None
        else 0
    )
    mf_bricks = (
        int(multi_fault_summary.get("bricks", 0) or 0)
        if multi_fault_summary is not None
        else 0
    )
    ps_issues = (
        int(partial_staging_summary.get("issue_count", 0) or 0)
        if partial_staging_summary is not None
        else 0
    )
    # Every count printed in the verdict is taken over the issue points whose
    # fault type is not in expect.ignored_issue_fault_types.
    counted = non_ignored_issue_counts(
        sweep_summary, _expect_ignored_fault_types(sweep_summary, profile_expect)
    )
    ignored_issue_points = int(counted["ignored_issue_points"])
    ignored_by_type = counted["ignored_by_type"]
    effective_sweep_issues = int(counted["issue_points"])
    counted_sweep_bricks = counted["bricks"]
    total_bricks = (
        counted_sweep_bricks + mf_bricks if counted_sweep_bricks is not None else None
    )
    effective_total_issues = effective_sweep_issues + mf_issues + ps_issues
    found_issues = effective_total_issues > 0
    # Findings from an auxiliary campaign satisfy the expectation that some
    # issue is found.  They satisfy nothing else: a required issue reason is
    # still looked up among the sweep's own non-ignored points.
    findings_present = found_issues or int(auxiliary_findings or 0) > 0
    missing_required_reasons = (
        required_issue_reasons_missing(
            getattr(profile_expect, "required_issue_reasons", None),
            counted["issue_reasons"],
        )
        if expectation_requires_findings(profile_expect) and findings_present
        else []
    )
    control_issue_count = int(
        control_summary.get("issue_count", 0)
    )
    security_bypass_points = int(counted["security_bypass_points"])
    dos_crash_points = int(counted["dos_crash_points"])
    dos_recovery_points = int(counted["dos_recovery_points"])
    dos_persistent_points = int(counted["dos_persistent_points"])
    instruction_skip_points = int(counted["instruction_skip_points"])

    resilient_rollbacks = int(sweep_summary.get("resilient_rollbacks", 0))
    invariant_observations = int(sweep_summary.get("invariant_issue_points", 0))
    coverage_gate_reason = _coverage_gate_reason(sweep_summary)
    campaign_integrity_cause = _campaign_integrity_gate(
        sweep_summary,
        allow_control_only=allow_control_only_issues,
    )
    stopped_at_new_state_bound = is_new_state_bound_cause(campaign_integrity_cause)
    if _past_new_state_bound and stopped_at_new_state_bound:
        campaign_integrity_cause = None
    multi_fault_integrity_cause = (
        _campaign_integrity_gate(multi_fault_summary)
        if multi_fault_summary is not None
        else None
    )
    partial_staging_integrity_cause = _partial_staging_integrity_gate(
        partial_staging_summary
    )
    snapshot_mismatch_reason = _snapshot_start_mismatch_reason(sweep_summary)
    campaign_integrity = sweep_summary.get("campaign_integrity") or {}
    intentional_control_only_campaign = bool(
        isinstance(campaign_integrity, dict)
        and campaign_integrity.get("intentional_control_only")
    )
    issue_breakdown = counted["issue_breakdown"] or {}
    previous_image_points = int(issue_breakdown.get("previous_image", 0) or 0)

    # Sweep warnings follow every verdict head, including one that a later
    # policy or auxiliary check substitutes for this one.
    warnings = ""
    timeouts = int(sweep_summary.get("timeout_points", 0))
    point_budget_timeouts = int(
        sweep_summary.get("point_budget_timeout_points", 0) or 0
    )
    instruction_timeouts = int(sweep_summary.get("instruction_limit_timeout_points", 0) or 0)
    storage_active_timeouts = int(
        sweep_summary.get("storage_active_instruction_limit_timeout_points", 0) or 0
    )
    if timeouts > 0:
        if instruction_timeouts > 0:
            detail = "{} reached the instruction limit".format(instruction_timeouts)
            if storage_active_timeouts > 0:
                detail += "; {} performed storage operations in the final execution slice".format(
                    storage_active_timeouts
                )
            limits = ["fault_sweep.max_step_limit"]
            if point_budget_timeouts > 0:
                limits.append("--point-budget-s")
            if timeouts > instruction_timeouts + point_budget_timeouts:
                limits.append("run_duration")
            warnings += " (WARNING: {} points timed out ({}); check {})".format(
                timeouts, detail, " or ".join(limits)
            )
        elif point_budget_timeouts > 0 and point_budget_timeouts >= timeouts:
            warnings += (
                " (WARNING: {} points exceeded point budget — consider "
                "increasing --point-budget-s)".format(timeouts)
            )
        elif point_budget_timeouts > 0:
            warnings += (
                " (WARNING: {} points timed out ({} exceeded point budget) — "
                "consider increasing --point-budget-s or run_duration)".format(
                    timeouts, point_budget_timeouts
                )
            )
        else:
            warnings += (
                " (WARNING: {} points timed out — consider increasing "
                "run_duration)".format(timeouts)
            )
    rf_warning = (sweep_summary.get("read_fault") or {}).get("warning")
    if rf_warning:
        warnings += " (WARNING: {})".format(rf_warning)
    dropped_ft = sweep_summary.get("dropped_fault_types") or []
    if dropped_ft:
        dropped_desc = ", ".join(
            "{} (missing {})".format(
                item.get("fault_type", "unknown"),
                item.get("missing_peripheral", "required peripheral"),
            )
            if isinstance(item, dict)
            else str(item)
            for item in dropped_ft
        )
        warnings += " (WARNING: dropped unsupported fault type(s): {})".format(
            dropped_desc
        )
    writes_cap = sweep_summary.get("writes_cap")
    if isinstance(writes_cap, dict):
        wc_cal = int(writes_cap.get("calibrated", 0) or 0)
        wc_cap = int(writes_cap.get("cap", 0) or 0)
        if wc_cal > wc_cap:
            warnings += " (WARNING: writes {}..{} not cut: max_writes_cap)".format(
                wc_cap, wc_cal - 1
            )

    def _finish(
        status: str,
        body: str = "",
        cause: Optional[Dict[str, Any]] = None,
        *,
        names_previous_image: bool = False,
        missing_findings_only: bool = False,
    ) -> "_VerdictState":
        annotation = ""
        if dos_persistent_points > 0:
            annotation += " ({} DoS points failed again on a fault-free boot)".format(
                dos_persistent_points
            )
        if previous_image_points:
            if not names_previous_image:
                annotation += " ({} previous_image points)".format(previous_image_points)
            annotation += " \u2014 previous_image: " + PREVIOUS_IMAGE_VERDICT_NOTE
        elif control_outcome == "previous_image":
            if names_previous_image:
                annotation += " (the previous image booted intact)"
            else:
                annotation += (
                    " (control outcome previous_image: the previous image booted intact)"
                )
        return _VerdictState(
            status,
            body,
            annotation=annotation,
            warnings=warnings,
            cause=cause,
            missing_findings_only=missing_findings_only,
        )

    command_failures = []
    for campaign in (sweep_summary, multi_fault_summary, partial_staging_summary):
        for failure in (campaign or {}).get('runner_command_failures', []):
            if failure not in command_failures:
                command_failures.append(failure)
    if command_failures:
        reason = 'runner command failed: ' + '; '.join(
            'points {} ({}): {}'.format(item['fault_points'], item['fault_types'], item['error'])
            for item in command_failures)
        return _finish('ERROR', reason, _verdict_cause(
            "runner_command_failure", reason, failures=command_failures))
    if sweep_summary.get("expected_points_error"):
        reason = str(sweep_summary["expected_points_error"])
        return _finish(
            "FAIL", reason, _verdict_cause("expected_points_mismatch", reason)
        )
    if campaign_integrity_cause:
        state = _finish(
            "FAIL", campaign_integrity_cause["reason"], campaign_integrity_cause
        )
        if stopped_at_new_state_bound:
            state.causes.extend(
                _base_verdict(
                    sweep_summary,
                    profile_expect,
                    multi_fault_summary=multi_fault_summary,
                    partial_staging_summary=partial_staging_summary,
                    auxiliary_findings=auxiliary_findings,
                    _past_new_state_bound=True,
                ).causes
            )
        return state
    if multi_fault_integrity_cause:
        return _finish(
            "FAIL",
            "multi-fault {}".format(multi_fault_integrity_cause["reason"]),
            dict(multi_fault_integrity_cause, campaign="multi_fault"),
        )
    if partial_staging_integrity_cause:
        return _finish(
            "FAIL",
            partial_staging_integrity_cause["reason"],
            partial_staging_integrity_cause,
        )
    if sweep_summary.get("per_mode_findings_error"):
        reason = str(sweep_summary["per_mode_findings_error"])
        return _finish("FAIL", reason, _verdict_cause("per_mode_expectations", reason))
    if snapshot_mismatch_reason:
        return _finish(
            "INCONCLUSIVE",
            snapshot_mismatch_reason,
            _verdict_cause("snapshot_verification", snapshot_mismatch_reason),
        )
    if (
        coverage_gate_reason
        and not found_issues
        and not intentional_control_only_campaign
    ):
        return _finish(
            "FAIL",
            coverage_gate_reason,
            _verdict_cause(
                "calibration_coverage",
                coverage_gate_reason,
                status=str(
                    (sweep_summary.get("calibration_coverage") or {}).get("status")
                    or ""
                ),
            ),
        )
    if control_only_issue and not found_issues:
        return _finish(
            "PASS",
            "control exhibits expected {}".format(control_outcome),
            names_previous_image=control_outcome == "previous_image",
        )
    if control_issue_count:
        hf_reason = str(control_summary.get("hard_fault_reason") or "").strip()
        if control_outcome == "hard_fault" and hf_reason:
            body = "control checks failed (hard_fault: {})".format(hf_reason)
        else:
            body = "control checks failed"
        return _finish(
            "FAIL",
            body,
            _verdict_cause("control_checks", body, issue_count=control_issue_count),
        )
    if expectation_requires_findings(profile_expect) and not findings_present:
        body = "expected to find issues but found none"
        return _finish(
            "FAIL",
            body,
            _verdict_cause("expected_findings_missing", body),
            missing_findings_only=True,
        )
    if missing_required_reasons:
        if len(missing_required_reasons) == 1:
            body = "required issue reason {} not found".format(
                missing_required_reasons[0]
            )
        else:
            body = "required issue reasons not found: {}".format(
                ", ".join(missing_required_reasons)
            )
        return _finish(
            "FAIL",
            body,
            _verdict_cause(
                "required_issue_reason_missing",
                body,
                reasons=list(missing_required_reasons),
            ),
        )
    if (
        not is_exploratory_expectation(profile_expect)
        and not profile_expect.should_find_issues
        and found_issues
    ):
        findings_cause = _verdict_cause(
            "sweep_findings",
            "found {} issue points".format(effective_total_issues),
            issue_points=effective_total_issues,
            **{
                key: value
                for key, value in (
                    ("multi_fault_issue_points", mf_issues),
                    ("partial_staging_issue_points", ps_issues),
                )
                if value
            }
        )
        non_instruction_issues = max(0, int(effective_total_issues) - int(security_bypass_points))
        if security_bypass_points > 0 and non_instruction_issues == 0:
            body = "found {} security bypass points".format(security_bypass_points)
            if dos_crash_points > 0:
                body += " ({} DoS crash points, expected for glitch model)".format(
                    dos_crash_points
                )
            if dos_recovery_points > 0:
                body += " ({} recovering DoS points)".format(dos_recovery_points)
            return _finish("FAIL", body, findings_cause)
        if security_bypass_points > 0:
            parts = []
            if non_instruction_issues > 0:
                parts.append("{} non-instruction issues".format(non_instruction_issues))
            parts.append("{} security bypasses".format(security_bypass_points))
            if dos_crash_points > 0:
                parts.append("{} DoS crashes".format(dos_crash_points))
            if dos_recovery_points > 0:
                parts.append("{} recovering DoS".format(dos_recovery_points))
            return _finish(
                "FAIL",
                "found {} issue points ({})".format(
                    effective_total_issues, ", ".join(parts)
                ),
                findings_cause,
            )
        raw_breakdown = counted["issue_breakdown"]
        if ignored_issue_points > 0 and not isinstance(raw_breakdown, dict):
            # The summary cannot say which categories the ignored points fell
            # in, so only the total is stated.
            parts_unsplit = []
            if mf_issues > 0:
                parts_unsplit.append("{} multi-fault".format(mf_issues))
            if ps_issues > 0:
                parts_unsplit.append("{} partial staging".format(ps_issues))
            body = "found {} issue points".format(effective_total_issues)
            if parts_unsplit:
                body += " ({})".format(", ".join(parts_unsplit))
            return _finish("FAIL", body, findings_cause)
        if isinstance(raw_breakdown, dict):
            boot_mismatches = int(raw_breakdown.get("boot_mismatch", 0) or 0)
            recovered_after_failure = int(
                raw_breakdown.get("recovered_after_failure", 0) or 0
            )
            semantic_count = int(raw_breakdown.get("semantic", 0) or 0)
            invariant_count = int(raw_breakdown.get("invariant", 0) or 0)
            metadata_delta_count = int(raw_breakdown.get("metadata_delta", 0) or 0)
            confirm_cycle_count = int(raw_breakdown.get("confirm_cycle", 0) or 0)
            terminal_error_count = int(
                raw_breakdown.get("terminal_error_escape", 0) or 0
            )
            other_count = int(raw_breakdown.get("other", 0) or 0)
        else:
            boot_mismatches = int(sweep_summary.get("bricks", 0) or 0)
            recovered_after_failure = int(
                sweep_summary.get("recovered_after_failure_points", 0) or 0
            )
            semantic_count = int(sweep_summary.get("semantic_issue_points", 0) or 0)
            invariant_count = int(invariant_observations)
            metadata_delta_count = int(
                sweep_summary.get("metadata_delta_issue_points", 0) or 0
            )
            confirm_cycle_count = 0
            terminal_error_count = 0
            accounted = (
                boot_mismatches
                + recovered_after_failure
                + semantic_count
                + invariant_count
                + metadata_delta_count
            )
            other_count = max(0, sweep_issues - accounted)
        parts_fmt = []
        if boot_mismatches or not previous_image_points:
            parts_fmt.append("{} boot mismatches".format(boot_mismatches))
        if previous_image_points:
            parts_fmt.append("{} previous_image".format(previous_image_points))
        if recovered_after_failure > 0:
            parts_fmt.append(
                "{} recovered after failure".format(recovered_after_failure)
            )
        parts_fmt.extend(
            [
                "{} semantic".format(semantic_count),
                "{} invariant".format(invariant_count),
            ]
        )
        if metadata_delta_count > 0:
            parts_fmt.append(
                "{} metadata_delta".format(metadata_delta_count)
            )
        if confirm_cycle_count > 0:
            parts_fmt.append(
                "{} confirm_cycle".format(confirm_cycle_count)
            )
        if terminal_error_count > 0:
            parts_fmt.append(
                "{} terminal_error_escape".format(terminal_error_count)
            )
        if mf_issues > 0:
            parts_fmt.append("{} multi-fault".format(mf_issues))
        if ps_issues > 0:
            parts_fmt.append("{} partial staging".format(ps_issues))
        if other_count > 0:
            parts_fmt.append("{} other".format(other_count))
        return _finish(
            "FAIL",
            "found {} issue points ({})".format(
                effective_total_issues, ", ".join(parts_fmt)
            ),
            findings_cause,
            names_previous_image=bool(previous_image_points),
        )
    if found_issues:
        if is_exploratory_expectation(profile_expect):
            if total_bricks is None:
                return _finish(
                    "PASS",
                    "exploratory: {} issue points".format(effective_total_issues),
                )
            return _finish(
                "PASS",
                "exploratory: {} issue points ({} bricks)".format(
                    effective_total_issues, total_bricks
                ),
            )
        if total_bricks:
            return _finish(
                "PASS",
                "found {} issue points ({} bricks, expected)".format(
                    effective_total_issues, total_bricks
                ),
            )
        return _finish(
            "PASS", "found {} issue points (expected)".format(effective_total_issues)
        )
    if ignored_issue_points > 0:
        if ignored_by_type:
            ignored_desc = ", ".join(
                "{} {}".format(cnt, ft)
                for ft, cnt in sorted(ignored_by_type.items())
            )
        else:
            ignored_desc = str(ignored_issue_points)
        return _finish(
            "PASS", "0 non-ignored issue points ({} ignored)".format(ignored_desc)
        )
    if resilient_rollbacks > 0:
        # All fault points recovered or rolled back correctly — no real issues.
        parts = ["0 bricks", "{} resilient rollbacks".format(resilient_rollbacks)]
        if invariant_observations > 0:
            parts.append("{} invariant observations".format(invariant_observations))
        return _finish("PASS", ", ".join(parts))
    if (
        instruction_skip_points > 0
        and security_bypass_points == 0
        and (dos_crash_points > 0 or dos_recovery_points > 0)
    ):
        body = (
            "0 security bypass points "
            "({} DoS crash points, expected for glitch model)".format(
                dos_crash_points
            )
        )
        if dos_recovery_points > 0:
            body += " ({} recovering DoS points)".format(dos_recovery_points)
        return _finish("PASS", body)
    return _finish("PASS")


def compute_verdict(
    sweep_summary: Dict[str, Any],
    profile_expect: Any,
    multi_fault_summary: Optional[Dict[str, Any]] = None,
    partial_staging_summary: Optional[Dict[str, Any]] = None,
) -> str:
    """Derive a PASS/FAIL verdict from sweep summaries and profile expectations."""
    return _base_verdict(
        sweep_summary,
        profile_expect,
        multi_fault_summary=multi_fault_summary,
        partial_staging_summary=partial_staging_summary,
    ).text


def _auxiliary_campaign_steps(
    *,
    state_fuzz_results: Optional[List[Dict[str, Any]]],
    state_fuzz_summary: Optional[Dict[str, Any]],
    fuzz_crash_results: Optional[List[Dict[str, Any]]],
    fuzz_crash_summary: Optional[Dict[str, Any]],
    geometry_preflight: Optional[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Judge the geometry preflight and each auxiliary campaign on its own.

    Each step is ``inconclusive`` (the check could not be completed), ``fail``
    (a fuzz-crash regression did not pass) or ``findings`` (a complete,
    consistent campaign and its finding count).
    """
    steps: List[Dict[str, Any]] = []

    def _incomplete(
        campaign: str,
        reason: str,
        fail_note: Optional[str] = None,
        kind: Optional[str] = None,
    ) -> None:
        steps.append({
            "kind": "inconclusive",
            "reason": reason,
            "fail_note": fail_note or reason,
            "cause": _verdict_cause(
                "auxiliary_infrastructure", reason, campaign=campaign, kind=kind
            ),
        })

    if geometry_preflight and geometry_preflight.get("status") == "mismatch":
        reason = "geometry preflight mismatch: {}".format(
            geometry_preflight.get("reason") or "compiled map differs from profile"
        )
        steps.append({
            "kind": "inconclusive",
            "reason": reason,
            "fail_note": reason,
            "cause": _verdict_cause("geometry_preflight", reason),
        })

    if state_fuzz_summary is not None:
        requested = int(state_fuzz_summary.get("iterations_requested", 0) or 0)
        completed = int(state_fuzz_summary.get("iterations_completed", 0) or 0)
        # (reason, note on a kept FAIL, kind).  ``kind`` is set when scenarios
        # ran without producing a result.
        sf_incomplete: Optional[Tuple[str, str, Optional[str]]] = None
        if requested <= 0:
            sf_incomplete = (
                "state-fuzz campaign planned no scenarios",
                "state-fuzz campaign planned no scenarios",
                None,
            )
        elif completed != requested:
            msg = "state-fuzz completed {}/{} scenarios".format(completed, requested)
            sf_incomplete = (msg, msg, None)
        elif int(state_fuzz_summary.get("infrastructure_errors", 0) or 0):
            sf_incomplete = (
                "state-fuzz produced infrastructure errors",
                "state-fuzz campaign incomplete",
                "infrastructure_errors",
            )
        elif int(state_fuzz_summary.get("timeouts", 0) or 0):
            sf_incomplete = (
                "state-fuzz produced timeouts",
                "state-fuzz campaign incomplete (timeouts)",
                "timeouts",
            )
        else:
            for entry in state_fuzz_results or []:
                outcome = str(entry.get("boot_outcome") or "unknown")
                if entry.get("infrastructure_error"):
                    sf_incomplete = (
                        "state-fuzz produced an infrastructure error",
                        "state-fuzz campaign incomplete",
                        "infrastructure_errors",
                    )
                    break
                if entry.get("timeout"):
                    sf_incomplete = (
                        "state-fuzz produced a timeout",
                        "state-fuzz campaign incomplete (timeout)",
                        "timeouts",
                    )
                    break
                if outcome in {"infra_error", "timeout", "unknown"}:
                    sf_incomplete = (
                        "state-fuzz produced {}".format(outcome),
                        "state-fuzz campaign incomplete ({})".format(outcome),
                        "timeouts" if outcome == "timeout" else "infrastructure_errors",
                    )
                    break
        if sf_incomplete is not None:
            _incomplete("state_fuzz", *sf_incomplete)
        else:
            reported_findings = int(state_fuzz_summary.get("findings", 0) or 0)
            observed_findings = sum(
                1 for entry in state_fuzz_results or [] if entry.get("finding")
            )
            if observed_findings != reported_findings:
                _incomplete("state_fuzz", "state-fuzz finding count is inconsistent")
            else:
                steps.append({
                    "kind": "findings",
                    "campaign": "state_fuzz",
                    "count": reported_findings,
                })

    if fuzz_crash_summary is not None:
        fc_incomplete: Optional[str] = None
        fc_fail: Optional[str] = None
        expected_results = int(fuzz_crash_summary.get("generated_profiles", 0) or 0)
        completed_results = int(fuzz_crash_summary.get("results", 0) or 0)
        if expected_results <= 0:
            fc_incomplete = "fuzz-crash campaign generated no regressions"
        elif completed_results != expected_results:
            fc_incomplete = "fuzz-crash completed {}/{} regressions".format(
                completed_results, expected_results
            )
        else:
            for entry in fuzz_crash_results or []:
                returncode = int(entry.get("returncode", -1))
                if returncode != 0:
                    fc_incomplete = "fuzz-crash child exited with status {}".format(
                        returncode
                    )
                    break
                child_verdict = entry.get("verdict")
                if not child_verdict:
                    fc_incomplete = "fuzz-crash regression produced no verdict"
                    break
                if not is_pass_verdict(child_verdict):
                    fc_fail = "fuzz-crash regression failed: {}".format(child_verdict)
                    break
        if fc_fail is not None:
            steps.append({
                "kind": "fail",
                "reason": fc_fail,
                "cause": _verdict_cause("fuzz_crash_regression", fc_fail),
            })
        elif fc_incomplete is not None:
            _incomplete("fuzz_crash", fc_incomplete)
        else:
            reported_security_findings = int(
                fuzz_crash_summary.get("security_findings", 0) or 0
            )
            observed_security_findings = sum(
                1 for entry in fuzz_crash_results or [] if entry.get("security_finding")
            )
            if observed_security_findings != reported_security_findings:
                _incomplete("fuzz_crash", "fuzz-crash finding count is inconsistent")
            else:
                steps.append({
                    "kind": "findings",
                    "campaign": "fuzz_crash",
                    "count": reported_security_findings,
                })
    return steps


def _apply_unclassified_finding_policy(state: "_VerdictState", unclassified: int) -> None:
    """Apply ``--fail-on-unclassified-findings`` to a verdict under assembly.

    The policy is monotonic: it fails a passing verdict and never rewrites
    one that is already failing or incomplete.
    """
    if int(unclassified or 0) <= 0:
        return
    reason = "{} unclassified finding state(s)".format(int(unclassified))
    cause = _verdict_cause("unclassified_findings", reason, count=int(unclassified))
    if state.status == "PASS":
        state.replace("FAIL", reason, cause)
    else:
        state.causes.append(cause)


def _apply_authorization_review(
    state: "_VerdictState",
    authorization_review_analysis: Optional[Mapping[str, Any]],
) -> None:
    """Fold the authorization review analysis into a verdict under assembly."""
    if authorization_review_analysis is None:
        return
    review_verdict = authorization_review_analysis.get("verdict")
    if review_verdict == "FAIL":
        reason = "authorization review analysis found a mismatch"
        state.fail(reason, _verdict_cause("authorization_review", reason))
    elif not is_pass_verdict(review_verdict):
        reason = "authorization review evidence incomplete"
        state.inconclusive(
            reason, _verdict_cause("authorization_review_incomplete", reason)
        )


def _apply_ownership_assessment(state: "_VerdictState", ownership_plan: Any) -> None:
    """Keep a PASS from implying a whole-device analysis that was not done."""
    assessed, _reason = ownership_assessment(ownership_plan)
    if state.status == "PASS" and not assessed:
        state.text += " \u2014 whole-device layout not assessed"


def assemble_audit_verdict(
    sweep_summary: Dict[str, Any],
    profile_expect: Any,
    *,
    multi_fault_summary: Optional[Dict[str, Any]] = None,
    partial_staging_summary: Optional[Dict[str, Any]] = None,
    fail_on_unclassified_findings: bool = False,
    require_complete_state_search: bool = False,
    allow_empty_corpus: bool = False,
    allow_deferred_corpus_replay: bool = False,
    state_fuzz_summary: Optional[Dict[str, Any]] = None,
    state_fuzz_results: Optional[List[Dict[str, Any]]] = None,
    fuzz_crash_summary: Optional[Dict[str, Any]] = None,
    fuzz_crash_results: Optional[List[Dict[str, Any]]] = None,
    geometry_preflight: Optional[Dict[str, Any]] = None,
    terminal_error_summary: Optional[Dict[str, Any]] = None,
    authorization_review_analysis: Optional[Mapping[str, Any]] = None,
    chain_corpus: Optional[Mapping[str, Any]] = None,
    unavailable_inputs: Sequence[Mapping[str, str]] = (),
    ownership_plan: Any = None,
) -> Tuple[str, List[Dict[str, Any]]]:
    """Assemble the final audit verdict and the causes that make it non-PASS.

    This is the one place where the sweep verdict, the command-line policies,
    the auxiliary campaigns, the terminal-error campaign, the authorization
    review, the chain corpus and the ownership assessment are combined.  A
    live audit and ``tardigrade report --rejudge`` both call it, and every
    argument is something an audit report stores, so a saved report yields
    the verdict its audit printed.

    Returns ``(verdict, causes)``.  ``causes`` is ``summary.verdict_causes``:
    one entry per independent source that keeps the verdict from being a
    PASS, recorded where that source is decided.  A source is listed even
    when another source's text replaced the head of the verdict.

    *unavailable_inputs* names inputs a saved report does not record
    (``{"input": ..., "reason": ...}``); the verdict cannot be a PASS then.
    """
    aux_steps = _auxiliary_campaign_steps(
        state_fuzz_results=state_fuzz_results,
        state_fuzz_summary=state_fuzz_summary,
        fuzz_crash_results=fuzz_crash_results,
        fuzz_crash_summary=fuzz_crash_summary,
        geometry_preflight=geometry_preflight,
    )
    finding_steps = [step for step in aux_steps if step["kind"] == "findings"]
    auxiliary_findings = sum(int(step["count"]) for step in finding_steps)

    state = _base_verdict(
        sweep_summary,
        profile_expect,
        multi_fault_summary=multi_fault_summary,
        partial_staging_summary=partial_staging_summary,
        auxiliary_findings=auxiliary_findings,
    )

    if fail_on_unclassified_findings:
        _apply_unclassified_finding_policy(
            state,
            int(
                sweep_summary.get(
                    "unclassified_findings",
                    sweep_summary.get("issue_points", 0),
                )
                or 0
            ),
        )

    if require_complete_state_search:
        cause = complete_state_search_policy_cause(
            sweep_summary,
            allow_empty_corpus=allow_empty_corpus,
            allow_deferred_corpus_replay=allow_deferred_corpus_replay,
        )
        if cause is not None:
            detail = "complete state-search policy: {}".format(cause["reason"])
            if state.status == "PASS":
                state.replace("FAIL", detail, cause)
            elif state.status == "FAIL":
                state.text = "{} ({})".format(state.text, detail)
                state.missing_findings_only = False
                state.causes.append(cause)
            else:
                prior = state.text.strip()
                state.status = "FAIL"
                state.text = "FAIL \u2014 {} (prior verdict: {})".format(
                    detail, prior or "unavailable"
                )
                state.missing_findings_only = False
                state.causes.append(cause)

    # An incomplete check replaces a verdict that is not a kept FAIL, and the
    # campaigns after it then no longer change the text.  Their causes are
    # still recorded.
    kept_fail_at_entry = state.keeps_failing()
    text_settled = False
    for step in aux_steps:
        if step["kind"] == "findings":
            continue
        if text_settled:
            state.causes.append(step["cause"])
        elif step["kind"] == "inconclusive":
            state.inconclusive(step["reason"], step["cause"], step["fail_note"])
            text_settled = not kept_fail_at_entry
        else:
            kept_fail = state.keeps_failing()
            state.fail(step["reason"], step["cause"])
            text_settled = not kept_fail
    if (
        auxiliary_findings
        and not is_exploratory_expectation(profile_expect)
        and not profile_expect.should_find_issues
    ):
        reason = "auxiliary campaigns found {} issues".format(auxiliary_findings)
        cause = _verdict_cause(
            "auxiliary_findings",
            reason,
            count=auxiliary_findings,
            campaigns={
                step["campaign"]: int(step["count"])
                for step in finding_steps
                if int(step["count"])
            },
        )
        if text_settled:
            state.causes.append(cause)
        else:
            state.fail(reason, cause)

    if terminal_error_summary is not None:
        if terminal_error_summary.get(
            "infrastructure_errors"
        ) or terminal_error_summary.get("unresolved_candidates"):
            reason = "terminal-error campaign infrastructure failure"
            state.inconclusive(
                reason,
                _verdict_cause("terminal_error_infrastructure", reason),
                "terminal-error campaign incomplete",
            )
        elif terminal_error_summary.get("findings"):
            reason = "terminal-error path escaped"
            state.fail(reason, _verdict_cause("terminal_error", reason))

    _apply_authorization_review(state, authorization_review_analysis)

    if isinstance(chain_corpus, Mapping):
        from chain_corpus import corpus_refusal_message

        refused = chain_corpus.get("refused")
        policy_failure = chain_corpus.get("policy_failure")
        corpus_causes: List[Dict[str, Any]] = []
        if refused:
            corpus_causes.append(
                _verdict_cause(
                    "chain_corpus_refusal",
                    corpus_refusal_message(refused),
                    rules=sorted(
                        {
                            str(item.get("rule"))
                            for item in refused
                            if isinstance(item, Mapping) and item.get("rule")
                        }
                    ),
                )
            )
        if policy_failure:
            corpus_causes.append(
                _verdict_cause("chain_corpus_policy", str(policy_failure))
            )
        if corpus_causes:
            # A corpus refusal or policy failure heads the verdict whatever
            # the campaigns found; the refusal is named first.
            state.replace(
                "FAIL", "chain corpus " + corpus_causes[0]["reason"], corpus_causes[0]
            )
            state.causes.extend(corpus_causes[1:])

    if unavailable_inputs:
        names = [str(item["input"]) for item in unavailable_inputs]
        reason = "cannot re-evaluate {}".format(
            "; ".join(
                "{} ({})".format(item["input"], item["reason"])
                for item in unavailable_inputs
            )
        )
        state.inconclusive(
            reason, _verdict_cause("verdict_input_missing", reason, inputs=names)
        )

    _apply_ownership_assessment(state, ownership_plan)
    command_failures = []
    for campaign in (sweep_summary, multi_fault_summary, partial_staging_summary):
        command_failures.extend((campaign or {}).get('runner_command_failures') or [])
    if command_failures:
        cause = next((item for item in state.causes if item['id'] == 'runner_command_failure'), None)
        if cause is not None:
            state.replace('ERROR', cause['reason'])
    return state.text, state.causes


def report_skip_reasons(
    sweep_summary: Dict[str, Any],
    progress_fn: Callable[[str], Any],
) -> None:
    """Print skip-reason diagnostics from a sweep summary."""
    _SKIP_KEYS = [
        ("skip_reasons", "Skipped {} fault points (not injected): {}",
         "discarded_no_fault_fired"),
        ("phase2_skip_reasons", "Phase 2 fault points skipped before injection: {}",
         None),
        ("hook_skip_reasons", "Hook fault points skipped before injection: {}",
         None),
        ("confirm_skip_reasons", "Confirm-cycle fault points skipped before injection: {}",
         None),
    ]
    for key, template, count_key in _SKIP_KEYS:
        reasons = sweep_summary.get(key)
        if not reasons:
            continue
        parts = [
            "{} {}".format(count, reason)
            for reason, count in sorted(reasons.items())
        ]
        if count_key:
            progress_fn(template.format(
                sweep_summary.get(count_key, 0), ", ".join(parts),
            ))
        else:
            progress_fn(template.format(", ".join(parts)))

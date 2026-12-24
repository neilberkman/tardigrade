"""Semantic assertion evaluation, invariant checking, and result annotation.

Extracted from audit_bootloader.py to provide a focused module for
post-sweep result validation logic.
"""

from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from boot_cycle_analysis import (
    cycle_has_concrete_terminal_outcome,
    cycle_has_unresolved_timeout,
)
from fault_classification import (
    _effective_boot_cycle_is_final,
    _effective_boot_result,
    _effective_boot_signals,
    _final_failure_after_tolerated_timeout,
)
from fault_inject import FaultResult, decode_multi_fault_sequence
from fault_types import operation_kind_for_fault_type
from invariants import resolve_invariants, run_invariants
from success_checks import uncorrectable_mark_entries

if TYPE_CHECKING:
    # Annotations only: a reproducer bundle carries this module without the loader.
    from profile_loader import ProfileConfig

REPO_ROOT = Path(__file__).resolve().parent.parent

_MISSING = object()

UNCORRECTABLE_CUT_WORD_FINDING = "uncorrectable_read_of_cut_word"


def _address_int(value: Any) -> Optional[int]:
    if isinstance(value, dict):
        value = (
            value.get("address_int")
            if value.get("address_int") is not None
            else value.get("address") or value.get("word_address")
        )
    if value is None or value == "":
        return None
    try:
        return int(value, 0) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        return None


def _uncorrectable_read_addresses(signals: Any) -> set[int]:
    if not isinstance(signals, dict):
        return set()
    observation = signals.get("uncorrectable_read")
    if not isinstance(observation, dict) or not observation.get("read_observed"):
        return set()
    values = list(observation.get("word_addresses") or ())
    if observation.get("word_address") is not None:
        values.append(observation.get("word_address"))
    return {
        parsed for parsed in (
            _address_int(value)
            for value in values
            if isinstance(value, (int, str)) and not isinstance(value, bool)
        )
        if parsed is not None
    }


def _resolve_uncorrectable_cut_address(result: Dict[str, Any]) -> Optional[int]:
    """Return the single unambiguous cut word address for a result, or None."""
    def declared_address(value: Any) -> Optional[int]:
        if not isinstance(value, (int, str)) or isinstance(value, bool):
            return None
        return _address_int(value)

    evidence = result.get("mram_fault_evidence")
    if "mram_fault_evidence" in result and not isinstance(evidence, dict):
        return None
    evidence_address = None
    if isinstance(evidence, dict) and "uncorrectable_word_address" in evidence:
        evidence_address = declared_address(evidence["uncorrectable_word_address"])
        if evidence_address is None:
            return None
    result_address = None
    if "fault_address" in result:
        result_address = declared_address(result["fault_address"])
        if result_address is None:
            return None
    search = result.get("recovery_state_search")
    if "recovery_state_search" in result and not isinstance(search, dict):
        return None
    chain = search.get("chain") if isinstance(search, dict) else None
    if isinstance(search, dict) and "chain" in search and not isinstance(chain, dict):
        return None
    cuts = chain.get("cuts") if isinstance(chain, dict) else None
    if isinstance(chain, dict) and "cuts" in chain and (
        not isinstance(cuts, list) or not cuts
    ):
        return None
    cut_address = None
    if isinstance(cuts, list) and cuts:
        if not isinstance(cuts[-1], dict):
            return None
        final_cut = cuts[-1]
        cut_addresses = []
        for cut_address_field in ("address", "fault_address"):
            if cut_address_field not in final_cut:
                continue
            parsed = declared_address(final_cut[cut_address_field])
            if parsed is None:
                return None
            cut_addresses.append(parsed)
        if len(set(cut_addresses)) > 1:
            return None
        if cut_addresses:
            cut_address = cut_addresses[0]
    declared_addresses = {
        value for value in (evidence_address, result_address, cut_address)
        if value is not None
    }
    if len(declared_addresses) > 1:
        return None
    fault_address = evidence_address
    if fault_address is None:
        fault_address = result_address
    if fault_address is None and isinstance(evidence, dict):
        fallback_field = (
            "program_address" if "program_address" in evidence
            else "erase_address" if "erase_address" in evidence
            else None
        )
        if fallback_field is not None:
            fault_address = declared_address(evidence[fallback_field])
            if fault_address is None:
                return None
    if fault_address is None:
        fault_address = cut_address
    if cut_address is not None and fault_address != cut_address:
        return None
    return fault_address


def _named_persistent_regions(profile: ProfileConfig) -> List[Tuple[int, int, str]]:
    """Named persistent address ranges of a profile as (start, end, id)."""
    regions: List[Tuple[int, int, str]] = []
    plan = getattr(profile, "ownership_plan", None)
    if isinstance(plan, dict):
        for region in plan.get("regions") or ():
            regions.append(
                (int(region["start"]), int(region["end"]), str(region["id"]))
            )
    memory = getattr(profile, "memory", None)
    for region in getattr(memory, "persistent_ranges", None) or ():
        if region.name:
            regions.append(
                (
                    int(region.base),
                    int(region.base) + int(region.size),
                    "range:{}".format(region.name),
                )
            )
    return regions


def _annotate_uncorrectable_marks(
    result: Dict[str, Any], profile: ProfileConfig
) -> None:
    """List every surviving uncorrectable-word mark with the regions holding it.

    The sweep records the address of every mark left after a boot in
    ``uncorrectable_words_remaining``: in the row's signals, in each boot
    cycle's, and in the recovery-boot signals nested under a phase-two fault
    or a chain cut. ``uncorrectable_marks`` is written beside each such list
    and pairs every address with the named persistent regions that contain
    it, smallest first; a mark outside every named region has
    ``region: null``.
    """
    regions = _named_persistent_regions(profile)
    pending: List[Any] = [result]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            remaining = node.get("uncorrectable_words_remaining")
            if isinstance(remaining, list) and remaining:
                node["uncorrectable_marks"] = uncorrectable_mark_entries(
                    remaining, regions
                )
            pending.extend(
                value for value in node.values() if isinstance(value, (dict, list))
            )
        elif isinstance(node, list):
            pending.extend(
                value for value in node if isinstance(value, (dict, list))
            )


def _annotate_uncorrectable_cut_word(result: Dict[str, Any]) -> None:
    def declared_address(value: Any) -> Optional[int]:
        if not isinstance(value, (int, str)) or isinstance(value, bool):
            return None
        return _address_int(value)

    signals = result.get("signals") if isinstance(result.get("signals"), dict) else {}
    cycles = result.get("boot_cycles")
    if "boot_cycles" in result and not isinstance(cycles, list):
        return
    cycle_rows = cycles if isinstance(cycles, list) and cycles else [result]
    if any(not isinstance(cycle, dict) for cycle in cycle_rows):
        return
    marked_values = list(signals.get("uncorrectable_words_at_fault") or ())
    for cycle in cycle_rows:
        if isinstance(cycle, dict) and isinstance(cycle.get("signals"), dict):
            marked_values.extend(
                cycle["signals"].get("uncorrectable_words_at_fault") or ()
            )
    marked = {
        parsed
        for parsed in (
            declared_address(value)
            for value in marked_values
        )
        if parsed is not None
    }
    fault_address = _resolve_uncorrectable_cut_address(result)
    if fault_address is None or fault_address not in marked:
        return

    for cycle in cycle_rows:
        if not isinstance(cycle, dict):
            continue
        cycle_signals = cycle.get("signals")
        if cycle is result:
            cycle_signals = signals
        if (
            str(cycle.get("boot_outcome") or "").strip().lower() == "hard_fault"
            and fault_address in _uncorrectable_read_addresses(cycle_signals)
        ):
            cycle["finding_class"] = UNCORRECTABLE_CUT_WORD_FINDING
            cycle["finding_address"] = "0x{:08X}".format(fault_address)
            cycle_codes = list(cycle.get("finding_codes") or ())
            if UNCORRECTABLE_CUT_WORD_FINDING not in cycle_codes:
                cycle_codes.append(UNCORRECTABLE_CUT_WORD_FINDING)
            cycle["finding_codes"] = cycle_codes

    matching_cycles = [
        int(cycle.get("cycle", index))
        for index, cycle in enumerate(cycle_rows)
        if isinstance(cycle, dict)
        and cycle.get("finding_class") == UNCORRECTABLE_CUT_WORD_FINDING
    ]
    if matching_cycles:
        result["uncorrectable_cut_word_cycles"] = matching_cycles
    executed_cycles = [
        cycle for cycle in cycle_rows
        if isinstance(cycle, dict)
        and str(cycle.get("boot_outcome") or "").strip().lower()
        not in {"skipped", "unreached", ""}
    ]
    if executed_cycles and all(
        isinstance(cycle, dict)
        and cycle.get("finding_class") == UNCORRECTABLE_CUT_WORD_FINDING
        for cycle in executed_cycles
    ):
        result["finding_class"] = UNCORRECTABLE_CUT_WORD_FINDING
        result["finding_address"] = "0x{:08X}".format(fault_address)
        finding_codes = list(result.get("finding_codes") or ())
        if UNCORRECTABLE_CUT_WORD_FINDING not in finding_codes:
            finding_codes.append(UNCORRECTABLE_CUT_WORD_FINDING)
        result["finding_codes"] = finding_codes


def _invariant_finding_codes(result: Dict[str, Any]) -> List[str]:
    codes: List[str] = []
    for violation in result.get("invariant_violations") or ():
        if not isinstance(violation, dict):
            continue
        details = violation.get("details")
        if isinstance(details, dict):
            for item in details.get("finding_codes") or ():
                code = str(item)
                if code not in codes:
                    codes.append(code)
        value = (
            details.get("finding_code")
            if isinstance(details, dict)
            else None
        ) or violation.get("finding_code") or violation.get("finding")
        if value is not None:
            code = str(value)
            if code not in codes:
                codes.append(code)
    return codes


def _followup_timeout_cycles(result: Dict[str, Any]) -> List[int]:
    cycles = result.get("boot_cycles")
    if not isinstance(cycles, list) or len(cycles) < 2:
        return []
    timed_out: List[int] = []
    for index, cycle in enumerate(cycles[1:], 1):
        if not isinstance(cycle, dict):
            continue
        if cycle_has_unresolved_timeout(cycle):
            timed_out.append(int(cycle.get("cycle", index)))
    return timed_out


def _memory_check_name(item: Any, index: int) -> str:
    if isinstance(item, dict):
        for field in ("name", "symbol", "summary"):
            value = item.get(field)
            if value is not None and str(value).strip():
                return str(value)
        addr = item.get("address")
        idx = item.get("index", index)
        if addr is not None:
            return "memory_check[{}] @ {}".format(idx, addr)
        return "memory_check[{}]".format(idx)
    return str(item or "memory_checks[{}]".format(index))


def _failed_memory_check_items_from_signals(signals: Any) -> List[Any]:
    if not isinstance(signals, dict):
        return []
    sig_items = signals.get("failed_memory_checks")
    if isinstance(sig_items, list) and sig_items:
        return sig_items
    success_checks = signals.get("success_checks")
    if isinstance(success_checks, dict):
        mc_list = success_checks.get("memory_checks")
        if isinstance(mc_list, list):
            return [
                entry for entry in mc_list
                if isinstance(entry, dict) and entry.get("ok") is False
            ]
    return []


def _top_level_failed_memory_check_items(result: Dict[str, Any]) -> List[Any]:
    items = result.get("failed_memory_checks")
    if isinstance(items, list) and items:
        return items
    sig_items = _failed_memory_check_items_from_signals(result.get("signals"))
    if sig_items:
        return sig_items
    success_checks = result.get("success_checks")
    if isinstance(success_checks, dict):
        mc_list = success_checks.get("memory_checks")
        if isinstance(mc_list, list):
            return [
                entry for entry in mc_list
                if isinstance(entry, dict) and entry.get("ok") is False
            ]
    return []


def _failed_memory_check_items(result: Dict[str, Any]) -> List[Any]:
    """Return failed memory checks belonging to the effective boot cycle."""
    if _effective_boot_cycle_is_final(result):
        boot_cycles = result.get("boot_cycles")
        if isinstance(boot_cycles, list) and len(boot_cycles) >= 2:
            final_cycle = boot_cycles[-1]
            if isinstance(final_cycle, dict):
                direct = final_cycle.get("failed_memory_checks")
                if isinstance(direct, list) and direct:
                    return direct
            return _failed_memory_check_items_from_signals(
                _effective_boot_signals(result)
            )
        return _failed_memory_check_items_from_signals(
            _effective_boot_signals(result)
        )
    boot_cycles = result.get("boot_cycles")
    if isinstance(boot_cycles, list) and boot_cycles:
        first_cycle = boot_cycles[0]
        if isinstance(first_cycle, dict):
            direct = first_cycle.get("failed_memory_checks")
            if isinstance(direct, list) and direct:
                return direct
            first_sig = _failed_memory_check_items_from_signals(
                first_cycle.get("signals")
            )
            if first_sig:
                return first_sig
    return _top_level_failed_memory_check_items(result)


def _all_cycle_failed_memory_check_items(
    result: Dict[str, Any],
) -> List[Tuple[Optional[int], Any]]:
    """Return (cycle_index_or_None, item) pairs for failed_checks_detail.

    On multi-boot rows (two or more recorded boot_cycles), each cycle's failed
    memory checks are retained and tagged with their integer cycle index so
    non-effective cycles (e.g. cycle 0 after a follow-up recovery) remain
    visible without changing effective_outcome or effective_failed_checks.
    """
    boot_cycles = result.get("boot_cycles")
    if isinstance(boot_cycles, list) and len(boot_cycles) >= 2:
        tagged: List[Tuple[Optional[int], Any]] = []
        for idx, cycle in enumerate(boot_cycles):
            if not isinstance(cycle, dict):
                continue
            raw_cycle = cycle.get("cycle", idx)
            cycle_num = int(raw_cycle) if isinstance(raw_cycle, int) and not isinstance(raw_cycle, bool) else idx
            direct = cycle.get("failed_memory_checks")
            if isinstance(direct, list) and direct:
                cycle_items = direct
            elif "signals" in cycle:
                cycle_items = _failed_memory_check_items_from_signals(
                    cycle.get("signals")
                )
            elif cycle_num == 0:
                cycle_items = _top_level_failed_memory_check_items(result)
            else:
                cycle_items = []
            for item in cycle_items:
                tagged.append((cycle_num, item))
        return tagged
    return [(None, item) for item in _failed_memory_check_items(result)]


def _failed_check_list(result: Dict[str, Any]) -> List[Dict[str, str]]:
    failed: List[Dict[str, str]] = []
    for field, kind in (
        ("invariant_violations", "invariant"),
        ("semantic_assertion_failures", "semantic_assertion"),
        ("semantic_observation_failures", "semantic_observation"),
        ("metadata_delta_violations", "metadata_delta"),
    ):
        for index, item in enumerate(result.get(field) or ()):
            if isinstance(item, dict):
                name = (
                    item.get("name")
                    or item.get("path")
                    or item.get("field")
                    or item.get("rule")
                )
            else:
                name = item
            failed.append({"kind": kind, "name": str(name or "{}[{}]".format(field, index))})
    for index, item in enumerate(_failed_memory_check_items(result)):
        failed.append({"kind": "memory_check", "name": _memory_check_name(item, index)})
    return failed


def _failed_checks_detail(result: Dict[str, Any]) -> List[Dict[str, Optional[str]]]:
    """Return deduplicated failed check details with finding codes and kinds."""
    details_out: List[Dict[str, Optional[str]]] = []
    seen = set()
    for field, kind in (
        ("invariant_violations", "invariant"),
        ("semantic_assertion_failures", "semantic_assertion"),
        ("semantic_observation_failures", "semantic_observation"),
        ("metadata_delta_violations", "metadata_delta"),
    ):
        for index, item in enumerate(result.get(field) or ()):
            codes: List[Optional[str]] = []
            if isinstance(item, dict):
                check_name = str(
                    item.get("name")
                    or item.get("path")
                    or item.get("field")
                    or item.get("rule")
                    or "{}[{}]".format(field, index)
                )
                nested = item.get("details")
                if isinstance(nested, dict):
                    for raw_code in nested.get("finding_codes") or ():
                        c_str = str(raw_code)
                        if c_str not in codes:
                            codes.append(c_str)
                    single = nested.get("finding_code")
                    if single is not None and str(single) not in codes:
                        codes.append(str(single))
                top_code = item.get("finding_code") or item.get("finding")
                if top_code is not None and str(top_code) not in codes:
                    codes.append(str(top_code))
            else:
                check_name = str(item or "{}[{}]".format(field, index))
            if not codes:
                codes = [None]
            for code in codes:
                dedup_key = (check_name, code, kind)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                details_out.append({
                    "check": check_name,
                    "finding_code": code,
                    "kind": kind,
                })
    for index, (cycle_num, item) in enumerate(
        _all_cycle_failed_memory_check_items(result)
    ):
        check_name = _memory_check_name(item, index)
        code = None
        if isinstance(item, dict):
            top_code = item.get("finding_code") or item.get("finding")
            if top_code is not None:
                code = str(top_code)
        dedup_key = (check_name, code, "memory_check", cycle_num)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        entry: Dict[str, Any] = {
            "check": check_name,
            "finding_code": code,
            "kind": "memory_check",
        }
        if cycle_num is not None:
            entry["cycle"] = cycle_num
        details_out.append(entry)
    return details_out


def _normalize_row_closest_image(result: Dict[str, Any]) -> None:
    """Expose canonical top-level ``closest_declared_image`` and ``differing_bytes``."""
    snapshot = result.get("fault_snapshot")
    if isinstance(snapshot, dict):
        closest = snapshot.get("closest_declared_image")
        if isinstance(closest, dict):
            name = closest.get("name")
            if name is not None and result.get("closest_declared_image") is None:
                result["closest_declared_image"] = name
            diff_bytes = closest.get("differing_bytes")
            if diff_bytes is not None and result.get("differing_bytes") is None:
                result["differing_bytes"] = diff_bytes
    signals = result.get("signals")
    if isinstance(signals, dict):
        if result.get("closest_declared_image") is None and signals.get("fault_snapshot_closest_image") is not None:
            result["closest_declared_image"] = signals.get("fault_snapshot_closest_image")
        if result.get("differing_bytes") is None and signals.get("fault_snapshot_differing_bytes") is not None:
            result["differing_bytes"] = signals.get("fault_snapshot_differing_bytes")


def _finalize_result_status(
    result: Dict[str, Any],
    *,
    allow_followup_timeout: bool = False,
) -> None:
    requested_type = result.get("fault_type") or result.get("fault_requested_type")
    operation_kind = operation_kind_for_fault_type(requested_type)
    if operation_kind is None:
        operation_kind = "control" if result.get("is_control") else "other"
    if not result.get("operation_kind"):
        result["operation_kind"] = operation_kind
    base_outcome, _ = _effective_boot_result(result)
    failed_checks = _failed_check_list(result)
    if failed_checks:
        result["effective_failed_checks"] = failed_checks
    else:
        result.pop("effective_failed_checks", None)
    failed_checks_detail = _failed_checks_detail(result)
    if failed_checks_detail:
        result["failed_checks_detail"] = failed_checks_detail
    else:
        result.pop("failed_checks_detail", None)
    _normalize_row_closest_image(result)
    finding_codes = list(result.get("finding_codes") or ())
    for code in _invariant_finding_codes(result):
        if code not in finding_codes:
            finding_codes.append(code)
    if finding_codes:
        result["finding_codes"] = finding_codes
    result["effective_outcome"] = (
        "checks_failed"
        if str(base_outcome or "").strip().lower() == "success" and failed_checks
        else base_outcome
    )
    previous_status = str(result.get("status") or "").strip().lower()
    analysis_status = str(result.get("analysis_status") or "").strip().lower()
    non_timeout_infrastructure_failure = bool(
        result.get("infrastructure_error")
        or str(base_outcome or "").strip().lower() == "infra_error"
        or previous_status in {"infra_error", "infrastructure_failure"}
        or analysis_status in {"infra_error", "infrastructure_failure"}
    )
    followup_timeout_cycles = _followup_timeout_cycles(result)
    cycles = result.get("boot_cycles")
    initial_cycle_outcome = ""
    initial_cycle_timeout = False
    initial_cycle_observed = False
    if isinstance(cycles, list) and cycles and isinstance(cycles[0], dict):
        initial_cycle_outcome = str(
            cycles[0].get("boot_outcome") or ""
        ).strip().lower()
        initial_cycle_timeout = cycle_has_unresolved_timeout(cycles[0])
        initial_cycle_observed = cycle_has_concrete_terminal_outcome(cycles[0])
    elif str(result.get("initial_boot_outcome") or "").strip().lower() == "timeout":
        initial_cycle_timeout = True
    else:
        initial_cycle_outcome = str(
            result.get("initial_boot_outcome") or result.get("boot_outcome") or ""
        ).strip().lower()
        initial_cycle_observed = cycle_has_concrete_terminal_outcome(
            {"boot_outcome": initial_cycle_outcome}
        )
    followup_only_timeout = bool(
        result.get("fault_injected") is True and followup_timeout_cycles
        and initial_cycle_observed
        and not initial_cycle_timeout
        and not non_timeout_infrastructure_failure
        and initial_cycle_outcome not in {"infra_error", "skipped", "unreached"}
    )
    infrastructure_failure = bool(
        non_timeout_infrastructure_failure
        or result.get("timeout")
        or str(base_outcome or "").strip().lower() == "timeout"
        or initial_cycle_timeout
        or (followup_timeout_cycles and not followup_only_timeout)
    )
    skipped = bool(
        str(base_outcome or "").strip().lower() == "skipped"
        or str(result.get("boot_outcome") or "").strip().lower() == "skipped"
        or str(result.get("fault_class") or "").strip().lower() == "skipped"
        or previous_status == "skipped"
        or analysis_status == "skipped"
    )
    if followup_only_timeout:
        result["followup_timeout"] = True
        result["followup_timeout_cycles"] = followup_timeout_cycles
        initial_effective_outcome = (
            initial_cycle_outcome
            or str(result.get("initial_boot_outcome") or "").strip().lower()
            or str(result.get("boot_outcome") or "").strip().lower()
            or "unknown"
        )
        if allow_followup_timeout:
            result["followup_timeout_tolerated"] = True
            result["status"] = "cut_and_judged"
            # The opt-in excuses the timed-out cycle only: a concrete failure
            # on the last cycle is still the row's outcome.
            later_failure = _final_failure_after_tolerated_timeout(result)
            if later_failure is not None:
                result["effective_outcome"] = (
                    str(later_failure[0] or "").strip().lower()
                )
            else:
                result["effective_outcome"] = (
                    "checks_failed"
                    if initial_effective_outcome == "success" and failed_checks
                    else initial_effective_outcome
                )
            if result.get("error_kind") == "followup_timeout":
                result.pop("error_kind", None)
        else:
            result.pop("followup_timeout_tolerated", None)
            result["verified"] = False
            result["status"] = "infrastructure_failure"
            result["error_kind"] = "followup_timeout"
            if initial_effective_outcome == "success" and not failed_checks:
                result["effective_outcome"] = "timeout"
            else:
                result["effective_outcome"] = (
                    "checks_failed"
                    if initial_effective_outcome == "success" and failed_checks
                    else initial_effective_outcome
                )
    elif infrastructure_failure:
        timed_out = bool(
            result.get("timeout")
            or str(base_outcome or "").strip().lower() == "timeout"
            or initial_cycle_timeout
            or (
                bool(followup_timeout_cycles)
                and not non_timeout_infrastructure_failure
            )
        )
        result["effective_outcome"] = "timeout" if timed_out else "infra_error"
        result["status"] = "infrastructure_failure"
        if not result.get("fault_class"):
            result["fault_class"] = "incomplete" if timed_out else "infrastructure_error"
        if timed_out:
            if result.get("error_kind") in (None, "", "runner_error"):
                result["error_kind"] = "timeout"
        else:
            result.setdefault("error_kind", "runner_error")
    elif skipped:
        result["status"] = "skipped"
    elif result.get("fault_injected") is True:
        result["status"] = "cut_and_judged"
    else:
        result["status"] = "not_cut"

    # Normalized single-field failure_category for report consumers.
    row_signals = result.get("signals")
    recovery_skipped_reason = str(
        result.get("recovery_skipped_reason")
        or (
            row_signals.get("recovery_skipped_reason")
            if isinstance(row_signals, dict)
            else ""
        )
        or ""
    ).strip()
    if recovery_skipped_reason and not result.get("recovery_skipped_reason"):
        result["recovery_skipped_reason"] = recovery_skipped_reason
    failure_category: Optional[str] = None
    if non_timeout_infrastructure_failure:
        failure_category = "infra_error"
    elif recovery_skipped_reason and (
        initial_cycle_timeout
        or (
            infrastructure_failure
            and result.get("effective_outcome") == "timeout"
            and not followup_timeout_cycles
        )
    ):
        failure_category = (
            "recovery_skipped_point_budget"
            if recovery_skipped_reason == "point_budget_exceeded"
            else "recovery_skipped"
        )
    elif initial_cycle_timeout or (
        infrastructure_failure
        and result.get("effective_outcome") == "timeout"
        and not followup_timeout_cycles
    ):
        failure_category = "initial_timeout"
    elif followup_only_timeout or (
        infrastructure_failure
        and result.get("effective_outcome") == "timeout"
        and bool(followup_timeout_cycles)
    ):
        failure_category = "followup_timeout"
    elif not skipped:
        eff_lower = str(result.get("effective_outcome") or "").strip().lower()
        if eff_lower == "checks_failed":
            failure_category = "invariant_violation"
        elif eff_lower and eff_lower not in {"success", "skipped", "unreached"}:
            failure_category = "fault_finding"
    if failure_category is not None:
        result["failure_category"] = failure_category
    else:
        result.pop("failure_category", None)
    _annotate_uncorrectable_cut_word(result)


def _tokenize_path(path: str) -> List[Any]:
    tokens: List[Any] = []
    current = ""
    i = 0
    while i < len(path):
        ch = path[i]
        if ch == ".":
            if current:
                tokens.append(current)
                current = ""
            i += 1
            continue
        if ch == "[":
            if current:
                tokens.append(current)
                current = ""
            end = path.find("]", i)
            if end == -1:
                raise ValueError("unterminated path index in {!r}".format(path))
            index_text = path[i + 1:end].strip()
            if not index_text:
                raise ValueError("empty path index in {!r}".format(path))
            tokens.append(int(index_text))
            i = end + 1
            continue
        current += ch
        i += 1
    if current:
        tokens.append(current)
    return tokens


def _lookup_path(data: Any, path: str) -> Any:
    current = data
    for token in _tokenize_path(path):
        if isinstance(token, int):
            if not isinstance(current, list) or token < 0 or token >= len(current):
                return _MISSING
            current = current[token]
            continue
        if not isinstance(current, dict) or token not in current:
            return _MISSING
        current = current[token]
    return current


def _value_matches(actual: Any, expected: Any) -> bool:
    if isinstance(expected, list):
        return actual in expected
    return actual == expected


def _serialize_value(value: Any) -> Any:
    if value is _MISSING:
        return "<missing>"
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return value


def _result_cycle_count(result: Dict[str, Any]) -> int:
    """Boot cycles a row ran: its cycle records, or one boot without them."""
    boot_cycles = result.get("boot_cycles")
    if isinstance(boot_cycles, list) and boot_cycles:
        return len(boot_cycles)
    return 1


def _result_state_payload(result: Dict[str, Any]) -> Any:
    # Prefer the final boot cycle's semantic state when multi-boot cycles exist.
    boot_cycles = result.get("boot_cycles")
    if isinstance(boot_cycles, list) and boot_cycles:
        last_cycle = boot_cycles[-1]
        if isinstance(last_cycle, dict):
            cycle_state = last_cycle.get("semantic_state")
            if isinstance(cycle_state, dict):
                return cycle_state
    if isinstance(result.get("nvm_state"), dict):
        return result.get("nvm_state")
    if isinstance(result.get("semantic_state"), dict):
        return result.get("semantic_state")
    return result.get("nvm_state") or result.get("semantic_state")


def _lookup_result_path(result: Dict[str, Any], path: str) -> Any:
    semantic_state = _result_state_payload(result)
    if path == "semantic_state":
        if semantic_state is not None:
            return semantic_state
    elif path.startswith("semantic_state."):
        if isinstance(semantic_state, dict):
            resolved = _lookup_path(semantic_state, path[len("semantic_state."):])
            if resolved is not _MISSING:
                return resolved

    nvm_state = result.get("nvm_state")
    if path == "nvm_state":
        if nvm_state is not None:
            return nvm_state
    elif path.startswith("nvm_state."):
        if isinstance(nvm_state, dict):
            resolved = _lookup_path(nvm_state, path[len("nvm_state."):])
            if resolved is not _MISSING:
                return resolved

    return _lookup_path(result, path)


def _profile_partition_ranges(profile: ProfileConfig) -> List[Tuple[int, int]]:
    ownership_plan = getattr(profile, "ownership_plan", None)
    if isinstance(ownership_plan, dict):
        return [
            (int(region["start"]), int(region["end"]))
            for region in ownership_plan.get("write_ranges", [])
        ]
    return [
        (slot.base, slot.base + slot.size)
        for slot in profile.memory.slots.values()
    ]


def _flatten_state_paths(
    mapping: Dict[str, Any], prefix: str = ""
) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key in sorted(mapping, key=str):
        key_str = str(key)
        full = "{}.{}".format(prefix, key_str) if prefix else key_str
        value = mapping[key]
        if isinstance(value, dict) and value:
            out.update(_flatten_state_paths(value, full))
        else:
            out[full] = value
    return out


def _normalize_allowed_prefix(raw_prefix: str) -> str:
    prefix = str(raw_prefix).strip()
    for leading in ("semantic_state.", "nvm_state."):
        if prefix.startswith(leading):
            prefix = prefix[len(leading):]
            break
    return prefix.rstrip(".") + "."


def _suffix_matches_allowed(
    suffix: str, allowed_list: List[str], norm_prefix: str
) -> bool:
    for raw_allowed in allowed_list:
        pattern = str(raw_allowed).strip()
        if pattern.startswith(norm_prefix):
            pattern = pattern[len(norm_prefix):]
        pattern = pattern.lstrip(".")
        if not pattern:
            continue
        if any(ch in pattern for ch in "*?["):
            if fnmatch.fnmatchcase(suffix, pattern):
                return True
        elif suffix == pattern or suffix.startswith(pattern + "."):
            return True
    return False


def _extract_allowed_keys_rules(mapping: Any) -> Dict[str, List[str]]:
    if not isinstance(mapping, dict):
        return {}
    merged: Dict[str, List[str]] = {}
    for key_name in ("allowed_keys_under", "forbidden_prefix_except"):
        raw = mapping.get(key_name)
        if isinstance(raw, dict):
            for prefix, allowed in raw.items():
                if isinstance(prefix, str) and isinstance(allowed, list):
                    merged[prefix] = [str(item) for item in allowed]
    return merged


def _evaluate_allowed_keys_on_state(
    state: Any,
    rules: Dict[str, List[str]],
    scope: str,
    *,
    cycle: Optional[int] = None,
    phase_name: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    failures: List[Dict[str, Any]] = []
    observation_failures: List[Dict[str, Any]] = []
    if not rules:
        return failures, observation_failures
    if not isinstance(state, dict):
        for raw_prefix in sorted(rules):
            obs: Dict[str, Any] = {
                "scope": scope,
                "rule": "allowed_keys_under",
                "path": raw_prefix,
                "expected": "semantic_state mapping",
                "actual": "<missing>",
            }
            if cycle is not None:
                obs["cycle"] = cycle
            if phase_name is not None:
                obs["phase_name"] = phase_name
            observation_failures.append(obs)
        return failures, observation_failures
    flattened = _flatten_state_paths(state)
    for raw_prefix, allowed_list in rules.items():
        norm_prefix = _normalize_allowed_prefix(raw_prefix)
        for leaf in sorted(flattened):
            if not leaf.startswith(norm_prefix):
                continue
            suffix = leaf[len(norm_prefix):]
            if not _suffix_matches_allowed(suffix, allowed_list, norm_prefix):
                item: Dict[str, Any] = {
                    "scope": scope,
                    "rule": "allowed_keys_under",
                    "prefix": raw_prefix,
                    "path": leaf,
                    "allowed": list(allowed_list),
                    "expected": "only keys under {!r} in {!r}".format(
                        raw_prefix, list(allowed_list)
                    ),
                    "actual": _serialize_value(flattened[leaf]),
                }
                if cycle is not None:
                    item["cycle"] = cycle
                if phase_name is not None:
                    item["phase_name"] = phase_name
                failures.append(item)
    return failures, observation_failures


def _evaluate_scope_expectations_on_state(
    state: Any,
    expectations: Dict[str, Any],
    scope: str,
    *,
    cycle: Optional[int] = None,
    phase_name: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    failures: List[Dict[str, Any]] = []
    observation_failures: List[Dict[str, Any]] = []
    rules = _extract_allowed_keys_rules(expectations)
    if rules:
        ak_fail, ak_obs = _evaluate_allowed_keys_on_state(
            state, rules, scope, cycle=cycle, phase_name=phase_name
        )
        failures.extend(ak_fail)
        observation_failures.extend(ak_obs)
    for path, expected in expectations.items():
        if path in {"allowed_keys_under", "forbidden_prefix_except", "min_cycles"}:
            continue
        lookup_path = path
        for leading in ("semantic_state.", "nvm_state."):
            if lookup_path.startswith(leading):
                lookup_path = lookup_path[len(leading):]
                break
        actual = _lookup_path(state, lookup_path) if isinstance(state, dict) else _MISSING
        if actual is _MISSING:
            obs: Dict[str, Any] = {
                "scope": scope,
                "path": path,
                "expected": _serialize_value(expected),
                "actual": "<missing>",
            }
            if cycle is not None:
                obs["cycle"] = cycle
            if phase_name is not None:
                obs["phase_name"] = phase_name
            observation_failures.append(obs)
            continue
        if not _value_matches(actual, expected):
            fail: Dict[str, Any] = {
                "scope": scope,
                "path": path,
                "expected": _serialize_value(expected),
                "actual": _serialize_value(actual),
            }
            if cycle is not None:
                fail["cycle"] = cycle
            if phase_name is not None:
                fail["phase_name"] = phase_name
            failures.append(fail)
    return failures, observation_failures


def _evaluate_semantic_assertions(
    result: Dict[str, Any],
    profile: ProfileConfig,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    failures: List[Dict[str, Any]] = []
    observation_failures: List[Dict[str, Any]] = []
    sa = profile.semantic_assertions if isinstance(profile.semantic_assertions, dict) else {}
    top_rules = _extract_allowed_keys_rules(sa)
    if top_rules:
        ak_fail, ak_obs = _evaluate_allowed_keys_on_state(
            _result_state_payload(result), top_rules, "always"
        )
        failures.extend(ak_fail)
        observation_failures.extend(ak_obs)

    scopes = ["always", "control" if result.get("is_control") else "faulted"]
    for scope in scopes:
        expectations = sa.get(scope, {})
        if not isinstance(expectations, dict):
            continue
        scope_rules = _extract_allowed_keys_rules(expectations)
        if scope_rules:
            ak_fail, ak_obs = _evaluate_allowed_keys_on_state(
                _result_state_payload(result), scope_rules, scope
            )
            failures.extend(ak_fail)
            observation_failures.extend(ak_obs)
        for path, expected in expectations.items():
            if path in {"allowed_keys_under", "forbidden_prefix_except"}:
                continue
            actual = _lookup_result_path(result, path)
            if actual is _MISSING:
                observation_failures.append(
                    {
                        "scope": scope,
                        "path": path,
                        "expected": _serialize_value(expected),
                        "actual": "<missing>",
                    }
                )
                continue
            if not _value_matches(actual, expected):
                failures.append(
                    {
                        "scope": scope,
                        "path": path,
                        "expected": _serialize_value(expected),
                        "actual": _serialize_value(actual),
                    }
                )

    all_cycles_expectations = sa.get("all_cycles")
    if isinstance(all_cycles_expectations, dict) and all_cycles_expectations:
        configured_boot_cycles = max(
            1,
            int(
                getattr(
                    getattr(profile, "fault_sweep", None),
                    "boot_cycles",
                    1,
                )
                or 1
            ),
        )
        raw_min_cycles = all_cycles_expectations.get("min_cycles")
        explicit_min_cycles = (
            int(raw_min_cycles)
            if (
                isinstance(raw_min_cycles, int)
                and not isinstance(raw_min_cycles, bool)
                and raw_min_cycles >= 1
            )
            else 0
        )
        required_cycles = max(configured_boot_cycles, explicit_min_cycles)
        cycle_expectations = {
            key: value
            for key, value in all_cycles_expectations.items()
            if key != "min_cycles"
        }
        boot_cycles = result.get("boot_cycles")
        if isinstance(boot_cycles, list) and boot_cycles:
            seen_cycles = set()
            for idx, cycle_rec in enumerate(boot_cycles):
                if not isinstance(cycle_rec, dict):
                    observation_failures.append(
                        {
                            "scope": "all_cycles",
                            "cycle": idx,
                            "path": "boot_cycles",
                            "expected": "boot cycle record object",
                            "actual": type(cycle_rec).__name__,
                            "reason": "malformed_boot_cycle",
                        }
                    )
                    continue
                raw_cycle = cycle_rec.get("cycle", idx)
                if (
                    isinstance(raw_cycle, bool)
                    or not isinstance(raw_cycle, int)
                    or raw_cycle < 0
                ):
                    observation_failures.append(
                        {
                            "scope": "all_cycles",
                            "cycle": idx,
                            "path": "boot_cycles",
                            "expected": "non-negative integer cycle index",
                            "actual": _serialize_value(raw_cycle),
                            "reason": "malformed_boot_cycle",
                        }
                    )
                    continue
                c_idx = int(raw_cycle)
                if c_idx in seen_cycles:
                    observation_failures.append(
                        {
                            "scope": "all_cycles",
                            "cycle": c_idx,
                            "path": "boot_cycles",
                            "expected": "distinct cycle index {}".format(c_idx),
                            "actual": "duplicate cycle {}".format(c_idx),
                            "reason": "duplicate_boot_cycle",
                        }
                    )
                    continue
                seen_cycles.add(c_idx)
                if cycle_expectations:
                    c_state = cycle_rec.get("semantic_state")
                    c_fail, c_obs = _evaluate_scope_expectations_on_state(
                        c_state, cycle_expectations, "all_cycles", cycle=c_idx
                    )
                    failures.extend(c_fail)
                    observation_failures.extend(c_obs)
            if required_cycles >= 2:
                for expected_cycle in range(required_cycles):
                    if expected_cycle not in seen_cycles:
                        observation_failures.append(
                            {
                                "scope": "all_cycles",
                                "cycle": expected_cycle,
                                "path": "boot_cycles",
                                "expected": "distinct boot_cycles entry for cycle {} of 0..{}".format(
                                    expected_cycle, required_cycles - 1
                                ),
                                "actual": "<missing>",
                                "reason": "missing_boot_cycle",
                            }
                        )
        elif required_cycles >= 2:
            for expected_cycle in range(required_cycles):
                observation_failures.append(
                    {
                        "scope": "all_cycles",
                        "cycle": expected_cycle,
                        "path": "boot_cycles",
                        "expected": "distinct boot_cycles entry for cycle {} of 0..{}".format(
                            expected_cycle, required_cycles - 1
                        ),
                        "actual": "<missing>",
                        "reason": "missing_boot_cycles",
                    }
                )
        elif cycle_expectations:
            c_fail, c_obs = _evaluate_scope_expectations_on_state(
                _result_state_payload(result), cycle_expectations, "all_cycles"
            )
            failures.extend(c_fail)
            observation_failures.extend(c_obs)

    clean_phase_expectations = sa.get("clean_phases")
    phase_map = sa.get("phases")
    if (
        (isinstance(clean_phase_expectations, dict) and clean_phase_expectations)
        or (isinstance(phase_map, dict) and phase_map)
    ):
        seq = result.get("update_sequence")
        records = (
            seq.get("phase_records")
            if isinstance(seq, dict) and isinstance(seq.get("phase_records"), list)
            else []
        )
        seen_phase_names: set[str] = set()
        seen_clean_phase_names: set[str] = set()
        for rec in records:
            if not isinstance(rec, dict):
                continue
            p_name = str(rec.get("phase_name") or "").strip()
            if p_name:
                seen_phase_names.add(p_name)
                if rec.get("fault_injection") is False:
                    seen_clean_phase_names.add(p_name)
            p_state = rec.get("semantic_state")
            if not isinstance(p_state, dict):
                signals = rec.get("signals")
                if isinstance(signals, dict) and isinstance(
                    signals.get("semantic_state"), dict
                ):
                    p_state = signals.get("semantic_state")
            if (
                isinstance(clean_phase_expectations, dict)
                and clean_phase_expectations
                and rec.get("fault_injection") is False
            ):
                p_fail, p_obs = _evaluate_scope_expectations_on_state(
                    p_state,
                    clean_phase_expectations,
                    "clean_phases",
                    phase_name=p_name or None,
                )
                failures.extend(p_fail)
                observation_failures.extend(p_obs)
            if isinstance(phase_map, dict) and p_name in phase_map:
                p_exp = phase_map[p_name]
                if isinstance(p_exp, dict) and p_exp:
                    p_fail, p_obs = _evaluate_scope_expectations_on_state(
                        p_state,
                        p_exp,
                        "phases.{}".format(p_name),
                        phase_name=p_name,
                    )
                    failures.extend(p_fail)
                    observation_failures.extend(p_obs)

        is_control_row = bool(
            result.get("is_control")
            or str(result.get("fault_type") or "").strip().lower() == "control"
        )
        seq_executed_phases: set[str] = set()
        seq_clean_phases: List[str] = []
        if isinstance(seq, dict):
            raw_seq_phases = seq.get("phases")
            if isinstance(raw_seq_phases, list):
                for item in raw_seq_phases:
                    token = str(item or "").strip()
                    if token:
                        seq_executed_phases.add(token)
            raw_seq_clean = seq.get("clean_phases")
            if isinstance(raw_seq_clean, list):
                for item in raw_seq_clean:
                    token = str(item or "").strip()
                    if token:
                        seq_executed_phases.add(token)
                        if token not in seq_clean_phases:
                            seq_clean_phases.append(token)
            raw_fault_phase = str(seq.get("fault_phase") or "").strip()
            if raw_fault_phase:
                seq_executed_phases.add(raw_fault_phase)
        profile_phases: List[str] = []
        profile_clean_phases: List[str] = []
        for phase_cfg in getattr(profile, "update_sequence", None) or ():
            pname_cfg = str(getattr(phase_cfg, "name", "") or "").strip()
            if not pname_cfg:
                continue
            if pname_cfg not in profile_phases:
                profile_phases.append(pname_cfg)
            if not bool(getattr(phase_cfg, "fault_injection", False)):
                if pname_cfg not in profile_clean_phases:
                    profile_clean_phases.append(pname_cfg)

        if isinstance(phase_map, dict):
            for raw_expected_phase, p_exp in phase_map.items():
                if not (isinstance(p_exp, dict) and p_exp):
                    continue
                expected_phase = str(raw_expected_phase or "").strip()
                if not expected_phase or expected_phase in seen_phase_names:
                    continue
                phase_required = bool(
                    is_control_row
                    or expected_phase in seq_executed_phases
                    or (isinstance(seq, dict) and expected_phase in profile_phases)
                )
                if phase_required:
                    observation_failures.append(
                        {
                            "scope": "phases.{}".format(expected_phase),
                            "phase_name": expected_phase,
                            "path": "phases.{}".format(expected_phase),
                            "expected": "phase record for '{}'".format(expected_phase),
                            "actual": "<missing phase record>",
                            "reason": "missing_phase_record",
                        }
                    )

        if isinstance(clean_phase_expectations, dict) and clean_phase_expectations:
            required_clean_phases = (
                seq_clean_phases
                if seq_clean_phases
                else (
                    profile_clean_phases
                    if (is_control_row or isinstance(seq, dict))
                    else []
                )
            )
            for clean_phase_name in required_clean_phases:
                if clean_phase_name not in seen_clean_phase_names:
                    observation_failures.append(
                        {
                            "scope": "clean_phases",
                            "phase_name": clean_phase_name,
                            "path": "clean_phases.{}".format(clean_phase_name),
                            "expected": "clean phase record for '{}'".format(clean_phase_name),
                            "actual": "<missing phase record>",
                            "reason": "missing_phase_record",
                        }
                    )

    return failures, observation_failures


def _evaluate_state_probe_contract(
    result: Dict[str, Any],
    profile: ProfileConfig,
) -> List[Dict[str, Any]]:
    failures: List[Dict[str, Any]] = []
    if (
        (getattr(profile, "invariant_config", {}) or {}).get("semantic_state_stage")
        == "fault_snapshot"
        and result.get("fault_injected")
        and not isinstance(result.get("fault_semantic_state"), dict)
    ):
        failures.append(
            {
                "scope": "contract",
                "contract": "invariant_config.semantic_state_stage",
                "path": "fault_semantic_state",
                "expected": "present",
                "actual": "<missing>",
            }
        )
    if getattr(profile, "state_probe", None) is None:
        return failures
    required_paths = list(getattr(profile.state_probe, "required_paths", []) or [])
    if not required_paths:
        return failures
    for path in required_paths:
        actual = _lookup_result_path(result, path)
        if actual is _MISSING:
            failures.append(
                {
                    "scope": "contract",
                    "contract": "state_probe.required_paths",
                    "path": path,
                    "expected": "present",
                    "actual": "<missing>",
                }
            )
    return failures


def _slot_validity_from_boot_slot(boot_slot: Optional[str]) -> Dict[str, bool]:
    token = str(boot_slot or "").strip().lower()
    slot_a_names = {"exec", "primary", "slot_a", "slot0", "a"}
    slot_b_names = {"staging", "secondary", "slot_b", "slot1", "b"}
    return {
        "slot_a_valid": token in slot_a_names,
        "slot_b_valid": token in slot_b_names,
    }


def _derive_runtime_pre_state(
    result: Dict[str, Any],
    control_result: Optional[Dict[str, Any]],
    profile: ProfileConfig,
) -> Optional[Dict[str, Any]]:
    explicit = result.get("pre_state")
    if isinstance(explicit, dict):
        return explicit
    if not isinstance(control_result, dict):
        return None
    if not result.get("is_control"):
        control_semantic = _result_state_payload(control_result)
        if isinstance(control_semantic, dict):
            return control_semantic
    expected_outcome = getattr(profile.expect, "control_outcome", "success") or "success"
    eff_outcome, eff_slot = _effective_boot_result(control_result)
    if eff_outcome != expected_outcome:
        return None
    derived = _slot_validity_from_boot_slot(eff_slot)
    if not any(derived.values()):
        derived["slot_a_valid"] = True
    derived["derived_from"] = "control_result"
    derived["control_boot_slot"] = control_result.get("boot_slot")
    derived["control_boot_outcome"] = control_result.get("boot_outcome")
    return derived


def check_write_order_constraints(
    trace: List[Dict[str, Any]],
    constraints: List[Any],
) -> List[Dict[str, Any]]:
    """Check write-order constraints against a calibration write trace.

    Each constraint specifies a ``first`` region that must be written before
    a ``then`` region.  When ``bidirectional`` is True, the constraint passes
    if either region completes all its writes before the other region's first
    write -- i.e., one region is fully written before the other starts,
    regardless of direction.  Only violates when writes are interleaved.
    Returns a list of violation dicts (empty = all OK).
    """
    violations: List[Dict[str, Any]] = []
    for c in constraints:
        first_start = c.first_start
        first_end = first_start + c.first_size
        then_start = c.then_start
        then_end = then_start + c.then_size
        bidirectional = getattr(c, "bidirectional", False)

        first_min: Optional[int] = None
        first_max: Optional[int] = None
        then_min: Optional[int] = None
        then_max: Optional[int] = None

        for entry in trace:
            addr = entry.get("flash_offset", 0)
            idx = entry.get("write_index", 0)
            if first_start <= addr < first_end:
                if first_min is None or idx < first_min:
                    first_min = idx
                if first_max is None or idx > first_max:
                    first_max = idx
            if then_start <= addr < then_end:
                if then_min is None or idx < then_min:
                    then_min = idx
                if then_max is None or idx > then_max:
                    then_max = idx

        if first_min is None and then_min is None:
            continue
        if then_min is None:
            continue
        if first_min is None:
            if bidirectional:
                # Only one region written -- no interleaving possible.
                continue
            violations.append({
                "label": c.label,
                "status": "violated",
                "reason": "first region never written, then region written at index {}".format(then_min),
                "first_write_index": None,
                "then_write_index": then_min,
            })
            continue

        if bidirectional:
            # Pass if either region completes before the other starts.
            first_before_then = first_max <= then_min  # type: ignore[operator]
            then_before_first = then_max <= first_min  # type: ignore[operator]
            if not first_before_then and not then_before_first:
                violations.append({
                    "label": c.label,
                    "status": "violated",
                    "reason": (
                        "bidirectional: writes are interleaved "
                        "(first region [{}-{}], then region [{}-{}])".format(
                            first_min, first_max, then_min, then_max
                        )
                    ),
                    "first_write_index": first_min,
                    "then_write_index": then_min,
                })
        else:
            if then_min < first_min:
                violations.append({
                    "label": c.label,
                    "status": "violated",
                    "reason": "then region written at index {} before first region at {}".format(
                        then_min, first_min
                    ),
                    "first_write_index": first_min,
                    "then_write_index": then_min,
                })
    return violations


def _evaluate_invariants(
    result: Dict[str, Any],
    profile: ProfileConfig,
    pre_state: Optional[Dict[str, Any]] = None,
    repo_root: Optional[Path] = None,
    write_spans: Optional[List[Tuple[int, int]]] = None,
    control_state: Optional[Dict[str, Any]] = None,
    control_cycle_count: Optional[int] = None,
) -> List[Dict[str, Any]]:
    if not profile.invariants:
        return []
    effective_root = repo_root or REPO_ROOT
    provider_paths = [
        profile.resolve_path(effective_root, provider_path)
        for provider_path in getattr(profile, "invariant_providers", []) or []
    ]
    invariant_fns = resolve_invariants(
        profile.invariants,
        provider_paths=provider_paths,
    )
    signals = result.get("signals")
    elapsed_virtual_time_s: Optional[float] = None
    if isinstance(signals, dict):
        emulated = signals.get("phase2_emulated_s")
        if emulated is not None:
            try:
                elapsed_virtual_time_s = float(emulated)
            except (TypeError, ValueError):
                elapsed_virtual_time_s = None
    # Decode multi-fault sequence from fault_type if present.
    fault_sequence: Optional[List[int]] = None
    fault_type = result.get("fault_type", "")
    if isinstance(fault_type, str) and fault_type.startswith("mf:"):
        try:
            fault_sequence = decode_multi_fault_sequence(fault_type)
        except (ValueError, TypeError):
            fault_sequence = None
    invariant_config = getattr(profile, "invariant_config", {}) or {}
    semantic_stage = invariant_config.get("semantic_state_stage", "final")
    invariant_state = _result_state_payload(result)
    result_signals = result.get("signals") if isinstance(result.get("signals"), dict) else {}
    invariant_signals = dict(result_signals)
    if isinstance(invariant_state, dict):
        invariant_signals.setdefault("semantic_state", invariant_state)
    if semantic_stage == "fault_snapshot":
        staged = result.get("fault_semantic_state")
        if isinstance(staged, dict):
            invariant_state = staged
            # Generic invariants that consume result_signals rather than
            # FaultResult.nvm_state see the same selected stage.
            invariant_signals["semantic_state"] = staged

    fault_result = FaultResult(
        fault_at=int(result.get("fault_at", 0)),
        boot_outcome=str(result.get("boot_outcome", "unknown")),
        boot_slot=result.get("boot_slot"),
        nvm_state=invariant_state,
        raw_log="",
        is_control=bool(result.get("is_control", False)),
        elapsed_virtual_time_s=elapsed_virtual_time_s,
        fault_sequence=fault_sequence,
    )
    boot_register_values = getattr(
        profile.success_criteria, "boot_register_values", None
    ) or None
    extra_invariant_kwargs: Dict[str, Any] = {}
    profile_update_seq = getattr(profile, "update_sequence", None) or ()
    if profile_update_seq:
        extra_invariant_kwargs["update_sequence_phases"] = [
            {
                "name": str(getattr(p, "name", "") or "").strip(),
                "fault_injection": bool(getattr(p, "fault_injection", False)),
            }
            for p in profile_update_seq
            if str(getattr(p, "name", "") or "").strip()
        ]
    violations = run_invariants(
        fault_result,
        invariant_fns,
        pre_state=pre_state,
        control_state=control_state,
        control_cycle_count=control_cycle_count,
        write_log=result.get("write_log"),
        write_spans=write_spans,
        partition_ranges=_profile_partition_ranges(profile),
        write_width=profile.memory.write_granularity,
        multi_boot_analysis=result.get("multi_boot_analysis"),
        boot_cycles=result.get("boot_cycles"),
        invariant_config=invariant_config,
        boot_register_values=boot_register_values,
        result_signals=invariant_signals,
        result_dict=result,
        **extra_invariant_kwargs,
    )
    violation_dicts = []
    for v in violations:
        vd: Dict[str, Any] = {
            "name": v.invariant_name,
            "description": v.description,
            "details": v.details,
        }
        if isinstance(v.details, dict) and v.details.get("finding_code"):
            vd["finding"] = v.details.get("finding_code")
        if semantic_stage == "fault_snapshot" and isinstance(result.get("fault_semantic_state"), dict):
            vd["semantic_state_stage"] = "fault_snapshot"
        if fault_sequence is not None:
            vd["fault_sequence"] = fault_sequence
        violation_dicts.append(vd)
    return violation_dicts


def _marker_actually_written(signals: Dict[str, Any]) -> bool:
    """Determine if firmware actually wrote its success marker.

    The 'marker_ok' signal defaults to True when no content criterion is
    configured (no marker address, no image hash).  For metadata_delta
    'when=marker_written' checks we need to know if the marker was
    *actually* written, not just whether content criteria were skipped.
    """
    # If an image hash was computed, use that as the authoritative signal.
    hash_match = str(signals.get("image_hash_match", "") or "").strip().lower()
    if hash_match and hash_match not in ("", "skipped", "unknown"):
        return True
    if hash_match == "unknown":
        return False
    # If a marker address was configured, check whether the actual marker
    # value is non-zero (the default/unconfigured state emits '0x00000000').
    marker_actual = signals.get("marker_actual")
    if marker_actual is not None:
        try:
            val = int(str(marker_actual), 0)
        except (ValueError, TypeError):
            val = 0
        if val != 0:
            return bool(signals.get("marker_ok", False))
    # No content criterion was configured.
    return False


def _evaluate_metadata_delta(
    result: Dict[str, Any],
    profile: ProfileConfig,
) -> List[Dict[str, Any]]:
    """Re-evaluate metadata_delta assertions from result signals.

    The RESC harness attaches metadata_delta_violations during execution,
    but this function can re-check from signals when post-processing
    results outside of Renode (e.g. in unit tests or report regeneration).

    Only runs when the profile has metadata_delta.enabled and the result
    contains metadata_delta signal data.

    Note: metadata_delta is only populated by execute/trace-replay fault
    runners.  State-mode, instruction-skip, and hook-fault runners do not
    capture metadata snapshots, so this function will return [] for those
    result types (no metadata_delta signals present).
    """
    fs = getattr(profile, "fault_sweep", None)
    if fs is None:
        return []
    md = getattr(fs, "metadata_delta", None)
    if md is None or not md.enabled or not md.fields:
        return []
    signals = result.get("signals")
    if not isinstance(signals, dict):
        return []
    md_signals = signals.get("metadata_delta")
    if not isinstance(md_signals, dict):
        return []

    # Determine if firmware actually wrote its success marker.
    # marker_ok defaults to True when no content criterion is configured,
    # which does NOT mean the marker was written.  Check whether a content
    # criterion was actively verified.
    marker_written = _marker_actually_written(signals)
    violations: List[Dict[str, Any]] = []
    for field in md.fields:
        name = field.name
        delta_key = name + "_delta"
        delta = md_signals.get(delta_key)
        if delta is None:
            continue

        when = field.when or "always"
        if when == "marker_written" and not marker_written:
            continue
        if when == "marker_not_written" and marker_written:
            continue

        # Retrieve pre/post values from signals for schema parity with
        # the RESC-side evaluate_metadata_delta which includes them.
        pre_value = md_signals.get(name + "_pre")
        post_value = md_signals.get(name + "_post")

        violation = None
        if field.min_delta is not None and delta < field.min_delta:
            if "boot_count" in name:
                category = "boot_count_suppressed"
            elif "rollback" in name or "version" in name:
                category = "rollback_floor_decreased"
            else:
                category = "metadata_delta_below_min"
            violation = {
                "field": name,
                "address": "0x{:08X}".format(field.address),
                "pre_value": pre_value,
                "post_value": post_value,
                "delta": delta,
                "min_delta": field.min_delta,
                "max_delta": field.max_delta,
                "when": when,
                "finding_category": category,
            }
        elif field.max_delta is not None and delta > field.max_delta:
            if "boot_count" in name:
                category = "boot_count_exhausted"
            else:
                category = "metadata_delta_above_max"
            violation = {
                "field": name,
                "address": "0x{:08X}".format(field.address),
                "pre_value": pre_value,
                "post_value": post_value,
                "delta": delta,
                "min_delta": field.min_delta,
                "max_delta": field.max_delta,
                "when": when,
                "finding_category": category,
            }
        if violation is not None:
            violations.append(violation)
    return violations


def annotate_result_checks(
    results: List[Dict[str, Any]],
    profile: ProfileConfig,
    repo_root: Optional[Path] = None,
    write_spans: Optional[List[Tuple[int, int]]] = None,
) -> None:
    control_result: Optional[Dict[str, Any]] = None
    for candidate in results:
        if candidate.get("is_control"):
            control_result = candidate
    report_marks = bool(
        getattr(profile.fault_sweep, "report_uncorrectable_marks", False)
    )
    for result in results:
        if report_marks:
            _annotate_uncorrectable_marks(result, profile)
        signals = result.get("signals")
        if isinstance(signals, dict) and signals.get("matched_image") is not None:
            result["matched_image"] = signals.get("matched_image")
        if isinstance(signals, dict) and signals.get("matched_allowed_image") is not None:
            result["matched_allowed_image"] = signals.get("matched_allowed_image")
        if isinstance(signals, dict) and signals.get("previous_image_evidence") is not None:
            result["previous_image_evidence"] = signals.get("previous_image_evidence")
        if isinstance(signals, dict) and isinstance(signals.get("success_checks"), dict):
            result.setdefault("criteria_observations", signals["success_checks"])
            result["success_checks"] = signals["success_checks"]
        if isinstance(signals, dict) and isinstance(
            signals.get("approved_image_running"), dict
        ):
            result["approved_image_running"] = signals.get(
                "approved_image_running"
            )
        effective_outcome, _ = _effective_boot_result(result)
        if str(effective_outcome or "").strip().lower() == "infra_error":
            result["infrastructure_error"] = True
            mba = result.get("multi_boot_analysis")
            details = mba if isinstance(mba, dict) else {}
            if not details:
                cycles = result.get("boot_cycles")
                if isinstance(cycles, list):
                    details = next(
                        (
                            cycle for cycle in cycles
                            if isinstance(cycle, dict)
                            and (
                                cycle.get("infrastructure_error")
                                or str(cycle.get("boot_outcome") or "")
                                .strip()
                                .lower()
                                == "infra_error"
                            )
                        ),
                        {},
                    )
            result.setdefault(
                "error_kind",
                details.get("error_kind", "runfor_infrastructure_error"),
            )
            result.setdefault(
                "error",
                details.get("error", "RunFor infrastructure error"),
            )
            for field in ("error_pc", "error_peripheral"):
                if details.get(field) is not None:
                    result.setdefault(field, details[field])
            _finalize_result_status(
                result,
                allow_followup_timeout=bool(
                    getattr(profile, "allow_followup_timeout", False)
                ),
            )
            continue
        contract_observation_failures = _evaluate_state_probe_contract(result, profile)
        semantic_failures, observation_failures = _evaluate_semantic_assertions(
            result, profile
        )
        if semantic_failures:
            result["semantic_assertion_failures"] = semantic_failures
        combined_observation_failures = contract_observation_failures + observation_failures
        if combined_observation_failures:
            result["semantic_observation_failures"] = combined_observation_failures
        pre_state = _derive_runtime_pre_state(result, control_result, profile)
        if pre_state is not None:
            result["pre_state"] = pre_state
        invariant_failures = _evaluate_invariants(
            result,
            profile,
            pre_state=pre_state,
            control_state=(
                _result_state_payload(control_result)
                if isinstance(control_result, dict)
                else None
            ),
            control_cycle_count=(
                _result_cycle_count(control_result)
                if isinstance(control_result, dict)
                else None
            ),
            repo_root=repo_root,
            write_spans=write_spans,
        )
        if invariant_failures:
            result["invariant_violations"] = invariant_failures
            evaluation_errors = [
                failure
                for failure in invariant_failures
                if failure.get("name") == "invariant_evaluation_error"
            ]
            if evaluation_errors:
                result["invariant_evaluation_errors"] = evaluation_errors
                result["infrastructure_error"] = True
                result["error_kind"] = "invariant_evaluation_error"
        # Metadata delta: only re-evaluate if not already annotated by RESC.
        if not result.get("metadata_delta_violations"):
            md_failures = _evaluate_metadata_delta(result, profile)
            if md_failures:
                result["metadata_delta_violations"] = md_failures
        _finalize_result_status(
            result,
            allow_followup_timeout=bool(
                getattr(profile, "allow_followup_timeout", False)
            ),
        )

# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Compare a reproducer bundle's recovery boot with the report row it was exported from.

A bundle carries this file under ``checks/scripts/`` together with the check
modules it imports.  ``run.sh`` runs it after Renode has written
``result.json``.  It evaluates the profile's invariants (state relations are
one of them), semantic assertions and state-probe contract on the bundle's own
observation with the functions the sweep uses, lists the failed memory checks
the reproducer recorded, and compares all of them and the boot outcome with
the failures the report row recorded.

The exporter runs the same file with ``--dry-run`` to find out which of the
profile's checks give the row's recorded result from the data a bundle
observes.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

# The check modules sit next to this file, in a checkout and in a bundle.
_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

CHECKS_DIR_NAME = "checks"

# Fields of a violation's details that say which rule failed, not what was read.
_IDENTITY_DETAIL_FIELDS = ("relation", "group", "field", "path", "slot", "check")
_METADATA_DETAIL_FIELDS = frozenset({"finding", "finding_code", "finding_codes"})
# Volatile per-run / fault-identity telemetry keys ignored when comparing custom invariant details.
_VOLATILE_DETAIL_FIELDS = frozenset({
    "fault_at",
    "fault_type",
    "fault_address",
    "fault_sequence",
    "operation_kind",
    "wall_time_s",
    "elapsed_s",
    "duration_s",
    "timestamp",
    "raw_log",
})
# Explicit canonical evidence keys honored ahead of arbitrary details fields.
_EXPLICIT_EVIDENCE_DETAIL_FIELDS = ("evidence", "observed")
# Built-in invariants whose existing details contracts are handled explicitly
# (or omitted when their details carry sweep-only telemetry).
_BUILTIN_INVARIANT_NAMES = frozenset({
    "at_least_one_bootable",
    "boot_matches_metadata",
    "metadata_single_fault_consistency",
    "no_oob_writes",
    "slot_integrity",
    "multi_boot_converges",
    "successful_rollback",
    "metadata_seq_monotonic",
    "slot_hash_consistent",
    "rollback_version_bounded",
    "no_unauthorized_state_promotion",
    "boot_registers_match",
    "boot_target_matches_metadata",
    "last_known_good_preserved",
    "atomic_state_groups",
    "stimulus_completion",
    "reference_state_atomicity",
    "monotonic_state_fields",
    "state_relations",
    "transaction_state_isolation",
    "success_implies_effect",
    "persistent_state_fail_closed",
    "zephyr_fcb_durability",
    "invariant_evaluation_error",
})
_MEMORY_CHECK_IDENTITY_FIELDS = ("index", "address", "op", "expected", "mask", "symbol", "image")
# Signals of a sweep row that a bundle's recovery boot also records.
BUNDLE_SIGNAL_FIELDS = (
    "success_checks",
    "matched_image",
    "matched_allowed_image",
    "uncorrectable_read",
    "uncorrectable_words_at_fault",
)

KIND_INVARIANT = "invariant"
KIND_STATE_RELATION = "state_relation"
KIND_SEMANTIC_ASSERTION = "semantic_assertion"
KIND_SEMANTIC_OBSERVATION = "semantic_observation"
KIND_MEMORY_CHECK = "memory_check"
KIND_UNCORRECTABLE_CUT_WORD = "uncorrectable_cut_word"

UNCORRECTABLE_CUT_WORD_FINDING = "uncorrectable_read_of_cut_word"

_KIND_LABELS = {
    KIND_INVARIANT: "invariant",
    KIND_STATE_RELATION: "state relation",
    KIND_SEMANTIC_ASSERTION: "semantic assertion",
    KIND_SEMANTIC_OBSERVATION: "semantic observation",
    KIND_MEMORY_CHECK: "memory check",
    KIND_UNCORRECTABLE_CUT_WORD: "uncorrectable cut-word read",
}


def failure_key(failure: Dict[str, Any]) -> str:
    """The identity two failures share when the same check failed."""
    return json.dumps(
        {name: value for name, value in failure.items() if name not in ("description", "observed")},
        sort_keys=True,
    )


def evidence_key(failure: Dict[str, Any]) -> str:
    """Identity plus the values the failed check read."""
    return json.dumps(
        {name: value for name, value in failure.items() if name != "description"},
        sort_keys=True,
    )


def _normalize_evidence_value(value: Any, *, sort_top_list: bool = False) -> Any:
    """Canonicalize structured invariant evidence for deterministic comparison.

    Dict keys are sorted recursively. Top-level evidence lists (such as
    ``after_cut``, ``after_repeat``, and ``evidence``) and any list whose
    elements are all mappings are sorted by their canonical JSON representation
    so discovery order does not cause false mismatches. Ordered sequences of
    scalars preserve element order.
    """
    if isinstance(value, dict):
        return {
            str(key): _normalize_evidence_value(val)
            for key, val in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if isinstance(value, (set, frozenset)):
        normalized_set = [_normalize_evidence_value(item) for item in value]
        return sorted(
            normalized_set,
            key=lambda item: json.dumps(item, sort_keys=True, default=str),
        )
    if isinstance(value, (list, tuple)):
        normalized_list = [_normalize_evidence_value(item) for item in value]
        if sort_top_list or (
            normalized_list
            and all(isinstance(item, dict) for item in normalized_list)
        ):
            return sorted(
                normalized_list,
                key=lambda item: json.dumps(item, sort_keys=True, default=str),
            )
        return normalized_list
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    return value


def invariant_failures(violations: Any) -> List[Dict[str, Any]]:
    failures: List[Dict[str, Any]] = []
    for item in violations or ():
        if not isinstance(item, dict):
            continue
        details = item.get("details") if isinstance(item.get("details"), dict) else {}
        name = str(item.get("name") or "")
        failure: Dict[str, Any] = {
            "kind": KIND_STATE_RELATION if name == "state_relations" else KIND_INVARIANT,
            "name": name,
        }
        finding = item.get("finding") or details.get("finding_code")
        if finding:
            failure["finding"] = str(finding)
        for field in _IDENTITY_DETAIL_FIELDS:
            value = details.get(field)
            if isinstance(value, (str, int)) and not isinstance(value, bool):
                failure[field] = value
        issues = details.get("issues")
        if isinstance(issues, list):
            codes = sorted(
                str(issue.get("finding_code"))
                for issue in issues
                if isinstance(issue, dict) and issue.get("finding_code")
            )
            if codes:
                failure["issue_findings"] = codes
        # 1. State relation operands defined by the profile.
        for field in ("observed_operands", "observed_tuple"):
            if name == "state_relations" and field in details:
                failure["observed"] = details[field]
        # 2. Staged list evidence (used by reference_state_atomicity and compatible checks).
        staged_evidence = {}
        for field in ("after_cut", "after_repeat"):
            values = details.get(field)
            if not isinstance(values, list):
                continue
            staged_evidence[field] = _normalize_evidence_value(
                values, sort_top_list=True
            )
        if staged_evidence:
            failure["observed"] = staged_evidence
        # 3. Explicit canonical evidence key (details["evidence"] or details["observed"]).
        if "observed" not in failure:
            for field in _EXPLICIT_EVIDENCE_DETAIL_FIELDS:
                if field in details:
                    failure["observed"] = _normalize_evidence_value(
                        details[field], sort_top_list=(field == "evidence")
                    )
                    break
        # 4. For custom invariants without an explicit evidence key, normalize and
        # compare all remaining non-metadata, non-volatile keys in details.
        if "observed" not in failure and name not in _BUILTIN_INVARIANT_NAMES:
            custom_evidence: Dict[str, Any] = {}
            for key in sorted(details, key=str):
                key_str = str(key)
                if (
                    key_str in _METADATA_DETAIL_FIELDS
                    or key_str in _VOLATILE_DETAIL_FIELDS
                    or (key_str in _IDENTITY_DETAIL_FIELDS and key_str in failure)
                ):
                    continue
                custom_evidence[key_str] = _normalize_evidence_value(details[key])
            if custom_evidence:
                failure["observed"] = custom_evidence
        failure["description"] = str(item.get("description") or "")
        failures.append(failure)
    return failures


def semantic_failures(row: Dict[str, Any]) -> List[Dict[str, Any]]:
    failures: List[Dict[str, Any]] = []
    for field, kind in (
        ("semantic_assertion_failures", KIND_SEMANTIC_ASSERTION),
        ("semantic_observation_failures", KIND_SEMANTIC_OBSERVATION),
    ):
        for item in row.get(field) or ():
            if not isinstance(item, dict):
                continue
            failure: Dict[str, Any] = {"kind": kind}
            for name in ("scope", "contract", "path", "expected"):
                if item.get(name) is not None:
                    failure[name] = item[name]
            if "actual" in item:
                failure["observed"] = item["actual"]
            failure["description"] = "{} expected {!r}, got {!r}".format(
                item.get("path"), item.get("expected"), item.get("actual")
            )
            failures.append(failure)
    return failures


def memory_check_failures(row: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Failed memory checks of a sweep row or of a bundle's result."""
    signals = row.get("signals") if isinstance(row.get("signals"), dict) else {}
    checks = row.get("failed_memory_checks")
    if checks is None:
        checks = signals.get("failed_memory_checks")
    if checks is None:
        observations = row.get("success_checks") or signals.get("success_checks")
        observed = observations.get("memory_checks") if isinstance(observations, dict) else None
        checks = [
            check for check in observed or ()
            if isinstance(check, dict) and not check.get("ok")
        ]
    failures: List[Dict[str, Any]] = []
    for check in checks or ():
        if not isinstance(check, dict):
            continue
        failure: Dict[str, Any] = {"kind": KIND_MEMORY_CHECK}
        for name in _MEMORY_CHECK_IDENTITY_FIELDS:
            if check.get(name) is not None:
                failure[name] = check[name]
        if check.get("error"):
            failure["read_error"] = True
        elif check.get("actual") is not None:
            failure["observed"] = check["actual"]
        failure["description"] = str(
            check.get("summary")
            or "actual {}".format(check.get("actual_hex", check.get("actual")))
        )
        failures.append(failure)
    return failures


def cycle_memory_check_failures(row: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Failed memory checks, attributed to their boot cycle when available.

    Older reports and single-boot results have no ``boot_cycles`` list.  Keep
    their established top-level interpretation.  Multi-boot rows must not use
    the top-level fields because the audit and standalone reproducer expose
    different cycles there.
    """
    if "boot_cycles" not in row:
        return memory_check_failures(row)
    cycles = row["boot_cycles"]
    if not isinstance(cycles, list):
        raise ValueError("boot_cycles must be a list when present")

    failures: List[Dict[str, Any]] = []
    for index, cycle in enumerate(cycles):
        if not isinstance(cycle, dict):
            raise ValueError("boot_cycles[{}] must be a mapping".format(index))
        for failure in memory_check_failures(cycle):
            failures.append(dict(failure, boot_cycle=index))
    return failures


def _is_unspecific_memory_failure(failure: Dict[str, Any]) -> bool:
    return failure.get("kind") == KIND_MEMORY_CHECK and "index" not in failure and "address" not in failure


def _format_cut_word_address(value: Any) -> Optional[str]:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    try:
        parsed = int(value, 0) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        return None
    return "0x{:08X}".format(parsed)


def uncorrectable_cut_word_failures(row: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Per-cycle uncorrectable cut-word read attribution recorded on a row."""
    cycles = row.get("boot_cycles")
    per_cycle: Dict[int, Optional[str]] = {}
    row_address = _format_cut_word_address(row.get("finding_address"))
    row_has_finding = (
        row.get("finding_class") == UNCORRECTABLE_CUT_WORD_FINDING
        or UNCORRECTABLE_CUT_WORD_FINDING in (row.get("finding_codes") or ())
    )
    if isinstance(cycles, list) and cycles:
        for index, cycle in enumerate(cycles):
            if not isinstance(cycle, dict):
                continue
            if (
                cycle.get("finding_class") == UNCORRECTABLE_CUT_WORD_FINDING
                or UNCORRECTABLE_CUT_WORD_FINDING in (cycle.get("finding_codes") or ())
            ):
                cycle_idx = int(cycle.get("cycle", index))
                addr = _format_cut_word_address(cycle.get("finding_address")) or row_address
                per_cycle[cycle_idx] = addr
        raw_cycles = row.get("uncorrectable_cut_word_cycles")
        if isinstance(raw_cycles, list):
            for raw_cycle in raw_cycles:
                if isinstance(raw_cycle, int) and not isinstance(raw_cycle, bool):
                    per_cycle.setdefault(raw_cycle, row_address)
        if not per_cycle and row_has_finding:
            executed = [
                int(cycle.get("cycle", index))
                for index, cycle in enumerate(cycles)
                if isinstance(cycle, dict)
                and str(cycle.get("boot_outcome") or "").strip().lower()
                not in {"skipped", "unreached", ""}
            ]
            for cycle_idx in (executed or [0]):
                per_cycle[cycle_idx] = row_address
    else:
        raw_cycles = row.get("uncorrectable_cut_word_cycles")
        if isinstance(raw_cycles, list) and raw_cycles:
            for raw_cycle in raw_cycles:
                if isinstance(raw_cycle, int) and not isinstance(raw_cycle, bool):
                    per_cycle[raw_cycle] = row_address
        elif row_has_finding:
            per_cycle[0] = row_address

    failures: List[Dict[str, Any]] = []
    for cycle_idx, addr in sorted(per_cycle.items()):
        failure: Dict[str, Any] = {
            "kind": KIND_UNCORRECTABLE_CUT_WORD,
            "finding": UNCORRECTABLE_CUT_WORD_FINDING,
            "boot_cycle": cycle_idx,
        }
        if addr is not None:
            failure["observed"] = addr
            failure["description"] = (
                "hard_fault after reading cut word {} (boot cycle {})".format(
                    addr, cycle_idx
                )
            )
        else:
            failure["description"] = (
                "hard_fault after reading cut word (boot cycle {})".format(cycle_idx)
            )
        failures.append(failure)
    return failures


def recorded_failures(row: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every failure of one row that a bundle is asked to observe again."""
    return (
        invariant_failures(row.get("invariant_violations"))
        + semantic_failures(row)
        + cycle_memory_check_failures(row)
        + uncorrectable_cut_word_failures(row)
    )


def describe_failure(failure: Dict[str, Any]) -> str:
    kind = _KIND_LABELS.get(str(failure.get("kind")), str(failure.get("kind")))
    if failure.get("kind") == KIND_MEMORY_CHECK:
        subject = "[{}] @ {}".format(failure.get("index"), failure.get("address"))
        if failure.get("image"):
            subject += " (image {})".format(failure["image"])
        if failure.get("boot_cycle") is not None:
            subject += " (boot cycle {})".format(failure["boot_cycle"])
    elif failure.get("kind") == KIND_UNCORRECTABLE_CUT_WORD:
        subject = str(failure.get("finding") or UNCORRECTABLE_CUT_WORD_FINDING)
        if failure.get("observed"):
            subject += " @ {}".format(failure["observed"])
        if failure.get("boot_cycle") is not None:
            subject += " (boot cycle {})".format(failure["boot_cycle"])
    elif failure.get("kind") == KIND_STATE_RELATION:
        subject = str(failure.get("relation") or failure.get("check") or failure.get("name"))
    elif failure.get("kind") == KIND_INVARIANT:
        subject = str(failure.get("name"))
        if failure.get("check"):
            subject += " ({})".format(failure["check"])
        if failure.get("finding"):
            subject += " [{}]".format(failure["finding"])
    else:
        subject = "{} {}".format(failure.get("scope"), failure.get("path"))
    text = "{} {}".format(kind, subject)
    if failure.get("description"):
        text += ": " + str(failure["description"])
    return text


def _profile_view(config: Dict[str, Any], root: Path, invariants: List[str]) -> SimpleNamespace:
    """The profile fields the sweep's check functions read, from a bundle's config."""
    required_paths = config.get("state_probe_required_paths")
    return SimpleNamespace(
        invariants=list(invariants),
        invariant_providers=list(config.get("invariant_providers") or ()),
        invariant_config=config.get("invariant_config") or {},
        ownership_plan=config.get("ownership_plan"),
        memory=SimpleNamespace(
            write_granularity=int(config.get("write_granularity") or 1),
            slots={
                name: SimpleNamespace(base=int(slot["base"]), size=int(slot["size"]))
                for name, slot in (config.get("slots") or {}).items()
            },
        ),
        success_criteria=SimpleNamespace(
            boot_register_values=config.get("boot_register_values"),
        ),
        semantic_assertions=config.get("semantic_assertions") or {},
        state_probe=(
            SimpleNamespace(required_paths=list(required_paths))
            if required_paths is not None else None
        ),
        resolve_path=lambda base, value: str(Path(base) / value),
    )


def bundle_observation(source: Dict[str, Any], inputs: Dict[str, Any]) -> Dict[str, Any]:
    """What a bundle observes, taken from a bundle result or from a sweep row.

    ``inputs`` are the row's identity and pre-fault state; they are not
    observed again.  Everything else comes from ``source``.
    """
    source_signals = source.get("signals") if isinstance(source.get("signals"), dict) else {}
    signals = {
        name: source_signals[name]
        for name in BUNDLE_SIGNAL_FIELDS
        if source_signals.get(name) is not None
    }
    cycles = source.get("boot_cycles") if isinstance(source.get("boot_cycles"), list) else []
    first_cycle = cycles[0] if cycles and isinstance(cycles[0], dict) else {}
    last_cycle = cycles[-1] if cycles and isinstance(cycles[-1], dict) else {}
    boot_outcome = source.get("boot_outcome")
    if boot_outcome is None:
        boot_outcome = first_cycle.get("boot_outcome", source.get("observed_outcome"))
    final_boot_outcome = source.get("final_boot_outcome")
    if final_boot_outcome is None:
        final_boot_outcome = last_cycle.get(
            "boot_outcome", source.get("observed_outcome", boot_outcome)
        )
    observation: Dict[str, Any] = {
        "fault_at": inputs.get("fault_at", 0),
        "fault_type": inputs.get("fault_type"),
        "is_control": False,
        "fault_injected": True,
        "boot_outcome": boot_outcome,
        "final_boot_outcome": final_boot_outcome,
        "boot_slot": source.get("boot_slot"),
        "signals": signals,
    }
    if inputs.get("operation_kind"):
        observation["operation_kind"] = inputs["operation_kind"]
    if "fault_address" in inputs:
        observation["fault_address"] = inputs["fault_address"]
    if isinstance(inputs.get("mram_fault_evidence"), dict):
        observation["mram_fault_evidence"] = dict(inputs["mram_fault_evidence"])
    if isinstance(inputs.get("recovery_state_search"), dict):
        observation["recovery_state_search"] = inputs["recovery_state_search"]
    if isinstance(inputs.get("pre_state"), dict):
        observation["pre_state"] = inputs["pre_state"]
    if isinstance(inputs.get("control_state"), dict):
        observation["control_state"] = inputs["control_state"]
    if inputs.get("control_cycle_count") is not None:
        observation["control_cycle_count"] = inputs["control_cycle_count"]
    if isinstance(inputs.get("update_sequence"), dict):
        observation["update_sequence"] = inputs["update_sequence"]
    if cycles:
        copied_cycles = []
        for cycle in cycles:
            if isinstance(cycle, dict):
                copied = dict(cycle)
                if isinstance(cycle.get("signals"), dict):
                    copied["signals"] = dict(cycle["signals"])
                copied_cycles.append(copied)
            else:
                copied_cycles.append(cycle)
        observation["boot_cycles"] = copied_cycles
    has_marked_in_signals = (
        "uncorrectable_words_at_fault" in signals
        or any(
            isinstance(cycle, dict)
            and isinstance(cycle.get("signals"), dict)
            and "uncorrectable_words_at_fault" in cycle["signals"]
            for cycle in cycles
        )
    )
    if not has_marked_in_signals:
        if isinstance(source.get("uncorrectable_words"), list) and source["uncorrectable_words"]:
            signals["uncorrectable_words_at_fault"] = list(source["uncorrectable_words"])
        elif (
            isinstance(inputs.get("uncorrectable_words_at_fault"), list)
            and inputs["uncorrectable_words_at_fault"]
        ):
            signals["uncorrectable_words_at_fault"] = list(inputs["uncorrectable_words_at_fault"])
    for stage in ("semantic_state", "fault_semantic_state", "stimulus_status"):
        if isinstance(source.get(stage), dict):
            observation[stage] = source[stage]
    return observation


def evaluate_checks(
    observation: Dict[str, Any],
    config: Dict[str, Any],
    root: Path,
    *,
    each_invariant: bool = False,
) -> Dict[str, Any]:
    """Run the configured checks on one observation.

    With ``each_invariant`` every configured invariant is evaluated on its own
    and reported under its name, whether or not the bundle will evaluate it.
    """
    from result_checks import (
        _evaluate_invariants,
        _evaluate_semantic_assertions,
        _evaluate_state_probe_contract,
    )

    def run_invariants(names: List[str]) -> List[Dict[str, Any]]:
        if not names:
            return []
        return _evaluate_invariants(
            dict(observation),
            _profile_view(config, root, names),
            pre_state=observation.get("pre_state"),
            control_state=observation.get("control_state"),
            control_cycle_count=observation.get("control_cycle_count"),
            repo_root=root,
        )

    profile = _profile_view(config, root, [])
    assertion_failures, missing = _evaluate_semantic_assertions(observation, profile)
    evaluated: Dict[str, Any] = {
        "semantic_assertion_failures": assertion_failures,
        "semantic_observation_failures": (
            _evaluate_state_probe_contract(observation, profile) + missing
        ),
    }
    if each_invariant:
        evaluated["invariants"] = {
            name: run_invariants([name]) for name in config.get("configured_invariants") or ()
        }
    else:
        evaluated["invariant_violations"] = run_invariants(list(config.get("invariants") or ()))
    return evaluated


def _annotate_bundle_cut_word(
    observation: Dict[str, Any],
    result: Dict[str, Any],
) -> Dict[str, Any]:
    """Recompute uncorrectable cut-word attribution from observed replay signals."""
    from result_checks import _annotate_uncorrectable_cut_word

    def _strip_cut_word_fields(target: Dict[str, Any]) -> None:
        if target.get("finding_class") == UNCORRECTABLE_CUT_WORD_FINDING:
            target.pop("finding_class", None)
            target.pop("finding_address", None)
        target.pop("uncorrectable_cut_word_cycles", None)
        if isinstance(target.get("finding_codes"), list):
            remaining_codes = [
                code for code in target["finding_codes"]
                if code != UNCORRECTABLE_CUT_WORD_FINDING
            ]
            if remaining_codes:
                target["finding_codes"] = remaining_codes
            else:
                target.pop("finding_codes", None)

    working = dict(observation)
    if isinstance(working.get("signals"), dict):
        working["signals"] = dict(working["signals"])
    _strip_cut_word_fields(working)
    if isinstance(working.get("boot_cycles"), list):
        clean_cycles = []
        for cycle in working["boot_cycles"]:
            if isinstance(cycle, dict):
                copied = dict(cycle)
                if isinstance(copied.get("signals"), dict):
                    copied["signals"] = dict(copied["signals"])
                _strip_cut_word_fields(copied)
                clean_cycles.append(copied)
            else:
                clean_cycles.append(cycle)
        working["boot_cycles"] = clean_cycles

    _annotate_uncorrectable_cut_word(working)

    _strip_cut_word_fields(result)
    if working.get("finding_class") == UNCORRECTABLE_CUT_WORD_FINDING:
        result["finding_class"] = working["finding_class"]
        if working.get("finding_address") is not None:
            result["finding_address"] = working["finding_address"]
        codes = list(result.get("finding_codes") or ())
        if UNCORRECTABLE_CUT_WORD_FINDING not in codes:
            codes.append(UNCORRECTABLE_CUT_WORD_FINDING)
        result["finding_codes"] = codes
    if working.get("uncorrectable_cut_word_cycles"):
        result["uncorrectable_cut_word_cycles"] = list(working["uncorrectable_cut_word_cycles"])
    if isinstance(result.get("boot_cycles"), list) and isinstance(working.get("boot_cycles"), list):
        for res_cycle, ann_cycle in zip(result["boot_cycles"], working["boot_cycles"]):
            if not isinstance(res_cycle, dict) or not isinstance(ann_cycle, dict):
                continue
            _strip_cut_word_fields(res_cycle)
            if ann_cycle.get("finding_class") == UNCORRECTABLE_CUT_WORD_FINDING:
                res_cycle["finding_class"] = ann_cycle["finding_class"]
                if ann_cycle.get("finding_address") is not None:
                    res_cycle["finding_address"] = ann_cycle["finding_address"]
                cycle_codes = list(res_cycle.get("finding_codes") or ())
                if UNCORRECTABLE_CUT_WORD_FINDING not in cycle_codes:
                    cycle_codes.append(UNCORRECTABLE_CUT_WORD_FINDING)
                res_cycle["finding_codes"] = cycle_codes
    return working


def observed_failures(
    result: Dict[str, Any],
    config: Dict[str, Any],
    root: Path,
    *,
    default_marked_words: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Failures of a bundle run: evaluated checks, memory checks, and cut-word attribution."""
    inputs = dict(config.get("row_inputs") or {})
    if default_marked_words and "uncorrectable_words_at_fault" not in inputs:
        inputs["uncorrectable_words_at_fault"] = list(default_marked_words)
    observation = bundle_observation(result, inputs)
    evaluated = evaluate_checks(observation, config, root)
    result["invariant_violations"] = evaluated["invariant_violations"]
    failures = invariant_failures(evaluated["invariant_violations"])
    for field, enabled in (
        ("semantic_assertion_failures", config.get("check_semantic_assertions")),
        ("semantic_observation_failures", config.get("check_semantic_observations")),
    ):
        if enabled:
            result[field] = evaluated[field]
            failures += semantic_failures({field: evaluated[field]})
    cut_word_failures: List[Dict[str, Any]] = []
    if config.get("check_uncorrectable_cut_word", True):
        annotated = _annotate_bundle_cut_word(observation, result)
        cut_word_failures = uncorrectable_cut_word_failures(annotated)
    return failures + cycle_memory_check_failures(result) + cut_word_failures


def compare_failures(
    expected: List[Dict[str, Any]],
    observed: List[Dict[str, Any]],
) -> Dict[str, List[Dict[str, Any]]]:
    """Split failures into recurred, changed, missing and unrecorded.

    ``changed`` holds recorded failures whose check failed again on other
    values than the row recorded, each with the values seen as ``observed_now``.
    """
    pool: Dict[str, List[Dict[str, Any]]] = {}
    for item in observed:
        pool.setdefault(failure_key(item), []).append(item)
    recurred: List[Dict[str, Any]] = []
    changed: List[Dict[str, Any]] = []
    missing: List[Dict[str, Any]] = []
    unmatched: List[Dict[str, Any]] = []
    # Pair equal values first so a changed value is reported only when no
    # observed failure of that check has the recorded value.
    for item in expected:
        candidates = pool.get(failure_key(item)) or []
        same = [other for other in candidates if evidence_key(other) == evidence_key(item)]
        if same:
            candidates.remove(same[0])
            recurred.append(item)
        else:
            unmatched.append(item)
    for item in unmatched:
        candidates = pool.get(failure_key(item)) or []
        if not candidates:
            missing.append(item)
            continue
        other = candidates.pop(0)
        if "observed" in item or "observed" in other:
            changed.append(dict(
                item,
                observed_now=other.get("observed"),
                description_now=other.get("description"),
            ))
        else:
            recurred.append(item)
    unrecorded = [item for items in pool.values() for item in items]
    # A row that says only "one or more memory checks failed" is met by any
    # failed memory check, and accounts for all of them.
    unspecific = [item for item in missing if _is_unspecific_memory_failure(item)]
    no_cycle = object()
    for item in unspecific:
        cycle = item.get("boot_cycle", no_cycle)
        matching = [
            other
            for other in unrecorded
            if other.get("kind") == KIND_MEMORY_CHECK
            and other.get("boot_cycle", no_cycle) == cycle
        ]
        if not matching:
            continue
        missing.remove(item)
        unrecorded = [
            other
            for other in unrecorded
            if not (
                other.get("kind") == KIND_MEMORY_CHECK
                and other.get("boot_cycle", no_cycle) == cycle
            )
        ]
        recurred.append(item)
    return {"recurred": recurred, "changed": changed, "missing": missing, "unrecorded": unrecorded}


def verify_bundle(bundle: Path, out=sys.stdout) -> int:
    meta = json.loads((bundle / "state" / "persistent_state.json").read_text(encoding="utf-8"))
    result_path = bundle / "result.json"
    result = json.loads(result_path.read_text(encoding="utf-8"))
    config = meta.get("result_checks") or {}
    expected = list(meta.get("expected_failures") or ())
    problems: List[str] = []

    observed_outcome = str(result.get("observed_outcome"))
    report_outcome = str(meta.get("report_outcome") or observed_outcome)
    if observed_outcome != report_outcome:
        problems.append(
            "observed outcome ({}) does not match report outcome ({})".format(
                observed_outcome, report_outcome
            )
        )
    if result.get("state_probe_error"):
        problems.append("the state probe failed: {}".format(result["state_probe_error"]))

    expected_cycles = list(meta.get("report_boot_cycles") or ())
    observed_cycles = list(result.get("boot_cycles") or ())
    if expected_cycles:
        if len(observed_cycles) != len(expected_cycles):
            problems.append(
                "observed {} boot cycle(s), report row has {}".format(
                    len(observed_cycles), len(expected_cycles)
                )
            )
        for index, (expected_cycle, observed_cycle) in enumerate(
            zip(expected_cycles, observed_cycles)
        ):
            expected_cycle_outcome = str(expected_cycle.get("boot_outcome"))
            observed_cycle_outcome = str(observed_cycle.get("boot_outcome"))
            if expected_cycle_outcome != observed_cycle_outcome:
                problems.append(
                    "boot cycle {} outcome ({}) does not match report ({})".format(
                        index, observed_cycle_outcome, expected_cycle_outcome
                    )
                )
    pstate_marked = (meta.get("persistent_state") or {}).get("uncorrectable_words")
    default_marked = list(pstate_marked) if isinstance(pstate_marked, list) else None
    observed = observed_failures(
        result,
        config,
        bundle / CHECKS_DIR_NAME,
        default_marked_words=default_marked,
    )
    comparison = compare_failures(expected, observed)
    unchecked_failures = list(meta.get("unchecked_failures") or ())
    expected_cut_word = [
        item for item in expected if item.get("kind") == KIND_UNCORRECTABLE_CUT_WORD
    ]
    if expected_cut_word and result.get("uncorrectable_read_logging_available") is False:
        problems.append(
            "uncorrectable cut-word read attribution could not be verified: "
            "read-address logging was unavailable during replay"
        )
        for item in expected_cut_word:
            note = "{}: read-address logging was unavailable during replay".format(
                describe_failure(item)
            )
            if note not in unchecked_failures:
                unchecked_failures.append(note)
    if comparison["changed"]:
        problems.append(
            "{} recorded failure(s) recurred on other values".format(len(comparison["changed"]))
        )
    if comparison["missing"]:
        problems.append(
            "{} recorded failure(s) were not observed".format(len(comparison["missing"]))
        )
    if comparison["unrecorded"]:
        problems.append(
            "{} observed failure(s) are not in the report row".format(len(comparison["unrecorded"]))
        )

    reproduced = not problems
    result["expected_failures"] = expected
    result["recurred_failures"] = comparison["recurred"]
    result["changed_failures"] = comparison["changed"]
    result["missing_failures"] = comparison["missing"]
    result["unrecorded_failures"] = comparison["unrecorded"]
    result["unchecked_failures"] = unchecked_failures
    result["matches_report"] = reproduced
    result_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def emit(line: str) -> None:
        out.write(line + "\n")

    emit("Observed outcome: {}".format(observed_outcome))
    emit("Expected outcome: {}".format(meta.get("expected_outcome") or "success"))
    emit("Report outcome: {}".format(report_outcome))
    for heading, items in (
        ("Recorded failures observed again", comparison["recurred"]),
        ("Recorded failures observed on other values", comparison["changed"]),
        ("Recorded failures not observed", comparison["missing"]),
        ("Observed failures not in the report row", comparison["unrecorded"]),
    ):
        emit("{} ({}):".format(heading, len(items)))
        for item in items:
            emit("  - " + describe_failure(item))
            if "observed_now" in item:
                emit("    recorded {}, observed {}".format(
                    json.dumps(item.get("observed"), sort_keys=True),
                    json.dumps(item["observed_now"], sort_keys=True),
                ))
    unchecked = result["unchecked_failures"]
    if unchecked:
        emit("Recorded failures this bundle does not check ({}):".format(len(unchecked)))
        for item in unchecked:
            emit("  - " + str(item))
    skipped = list(config.get("skipped_checks") or ())
    if skipped:
        emit("Profile checks this bundle does not evaluate ({}):".format(len(skipped)))
        for item in skipped:
            emit("  - {}: {}".format(item.get("check"), item.get("reason")))
    if reproduced:
        emit("Reproduced: the report outcome and {} recorded failure(s) recurred.".format(
            len(comparison["recurred"])
        ))
        return 0
    out.flush()
    sys.stderr.write("ERROR: not reproduced: {}\n".format("; ".join(problems)))
    return 1


def dry_run(bundle: Path, request_path: Path, out=sys.stdout) -> int:
    """Evaluate every configured check on a recorded observation and print the results."""
    request = json.loads(request_path.read_text(encoding="utf-8"))
    evaluated = evaluate_checks(
        request["observation"], request["config"], bundle / CHECKS_DIR_NAME,
        each_invariant=True,
    )
    out.write(json.dumps(evaluated, sort_keys=True) + "\n")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "bundle", nargs="?", default=str(Path(__file__).resolve().parent.parent.parent),
        help="bundle directory (default: the bundle this file is in)",
    )
    parser.add_argument("--dry-run", metavar="REQUEST_JSON", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    bundle = Path(args.bundle).resolve()
    if args.dry_run:
        return dry_run(bundle, Path(args.dry_run))
    return verify_bundle(bundle)


if __name__ == "__main__":
    sys.exit(main())

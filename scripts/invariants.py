"""Postcondition invariant framework for OTA fault-injection testing.

After each fault-injection run produces a FaultResult, invariant checks
validate that the firmware update protocol upheld its safety guarantees.
Violations indicate real bugs in the update logic — not expected bricks
from known-vulnerable code paths.

Usage from a campaign runner::

    from invariants import run_invariants, default_invariants

    violations = run_invariants(result, invariants=default_invariants("strict"),
                                pre_state=pre_state, write_log=write_log,
                                partition_ranges=ranges)
    if violations:
        for v in violations:
            print(f"VIOLATION: {v.invariant_name}: {v.description}")
"""

from __future__ import annotations

import fnmatch
import importlib.util
import math
import numbers
from pathlib import Path
import re
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from fault_inject import FaultResult


# ---------------------------------------------------------------------------
# Violation type
# ---------------------------------------------------------------------------

class InvariantViolation(Exception):
    """Raised (or collected) when a postcondition invariant is violated.

    Attributes:
        invariant_name: Machine-readable name of the invariant that failed.
        description: Human-readable explanation of why it failed.
        result: The FaultResult under test.
        details: Arbitrary context dict for tooling / reports.
    """

    def __init__(
        self,
        invariant_name: str,
        description: str,
        result: FaultResult,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.invariant_name = invariant_name
        self.description = description
        self.result = result
        self.details = details or {}
        # Surface multi-fault sequence in details so violations aren't
        # misattributed to only the first fault point.
        fault_seq = getattr(result, "fault_sequence", None)
        if fault_seq is not None and "fault_sequence" not in self.details:
            self.details["fault_sequence"] = fault_seq
        if "fault_at" in self.details and not getattr(result, "is_control", False):
            from fault_types import operation_kind_for_fault_type
            op_kind = operation_kind_for_fault_type(getattr(result, "fault_type", None))
            if op_kind is None and self.details.get("fault_at") is not None:
                op_kind = "program"
            if op_kind is not None and "operation_kind" not in self.details:
                self.details["operation_kind"] = op_kind
        super().__init__(f"{invariant_name}: {description}")


# Type alias for an invariant check function.  Every check takes a
# FaultResult as its first positional argument and arbitrary keyword
# context (pre_state, write_log, partition_ranges, etc.).
InvariantFn = Callable[..., None]


_SUCCESS_EFFECT_OPS = {
    "eq", "ne", "lt", "le", "gt", "ge", "gt_pre", "ge_pre",
    "lt_pre", "le_pre", "changed", "unchanged",
}
_MISSING = object()


def _contract_int(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("boolean is not a numeric contract value")
    if isinstance(value, int):
        return value
    text = str(value).strip()
    try:
        return int(text, 0)
    except ValueError:
        return int(text, 10)


def _contract_path(state: Any, path: str) -> Any:
    current = state
    for component in str(path).split("."):
        if not component or not isinstance(current, dict) or component not in current:
            return _MISSING
        current = current[component]
    return current


def _success_effect_condition(
    condition: Dict[str, Any],
    pre_state: Optional[Dict[str, Any]],
    post_state: Optional[Dict[str, Any]],
) -> Tuple[bool, Dict[str, Any]]:
    source = condition.get("source")
    path = str(condition.get("path") or "")
    op = str(condition.get("op") or "").strip().lower()
    state = pre_state if source == "pre" else post_state if source == "post" else None
    if state is None:
        raise ValueError("semantic {} state is missing".format(source))
    actual = _contract_path(state, path)
    if actual is _MISSING:
        raise ValueError("semantic {} path {!r} is missing".format(source, path))
    comparison = None
    if op in {"changed", "unchanged", "gt_pre", "ge_pre", "lt_pre", "le_pre"}:
        if source != "post" or pre_state is None:
            raise ValueError("{} requires a post source and semantic pre-state".format(op))
        before = _contract_path(pre_state, path)
        if before is _MISSING:
            raise ValueError("semantic pre path {!r} is missing".format(path))
        if op in {"changed", "unchanged"}:
            comparison = actual != before if op == "changed" else actual == before
        else:
            left, right = _contract_int(actual), _contract_int(before)
            comparison = {
                "gt_pre": left > right, "ge_pre": left >= right,
                "lt_pre": left < right, "le_pre": left <= right,
            }[op]
        before_serialized = before
    else:
        expected = condition.get("value")
        if expected is None:
            raise ValueError("operator {} requires value".format(op))
        if op in {"eq", "ne"}:
            try:
                left, right = _contract_int(actual), _contract_int(expected)
            except (TypeError, ValueError):
                left, right = actual, expected
        else:
            left, right = _contract_int(actual), _contract_int(expected)
        comparison = {
            "eq": left == right, "ne": left != right,
            "lt": left < right, "le": left <= right,
            "gt": left > right, "ge": left >= right,
        }.get(op)
        if comparison is None:
            raise ValueError("unsupported operator {!r}".format(op))
        before_serialized = None
    return bool(comparison), {
        "source": source,
        "path": path,
        "op": op,
        "actual": actual,
        "pre_value": (
            _contract_path(pre_state, path)
            if isinstance(pre_state, dict) and _contract_path(pre_state, path) is not _MISSING
            else None
        ),
        "post_value": (
            _contract_path(post_state, path)
            if source == "pre" and isinstance(post_state, dict)
            else actual if source == "post" else None
        ),
        "expected": condition.get("value"),
        "passed": bool(comparison),
    }


def _success_effect_group(
    group: Dict[str, Any],
    pre_state: Optional[Dict[str, Any]],
    post_state: Optional[Dict[str, Any]],
) -> Tuple[bool, List[Dict[str, Any]]]:
    if not isinstance(group, dict) or set(group) not in ({"all"}, {"any"}):
        raise ValueError("require must contain exactly one of all or any")
    kind = next(iter(group))
    conditions = group[kind]
    if not isinstance(conditions, list) or not conditions:
        raise ValueError("{} condition group must be a non-empty list".format(kind))
    evaluated = []
    for condition in conditions:
        if not isinstance(condition, dict):
            raise ValueError("condition must be a mapping")
        passed, detail = _success_effect_condition(condition, pre_state, post_state)
        evaluated.append(detail)
    return (all(item["passed"] for item in evaluated) if kind == "all" else any(item["passed"] for item in evaluated)), evaluated


def check_success_implies_effect(
    result: FaultResult,
    pre_state: Optional[Dict[str, Any]] = None,
    invariant_config: Optional[Dict[str, Any]] = None,
    result_signals: Optional[Dict[str, Any]] = None,
    result_dict: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """Require a durable semantic postcondition after a successful API return."""
    config = (invariant_config or {}).get("success_implies_effect")
    if not config:
        return
    result_signals = result_signals or {}
    result_dict = result_dict or {}
    if result.is_control:
        contracts = [c for c in config if isinstance(c, dict) and c.get("evaluate_control")]
    else:
        contracts = list(config)
    if not contracts:
        return
    probes = result_signals.get("function_return_probes")
    if not isinstance(probes, dict):
        raise ValueError("function return probe telemetry is missing")
    post_state = result_signals.get("semantic_state")
    if not isinstance(post_state, dict):
        post_state = result.nvm_state
    if not isinstance(post_state, dict):
        raise ValueError("semantic post-state is missing")
    for contract in contracts:
        if not isinstance(contract, dict):
            raise ValueError("success_implies_effect contract must be a mapping")
        name = str(contract.get("name") or "").strip()
        label = str(contract.get("probe") or "").strip()
        telemetry = probes.get(label)
        if not isinstance(telemetry, dict):
            raise ValueError("probe {!r} telemetry is missing".format(label))
        call_count = int(telemetry.get("call_count", 0) or 0)
        capture = str(telemetry.get("capture") or "last").lower()
        selector = contract.get("call")
        if selector is None:
            if capture not in {"first", "last"}:
                raise ValueError("contract {!r} must set call for capture=all".format(name))
            selector = capture
        if isinstance(selector, bool):
            raise ValueError("contract {!r} has invalid call selector".format(name))
        if isinstance(selector, str) and selector.strip().lower() in {"first", "last"}:
            selected_index = 0 if selector.strip().lower() == "first" else call_count - 1
        else:
            try:
                selected_index = _contract_int(selector)
            except (TypeError, ValueError) as exc:
                raise ValueError("contract {!r} has invalid call selector".format(name)) from exc
        if selected_index < 0 or selected_index >= call_count:
            raise ValueError("contract {!r} selected call {} is absent".format(name, selected_index))
        raw_values = telemetry.get("raw_values") or telemetry.get("return_values") or []
        calls = telemetry.get("calls") or []
        selected = next(
            (item for item in calls if int(item.get("call_index", -1)) == selected_index),
            None,
        ) if calls else None
        if selected is not None:
            if selected.get("register_read_error"):
                raise ValueError(
                    "probe {!r} return register read failed: {}".format(
                        label, selected.get("register_read_error")
                    )
                )
            return_value = selected.get("raw_value", selected.get("return_value"))
        elif len(raw_values) == call_count:
            return_value = raw_values[selected_index]
        elif len(raw_values) == 1 and selected_index == 0:
            return_value = raw_values[0]
        else:
            raise ValueError("probe {!r} does not contain selected return telemetry".format(label))
        return_value_int = _contract_int(return_value) & 0xFFFFFFFF
        success_values = [_contract_int(value) & 0xFFFFFFFF for value in (contract.get("success_values") or [])]
        if return_value_int not in success_values:
            continue
        passed, condition_details = _success_effect_group(
            contract.get("require"), pre_state, post_state
        )
        if not passed:
            details = {
                "finding_code": "SUCCESS_WITHOUT_REQUIRED_EFFECT",
                "contract": name,
                "probe": label,
                "return_value": return_value_int & 0xFFFFFFFF,
                "return_value_text": "0x{:08X}".format(return_value_int & 0xFFFFFFFF),
                "fault_at": result_dict.get("fault_at", result.fault_at),
                "fault_point": result_dict.get("fault_address"),
                "conditions": condition_details,
            }
            raise InvariantViolation(
                "success_implies_effect",
                "contract {!r} observed a success return without the required effect".format(name),
                result,
                details=details,
            )


_PERSISTENT_STATE_SAFE_OUTCOMES = frozenset(
    {"aborted", "error", "failed", "none", "rejected"}
)
_PERSISTENT_STATE_ACCEPTED_OUTCOMES = frozenset(
    {"accepted", "booted", "committed", "success"}
)


def check_persistent_state_fail_closed(
    result: FaultResult,
    invariant_config: Optional[Dict[str, Any]] = None,
    result_signals: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """Require failed persistent-state reads to stop the same operation.

    This opt-in invariant consumes target-neutral operation telemetry from
    ``signals.persistent_state_operations``.  Each entry must contain:

    ``operation``
        Non-empty operation identifier (for example, ``security_metadata``).
    ``read_ok``
        Boolean indicating whether the operation's state read succeeded.
    ``write_count``
        Number of persistent writes performed by that operation.
    ``outcome``
        One of ``aborted``, ``error``, ``failed``, ``none``, ``rejected``,
        ``accepted``, ``booted``, ``committed``, or ``success``.

    When ``read_ok`` is false, the operation must have no writes and must not
    report an accepted/committed/booted outcome.  Missing or malformed
    telemetry raises ``ValueError``; :func:`run_invariants` records that as an
    evaluation error, so incomplete infrastructure evidence cannot become a
    finding.

    The invariant is enabled by listing ``persistent_state_fail_closed`` in
    ``invariants`` and providing the corresponding (currently empty)
    ``invariant_config`` mapping.  Keeping the contract opt-in avoids
    requiring telemetry from profiles that do not observe persistent-state
    operations.
    """
    if invariant_config is not None and not isinstance(invariant_config, Mapping):
        raise ValueError("invariant_config must be a mapping")
    config_map = invariant_config or {}
    if "persistent_state_fail_closed" not in config_map:
        return
    config = config_map["persistent_state_fail_closed"]
    if not isinstance(config, Mapping):
        raise ValueError("persistent_state_fail_closed must be a mapping")

    if result_signals is not None and not isinstance(result_signals, Mapping):
        raise ValueError("result_signals must be a mapping")
    signals = result_signals or {}
    operations = signals.get("persistent_state_operations")
    if operations is None:
        semantic_state = signals.get("semantic_state")
        if isinstance(semantic_state, dict):
            operations = semantic_state.get("persistent_state_operations")
    if not isinstance(operations, list) or not operations:
        raise ValueError(
            "persistent_state_fail_closed requires a non-empty "
            "persistent_state_operations list"
        )

    violations: List[Dict[str, Any]] = []
    allowed_outcomes = (
        _PERSISTENT_STATE_SAFE_OUTCOMES | _PERSISTENT_STATE_ACCEPTED_OUTCOMES
    )
    required = {"operation", "read_ok", "write_count", "outcome"}
    for index, operation in enumerate(operations):
        label = "persistent_state_operations[{}]".format(index)
        if not isinstance(operation, dict):
            raise ValueError("{} must be a mapping".format(label))
        missing = sorted(required - set(operation))
        if missing:
            raise ValueError(
                "{} is missing required field(s): {}".format(
                    label, ", ".join(missing)
                )
            )
        name = operation.get("operation")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("{}.operation must be a non-empty string".format(label))
        name = name.strip()
        read_ok = operation.get("read_ok")
        if type(read_ok) is not bool:
            raise ValueError("{}.read_ok must be boolean".format(label))
        write_count = operation.get("write_count")
        if isinstance(write_count, bool) or not isinstance(write_count, int):
            raise ValueError("{}.write_count must be a non-negative integer".format(label))
        if write_count < 0:
            raise ValueError("{}.write_count must be a non-negative integer".format(label))
        outcome = operation.get("outcome")
        if not isinstance(outcome, str) or not outcome.strip():
            raise ValueError("{}.outcome must be a non-empty string".format(label))
        outcome = outcome.strip().lower()
        if outcome not in allowed_outcomes:
            raise ValueError(
                "{}.outcome {!r} is not a recognized persistent-state outcome".format(
                    label, operation.get("outcome")
                )
            )

        if read_ok:
            continue
        if (write_count or outcome in _PERSISTENT_STATE_ACCEPTED_OUTCOMES
                or result.boot_outcome == "success"):
            violations.append(
                {
                    "operation": name,
                    "read_ok": read_ok,
                    "write_count": write_count,
                    "outcome": outcome,
                    "index": index,
                }
            )

    if violations:
        raise InvariantViolation(
            invariant_name="persistent_state_fail_closed",
            description=(
                "A persistent-state operation continued after a failed read: "
                "{}.".format(
                    ", ".join(
                        "{} (writes={}, outcome={}, boot={})".format(
                            item["operation"], item["write_count"],
                            item["outcome"], result.boot_outcome,
                        )
                        for item in violations
                    )
                )
            ),
            result=result,
            details={
                "finding_code": "PERSISTENT_STATE_FAIL_CLOSED",
                "violations": violations,
                "fault_at": result.fault_at,
                "boot_outcome": result.boot_outcome,
            },
        )


# ---------------------------------------------------------------------------
# Individual invariant checks
# ---------------------------------------------------------------------------

def check_at_least_one_bootable(
    result: FaultResult,
    pre_state: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """If the pre-fault state had at least one valid slot, the device must boot.

    A single fault should never brick *both* slots when one was not being
    written to.  If ``pre_state`` is ``None`` the check is skipped (we
    cannot reason about the precondition without it).
    """
    if pre_state is None:
        return

    # Determine whether the pre-state had at least one valid slot.
    # IMPORTANT: use slot_a_valid/slot_b_valid (vector table checks), NOT
    # replica0_valid/replica1_valid (metadata CRC checks). These are different:
    # a valid metadata replica does NOT mean the corresponding slot has valid vectors.
    pre_slot_a_valid = pre_state.get("slot_a_valid", False)
    pre_slot_b_valid = pre_state.get("slot_b_valid", False)

    if not (pre_slot_a_valid or pre_slot_b_valid):
        # Pre-state already had no valid slots — nothing to assert.
        return

    if result.boot_outcome != "success":
        raise InvariantViolation(
            invariant_name="at_least_one_bootable",
            description=(
                "Device failed to boot (outcome={!r}) after a single fault, "
                "but the pre-fault state had at least one valid slot "
                "(A={}, B={}).".format(
                    result.boot_outcome, pre_slot_a_valid, pre_slot_b_valid
                )
            ),
            result=result,
            details={
                "pre_slot_a_valid": pre_slot_a_valid,
                "pre_slot_b_valid": pre_slot_b_valid,
                "boot_outcome": result.boot_outcome,
                "fault_at": result.fault_at,
            },
        )


def check_boot_matches_metadata(result: FaultResult, **_: Any) -> None:
    """If metadata says active slot is X and both slots are valid, boot must go to X.

    Only applicable when ``nvm_state`` provides ``requested_slot`` and
    ``chosen_slot`` (or ``active_slot``) together with per-slot validity.
    """
    nvm = result.nvm_state
    if not isinstance(nvm, dict):
        return

    requested = nvm.get("requested_slot") or nvm.get("active_slot")
    chosen = nvm.get("chosen_slot")
    if requested is None or chosen is None:
        return

    slot_a_valid = nvm.get("slot_a_valid")
    slot_b_valid = nvm.get("slot_b_valid")

    # If slot validity flags are not present, skip rather than falling back
    # to replica0_valid/replica1_valid — those are metadata CRC checks, not
    # vector table checks (see check_at_least_one_bootable).
    if slot_a_valid is None or slot_b_valid is None:
        return

    # Only meaningful when both slots are valid — if one is corrupt the
    # bootloader is free to fall back.
    if not (slot_a_valid and slot_b_valid):
        return

    if result.boot_outcome != "success":
        # Boot failed entirely — check_at_least_one_bootable covers that.
        return

    if chosen != requested:
        raise InvariantViolation(
            invariant_name="boot_matches_metadata",
            description=(
                "Metadata requested slot {!r} but bootloader chose slot {!r} "
                "with both slots valid. This indicates a metadata-interpretation bug.".format(
                    requested, chosen
                )
            ),
            result=result,
            details={
                "requested_slot": requested,
                "chosen_slot": chosen,
                "slot_a_valid": slot_a_valid,
                "slot_b_valid": slot_b_valid,
            },
        )


def check_metadata_single_fault_consistency(result: FaultResult, **_: Any) -> None:
    """After a single fault at least one metadata replica must remain valid.

    If both replicas are invalid after one fault the update protocol has a
    sequencing bug — it wrote both replicas in a window where a single
    interruption could corrupt both.

    Only checked for non-control runs (control runs have no fault).
    """
    if result.is_control:
        return

    nvm = result.nvm_state
    if not isinstance(nvm, dict):
        return

    replica0_valid = nvm.get("replica0_valid")
    replica1_valid = nvm.get("replica1_valid")

    # Skip if the state dict doesn't carry replica validity.
    if replica0_valid is None or replica1_valid is None:
        return

    if not replica0_valid and not replica1_valid:
        raise InvariantViolation(
            invariant_name="metadata_single_fault_consistency",
            description=(
                "Both metadata replicas are invalid after a single fault "
                "(fault_at={}). The update protocol must never leave both "
                "replicas in a corruptible window simultaneously.".format(
                    result.fault_at
                )
            ),
            result=result,
            details={
                "replica0_valid": replica0_valid,
                "replica1_valid": replica1_valid,
                "replica0_seq": nvm.get("replica0_seq"),
                "replica1_seq": nvm.get("replica1_seq"),
                "fault_at": result.fault_at,
            },
        )


def check_no_oob_writes(
    result: FaultResult,
    write_log: Optional[List[int]] = None,
    write_spans: Optional[List[Tuple[int, int]]] = None,
    partition_ranges: Optional[List[Tuple[int, int]]] = None,
    write_width: int = 1,
    **_: Any,
) -> None:
    """Flag any NVM write outside the allowed partition ranges.

    Parameters:
        write_log: List of write addresses observed during the run.
        write_spans: Optional list of observed ``(address, width)`` writes.
        partition_ranges: List of ``(start_inclusive, end_exclusive)`` tuples
            defining valid write regions.
        write_width: Number of bytes owned by each recorded write address.

    A configured check without write evidence fails closed as an invariant
    evaluation error; absence is not evidence that all writes stayed in range.
    """
    if write_spans is None and write_log is None:
        raise ValueError("no_oob_writes has no runtime write evidence")
    if partition_ranges is None:
        return

    if not partition_ranges:
        return
    if isinstance(write_width, bool) or not isinstance(write_width, int) or write_width <= 0:
        raise ValueError("no_oob_writes write_width must be a positive integer")

    spans: List[Tuple[int, int]] = []
    if write_spans is not None:
        for index, span in enumerate(write_spans):
            if not isinstance(span, (list, tuple)) or len(span) != 2:
                raise ValueError(
                    "no_oob_writes write_spans[{}] must be (address, width)".format(
                        index
                    )
                )
            addr, width = span
            if (
                isinstance(addr, bool)
                or not isinstance(addr, int)
                or addr < 0
                or isinstance(width, bool)
                or not isinstance(width, int)
                or width <= 0
            ):
                raise ValueError(
                    "no_oob_writes write_spans[{}] has an invalid address or width".format(
                        index
                    )
                )
            spans.append((addr, width))
    if write_log is not None:
        for index, addr in enumerate(write_log):
            if isinstance(addr, bool) or not isinstance(addr, int) or addr < 0:
                raise ValueError(
                    "no_oob_writes write_log[{}] has an invalid address".format(
                        index
                    )
                )
            spans.append((addr, write_width))

    oob_spans: List[Tuple[int, int]] = []
    for addr, width in spans:
        write_end = addr + width
        if not any(start <= addr and write_end <= end for start, end in partition_ranges):
            oob_spans.append((addr, width))

    if oob_spans:
        raise InvariantViolation(
            invariant_name="no_oob_writes",
            description=(
                "{} write(s) landed outside allowed partition ranges. "
                "First offender: [0x{:08X}, 0x{:08X}).".format(
                    len(oob_spans),
                    oob_spans[0][0],
                    oob_spans[0][0] + oob_spans[0][1],
                )
            ),
            result=result,
            details={
                "oob_addresses": [address for address, _width in oob_spans],
                "oob_spans": [
                    {"start": address, "end": address + width, "width": width}
                    for address, width in oob_spans
                ],
                "oob_count": len(oob_spans),
                "partition_ranges": [
                    {"start": "0x{:08X}".format(s), "end": "0x{:08X}".format(e)}
                    for s, e in partition_ranges
                ],
                "write_width": write_width if write_spans is None else None,
            },
        )


# SRAM range for Cortex-M0+ vector table validation.
_SRAM_START = 0x20000000
_SRAM_END = 0x20100000  # 1 MB — generous upper bound.


def check_slot_integrity(result: FaultResult, **_: Any) -> None:
    """If boot succeeded, the chosen slot must have plausible ARM vectors.

    Validates (when derivable from nvm_state):
      - Initial SP is in SRAM range.
      - Reset vector is within the slot's address range.
      - Reset vector has the Thumb bit set (bit 0 = 1).
    """
    if result.boot_outcome != "success":
        return

    nvm = result.nvm_state
    if not isinstance(nvm, dict):
        return

    initial_sp = nvm.get("initial_sp")
    reset_vector = nvm.get("reset_vector")
    slot_start = nvm.get("slot_start")
    slot_end = nvm.get("slot_end")

    # Nothing to validate if the state doesn't carry vector info.
    if initial_sp is None or reset_vector is None:
        return

    problems: List[str] = []

    # SP must point into SRAM.
    if not (_SRAM_START <= initial_sp < _SRAM_END):
        problems.append(
            "Initial SP 0x{:08X} is outside SRAM range "
            "[0x{:08X}, 0x{:08X}).".format(initial_sp, _SRAM_START, _SRAM_END)
        )

    # Thumb bit must be set.
    if not (reset_vector & 1):
        problems.append(
            "Reset vector 0x{:08X} does not have Thumb bit set.".format(reset_vector)
        )

    # Reset vector (ignoring Thumb bit) must be within the slot.
    if slot_start is not None and slot_end is not None:
        rv_addr = reset_vector & ~1  # mask off Thumb bit
        if not (slot_start <= rv_addr < slot_end):
            problems.append(
                "Reset vector address 0x{:08X} is outside slot range "
                "[0x{:08X}, 0x{:08X}).".format(rv_addr, slot_start, slot_end)
            )

    if problems:
        raise InvariantViolation(
            invariant_name="slot_integrity",
            description=(
                "Boot reported success on slot {!r} but vector table looks "
                "invalid: {}".format(result.boot_slot, "; ".join(problems))
            ),
            result=result,
            details={
                "initial_sp": "0x{:08X}".format(initial_sp) if initial_sp is not None else None,
                "reset_vector": "0x{:08X}".format(reset_vector) if reset_vector is not None else None,
                "slot_start": "0x{:08X}".format(slot_start) if slot_start is not None else None,
                "slot_end": "0x{:08X}".format(slot_end) if slot_end is not None else None,
                "problems": problems,
                "boot_slot": result.boot_slot,
            },
        )


def check_multi_boot_converges(
    result: FaultResult,
    multi_boot_analysis: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """When multi-boot analysis is present, the boot path should converge.

    This catches stuck revert / oscillation bugs that only become visible
    across repeated clean boots after the initial recovery boot.
    """
    if not isinstance(multi_boot_analysis, dict):
        return

    status = multi_boot_analysis.get("status")
    if status in (None, "not_run", "single_boot"):
        return
    if status == "unsupported_fast_path_required":
        return
    if status not in ("converged", "rollback_converged"):
        raise InvariantViolation(
            invariant_name="multi_boot_converges",
            description=(
                "Boot path did not converge across follow-up boots "
                "(status={!r}, final_slot={!r}, final_outcome={!r}).".format(
                    status,
                    multi_boot_analysis.get("final_slot"),
                    multi_boot_analysis.get("final_outcome"),
                )
            ),
            result=result,
            details=dict(multi_boot_analysis),
        )


def check_successful_rollback(
    result: FaultResult,
    multi_boot_analysis: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """When rollback is expected, the boot path should reach it in time."""
    if not isinstance(multi_boot_analysis, dict):
        return
    expected_cycle = multi_boot_analysis.get("expected_rollback_at_cycle")
    if expected_cycle in (None, ""):
        return
    if multi_boot_analysis.get("status") == "rollback_converged":
        return
    # If the device already booted into the target slot (no rollback
    # needed), this is not a failure -- rollback is simply N/A.
    if multi_boot_analysis.get("rollback_skipped"):
        return
    # A missed/no-boot first cycle that recovers to a successful boot on the
    # rollback target slot, by the expected cycle, is preserved availability,
    # not a rollback failure. The cycle-0 "no_boot" here comes from the
    # execute-mode probe not observing execution (vtor/pc unset). Only treat it
    # as a pass when the recovery landed on the expected rollback target and did
    # so on time -- a recovery into another slot, or one that arrived later than
    # expected, is still a genuine rollback failure.
    if (
        multi_boot_analysis.get("status") == "initial_no_boot_recovered"
        and multi_boot_analysis.get("final_outcome") == "success"
        and multi_boot_analysis.get("rollback_target_slot") is not None
        and multi_boot_analysis.get("final_slot")
        == multi_boot_analysis.get("rollback_target_slot")
        and multi_boot_analysis.get("rollback_cycle") is not None
        and int(multi_boot_analysis.get("rollback_cycle")) <= int(expected_cycle)
    ):
        return
    raise InvariantViolation(
        invariant_name="successful_rollback",
        description=(
            "Expected rollback by cycle {!r}, but multi-boot analysis reported "
            "status={!r} (rollback_cycle={!r}, final_slot={!r}, final_outcome={!r}).".format(
                expected_cycle,
                multi_boot_analysis.get("status"),
                multi_boot_analysis.get("rollback_cycle"),
                multi_boot_analysis.get("final_slot"),
                multi_boot_analysis.get("final_outcome"),
            )
        ),
        result=result,
        details=dict(multi_boot_analysis),
    )


def check_metadata_seq_monotonic(
    result: FaultResult,
    pre_state: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """After a fault, the active metadata sequence number should not regress.

    If a bootloader uses dual-replica metadata with monotonic sequence
    numbers, a single fault should not cause the bootloader to select an
    older replica over a newer one.  Regression indicates a write-ordering
    bug where both replicas were updated in a window that left the newer
    one vulnerable to corruption.

    Requires the state probe to report ``replica0_seq`` and ``replica1_seq``
    (or ``active_seq``) in both pre-state and post-fault nvm_state.
    """
    if pre_state is None:
        return
    if result.is_control:
        return

    nvm = result.nvm_state
    if not isinstance(nvm, dict):
        return

    def _parse_int(val: Any) -> int:
        """Parse an int that may be a hex string like '0xFFFFFFFF'."""
        if isinstance(val, str):
            return int(val, 0)
        return int(val)

    def _max_seq(state: Dict[str, Any]) -> Optional[int]:
        active = state.get("active_seq")
        if active is not None:
            return _parse_int(active)
        r0 = state.get("replica0_seq")
        r1 = state.get("replica1_seq")
        if r0 is None and r1 is None:
            return None
        vals = []
        if r0 is not None:
            vals.append(_parse_int(r0))
        if r1 is not None:
            vals.append(_parse_int(r1))
        return max(vals) if vals else None

    pre_seq = _max_seq(pre_state)
    post_seq = _max_seq(nvm)
    if pre_seq is None or post_seq is None:
        return

    # Signed comparison for uint32 wraparound: if (post - pre) interpreted
    # as signed is negative, the sequence went backwards.
    delta = (post_seq - pre_seq) & 0xFFFFFFFF
    if delta > 0x7FFFFFFF:
        signed_delta = delta - 0x100000000
        raise InvariantViolation(
            invariant_name="metadata_seq_monotonic",
            description=(
                "Metadata sequence number regressed after fault: "
                "pre={}, post={} (delta={}).  The bootloader may have "
                "selected a stale replica.".format(pre_seq, post_seq, signed_delta)
            ),
            result=result,
            details={
                "pre_seq": pre_seq,
                "post_seq": post_seq,
                "signed_delta": signed_delta,
                "pre_replica0_seq": pre_state.get("replica0_seq"),
                "pre_replica1_seq": pre_state.get("replica1_seq"),
                "post_replica0_seq": nvm.get("replica0_seq"),
                "post_replica1_seq": nvm.get("replica1_seq"),
                "fault_at": result.fault_at,
            },
        )


def check_slot_hash_consistent(
    result: FaultResult,
    **_: Any,
) -> None:
    """If metadata records a hash for a slot, it must match the actual image.

    Many bootloaders store image hashes (SHA-256, CRC-32, etc.) in metadata
    for fast re-validation without reading the entire image.  After a fault,
    a stale or corrupted hash field that still passes the metadata integrity
    check would cause the bootloader to trust a wrong hash — potentially
    skipping re-validation of a corrupted image on the next boot.

    Requires the state probe to report per-slot ``hash_recorded`` and
    ``hash_computed`` fields (any comparable format — hex strings or ints).
    Checks all slots found in the nvm_state dict.
    """
    nvm = result.nvm_state
    if not isinstance(nvm, dict):
        return

    if result.boot_outcome != "success":
        return

    # Check top-level per-slot fields.
    _SLOT_PREFIXES = ("slot_a", "slot_b", "exec", "staging", "primary", "secondary")
    mismatches: List[str] = []

    for prefix in _SLOT_PREFIXES:
        recorded = nvm.get("{}_hash_recorded".format(prefix))
        computed = nvm.get("{}_hash_computed".format(prefix))
        if recorded is None or computed is None:
            continue
        if recorded != computed:
            mismatches.append(prefix)

    # Also check nested slots dict (probes may use either convention).
    slots = nvm.get("slots")
    if isinstance(slots, dict):
        for slot_name, slot_data in slots.items():
            if not isinstance(slot_data, dict):
                continue
            recorded = slot_data.get("hash_recorded")
            computed = slot_data.get("hash_computed")
            if recorded is None or computed is None:
                continue
            if recorded != computed and slot_name not in mismatches:
                mismatches.append(slot_name)

    if mismatches:
        raise InvariantViolation(
            invariant_name="slot_hash_consistent",
            description=(
                "Recorded image hash does not match computed hash for slot(s): {}. "
                "Metadata may contain stale or corrupted hash values.".format(
                    ", ".join(mismatches)
                )
            ),
            result=result,
            details={
                "mismatched_slots": mismatches,
                "boot_outcome": result.boot_outcome,
            },
        )


def check_rollback_version_bounded(
    result: FaultResult,
    pre_state: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """Anti-rollback version floor should not spike from a single fault.

    If the bootloader maintains a minimum-version floor for anti-rollback,
    a single fault should not cause it to jump by a large amount.  A spike
    indicates corrupt metadata was salvaged and a garbage value was injected
    into the version floor, potentially locking out all valid firmware.

    Requires the state probe to report ``rollback_min_version`` in both
    pre-state and post-fault nvm_state.
    """
    if pre_state is None:
        return
    if result.is_control:
        return

    nvm = result.nvm_state
    if not isinstance(nvm, dict):
        return

    pre_rmv = pre_state.get("rollback_min_version")
    post_rmv = nvm.get("rollback_min_version")
    if pre_rmv is None or post_rmv is None:
        return

    pre_rmv = int(pre_rmv)
    post_rmv = int(post_rmv)

    # During normal operation the version floor only advances by the delta
    # between the old and new firmware versions — typically single digits.
    # A jump of more than 256 is almost certainly corrupt metadata being
    # misinterpreted as a version number.
    max_delta = 256
    delta = post_rmv - pre_rmv
    if delta > max_delta:
        raise InvariantViolation(
            invariant_name="rollback_version_bounded",
            description=(
                "Anti-rollback version floor spiked from {} to {} (delta={}) "
                "after a single fault.  Corrupt metadata may have been "
                "salvaged with a garbage version field.".format(
                    pre_rmv, post_rmv, delta
                )
            ),
            result=result,
            details={
                "pre_rollback_min_version": pre_rmv,
                "post_rollback_min_version": post_rmv,
                "delta": delta,
                "max_allowed_delta": max_delta,
                "fault_at": result.fault_at,
            },
        )


def check_no_unauthorized_state_promotion(
    result: FaultResult,
    pre_state: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """A slot should not be promoted from testing to accepted by a fault.

    If a slot was in a trial/testing state before the fault, it should not
    appear as accepted/confirmed after the fault unless the device actually
    completed a successful boot cycle into that slot and the application
    explicitly confirmed it.  A fault that skips the trial-boot verification
    could permanently activate a broken firmware image.

    Requires the state probe to report per-slot state fields (e.g.
    ``slot_a_state``, ``slot_b_state``) with generic values like
    ``"testing"``, ``"pending_test"``, ``"accepted"``, ``"confirmed"``.
    """
    if pre_state is None:
        return
    if result.is_control:
        return

    nvm = result.nvm_state
    if not isinstance(nvm, dict):
        return

    _TESTING = {"testing", "pending_test", "pending", "unconfirmed", "trial"}
    _ACCEPTED = {"accepted", "confirmed", "ok", "permanent"}

    _SLOT_KEYS = (
        "slot_a_state", "slot_b_state",
        "exec_state", "staging_state",
        "primary_state", "secondary_state",
    )

    promotions: List[Tuple[str, str, str]] = []
    for key in _SLOT_KEYS:
        pre_val = pre_state.get(key)
        post_val = nvm.get(key)
        if pre_val is None or post_val is None:
            continue
        pre_str = str(pre_val).lower()
        post_str = str(post_val).lower()
        if pre_str in _TESTING and post_str in _ACCEPTED:
            promotions.append((key, pre_str, post_str))

    if promotions:
        raise InvariantViolation(
            invariant_name="no_unauthorized_state_promotion",
            description=(
                "Slot state was promoted from testing to accepted after a "
                "fault without completing a trial boot: {}.".format(
                    ", ".join(
                        "{}: {} -> {}".format(k, pre, post)
                        for k, pre, post in promotions
                    )
                )
            ),
            result=result,
            details={
                "promotions": [
                    {"slot": k, "pre": pre, "post": post}
                    for k, pre, post in promotions
                ],
                "boot_outcome": result.boot_outcome,
                "fault_at": result.fault_at,
            },
        )


# ---------------------------------------------------------------------------
# Boot register snapshot invariant
# ---------------------------------------------------------------------------


def check_boot_registers_match(
    result: FaultResult,
    boot_register_values: Optional[Dict[str, int]] = None,
    result_signals: Optional[Dict[str, Any]] = None,
    boot_cycles: Optional[Any] = None,
    **_: Any,
) -> None:
    """Check that boot-time register values match expected values.

    At VTOR detection time the harness captures a configurable set of
    register addresses.  This invariant compares each captured value
    against the expected value from ``success_criteria.boot_register_values``.

    A row holds the registers of the boot it is judged by in its own signals
    and, when it ran more than one boot, those of every boot in
    ``boot_cycles``.  Each boot is compared when its outcome is success and
    its snapshot is present.
    """
    if not boot_register_values:
        return

    # (cycle, outcome, signals); cycle is None for the row's own signals.
    boots: List[Tuple[Optional[int], Any, Any]] = [
        (None, result.boot_outcome, result_signals)
    ]
    if isinstance(boot_cycles, list):
        for index, record in enumerate(boot_cycles):
            if not isinstance(record, dict):
                continue
            cycle = record.get("cycle")
            boots.append((
                cycle if isinstance(cycle, int) and not isinstance(cycle, bool) else index,
                record.get("boot_outcome"),
                record.get("signals"),
            ))

    # The row's own boot is also one of its cycle records, and successive
    # boots usually read the same values, so each distinct mismatch is
    # reported once with the cycles it was seen on.
    found: Dict[Tuple[str, Optional[str]], Dict[str, Any]] = {}
    for cycle, outcome, signals in boots:
        if outcome != "success" or not isinstance(signals, dict):
            continue
        snapshot = signals.get("boot_register_snapshot")
        if not isinstance(snapshot, dict):
            continue
        for reg_name, expected_val in boot_register_values.items():
            actual_raw = snapshot.get(reg_name)
            if actual_raw is None:
                actual: Optional[str] = None
                text = "{}: not captured".format(reg_name)
            else:
                try:
                    actual_val = int(str(actual_raw), 0)
                except (ValueError, TypeError):
                    actual = str(actual_raw)
                    text = "{}: unparseable value {!r}".format(reg_name, actual_raw)
                else:
                    if actual_val == expected_val:
                        continue
                    actual = "0x{:08X}".format(actual_val)
                    text = "{}: expected 0x{:08X}, got 0x{:08X}".format(
                        reg_name, expected_val, actual_val
                    )
            entry = found.setdefault(
                (reg_name, actual),
                {
                    "text": text,
                    "on_row": False,
                    "cycles": [],
                    "detail": {
                        "register": reg_name,
                        "expected": "0x{:08X}".format(expected_val),
                        "actual": actual,
                    },
                },
            )
            if cycle is None:
                entry["on_row"] = True
            elif cycle not in entry["cycles"]:
                entry["cycles"].append(cycle)

    if not found:
        return
    mismatches: List[str] = []
    details_mismatches: List[Dict[str, Any]] = []
    for entry in found.values():
        text = entry["text"]
        detail = dict(entry["detail"])
        if entry["cycles"]:
            detail["boot_cycles"] = list(entry["cycles"])
            if not entry["on_row"]:
                text += " (boot cycle{} {})".format(
                    "s" if len(entry["cycles"]) > 1 else "",
                    ", ".join(str(cycle) for cycle in entry["cycles"]),
                )
        mismatches.append(text)
        details_mismatches.append(detail)
    raise InvariantViolation(
        invariant_name="boot_registers_match",
        description=(
            "Boot register mismatch after fault: {}".format(
                "; ".join(mismatches)
            )
        ),
        result=result,
        details={
            "mismatches": details_mismatches,
            "boot_outcome": result.boot_outcome,
            "fault_at": result.fault_at,
        },
    )


def check_boot_target_matches_metadata(
    result: FaultResult,
    result_signals: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """After a successful boot, the boot slot should match what metadata declares active.

    The state probe may report a ``semantic_state`` dict inside
    ``result_signals`` with an ``active_slot`` or ``target_slot`` field.
    If the bootloader booted into a different slot than the metadata
    indicates, the metadata interpretation is inconsistent — potentially
    caused by a fault corrupting the metadata without invalidating its
    integrity check.

    Skipped when the device did not boot successfully, when
    ``result_signals`` is absent, or when the metadata slot info cannot
    be determined (conservative — no false positives).
    """
    if result.boot_outcome != "success":
        return

    if not isinstance(result_signals, dict):
        return

    semantic = result_signals.get("semantic_state")
    if not isinstance(semantic, dict):
        return

    metadata_slot = semantic.get("active_slot") or semantic.get("target_slot")
    if metadata_slot is None:
        return

    boot_slot = result.boot_slot
    if boot_slot is None:
        return

    # Normalize to strings for comparison (probes may report ints or strings).
    if str(metadata_slot) != str(boot_slot):
        raise InvariantViolation(
            invariant_name="boot_target_matches_metadata",
            description=(
                "Bootloader booted into slot {!r} but metadata declares "
                "active/target slot {!r}. The metadata interpretation is "
                "inconsistent with the actual boot path.".format(
                    boot_slot, metadata_slot
                )
            ),
            result=result,
            details={
                "boot_slot": boot_slot,
                "metadata_slot": metadata_slot,
                "semantic_state": semantic,
            },
        )


def check_last_known_good_preserved(
    result: FaultResult,
    result_signals: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """After any fault, at least one slot must still contain a valid image.

    This catches catastrophic corruption where ALL copies of firmware are
    destroyed by a single fault — a violation of the fundamental OTA safety
    property that a known-good image must always be recoverable.

    Looks for per-slot image validity or hash-match results in
    ``result_signals.semantic_state``.  Keys checked (in order of
    preference):

    - ``slot_a_image_ok`` / ``slot_b_image_ok`` (boolean)
    - ``slot_a_hash_match`` / ``slot_b_hash_match`` (boolean)
    - ``slots`` dict with per-slot ``image_ok`` or ``hash_match`` keys

    Skipped conservatively when the necessary signal data is absent —
    will never false-positive on missing information.
    """
    if not isinstance(result_signals, dict):
        return

    semantic = result_signals.get("semantic_state")
    if not isinstance(semantic, dict):
        return

    # Strategy 1: top-level per-slot boolean fields.
    slot_validity: Dict[str, bool] = {}

    for slot_name in ("slot_a", "slot_b", "exec", "staging", "primary", "secondary"):
        ok_key = "{}_image_ok".format(slot_name)
        hash_key = "{}_hash_match".format(slot_name)
        val = semantic.get(ok_key)
        if val is None:
            val = semantic.get(hash_key)
        if val is not None:
            slot_validity[slot_name] = bool(val)

    # Strategy 2: nested slots dict.
    slots = semantic.get("slots")
    if isinstance(slots, dict) and not slot_validity:
        for slot_name, slot_data in slots.items():
            if not isinstance(slot_data, dict):
                continue
            val = slot_data.get("image_ok")
            if val is None:
                val = slot_data.get("hash_match")
            if val is not None:
                slot_validity[slot_name] = bool(val)

    # If we couldn't determine ANY slot's image validity, skip.
    if not slot_validity:
        return

    if not any(slot_validity.values()):
        raise InvariantViolation(
            invariant_name="last_known_good_preserved",
            description=(
                "All slots have corrupted/invalid images after fault. "
                "No known-good firmware remains: {}.".format(
                    ", ".join(
                        "{}={}".format(k, v)
                        for k, v in sorted(slot_validity.items())
                    )
                )
            ),
            result=result,
            details={
                "slot_validity": slot_validity,
                "fault_at": result.fault_at,
                "boot_outcome": result.boot_outcome,
            },
        )


def _lookup_dotted_state_path(
    state: Dict[str, Any], path: str, invariant_name: str
) -> Any:
    """Resolve a dotted path within nested invariant state."""
    if not isinstance(path, str) or not path.strip():
        raise ValueError("{} path must be a non-empty string".format(invariant_name))

    current: Any = state
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            raise ValueError(
                "{} path {!r} is missing component {!r}".format(
                    invariant_name, path, part
                )
            )
        current = current[part]
    return current


def _lookup_atomic_state_path(state: Dict[str, Any], path: str) -> Any:
    """Resolve a dotted path within semantic NVM state."""
    return _lookup_dotted_state_path(state, path, "atomic_state_groups member")


def check_atomic_state_groups(
    result: FaultResult,
    invariant_config: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """Jointly committed persistent state must not remain partially updated.

    Profiles declare the members of each durable transition and the stable
    value for each member before and after that transition.  At the observation
    boundary after fault handling or recovery, every member must describe the
    same boundary state: either all ``before`` or all ``after``.  A mixture
    means an interruption or reset exposed a partial commit across storage
    objects.

    The contract is opt-in because independently updatable components may
    legitimately carry different values.  Configure it under
    ``invariant_config.atomic_state_groups``.
    """
    config = invariant_config or {}
    groups = config.get("atomic_state_groups")
    if groups is None:
        return
    if not isinstance(groups, list):
        raise ValueError("atomic_state_groups must be a list")

    state = result.nvm_state
    if not isinstance(state, dict):
        raise ValueError("atomic_state_groups requires dictionary nvm_state")

    for group_index, group in enumerate(groups):
        if not isinstance(group, dict):
            raise ValueError(
                "atomic_state_groups[{}] must be a mapping".format(group_index)
            )
        name = group.get("name", "group_{}".format(group_index))
        members = group.get("members")
        if not isinstance(members, list) or len(members) < 2:
            raise ValueError(
                "atomic_state_groups {!r} must contain at least two members".format(
                    name
                )
            )

        observations: List[Dict[str, Any]] = []
        phases = set()
        for member_index, member in enumerate(members):
            if not isinstance(member, dict):
                raise ValueError(
                    "atomic_state_groups {!r} member {} must be a mapping".format(
                        name, member_index
                    )
                )
            path = member.get("path")
            if "before" not in member or "after" not in member:
                raise ValueError(
                    "atomic_state_groups {!r} member {!r} requires before and after".format(
                        name, path
                    )
                )
            before = member["before"]
            after = member["after"]
            if before == after:
                raise ValueError(
                    "atomic_state_groups {!r} member {!r} has identical before and after".format(
                        name, path
                    )
                )

            actual = _lookup_atomic_state_path(state, path)
            if actual == before:
                phase = "before"
            elif actual == after:
                phase = "after"
            else:
                phase = "unexpected"
            phases.add(phase)
            observations.append(
                {
                    "path": path,
                    "before": before,
                    "after": after,
                    "actual": actual,
                    "phase": phase,
                }
            )

        if phases == {"before"} or phases == {"after"}:
            continue

        raise InvariantViolation(
            invariant_name="atomic_state_groups",
            description=(
                "Persistent transition {!r} did not recover to a single commit "
                "boundary; observed phases: {}.".format(
                    name, ", ".join(sorted(phases))
                )
            ),
            result=result,
            details={
                "group": name,
                "observations": observations,
                "phases": sorted(phases),
                "fault_at": result.fault_at,
            },
        )


def _reference_atomicity_flatten(
    value: Any, prefix: str = ""
) -> Dict[str, Any]:
    """Flatten semantic probe mappings into dotted leaf paths."""
    if not isinstance(value, dict):
        if not prefix:
            raise ValueError("reference_state_atomicity state must be a mapping")
        return {prefix: value}
    flattened: Dict[str, Any] = {}
    for key in sorted(value, key=str):
        component = str(key)
        if not component:
            raise ValueError("reference_state_atomicity state contains an empty key")
        path = component if not prefix else prefix + "." + component
        child = value[key]
        if isinstance(child, dict):
            flattened.update(_reference_atomicity_flatten(child, path))
        else:
            flattened[path] = child
    return flattened


def _reference_atomicity_ignored(path: str, ignored: Sequence[str]) -> bool:
    return any(path == item or path.startswith(item + ".") for item in ignored)


def _reference_atomicity_repeat_rule(
    path: str, repeat_rules: Dict[str, str]
) -> str:
    matches = [
        (prefix, rule)
        for prefix, rule in repeat_rules.items()
        if path == prefix or path.startswith(prefix + ".")
    ]
    if not matches:
        return "exact"
    return max(matches, key=lambda item: len(item[0]))[1]


def _reference_atomicity_repeat_extra(
    path: str,
    repeat_rules: Dict[str, str],
    repeat_map: Dict[str, Any],
) -> Any:
    matches = [
        (prefix, rule)
        for prefix, rule in repeat_rules.items()
        if path == prefix or path.startswith(prefix + ".")
    ]
    if not matches:
        return None
    best_prefix, best_rule = max(matches, key=lambda item: len(item[0]))
    if best_rule != "append_once":
        return None
    return repeat_map.get(best_prefix)


def _reference_atomicity_repeat_delta_len(
    path: str,
    repeat_rules: Dict[str, str],
    repeat_delta_lens: Dict[str, int],
) -> Optional[int]:
    return _reference_atomicity_repeat_extra(
        path, repeat_rules, repeat_delta_lens
    )


def _reference_atomicity_list_equal(actual: Any, expected: Any) -> bool:
    if not isinstance(actual, list) or not isinstance(expected, list):
        return False
    return _reference_atomicity_strict_equal(actual, expected)


def _reference_atomicity_project_append_item(
    item: Any,
    *,
    compare_fields: Optional[Sequence[str]] = None,
    ignore_fields: Optional[Sequence[str]] = None,
) -> Optional[Dict[str, Any]]:
    if not isinstance(item, dict):
        return None
    if compare_fields is not None:
        projected: Dict[str, Any] = {}
        for field in compare_fields:
            if field not in item:
                return None
            projected[field] = item[field]
        return projected
    if ignore_fields is not None:
        ignored_set = set(ignore_fields)
        return {k: v for k, v in item.items() if str(k) not in ignored_set}
    return item


def _reference_atomicity_append_once_chunk_equal(
    actual_chunk: Any,
    expected_chunk: Any,
    *,
    compare_fields: Optional[Sequence[str]] = None,
    ignore_fields: Optional[Sequence[str]] = None,
) -> bool:
    if compare_fields is None and ignore_fields is None:
        return _reference_atomicity_list_equal(actual_chunk, expected_chunk)
    if not isinstance(actual_chunk, list) or not isinstance(expected_chunk, list):
        return False
    if len(actual_chunk) != len(expected_chunk):
        return False
    for a_item, e_item in zip(actual_chunk, expected_chunk):
        proj_a = _reference_atomicity_project_append_item(
            a_item, compare_fields=compare_fields, ignore_fields=ignore_fields
        )
        proj_e = _reference_atomicity_project_append_item(
            e_item, compare_fields=compare_fields, ignore_fields=ignore_fields
        )
        if proj_a is None or proj_e is None:
            return False
        if not _reference_atomicity_strict_equal(proj_a, proj_e):
            return False
    return True


def _reference_atomicity_append_once_extends(
    actual: Any,
    persisted_prefix: List[Any],
    expected_new_chunk: List[Any],
    *,
    compare_fields: Optional[Sequence[str]] = None,
    ignore_fields: Optional[Sequence[str]] = None,
) -> bool:
    """Verify exact whole-element preservation of persisted_prefix plus new chunk match."""
    if not isinstance(actual, list):
        return False
    prefix_len = len(persisted_prefix)
    if len(actual) != prefix_len + len(expected_new_chunk):
        return False
    if not _reference_atomicity_list_equal(actual[:prefix_len], persisted_prefix):
        return False
    return _reference_atomicity_append_once_chunk_equal(
        actual[prefix_len:],
        expected_new_chunk,
        compare_fields=compare_fields,
        ignore_fields=ignore_fields,
    )


def _reference_atomicity_validate_append_once_items(
    items: Sequence[Any],
    *,
    path: str,
    label: str,
    compare_fields: Optional[Sequence[str]],
    ignore_fields: Optional[Sequence[str]],
) -> None:
    if compare_fields is None and ignore_fields is None:
        return
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(
                "reference_state_atomicity append_once path {!r} {}[{}] must be "
                "a mapping when compare_fields/ignore_fields is configured".format(
                    path, label, idx
                )
            )
        if compare_fields is not None:
            missing = [f for f in compare_fields if f not in item]
            if missing:
                raise ValueError(
                    "reference_state_atomicity append_once path {!r} {}[{}] is "
                    "missing compare_fields key(s): {}".format(
                        path, label, idx, ", ".join(missing)
                    )
                )


def _reference_atomicity_record_state(record: Any, label: str) -> Dict[str, Any]:
    if not isinstance(record, dict):
        raise ValueError("reference_state_atomicity {} record is missing".format(label))
    state = record.get("semantic_state")
    if not isinstance(state, dict):
        signals = record.get("signals")
        if isinstance(signals, dict):
            state = signals.get("semantic_state")
    if not isinstance(state, dict):
        raise ValueError(
            "reference_state_atomicity {} record is missing semantic_state".format(
                label
            )
        )
    return state


def _reference_atomicity_control_record(
    records: Any, phase: str, label: str
) -> Dict[str, Any]:
    if not isinstance(records, list):
        raise ValueError(
            "reference_state_atomicity control {} requires update_sequence "
            "phase_records telemetry".format(label)
        )
    matches = [
        record for record in records
        if isinstance(record, dict)
        and str(record.get("phase_name") or "") == phase
    ]
    if len(matches) != 1:
        raise ValueError(
            "reference_state_atomicity control {} phase {!r} must match "
            "exactly one phase record".format(label, phase)
        )
    return matches[0]


_CONTROL_PREDICATE_KEYS = frozenset({"$any", "$ignore", "$pattern", "$in", "$not_in"})


def _reference_atomicity_is_predicate_dict(value: Any) -> bool:
    return isinstance(value, dict) and any(
        isinstance(key, str) and key.startswith("$") for key in value
    )


def _reference_atomicity_validate_predicate(value: Dict[str, Any], label: str) -> None:
    if not value:
        raise ValueError(
            "reference_state_atomicity {} predicate must not be empty".format(label)
        )
    non_meta = sorted(
        str(key) for key in value if not (isinstance(key, str) and key.startswith("$"))
    )
    if non_meta:
        raise ValueError(
            "reference_state_atomicity {} cannot mix predicate keys with field(s): {}".format(
                label, ", ".join(non_meta)
            )
        )
    unknown = sorted(set(value) - _CONTROL_PREDICATE_KEYS)
    if unknown:
        raise ValueError(
            "reference_state_atomicity {} has unknown predicate key(s): {}".format(
                label, ", ".join(unknown)
            )
        )
    if "$any" in value:
        if value["$any"] is not True or len(value) != 1:
            raise ValueError(
                "reference_state_atomicity {} predicate '$any' must be True and sole key".format(
                    label
                )
            )
        return
    if "$ignore" in value:
        if value["$ignore"] is not True or len(value) != 1:
            raise ValueError(
                "reference_state_atomicity {} predicate '$ignore' must be True and sole key".format(
                    label
                )
            )
        return
    if "$pattern" in value:
        pattern = value["$pattern"]
        if not isinstance(pattern, str) or not pattern:
            raise ValueError(
                "reference_state_atomicity {} predicate '$pattern' must be a non-empty string".format(
                    label
                )
            )
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(
                "reference_state_atomicity {} predicate '$pattern' is invalid: {}".format(
                    label, exc
                )
            )
    for list_key in ("$in", "$not_in"):
        if list_key in value:
            candidates = value[list_key]
            if not isinstance(candidates, list) or not candidates:
                raise ValueError(
                    "reference_state_atomicity {} predicate {!r} must be a non-empty list".format(
                        label, list_key
                    )
                )


def _reference_atomicity_validate_expected_value(value: Any, label: str) -> None:
    if isinstance(value, dict):
        if _reference_atomicity_is_predicate_dict(value):
            _reference_atomicity_validate_predicate(value, label)
            return
        for key in sorted(value, key=str):
            _reference_atomicity_validate_expected_value(
                value[key], "{}.{}".format(label, key)
            )
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _reference_atomicity_validate_expected_value(
                item, "{}[{}]".format(label, index)
            )


def _reference_atomicity_flatten_expected(
    value: Any, label: str, prefix: str = ""
) -> Dict[str, Any]:
    """Flatten declared control state mappings, keeping $-predicate dicts as leaves."""
    if not isinstance(value, dict):
        if not prefix:
            raise ValueError(
                "reference_state_atomicity control {} must be a mapping".format(label)
            )
        _reference_atomicity_validate_expected_value(
            value, "control {} path {!r}".format(label, prefix)
        )
        return {prefix: value}
    if prefix and _reference_atomicity_is_predicate_dict(value):
        _reference_atomicity_validate_predicate(
            value, "control {} path {!r}".format(label, prefix)
        )
        return {prefix: value}
    if not prefix and _reference_atomicity_is_predicate_dict(value):
        raise ValueError(
            "reference_state_atomicity control {} cannot be a bare predicate".format(
                label
            )
        )
    flattened: Dict[str, Any] = {}
    for key in sorted(value, key=str):
        component = str(key)
        if not component:
            raise ValueError(
                "reference_state_atomicity control {} contains an empty key".format(
                    label
                )
            )
        path = component if not prefix else prefix + "." + component
        child = value[key]
        if isinstance(child, dict):
            if _reference_atomicity_is_predicate_dict(child):
                _reference_atomicity_validate_predicate(
                    child, "control {} path {!r}".format(label, path)
                )
                flattened[path] = child
            else:
                flattened.update(
                    _reference_atomicity_flatten_expected(child, label, path)
                )
        else:
            _reference_atomicity_validate_expected_value(
                child, "control {} path {!r}".format(label, path)
            )
            flattened[path] = child
    return flattened


def _reference_atomicity_parse_control_ignore_fields(
    raw: Any, label: str
) -> Dict[str, Tuple[str, ...]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError(
            "reference_state_atomicity {} ignore_fields must be a mapping".format(label)
        )
    parsed: Dict[str, Tuple[str, ...]] = {}
    for raw_path, raw_fields in raw.items():
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValueError(
                "reference_state_atomicity {} ignore_fields paths must be non-empty strings".format(
                    label
                )
            )
        path = raw_path.strip()
        if not isinstance(raw_fields, list) or not raw_fields:
            raise ValueError(
                "reference_state_atomicity {} ignore_fields.{!r} must be a non-empty list".format(
                    label, path
                )
            )
        fields: List[str] = []
        for field in raw_fields:
            if not isinstance(field, str) or not field.strip():
                raise ValueError(
                    "reference_state_atomicity {} ignore_fields.{!r} entries must be non-empty strings".format(
                        label, path
                    )
                )
            norm = field.strip()
            if norm in fields:
                raise ValueError(
                    "reference_state_atomicity {} ignore_fields.{!r} repeats field {!r}".format(
                        label, path, norm
                    )
                )
            fields.append(norm)
        parsed[path] = tuple(fields)
    return parsed


def _reference_atomicity_merge_ignore_fields(
    base: Dict[str, Tuple[str, ...]],
    extra: Dict[str, Tuple[str, ...]],
) -> Dict[str, Tuple[str, ...]]:
    if not base:
        return dict(extra)
    if not extra:
        return dict(base)
    merged = dict(base)
    for path, fields in extra.items():
        if path in merged:
            combined = list(merged[path])
            for field in fields:
                if field not in combined:
                    combined.append(field)
            merged[path] = tuple(combined)
        else:
            merged[path] = fields
    return merged


def _reference_atomicity_strict_equal(actual: Any, expected: Any) -> bool:
    if type(actual) is not type(expected):
        return False
    if isinstance(actual, list):
        if len(actual) != len(expected):
            return False
        return all(
            _reference_atomicity_strict_equal(a_item, e_item)
            for a_item, e_item in zip(actual, expected)
        )
    if isinstance(actual, dict):
        if set(actual) != set(expected):
            return False
        return all(
            _reference_atomicity_strict_equal(actual[k], expected[k]) for k in actual
        )
    return actual == expected


def _reference_atomicity_match_predicate(
    observed: Any, predicate: Dict[str, Any], label: str, path: str
) -> None:
    if "$any" in predicate or "$ignore" in predicate:
        return
    if "$pattern" in predicate:
        pattern = predicate["$pattern"]
        if not isinstance(observed, str) or re.search(pattern, observed) is None:
            raise ValueError(
                "reference_state_atomicity control {} path {!r} expected pattern "
                "{!r}, observed {!r}".format(label, path, pattern, observed)
            )
    if "$in" in predicate:
        allowed = predicate["$in"]
        if not any(_reference_atomicity_strict_equal(observed, cand) for cand in allowed):
            raise ValueError(
                "reference_state_atomicity control {} path {!r} expected one of "
                "{!r}, observed {!r}".format(label, path, allowed, observed)
            )
    if "$not_in" in predicate:
        disallowed = predicate["$not_in"]
        if any(_reference_atomicity_strict_equal(observed, cand) for cand in disallowed):
            raise ValueError(
                "reference_state_atomicity control {} path {!r} observed forbidden "
                "value {!r}".format(label, path, observed)
            )


def _reference_atomicity_match_declared_value(
    observed: Any,
    expected: Any,
    label: str,
    path: str,
    ignored_fields: Optional[Sequence[str]] = None,
) -> None:
    if isinstance(expected, dict) and _reference_atomicity_is_predicate_dict(expected):
        _reference_atomicity_match_predicate(observed, expected, label, path)
        return
    if isinstance(expected, list):
        if not isinstance(observed, list):
            raise ValueError(
                "reference_state_atomicity control {} path {!r} expected {!r}, "
                "observed {!r}".format(label, path, expected, observed)
            )
        if len(observed) != len(expected):
            raise ValueError(
                "reference_state_atomicity control {} path {!r} expected length {}, "
                "observed length {} ({!r})".format(
                    label, path, len(expected), len(observed), observed
                )
            )
        for index, (obs_item, exp_item) in enumerate(zip(observed, expected)):
            _reference_atomicity_match_declared_value(
                obs_item,
                exp_item,
                label,
                "{}[{}]".format(path, index),
                ignored_fields=ignored_fields,
            )
        return
    if isinstance(expected, dict):
        if not isinstance(observed, dict):
            raise ValueError(
                "reference_state_atomicity control {} path {!r} expected mapping "
                "{!r}, observed {!r}".format(label, path, expected, observed)
            )
        ignored_set = set(ignored_fields or ())
        if not expected:
            filtered_obs = (
                {k: v for k, v in observed.items() if k not in ignored_set}
                if ignored_set
                else observed
            )
            if filtered_obs != {}:
                raise ValueError(
                    "reference_state_atomicity control {} path {!r} expected {{}}, "
                    "observed {!r}".format(label, path, observed)
                )
            return
        for key in sorted(expected, key=str):
            if str(key) in ignored_set:
                continue
            exp_val = expected[key]
            field_path = "{}.{}".format(path, key)
            if (
                isinstance(exp_val, dict)
                and _reference_atomicity_is_predicate_dict(exp_val)
                and exp_val.get("$ignore") is True
            ):
                continue
            if key not in observed:
                raise ValueError(
                    "reference_state_atomicity control {} path {!r} is missing".format(
                        label, field_path
                    )
                )
            _reference_atomicity_match_declared_value(
                observed[key],
                exp_val,
                label,
                field_path,
                ignored_fields=None,
            )
        return
    if type(observed) is not type(expected) or observed != expected:
        raise ValueError(
            "reference_state_atomicity control {} path {!r} expected "
            "{!r}, observed {!r}".format(label, path, expected, observed)
        )


def _reference_atomicity_path_ignored_leaf(
    path: str, ignore_fields: Dict[str, Tuple[str, ...]]
) -> bool:
    for prefix, fields in ignore_fields.items():
        for field in fields:
            if path == "{}.{}".format(prefix, field):
                return True
    return False


def _reference_atomicity_compare_declared_state(
    actual: Dict[str, Any],
    expected: Dict[str, Any],
    label: str,
    *,
    ignore_fields: Optional[Dict[str, Tuple[str, ...]]] = None,
) -> None:
    expected_flat = _reference_atomicity_flatten_expected(expected, label)
    if not expected_flat:
        raise ValueError(
            "reference_state_atomicity control {} must declare at least one "
            "state leaf".format(label)
        )
    ignore_map = ignore_fields or {}
    for path, value in expected_flat.items():
        if _reference_atomicity_path_ignored_leaf(path, ignore_map):
            continue
        if (
            isinstance(value, dict)
            and _reference_atomicity_is_predicate_dict(value)
            and value.get("$ignore") is True
        ):
            continue
        observed = _lookup_dotted_state_path(
            actual, path, "reference_state_atomicity control " + label
        )
        _reference_atomicity_match_declared_value(
            observed,
            value,
            label,
            path,
            ignored_fields=ignore_map.get(path),
        )


def _reference_atomicity_address(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError(
            "reference_state_atomicity control {} must be an address".format(
                label
            )
        )
    try:
        address = int(value, 0) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        raise ValueError(
            "reference_state_atomicity control {} must be an address".format(
                label
            )
        )
    if not (0 <= address <= 0xFFFFFFFF):
        raise ValueError(
            "reference_state_atomicity control {} must be an unsigned 32-bit "
            "address".format(label)
        )
    return address


def _reference_atomicity_extract_fault_pc(observed: Dict[str, Any]) -> Any:
    """Return runtime fault-site address telemetry from a control/phase record."""
    raw_address = observed.get("fault_address")
    if raw_address is not None:
        return raw_address
    raw_address = observed.get("fault_pc")
    if raw_address is not None:
        return raw_address
    signals = observed.get("signals")
    if isinstance(signals, dict):
        raw_address = signals.get("fault_pc")
        if raw_address is not None:
            return raw_address
        for timing_source in (
            signals.get("recovery_execution"),
            signals,
        ):
            if not isinstance(timing_source, dict):
                continue
            for key in ("fault_timing", "phase1_fault_timing"):
                timing = timing_source.get(key)
                if not isinstance(timing, dict):
                    continue
                first = timing.get("fault_first_active")
                if isinstance(first, dict) and first.get("pc") is not None:
                    return first.get("pc")
    return None


def _check_reference_atomicity_control(
    result: FaultResult,
    raw_control: Any,
    result_dict: Dict[str, Any],
    boot_cycles: Optional[Any] = None,
    *,
    is_control: bool = True,
) -> None:
    """Fail closed on opt-in reference assertions for control and fault rows."""
    if raw_control is None:
        return
    if not isinstance(raw_control, dict) or not raw_control:
        raise ValueError(
            "reference_state_atomicity control must be a non-empty mapping"
        )
    unknown = sorted(
        set(raw_control) - {
            "baseline",
            "clean_state",
            "fault_site",
            "require_initial_cycle_change",
            "cycle_states",
            "ignore_fields",
        }
    )
    if unknown:
        raise ValueError(
            "reference_state_atomicity control has unknown field(s): {}".format(
                ", ".join(unknown)
            )
        )
    control_ignore_fields = _reference_atomicity_parse_control_ignore_fields(
        raw_control.get("ignore_fields"), "control"
    )
    req_initial = raw_control.get("require_initial_cycle_change")
    if req_initial is not None and not isinstance(req_initial, bool):
        raise ValueError(
            "reference_state_atomicity control require_initial_cycle_change "
            "must be boolean"
        )
    raw_cycle_states = raw_control.get("cycle_states")
    parsed_cycle_states: List[Tuple[int, Dict[str, Any], Dict[str, Tuple[str, ...]]]] = []
    if raw_cycle_states is not None:
        if not isinstance(raw_cycle_states, list) or not raw_cycle_states:
            raise ValueError(
                "reference_state_atomicity control cycle_states must be a "
                "non-empty list"
            )
        seen_cycle_indices = set()
        for index, item in enumerate(raw_cycle_states):
            if (
                not isinstance(item, dict)
                or "cycle" not in item
                or "state" not in item
                or not (set(item) <= {"cycle", "state", "ignore_fields"})
            ):
                raise ValueError(
                    "reference_state_atomicity control cycle_states[{}] "
                    "requires cycle and state".format(index)
                )
            cyc_idx = item.get("cycle")
            expected = item.get("state")
            if (
                isinstance(cyc_idx, bool)
                or not isinstance(cyc_idx, int)
                or cyc_idx < 0
                or not isinstance(expected, dict)
            ):
                raise ValueError(
                    "reference_state_atomicity control cycle_states[{}] "
                    "requires a non-negative integer cycle and state mapping".format(
                        index
                    )
                )
            if cyc_idx in seen_cycle_indices:
                raise ValueError(
                    "reference_state_atomicity control cycle_states repeats "
                    "cycle {}".format(cyc_idx)
                )
            seen_cycle_indices.add(cyc_idx)
            item_ignore = _reference_atomicity_parse_control_ignore_fields(
                item.get("ignore_fields"),
                "control cycle_states[{}]".format(index),
            )
            if not _reference_atomicity_flatten_expected(
                expected, "cycle_states[{}]".format(index)
            ):
                raise ValueError(
                    "reference_state_atomicity control cycle_states[{}] must "
                    "declare at least one state leaf".format(index)
                )
            parsed_cycle_states.append(
                (
                    cyc_idx,
                    expected,
                    _reference_atomicity_merge_ignore_fields(
                        control_ignore_fields, item_ignore
                    ),
                )
            )
    if is_control and parsed_cycle_states:
        cycles = (
            boot_cycles if boot_cycles is not None else result_dict.get("boot_cycles")
        )
        if not isinstance(cycles, list):
            raise ValueError(
                "reference_state_atomicity control cycle_states requires "
                "control boot_cycles"
            )
        for index, (cyc_idx, expected, merged_ignore) in enumerate(parsed_cycle_states):
            if cyc_idx >= len(cycles):
                raise ValueError(
                    "reference_state_atomicity control cycle_states[{}] "
                    "references missing control boot cycle {} (only {} recorded)".format(
                        index, cyc_idx, len(cycles)
                    )
                )
            actual_cycle = _reference_atomicity_record_state(
                cycles[cyc_idx], "control boot cycle {}".format(cyc_idx)
            )
            _reference_atomicity_compare_declared_state(
                actual_cycle,
                expected,
                "cycle_states[{}] (cycle {})".format(index, cyc_idx),
                ignore_fields=merged_ignore,
            )
    sequence = result_dict.get("update_sequence")
    records = sequence.get("phase_records") if isinstance(sequence, dict) else None

    baseline = raw_control.get("baseline")
    if baseline is not None:
        baselines = baseline if isinstance(baseline, list) else [baseline]
        if not baselines:
            raise ValueError(
                "reference_state_atomicity control baseline must not be empty"
            )
        seen_phases = set()
        for index, item in enumerate(baselines):
            if (
                not isinstance(item, dict)
                or "phase" not in item
                or "state" not in item
                or not (set(item) <= {"phase", "state", "ignore_fields"})
            ):
                raise ValueError(
                    "reference_state_atomicity control baseline requires phase and state"
                )
            phase = item.get("phase")
            expected = item.get("state")
            if (
                not isinstance(phase, str)
                or not phase.strip()
                or not isinstance(expected, dict)
            ):
                raise ValueError(
                    "reference_state_atomicity control baseline requires a non-empty "
                    "phase and state mapping"
                )
            phase = phase.strip()
            if phase in seen_phases:
                raise ValueError(
                    "reference_state_atomicity control baseline repeats phase {!r}".format(
                        phase
                    )
                )
            seen_phases.add(phase)
            label = "baseline" if len(baselines) == 1 else "baseline[{}]".format(index)
            item_ignore = _reference_atomicity_parse_control_ignore_fields(
                item.get("ignore_fields"), "control " + label
            )
            record = _reference_atomicity_control_record(
                records, phase, "baseline"
            )
            if not is_control and record.get("fault_injection") is True:
                continue
            actual = _reference_atomicity_record_state(record, "control baseline")
            _reference_atomicity_compare_declared_state(
                actual,
                expected,
                label,
                ignore_fields=_reference_atomicity_merge_ignore_fields(
                    control_ignore_fields, item_ignore
                ),
            )

    fault_site = raw_control.get("fault_site")
    fault_site_phase: Optional[str] = None
    if isinstance(fault_site, dict):
        raw_fault_phase = fault_site.get("phase")
        if isinstance(raw_fault_phase, str) and raw_fault_phase.strip():
            fault_site_phase = raw_fault_phase.strip()

    clean_state = raw_control.get("clean_state")
    if clean_state is not None:
        if not isinstance(clean_state, dict):
            raise ValueError(
                "reference_state_atomicity control clean_state must be a mapping"
            )
        if not _reference_atomicity_flatten_expected(clean_state, "clean_state"):
            raise ValueError(
                "reference_state_atomicity control clean_state must declare at "
                "least one state leaf"
            )
        observations: List[Tuple[str, Dict[str, Any]]] = []
        if not is_control and (not isinstance(records, list) or not records):
            raise ValueError(
                "reference_state_atomicity control clean_state requires "
                "update_sequence phase_records telemetry"
            )
        if isinstance(records, list):
            for index, record in enumerate(records):
                if (
                    isinstance(record, dict)
                    and record.get("fault_injection") is False
                ):
                    raw_phase_name = str(record.get("phase_name") or "").strip()
                    if (
                        fault_site_phase is not None
                        and raw_phase_name == fault_site_phase
                    ):
                        continue
                    phase_name = raw_phase_name or str(index)
                    observations.append((
                        "clean_state phase {!r}".format(phase_name),
                        _reference_atomicity_record_state(
                            record, "control clean phase {}".format(index)
                        ),
                    ))
        if is_control:
            cycles = boot_cycles if boot_cycles is not None else result_dict.get("boot_cycles")
            if cycles is not None and not isinstance(cycles, list):
                raise ValueError(
                    "reference_state_atomicity control clean_state boot_cycles must be a list"
                )
            if isinstance(cycles, list):
                for index, record in enumerate(cycles):
                    observations.append((
                        "clean_state boot_cycles[{}]".format(index),
                        _reference_atomicity_record_state(
                            record, "control boot cycle {}".format(index)
                        ),
                    ))
            actual = result.nvm_state
            if not isinstance(actual, dict):
                actual = result_dict.get("semantic_state")
            if not isinstance(actual, dict):
                raise ValueError(
                    "reference_state_atomicity control clean_state requires semantic_state"
                )
            observations.append(("clean_state final", actual))
        for label, state in observations:
            _reference_atomicity_compare_declared_state(
                state, clean_state, label, ignore_fields=control_ignore_fields
            )

    if is_control and fault_site is not None:
        if not isinstance(fault_site, dict):
            raise ValueError(
                "reference_state_atomicity control fault_site must be a mapping"
            )
        unknown = sorted(
            set(fault_site) - {
                "phase", "outcomes", "ranges", "address_path", "address_pattern",
                "symbol", "file", "line",
            }
        )
        if unknown:
            raise ValueError(
                "reference_state_atomicity control fault_site has unknown field(s): {}".format(
                    ", ".join(unknown)
                )
            )
        phase = fault_site.get("phase")
        if phase is not None:
            if not isinstance(phase, str) or not phase.strip():
                raise ValueError(
                    "reference_state_atomicity control fault_site phase must be "
                    "a non-empty string"
                )
            observed = _reference_atomicity_control_record(
                records, phase.strip(), "fault_site"
            )
        else:
            observed = result_dict
        outcomes = fault_site.get("outcomes")
        has_symbolic_meta = bool(
            fault_site.get("symbol") is not None or fault_site.get("file") is not None
        )
        if outcomes is not None:
            if not isinstance(outcomes, list) or not outcomes or not all(
                isinstance(value, str) and value.strip() for value in outcomes
            ):
                raise ValueError(
                    "reference_state_atomicity control fault_site outcomes must be "
                    "a non-empty list"
                )
            outcome = observed.get("boot_outcome")
            if outcome is None:
                outcome = observed.get("final_boot_outcome")
            if outcome is None:
                outcome = observed.get("final_outcome")
            if outcome is None and phase is None:
                outcome = result.boot_outcome
            if str(outcome or "") not in {value.strip() for value in outcomes}:
                raise ValueError(
                    "reference_state_atomicity control fault_site outcome {!r} is "
                    "not allowed".format(outcome)
                )
        elif not has_symbolic_meta:
            raise ValueError(
                "reference_state_atomicity control fault_site outcomes must be "
                "a non-empty list"
            )
        ranges = fault_site.get("ranges")
        if not isinstance(ranges, list) or not ranges:
            raise ValueError(
                "reference_state_atomicity control fault_site ranges must be "
                "a non-empty list"
            )
        normalized_ranges: List[Tuple[int, int]] = []
        for index, bounds in enumerate(ranges):
            if not isinstance(bounds, dict) or set(bounds) != {"start", "end"}:
                raise ValueError(
                    "reference_state_atomicity control fault_site ranges[{}] "
                    "requires start and end".format(index)
                )
            start = _reference_atomicity_address(
                bounds["start"], "fault_site range start"
            )
            end = _reference_atomicity_address(
                bounds["end"], "fault_site range end"
            )
            if end < start:
                raise ValueError(
                    "reference_state_atomicity control fault_site range end "
                    "precedes start"
                )
            normalized_ranges.append((start, end))
        address_path = fault_site.get("address_path")
        address_pattern = fault_site.get("address_pattern")
        compiled_address_pattern: Optional[re.Pattern[str]] = None
        if address_pattern is not None:
            if address_path is None:
                raise ValueError(
                    "reference_state_atomicity control fault_site address_pattern "
                    "requires address_path"
                )
            if not isinstance(address_pattern, str) or not address_pattern:
                raise ValueError(
                    "reference_state_atomicity control fault_site address_pattern "
                    "must be a non-empty regex"
                )
            try:
                compiled_address_pattern = re.compile(address_pattern)
            except re.error as exc:
                raise ValueError(
                    "reference_state_atomicity control fault_site address_pattern "
                    "is invalid: {}".format(exc)
                )
            if compiled_address_pattern.groups > 1:
                raise ValueError(
                    "reference_state_atomicity control fault_site address_pattern "
                    "must declare at most one capture group"
                )
        if address_path is not None:
            if not isinstance(address_path, str) or not address_path.strip():
                raise ValueError(
                    "reference_state_atomicity control fault_site address_path "
                    "must be a non-empty string"
                )
            if (
                phase is None
                and not isinstance(observed.get("semantic_state"), dict)
                and not (
                    isinstance(observed.get("signals"), dict)
                    and isinstance(observed["signals"].get("semantic_state"), dict)
                )
                and isinstance(result.nvm_state, dict)
            ):
                observed_state = result.nvm_state
            else:
                observed_state = _reference_atomicity_record_state(
                    observed, "control fault_site"
                )
            raw_address = _lookup_dotted_state_path(
                observed_state,
                address_path.strip(),
                "reference_state_atomicity control fault_site",
            )
            address_label = "fault_site address_path {!r}".format(
                address_path.strip()
            )
            if compiled_address_pattern is not None:
                if not isinstance(raw_address, str):
                    raise ValueError(
                        "reference_state_atomicity control {} must be a string "
                        "when address_pattern is configured".format(address_label)
                    )
                match = compiled_address_pattern.search(raw_address)
                if match is None:
                    raise ValueError(
                        "reference_state_atomicity control {} did not match "
                        "address_pattern".format(address_label)
                    )
                raw_address = (
                    match.group(1)
                    if compiled_address_pattern.groups == 1
                    else match.group(0)
                )
        else:
            raw_address = _reference_atomicity_extract_fault_pc(observed)
            address_label = "fault_site fault_address"
        address = _reference_atomicity_address(raw_address, address_label)
        if not any(start <= address <= end for start, end in normalized_ranges):
            raise ValueError(
                "reference_state_atomicity control fault_site address 0x{:X} "
                "is outside the allowed ranges".format(address)
            )


def _reference_atomicity_observation(
    path: str,
    before: Any,
    after: Any,
    actual: Any,
    stage: str,
    phase: str,
) -> Dict[str, Any]:
    return {
        "path": path,
        "before": before,
        "after": after,
        "actual": actual,
        "stage": stage,
        "phase": phase,
    }


def _reference_atomicity_path_finding_code(
    category: str,
    finding_code: str,
    finding_codes: Dict[str, str],
) -> str:
    return finding_codes.get(category, finding_code)


def _reference_atomicity_valid_value(actual: Any, valid_values: Sequence[Any]) -> bool:
    """Match declared values without Python's bool/integer equivalence."""
    return any(
        type(actual) is type(expected) and actual == expected
        for expected in valid_values
    )


def _reference_atomicity_matches_verify_spec(
    actual: Any, spec: Dict[str, Any]
) -> bool:
    """Evaluate all configured predicates on a verify_only spec."""
    valid_values = spec.get("valid_values")
    if valid_values is not None and not _reference_atomicity_valid_value(
        actual, valid_values
    ):
        return False
    invalid_values = spec.get("invalid_values")
    if invalid_values is not None and _reference_atomicity_valid_value(
        actual, invalid_values
    ):
        return False
    valid_pattern_re = spec.get("valid_pattern_re")
    if valid_pattern_re is not None:
        if not isinstance(actual, str) or valid_pattern_re.search(actual) is None:
            return False
    return True


def _check_reference_atomicity_forbidden_paths(
    flattened: Dict[str, Any], label: str, patterns: Sequence[str]
) -> None:
    if not patterns:
        return
    for path in sorted(flattened):
        for pattern in patterns:
            if any(character in pattern for character in "*?["):
                matched = fnmatch.fnmatchcase(path, pattern)
            else:
                matched = path == pattern or path.startswith(pattern + ".")
            if matched:
                raise ValueError(
                    "reference_state_atomicity forbidden reference path {!r} "
                    "matched {} leaf {!r}".format(pattern, label, path)
                )


def _reference_atomicity_extra_category(
    path: str, rules: Dict[str, str]
) -> str:
    """Classify an unexpected leaf using the most-specific matching rule."""
    matches: List[Tuple[str, str]] = []
    for pattern, category in rules.items():
        if any(character in pattern for character in "*?["):
            matched = fnmatch.fnmatchcase(path, pattern)
        else:
            matched = path == pattern or path.startswith(pattern + ".")
        if matched:
            matches.append((pattern, category))
    if not matches:
        return "untouched"
    return max(matches, key=lambda item: len(item[0]))[1]


def _reference_atomicity_path_matches(path: str, patterns: Sequence[str]) -> bool:
    """Match a leaf against dotted prefixes or shell-style patterns."""
    for pattern in patterns:
        if any(character in pattern for character in "*?["):
            if fnmatch.fnmatchcase(path, pattern):
                return True
        elif path == pattern or path.startswith(pattern + "."):
            return True
    return False


def _reference_atomicity_parse_failed_boots(raw: Any) -> Tuple[bool, List[str]]:
    """Parse ``failed_boots`` into (check_untouched, path patterns)."""
    if raw is None:
        return False, []
    if not isinstance(raw, dict):
        raise ValueError("reference_state_atomicity failed_boots must be a mapping")
    unknown = sorted(str(key) for key in set(raw) - {"check_untouched", "paths"})
    if unknown:
        raise ValueError(
            "reference_state_atomicity failed_boots has unknown field(s): {}".format(
                ", ".join(unknown)
            )
        )
    check_untouched = raw.get("check_untouched", False)
    if not isinstance(check_untouched, bool):
        raise ValueError(
            "reference_state_atomicity failed_boots check_untouched must be boolean"
        )
    raw_paths = raw.get("paths")
    if raw_paths is None:
        raw_paths = []
    if not isinstance(raw_paths, list) or not all(
        isinstance(path, str) and path.strip() for path in raw_paths
    ):
        raise ValueError(
            "reference_state_atomicity failed_boots paths must be a list of patterns"
        )
    if raw_paths and not check_untouched:
        raise ValueError(
            "reference_state_atomicity failed_boots paths requires check_untouched: true"
        )
    return check_untouched, [path.strip() for path in raw_paths]


def _check_reference_atomicity_failed_boots(
    result: FaultResult,
    result_dict: Dict[str, Any],
    cycles: Any,
    final_outcome: Any,
    *,
    untouched_paths: Sequence[str],
    scope_patterns: Sequence[str],
    reference_paths: Any,
    before_flat: Dict[str, Any],
    after_flat: Dict[str, Any],
    changed_paths: Sequence[str],
    unchanged_paths: Sequence[str],
    ignored: Sequence[str],
    verified_content: Callable[[str], bool],
    extra_path_categories: Dict[str, str],
    verification_specs_by_check: Dict[str, Dict[str, Any]],
    repeat_rules: Dict[str, str],
    tolerated: Dict[str, List[Any]],
    fault_record_paths: Sequence[str],
    fault_record_patterns: Dict[str, "re.Pattern[str]"],
    finding_code: str,
    finding_codes: Dict[str, str],
    check_names: Dict[str, str],
    before_phase: Any,
) -> None:
    """Judge untouched paths on every boot of a row whose final boot failed.

    Untouched means what it means on a successful row: a tracked leaf the
    clean control left at its ``before`` value, or an unexpected leaf that
    ``extra_path_categories`` does not classify as rewritten.  Nothing is
    asserted about the paths the control rewrote, because a boot that did not
    succeed has not finished deciding between ``before`` and ``after``.
    """
    if result_dict.get("infrastructure_error"):
        return
    judged: List[Tuple[int, Any, Dict[str, Any], Dict[str, Any]]] = []
    # Boots that ran but returned no probe state: (cycle, evaluation error).
    unobserved: List[Tuple[int, str]] = []
    if isinstance(cycles, list) and cycles:
        for index, record in enumerate(cycles):
            if isinstance(record, dict) and (
                record.get("infrastructure_error")
                # The point's budget ran out before this boot started.
                or record.get("skipped_due_to_point_budget")
            ):
                continue
            try:
                state = _reference_atomicity_record_state(
                    record, "failed-boot cycle {}".format(index)
                )
            except ValueError as exc:
                unobserved.append((index, str(exc)))
                continue
            judged.append((index, record.get("boot_outcome"), state, record))
    else:
        if not isinstance(result.nvm_state, dict):
            raise ValueError("reference_state_atomicity requires semantic cut state")
        judged.append((0, final_outcome, result.nvm_state, result_dict))

    def boot_faulted(outcome: Any, record: Dict[str, Any]) -> bool:
        """Whether this boot itself failed in a way that may leave a fault record."""
        if str(outcome or "").strip().lower() in {
            "", "success", "infra_error", "infrastructure_error", "timeout",
        }:
            return False
        return not str(record.get("stop_reason") or "").strip().lower().startswith(
            ("runfor_infrastructure_error", "wall_timeout")
        )

    def in_scope(path: str) -> bool:
        return not scope_patterns or _reference_atomicity_path_matches(
            path, scope_patterns
        )

    selected = [path for path in untouched_paths if in_scope(path)]
    for pattern in scope_patterns:
        if not any(
            _reference_atomicity_path_matches(path, [pattern])
            for path in untouched_paths
        ):
            raise ValueError(
                "reference_state_atomicity failed_boots path {!r} matches no "
                "untouched reference leaf".format(pattern)
            )

    cut_observations: List[Dict[str, Any]] = []
    repeat_observations: List[Dict[str, Any]] = []
    violations: List[Dict[str, Any]] = []
    # The fault record each path holds from an earlier boot that failed.
    fault_record_values: Dict[str, Any] = {}
    for cycle_index, cycle_outcome, state, cycle_record in judged:
        stage = "cut" if cycle_index == 0 else "repeat"
        observations = cut_observations if cycle_index == 0 else repeat_observations
        flat = _reference_atomicity_flatten(state)
        faulted = boot_faulted(cycle_outcome, cycle_record)
        for path in selected:
            expected = before_flat[path]
            present = path in flat
            actual = flat.get(path)
            verification = verification_specs_by_check.get(path)
            repeat_rule = _reference_atomicity_repeat_rule(path, repeat_rules)
            if not present:
                phase = "missing"
            elif verification is not None:
                if _reference_atomicity_matches_verify_spec(actual, verification):
                    phase = "verified"
                elif cycle_index == 0 and actual in tolerated.get(path, []):
                    phase = "tolerated"
                else:
                    phase = "unexpected"
            elif actual == expected:
                phase = "before"
            # Repeat rules describe boots after the cut boot.
            elif cycle_index > 0 and repeat_rule == "any":
                phase = "any"
            elif (
                cycle_index > 0
                and repeat_rule == "append_only"
                and isinstance(expected, list)
                and isinstance(actual, list)
                and actual[:len(expected)] == expected
            ):
                phase = "append_only"
            elif (
                path in fault_record_values
                and type(actual) is type(fault_record_values[path])
                and actual == fault_record_values[path]
            ):
                # An earlier failed boot wrote this record and it is kept.
                phase = "fault_record"
            elif path in fault_record_paths and faulted and (
                fault_record_patterns.get(path) is None
                or (
                    isinstance(actual, str)
                    and fault_record_patterns[path].search(actual) is not None
                )
            ):
                # Only a boot that itself failed may write a fault record.
                phase = "fault_record"
                fault_record_values[path] = actual
            elif cycle_index == 0 and actual in tolerated.get(path, []):
                phase = "tolerated"
            else:
                phase = "unexpected"
            observation = _reference_atomicity_observation(
                path, expected, after_flat[path], actual, stage, phase
            )
            observation["cycle"] = cycle_index
            observation["boot_outcome"] = cycle_outcome
            observations.append(observation)
            if phase in {"missing", "unexpected"}:
                violations.append(observation)
        for path in sorted(set(flat) - set(reference_paths)):
            if (
                _reference_atomicity_ignored(path, ignored)
                or verified_content(path)
                or not in_scope(path)
                or _reference_atomicity_extra_category(path, extra_path_categories)
                != "untouched"
            ):
                continue
            observation = _reference_atomicity_observation(
                path, None, None, flat[path], stage, "unexpected"
            )
            observation["cycle"] = cycle_index
            observation["boot_outcome"] = cycle_outcome
            observations.append(observation)
            violations.append(observation)
    if not violations:
        if unobserved:
            # Nothing observed contradicts the reference, and a boot that ran
            # could not be read: the row cannot be judged.
            raise ValueError(unobserved[0][1])
        return

    applied_code = _reference_atomicity_path_finding_code(
        "untouched", finding_code, finding_codes
    )
    if finding_codes:
        for violation in violations:
            violation["finding_code"] = applied_code
    details: Dict[str, Any] = {
        "violations": violations,
        "cut_observations": cut_observations,
        "repeat_observations": repeat_observations,
        "changed_paths": list(changed_paths),
        "unchanged_paths": list(unchanged_paths),
        "before_phase": before_phase,
        "tolerated_state": None,
        "fault_at": result.fault_at,
        "failed_boots": {
            "final_boot_outcome": final_outcome,
            "judged_cycles": [index for index, _outcome, _state, _record in judged],
            "checked_paths": list(selected),
        },
        "finding_code": applied_code,
    }
    if finding_codes:
        details["finding_codes"] = [applied_code]
    if unobserved:
        details["failed_boots"]["unobserved_cycles"] = [
            index for index, _error in unobserved
        ]
    for stage, key in (("cut", "after_cut"), ("repeat", "after_repeat")):
        staged = []
        for item in violations:
            if item["stage"] != stage:
                continue
            evidence = dict(item)
            expected = before_flat.get(item["path"])
            evidence["expected"] = expected
            if item["phase"] == "missing" or (
                item.get("actual") is None and expected is not None
            ):
                evidence["disposition"] = "lost"
            else:
                evidence["disposition"] = "changed"
            staged.append(evidence)
        if staged:
            details[key] = staged
    raise InvariantViolation(
        invariant_name=check_names.get("untouched", "reference_state_atomicity"),
        description=(
            "Untouched state changed on a boot of a row whose final boot was "
            "{}: {}.".format(
                final_outcome,
                ", ".join(
                    "cycle {}:{}".format(item["cycle"], item["path"])
                    for item in violations
                ),
            )
        ),
        result=result,
        details=details,
    )


def check_reference_state_atomicity(
    result: FaultResult,
    invariant_config: Optional[Dict[str, Any]] = None,
    result_dict: Optional[Dict[str, Any]] = None,
    boot_cycles: Optional[List[Dict[str, Any]]] = None,
    control_state: Optional[Dict[str, Any]] = None,
    pre_state: Optional[Dict[str, Any]] = None,
    control_cycle_count: Optional[int] = None,
    **_: Any,
) -> None:
    """Judge cut and repeat states against observed before/after references.

    The final state of the last uncut update-sequence phase is the ``before``
    reference.  The clean control's final probe state is the ``after``
    reference.  Profiles therefore name paths and exceptions without copying
    build- or run-dependent values into YAML.

    ``control_cycle_count`` is the number of boot cycles the clean control
    ran to reach ``after``.  On a faulted row it is the divisor that splits
    an ``append_once`` path's appended items into one delta per control boot.
    """
    raw_config = (invariant_config or {}).get("reference_state_atomicity")
    if raw_config is None:
        return
    if not isinstance(raw_config, dict):
        raise ValueError("reference_state_atomicity must be a mapping")
    result_dict = result_dict or {}
    is_control = bool(result.is_control)
    if not is_control and result_dict.get("fault_injected") is False:
        return
    outcome_cycles = boot_cycles
    if outcome_cycles is None:
        outcome_cycles = result_dict.get("boot_cycles")
    raw_forbidden_reference_paths = raw_config.get("forbidden_reference_paths")
    if raw_forbidden_reference_paths is None:
        raw_forbidden_reference_paths = []
    if not isinstance(raw_forbidden_reference_paths, list) or not all(
        isinstance(path, str) and path.strip()
        for path in raw_forbidden_reference_paths
    ):
        raise ValueError(
            "reference_state_atomicity forbidden_reference_paths must be a list "
            "of patterns"
        )
    forbidden_reference_paths = [
        path.strip() for path in raw_forbidden_reference_paths
    ]
    if is_control:
        _check_reference_atomicity_control(
            result,
            raw_config.get("control"),
            result_dict,
            boot_cycles=outcome_cycles,
        )
    final_outcome = result_dict.get("final_boot_outcome")
    if (
        final_outcome is None
        and isinstance(outcome_cycles, list)
        and outcome_cycles
        and isinstance(outcome_cycles[-1], dict)
    ):
        final_outcome = outcome_cycles[-1].get("boot_outcome")
    if final_outcome is None:
        final_outcome = result.boot_outcome
    sequence = result_dict.get("update_sequence")
    phase_records = sequence.get("phase_records") if isinstance(sequence, dict) else None
    check_failed_boots, failed_boot_patterns = _reference_atomicity_parse_failed_boots(
        raw_config.get("failed_boots")
    )
    failed_final_boot = not is_control and str(final_outcome or "") != "success"
    if failed_final_boot and not check_failed_boots:
        # Validate clean worker setup phases before skipping post-fault
        # boot-cycle comparisons on non-success final outcomes.
        _check_reference_atomicity_control(
            result,
            raw_config.get("control"),
            result_dict,
            boot_cycles=outcome_cycles,
            is_control=False,
        )
        if forbidden_reference_paths and isinstance(phase_records, list):
            for index, record in enumerate(phase_records):
                if isinstance(record, dict) and record.get("fault_injection") is False:
                    clean_state = _reference_atomicity_record_state(
                        record, "uncut phase {}".format(index)
                    )
                    _check_reference_atomicity_forbidden_paths(
                        _reference_atomicity_flatten(clean_state),
                        "clean phase {}".format(index),
                        forbidden_reference_paths,
                    )
        return
    if not isinstance(phase_records, list) or not phase_records:
        raise ValueError(
            "reference_state_atomicity requires update_sequence phase_records telemetry"
        )
    clean_records = []
    for index, record in enumerate(phase_records):
        if not isinstance(record, dict):
            raise ValueError(
                "reference_state_atomicity phase_records[{}] must be a mapping".format(
                    index
                )
            )
        if not isinstance(record.get("fault_injection"), bool):
            raise ValueError(
                "reference_state_atomicity phase_records[{}].fault_injection must be boolean".format(
                    index
                )
            )
        if record["fault_injection"] is False:
            clean_state = _reference_atomicity_record_state(
                record, "uncut phase {}".format(index)
            )
            _check_reference_atomicity_forbidden_paths(
                _reference_atomicity_flatten(clean_state),
                "clean phase {}".format(index),
                forbidden_reference_paths,
            )
            clean_records.append(record)
    if not clean_records:
        raise ValueError(
            "reference_state_atomicity requires a phase without fault injection"
        )
    if not is_control:
        _check_reference_atomicity_control(
            result,
            raw_config.get("control"),
            result_dict,
            boot_cycles=outcome_cycles,
            is_control=False,
        )
    before_state = _reference_atomicity_record_state(
        clean_records[-1], "last uncut phase"
    )
    if is_control:
        after_state = result.nvm_state
        if not isinstance(after_state, dict):
            after_state = result_dict.get("semantic_state")
    else:
        after_state = control_state if isinstance(control_state, dict) else pre_state
    if not isinstance(after_state, dict):
        raise ValueError(
            "reference_state_atomicity requires the control final semantic state"
        )

    raw_ignored = raw_config.get("ignore", [])
    raw_must_change = raw_config.get("must_change", [])
    raw_verify_only = raw_config.get("verify_only", {}) or {}
    verify_only_entries: List[Tuple[str, Any]] = []
    if isinstance(raw_verify_only, dict):
        for raw_path, raw_spec in raw_verify_only.items():
            path = raw_path.strip() if isinstance(raw_path, str) else ""
            verify_only_entries.append((path, raw_spec))
    elif isinstance(raw_verify_only, list):
        seen_verify_paths: set[str] = set()
        for idx, raw_entry in enumerate(raw_verify_only):
            if not isinstance(raw_entry, dict):
                raise ValueError(
                    "reference_state_atomicity verify_only[{}] must be a mapping".format(
                        idx
                    )
                )
            raw_path = raw_entry.get("path")
            path = raw_path.strip() if isinstance(raw_path, str) else ""
            if not path:
                raise ValueError(
                    "reference_state_atomicity verify_only[{}] requires a non-empty path".format(
                        idx
                    )
                )
            if path in seen_verify_paths:
                raise ValueError(
                    "reference_state_atomicity verify_only has duplicate path {!r}".format(
                        path
                    )
                )
            seen_verify_paths.add(path)
            spec_body = {k: v for k, v in raw_entry.items() if k != "path"}
            verify_only_entries.append((path, spec_body))
    else:
        raise ValueError(
            "reference_state_atomicity verify_only must be a mapping or list of mappings"
        )
    verify_only: Dict[str, Dict[str, Any]] = {}
    for path, raw_spec in verify_only_entries:
        valid_values: Optional[List[Any]] = None
        invalid_values: Optional[List[Any]] = None
        valid_pattern: Optional[str] = None
        valid_pattern_re: Optional[re.Pattern[str]] = None
        if isinstance(raw_spec, str):
            raw_check = raw_spec
            category = None
            valid_values = [True]
        elif isinstance(raw_spec, dict):
            unknown = sorted(
                set(raw_spec)
                - {"check", "category", "valid_values", "valid_pattern", "invalid_values"}
            )
            if unknown:
                raise ValueError(
                    "reference_state_atomicity verify_only path {!r} has "
                    "unknown field(s): {}".format(path, ", ".join(unknown))
                )
            raw_check = raw_spec.get("check")
            raw_category = raw_spec.get("category")
            category = (
                raw_category.strip().lower()
                if isinstance(raw_category, str) else None
            )
            if category not in {None, "rewritten", "untouched"}:
                raise ValueError(
                    "reference_state_atomicity verify_only path {!r} has "
                    "unknown category {!r}".format(path, raw_category)
                )
            has_valid_values = (
                "valid_values" in raw_spec and raw_spec["valid_values"] is not None
            )
            has_invalid_values = (
                "invalid_values" in raw_spec and raw_spec["invalid_values"] is not None
            )
            has_valid_pattern = (
                "valid_pattern" in raw_spec and raw_spec["valid_pattern"] is not None
            )
            if has_valid_values:
                raw_vv = raw_spec["valid_values"]
                if not isinstance(raw_vv, list) or not raw_vv:
                    raise ValueError(
                        "reference_state_atomicity verify_only path {!r} "
                        "valid_values must be a non-empty list".format(path)
                    )
                valid_values = list(raw_vv)
            if has_invalid_values:
                raw_iv = raw_spec["invalid_values"]
                if not isinstance(raw_iv, list) or not raw_iv:
                    raise ValueError(
                        "reference_state_atomicity verify_only path {!r} "
                        "invalid_values must be a non-empty list".format(path)
                    )
                invalid_values = list(raw_iv)
            if has_valid_pattern:
                raw_vp = raw_spec["valid_pattern"]
                if not isinstance(raw_vp, str) or not raw_vp:
                    raise ValueError(
                        "reference_state_atomicity verify_only path {!r} "
                        "valid_pattern must be a non-empty regex string".format(path)
                    )
                try:
                    valid_pattern_re = re.compile(raw_vp)
                except re.error as exc:
                    raise ValueError(
                        "reference_state_atomicity verify_only path {!r} "
                        "valid_pattern {!r} is invalid: {}".format(path, raw_vp, exc)
                    )
                valid_pattern = raw_vp
            if raw_check is None and (
                has_valid_values or has_invalid_values or has_valid_pattern
            ):
                raw_check = path
            elif (
                raw_check is not None
                and not has_valid_values
                and not has_invalid_values
                and not has_valid_pattern
            ):
                valid_values = [True]
        else:
            raw_check = None
            category = None
        check = raw_check.strip() if isinstance(raw_check, str) else ""
        if not path or not check:
            raise ValueError(
                "reference_state_atomicity verify_only must map non-empty paths "
                "to a verification path or mapping"
            )
        verify_only[path] = {
            "check": check,
            "category": category,
            "valid_values": valid_values,
            "invalid_values": invalid_values,
            "valid_pattern": valid_pattern,
            "valid_pattern_re": valid_pattern_re,
            "direct": check == path,
        }
    raw_check_names = raw_config.get("check_names", {}) or {}
    if not isinstance(raw_check_names, dict):
        raise ValueError("reference_state_atomicity check_names must be a mapping")
    check_names: Dict[str, str] = {}
    for raw_category, raw_name in raw_check_names.items():
        category = str(raw_category).strip().lower()
        if category not in {"untouched", "rewritten_cut", "rewritten_repeat"}:
            raise ValueError(
                "reference_state_atomicity check_names has unknown category {!r}".format(
                    raw_category
                )
            )
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ValueError(
                "reference_state_atomicity check_names.{} must be a non-empty string".format(
                    category
                )
            )
        check_names[category] = raw_name.strip()
    raw_extra_categories = raw_config.get("extra_path_categories", {}) or {}
    if not isinstance(raw_extra_categories, dict):
        raise ValueError(
            "reference_state_atomicity extra_path_categories must be a mapping"
        )
    extra_path_categories: Dict[str, str] = {}
    for raw_pattern, raw_category in raw_extra_categories.items():
        pattern = raw_pattern.strip() if isinstance(raw_pattern, str) else ""
        category = (
            raw_category.strip().lower()
            if isinstance(raw_category, str) else ""
        )
        if not pattern or category not in {"rewritten", "untouched"}:
            raise ValueError(
                "reference_state_atomicity extra_path_categories must map "
                "non-empty patterns to rewritten or untouched"
            )
        extra_path_categories[pattern] = category
    finding_code = raw_config.get(
        "finding_code", "REFERENCE_STATE_ATOMICITY_VIOLATION"
    )
    if not isinstance(finding_code, str) or not finding_code.strip():
        raise ValueError(
            "reference_state_atomicity finding_code must be a non-empty string"
        )
    finding_code = finding_code.strip()
    raw_finding_codes = raw_config.get("finding_codes", {}) or {}
    if not isinstance(raw_finding_codes, dict):
        raise ValueError("reference_state_atomicity finding_codes must be a mapping")
    finding_codes: Dict[str, str] = {}
    for raw_category, raw_code in raw_finding_codes.items():
        if not isinstance(raw_category, str):
            raise ValueError(
                "reference_state_atomicity finding_codes has unknown category {!r}".format(
                    raw_category
                )
            )
        category = raw_category.strip().lower()
        if category not in {"rewritten", "untouched"}:
            raise ValueError(
                "reference_state_atomicity finding_codes has unknown category {!r}".format(
                    raw_category
                )
            )
        if not isinstance(raw_code, str) or not raw_code.strip():
            raise ValueError(
                "reference_state_atomicity finding_codes.{} must be a non-empty string".format(
                    category
                )
            )
        finding_codes[category] = raw_code.strip()
    raw_accept = raw_config.get("accept", {}) or {}
    if not isinstance(raw_accept, dict):
        raise ValueError("reference_state_atomicity accept must be a mapping")
    accept_rules: Dict[str, str] = {}
    for raw_path, raw_rule in raw_accept.items():
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValueError("reference_state_atomicity accept paths must be non-empty")
        path = raw_path.strip()
        rule = raw_rule.strip().lower() if isinstance(raw_rule, str) else ""
        if rule != "written":
            raise ValueError(
                "reference_state_atomicity accept path {!r} has unknown rule {!r}".format(
                    path, raw_rule
                )
            )
        accept_rules[path] = rule
    raw_repeat = raw_config.get("repeat", {}) or {}
    if not isinstance(raw_repeat, dict):
        raise ValueError("reference_state_atomicity repeat must be a mapping")
    repeat_rules: Dict[str, str] = {}
    repeat_delta_lens: Dict[str, int] = {}
    repeat_expected_deltas: Dict[str, List[Any]] = {}
    repeat_expected_cycle_deltas: Dict[str, Dict[int, List[Any]]] = {}
    repeat_compare_fields: Dict[str, Tuple[str, ...]] = {}
    repeat_ignore_fields: Dict[str, Tuple[str, ...]] = {}
    for raw_path, raw_rule in raw_repeat.items():
        path = str(raw_path).strip()
        if not path:
            raise ValueError("reference_state_atomicity repeat paths must be non-empty")
        delta_len_val: Optional[int] = None
        expected_delta_val: Optional[List[Any]] = None
        expected_cycle_deltas_val: Optional[Dict[int, List[Any]]] = None
        compare_fields_val: Optional[Tuple[str, ...]] = None
        ignore_fields_val: Optional[Tuple[str, ...]] = None
        if isinstance(raw_rule, str):
            rule = raw_rule.strip().lower()
        elif isinstance(raw_rule, dict):
            unknown_repeat = sorted(
                set(raw_rule)
                - {
                    "mode",
                    "delta_len",
                    "expected_delta_len",
                    "expected_delta",
                    "expected_cycle_deltas",
                    "compare_fields",
                    "ignore_fields",
                }
            )
            if unknown_repeat:
                raise ValueError(
                    "reference_state_atomicity repeat path {!r} has unknown field(s): {}".format(
                        path, ", ".join(unknown_repeat)
                    )
                )
            raw_mode = raw_rule.get("mode")
            rule = raw_mode.strip().lower() if isinstance(raw_mode, str) else ""
            parsed_lens: List[int] = []
            for key_name in ("delta_len", "expected_delta_len"):
                if key_name in raw_rule and raw_rule[key_name] is not None:
                    val = raw_rule[key_name]
                    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
                        raise ValueError(
                            "reference_state_atomicity repeat path {!r} {} must be "
                            "a positive integer".format(path, key_name)
                        )
                    parsed_lens.append(val)
            if len(parsed_lens) == 2 and parsed_lens[0] != parsed_lens[1]:
                raise ValueError(
                    "reference_state_atomicity repeat path {!r} delta_len ({}) and "
                    "expected_delta_len ({}) disagree".format(
                        path, parsed_lens[0], parsed_lens[1]
                    )
                )
            if parsed_lens:
                if rule != "append_once":
                    raise ValueError(
                        "reference_state_atomicity repeat path {!r} delta_len is "
                        "only valid for append_once".format(path)
                    )
                delta_len_val = parsed_lens[0]
            has_exp_delta = (
                "expected_delta" in raw_rule and raw_rule["expected_delta"] is not None
            )
            has_exp_cycle_deltas = (
                "expected_cycle_deltas" in raw_rule
                and raw_rule["expected_cycle_deltas"] is not None
            )
            if (has_exp_delta or has_exp_cycle_deltas) and rule != "append_once":
                raise ValueError(
                    "reference_state_atomicity repeat path {!r} expected_delta/"
                    "expected_cycle_deltas are only valid for append_once".format(path)
                )
            if has_exp_delta and has_exp_cycle_deltas:
                raise ValueError(
                    "reference_state_atomicity repeat path {!r} expected_delta and "
                    "expected_cycle_deltas are mutually exclusive".format(path)
                )
            if has_exp_delta:
                raw_ed = raw_rule["expected_delta"]
                if not isinstance(raw_ed, list) or not raw_ed:
                    raise ValueError(
                        "reference_state_atomicity repeat path {!r} expected_delta "
                        "must be a non-empty list".format(path)
                    )
                if delta_len_val is not None and len(raw_ed) != delta_len_val:
                    raise ValueError(
                        "reference_state_atomicity repeat path {!r} expected_delta "
                        "length ({}) disagrees with delta_len ({})".format(
                            path, len(raw_ed), delta_len_val
                        )
                    )
                expected_delta_val = list(raw_ed)
            if has_exp_cycle_deltas:
                raw_ecd = raw_rule["expected_cycle_deltas"]
                if not isinstance(raw_ecd, dict) or not raw_ecd:
                    raise ValueError(
                        "reference_state_atomicity repeat path {!r} "
                        "expected_cycle_deltas must be a non-empty mapping".format(path)
                    )
                parsed_ecd: Dict[int, List[Any]] = {}
                for raw_ck, raw_cd in raw_ecd.items():
                    if isinstance(raw_ck, bool):
                        raise ValueError(
                            "reference_state_atomicity repeat path {!r} "
                            "expected_cycle_deltas key {!r} must be a non-negative integer".format(
                                path, raw_ck
                            )
                        )
                    try:
                        cycle_idx = int(raw_ck)
                    except (TypeError, ValueError):
                        raise ValueError(
                            "reference_state_atomicity repeat path {!r} "
                            "expected_cycle_deltas key {!r} must be a non-negative integer".format(
                                path, raw_ck
                            )
                        )
                    if cycle_idx < 0 or (
                        isinstance(raw_ck, str) and str(cycle_idx) != raw_ck.strip()
                    ):
                        raise ValueError(
                            "reference_state_atomicity repeat path {!r} "
                            "expected_cycle_deltas key {!r} must be a non-negative integer".format(
                                path, raw_ck
                            )
                        )
                    if not isinstance(raw_cd, list) or not raw_cd:
                        raise ValueError(
                            "reference_state_atomicity repeat path {!r} "
                            "expected_cycle_deltas[{}] must be a non-empty list".format(
                                path, cycle_idx
                            )
                        )
                    if delta_len_val is not None and len(raw_cd) != delta_len_val:
                        raise ValueError(
                            "reference_state_atomicity repeat path {!r} "
                            "expected_cycle_deltas[{}] length ({}) disagrees with "
                            "delta_len ({})".format(
                                path, cycle_idx, len(raw_cd), delta_len_val
                            )
                        )
                    parsed_ecd[cycle_idx] = list(raw_cd)
                expected_cycle_deltas_val = parsed_ecd
            has_compare_fields = (
                "compare_fields" in raw_rule and raw_rule["compare_fields"] is not None
            )
            has_ignore_fields = (
                "ignore_fields" in raw_rule and raw_rule["ignore_fields"] is not None
            )
            if (has_compare_fields or has_ignore_fields) and rule != "append_once":
                raise ValueError(
                    "reference_state_atomicity repeat path {!r} compare_fields/"
                    "ignore_fields are only valid for append_once".format(path)
                )
            if has_compare_fields and has_ignore_fields:
                raise ValueError(
                    "reference_state_atomicity repeat path {!r} compare_fields and "
                    "ignore_fields are mutually exclusive".format(path)
                )
            for field_opt_name in ("compare_fields", "ignore_fields"):
                if field_opt_name in raw_rule and raw_rule[field_opt_name] is not None:
                    raw_flist = raw_rule[field_opt_name]
                    if not isinstance(raw_flist, list) or not raw_flist:
                        raise ValueError(
                            "reference_state_atomicity repeat path {!r} {} must be "
                            "a non-empty list of field names".format(path, field_opt_name)
                        )
                    parsed_flist: List[str] = []
                    for f_item in raw_flist:
                        if not isinstance(f_item, str) or not f_item.strip():
                            raise ValueError(
                                "reference_state_atomicity repeat path {!r} {} entries "
                                "must be non-empty strings".format(path, field_opt_name)
                            )
                        norm_f = f_item.strip()
                        if norm_f in parsed_flist:
                            raise ValueError(
                                "reference_state_atomicity repeat path {!r} {} repeats "
                                "field {!r}".format(path, field_opt_name, norm_f)
                            )
                        parsed_flist.append(norm_f)
                    if field_opt_name == "compare_fields":
                        compare_fields_val = tuple(parsed_flist)
                    else:
                        ignore_fields_val = tuple(parsed_flist)
        else:
            rule = ""
        if rule not in {"exact", "append_only", "append_once", "any"}:
            raise ValueError(
                "reference_state_atomicity repeat path {!r} has unknown rule {!r}".format(
                    path, raw_rule
                )
            )
        repeat_rules[path] = rule
        if delta_len_val is not None:
            repeat_delta_lens[path] = delta_len_val
        if expected_delta_val is not None:
            repeat_expected_deltas[path] = expected_delta_val
        if expected_cycle_deltas_val is not None:
            repeat_expected_cycle_deltas[path] = expected_cycle_deltas_val
        if compare_fields_val is not None:
            repeat_compare_fields[path] = compare_fields_val
        if ignore_fields_val is not None:
            repeat_ignore_fields[path] = ignore_fields_val
    raw_first_boot_fault = raw_config.get("first_boot_fault")
    skip_fault_cycle_untouched = False
    fault_record_paths: List[str] = []
    fault_record_patterns: Dict[str, re.Pattern[str]] = {}
    if raw_first_boot_fault is not None:
        if not isinstance(raw_first_boot_fault, dict):
            raise ValueError(
                "reference_state_atomicity first_boot_fault must be a mapping"
            )
        unknown = sorted(
            set(raw_first_boot_fault) - {
                "skip_untouched", "fault_record_paths", "fault_record_patterns",
            }
        )
        if unknown:
            raise ValueError(
                "reference_state_atomicity first_boot_fault has unknown field(s): {}".format(
                    ", ".join(unknown)
                )
            )
        skip_value = raw_first_boot_fault.get("skip_untouched", False)
        if not isinstance(skip_value, bool):
            raise ValueError(
                "reference_state_atomicity first_boot_fault skip_untouched "
                "must be boolean"
            )
        skip_fault_cycle_untouched = skip_value
        raw_fault_records = raw_first_boot_fault.get("fault_record_paths", [])
        if not isinstance(raw_fault_records, list) or not all(
            isinstance(path, str) and path.strip() for path in raw_fault_records
        ):
            raise ValueError(
                "reference_state_atomicity first_boot_fault fault_record_paths "
                "must be a list of paths"
            )
        fault_record_paths = [path.strip() for path in raw_fault_records]
        raw_fault_patterns = raw_first_boot_fault.get("fault_record_patterns")
        if raw_fault_patterns is None:
            raw_fault_patterns = {}
        if not isinstance(raw_fault_patterns, dict):
            raise ValueError(
                "reference_state_atomicity first_boot_fault "
                "fault_record_patterns must be a mapping"
            )
        for raw_path, raw_pattern in raw_fault_patterns.items():
            path = raw_path.strip() if isinstance(raw_path, str) else ""
            if path not in fault_record_paths:
                raise ValueError(
                    "reference_state_atomicity first_boot_fault pattern path "
                    "{!r} must also appear in fault_record_paths".format(path)
                )
            if path in fault_record_patterns:
                raise ValueError(
                    "reference_state_atomicity first_boot_fault pattern repeats "
                    "path {!r}".format(path)
                )
            if not isinstance(raw_pattern, str) or not raw_pattern:
                raise ValueError(
                    "reference_state_atomicity first_boot_fault pattern for "
                    "{!r} must be a non-empty regex".format(path)
                )
            try:
                fault_record_patterns[path] = re.compile(raw_pattern)
            except re.error as exc:
                raise ValueError(
                    "reference_state_atomicity first_boot_fault pattern for "
                    "{!r} is invalid: {}".format(path, exc)
                )
    if not isinstance(raw_ignored, list) or not all(
        isinstance(path, str) and path.strip() for path in raw_ignored
    ):
        raise ValueError("reference_state_atomicity ignore must be a list of paths")
    if not isinstance(raw_must_change, list) or not all(
        isinstance(path, str) and path.strip() for path in raw_must_change
    ):
        raise ValueError("reference_state_atomicity must_change must be a list of paths")
    ignored = [path.strip() for path in raw_ignored]
    must_change = [path.strip() for path in raw_must_change]
    tolerated = raw_config.get("tolerated", {}) or {}
    tolerated_states = raw_config.get("tolerated_states", []) or []
    if not isinstance(tolerated, dict) or any(
        not isinstance(values, list) for values in tolerated.values()
    ):
        raise ValueError("reference_state_atomicity tolerated must map paths to lists")
    if not isinstance(tolerated_states, list) or any(
        not isinstance(state, dict) for state in tolerated_states
    ):
        raise ValueError("reference_state_atomicity tolerated_states must be a list of mappings")
    before_flat = _reference_atomicity_flatten(before_state)
    after_flat = _reference_atomicity_flatten(after_state)
    for label, flattened in (("before", before_flat), ("after", after_flat)):
        for path in sorted(flattened):
            for pattern in forbidden_reference_paths:
                if any(character in pattern for character in "*?["):
                    matched = fnmatch.fnmatchcase(path, pattern)
                else:
                    matched = path == pattern or path.startswith(pattern + ".")
                if matched:
                    raise ValueError(
                        "reference_state_atomicity forbidden reference path {!r} "
                        "matched {} reference leaf {!r}".format(
                            pattern, label, path
                        )
                    )
    reference_paths = set(before_flat) | set(after_flat)
    verification_specs_by_check: Dict[str, Dict[str, Any]] = {}
    for path, spec in verify_only.items():
        check = spec["check"]
        if not any(
            candidate == path or candidate.startswith(path + ".")
            for candidate in reference_paths
        ):
            raise ValueError(
                "reference_state_atomicity verify_only path {!r} is missing "
                "from both references".format(path)
            )
        if check not in before_flat or check not in after_flat:
            raise ValueError(
                "reference_state_atomicity verify_only check {!r} is missing "
                "from a reference".format(check)
            )
        if not (
            _reference_atomicity_matches_verify_spec(before_flat[check], spec)
            and _reference_atomicity_matches_verify_spec(after_flat[check], spec)
        ):
            if (
                spec.get("valid_values") is not None
                and spec.get("valid_pattern") is None
                and spec.get("invalid_values") is None
            ):
                raise ValueError(
                    "reference_state_atomicity verify_only check {!r} must match "
                    "valid_values in both references".format(check)
                )
            raise ValueError(
                "reference_state_atomicity verify_only check {!r} must satisfy "
                "its verification predicate in both references".format(check)
            )
        if _reference_atomicity_ignored(check, ignored):
            raise ValueError(
                "reference_state_atomicity verify_only check {!r} is ignored".format(
                    check
                )
            )
        if _reference_atomicity_repeat_rule(check, repeat_rules) != "exact":
            raise ValueError(
                "reference_state_atomicity verify_only check {!r} must use "
                "exact repeat verification".format(check)
            )
        prior_spec = verification_specs_by_check.get(check)
        if prior_spec is not None and prior_spec != spec:
            raise ValueError(
                "reference_state_atomicity verify_only check {!r} has "
                "conflicting declarations".format(check)
            )
        verification_specs_by_check[check] = spec

    def verified_content(path: str) -> bool:
        return any(
            (path == prefix or path.startswith(prefix + "."))
            and path != spec["check"]
            for prefix, spec in verify_only.items()
        )
    for path in repeat_rules:
        if not any(
            candidate == path or candidate.startswith(path + ".")
            for candidate in reference_paths
        ):
            raise ValueError(
                "reference_state_atomicity repeat path {!r} is missing from both references".format(
                    path
                )
            )
    tracked_paths = sorted(
        path for path in reference_paths
        if not _reference_atomicity_ignored(path, ignored)
        and not verified_content(path)
    )
    for path in tracked_paths:
        if path not in before_flat or path not in after_flat:
            missing_from = "before" if path not in before_flat else "after"
            raise ValueError(
                "reference_state_atomicity path {!r} is missing from {} reference".format(
                    path, missing_from
                )
            )
    for path in must_change:
        if _reference_atomicity_ignored(path, ignored):
            raise ValueError(
                "reference_state_atomicity must_change path {!r} is ignored".format(path)
            )
        if path not in before_flat or path not in after_flat:
            raise ValueError(
                "reference_state_atomicity must_change path {!r} is missing".format(path)
            )
        if before_flat[path] == after_flat[path]:
            raise ValueError(
                "reference_state_atomicity must_change path {!r} did not change in the control".format(
                    path
                )
            )

    changed_paths = [
        path for path in tracked_paths if before_flat[path] != after_flat[path]
    ]
    unchanged_paths = [
        path for path in tracked_paths if before_flat[path] == after_flat[path]
    ]
    def violation_category(path: str) -> str:
        verification = verification_specs_by_check.get(path)
        if verification is not None and verification.get("category") is not None:
            return str(verification["category"])
        if path in changed_paths:
            return "rewritten"
        if path not in reference_paths:
            return _reference_atomicity_extra_category(
                path, extra_path_categories
            )
        return "untouched"

    append_once_specs: Dict[str, Dict[str, Any]] = {}
    # The control appended once per boot cycle, so the number of cycles it ran
    # is what splits ``after - before`` into one per-boot delta.  The control
    # row counts its own cycle records.  A faulted row takes the count from
    # its control: its own cycle list can be shorter than the control's.
    reference_cycles = (
        len(outcome_cycles) if (is_control and isinstance(outcome_cycles, list)) else 0
    )
    for path in tracked_paths:
        if _reference_atomicity_repeat_rule(path, repeat_rules) != "append_once":
            continue
        if not is_control:
            if (
                isinstance(control_cycle_count, bool)
                or not isinstance(control_cycle_count, int)
                or control_cycle_count < 1
            ):
                raise ValueError(
                    "reference_state_atomicity append_once path {!r} cannot be judged "
                    "on a faulted row without the control's boot cycle count, got {!r}".format(
                        path, control_cycle_count
                    )
                )
            # A single-boot control keeps the rules below for a control
            # without cycle records.
            reference_cycles = control_cycle_count if control_cycle_count >= 2 else 0
        before_value = before_flat[path]
        after_value = after_flat[path]
        if not isinstance(before_value, list) or not isinstance(after_value, list):
            raise ValueError(
                "reference_state_atomicity append_once path {!r} must be a list "
                "in both references".format(path)
            )
        if not _reference_atomicity_list_equal(
            after_value[:len(before_value)], before_value
        ):
            raise ValueError(
                "reference_state_atomicity append_once path {!r} control value "
                "does not extend the before value".format(path)
            )
        appended = after_value[len(before_value):]
        expected_delta = _reference_atomicity_repeat_extra(
            path, repeat_rules, repeat_expected_deltas
        )
        expected_cycle_deltas = _reference_atomicity_repeat_extra(
            path, repeat_rules, repeat_expected_cycle_deltas
        )
        expected_delta_len = _reference_atomicity_repeat_delta_len(
            path, repeat_rules, repeat_delta_lens
        )
        cmp_fields = _reference_atomicity_repeat_extra(
            path, repeat_rules, repeat_compare_fields
        )
        ign_fields = _reference_atomicity_repeat_extra(
            path, repeat_rules, repeat_ignore_fields
        )
        if expected_cycle_deltas is not None:
            cycle_count = (
                reference_cycles
                if reference_cycles >= 1
                else (max(expected_cycle_deltas) + 1)
            )
            missing_cycles = [
                idx for idx in range(cycle_count) if idx not in expected_cycle_deltas
            ]
            if missing_cycles:
                raise ValueError(
                    "reference_state_atomicity append_once path {!r} "
                    "expected_cycle_deltas is missing cycle index(es): {}".format(
                        path, ", ".join(str(idx) for idx in missing_cycles)
                    )
                )
            expected_total: List[Any] = []
            for idx in range(cycle_count):
                _reference_atomicity_validate_append_once_items(
                    expected_cycle_deltas[idx],
                    path=path,
                    label="expected_cycle_deltas[{}]".format(idx),
                    compare_fields=cmp_fields,
                    ignore_fields=ign_fields,
                )
                expected_total.extend(expected_cycle_deltas[idx])
            _reference_atomicity_validate_append_once_items(
                appended,
                path=path,
                label="control appended",
                compare_fields=cmp_fields,
                ignore_fields=ign_fields,
            )
            if not _reference_atomicity_append_once_chunk_equal(
                appended,
                expected_total,
                compare_fields=cmp_fields,
                ignore_fields=ign_fields,
            ):
                raise ValueError(
                    "reference_state_atomicity append_once path {!r} expected "
                    "cumulative cycle delta {!r}, observed {!r}".format(
                        path, expected_total, appended
                    )
                )
            first_delta = list(expected_cycle_deltas[0])
            append_once_specs[path] = {
                "before": before_value,
                "delta": first_delta,
                "cycle_deltas": dict(expected_cycle_deltas),
                "once": before_value + first_delta,
                "twice": before_value + expected_total,
                "compare_fields": cmp_fields,
                "ignore_fields": ign_fields,
            }
            continue
        if expected_delta is not None:
            if reference_cycles >= 1:
                cycle_divisor = reference_cycles
            elif len(appended) == len(expected_delta):
                cycle_divisor = 1
            else:
                cycle_divisor = 2
        else:
            cycle_divisor = reference_cycles if reference_cycles >= 2 else 2
        if not appended or len(appended) % cycle_divisor:
            if expected_delta is not None:
                raise ValueError(
                    "reference_state_atomicity append_once path {!r} expected "
                    "per-cycle delta {!r} across {} control cycle(s), observed {!r}".format(
                        path, expected_delta, cycle_divisor, appended
                    )
                )
            raise ValueError(
                "reference_state_atomicity append_once path {!r} must append "
                "the same non-empty delta across {} control cycles".format(
                    path, cycle_divisor
                )
            )
        step = len(appended) // cycle_divisor
        delta = appended[:step]
        _reference_atomicity_validate_append_once_items(
            appended,
            path=path,
            label="control appended",
            compare_fields=cmp_fields,
            ignore_fields=ign_fields,
        )
        for chunk_idx in range(1, cycle_divisor):
            if not _reference_atomicity_append_once_chunk_equal(
                appended[chunk_idx * step:(chunk_idx + 1) * step],
                delta,
                compare_fields=cmp_fields,
                ignore_fields=ign_fields,
            ):
                raise ValueError(
                    "reference_state_atomicity append_once path {!r} must append "
                    "the same delta in every control cycle".format(path)
                )
        if expected_delta_len is not None and len(delta) != expected_delta_len:
            raise ValueError(
                "reference_state_atomicity append_once path {!r} expected "
                "per-cycle delta length {}, observed {} ({!r})".format(
                    path, expected_delta_len, len(delta), delta
                )
            )
        if expected_delta is not None:
            _reference_atomicity_validate_append_once_items(
                expected_delta,
                path=path,
                label="expected_delta",
                compare_fields=cmp_fields,
                ignore_fields=ign_fields,
            )
            if not _reference_atomicity_append_once_chunk_equal(
                delta,
                expected_delta,
                compare_fields=cmp_fields,
                ignore_fields=ign_fields,
            ):
                raise ValueError(
                    "reference_state_atomicity append_once path {!r} expected "
                    "per-cycle delta {!r}, observed {!r}".format(
                        path, expected_delta, delta
                    )
                )
        append_once_specs[path] = {
            "before": before_value,
            "delta": delta,
            "once": before_value + delta,
            "twice": before_value + delta + delta,
            "compare_fields": cmp_fields,
            "ignore_fields": ign_fields,
        }
    for path in fault_record_paths:
        if path not in tracked_paths:
            raise ValueError(
                "reference_state_atomicity first_boot_fault record path {!r} "
                "is not a tracked leaf path".format(path)
            )
        if path not in unchanged_paths:
            raise ValueError(
                "reference_state_atomicity first_boot_fault record path {!r} "
                "must be unchanged by the control".format(path)
            )
    for path in accept_rules:
        if path not in tracked_paths:
            raise ValueError(
                "reference_state_atomicity accept path {!r} is not a tracked leaf path".format(
                    path
                )
            )
        if path not in changed_paths:
            raise ValueError(
                "reference_state_atomicity accept path {!r} was not "
                "rewritten by the control".format(path)
            )
    for index, state in enumerate(tolerated_states):
        if set(state) != set(changed_paths):
            raise ValueError(
                "reference_state_atomicity tolerated_states[{}] must name every changed path".format(
                    index
                )
            )
    if is_control:
        if outcome_cycles is not None and not isinstance(outcome_cycles, list):
            raise ValueError(
                "reference_state_atomicity control boot_cycles must be a list"
            )
        if isinstance(outcome_cycles, list) and len(outcome_cycles) >= 2:
            prev_control_append_once: Dict[str, List[Any]] = {
                path: list(spec["before"]) for path, spec in append_once_specs.items()
            }
            for cycle_index, cycle_record in enumerate(outcome_cycles[:-1]):
                cycle_label = "control boot cycle {}".format(cycle_index)
                cycle_state = _reference_atomicity_record_state(
                    cycle_record, cycle_label
                )
                cycle_flat = _reference_atomicity_flatten(cycle_state)
                for path in sorted(cycle_flat):
                    for pattern in forbidden_reference_paths:
                        if any(character in pattern for character in "*?["):
                            matched = fnmatch.fnmatchcase(path, pattern)
                        else:
                            matched = path == pattern or path.startswith(pattern + ".")
                        if matched:
                            raise ValueError(
                                "reference_state_atomicity forbidden reference path {!r} "
                                "matched {} leaf {!r}".format(
                                    pattern, cycle_label, path
                                )
                            )
                for path in sorted(set(cycle_flat) - reference_paths):
                    if _reference_atomicity_ignored(path, ignored) or verified_content(path):
                        continue
                    raise ValueError(
                        "reference_state_atomicity {} observed unexpected leaf "
                        "{!r} = {!r}".format(cycle_label, path, cycle_flat[path])
                    )
                non_append_changed_phases: Dict[str, str] = {}
                for path in tracked_paths:
                    actual = _lookup_dotted_state_path(
                        cycle_state, path, "reference_state_atomicity " + cycle_label
                    )
                    if path in verification_specs_by_check:
                        verification = verification_specs_by_check[path]
                        if not _reference_atomicity_matches_verify_spec(
                            actual, verification
                        ):
                            raise ValueError(
                                "reference_state_atomicity {} verify_only check "
                                "{!r} observed invalid value {!r}".format(
                                    cycle_label, path, actual
                                )
                            )
                    elif path in append_once_specs:
                        spec = append_once_specs[path]
                        cycle_deltas = spec.get("cycle_deltas")
                        expected_chunk = (
                            cycle_deltas[cycle_index]
                            if cycle_deltas is not None
                            else spec["delta"]
                        )
                        prev_list = prev_control_append_once[path]
                        if cycle_deltas is not None:
                            expected = list(spec["before"])
                            for c_idx in range(cycle_index + 1):
                                expected.extend(cycle_deltas[c_idx])
                        else:
                            expected = spec["before"] + spec["delta"] * (cycle_index + 1)
                        if (
                            not _reference_atomicity_append_once_extends(
                                actual,
                                prev_list,
                                expected_chunk,
                                compare_fields=spec.get("compare_fields"),
                                ignore_fields=spec.get("ignore_fields"),
                            )
                            or not _reference_atomicity_list_equal(
                                after_flat[path][:len(actual)], actual
                            )
                        ):
                            raise ValueError(
                                "reference_state_atomicity {} append_once path "
                                "{!r} expected {!r}, observed {!r}".format(
                                    cycle_label, path, expected, actual
                                )
                            )
                        prev_control_append_once[path] = list(actual)
                    elif path in unchanged_paths:
                        expected = before_flat[path]
                        if type(actual) is not type(expected) or actual != expected:
                            raise ValueError(
                                "reference_state_atomicity {} untouched path "
                                "{!r} expected {!r}, observed {!r}".format(
                                    cycle_label, path, expected, actual
                                )
                            )
                    else:
                        repeat_rule = _reference_atomicity_repeat_rule(path, repeat_rules)
                        if repeat_rule == "append_only":
                            before_val = before_flat[path]
                            after_val = after_flat[path]
                            if (
                                not isinstance(before_val, list)
                                or not isinstance(actual, list)
                                or actual[:len(before_val)] != before_val
                                or (
                                    isinstance(after_val, list)
                                    and after_val[:len(actual)] != actual
                                )
                            ):
                                raise ValueError(
                                    "reference_state_atomicity {} append_only path "
                                    "{!r} observed invalid progression {!r}".format(
                                        cycle_label, path, actual
                                    )
                                )
                        elif type(actual) is type(before_flat[path]) and actual == before_flat[path]:
                            non_append_changed_phases[path] = "before"
                        elif type(actual) is type(after_flat[path]) and actual == after_flat[path]:
                            non_append_changed_phases[path] = "after"
                        else:
                            raise ValueError(
                                "reference_state_atomicity {} changed path {!r} "
                                "observed {!r}, expected before {!r} or after {!r}".format(
                                    cycle_label,
                                    path,
                                    actual,
                                    before_flat[path],
                                    after_flat[path],
                                )
                            )
                if len(set(non_append_changed_phases.values())) > 1:
                    raise ValueError(
                        "reference_state_atomicity {} observed mixed changed "
                        "paths: {}".format(
                            cycle_label,
                            ", ".join(
                                "{}={}".format(path, phase)
                                for path, phase in sorted(
                                    non_append_changed_phases.items()
                                )
                            ),
                        )
                    )
                raw_ctrl_cfg = raw_config.get("control")
                require_initial_change = bool(
                    isinstance(raw_ctrl_cfg, dict)
                    and raw_ctrl_cfg.get("require_initial_cycle_change") is True
                )
                if (
                    require_initial_change
                    and non_append_changed_phases
                    and set(non_append_changed_phases.values()) == {"before"}
                ):
                    raise ValueError(
                        "reference_state_atomicity {} left changed path(s) at "
                        "before ({}); control.require_initial_cycle_change "
                        "requires completed operation on earlier control cycles".format(
                            cycle_label,
                            ", ".join(sorted(non_append_changed_phases)),
                        )
                    )
        return
    if failed_final_boot:
        # Only the untouched part of the reference is judged: the paths the
        # control rewrote have no settled value until a boot succeeds.
        _check_reference_atomicity_failed_boots(
            result,
            result_dict,
            boot_cycles if boot_cycles is not None else result_dict.get("boot_cycles"),
            final_outcome,
            untouched_paths=[
                path for path in tracked_paths
                if violation_category(path) == "untouched"
            ],
            scope_patterns=failed_boot_patterns,
            reference_paths=reference_paths,
            before_flat=before_flat,
            after_flat=after_flat,
            changed_paths=changed_paths,
            unchanged_paths=unchanged_paths,
            ignored=ignored,
            verified_content=verified_content,
            extra_path_categories=extra_path_categories,
            verification_specs_by_check=verification_specs_by_check,
            repeat_rules=repeat_rules,
            tolerated=tolerated,
            fault_record_paths=fault_record_paths,
            fault_record_patterns=fault_record_patterns,
            finding_code=finding_code,
            finding_codes=finding_codes,
            check_names=check_names,
            before_phase=clean_records[-1].get("phase_name"),
        )
        return
    written_flat: Dict[str, Any] = {}
    if accept_rules:
        fault_records = [
            record for record in phase_records if record["fault_injection"] is True
        ]
        if not fault_records:
            raise ValueError(
                "reference_state_atomicity accept requires a faulted phase record"
            )
        written_flat = _reference_atomicity_flatten(
            _reference_atomicity_record_state(
                fault_records[-1], "last faulted phase"
            )
        )
        for path in accept_rules:
            if path not in written_flat:
                raise ValueError(
                    "reference_state_atomicity accept path {!r} is missing "
                    "from the faulted phase record".format(path)
                )

    cycles = boot_cycles
    if cycles is None:
        cycles = result_dict.get("boot_cycles")
    cut_state: Dict[str, Any]
    repeat_states: List[Tuple[int, Dict[str, Any]]] = []
    if isinstance(cycles, list) and cycles:
        cut_state = _reference_atomicity_record_state(cycles[0], "cut cycle")
        repeat_states = [
            (index, _reference_atomicity_record_state(record, "repeat cycle {}".format(index)))
            for index, record in enumerate(cycles[1:], start=1)
        ]
    else:
        if not isinstance(result.nvm_state, dict):
            raise ValueError("reference_state_atomicity requires semantic cut state")
        cut_state = result.nvm_state
    first_cycle_outcome = result.boot_outcome
    if (
        isinstance(cycles, list)
        and cycles
        and isinstance(cycles[0], dict)
        and cycles[0].get("boot_outcome") is not None
    ):
        first_cycle_outcome = cycles[0].get("boot_outcome")
    first_cycle_record = (
        cycles[0]
        if isinstance(cycles, list) and cycles and isinstance(cycles[0], dict)
        else {}
    )
    first_cycle_infrastructure = bool(
        result_dict.get("infrastructure_error")
        or first_cycle_record.get("infrastructure_error")
        or str(first_cycle_outcome or "").strip().lower()
        in {"infra_error", "infrastructure_error", "timeout"}
        or str(first_cycle_record.get("stop_reason") or "").strip().lower()
        .startswith(("runfor_infrastructure_error", "wall_timeout"))
    )
    recovered_first_boot_fault = bool(
        raw_first_boot_fault is not None
        and repeat_states
        and not first_cycle_infrastructure
        and str(first_cycle_outcome or "") != "success"
        and str(final_outcome or "") == "success"
    )

    cut_observations: List[Dict[str, Any]] = []
    cut_by_path: Dict[str, Dict[str, Any]] = {}
    cut_flat = _reference_atomicity_flatten(cut_state)
    fault_record_values: Dict[str, Any] = {}
    for path in tracked_paths:
        if (
            recovered_first_boot_fault
            and violation_category(path) == "untouched"
            and skip_fault_cycle_untouched
            and path not in fault_record_paths
        ):
            actual = cut_flat.get(path)
            phase = "skipped_fault_cycle"
        else:
            actual = _lookup_dotted_state_path(
                cut_state, path, "reference_state_atomicity cut"
            )
            if recovered_first_boot_fault and path in fault_record_paths:
                before_val = before_flat[path]
                if type(actual) is type(before_val) and actual == before_val:
                    phase = "before"
                else:
                    pattern = fault_record_patterns.get(path)
                    if pattern is None or (
                        isinstance(actual, str)
                        and pattern.search(actual) is not None
                    ):
                        phase = "fault_record"
                        fault_record_values[path] = actual
                    else:
                        phase = "unexpected"
            elif path in append_once_specs:
                spec = append_once_specs[path]
                if _reference_atomicity_list_equal(actual, spec["before"]):
                    phase = "before"
                elif _reference_atomicity_append_once_extends(
                    actual,
                    spec["before"],
                    spec["delta"],
                    compare_fields=spec.get("compare_fields"),
                    ignore_fields=spec.get("ignore_fields"),
                ):
                    phase = "append_once"
                else:
                    phase = "unexpected"
            elif path in verification_specs_by_check:
                verification = verification_specs_by_check[path]
                if _reference_atomicity_matches_verify_spec(
                    actual, verification
                ):
                    if actual == before_flat[path]:
                        phase = "before"
                    elif actual == after_flat[path]:
                        phase = "after"
                    else:
                        phase = "verified"
                elif actual in tolerated.get(path, []):
                    phase = "tolerated"
                else:
                    phase = "unexpected"
            elif actual == before_flat[path]:
                phase = "before"
            elif actual == after_flat[path]:
                phase = "after"
            elif accept_rules.get(path) == "written" and actual == written_flat[path]:
                phase = "written"
            elif actual in tolerated.get(path, []):
                phase = "tolerated"
            else:
                phase = "unexpected"
        observation = _reference_atomicity_observation(
            path, before_flat[path], after_flat[path], actual, "cut", phase
        )
        if path in append_once_specs:
            observation["append_once_delta"] = append_once_specs[path]["delta"]
            observation["application_count"] = (
                0 if phase == "before" else 1 if phase == "append_once" else None
            )
        if recovered_first_boot_fault and path in fault_record_values:
            observation["first_boot_fault_record"] = True
        if path in accept_rules:
            observation["accept"] = accept_rules[path]
            observation["written"] = written_flat[path]
        cut_observations.append(observation)
        cut_by_path[path] = observation
    cut_extra_observations: List[Dict[str, Any]] = []
    for path in sorted(set(cut_flat) - reference_paths):
        if _reference_atomicity_ignored(path, ignored) or verified_content(path):
            continue
        phase = (
            "skipped_fault_cycle"
            if (
                recovered_first_boot_fault
                and skip_fault_cycle_untouched
                and violation_category(path) == "untouched"
            )
            else "unexpected"
        )
        cut_extra_observations.append(
            _reference_atomicity_observation(
                path, None, None, cut_flat[path], "cut", phase
            )
        )
    cut_observations.extend(cut_extra_observations)

    tolerated_state_index = None
    for index, state in enumerate(tolerated_states):
        matched = True
        for path in changed_paths:
            expected = state[path]
            if expected == "$before":
                expected = before_flat[path]
            elif expected == "$after":
                expected = after_flat[path]
            if cut_by_path[path]["actual"] != expected:
                matched = False
                break
        if matched:
            tolerated_state_index = index
            break

    violations: List[Dict[str, Any]] = []
    violations.extend(
        item for item in cut_extra_observations
        if item["phase"] != "skipped_fault_cycle"
    )
    unchanged_failures = [
        cut_by_path[path] for path in unchanged_paths
        if cut_by_path[path]["phase"] not in {
            "before", "tolerated", "verified", "fault_record",
            "skipped_fault_cycle",
        }
    ]
    violations.extend(unchanged_failures)
    def _cut_changed_path_exempt(path: str) -> bool:
        phase = cut_by_path[path]["phase"]
        if phase == "tolerated":
            return True
        if path in verification_specs_by_check and phase in {
            "before", "after", "verified"
        }:
            return True
        return False

    changed_phases = {
        (
            "after"
            if cut_by_path[path]["phase"] in {"written", "append_once"}
            else cut_by_path[path]["phase"]
        )
        for path in changed_paths
        if not _cut_changed_path_exempt(path)
    }
    atomic_cut_ok = (
        tolerated_state_index is not None
        or not changed_phases
        or changed_phases == {"before"}
        or changed_phases == {"after"}
    )
    if not atomic_cut_ok:
        violations.extend(
            cut_by_path[path]
            for path in changed_paths
            if not _cut_changed_path_exempt(path)
        )

    repeat_observations: List[Dict[str, Any]] = []
    inferred_append_once_cut_counts: Dict[str, int] = {}
    prev_repeat_append_once: Dict[str, Tuple[int, List[Any]]] = {}
    unexpected_cut_append_once: Dict[str, Tuple[int, List[Any]]] = {}
    for path in append_once_specs:
        cut_phase_init = cut_by_path[path]["phase"]
        cut_actual_init = cut_by_path[path]["actual"]
        if isinstance(cut_actual_init, list):
            if cut_phase_init in {"before", "append_once"}:
                prev_repeat_append_once[path] = (0, list(cut_actual_init))
            elif cut_phase_init == "unexpected":
                unexpected_cut_append_once[path] = (0, list(cut_actual_init))
    for cycle_index, state in repeat_states:
        repeat_flat = _reference_atomicity_flatten(state)
        for path in tracked_paths:
            actual = _lookup_dotted_state_path(
                state, path, "reference_state_atomicity repeat"
            )
            expected = after_flat[path] if path in changed_paths else before_flat[path]
            repeat_rule = _reference_atomicity_repeat_rule(path, repeat_rules)
            rewritten_prefix_positions: List[int] = []
            rewritten_prefix_source: Optional[List[Any]] = None
            if recovered_first_boot_fault and path in fault_record_values:
                expected = fault_record_values[path]
                phase = (
                    "fault_record"
                    if type(actual) is type(expected) and actual == expected
                    else "unexpected"
                )
            elif repeat_rule == "append_once":
                spec = append_once_specs[path]
                cmp_fields = spec.get("compare_fields")
                ign_fields = spec.get("ignore_fields")
                cycle_deltas = spec.get("cycle_deltas")
                cut_phase = cut_by_path[path]["phase"]
                cut_count = (
                    0 if cut_phase == "before"
                    else 1 if cut_phase == "append_once"
                    else inferred_append_once_cut_counts.get(path)
                )
                def _append_once_chunks_for(
                    candidate_cut: int, from_cycle: int = 0
                ) -> List[List[Any]]:
                    if cycle_deltas is None:
                        if from_cycle == 0:
                            return [spec["delta"]] * (candidate_cut + cycle_index)
                        return [spec["delta"]] * max(0, cycle_index - from_cycle)
                    start_idx = (
                        (0 if candidate_cut == 1 else 1)
                        if from_cycle == 0
                        else (from_cycle + 1)
                    )
                    missing_idx = [
                        idx for idx in range(start_idx, cycle_index + 1)
                        if idx not in cycle_deltas
                    ]
                    if missing_idx:
                        raise ValueError(
                            "reference_state_atomicity append_once path {!r} "
                            "expected_cycle_deltas is missing repeat cycle "
                            "index(es): {}".format(
                                path, ", ".join(str(idx) for idx in missing_idx)
                            )
                        )
                    return [cycle_deltas[idx] for idx in range(start_idx, cycle_index + 1)]

                def _append_once_expected_for(candidate_cut: int) -> List[Any]:
                    out_list = list(spec["before"])
                    for chunk in _append_once_chunks_for(candidate_cut, from_cycle=0):
                        out_list.extend(chunk)
                    return out_list

                def _append_once_matches_sequence(
                    candidate_actual: Any,
                    persisted_prefix: List[Any],
                    expected_chunks: List[List[Any]],
                ) -> bool:
                    if not isinstance(candidate_actual, list):
                        return False
                    prefix_len = len(persisted_prefix)
                    total_new = sum(len(chunk) for chunk in expected_chunks)
                    if len(candidate_actual) != prefix_len + total_new:
                        return False
                    if not _reference_atomicity_list_equal(
                        candidate_actual[:prefix_len], persisted_prefix
                    ):
                        return False
                    cursor = prefix_len
                    for chunk in expected_chunks:
                        end_cursor = cursor + len(chunk)
                        if not _reference_atomicity_append_once_chunk_equal(
                            candidate_actual[cursor:end_cursor],
                            chunk,
                            compare_fields=cmp_fields,
                            ignore_fields=ign_fields,
                        ):
                            return False
                        cursor = end_cursor
                    return True

                def _find_rewritten_prefix_positions(
                    candidate_actual: Any, persisted_prefix: List[Any]
                ) -> List[int]:
                    if not isinstance(candidate_actual, list):
                        return []
                    rewritten: List[int] = []
                    for pos, expected_item in enumerate(persisted_prefix):
                        if pos >= len(candidate_actual) or not _reference_atomicity_strict_equal(
                            candidate_actual[pos], expected_item
                        ):
                            rewritten.append(pos)
                    return rewritten

                def _repeat_chunks_after(prev_cyc: int) -> List[List[Any]]:
                    if cycle_deltas is None:
                        return [spec["delta"]] * max(0, cycle_index - prev_cyc)
                    start_idx = prev_cyc + 1
                    missing_idx = [
                        idx for idx in range(start_idx, cycle_index + 1)
                        if idx not in cycle_deltas
                    ]
                    if missing_idx:
                        raise ValueError(
                            "reference_state_atomicity append_once path {!r} "
                            "expected_cycle_deltas is missing repeat cycle "
                            "index(es): {}".format(
                                path, ", ".join(str(idx) for idx in missing_idx)
                            )
                        )
                    return [cycle_deltas[idx] for idx in range(start_idx, cycle_index + 1)]

                if cut_count is None:
                    if path in unexpected_cut_append_once:
                        prev_cyc, prev_list = unexpected_cut_append_once[path]
                        new_chunks = _repeat_chunks_after(prev_cyc)
                        cut_expected = list(prev_list)
                        for chunk in new_chunks:
                            cut_expected.extend(chunk)
                        expected = cut_expected
                        if _append_once_matches_sequence(actual, prev_list, new_chunks):
                            unexpected_cut_append_once[path] = (cycle_index, list(actual))
                            phase = "append_once"
                        else:
                            rewritten_pos = _find_rewritten_prefix_positions(
                                actual, prev_list
                            )
                            if rewritten_pos:
                                rewritten_prefix_positions = rewritten_pos
                                rewritten_prefix_source = prev_list
                                phase = "rewritten_after_unexpected_cut"
                            else:
                                phase = "unexpected"
                    else:
                        valid_expected = [
                            _append_once_expected_for(candidate)
                            for candidate in (0, 1)
                        ]
                        if _append_once_matches_sequence(
                            actual, spec["before"], _append_once_chunks_for(0, from_cycle=0)
                        ):
                            inferred_append_once_cut_counts[path] = 0
                            prev_repeat_append_once[path] = (cycle_index, list(actual))
                            expected = valid_expected[0]
                            phase = "append_once"
                        elif _append_once_matches_sequence(
                            actual, spec["before"], _append_once_chunks_for(1, from_cycle=0)
                        ):
                            inferred_append_once_cut_counts[path] = 1
                            prev_repeat_append_once[path] = (cycle_index, list(actual))
                            expected = valid_expected[1]
                            phase = "append_once"
                        else:
                            expected = valid_expected
                            phase = "unexpected"
                else:
                    expected = _append_once_expected_for(cut_count)
                    prev_entry = prev_repeat_append_once.get(path)
                    if prev_entry is not None:
                        prev_cyc, prev_list = prev_entry
                        if prev_cyc == 0:
                            # cut_state already accounts for cut_count (0 or 1);
                            # repeat cycles append cycles 1..cycle_index on top of cut_state.
                            if cycle_deltas is None:
                                new_chunks = [spec["delta"]] * cycle_index
                            else:
                                missing_idx = [
                                    idx for idx in range(1, cycle_index + 1)
                                    if idx not in cycle_deltas
                                ]
                                if missing_idx:
                                    raise ValueError(
                                        "reference_state_atomicity append_once path {!r} "
                                        "expected_cycle_deltas is missing repeat cycle "
                                        "index(es): {}".format(
                                            path, ", ".join(str(idx) for idx in missing_idx)
                                        )
                                    )
                                new_chunks = [
                                    cycle_deltas[idx] for idx in range(1, cycle_index + 1)
                                ]
                        else:
                            new_chunks = _append_once_chunks_for(
                                cut_count, from_cycle=prev_cyc
                            )
                        matched_repeat = _append_once_matches_sequence(
                            actual, prev_list, new_chunks
                        )
                    else:
                        matched_repeat = _append_once_matches_sequence(
                            actual,
                            spec["before"],
                            _append_once_chunks_for(cut_count, from_cycle=0),
                        )
                    if matched_repeat:
                        prev_repeat_append_once[path] = (cycle_index, list(actual))
                        phase = "append_once"
                    else:
                        phase = "unexpected"
            elif repeat_rule == "any":
                phase = "any"
            elif repeat_rule == "append_only":
                if path in accept_rules:
                    expected = written_flat[path]
                append_ok = (
                    isinstance(expected, list)
                    and isinstance(actual, list)
                    and actual[:len(expected)] == expected
                )
                phase = "append_only" if append_ok else "unexpected"
            else:
                verification = verification_specs_by_check.get(path)
                if verification is not None and _reference_atomicity_matches_verify_spec(
                    actual, verification
                ):
                    phase = "verified"
                elif verification is not None:
                    phase = "unexpected"
                elif actual == expected:
                    phase = "after"
                elif accept_rules.get(path) == "written" and actual == written_flat[path]:
                    phase = "written"
                else:
                    phase = "unexpected"
            observation = _reference_atomicity_observation(
                path, before_flat[path], after_flat[path], actual,
                "repeat", phase,
            )
            observation["cycle"] = cycle_index
            if repeat_rule == "append_once":
                observation["append_once_delta"] = append_once_specs[path]["delta"]
                observation["expected"] = expected
                if rewritten_prefix_positions and rewritten_prefix_source is not None:
                    observation["cut_actual"] = list(rewritten_prefix_source)
                    observation["rewritten_positions"] = list(rewritten_prefix_positions)
                    observation["rewritten_items"] = [
                        {
                            "position": pos,
                            "cut": rewritten_prefix_source[pos],
                            "actual": (
                                actual[pos]
                                if isinstance(actual, list) and pos < len(actual)
                                else None
                            ),
                        }
                        for pos in rewritten_prefix_positions
                    ]
            if recovered_first_boot_fault and path in fault_record_values:
                observation["first_boot_fault_record"] = True
                observation["expected"] = expected
            if path in accept_rules:
                observation["accept"] = accept_rules[path]
                observation["written"] = written_flat[path]
            if any(
                path == prefix or path.startswith(prefix + ".")
                for prefix in repeat_rules
            ):
                observation["repeat_rule"] = repeat_rule
            repeat_observations.append(observation)
            if phase in {"unexpected", "rewritten_after_unexpected_cut"}:
                violations.append(observation)
        for path in sorted(set(repeat_flat) - reference_paths):
            if (
                _reference_atomicity_ignored(path, ignored)
                or verified_content(path)
            ):
                continue
            observation = _reference_atomicity_observation(
                path, None, None, repeat_flat[path], "repeat", "unexpected"
            )
            observation["cycle"] = cycle_index
            repeat_observations.append(observation)
            violations.append(observation)

    if not violations:
        return
    # A path can be relevant to both the atomic mixture and another rule; keep
    # one detailed record per stage/cycle/path.
    unique_violations: List[Dict[str, Any]] = []
    seen = set()
    for violation in violations:
        key = (violation["stage"], violation.get("cycle"), violation["path"])
        if key not in seen:
            seen.add(key)
            unique_violations.append(violation)
    violation_categories = [
        violation_category(violation["path"])
        for violation in unique_violations
    ]
    applied_finding_codes: List[str] = []
    if finding_codes:
        for violation, category in zip(
            unique_violations, violation_categories
        ):
            applied = _reference_atomicity_path_finding_code(
                category, finding_code, finding_codes
            )
            violation["finding_code"] = applied
            if applied not in applied_finding_codes:
                applied_finding_codes.append(applied)
    details = {
        "violations": unique_violations,
        "cut_observations": cut_observations,
        "repeat_observations": repeat_observations,
        "changed_paths": changed_paths,
        "unchanged_paths": unchanged_paths,
        "before_phase": clean_records[-1].get("phase_name"),
        "tolerated_state": tolerated_state_index,
        "fault_at": result.fault_at,
    }
    rewritten_paths = sorted({
        violation["path"]
        for violation, category in zip(
            unique_violations, violation_categories
        )
        if category == "rewritten"
    })
    if rewritten_paths:
        details["rewritten_paths"] = rewritten_paths
    for stage, key in (("cut", "after_cut"), ("repeat", "after_repeat")):
        staged = []
        for item in unique_violations:
            if item["stage"] != stage:
                continue
            evidence = dict(item)
            path = item["path"]
            if "expected" in item:
                expected = item["expected"]
            else:
                expected = (
                    after_flat.get(path)
                    if stage == "repeat" and path in changed_paths
                    else before_flat.get(path)
                )
            evidence["expected"] = expected
            if item.get("actual") is None and expected is not None:
                evidence["disposition"] = "lost"
            elif item.get("actual") == expected:
                evidence["disposition"] = "unchanged"
            else:
                evidence["disposition"] = "changed"
            staged.append(evidence)
        if staged:
            details[key] = staged
    written_path_values = {}
    for stage, key in (("cut", "after_cut"), ("repeat", "after_repeat")):
        staged_values = [
            item
            for item, category in zip(
                unique_violations, violation_categories
            )
            if item["stage"] == stage and category == "rewritten"
        ]
        if staged_values:
            paths = [item["path"] for item in staged_values]
            if len(paths) == len(set(paths)):
                written_path_values[key] = {
                    item["path"]: item.get("actual") for item in staged_values
                }
            else:
                written_path_values[key] = [
                    {
                        "path": item["path"],
                        "actual": item.get("actual"),
                        **(
                            {"cycle": item["cycle"]}
                            if "cycle" in item else {}
                        ),
                    }
                    for item in staged_values
                ]
    if written_path_values:
        details["written_path_values"] = written_path_values
    if finding_codes:
        details["finding_codes"] = applied_finding_codes
        if len(applied_finding_codes) == 1:
            details["finding_code"] = applied_finding_codes[0]
    else:
        details["finding_code"] = finding_code
    def _format_violation_tag(item: Dict[str, Any]) -> str:
        base = "{}:{}".format(item["stage"], item["path"])
        positions = item.get("rewritten_positions")
        if item.get("phase") == "rewritten_after_unexpected_cut" and positions:
            pos_text = ", ".join(str(pos) for pos in positions)
            return "{} (rewrote cut position{} {})".format(
                base, "s" if len(positions) != 1 else "", pos_text
            )
        return base

    description = (
        "Observed state did not match an atomic reference boundary: {}.".format(
            ", ".join(_format_violation_tag(item) for item in unique_violations)
        )
    )
    failed_names: List[str] = []
    failed_name_codes: Dict[str, List[str]] = {}
    for violation, category in zip(
        unique_violations, violation_categories
    ):
        if category == "rewritten":
            name_key = (
                "rewritten_repeat"
                if violation["stage"] == "repeat"
                else "rewritten_cut"
            )
        else:
            name_key = "untouched"
        name = check_names.get(name_key, "reference_state_atomicity")
        if name not in failed_names:
            failed_names.append(name)
        code = _reference_atomicity_path_finding_code(
            category, finding_code, finding_codes
        )
        codes = failed_name_codes.setdefault(name, [])
        if code not in codes:
            codes.append(code)

    def details_for_name(name: str) -> Dict[str, Any]:
        emitted = dict(details)
        codes = failed_name_codes.get(name, [])
        if len(codes) == 1:
            emitted["finding_code"] = codes[0]
        else:
            emitted.pop("finding_code", None)
        return emitted

    primary = InvariantViolation(
        invariant_name=failed_names[0],
        description=description,
        result=result,
        details=details_for_name(failed_names[0]),
    )
    primary.additional_violations = [
        InvariantViolation(
            invariant_name=name,
            description=description,
            result=result,
            details=details_for_name(name),
        )
        for name in failed_names[1:]
    ]
    raise primary


def _parse_monotonic_state_fields(
    raw: Any,
) -> List[Tuple[str, str]]:
    """Normalize monotonic-state configuration to ``(path, direction)`` pairs."""
    if isinstance(raw, dict):
        paths = raw.get("paths", raw.get("fields"))
        direction = raw.get("direction", "nondecreasing")
        if paths is None:
            # Also accept a compact mapping of dotted path -> direction.
            # A mapping containing only ``direction`` remains malformed.
            direct_paths = [
                {"path": path, "direction": value}
                for path, value in raw.items()
                if path != "direction"
            ]
            if direct_paths and len(direct_paths) == len(raw) - (
                1 if "direction" in raw else 0
            ):
                paths = direct_paths
            else:
                raise ValueError(
                    "monotonic_state_fields requires a paths list"
                )
    elif isinstance(raw, list):
        paths = raw
        direction = "nondecreasing"
    else:
        raise ValueError("monotonic_state_fields must be a mapping or list")

    if not isinstance(paths, list) or not paths:
        raise ValueError("monotonic_state_fields paths must be a non-empty list")
    if not isinstance(direction, str) or direction not in (
        "nondecreasing",
        "nonincreasing",
    ):
        raise ValueError(
            "monotonic_state_fields direction must be 'nondecreasing' or "
            "'nonincreasing'"
        )

    parsed: List[Tuple[str, str]] = []
    for index, entry in enumerate(paths):
        entry_direction = direction
        if isinstance(entry, dict):
            path = entry.get("path")
            entry_direction = entry.get("direction", direction)
        else:
            path = entry
        if not isinstance(path, str) or not path.strip():
            raise ValueError(
                "monotonic_state_fields paths[{}] must be a non-empty string "
                "or mapping with path".format(index)
            )
        if not isinstance(entry_direction, str) or entry_direction not in (
            "nondecreasing",
            "nonincreasing",
        ):
            raise ValueError(
                "monotonic_state_fields path {!r} has invalid direction {!r}".format(
                    path, entry_direction
                )
            )
        parsed.append((path, entry_direction))
    return parsed


def _monotonic_numeric(value: Any, path: str) -> Union[int, float]:
    """Validate a state value for safe numeric comparison."""
    if isinstance(value, bool):
        raise ValueError(
            "monotonic_state_fields path {!r} must contain a numeric value, got {!r}".format(
                path, type(value).__name__
            )
        )
    if isinstance(value, numbers.Real):
        numeric: Union[int, float] = value
    elif isinstance(value, str):
        text = value.strip()
        try:
            # Probes commonly expose register values as decimal or hex text.
            numeric = int(text, 0)
        except ValueError:
            try:
                numeric = float(text)
            except ValueError:
                raise ValueError(
                    "monotonic_state_fields path {!r} must contain a numeric value, got {!r}".format(
                        path, type(value).__name__
                    )
                )
    else:
        raise ValueError(
            "monotonic_state_fields path {!r} must contain a numeric value, got {!r}".format(
                path, type(value).__name__
            )
        )
    if isinstance(numeric, float) and not math.isfinite(numeric):
        raise ValueError(
            "monotonic_state_fields path {!r} must contain a finite numeric value".format(
                path
            )
        )
    return numeric


def check_monotonic_state_fields(
    result: FaultResult,
    pre_state: Optional[Dict[str, Any]] = None,
    invariant_config: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """Persistent numeric state fields must not move backwards after a fault.

    Configure ``invariant_config.monotonic_state_fields`` with either a list
    of dotted paths (implicitly nondecreasing), or a mapping containing a
    ``paths`` list and a ``direction``.  Each path is resolved independently
    in both ``pre_state`` and ``result.nvm_state``.  A configured observation
    that is malformed or missing is an evaluation error rather than a pass.
    Control runs are excluded because they are the source of the pre-state.
    """
    if result.is_control:
        return

    if invariant_config is None:
        config: Dict[str, Any] = {}
    elif not isinstance(invariant_config, dict):
        raise ValueError("invariant_config must be a mapping")
    else:
        config = invariant_config
    if "monotonic_state_fields" not in config:
        return
    fields = _parse_monotonic_state_fields(config["monotonic_state_fields"])

    if not isinstance(pre_state, dict):
        raise ValueError("monotonic_state_fields requires dictionary pre_state")
    nvm_state = result.nvm_state
    if not isinstance(nvm_state, dict):
        raise ValueError("monotonic_state_fields requires dictionary nvm_state")

    regressions: List[Dict[str, Any]] = []
    observations: List[Dict[str, Any]] = []
    for path, direction in fields:
        pre_value = _lookup_dotted_state_path(
            pre_state, path, "monotonic_state_fields"
        )
        post_value = _lookup_dotted_state_path(
            nvm_state, path, "monotonic_state_fields"
        )
        pre_numeric = _monotonic_numeric(pre_value, path)
        post_numeric = _monotonic_numeric(post_value, path)
        delta = post_numeric - pre_numeric
        observations.append(
            {
                "path": path,
                "direction": direction,
                "pre_value": pre_value,
                "post_value": post_value,
                "delta": delta,
            }
        )
        regressed = (
            post_numeric < pre_numeric
            if direction == "nondecreasing"
            else post_numeric > pre_numeric
        )
        if regressed:
            regressions.append(observations[-1])

    if not regressions:
        return

    details: Dict[str, Any] = {
        "regressions": regressions,
        "observations": observations,
        "fault_at": result.fault_at,
    }
    if len(regressions) == 1:
        details.update(regressions[0])

    raise InvariantViolation(
        invariant_name="monotonic_state_fields",
        description=(
            "Monotonic persistent state moved in the forbidden direction "
            "after a fault: {}.  "
            "Check recovery defaults and interrupted writes for the affected "
            "security state.".format(
                ", ".join(
                    "{} ({} -> {})".format(
                        item["path"], item["pre_value"], item["post_value"]
                    )
                    for item in regressions
                )
            )
        ),
        result=result,
        details=details,
    )


# ---------------------------------------------------------------------------
# Cross-field state relations
# ---------------------------------------------------------------------------

_STATE_RELATION_OPS = frozenset({"eq", "ne", "lt", "le", "gt", "ge"})


def _relation_type(value: Any) -> str:
    """Return the strict comparison category used by state relations."""
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, numbers.Real):
        return "number"
    if value is None:
        return "null"
    return type(value).__name__


def _relation_numeric(value: Any, label: str) -> Union[int, float]:
    """Use the same strict numeric conversion as monotonic state fields."""
    try:
        return _monotonic_numeric(value, label)
    except ValueError as exc:
        raise ValueError(
            "state_relations {} must contain a numeric value, got {!r}".format(
                label, type(value).__name__
            )
        ) from exc


def _relation_equal(left: Any, right: Any, label: str) -> bool:
    """Compare values without silently coercing strings, booleans, or numbers."""
    left_type = _relation_type(left)
    right_type = _relation_type(right)
    if left_type != right_type:
        raise ValueError(
            "state_relations {} equality requires compatible types, got {} and {}".format(
                label, left_type, right_type
            )
        )
    if left_type == "number":
        # Reject non-finite values even though Python can compare them.
        return _relation_numeric(left, label) == _relation_numeric(right, label)
    if left_type in {"boolean", "string", "null"}:
        return left == right
    raise ValueError(
        "state_relations {} has unsupported value type {!r}".format(
            label, type(left).__name__
        )
    )


def _relation_compare(left: Any, op: str, right: Any, label: str) -> bool:
    """Evaluate one relation comparison, rejecting incompatible operands."""
    normalized = str(op or "").strip().lower()
    if normalized not in _STATE_RELATION_OPS:
        raise ValueError("state_relations {} has unsupported operator {!r}".format(label, op))
    if normalized in {"eq", "ne"}:
        equal = _relation_equal(left, right, label)
        return equal if normalized == "eq" else not equal
    left_numeric = _relation_numeric(left, label)
    right_numeric = _relation_numeric(right, label)
    return {
        "lt": left_numeric < right_numeric,
        "le": left_numeric <= right_numeric,
        "gt": left_numeric > right_numeric,
        "ge": left_numeric >= right_numeric,
    }[normalized]


def _relation_operand(
    operand: Any,
    *,
    pre_state: Optional[Dict[str, Any]],
    post_state: Optional[Dict[str, Any]],
    label: str,
) -> Tuple[Any, Dict[str, Any]]:
    """Resolve one declarative relation operand and return value plus evidence."""
    if not isinstance(operand, dict):
        raise ValueError("state_relations {} operand must be a mapping".format(label))
    has_path = "path" in operand
    has_value = "value" in operand
    if has_path == has_value:
        raise ValueError(
            "state_relations {} operand must contain exactly one of path or value".format(label)
        )
    if has_path:
        if set(operand) != {"source", "path"}:
            raise ValueError(
                "state_relations {} path operand must contain only source and path".format(label)
            )
        source = operand.get("source")
        if source not in {"pre", "post"}:
            raise ValueError(
                "state_relations {} path operand source must be pre or post".format(label)
            )
        path = operand.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("state_relations {} path must be a non-empty string".format(label))
        state = pre_state if source == "pre" else post_state
        if not isinstance(state, dict):
            raise ValueError("state_relations {} {} state is missing".format(label, source))
        value = _lookup_dotted_state_path(state, path, "state_relations")
        return value, {"source": source, "path": path, "value": value}
    if set(operand) != {"value"}:
        raise ValueError(
            "state_relations {} literal operand must contain only value".format(label)
        )
    return operand["value"], {"value": operand["value"]}


def _relation_rule_evidence(rule: Dict[str, Any]) -> Dict[str, Any]:
    """Return a JSON-safe copy of a validated relation rule."""
    # Rules consist only of mappings/lists/scalars after profile validation.
    return dict(rule)


def check_state_relations(
    result: FaultResult,
    pre_state: Optional[Dict[str, Any]] = None,
    invariant_config: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """Enforce declarative compatibility relations between state fields.

    Relations run for both clean controls and faulted results.  A relation's
    optional ``when`` condition is resolved first; a false condition skips the
    relation.  Missing paths and incompatible values raise evaluation errors,
    which ``run_invariants`` records as fail-closed violations.

    Every violated relation is reported: the first is raised and carries the
    rest in ``additional_violations``, which ``run_invariants`` collects.
    Relations are evaluated in order up to the first evaluation error.  An
    error before any violation is raised as before; after a violation, the
    violations found so far are reported, as the first one always was.
    """
    violations: List[InvariantViolation] = []
    while True:
        try:
            _first_state_relation_violation(
                result, pre_state, invariant_config,
                frozenset(violation.details["relation"] for violation in violations),
            )
        except InvariantViolation as violation:
            violations.append(violation)
            continue
        except (ValueError, TypeError):
            if not violations:
                raise
        break
    if violations:
        violations[0].additional_violations = violations[1:]
        raise violations[0]


def _first_state_relation_violation(
    result: FaultResult,
    pre_state: Optional[Dict[str, Any]],
    invariant_config: Optional[Dict[str, Any]],
    reported: frozenset,
) -> None:
    """Raise the first violated relation whose name is not in ``reported``."""
    config = invariant_config or {}
    relations = config.get("state_relations")
    if relations is None:
        return
    if not isinstance(relations, list):
        raise ValueError("state_relations must be a list")
    post_state = result.nvm_state
    if not isinstance(post_state, dict):
        raise ValueError("state_relations requires dictionary post state")
    phase = "control" if result.is_control else "faulted"
    relation_names: set[str] = set()

    for index, relation in enumerate(relations):
        label = "state_relations[{}]".format(index)
        if not isinstance(relation, dict):
            raise ValueError("{} must be a mapping".format(label))
        unknown = set(relation) - {"name", "compare", "allowed_tuples", "when"}
        if unknown:
            raise ValueError(
                "{} has unknown field(s): {}".format(label, ", ".join(map(str, sorted(unknown))))
            )
        name = str(relation.get("name") or "").strip()
        if not name:
            raise ValueError("{}.name must be a non-empty string".format(label))
        if name in relation_names:
            raise ValueError("{}.name is duplicated".format(label))
        relation_names.add(name)
        if name in reported:
            continue
        has_compare = "compare" in relation
        has_tuples = "allowed_tuples" in relation
        if has_compare == has_tuples:
            raise ValueError("{} must contain exactly one of compare or allowed_tuples".format(label))

        when = relation.get("when")
        if when is not None:
            if not isinstance(when, dict) or set(when) != {"left", "op", "right"}:
                raise ValueError("{}.when must contain left, op, and right".format(label))
            when_left, _ = _relation_operand(
                when["left"], pre_state=pre_state, post_state=post_state,
                label=label + ".when.left",
            )
            when_right, _ = _relation_operand(
                when["right"], pre_state=pre_state, post_state=post_state,
                label=label + ".when.right",
            )
            if not _relation_compare(when_left, when["op"], when_right, label + ".when"):
                continue

        component_ids: List[str] = []

        def add_component_id(operand: Any) -> None:
            if isinstance(operand, dict) and "path" in operand:
                path = str(operand.get("path") or "")
                parts = path.split(".")
                if len(parts) >= 2 and parts[0] == "components" and parts[1] not in component_ids:
                    component_ids.append(parts[1])

        if has_compare:
            compare = relation["compare"]
            if not isinstance(compare, dict) or set(compare) != {"left", "op", "right"}:
                raise ValueError("{}.compare must contain left, op, and right".format(label))
            left, left_evidence = _relation_operand(
                compare["left"], pre_state=pre_state, post_state=post_state,
                label=label + ".compare.left",
            )
            right, right_evidence = _relation_operand(
                compare["right"], pre_state=pre_state, post_state=post_state,
                label=label + ".compare.right",
            )
            add_component_id(compare["left"])
            add_component_id(compare["right"])
            passed = _relation_compare(left, compare["op"], right, label + ".compare")
            observed: Any = {"left": left_evidence, "right": right_evidence}
            details: Dict[str, Any] = {
                "finding_code": "STATE_RELATION_VIOLATION",
                "relation": name,
                "relation_name": name,
                "phase": phase,
                "run_phase": phase,
                "component_identifiers": component_ids,
                "resolved_operands": observed,
                "operands": observed,
                "observed_operands": {"left": left, "right": right},
                "resolved_left": left,
                "resolved_right": right,
                "expected_rule": _relation_rule_evidence(compare),
                "expected": _relation_rule_evidence(compare),
            }
        else:
            tuples = relation["allowed_tuples"]
            if not isinstance(tuples, dict) or set(tuples) != {"fields", "values"}:
                raise ValueError("{}.allowed_tuples must contain fields and values".format(label))
            fields = tuples["fields"]
            allowed = tuples["values"]
            if not isinstance(fields, list) or len(fields) < 2:
                raise ValueError("{}.allowed_tuples.fields requires at least two fields".format(label))
            if not isinstance(allowed, list) or not allowed:
                raise ValueError("{}.allowed_tuples.values requires at least one tuple".format(label))
            observed_values: List[Any] = []
            field_evidence: List[Dict[str, Any]] = []
            for field_index, field in enumerate(fields):
                value, evidence = _relation_operand(
                    field, pre_state=pre_state, post_state=post_state,
                    label="{}.allowed_tuples.fields[{}]".format(label, field_index),
                )
                observed_values.append(value)
                field_evidence.append(evidence)
                add_component_id(field)
            matched = False
            for tuple_index, allowed_tuple in enumerate(allowed):
                if not isinstance(allowed_tuple, (list, tuple)) or len(allowed_tuple) != len(fields):
                    raise ValueError(
                        "{}.allowed_tuples.values[{}] must match field count {}".format(
                            label, tuple_index, len(fields)
                        )
                    )
                for field_index, expected in enumerate(allowed_tuple):
                    actual_type = _relation_type(observed_values[field_index])
                    expected_type = _relation_type(expected)
                    if actual_type != expected_type:
                        # A listed tuple with the wrong runtime type is an
                        # invalid observation, not simply a disallowed pair.
                        raise ValueError(
                            "{}.allowed_tuples field {} expected type {}, got {}".format(
                                label, field_index, expected_type, actual_type
                            )
                        )
                if all(
                    _relation_equal(actual, expected, "{}.allowed_tuples".format(label))
                    for actual, expected in zip(observed_values, allowed_tuple)
                ):
                    matched = True
                    break
            if not matched:
                observed = {"fields": field_evidence, "tuple": observed_values}
                details = {
                    "finding_code": "STATE_RELATION_VIOLATION",
                    "relation": name,
                    "relation_name": name,
                    "phase": phase,
                    "run_phase": phase,
                    "component_identifiers": component_ids,
                    "resolved_tuple": observed_values,
                    "observed_tuple": observed_values,
                    "observed_values": observed_values,
                    "tuple": observed_values,
                    "resolved_operands": field_evidence,
                    "expected_rule": _relation_rule_evidence(tuples),
                    "expected": _relation_rule_evidence(tuples),
                }
                raise InvariantViolation(
                    invariant_name="state_relations",
                    description=(
                        "State relation {!r} rejected observed tuple {}.".format(
                            name, observed_values
                        )
                    ),
                    result=result,
                    details=details,
                )
            continue

        if passed:
            continue
        raise InvariantViolation(
            invariant_name="state_relations",
            description=(
                "State relation {!r} rejected resolved operands.".format(name)
            ),
            result=result,
            details=details,
        )


# ---------------------------------------------------------------------------
# Cross-transaction state isolation
# ---------------------------------------------------------------------------


def _transaction_state_path(state: Any, path: str) -> Any:
    """Resolve a state path while preserving a missing-value sentinel."""
    current = state
    for component in str(path).split("."):
        if not component or not isinstance(current, dict) or component not in current:
            return _MISSING
        current = current[component]
    return current


def _transaction_state_empty(value: Any) -> bool:
    """Return whether a reset boundary carries no transaction metadata."""
    return value is _MISSING or value is None or value is False or value == "" or value == 0


def check_transaction_state_isolation(
    result: FaultResult,
    invariant_config: Optional[Dict[str, Any]] = None,
    result_dict: Optional[Dict[str, Any]] = None,
    **_: Any,
) -> None:
    """Ensure a later transaction cannot reuse an earlier transaction's state.

    ``update_sequence`` supplies phase records from clean setup/cancel phases
    and the fault phase.  For every configured path and reset phase, the
    preceding transaction's value must be cleared at the reset boundary.  The
    first later transaction may omit the field or use a different value, but
    it must not observe the exact value from the earlier transaction.

    The check is opt-in because a target may intentionally retain unrelated
    persistent state across transactions.  Missing state at a reset boundary
    is the expected representation of cleared metadata; missing phase
    telemetry for a configured campaign is an evaluation error.
    """
    if result.is_control:
        return
    config = (invariant_config or {}).get("transaction_state_isolation")
    if config is None:
        return
    if not isinstance(config, dict):
        raise ValueError("transaction_state_isolation must be a mapping")

    raw_paths = config.get("paths", config.get("fields"))
    if not isinstance(raw_paths, list) or not raw_paths:
        raise ValueError("transaction_state_isolation.paths must be a non-empty list")
    paths: List[str] = []
    for index, raw_path in enumerate(raw_paths):
        if isinstance(raw_path, dict):
            if set(raw_path) != {"path"}:
                raise ValueError(
                    "transaction_state_isolation.paths[{}] must contain only path".format(index)
                )
            raw_path = raw_path.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValueError(
                "transaction_state_isolation.paths[{}] must be a non-empty string".format(index)
            )
        paths.append(raw_path.strip())

    raw_resets = config.get("reset_phases", config.get("clear_phases"))
    if not isinstance(raw_resets, list) or not raw_resets:
        raise ValueError(
            "transaction_state_isolation.reset_phases must be a non-empty list"
        )
    reset_phases = []
    for index, raw_phase in enumerate(raw_resets):
        if not isinstance(raw_phase, str) or not raw_phase.strip():
            raise ValueError(
                "transaction_state_isolation.reset_phases[{}] must be a non-empty string".format(index)
            )
        reset_phases.append(raw_phase.strip())

    sequence = result_dict.get("update_sequence") if isinstance(result_dict, dict) else None
    records = sequence.get("phase_records") if isinstance(sequence, dict) else None
    if not isinstance(records, list) or not records:
        raise ValueError(
            "transaction_state_isolation requires update_sequence phase_records telemetry"
        )
    normalized_records: List[Dict[str, Any]] = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(
                "transaction_state_isolation phase_records[{}] must be a mapping".format(index)
            )
        name = str(record.get("phase_name", record.get("name", ""))).strip()
        if not name:
            raise ValueError(
                "transaction_state_isolation phase_records[{}] has no phase name".format(index)
            )
        state = record.get("semantic_state")
        if not isinstance(state, dict):
            raise ValueError(
                "transaction_state_isolation phase {!r} is missing semantic_state".format(name)
            )
        normalized_records.append({"name": name, "state": state})

    violations: List[Dict[str, Any]] = []
    observations: List[Dict[str, Any]] = []
    for reset_name in reset_phases:
        reset_indices = [
            index for index, record in enumerate(normalized_records)
            if record["name"] == reset_name
        ]
        if not reset_indices:
            raise ValueError(
                "transaction_state_isolation reset phase {!r} is absent".format(reset_name)
            )
        for reset_index in reset_indices:
            before_index = reset_index - 1
            while before_index >= 0 and normalized_records[before_index]["name"] in reset_phases:
                before_index -= 1
            after_index = reset_index + 1
            while after_index < len(normalized_records) and normalized_records[after_index]["name"] in reset_phases:
                after_index += 1
            if before_index < 0 or after_index >= len(normalized_records):
                raise ValueError(
                    "transaction_state_isolation reset phase {!r} must be between transactions".format(
                        reset_name
                    )
                )
            before = normalized_records[before_index]
            reset = normalized_records[reset_index]
            after = normalized_records[after_index]
            for path in paths:
                before_value = _transaction_state_path(before["state"], path)
                reset_value = _transaction_state_path(reset["state"], path)
                after_value = _transaction_state_path(after["state"], path)
                observation = {
                    "path": path,
                    "transaction_a": before["name"],
                    "reset_phase": reset["name"],
                    "transaction_b": after["name"],
                    "transaction_a_value": None if before_value is _MISSING else before_value,
                    "reset_value": None if reset_value is _MISSING else reset_value,
                    "transaction_b_value": None if after_value is _MISSING else after_value,
                    "reset_cleared": _transaction_state_empty(reset_value),
                    "reused": (
                        before_value is not _MISSING
                        and after_value is not _MISSING
                        and before_value == after_value
                    ),
                }
                observations.append(observation)
                if not _transaction_state_empty(reset_value) or observation["reused"]:
                    violations.append(observation)

    if violations:
        raise InvariantViolation(
            invariant_name="transaction_state_isolation",
            description=(
                "Transaction state crossed a reset boundary: {}.".format(
                    "; ".join(
                        "{} ({} -> {} -> {})".format(
                            item["path"], item["transaction_a"], item["reset_phase"], item["transaction_b"]
                        )
                        for item in violations
                    )
                )
            ),
            result=result,
            details={
                "finding_code": "TRANSACTION_STATE_LEAK",
                "violations": violations,
                "observations": observations,
                "reset_phases": reset_phases,
                "paths": paths,
                "fault_at": result.fault_at,
            },
        )


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

_ALL_INVARIANTS: List[InvariantFn] = [
    check_at_least_one_bootable,
    check_boot_matches_metadata,
    check_metadata_single_fault_consistency,
    check_no_oob_writes,
    check_slot_integrity,
    check_multi_boot_converges,
    check_successful_rollback,
    check_metadata_seq_monotonic,
    check_slot_hash_consistent,
    check_rollback_version_bounded,
    check_no_unauthorized_state_promotion,
    check_boot_registers_match,
    check_boot_target_matches_metadata,
    check_last_known_good_preserved,
    check_atomic_state_groups,
    check_reference_state_atomicity,
    check_monotonic_state_fields,
    check_state_relations,
    check_transaction_state_isolation,
    check_persistent_state_fail_closed,
]


_STIMULUS_SCOPE_PRECEDENCE: Dict[str, Tuple[str, ...]] = {
    "clean_phases": ("clean_phases", "all"),
    "control_cycle_0": ("control_cycle_0", "control", "cycle_0", "all"),
    "control_repeat_cycles": ("control_repeat_cycles", "control", "repeat_cycles", "all"),
    "faulted_cycle_0": ("faulted_cycle_0", "faulted", "cycle_0", "all"),
    "faulted_repeat_cycles": ("faulted_repeat_cycles", "faulted", "repeat_cycles", "all"),
}


def _normalize_required_exchange_labels(raw: Any) -> Tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        label = raw.strip()
        return (label,) if label else ()
    if not isinstance(raw, (list, tuple, set)):
        return ()
    labels: List[str] = []
    for entry in raw:
        label = str(entry or "").strip()
        if label and label not in labels:
            labels.append(label)
    return tuple(labels)


def _cycle_stimulus_scope_name(is_control: bool, cycle_index: int) -> str:
    prefix = "control" if is_control else "faulted"
    return "{}_cycle_0".format(prefix) if int(cycle_index) == 0 else "{}_repeat_cycles".format(prefix)


def _resolve_stimulus_scope_policy(
    cfg: Dict[str, Any],
    scope_name: str,
) -> Tuple[bool, Tuple[str, ...]]:
    """Resolve ``(require_stimulus_present, require_exchanges)`` for a leaf scope.

    Precedence for each setting independently:
      1. Most-specific scope match across ``scopes.<scope>`` and per-scope mapping
         form of ``require_stimulus_present`` / ``require_exchanges``:
         leaf scope -> role group (``control``/``faulted``) ->
         cycle group (``cycle_0``/``repeat_cycles``) -> ``all``.
      2. Top-level scalar default (bool for ``require_stimulus_present``,
         list of labels for ``require_exchanges``).
      3. Built-in default (``False``, ``()``).
    """
    chain = _STIMULUS_SCOPE_PRECEDENCE.get(scope_name, (scope_name, "all"))
    scopes_cfg = cfg.get("scopes") if isinstance(cfg.get("scopes"), dict) else {}
    raw_present = cfg.get("require_stimulus_present")
    raw_exchanges = cfg.get("require_exchanges")

    resolved_present: Optional[bool] = None
    for candidate in chain:
        scope_entry = scopes_cfg.get(candidate)
        if (
            isinstance(scope_entry, dict)
            and "require_stimulus_present" in scope_entry
            and scope_entry["require_stimulus_present"] is not None
        ):
            resolved_present = bool(scope_entry["require_stimulus_present"])
            break
        if (
            isinstance(raw_present, dict)
            and candidate in raw_present
            and raw_present[candidate] is not None
        ):
            resolved_present = bool(raw_present[candidate])
            break
    if resolved_present is None:
        resolved_present = (
            bool(raw_present)
            if (raw_present is not None and not isinstance(raw_present, dict))
            else False
        )

    resolved_exchanges: Optional[Tuple[str, ...]] = None
    for candidate in chain:
        scope_entry = scopes_cfg.get(candidate)
        if (
            isinstance(scope_entry, dict)
            and "require_exchanges" in scope_entry
            and scope_entry["require_exchanges"] is not None
        ):
            resolved_exchanges = _normalize_required_exchange_labels(
                scope_entry["require_exchanges"]
            )
            break
        if (
            isinstance(raw_exchanges, dict)
            and candidate in raw_exchanges
            and raw_exchanges[candidate] is not None
        ):
            resolved_exchanges = _normalize_required_exchange_labels(
                raw_exchanges[candidate]
            )
            break
    if resolved_exchanges is None:
        resolved_exchanges = (
            _normalize_required_exchange_labels(raw_exchanges)
            if (raw_exchanges is not None and not isinstance(raw_exchanges, dict))
            else ()
        )

    return resolved_present, resolved_exchanges


def _format_stimulus_issue_summary(issue: Dict[str, Any]) -> str:
    base = (
        "{}: completed {}/{}, pending={}, rejected={}, cancelled={}".format(
            issue["reason"],
            issue["completed"],
            issue["expected"],
            issue["pending"],
            issue["rejected"],
            issue["cancelled"],
        )
    )
    missing_exchanges = issue.get("missing_exchanges")
    if missing_exchanges:
        base += ", missing_exchanges=[{}]".format(
            ", ".join(str(label) for label in missing_exchanges)
        )
    return base


def _stimulus_status_is_incomplete(
    status: Any,
    *,
    require_stimulus_present: bool = False,
    require_exchanges: Optional[Sequence[str]] = None,
) -> Optional[Dict[str, Any]]:
    required_labels = _normalize_required_exchange_labels(require_exchanges)
    if not isinstance(status, dict):
        if require_stimulus_present or required_labels:
            missing_out: Dict[str, Any] = {
                "reason": "missing_stimulus_status",
                "expected": 0,
                "completed": 0,
                "pending": 0,
                "rejected": 0,
                "timed_out": 0,
                "cancelled": 0,
                "intentionally_cancelled": 0,
                "producer_failed": 0,
                "errors": [],
            }
            if required_labels:
                missing_out["required_exchanges"] = list(required_labels)
                missing_out["missing_exchanges"] = list(required_labels)
            return missing_out
        return None
    expected = int(status.get("expected", 0) or 0)
    completed = int(status.get("completed", 0) or 0)
    pending = int(status.get("pending", 0) or 0)
    rejected = int(status.get("rejected", 0) or 0)
    timed_out = int(status.get("timed_out", 0) or 0)
    cancelled = int(status.get("cancelled", 0) or 0)
    intentionally_cancelled = int(status.get("intentionally_cancelled", 0) or 0)
    producer_failed = int(status.get("producer_failed", 0) or 0)
    failed = bool(status.get("failed", False))
    all_completed = status.get("all_completed")
    errors = list(status.get("errors") or ())
    exchanges = list(status.get("exchanges") or ())
    explicit_reason = str(status.get("reason") or "").strip()
    if not explicit_reason:
        for err in errors:
            if (
                isinstance(err, dict)
                and str(err.get("kind") or "") in ("exchange_failed", "producer_failed")
                and str(err.get("reason") or "").strip()
            ):
                explicit_reason = str(err.get("reason")).strip()
                break
    if expected <= 0 and not failed and producer_failed <= 0:
        if require_stimulus_present:
            no_stim_out: Dict[str, Any] = {
                "reason": "no_stimulus_queued",
                "expected": 0,
                "completed": 0,
                "pending": 0,
                "rejected": 0,
                "timed_out": 0,
                "cancelled": 0,
                "intentionally_cancelled": 0,
                "producer_failed": 0,
                "errors": errors,
                "exchanges": exchanges,
            }
            if required_labels:
                no_stim_out["required_exchanges"] = list(required_labels)
                no_stim_out["missing_exchanges"] = list(required_labels)
            return no_stim_out
        if required_labels:
            return {
                "reason": "missing_required_exchange",
                "expected": 0,
                "completed": 0,
                "pending": 0,
                "rejected": 0,
                "timed_out": 0,
                "cancelled": 0,
                "intentionally_cancelled": 0,
                "producer_failed": 0,
                "errors": errors,
                "exchanges": exchanges,
                "required_exchanges": list(required_labels),
                "missing_exchanges": list(required_labels),
            }
        return None
    if (
        failed
        or producer_failed > 0
        or pending > 0
        or rejected > 0
        or timed_out > 0
        or cancelled > 0
        or all_completed is False
        or (expected > 0 and (completed + intentionally_cancelled) < expected)
    ):
        reason = (
            explicit_reason
            if (explicit_reason and (producer_failed > 0 or failed))
            else "exchange_failed"
            if producer_failed > 0
            else "response_rejected"
            if rejected > 0
            else "response_timeout"
            if timed_out > 0
            else "stimulus_cancelled"
            if cancelled > 0
            else "stimulus_pending"
        )
        issue_out: Dict[str, Any] = {
            "reason": reason,
            "expected": expected,
            "completed": completed,
            "pending": pending,
            "rejected": rejected,
            "timed_out": timed_out,
            "cancelled": cancelled,
            "intentionally_cancelled": intentionally_cancelled,
            "producer_failed": producer_failed,
            "errors": errors,
            "exchanges": exchanges,
        }
        if explicit_reason:
            issue_out["failure_reason"] = explicit_reason
        return issue_out
    if required_labels:
        completed_labels = {
            str(ex.get("label") or "").strip()
            for ex in exchanges
            if isinstance(ex, dict)
            and str(ex.get("label") or "").strip()
            and str(ex.get("status") or "").strip().lower() == "completed"
        }
        missing_labels = [
            label for label in required_labels if label not in completed_labels
        ]
        if missing_labels:
            return {
                "reason": "missing_required_exchange",
                "expected": expected,
                "completed": completed,
                "pending": pending,
                "rejected": rejected,
                "timed_out": timed_out,
                "cancelled": cancelled,
                "intentionally_cancelled": intentionally_cancelled,
                "producer_failed": producer_failed,
                "errors": errors,
                "exchanges": exchanges,
                "required_exchanges": list(required_labels),
                "missing_exchanges": missing_labels,
            }
    return None


def check_stimulus_completion(
    result: FaultResult,
    *,
    result_dict: Optional[Dict[str, Any]] = None,
    boot_cycles: Optional[List[Dict[str, Any]]] = None,
    invariant_config: Optional[Dict[str, Any]] = None,
    update_sequence_phases: Optional[Sequence[Dict[str, Any]]] = None,
    **_kwargs: Any,
) -> None:
    """Verify expected host stimulus exchanges completed cleanly.

    Fails closed on clean setup phases and control boots, and emits a
    structured finding (``finding_code="stimulus_incomplete"``) on judged
    faulted recovery boots when expected exchanges do not complete.
    """
    cfg = (
        (invariant_config or {}).get("stimulus_completion")
        if isinstance(invariant_config, dict)
        else None
    )
    if not isinstance(cfg, dict):
        cfg = {}
    require_on_control = bool(cfg.get("require_on_control", True))
    require_on_clean_phases = bool(cfg.get("require_on_clean_phases", True))
    require_on_faulted = bool(cfg.get("require_on_faulted", True))
    only_on_success_boots = bool(cfg.get("only_on_success_boots", False))
    raw_ignored_outcomes = cfg.get("ignore_boot_outcomes")
    ignore_boot_outcomes = set()
    if isinstance(raw_ignored_outcomes, (list, tuple, set)):
        for entry in raw_ignored_outcomes:
            norm_outcome = str(entry or "").strip().lower()
            if norm_outcome:
                ignore_boot_outcomes.add(norm_outcome)

    row = result_dict if isinstance(result_dict, dict) else {}
    cycles = (
        list(boot_cycles)
        if isinstance(boot_cycles, list)
        else (
            list(row.get("boot_cycles"))
            if isinstance(row.get("boot_cycles"), list)
            else []
        )
    )

    # 1. Check preceding clean update_sequence phases first (fail closed).
    is_control = bool(result.is_control or row.get("is_control", False))
    sequence = row.get("update_sequence")
    phase_records = (
        sequence.get("phase_records")
        if isinstance(sequence, dict) and isinstance(sequence.get("phase_records"), list)
        else []
    )
    if require_on_clean_phases:
        clean_require_present, clean_require_exchanges = _resolve_stimulus_scope_policy(
            cfg, "clean_phases"
        )
        seen_clean_phase_names: List[str] = []
        for p_idx, prec in enumerate(phase_records):
            if not isinstance(prec, dict) or prec.get("fault_injection") is not False:
                continue
            pname = str(prec.get("phase_name") or "phase_{}".format(p_idx)).strip()
            if pname:
                seen_clean_phase_names.append(pname)
            phase_status = prec.get("stimulus_status")
            issue = _stimulus_status_is_incomplete(
                phase_status,
                require_stimulus_present=clean_require_present,
                require_exchanges=clean_require_exchanges,
            )
            if issue is not None:
                raise InvariantViolation(
                    "stimulus_completion",
                    "clean update_sequence phase '{}' failed stimulus completion ({})".format(
                        pname,
                        _format_stimulus_issue_summary(issue),
                    ),
                    result,
                    details={
                        "finding_code": "stimulus_incomplete_clean_phase",
                        "scope": "clean_phase",
                        "policy_scope": "clean_phases",
                        "phase_name": pname,
                        **issue,
                    },
                )

        expected_clean_phases: List[str] = []
        if isinstance(sequence, dict):
            raw_seq_clean = sequence.get("clean_phases")
            if isinstance(raw_seq_clean, list):
                for item in raw_seq_clean:
                    token = str(item or "").strip()
                    if token and token not in expected_clean_phases:
                        expected_clean_phases.append(token)
        if not expected_clean_phases and update_sequence_phases:
            for item in update_sequence_phases:
                if isinstance(item, dict) and not bool(item.get("fault_injection", False)):
                    token = str(item.get("name") or "").strip()
                    if token and token not in expected_clean_phases:
                        expected_clean_phases.append(token)
        if not expected_clean_phases and isinstance(sequence, dict):
            raw_seq_phases = sequence.get("phases")
            fault_phase_name = str(sequence.get("fault_phase") or "").strip()
            if isinstance(raw_seq_phases, list) and fault_phase_name:
                for item in raw_seq_phases:
                    token = str(item or "").strip()
                    if token and token != fault_phase_name and token not in expected_clean_phases:
                        expected_clean_phases.append(token)

        require_clean_records = bool(
            is_control
            or isinstance(sequence, dict)
            or clean_require_present
            or clean_require_exchanges
        )
        if require_clean_records:
            for expected_clean in expected_clean_phases:
                if expected_clean not in seen_clean_phase_names:
                    raise InvariantViolation(
                        "stimulus_completion",
                        "clean update_sequence phase '{}' is missing from update_sequence.phase_records".format(
                            expected_clean
                        ),
                        result,
                        details={
                            "finding_code": "stimulus_incomplete_clean_phase",
                            "scope": "clean_phase",
                            "policy_scope": "clean_phases",
                            "phase_name": expected_clean,
                            "reason": "missing_phase_record",
                            "expected": 0,
                            "completed": 0,
                            "pending": 0,
                            "rejected": 0,
                            "timed_out": 0,
                            "cancelled": 0,
                            "intentionally_cancelled": 0,
                            "producer_failed": 0,
                            "errors": [],
                        },
                    )
            if (
                not expected_clean_phases
                and not seen_clean_phase_names
                and isinstance(sequence, dict)
                and (clean_require_present or clean_require_exchanges)
            ):
                raise InvariantViolation(
                    "stimulus_completion",
                    "clean update_sequence phase record is missing from update_sequence.phase_records",
                    result,
                    details={
                        "finding_code": "stimulus_incomplete_clean_phase",
                        "scope": "clean_phase",
                        "policy_scope": "clean_phases",
                        "reason": "missing_phase_record",
                        "expected": 0,
                        "completed": 0,
                        "pending": 0,
                        "rejected": 0,
                        "timed_out": 0,
                        "cancelled": 0,
                        "intentionally_cancelled": 0,
                        "producer_failed": 0,
                        "errors": [],
                    },
                )

    if is_control and not require_on_control:
        return
    if not is_control and not require_on_faulted:
        return

    finding_code = (
        "stimulus_incomplete_control" if is_control else "stimulus_incomplete"
    )
    scope = "control" if is_control else "faulted"

    def _skip_faulted_outcome(outcome_str: str) -> bool:
        if is_control:
            return False
        norm = str(outcome_str or "").strip().lower()
        if norm in ignore_boot_outcomes:
            return True
        if only_on_success_boots and norm != "success":
            return True
        return False

    # 2. Check per-cycle stimulus status when boot_cycles are recorded.
    had_cycle_entries = False
    checked_any_cycle = False
    saw_cycle_status = False
    skipped_any_cycle = False
    skipped_boot_indices = set()
    checked_boot_indices = set()
    cycle_boot_entries: List[Tuple[int, bool]] = []
    for idx, cycle in enumerate(cycles):
        if not isinstance(cycle, dict):
            continue
        had_cycle_entries = True
        cyc_num = int(cycle.get("cycle", idx))
        outcome = str(cycle.get("boot_outcome") or "").strip().lower()
        cyc_status = cycle.get("stimulus_status")
        # A cycle is identified by the physical boot its stimulus status was
        # recorded for.  A logical cycle number is not a boot index: a
        # firmware reset inside an earlier cycle advances the boot index
        # without advancing the cycle.  A cycle that recorded no status (its
        # boot queued no stimulus) names no boot.
        boot_idx_for_cycle: Optional[int] = (
            int(cyc_status["boot_index"])
            if isinstance(cyc_status, dict) and cyc_status.get("boot_index") is not None
            else None
        )
        if outcome in ("skipped", "unreached") or _skip_faulted_outcome(outcome):
            # The outcome describes one boot, so it exempts that boot only.
            # Without a recorded boot index it exempts nothing.
            skipped_any_cycle = True
            if boot_idx_for_cycle is not None:
                skipped_boot_indices.add(boot_idx_for_cycle)
                cycle_boot_entries.append((boot_idx_for_cycle, False))
            if cyc_status is not None and outcome not in ("skipped", "unreached"):
                saw_cycle_status = True
            continue
        cyc_scope = _cycle_stimulus_scope_name(is_control, cyc_num)
        cyc_require_present, cyc_require_exchanges = _resolve_stimulus_scope_policy(
            cfg, cyc_scope
        )
        if cyc_status is None:
            if not cyc_require_present and not cyc_require_exchanges:
                continue
            checked_any_cycle = True
            issue = _stimulus_status_is_incomplete(
                None,
                require_stimulus_present=True,
                require_exchanges=cyc_require_exchanges,
            )
        else:
            saw_cycle_status = True
            checked_any_cycle = True
            if boot_idx_for_cycle is not None:
                checked_boot_indices.add(boot_idx_for_cycle)
                cycle_boot_entries.append((boot_idx_for_cycle, True))
            issue = _stimulus_status_is_incomplete(
                cyc_status,
                require_stimulus_present=cyc_require_present,
                require_exchanges=cyc_require_exchanges,
            )
        if issue is not None:
            raise InvariantViolation(
                "stimulus_completion",
                "{} boot cycle {} failed stimulus completion ({})".format(
                    scope,
                    cyc_num,
                    _format_stimulus_issue_summary(issue),
                ),
                result,
                details={
                    "finding_code": finding_code,
                    "scope": scope,
                    "policy_scope": cyc_scope,
                    "cycle": cyc_num,
                    "boot_outcome": outcome or str(result.boot_outcome),
                    **issue,
                },
            )

    # 3. Check top-level stimulus_status (single-cycle or aggregate summary).
    # When any boot cycle was skipped by outcome filtering, inspect only
    # non-skipped per-boot entries inside ``by_boot`` (if present) rather than
    # failing on an aggregate top-level summary containing the skipped boot.
    top_status = row.get("stimulus_status")
    by_boot = top_status.get("by_boot") if isinstance(top_status, dict) else None
    if skipped_any_cycle and (top_status is None or isinstance(by_boot, dict)):
        if isinstance(by_boot, dict):
            boot_statuses: List[Tuple[int, Any]] = []
            for raw_b_idx, boot_st in by_boot.items():
                try:
                    boot_statuses.append((int(raw_b_idx), boot_st))
                except (TypeError, ValueError):
                    # An entry that names no boot cannot be matched to a
                    # skipped or checked cycle, so it cannot be judged.
                    raise ValueError(
                        "stimulus_status.by_boot key {!r} is not a boot index".format(
                            raw_b_idx
                        )
                    )
            for b_idx_int, boot_st in sorted(boot_statuses, key=lambda pair: pair[0]):
                if b_idx_int in skipped_boot_indices or b_idx_int in checked_boot_indices:
                    continue
                boot_scope = _cycle_stimulus_scope_name(is_control, b_idx_int)
                boot_require_present, boot_require_exchanges = (
                    _resolve_stimulus_scope_policy(cfg, boot_scope)
                )
                is_preceding_checked_sub_boot = False
                for cyc_boot_idx, cyc_was_checked in cycle_boot_entries:
                    if b_idx_int < cyc_boot_idx:
                        is_preceding_checked_sub_boot = cyc_was_checked
                        break
                is_intentional_pre_reset = bool(
                    isinstance(boot_st, dict)
                    and int(boot_st.get("intentionally_cancelled", 0) or 0) > 0
                    and boot_st.get("all_completed") is True
                )
                is_pre_reset_sub_boot = (
                    is_intentional_pre_reset or is_preceding_checked_sub_boot
                )
                issue = _stimulus_status_is_incomplete(
                    boot_st,
                    require_stimulus_present=(
                        False if is_pre_reset_sub_boot else boot_require_present
                    ),
                    require_exchanges=(
                        None if is_pre_reset_sub_boot else boot_require_exchanges
                    ),
                )
                if issue is not None:
                    raise InvariantViolation(
                        "stimulus_completion",
                        "{} boot {} failed stimulus completion ({})".format(
                            scope,
                            b_idx_int,
                            _format_stimulus_issue_summary(issue),
                        ),
                        result,
                        details={
                            "finding_code": finding_code,
                            "scope": scope,
                            "policy_scope": boot_scope,
                            "boot_index": b_idx_int,
                            "boot_outcome": str(result.boot_outcome),
                            **issue,
                        },
                    )
        return

    top_outcome = str(
        result.boot_outcome or row.get("boot_outcome") or ""
    ).strip().lower()
    if not saw_cycle_status and not had_cycle_entries and _skip_faulted_outcome(top_outcome):
        return

    top_scope = _cycle_stimulus_scope_name(is_control, 0)
    top_require_present, top_require_exchanges = _resolve_stimulus_scope_policy(
        cfg, top_scope
    )
    if had_cycle_entries:
        # Per-cycle presence and required-exchange checks already ran on every
        # recorded cycle; check top-level status only for aggregate failures.
        if top_status is not None:
            issue = _stimulus_status_is_incomplete(
                top_status,
                require_stimulus_present=False,
                require_exchanges=None,
            )
            if issue is not None:
                raise InvariantViolation(
                    "stimulus_completion",
                    "{} boot failed stimulus completion ({})".format(
                        scope,
                        _format_stimulus_issue_summary(issue),
                    ),
                    result,
                    details={
                        "finding_code": finding_code,
                        "scope": scope,
                        "boot_outcome": str(result.boot_outcome),
                        **issue,
                    },
                )
        return

    if top_status is not None or top_require_present or top_require_exchanges:
        issue = _stimulus_status_is_incomplete(
            top_status,
            require_stimulus_present=top_require_present,
            require_exchanges=top_require_exchanges,
        )
        if issue is not None:
            raise InvariantViolation(
                "stimulus_completion",
                "{} boot failed stimulus completion ({})".format(
                    scope,
                    _format_stimulus_issue_summary(issue),
                ),
                result,
                details={
                    "finding_code": finding_code,
                    "scope": scope,
                    "policy_scope": top_scope,
                    "boot_outcome": str(result.boot_outcome),
                    **issue,
                },
            )


def check_zephyr_fcb_durability(result: FaultResult, **kwargs: Any) -> None:
    """Delegate to the Zephyr FCB / settings-on-FCB durability oracle."""
    from zephyr_fcb_oracle import (
        check_zephyr_fcb_durability as _check_zephyr_fcb_durability,
    )

    _check_zephyr_fcb_durability(result, **kwargs)


_INVARIANT_REGISTRY: Dict[str, InvariantFn] = {
    "at_least_one_bootable": check_at_least_one_bootable,
    "boot_matches_metadata": check_boot_matches_metadata,
    "metadata_single_fault_consistency": check_metadata_single_fault_consistency,
    "no_oob_writes": check_no_oob_writes,
    "slot_integrity": check_slot_integrity,
    "multi_boot_converges": check_multi_boot_converges,
    "successful_rollback": check_successful_rollback,
    "metadata_seq_monotonic": check_metadata_seq_monotonic,
    "slot_hash_consistent": check_slot_hash_consistent,
    "rollback_version_bounded": check_rollback_version_bounded,
    "no_unauthorized_state_promotion": check_no_unauthorized_state_promotion,
    "boot_registers_match": check_boot_registers_match,
    "boot_target_matches_metadata": check_boot_target_matches_metadata,
    "last_known_good_preserved": check_last_known_good_preserved,
    "atomic_state_groups": check_atomic_state_groups,
    "stimulus_completion": check_stimulus_completion,
    "reference_state_atomicity": check_reference_state_atomicity,
    "monotonic_state_fields": check_monotonic_state_fields,
    "state_relations": check_state_relations,
    "transaction_state_isolation": check_transaction_state_isolation,
    "success_implies_effect": check_success_implies_effect,
    "persistent_state_fail_closed": check_persistent_state_fail_closed,
    "zephyr_fcb_durability": check_zephyr_fcb_durability,
}
_PROVIDER_CACHE: Dict[str, Dict[str, InvariantFn]] = {}


def run_invariants(
    result: FaultResult,
    invariants: Optional[Sequence[InvariantFn]] = None,
    **context: Any,
) -> List[InvariantViolation]:
    """Run invariant checks against a single FaultResult.

    Args:
        result: The fault-injection result to validate.
        invariants: Which checks to run.  ``None`` means all registered
            invariants.
        **context: Extra keyword arguments forwarded to each check function
            (e.g. ``pre_state``, ``write_log``, ``partition_ranges``).

    Returns:
        A list of :class:`InvariantViolation` objects.  Empty means all
        checks passed.  Does **not** raise — violations are collected.
    """
    if invariants is None:
        invariants = _ALL_INVARIANTS

    violations: List[InvariantViolation] = []
    for check_fn in invariants:
        try:
            check_fn(result, **context)
        except InvariantViolation as v:
            violations.append(v)
            violations.extend(getattr(v, "additional_violations", ()))
        except (ValueError, TypeError) as exc:
            # A configured invariant that cannot evaluate is not evidence
            # that the invariant held.  Preserve the error as a violation so
            # the campaign cannot silently pass with a broken observation.
            check_name = getattr(check_fn, "__name__", "unknown_invariant")
            violations.append(
                InvariantViolation(
                    "invariant_evaluation_error",
                    "{} could not evaluate: {}".format(check_name, exc),
                    result,
                    details={
                        "check": check_name,
                        "error_type": type(exc).__name__,
                    },
                )
            )
    return violations


# ---------------------------------------------------------------------------
# Scenario presets
# ---------------------------------------------------------------------------

def default_invariants(scenario: str) -> List[InvariantFn]:
    """Return the default invariant list for a named scenario.

    Presets:
        ``"strict"``:  All invariants.  Intended for update protocols that
            should survive every single-fault scenario.
        ``"vulnerable"``: Only ``check_slot_integrity``.  Vulnerable OTA
            is *expected* to brick; we only verify that a boot-success
            claim is genuine.
        Anything else:    ``check_at_least_one_bootable`` +
            ``check_slot_integrity`` — a conservative baseline.
    """
    if scenario == "strict":
        return list(_ALL_INVARIANTS)
    if scenario == "vulnerable":
        return [check_slot_integrity]
    return [check_at_least_one_bootable, check_slot_integrity]


def _load_provider_module(provider_path: str) -> Dict[str, InvariantFn]:
    resolved = str(Path(provider_path).resolve())
    cached = _PROVIDER_CACHE.get(resolved)
    if cached is not None:
        return cached

    module_name = "tardigrade_invariant_provider_{}".format(
        abs(hash(resolved))
    )
    spec = importlib.util.spec_from_file_location(module_name, resolved)
    if spec is None or spec.loader is None:
        raise ValueError(
            "failed to load invariant provider module '{}'".format(provider_path)
        )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    # Ensure provider modules can resolve `from invariants import ...`
    # and `from targets.<x> import ...` (namespace packages).
    scripts_dir = str(Path(__file__).resolve().parent)
    repo_root = str(Path(__file__).resolve().parent.parent)
    scripts_added = scripts_dir not in sys.path
    root_added = repo_root not in sys.path
    if scripts_added:
        sys.path.insert(0, scripts_dir)
    if root_added:
        sys.path.insert(0, repo_root)
    try:
        spec.loader.exec_module(module)
    finally:
        if scripts_added and scripts_dir in sys.path:
            sys.path.remove(scripts_dir)
        if root_added and repo_root in sys.path:
            sys.path.remove(repo_root)

    mapping: Any = None
    if hasattr(module, "register_invariants"):
        mapping = module.register_invariants()
    elif hasattr(module, "INVARIANTS"):
        mapping = getattr(module, "INVARIANTS")
    else:
        raise ValueError(
            "invariant provider '{}' must define register_invariants() or INVARIANTS".format(
                provider_path
            )
        )

    if not isinstance(mapping, dict):
        raise ValueError(
            "invariant provider '{}' must return a name -> callable mapping".format(
                provider_path
            )
        )

    parsed: Dict[str, InvariantFn] = {}
    for raw_name, fn in mapping.items():
        name = str(raw_name).strip()
        if not name:
            raise ValueError(
                "invariant provider '{}' returned an empty invariant name".format(
                    provider_path
                )
            )
        if not callable(fn):
            raise ValueError(
                "invariant provider '{}' entry '{}' is not callable".format(
                    provider_path, name
                )
            )
        parsed[name] = fn

    _PROVIDER_CACHE[resolved] = parsed
    return parsed


def build_invariant_registry(
    provider_paths: Optional[Sequence[str]] = None,
) -> Dict[str, InvariantFn]:
    registry = dict(_INVARIANT_REGISTRY)
    for provider_path in provider_paths or []:
        provided = _load_provider_module(provider_path)
        for name, fn in provided.items():
            if name in registry:
                raise ValueError(
                    "duplicate invariant name '{}' from provider '{}'".format(
                        name, provider_path
                    )
                )
            registry[name] = fn
    return registry


def resolve_invariants(
    spec: Sequence[str],
    provider_paths: Optional[Sequence[str]] = None,
) -> List[InvariantFn]:
    """Resolve invariant names/presets into callable checks."""
    registry = build_invariant_registry(provider_paths)
    resolved: List[InvariantFn] = []
    seen: set[str] = set()
    for entry in spec:
        name = str(entry).strip()
        if not name:
            continue
        if name in ("strict", "vulnerable", "default"):
            preset = default_invariants(name)
            for fn in preset:
                fn_name = fn.__name__
                if fn_name not in seen:
                    resolved.append(fn)
                    seen.add(fn_name)
            continue
        fn = registry.get(name)
        if fn is None:
            raise ValueError("unknown invariant '{}'".format(name))
        if fn.__name__ not in seen:
            resolved.append(fn)
            seen.add(fn.__name__)
    return resolved

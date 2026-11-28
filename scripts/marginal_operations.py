#!/usr/bin/env python3
"""Deterministic delayed decay for completed marginal NVM operations.

This module has no Renode dependency.  The runtime runner uses the same byte
transition and trigger code as unit tests and report/reproducer plumbing.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Mapping, Optional, Sequence, Tuple


VALID_DIRECTIONS = frozenset(("auto", "erased", "programmed"))
VALID_TRIGGER_KINDS = frozenset(("next_reset", "boots", "retention_us"))


@dataclass(frozen=True)
class DecayTrigger:
    kind: str
    value: float

    def due(
        self,
        *,
        resets_since_operation: int = 0,
        boots_since_operation: int = 0,
        elapsed_us: float = 0.0,
    ) -> bool:
        if self.kind == "next_reset":
            return resets_since_operation >= 1
        if self.kind == "boots":
            return boots_since_operation >= int(self.value)
        if self.kind == "retention_us":
            return elapsed_us >= self.value
        raise ValueError("unknown marginal-operation decay trigger {!r}".format(self.kind))

    def to_dict(self) -> Dict[str, Any]:
        if self.kind == "next_reset":
            return {"kind": self.kind}
        value: Any = int(self.value) if float(self.value).is_integer() else self.value
        return {"kind": self.kind, "value": value}


def parse_decay_trigger(raw: Any) -> DecayTrigger:
    if raw == "next_reset":
        return DecayTrigger("next_reset", 1.0)
    if not isinstance(raw, Mapping) or len(raw) != 1:
        raise ValueError(
            "decay must be 'next_reset', {boots: N}, or {retention_us: N}"
        )
    kind, value = next(iter(raw.items()))
    if kind not in ("boots", "retention_us"):
        raise ValueError(
            "decay must be 'next_reset', {boots: N}, or {retention_us: N}"
        )
    if isinstance(value, bool):
        raise ValueError("decay {} must be a positive number".format(kind))
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("decay {} must be a positive number".format(kind)) from exc
    if not math.isfinite(number) or number <= 0:
        raise ValueError("decay {} must be a positive number".format(kind))
    if kind == "boots" and not number.is_integer():
        raise ValueError("decay boots must be a positive integer")
    return DecayTrigger(str(kind), number)


def _mix32(seed: int, operation_index: int, address: int, kind: str) -> int:
    value = int(seed) & 0xFFFFFFFF
    if value == 0:
        value = 0x6D2B79F5
    value ^= (int(operation_index) * 0x9E3779B1) & 0xFFFFFFFF
    value ^= (int(address) * 0x85EBCA6B) & 0xFFFFFFFF
    value ^= 0x45524153 if kind == "erase" else 0x50524F47
    value &= 0xFFFFFFFF
    value ^= value >> 16
    value = (value * 0x7FEB352D) & 0xFFFFFFFF
    value ^= value >> 15
    value = (value * 0x846CA68B) & 0xFFFFFFFF
    value ^= value >> 16
    return value & 0xFFFFFFFF


def _next32(value: int) -> int:
    return (int(value) * 1664525 + 1013904223) & 0xFFFFFFFF


def _fill_bytes(fill: int, length: int) -> bytes:
    if isinstance(fill, bool) or not 0 <= int(fill) <= 0xFF:
        raise ValueError("erase_fill must be a byte")
    return bytes(bytearray([int(fill)] * int(length)))


def _programmed_target(previous: bytes, completed: bytes, operation_kind: str) -> bytes:
    if operation_kind != "erase":
        raise ValueError(
            "decay direction 'programmed' is only modelled for erase operations"
        )
    if len(previous) != len(completed):
        raise ValueError("pre-operation and completed byte spans differ in length")
    return previous


def decay_target(
    *,
    previous: bytes,
    completed: bytes,
    operation_kind: str,
    erase_fill: int,
    direction: str = "auto",
) -> Tuple[str, bytes]:
    operation_kind = str(operation_kind).strip().lower()
    if operation_kind not in ("program", "erase"):
        raise ValueError("operation_kind must be 'program' or 'erase'")
    direction = str(direction or "auto").strip().lower()
    if direction not in VALID_DIRECTIONS:
        raise ValueError("decay direction must be auto, erased, or programmed")
    if len(previous) != len(completed):
        raise ValueError("pre-operation and completed byte spans differ in length")
    resolved = (
        ("erased" if operation_kind == "program" else "programmed")
        if direction == "auto"
        else direction
    )
    if resolved == "erased":
        return resolved, _fill_bytes(erase_fill, len(completed))
    return resolved, _programmed_target(previous, completed, operation_kind)


def decay_bytes(
    *,
    previous: bytes,
    completed: bytes,
    operation_kind: str,
    erase_fill: int,
    bit_fraction: float,
    seed: int,
    operation_index: int,
    address: int,
    direction: str = "auto",
) -> Tuple[bytes, Dict[str, Any]]:
    """Move a deterministic fraction of eligible bits toward a physical state."""
    if isinstance(bit_fraction, bool):
        raise ValueError("bit_fraction must be greater than 0 and at most 1")
    fraction = float(bit_fraction)
    if not math.isfinite(fraction) or not 0 < fraction <= 1:
        raise ValueError("bit_fraction must be greater than 0 and at most 1")
    before = bytes(completed)
    resolved_direction, target = decay_target(
        previous=bytes(previous),
        completed=before,
        operation_kind=operation_kind,
        erase_fill=erase_fill,
        direction=direction,
    )
    candidates = [
        bit
        for bit in range(len(before) * 8)
        if ((before[bit // 8] ^ target[bit // 8]) & (1 << (bit % 8))) != 0
    ]
    selected_count = min(
        len(candidates),
        max(1, int(math.ceil(len(candidates) * fraction))) if candidates else 0,
    )
    state = _mix32(seed, operation_index, address, str(operation_kind))
    selected = []
    for index in range(selected_count):
        state = _next32(state)
        swap_at = index + state % (len(candidates) - index)
        candidates[index], candidates[swap_at] = candidates[swap_at], candidates[index]
        selected.append(candidates[index])
    result = bytearray(before)
    for bit in selected:
        byte_index = bit // 8
        mask = 1 << (bit % 8)
        result[byte_index] = (
            (result[byte_index] & ~mask) | (target[byte_index] & mask)
        )
    changed_by_word: Dict[int, int] = {}
    for bit in selected:
        word = (int(address) + bit // 8) // 8 * 8
        changed_by_word[word] = changed_by_word.get(word, 0) + 1
    evidence = {
        "operation_kind": str(operation_kind),
        "operation_index": int(operation_index),
        "address": int(address),
        "width": len(before),
        "direction": resolved_direction,
        "bit_fraction": fraction,
        "eligible_bits": len(candidates),
        "decayed_bits": len(selected),
        "bit_positions": sorted(selected),
        "before": before.hex(),
        "after": bytes(result).hex(),
        "target": target.hex(),
        "ecc_words": [
            {
                "address": word,
                "changed_bits": count,
                "classification": "correctable" if count == 1 else "uncorrectable",
            }
            for word, count in sorted(changed_by_word.items())
        ],
    }
    return bytes(result), evidence


def trigger_due(trigger: Mapping[str, Any], **observations: Any) -> bool:
    kind = str(trigger.get("kind") or "")
    value = trigger.get("value", 1)
    return DecayTrigger(kind, float(value)).due(**observations)

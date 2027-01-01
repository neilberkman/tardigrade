"""Fault point generation and combinatorial plan building.

Given calibration results and a profile, produce the full list of fault
points + type codes to sweep.  Extracted from audit_bootloader.main().
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from fault_inject import apply_clustered_distribution
from fault_types import FAULT_TYPE_NAME_TO_CODE, operation_kind_for_fault_type
from profile_loader import MAX_PROFILE_FAULT_POINTS, ProfileConfig, ProfileError
from renode_runner import quick_subset
from stage_measurements import (
    completed_stage_measurement, reusable_stage_measurement, stage_measurement_context,
)
from trace_utils import (
    _trace_absolute_address,
    flash_base_for_profile,
    load_clean_erase_trace,
    load_clean_write_trace,
)
from security_state_layout import select_security_state_erase_cutpoints
from thumb_instructions import (
    build_instruction_skip_patch_plan,
    enumerate_instruction_skip_addresses,
    make_elf_halfword_reader,
)

INSTRUCTION_SKIP_QUICK_POINTS_PER_RANGE = 5


class _BoundedFaultPointList(list):
    """List that enforces the profile-wide total fault-plan ceiling."""

    def __init__(self, values=(), *, limit: Optional[int] = None):
        self.limit = int(
            MAX_PROFILE_FAULT_POINTS if limit is None else limit
        )
        super().__init__()
        self.extend(values)

    def _reserve_one(self) -> None:
        if len(self) >= self.limit:
            raise ProfileError(
                "fault plan exceeds safety limit {} total points".format(
                    self.limit
                )
            )

    def append(self, value) -> None:
        self._reserve_one()
        super().append(value)

    def extend(self, values) -> None:
        for value in values:
            self.append(value)

    def __iadd__(self, values):
        self.extend(values)
        return self


@dataclasses.dataclass
class FaultPlan:
    """The output of fault point generation."""

    fault_points: List[int]
    fault_types_list: Optional[List[str]]
    heuristic_summary: Optional[Dict[str, Any]]
    swap_progress_summary: Optional[Dict[str, Any]] = None
    security_state_erase_summary: Optional[Dict[str, Any]] = None
    clustered_bit_count: int = 0
    first_cut_states_summary: Optional[Dict[str, Any]] = None
    zero_point_fault_kinds: Tuple[str, ...] = ()
    torn_word_modes: Optional[List[Optional[str]]] = None
    trace_replay_cross_check_plan: Optional[Dict[str, Any]] = None
    pre_sample_strategy: Optional[str] = None
    pre_sample_write_points: Optional[Tuple[int, ...]] = None
    pre_sample_erase_points: Optional[Tuple[int, ...]] = None
    cut_rotation_summary: Optional[Dict[str, Any]] = None
    secondary_stage_bounds: List[Dict[str, Any]] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class CalibrationInputs:
    """Calibration data needed by the fault planner."""

    max_writes: int
    total_erases: int = 0
    total_i2c_transactions: int = 0
    total_otp_blows: int = 0
    setup_writes: int = 0
    trace_file: Optional[str] = None
    erase_trace_file: Optional[str] = None
    program_trace_file: Optional[str] = None
    tracking_base_file: Optional[str] = None
    backend_name: Optional[str] = None
    writeback_capacity: Optional[int] = None


def _build_swap_progress_erase_map(
    profile: ProfileConfig,
    erase_entries: List[Dict[str, Any]],
) -> List[Tuple[int, int]]:
    erase_map: List[Tuple[int, int]] = []
    seen: set[Tuple[int, int]] = set()
    page_size = max(1, int(getattr(profile.memory, "page_size", 4096) or 4096))
    flash_base = flash_base_for_profile(profile)
    from erase_geometry import erase_geometry_at
    regions, _ = profile._slot_erase_geometry()

    for entry in erase_entries:
        start = int(entry.get("flash_offset", 0))
        size = int(entry.get("erase_size", 0) or 0)
        if size <= 0:
            size = erase_geometry_at(flash_base + start, regions, page_size)[0]
        end = start + size
        key = (start, end)
        if end > start and key not in seen:
            seen.add(key)
            erase_map.append(key)

    if erase_map:
        erase_map.sort()
        return erase_map

    for slot in profile.memory.slots.values():
        start = int(slot.base) - flash_base
        end = start + int(slot.size)
        cursor = start
        while cursor < end:
            unit, origin = erase_geometry_at(flash_base + cursor, regions, page_size)
            sector = (cursor, min(end, origin - flash_base + unit))
            if sector not in seen:
                seen.add(sector)
                erase_map.append(sector)
            cursor = sector[1]
    erase_map.sort()
    return erase_map


def find_swap_progress_boundaries(
    write_entries: List[Dict[str, int]],
    erase_map: List[Tuple[int, int]],
    slot_ranges: List[Tuple[int, int]],
) -> List[int]:
    """Return zero-based power-loss points at slot erase-sector transitions."""

    def _infer_boundaries_from_write_pattern() -> List[int]:
        if not write_entries:
            return []
        granularity = 4
        deltas: List[int] = []
        for prev, curr in zip(write_entries, write_entries[1:]):
            prev_off = int(prev.get("flash_offset", 0))
            curr_off = int(curr.get("flash_offset", 0))
            for slot_start, slot_end in slot_ranges:
                if (
                    slot_start <= prev_off < slot_end
                    and slot_start <= curr_off < slot_end
                    and curr_off > prev_off
                ):
                    delta = curr_off - prev_off
                    if delta > granularity:
                        deltas.append(delta)
                    break
        if not deltas:
            return []
        jump_threshold = max(granularity * 8, min(deltas))
        boundaries: List[int] = []
        prev_entry = None
        prev_slot = None
        for entry in write_entries:
            flash_offset = int(entry.get("flash_offset", 0))
            write_index = int(entry.get("write_index", 0))
            slot_key = None
            for slot_start, slot_end in slot_ranges:
                if slot_start <= flash_offset < slot_end:
                    slot_key = slot_start
                    break
            if slot_key is None:
                continue
            if prev_entry is not None and prev_slot == slot_key:
                prev_off = int(prev_entry.get("flash_offset", 0))
                delta = flash_offset - prev_off
                if delta < 0 or delta >= jump_threshold:
                    boundary = write_index - 1
                    if boundary >= 0 and (not boundaries or boundaries[-1] != boundary):
                        boundaries.append(boundary)
            prev_entry = entry
            prev_slot = slot_key
        return boundaries

    if not erase_map:
        return _infer_boundaries_from_write_pattern()

    def sector_of(flash_offset: int) -> Optional[int]:
        for start, end in erase_map:
            if start <= flash_offset < end:
                return start
        return None

    boundaries: List[int] = []
    current_sectors: Dict[int, int] = {}

    for entry in write_entries:
        write_index = int(entry.get("write_index", 0))
        flash_offset = int(entry.get("flash_offset", 0))
        for slot_start, slot_end in slot_ranges:
            if slot_start <= flash_offset < slot_end:
                sector_start = sector_of(flash_offset)
                if sector_start is None:
                    break
                prev = current_sectors.get(slot_start)
                if prev is not None and sector_start != prev:
                    boundary = write_index - 1
                    if boundary >= 0 and (not boundaries or boundaries[-1] != boundary):
                        boundaries.append(boundary)
                current_sectors[slot_start] = sector_start
                break

    if boundaries:
        return boundaries
    return _infer_boundaries_from_write_pattern()


def find_swap_progress_boundaries_from_erases(
    erase_entries: List[Dict[str, Any]],
    slot_ranges: List[Tuple[int, int]],
) -> List[int]:
    """Return zero-based power-loss points inferred from erase transitions."""
    boundaries: List[int] = []
    current_sectors: Dict[int, int] = {}

    for entry in erase_entries:
        writes_at = entry.get("writes_at_this_point")
        if writes_at is None:
            continue
        flash_offset = int(entry.get("flash_offset", 0))
        for slot_start, slot_end in slot_ranges:
            if slot_start <= flash_offset < slot_end:
                prev = current_sectors.get(slot_start)
                if prev is not None and prev != flash_offset:
                    boundary = int(writes_at)
                    if boundary >= 0 and (not boundaries or boundaries[-1] != boundary):
                        boundaries.append(boundary)
                current_sectors[slot_start] = flash_offset
                break
    return boundaries


def summarize_swap_progress_inference(
    profile: ProfileConfig,
    write_entries: List[Dict[str, Any]],
    erase_entries: List[Dict[str, Any]],
    erase_map: List[Tuple[int, int]],
    slot_ranges: List[Tuple[int, int]],
    boundary_points: List[int],
    *,
    source: str,
) -> Dict[str, Any]:
    """Describe geometry inferred for swap-progress planning."""
    if not write_entries and not erase_entries:
        return {
            "status": "unavailable",
            "reason": "no calibration trace available",
        }

    page_size = max(1, int(getattr(profile.memory, "page_size", 4096) or 4096))
    flash_base = flash_base_for_profile(profile)
    slot_summaries: List[Dict[str, Any]] = []
    sector_sizes_seen: List[int] = []

    def sector_for(flash_offset: int) -> Optional[Tuple[int, int]]:
        for start, end in erase_map:
            if start <= flash_offset < end:
                return (start, end)
        return None

    for slot_start, slot_end in slot_ranges:
        write_offsets_in_slot = [
            int(entry.get("flash_offset", 0))
            for entry in write_entries
            if slot_start <= int(entry.get("flash_offset", 0)) < slot_end
        ]
        erase_offsets_in_slot = [
            int(entry.get("flash_offset", 0))
            for entry in erase_entries
            if slot_start <= int(entry.get("flash_offset", 0)) < slot_end
        ]
        if not write_offsets_in_slot and not erase_offsets_in_slot:
            continue

        sector_starts: List[int] = []
        inferred_sizes: List[int] = []
        if source == "erase_trace":
            for offset in erase_offsets_in_slot or write_offsets_in_slot:
                sector = sector_for(offset)
                if sector is None:
                    continue
                start, end = sector
                if not sector_starts or sector_starts[-1] != start:
                    sector_starts.append(start)
                    inferred_sizes.append(end - start)
        else:
            from erase_geometry import erase_geometry_at
            regions, _ = profile._slot_erase_geometry()
            units = {erase_geometry_at(flash_base + offset, regions, page_size)[1] - flash_base:
                     erase_geometry_at(flash_base + offset, regions, page_size)[0]
                     for offset in write_offsets_in_slot}
            sector_starts = sorted(units)
            inferred_sizes = [units[start] for start in sector_starts]

        if not sector_starts:
            continue

        sector_sizes_seen.extend(inferred_sizes)
        slot_summaries.append(
            {
                "slot_offset": "0x{:X}".format(slot_start),
                "slot_size": "0x{:X}".format(slot_end - slot_start),
                "touched_sectors": len(sector_starts),
                "first_sector": "0x{:X}".format(sector_starts[0]),
                "last_sector": "0x{:X}".format(sector_starts[-1]),
                "inferred_sector_sizes": [
                    "0x{:X}".format(size) for size in sorted(set(inferred_sizes))
                ],
            }
        )

    if not slot_summaries:
        return {
            "status": "unavailable",
            "reason": "write trace did not touch configured slots",
        }

    return {
        "status": "inferred",
        "source": source,
        "boundary_count": len(boundary_points),
        "boundary_points": list(boundary_points[:32]),
        "inferred_sector_sizes": [
            "0x{:X}".format(size) for size in sorted(set(sector_sizes_seen))
        ],
        "slots": slot_summaries,
    }


def _derive_read_fault_points(
    profile: ProfileConfig,
    *,
    fault_step: int = 1,
    fault_start: Optional[int] = None,
    fault_end: Optional[int] = None,
) -> List[int]:
    """Derive read-fault indices directly from configured target regions.

    Read-bit-flip points index aligned words in the configured read regions;
    they do not require calibration's write-count trace.
    """
    read_cfg = getattr(profile.fault_sweep, "read_fault_config", None)
    if read_cfg is None or not read_cfg.target_regions:
        return []

    granularity = max(1, int(getattr(profile.memory, "write_granularity", 1) or 1))
    total_region_bytes = sum(
        max(0, int(end) - int(start))
        for start, end in read_cfg.target_regions
    )
    if total_region_bytes <= 0:
        return []

    point_count = max(1, (total_region_bytes + granularity - 1) // granularity)
    step = max(1, fault_step)
    start = max(0, fault_start or 0)
    end = point_count if fault_end is None else min(point_count, int(fault_end))
    if start >= end:
        return []

    selected_count = (end - start + step - 1) // step
    if fault_end is None and (point_count - 1 - start) % step != 0:
        selected_count += 1
    if selected_count > MAX_PROFILE_FAULT_POINTS:
        raise ProfileError(
            "read fault plan exceeds safety limit {} total points".format(
                MAX_PROFILE_FAULT_POINTS
            )
        )

    points = list(range(start, end, step))
    if (point_count - 1) not in points and fault_end is None:
        points.append(point_count - 1)
    return points


def _slice_explicit_points(
    points: List[int],
    *,
    fault_step: int = 1,
    fault_start: Optional[int] = None,
    fault_end: Optional[int] = None,
) -> List[int]:
    """Filter an explicit point list by value range and stride."""
    start = 0 if fault_start is None else int(fault_start)
    end = None if fault_end is None else int(fault_end)
    filtered = [
        point for point in points
        if point >= start and (end is None or point < end)
    ]
    step = max(1, int(fault_step))
    if step > 1:
        filtered = filtered[::step]
    return filtered


def _sample_evenly_spaced_points(points: List[int], *, sample_count: int) -> List[int]:
    """Return up to ``sample_count`` representatives across an ordered point list."""
    if sample_count <= 0:
        return []
    if len(points) <= sample_count:
        return list(points)
    if sample_count <= 1:
        return [points[0]]
    last_index = len(points) - 1
    indices: List[int] = []
    for sample_index in range(sample_count):
        idx = (sample_index * last_index) // (sample_count - 1)
        if not indices or indices[-1] != idx:
            indices.append(idx)
    return [points[idx] for idx in indices]


def sample_operation_cuts(
    entries: List[Tuple[int, str]],
    *,
    max_cuts: Optional[int],
    pinned_cuts: Optional[set[Tuple[str, int]]] = None,
) -> List[Tuple[int, str]]:
    """Evenly bound operation cuts while retaining edges and configured pins."""
    if max_cuts is None:
        return list(entries)
    kind_cache: Dict[Any, Optional[str]] = {}
    by_kind: Dict[str, List[int]] = {}
    candidate_set: set[int] = set()
    normalized_pins = (
        {
            (str(kind).strip().lower(), int(point))
            for kind, point in pinned_cuts
        }
        if pinned_cuts
        else None
    )
    required: set[int] = set()
    for index, (point, fault_type) in enumerate(entries):
        kind = kind_cache.get(fault_type)
        if fault_type not in kind_cache:
            kind = operation_kind_for_fault_type(fault_type)
            kind_cache[fault_type] = kind
        if kind == "program" or kind == "erase":
            candidate_set.add(index)
            kind_indices = by_kind.get(kind)
            if kind_indices is None:
                by_kind[kind] = [index]
            else:
                kind_indices.append(index)
            if normalized_pins is not None and (kind, int(point)) in normalized_pins:
                required.add(index)
    if len(candidate_set) <= max_cuts:
        return list(entries)

    for indices in by_kind.values():
        required.add(indices[0])
        required.add(indices[-1])
    if max_cuts < len(required):
        raise ProfileError(
            "--max-cuts {} cannot include all operation edges and pinned "
            "torn-word overrides across {} operation kinds; use at least {}".format(
                max_cuts, len(by_kind), len(required)
            )
        )

    allocation = {
        kind: sum(1 for index in indices if index in required)
        for kind, indices in by_kind.items()
    }
    slots = max_cuts - sum(allocation.values())
    while slots > 0:
        eligible = [
            kind for kind, indices in by_kind.items()
            if allocation[kind] < len(indices)
        ]
        if not eligible:
            break
        kind = max(
            eligible,
            key=lambda value: (
                len(by_kind[value]) / float(allocation[value] + 1),
                len(by_kind[value]),
                value,
            ),
        )
        allocation[kind] += 1
        slots -= 1
    selected: set[int] = set(required)
    for kind, indices in by_kind.items():
        target = allocation[kind]
        chosen = {index for index in indices if index in selected}
        edge_indices = {indices[0], indices[-1]}
        if chosen.issubset(edge_indices):
            selected.update(
                _sample_evenly_spaced_points(indices, sample_count=target)
            )
            continue
        position = {index: ordinal for ordinal, index in enumerate(indices)}
        while len(chosen) < target:
            remaining = [index for index in indices if index not in chosen]
            next_index = max(
                remaining,
                key=lambda index: (
                    min(
                        abs(position[index] - position[kept])
                        for kept in chosen
                    ) if chosen else len(indices),
                    -position[index],
                ),
            )
            chosen.add(next_index)
        selected.update(chosen)
    return [
        entry
        for index, entry in enumerate(entries)
        if index not in candidate_set or index in selected
    ]


def _weighted_mode_targets(
    count: int, choices: List[Tuple[str, int]], *, start: int = 0
) -> Dict[str, int]:
    """Allocate a bounded point count across weighted modes without starvation."""
    if count <= 0 or not choices:
        return {mode: 0 for mode, _weight in choices}
    ordered = choices[start:] + choices[:start]
    targets = {mode: 0 for mode, _weight in choices}
    remaining = int(count)
    if count >= len(ordered):
        for mode, _weight in ordered:
            targets[mode] += 1
            remaining -= 1
    total_weight = sum(weight for _mode, weight in ordered)
    if remaining <= 0:
        return targets
    exact = [remaining * weight / float(total_weight) for _mode, weight in ordered]
    floors = [int(value) for value in exact]
    for (mode, _weight), floor in zip(ordered, floors):
        targets[mode] += floor
    leftover = remaining - sum(floors)
    ranked = sorted(
        range(len(ordered)),
        key=lambda index: (exact[index] - floors[index], -index),
        reverse=True,
    )
    for index in ranked[:leftover]:
        targets[ordered[index][0]] += 1
    return targets


def _interleaved_mode_schedule(
    count: int,
    ordered: List[Tuple[str, int]],
    quotas: Dict[str, int],
) -> List[str]:
    """Return a deterministic smooth weighted prefix bounded by each quota."""
    if count <= 0:
        return []
    modes = [mode for mode, _weight in ordered]
    rem = [max(0, int(quotas.get(mode, 0))) for mode in modes]
    quo = [int(quotas.get(mode, 0)) for mode in modes]
    total = sum(rem)
    if total < count:
        raise ProfileError("torn-word mode allocation has too few remaining slots")
    n_modes = len(modes)
    scores = [0] * n_modes
    schedule: List[str] = []
    append = schedule.append
    if n_modes == 1:
        if rem[0] < count:
            raise ProfileError("torn-word mode allocation exhausted early")
        return [modes[0]] * count
    if n_modes == 2:
        m0, m1 = modes[0], modes[1]
        r0, r1 = rem[0], rem[1]
        q0, q1 = quo[0], quo[1]
        s0 = 0
        s1 = 0
        for _ in range(count):
            if r0 > 0 and r1 > 0:
                s0 += q0
                s1 += q1
                if s0 >= s1:
                    append(m0)
                    s0 -= total
                    r0 -= 1
                else:
                    append(m1)
                    s1 -= total
                    r1 -= 1
            elif r0 > 0:
                append(m0)
                s0 += q0 - total
                r0 -= 1
            elif r1 > 0:
                append(m1)
                s1 += q1 - total
                r1 -= 1
            else:
                raise ProfileError("torn-word mode allocation exhausted early")
        return schedule
    mode_range = range(n_modes)
    for _position in range(count):
        best_idx = -1
        best_score = 0
        for idx in mode_range:
            if rem[idx] > 0:
                sc = scores[idx] + quo[idx]
                scores[idx] = sc
                if best_idx < 0 or sc > best_score:
                    best_idx = idx
                    best_score = sc
        if best_idx < 0:
            raise ProfileError("torn-word mode allocation exhausted early")
        append(modes[best_idx])
        scores[best_idx] = best_score - total
        rem[best_idx] -= 1
    return schedule


def assign_operation_cut_modes(
    entries: List[Tuple[int, str]],
    *,
    choices: List[Tuple[str, int]],
    seed: int = 0,
    overrides: Optional[Dict[Tuple[str, int], str]] = None,
) -> List[Optional[str]]:
    """Assign balanced, interleaved torn-word modes to a concrete cut plan.

    Assignments are made independently for program and erase points.  The
    operation kind is therefore part of the identity even when both kinds use
    the same numeric cut index.  Duplicate plan entries of the same kind and
    index deliberately receive the same mode.
    """
    if not choices:
        return [None] * len(entries)
    normalized_choices = [(str(mode), int(weight)) for mode, weight in choices]
    if any(weight <= 0 for _mode, weight in normalized_choices):
        raise ProfileError("torn-word mode weights must be positive")
    if len({mode for mode, _weight in normalized_choices}) != len(normalized_choices):
        raise ProfileError("torn-word modes must be unique")
    valid_modes = {mode for mode, _weight in normalized_choices}
    point_overrides = dict(overrides or {})
    unknown_override_modes = sorted(set(point_overrides.values()) - valid_modes)
    if unknown_override_modes:
        raise ProfileError(
            "torn-word cut override mode(s) are not in the configured mode list: {}".format(
                ", ".join(unknown_override_modes)
            )
        )

    kind_cache: Dict[Any, Optional[str]] = {}
    seen_by_kind: Dict[str, set[int]] = {}
    for point, fault_type in entries:
        kind = kind_cache.get(fault_type)
        if fault_type not in kind_cache:
            kind = operation_kind_for_fault_type(fault_type)
            kind_cache[fault_type] = kind
        if kind == "program" or kind == "erase":
            seen = seen_by_kind.get(kind)
            if seen is None:
                seen_by_kind[kind] = {int(point)}
            else:
                seen.add(int(point))

    assignments_by_kind: Dict[str, Dict[int, str]] = {}
    mask64 = 0xFFFFFFFFFFFFFFFF
    for kind, seen_points in seen_by_kind.items():
        points = sorted(seen_points)
        mixed = ((int(seed) & mask64) + 0x9E3779B97F4A7C15) & mask64
        mixed = ((mixed ^ (mixed >> 30)) * 0xBF58476D1CE4E5B9) & mask64
        start = int(
            (mixed + (1 if kind == "erase" else 0))
            % len(normalized_choices)
        )
        ordered = normalized_choices[start:] + normalized_choices[:start]
        targets = _weighted_mode_targets(len(points), normalized_choices, start=start)

        kind_assignments: Dict[int, str] = {}
        if point_overrides:
            for point in points:
                mode = point_overrides.get((kind, point))
                if mode is not None:
                    kind_assignments[point] = mode
                    targets[mode] = max(0, targets.get(mode, 0) - 1)
            remaining_points = [
                point for point in points if point not in kind_assignments
            ]
        else:
            remaining_points = points
        schedule = _interleaved_mode_schedule(
            len(remaining_points), ordered, targets
        )
        if kind_assignments:
            kind_assignments.update(zip(remaining_points, schedule))
        else:
            kind_assignments = dict(zip(remaining_points, schedule))
        assignments_by_kind[kind] = kind_assignments

    prog_assign = assignments_by_kind.get("program")
    erase_assign = assignments_by_kind.get("erase")
    result: List[Optional[str]] = []
    append = result.append
    for point, fault_type in entries:
        kind = kind_cache.get(fault_type)
        if kind == "program" and prog_assign is not None:
            append(prog_assign.get(int(point)))
        elif kind == "erase" and erase_assign is not None:
            append(erase_assign.get(int(point)))
        else:
            append(None)
    return result


# The fault mechanism a rotation divides for each operation kind. A cell is a
# power-loss cut of one program or erase; other mechanisms on the same
# operation do not apply a torn-word outcome and have no cell.
CUT_ROTATION_FAULT_TYPES = {"program": "w", "erase": "e"}
_CUT_ROTATION_KIND_BY_CODE = {
    "w": "program",
    "power_loss": "program",
    "e": "erase",
    "interrupted_erase": "erase",
}


def cut_rotation_kind(fault_type: Any) -> Optional[str]:
    """The operation kind of a fault type a rotation divides, else None."""
    return _CUT_ROTATION_KIND_BY_CODE.get(str(fault_type or "").strip().lower())


def cut_rotation_plan_digest(
    count: int,
    modes: Sequence[str],
    cuts_by_kind: Mapping[str, Sequence[int]],
    *,
    scalar_mode: Optional[str] = None,
    campaign_sha256: Optional[str] = None,
    operations_by_kind: Optional[Mapping[str, Optional[str]]] = None,
) -> str:
    """Identify a rotation by the campaign it divides, never by its index.

    The digest covers the run count, the listed modes (or the single mode in
    force), the campaign's firmware and inputs, the mechanism of each kind,
    every planned cut, and the digest of every operation calibration traced,
    programs and erases alike whichever kind the plan cuts: an erase between
    two programs changes what a program cut leaves.
    """
    operations_by_kind = operations_by_kind or {}
    material = {
        "format": 2,
        "count": int(count),
        "modes": [str(mode) for mode in modes],
        "scalar_mode": None if modes or scalar_mode is None else str(scalar_mode),
        "campaign_sha256": None if campaign_sha256 is None else str(campaign_sha256),
        "fault_types": {
            str(kind): CUT_ROTATION_FAULT_TYPES[str(kind)] for kind in sorted(cuts_by_kind)
        },
        "kinds": {
            str(kind): [int(point) for point in cuts_by_kind[kind]]
            for kind in sorted(cuts_by_kind)
        },
        "operations_sha256": {
            str(kind): (
                None
                if operations_by_kind.get(kind) is None
                else str(operations_by_kind[kind])
            )
            for kind in sorted(CUT_ROTATION_FAULT_TYPES)
        },
    }
    return hashlib.sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def cut_rotation_campaign_sha256(
    profile: ProfileConfig, repo_root: Optional[Path]
) -> str:
    """Digest of everything the runs of one rotation must share.

    The material is the whole effective profile, as it stands after
    command-line overrides, and the contents of every file it names: the
    firmware and images, setup scripts, hooks, probes, the platform and reset
    images. The rotation index and the profile's own location are left out.
    """
    from calibration_cache import _normalize_cache_value

    config = _normalize_cache_value(profile)
    for local in ("profile_path", "resolved_base_profiles"):
        config.pop(local, None)
    fault_sweep = config.get("fault_sweep")
    if isinstance(fault_sweep, dict) and isinstance(fault_sweep.get("cut_rotation"), dict):
        fault_sweep["cut_rotation"] = {"count": fault_sweep["cut_rotation"].get("count")}
    memory = getattr(profile, "memory", None)
    # Settings the profile objects keep outside their public fields.
    config["memory_word_wear"] = _normalize_cache_value(getattr(memory, "word_wear", None))
    config["volatile_fill_files"] = [
        getattr(region, "fill_file", None)
        for region in getattr(memory, "volatile_regions", None) or ()
    ]
    # A region that states its reset contents is judged differently from one
    # that omits them, also when both reset to zero.
    config["volatile_reset_contents_stated"] = [
        bool(getattr(region, "has_reset_contents", False))
        for region in getattr(memory, "volatile_regions", None) or ()
    ]

    names: List[str] = []
    pending: List[Any] = [config]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
        elif isinstance(node, str) and node and len(node) < 4096 and "\n" not in node:
            names.append(node)
    files: Dict[str, str] = {}
    for name in sorted(set(names)):
        resolved = Path(
            profile.resolve_path(repo_root, name) if repo_root is not None else name
        )
        try:
            is_file = resolved.is_file()
        except OSError:
            is_file = False
        if not is_file:
            continue
        file_digest = hashlib.sha256()
        with open(resolved, "rb") as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                file_digest.update(chunk)
        files[name] = file_digest.hexdigest()
    if str(profile.bootloader_elf or "") not in files:
        raise ProfileError(
            "cut rotation cannot identify the campaign: bootloader ELF {} is not "
            "a file".format(profile.bootloader_elf)
        )
    material = {"config": config, "files": files}
    return hashlib.sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def rotate_operation_cuts(
    entries: List[Tuple[int, str]],
    *,
    count: int,
    index: int,
    modes: Sequence[str] = (),
    scalar_mode: Optional[str] = None,
    campaign_sha256: Optional[str] = None,
    operations: Optional[Mapping[str, Optional[str]]] = None,
) -> Tuple[List[Tuple[int, str]], List[Optional[str]], Dict[str, Any]]:
    """Select run ``index`` of a ``count``-run rotation over operation cuts.

    A cell is one power-loss program cut or interrupted erase taken under one
    torn-word mode. With ``position`` the rank of the cut among its kind's
    planned cut indices and ``mode_position`` the rank of the mode in
    ``modes`` (one implicit mode when the profile lists none), the cell
    belongs to run ``(position + mode_position) % count``. Each run therefore
    takes a cut under at most one mode, no two runs share a cell, and the
    ``count`` runs together take every cut under every mode.

    A plan that holds any other fault mechanism, a compound cut or no cut at
    all is refused: its rows could not be credited to cells.

    Returns the kept entries, the mode of each kept entry (``None`` without a
    mode list), and the summary recorded in the report.
    """
    count = int(count)
    index = int(index)
    mode_list = [str(mode) for mode in modes]
    mode_count = max(1, len(mode_list))
    if count < 1 or not 0 <= index < count:
        raise ProfileError(
            "cut rotation index must be in [0, count), got index {} of {}".format(
                index, count
            )
        )
    if count < mode_count:
        raise ProfileError(
            "cut rotation count ({}) must be at least the number of torn-word "
            "modes ({}), so one run takes a cut under at most one mode".format(
                count, mode_count
            )
        )
    kinds = [cut_rotation_kind(fault_type) for _point, fault_type in entries]
    unsupported = sorted(
        {str(fault_type) for (_point, fault_type), kind in zip(entries, kinds) if kind is None}
    )
    if unsupported:
        raise ProfileError(
            "cut rotation divides power_loss program cuts and interrupted_erase "
            "cuts only; the plan also holds fault type(s) {}".format(
                ", ".join(unsupported[:8])
            )
        )
    points_by_kind: Dict[str, set] = {}
    for (point, _fault_type), kind in zip(entries, kinds):
        points_by_kind.setdefault(str(kind), set()).add(int(point))
    if not points_by_kind:
        raise ProfileError(
            "cut rotation has no power_loss program cut or interrupted_erase cut to divide"
        )
    cuts_by_kind = {kind: sorted(points) for kind, points in points_by_kind.items()}
    operations_by_kind = {
        kind: (operations or {}).get(kind) for kind in sorted(CUT_ROTATION_FAULT_TYPES)
    }
    positions = {
        kind: {point: rank for rank, point in enumerate(points)}
        for kind, points in cuts_by_kind.items()
    }
    kept: List[Tuple[int, str]] = []
    kept_modes: List[Optional[str]] = []
    selected: Dict[str, set] = {kind: set() for kind in cuts_by_kind}
    for entry, kind in zip(entries, kinds):
        point = int(entry[0])
        mode_position = (index - positions[kind][point]) % count
        if mode_position >= mode_count:
            continue
        kept.append(entry)
        kept_modes.append(mode_list[mode_position] if mode_list else None)
        selected[kind].add(point)
    effective_scalar = None if mode_list or scalar_mode is None else str(scalar_mode)
    summary = {
        "count": count,
        "index": index,
        "modes": mode_list,
        "scalar_mode": effective_scalar,
        "campaign_sha256": campaign_sha256,
        "plan_sha256": cut_rotation_plan_digest(
            count,
            mode_list,
            cuts_by_kind,
            scalar_mode=effective_scalar,
            campaign_sha256=campaign_sha256,
            operations_by_kind=operations_by_kind,
        ),
        "operations_sha256": dict(operations_by_kind),
        "kinds": {
            kind: {
                "fault_type": CUT_ROTATION_FAULT_TYPES[kind],
                "cuts": list(cuts_by_kind[kind]),
                "selected": sorted(selected[kind]),
            }
            for kind in sorted(cuts_by_kind)
        },
    }
    return kept, kept_modes, summary


def _cut_rotation_operation_digests(
    calibration: "CalibrationInputs",
) -> Tuple[Dict[str, Optional[str]], Dict[str, int], List[Optional[int]]]:
    """Digest and number of the calibrated programs and of the erases.

    Programs are taken from the write trace (index, offset, value, width) and
    from the exact program trace (address, width and the bytes before and
    after); erases from the erase trace (offset, size and their position
    among the writes). A kind none of whose traces calibration saved has no
    digest, unless calibration counted no operation of that kind at all. The
    third value is the position of each traced erase among the writes, None
    where the trace does not give one.
    """
    from trace_utils import (
        load_clean_erase_trace,
        load_clean_write_trace,
        load_exact_program_trace,
    )

    def saved(path: Any) -> Optional[str]:
        return str(path) if path and os.path.isfile(str(path)) else None

    def digest(material: Any) -> str:
        return hashlib.sha256(
            json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    digests: Dict[str, Optional[str]] = {"program": None, "erase": None}
    counts: Dict[str, int] = {"program": 0, "erase": 0}
    write_trace = saved(getattr(calibration, "trace_file", None))
    program_trace = saved(getattr(calibration, "program_trace_file", None))
    if write_trace or program_trace:
        writes = load_clean_write_trace(write_trace) if write_trace else None
        programs = load_exact_program_trace(program_trace) if program_trace else None
        digests["program"] = digest({"writes": writes, "programs": programs})
        counts["program"] = max(sum(row.get("kind") != "store" for row in (writes or ())), len(programs or ()))
    elif int(getattr(calibration, "max_writes", 0) or 0) == 0:
        digests["program"] = digest({"writes": [], "programs": None})
    erase_positions: List[Optional[int]] = []
    erase_trace = saved(getattr(calibration, "erase_trace_file", None))
    if erase_trace:
        erases = load_clean_erase_trace(erase_trace)
        digests["erase"] = digest(erases)
        counts["erase"] = len(erases)
        erase_positions = [entry.get("writes_at_this_point") for entry in erases]
    elif int(getattr(calibration, "total_erases", 0) or 0) == 0:
        digests["erase"] = digest([])
    return digests, counts, erase_positions


def _configured_scalar_torn_word(profile: ProfileConfig) -> Optional[str]:
    """The single torn-word mode in force when the profile lists none."""
    fault_sweep = profile.fault_sweep
    if getattr(fault_sweep, "torn_word_explicit", False):
        value = getattr(fault_sweep, "torn_word", None)
    else:
        value = getattr(fault_sweep, "mram_torn_word", None)
    text = str(value or "").strip().lower()
    return text or None


def _configured_torn_word_plan(
    profile: ProfileConfig,
) -> Tuple[List[Tuple[str, int]], Dict[Tuple[str, int], str], int]:
    """Return the active multi-mode choices, point overrides, and seed."""
    fault_sweep = profile.fault_sweep
    if getattr(fault_sweep, "torn_word_explicit", False):
        return (
            list(getattr(fault_sweep, "torn_word_choices", ()) or ()),
            dict(getattr(fault_sweep, "torn_word_overrides", {}) or {}),
            int(getattr(fault_sweep, "torn_word_seed", 0) or 0),
        )
    return (
        list(getattr(fault_sweep, "mram_torn_word_choices", ()) or ()),
        dict(getattr(fault_sweep, "mram_torn_word_overrides", {}) or {}),
        int(getattr(fault_sweep, "mram_torn_word_seed", 0) or 0),
    )


def _sample_edge_points(points: List[int], *, sample_count: int) -> List[int]:
    """Return first/last-biased samples from an ordered point list."""
    if len(points) <= sample_count:
        return list(points)
    if sample_count <= 1:
        return [points[-1]]
    if sample_count == 2:
        return [points[0], points[-1]]
    middle = _sample_evenly_spaced_points(points[1:-1], sample_count=sample_count - 2)
    return [points[0], *middle, points[-1]]


def _looks_like_thumb_branch_check(halfword: int) -> bool:
    """Return True for common 16-bit branch/check opcodes worth prioritizing."""
    opcode = int(halfword) & 0xFFFF
    if (opcode & 0xF500) == 0xB100:  # CBZ / CBNZ
        return True
    if (opcode & 0xF000) == 0xD000 and ((opcode >> 8) & 0xF) < 0xE:  # B<cond>
        return True
    if (opcode & 0xF800) == 0xE000:  # B (T2, 16-bit unconditional)
        return True
    return False


def _looks_like_thumb_compare_check(halfword: int) -> bool:
    """Return True for common 16-bit compare/test opcodes."""
    opcode = int(halfword) & 0xFFFF
    if (opcode & 0xF800) == 0x2800:  # CMP (immediate)
        return True
    if (opcode & 0xFFC0) == 0x4280:  # CMP (register)
        return True
    if (opcode & 0xFF00) == 0x4500:  # CMP (high register)
        return True
    if (opcode & 0xFFC0) == 0x4200:  # TST (register)
        return True
    return False


def _sample_instruction_skip_range_points(
    range_points: List[int],
    *,
    read_halfword,
    sample_count: int,
) -> List[int]:
    """Bias quick instruction-skip sampling toward control-flow checks."""
    if len(range_points) <= sample_count:
        return list(range_points)

    branch_points: List[int] = []
    compare_points: List[int] = []
    for point in range_points:
        if read_halfword is None:
            break
        try:
            halfword = int(read_halfword(point)) & 0xFFFF
        except Exception:
            continue
        if _looks_like_thumb_branch_check(halfword):
            branch_points.append(point)
        elif _looks_like_thumb_compare_check(halfword):
            compare_points.append(point)

    selected: List[int] = []
    seen: set[int] = set()

    def _add_priority_points(points: List[int], count: int) -> None:
        if count <= 0 or not points:
            return
        for point in _sample_edge_points(
            points,
            sample_count=min(count, len(points)),
        ):
            if point not in seen:
                selected.append(point)
                seen.add(point)

    def _add_fallback_points(points: List[int], count: int) -> None:
        if count <= 0 or not points:
            return
        for point in _sample_evenly_spaced_points(
            points,
            sample_count=min(count, len(points)),
        ):
            if point not in seen:
                selected.append(point)
                seen.add(point)

    remaining = sample_count
    _add_priority_points(branch_points, min(2, remaining))
    remaining = sample_count - len(selected)
    _add_priority_points(compare_points, min(2, remaining))
    remaining = sample_count - len(selected)
    _add_fallback_points(range_points, remaining)
    return [point for point in range_points if point in seen]


def _quick_subset_instruction_skip_ranges(
    points_by_range: List[List[int]],
    *,
    read_halfword=None,
    sample_count: int = INSTRUCTION_SKIP_QUICK_POINTS_PER_RANGE,
) -> List[int]:
    """Sample instruction-skip targets per configured range instead of globally."""
    sampled: List[int] = []
    seen: set[int] = set()
    for range_points in points_by_range:
        for point in _sample_instruction_skip_range_points(
            range_points,
            read_halfword=read_halfword,
            sample_count=sample_count,
        ):
            if point not in seen:
                sampled.append(point)
                seen.add(point)
    return sampled


def build_fault_plan(
    profile: ProfileConfig,
    calibration: CalibrationInputs,
    quick: bool = False,
    fault_step: int = 1,
    fault_start: Optional[int] = None,
    fault_end: Optional[int] = None,
    max_cuts: Optional[int] = None,
    repo_root: Optional[Path] = None,
    *,
    point_ids_only: bool = False,
    reuse_plan: Optional[FaultPlan] = None,
    measure_stage: Optional[Callable[[str], Mapping[str, int]]] = None,
) -> FaultPlan:
    """Build the full combinatorial fault plan from profile + calibration.

    Returns a FaultPlan with fault_points, fault_types_list, and
    optional heuristic_summary.
    """
    secondary_stage_bounds: List[Dict[str, Any]] = []
    stage_measurements: Dict[str, Any] = {}

    def stage_limit(request: str, code: str, cap: Optional[int]) -> int:
        if measure_stage is None or code == "t":
            return cap if cap is not None else MAX_PROFILE_FAULT_POINTS
        # The callback fixes the effective mode, baseline and torn-word draws
        # for this plan; only its completed, uncapped probe counts are cached.
        context = stage_measurement_context(
            request, profile.fault_sweep.evaluation_mode, request.split(":", 1)[0],
            id(profile), id(measure_stage),
        )
        if not reusable_stage_measurement(stage_measurements.get(request), context):
            counts = measure_stage(request)
            if request == "h" and counts.get("unsupported_fast_path_required"):
                return cap if cap is not None else MAX_PROFILE_FAULT_POINTS
            stage_measurements[request] = completed_stage_measurement(context, counts)
        kind = operation_kind_for_fault_type(code) or "program"
        measured = int(stage_measurements[request]["counts"][kind])
        if measured < 0:
            raise ProfileError("negative secondary-stage {} count".format(kind))
        planned = measured if cap is None else min(measured, cap)
        bound = {
            "stage": request, "operation": kind, "measured": measured,
            "cap": cap, "planned_range": planned,
        }
        if bound not in secondary_stage_bounds:
            secondary_stage_bounds.append(bound)
        return planned

    def require_stage_index(request: str, code: str, index: int) -> None:
        if measure_stage is None or code == "t":
            return
        limit = stage_limit(request, code, None)
        if index >= limit:
            raise ProfileError(
                "{}: {} index {} is outside measured count {}".format(
                    request, operation_kind_for_fault_type(code), index, limit
                )
            )

    max_writes = int(calibration.max_writes)
    total_erases = int(calibration.total_erases)
    total_i2c_transactions = int(calibration.total_i2c_transactions)
    total_otp_blows = int(calibration.total_otp_blows)
    setup_writes = int(calibration.setup_writes)
    for field_name, value in (
        ("max_writes", max_writes),
        ("total_erases", total_erases),
        ("total_i2c_transactions", total_i2c_transactions),
        ("total_otp_blows", total_otp_blows),
        ("setup_writes", setup_writes),
    ):
        if value < 0 or value > MAX_PROFILE_FAULT_POINTS:
            raise ProfileError(
                "calibration.{} must be between 0 and {}".format(
                    field_name,
                    MAX_PROFILE_FAULT_POINTS,
                )
            )
    configured_otp_bound = getattr(profile.fault_sweep, "max_otp_blows", None)
    if configured_otp_bound is not None:
        configured_otp_bound = int(configured_otp_bound)
        total_otp_blows = (
            min(total_otp_blows, configured_otp_bound)
            if total_otp_blows > 0
            else configured_otp_bound
        )
    trace_file = calibration.trace_file
    erase_trace_file = calibration.erase_trace_file
    program_trace_file = getattr(calibration, "program_trace_file", None)
    tracking_base_file = getattr(calibration, "tracking_base_file", None)

    dropped_main_types = {
        str(item.get("fault_type", "")).strip().lower()
        for item in (getattr(profile, "dropped_fault_types", None) or ())
        if isinstance(item, dict) and item.get("field") == "fault_sweep.fault_types"
    }
    fault_types = [
        ft
        for ft in (getattr(profile.fault_sweep, "fault_types", []) or [])
        if str(ft).strip().lower() not in dropped_main_types
    ]
    include_power_loss = "power_loss" in fault_types
    include_swap_progress = "swap_progress" in fault_types
    include_security_state_erase = "security_state_erase" in fault_types
    include_erase_fault_points = bool(
        getattr(profile.fault_sweep, "include_erase_fault_points", False)
    )
    if (
        "interrupted_erase" in dropped_main_types
        and not bool(getattr(profile.fault_sweep, "include_erase_fault_points_explicit", False))
    ):
        include_erase_fault_points = False
    include_erases = (
        "interrupted_erase" in fault_types
        or "multi_sector_atomicity" in fault_types
        or include_erase_fault_points
    )
    include_multi_sector_atomicity = "multi_sector_atomicity" in fault_types
    include_bit_corruption = "bit_corruption" in fault_types
    include_silent_write_failure = "silent_write_failure" in fault_types
    include_driver_error = "driver_error" in fault_types
    include_rc_injection = "rc_injection" in fault_types
    include_write_disturb = "write_disturb" in fault_types
    include_wear_leveling = "wear_leveling_corruption" in fault_types
    include_write_rejection = "write_rejection" in fault_types
    include_reset_at_time = "reset_at_time" in fault_types
    include_read_bit_flip = "read_bit_flip" in fault_types
    include_command_drop = "command_drop" in fault_types
    include_instruction_skip = "instruction_skip" in fault_types
    include_i2c_faults = any(ft.startswith("i2c_") for ft in fault_types)
    i2c_fault_types = [ft for ft in fault_types if ft.startswith("i2c_")]
    include_otp_faults = any(ft.startswith("otp_") for ft in fault_types)
    otp_fault_types = [ft for ft in fault_types if ft.startswith("otp_")]
    include_nvs_corruption = "nvs_corruption" in fault_types
    include_timed_bit_corruption = "timed_bit_corruption" in fault_types
    include_metadata_fault = getattr(profile.fault_sweep, "metadata_fault", None) is not None and profile.fault_sweep.metadata_fault.enabled
    mode_choices, mode_overrides, mode_seed = _configured_torn_word_plan(profile)
    pinned_operation_cuts = set(mode_overrides)
    planned_distinct_modes: Optional[Dict[Tuple[str, int], str]] = None
    quick_states_attempted = False
    quick_states = None
    quick_changing_cuts = set()
    quick_state_options = None

    def quick_subset_with_pins(points: List[int], operation_kind: str) -> List[int]:
        """Apply quick sampling without discarding in-range torn-mode pins."""
        nonlocal quick_states_attempted, quick_states, quick_changing_cuts
        nonlocal quick_state_options, first_cut_states_summary
        candidates = list(points)
        if (
            points and not quick_states_attempted and not unmodelled_cut_state
            and (not profile.fault_sweep.phase2_fault.enabled or (
                not profile.fault_sweep.phase2_fault.state_search.enabled
                and not profile.fault_sweep.phase2_fault.pairs
                and not profile.fault_sweep.phase2_fault.chains
            ))
            and not profile.has_update_sequence
            and not profile.memory.retained_regions
            and profile.memory.vbat_present is None
            and not profile.memory.flash_wear
            and not profile.fault_sweep.marginal_operations.enabled
            and not getattr(profile.fault_sweep, "points", None)
            and set(fault_types) <= {"power_loss", "interrupted_erase", "swap_progress"}
            and (trace_file or program_trace_file or erase_trace_file)
        ):
            from first_cut_states import analyze_profile_first_cut_states

            quick_states_attempted = True
            # Legacy traces without widths cannot identify a persistent state.
            writes = load_clean_write_trace(trace_file) if trace_file else []
            has_widths = bool(writes) and all(row.get("width") for row in writes)
            del writes
            if program_trace_file or has_widths or max_writes == 0:
                capacity = calibration.writeback_capacity
                if profile.fault_sweep.durability_model == "writeback" and capacity is None:
                    raise ProfileError("--quick with durability_model: writeback requires the calibrated writeback capacity")
                allowed_writes = set(_slice_explicit_points(list(range(max_writes)),
                    fault_step=fault_step, fault_start=fault_start, fault_end=fault_end))
                allowed_erases = set(_slice_explicit_points(list(range(total_erases)),
                    fault_step=fault_step, fault_start=fault_start, fault_end=fault_end))
                quick_state_options = dict(
                    profile=profile, trace_file=trace_file, erase_trace_file=erase_trace_file,
                    program_trace_file=program_trace_file, tracking_base_file=tracking_base_file,
                    total_writes=max_writes, total_erases=total_erases,
                    include_writes=bool(include_power_loss or include_swap_progress),
                    include_erases=include_erases,
                    backend_name=calibration.backend_name or profile.flash_backend,
                    allowed_write_indices=allowed_writes, allowed_erase_indices=allowed_erases,
                    torn_word_modes=planned_modes_for_candidates(allowed_writes, allowed_erases,
                        include_candidate_writes=True, include_candidate_erases=include_erases),
                    torn_word_overrides=mode_overrides, repo_root=repo_root,
                    writeback_capacity=capacity,
                    include_transitions=True,
                )
                quick_states = analyze_profile_first_cut_states(**quick_state_options)
                quick_changing_cuts = set(quick_states.pop("_state_changing_cuts"))
                first_cut_states_summary = quick_states
        if quick_states is not None:
            prefix = "e" if operation_kind == "erase" else "w"
            if any("{}:{}".format(prefix, point) not in quick_states["cut_to_state"]
                   for point in points):
                from first_cut_states import analyze_profile_first_cut_states

                # Semantic selectors can reach beyond the capped write domain.
                key = "allowed_erase_indices" if prefix == "e" else "allowed_write_indices"
                quick_state_options[key] = quick_state_options[key] | set(points)
                quick_state_options["torn_word_modes"] = planned_modes_for_candidates(
                    quick_state_options["allowed_write_indices"],
                    quick_state_options["allowed_erase_indices"],
                    include_candidate_writes=True, include_candidate_erases=include_erases,
                )
                quick_states = analyze_profile_first_cut_states(**quick_state_options)
                quick_changing_cuts = set(quick_states.pop("_state_changing_cuts"))
                first_cut_states_summary = quick_states
            seen = set()
            candidates = []
            eligible_states = {
                quick_states["cut_to_state"]["{}:{}".format(kind, point)]
                for kind, point in quick_changing_cuts if kind == prefix
            }
            for point in points:
                identity = quick_states["cut_to_state"]["{}:{}".format(prefix, point)]
                if identity not in seen and identity in eligible_states:
                    candidates.append(point)
                    seen.add(identity)
            if not candidates:
                candidates = list(points[:1])
        selected = set(quick_subset(candidates))
        point_set = set(points)
        selected.update(
            int(point)
            for kind, point in pinned_operation_cuts
            if str(kind) == operation_kind and int(point) in point_set
        )
        return [point for point in points if point in selected]

    def planned_modes_for_candidates(
        candidate_writes: Optional[set[int]],
        candidate_erases: Optional[set[int]],
        *,
        include_candidate_writes: bool,
        include_candidate_erases: bool,
    ) -> Optional[Dict[Tuple[str, int], str]]:
        if not mode_choices:
            return None
        entries: List[Tuple[int, str]] = []
        if include_candidate_writes:
            writes = (
                sorted(candidate_writes)
                if candidate_writes is not None
                else list(range(max(0, max_writes)))
            )
            entries.extend((point, "w") for point in writes)
        if include_candidate_erases:
            erases = (
                sorted(candidate_erases)
                if candidate_erases is not None
                else list(range(max(0, total_erases)))
            )
            entries.extend((point, "e") for point in erases)
        assigned = assign_operation_cut_modes(
            entries,
            choices=mode_choices,
            seed=mode_seed,
            overrides=mode_overrides,
        )
        return {
            (str(operation_kind_for_fault_type(fault_type)), int(point)): str(mode)
            for (point, fault_type), mode in zip(entries, assigned)
            if mode is not None
        }

    # -------------------------------------------------------------------
    # Heuristic vs distinct_states vs exhaustive point selection
    # -------------------------------------------------------------------
    heuristic_summary: Optional[Dict[str, Any]] = None
    first_cut_states_summary: Optional[Dict[str, Any]] = None
    distinct_selected_erase_fps: Optional[List[int]] = None
    distinct_selected_state_ids: set = set()
    quick_use_heuristic = bool(
        getattr(profile.fault_sweep, "quick_use_heuristic", False)
    )
    trace_available = bool(trace_file and os.path.exists(trace_file))
    sweep_strategy = getattr(profile.fault_sweep, "sweep_strategy", "heuristic")
    heuristic_requested = sweep_strategy == "heuristic"
    distinct_states_requested = sweep_strategy == "distinct_states"
    # Options that change the state a cut leaves in ways the computed
    # first-cut state does not model.
    unmodelled_cut_state = [
        option
        for option, enabled in (
            (
                "fault_sweep.mram_torn_word_adjacent",
                getattr(profile.fault_sweep, "mram_torn_word_adjacent", False),
            ),
            ("memory.word_wear", getattr(profile.memory, "word_wear", None)),
        )
        if enabled
    ]
    if distinct_states_requested and unmodelled_cut_state:
        raise ProfileError(
            "sweep_strategy: distinct_states is not supported with {}: cuts are "
            "selected by a computed state that leaves its effect out, so a cut "
            "it changes could be dropped as a duplicate".format(
                " and ".join(unmodelled_cut_state)
            )
        )
    heuristic_explicitly_requested = bool(
        getattr(profile.fault_sweep, "sweep_strategy_explicit", False)
    )
    bounded_cli_selection = (
        quick
        or fault_start is not None
        or fault_end is not None
        or fault_step != 1
        or max_cuts is not None
    )
    if (
        heuristic_requested
        and heuristic_explicitly_requested
        and max_writes > 0
        and not trace_available
        and not bounded_cli_selection
    ):
        backend_name = (
            calibration.backend_name
            or getattr(profile, "flash_backend", None)
            or "unknown"
        )
        raise ProfileError(
            "heuristic sweep requested, but backend {!r} did not supply an "
            "address-bearing calibration write trace; use --fault-step N for "
            "a bounded exhaustive sweep".format(backend_name)
        )

    use_heuristic = (
        trace_available
        and (not quick or quick_use_heuristic)
        and fault_start is None
        and fault_end is None
        and fault_step == 1
        and heuristic_requested
    )
    effective_quick_use_heuristic = bool(quick_use_heuristic and use_heuristic)

    if distinct_states_requested:
        can_reuse_distinct = (
            point_ids_only
            and reuse_plan is not None
            and reuse_plan.pre_sample_strategy == "distinct_states"
            and reuse_plan.pre_sample_write_points is not None
            and fault_start is None
            and fault_end is None
            and fault_step == 1
        )
        if can_reuse_distinct:
            fault_points = list(reuse_plan.pre_sample_write_points or ())
            distinct_selected_erase_fps = (
                list(reuse_plan.pre_sample_erase_points)
                if reuse_plan.pre_sample_erase_points is not None
                else []
            )
            allowed_writes = None
            allowed_erases = None
        else:
            from first_cut_states import analyze_profile_first_cut_states
            from profile_loader import _validate_distinct_states_strategy

            _validate_distinct_states_strategy(
                profile.fault_sweep,
                profile.platform,
                calibration.backend_name or profile.flash_backend,
                profile.extra_peripherals,
                nvm_controller=profile.nvm_controller,
                otp_peripheral=profile.otp_peripheral,
                profile_path=profile.profile_path,
            )
            is_mram_for_erases = bool(
                profile.flash_backend and "mram" in profile.flash_backend.lower()
            )
            allow_erase_candidates = include_erase_fault_points or not is_mram_for_erases
            p2_cfg = profile.fault_sweep.phase2_fault
            p2_ss_enabled = bool(p2_cfg.enabled and p2_cfg.state_search.enabled)
            if p2_cfg.enabled and (p2_cfg.pairs or p2_cfg.chains or p2_ss_enabled):
                if p2_cfg.chains:
                    cand_writes = any(
                        chain[0][1] == "power_loss" for chain in p2_cfg.chains if chain
                    )
                    cand_erases = any(
                        chain[0][1] == "interrupted_erase"
                        for chain in p2_cfg.chains
                        if chain
                    )
                else:
                    cand_writes = "power_loss" in p2_cfg.first_fault_types
                    cand_erases = (
                        "interrupted_erase" in p2_cfg.first_fault_types
                        and include_erase_fault_points
                    )
            else:
                cand_writes = bool(include_power_loss or include_swap_progress)
                cand_erases = bool(
                    include_erases and total_erases > 0 and allow_erase_candidates
                )

            allowed_writes = None
            allowed_erases = None
            if fault_start is not None or fault_end is not None or fault_step != 1:
                allowed_writes = set(
                    _slice_explicit_points(
                        list(range(max(0, max_writes))),
                        fault_step=fault_step,
                        fault_start=fault_start,
                        fault_end=fault_end,
                    )
                )
                allowed_erases = set(
                    _slice_explicit_points(
                        list(range(max(0, total_erases))),
                        fault_step=fault_step,
                        fault_start=fault_start,
                        fault_end=fault_end,
                    )
                )
            elif p2_ss_enabled and p2_cfg.state_search.first_cut_mode == "ranges":
                range_indices = {
                    idx
                    for r_start, r_end in p2_cfg.state_search.first_cut_ranges
                    for idx in range(int(r_start), int(r_end) + 1)
                }
                allowed_writes = set(range_indices)
                allowed_erases = set(range_indices)
            elif p2_cfg.enabled and p2_cfg.chains:
                allowed_writes = {
                    int(chain[0][0])
                    for chain in p2_cfg.chains
                    if chain and chain[0][1] == "power_loss"
                }
                allowed_erases = {
                    int(chain[0][0])
                    for chain in p2_cfg.chains
                    if chain and chain[0][1] == "interrupted_erase"
                }
            elif p2_cfg.enabled and p2_cfg.pairs:
                configured_first_cuts = {
                    int(first_cut) for first_cut, _second_cut in p2_cfg.pairs
                }
                allowed_writes = (
                    configured_first_cuts
                    if "power_loss" in p2_cfg.first_fault_types
                    else set()
                )
                allowed_erases = (
                    configured_first_cuts
                    if "interrupted_erase" in p2_cfg.first_fault_types
                    else set()
                )

            planned_distinct_modes = planned_modes_for_candidates(
                allowed_writes,
                allowed_erases,
                include_candidate_writes=cand_writes,
                include_candidate_erases=cand_erases,
            )
            first_cut_states_summary = analyze_profile_first_cut_states(
                profile,
                trace_file=trace_file,
                erase_trace_file=erase_trace_file,
                program_trace_file=program_trace_file,
                tracking_base_file=tracking_base_file,
                total_writes=max_writes,
                total_erases=total_erases,
                include_writes=cand_writes,
                include_erases=cand_erases,
                backend_name=calibration.backend_name or profile.flash_backend,
                allowed_write_indices=allowed_writes,
                allowed_erase_indices=allowed_erases,
                torn_word_modes=planned_distinct_modes,
                torn_word_overrides=mode_overrides,
                repo_root=repo_root,
            )
            fault_points = [
                int(rep["operation_index"])
                for rep in first_cut_states_summary["selected_representatives"]
                if rep["operation"] == "write"
            ]
            distinct_selected_erase_fps = [
                int(rep["operation_index"])
                for rep in first_cut_states_summary["selected_representatives"]
                if rep["operation"] == "erase"
            ]
            distinct_selected_state_ids = {
                str(rep["state_identity"])
                for rep in first_cut_states_summary["selected_representatives"]
            }
            if not point_ids_only:
                print(
                    "Distinct states: {} planned from {} distinct states across {} candidate first cuts ({} duplicate cuts, {} capped).".format(
                        first_cut_states_summary["selected_states"],
                        first_cut_states_summary["distinct_states"],
                        first_cut_states_summary["candidate_cuts"],
                        first_cut_states_summary["duplicate_cuts"],
                        first_cut_states_summary["capped_states"],
                    ),
                    file=sys.stderr,
                )
    elif use_heuristic:
        can_reuse_heuristic = (
            point_ids_only
            and reuse_plan is not None
            and reuse_plan.pre_sample_strategy == "heuristic"
            and reuse_plan.pre_sample_write_points is not None
        )
        if can_reuse_heuristic:
            fault_points = list(reuse_plan.pre_sample_write_points or ())
        else:
            from write_trace_heuristic import (
                classify_trace,
                load_trace,
                summarize_classification,
            )

            trace = load_trace(trace_file)
            flash_base = flash_base_for_profile(profile)
            trace_address_map = getattr(profile.memory, "trace_address_map", None) or []
            if trace_address_map:
                trace = [
                    (
                        write_index,
                        _trace_absolute_address(
                            flash_offset, flash_base, trace_address_map
                        ),
                    )
                    for write_index, flash_offset in trace
                ]
            slot_ranges_for_heuristic: Dict[str, Tuple[int, int]] = {}
            for sname, sinfo in profile.memory.slots.items():
                slot_ranges_for_heuristic[sname] = (sinfo.base, sinfo.base + sinfo.size)
            bl_region_for_heuristic = None
            if profile.bootloader_region is not None:
                bl = profile.bootloader_region
                bl_region_for_heuristic = (bl.base, bl.base + bl.size)

            heuristic_kwargs: Dict[str, Any] = {}
            if profile.fault_sweep.heuristic_config is not None:
                hc = profile.fault_sweep.heuristic_config
                heuristic_kwargs["tier2_step"] = hc.tier2_step
                heuristic_kwargs["tier3_step"] = hc.tier3_step
                heuristic_kwargs["discontinuity_window"] = hc.discontinuity_window
                heuristic_kwargs["preserve_critical_tiers"] = hc.preserve_critical_tiers
                if hc.critical_regions:
                    heuristic_kwargs["critical_regions"] = hc.critical_regions
                if hc.target_points is not None:
                    heuristic_kwargs["target_points"] = hc.target_points
                if hc.shard_count > 1:
                    heuristic_kwargs["shard_count"] = hc.shard_count
                    heuristic_kwargs["shard_index"] = hc.shard_index
                if hc.random_tail_budget > 0:
                    heuristic_kwargs["random_tail_budget"] = hc.random_tail_budget
            if "target_points" not in heuristic_kwargs:
                max_heuristic_points = getattr(profile.fault_sweep, "max_heuristic_points", 2000)
                if max_heuristic_points is not None:
                    heuristic_kwargs["target_points"] = int(max_heuristic_points)
            classification = classify_trace(
                trace=trace,
                slot_ranges=slot_ranges_for_heuristic,
                flash_base=flash_base,
                page_size=getattr(profile.memory, "page_size", 4096),
                erase_regions=profile._slot_erase_geometry()[0],
                bootloader_region=bl_region_for_heuristic,
                return_details=True,
                **heuristic_kwargs,
            )
            fault_points = classification["fault_points"]
            heuristic_summary = summarize_classification(
                trace=trace,
                fault_points=fault_points,
                slot_ranges=slot_ranges_for_heuristic,
                flash_base=flash_base,
                bootloader_region=bl_region_for_heuristic,
                critical_regions=heuristic_kwargs.get("critical_regions"),
                tier_details=classification,
                page_size=profile.memory.page_size,
                erase_regions=profile._slot_erase_geometry()[0],
            )
            if not point_ids_only:
                shard_note = ""
                if heuristic_summary.get("shared_core_count") is not None:
                    h_cfg = heuristic_summary.get("heuristic_config") or {}
                    shard_note = (
                        " Shared core across all {} shards: {} points; "
                        "shard-exclusive tier-3: {}."
                    ).format(
                        int(h_cfg.get("shard_count", 1) or 1),
                        heuristic_summary["shared_core_count"],
                        heuristic_summary.get("shard_exclusive_count", 0),
                    )
                print(
                    "Heuristic: {} fault points from {} writes (reduction {:.1f}x). "
                    "Trailer writes: {}.{}".format(
                        heuristic_summary["selected_fault_points"],
                        heuristic_summary["total_writes"],
                        1.0 / max(heuristic_summary["reduction_ratio"], 0.001),
                        heuristic_summary["trailer_writes"],
                        shard_note,
                    ),
                    file=sys.stderr,
                )
    else:
        if (
            not point_ids_only
            and heuristic_requested
            and not trace_available
            and max_writes > 0
            and fault_start is None
            and fault_end is None
            and fault_step == 1
            and (not quick or quick_use_heuristic)
        ):
            backend_name = (
                calibration.backend_name
                or getattr(profile, "flash_backend", None)
                or "unknown"
            )
            if quick and quick_use_heuristic:
                print(
                    "Note: quick_use_heuristic is enabled, but backend {!r} did not "
                    "supply an address-bearing calibration write trace; applying "
                    "--quick three-point reduction.".format(backend_name),
                    file=sys.stderr,
                )
            else:
                print(
                    "Note: default heuristic sweep could not run because backend {!r} "
                    "did not supply an address-bearing calibration write trace; "
                    "falling back to every-write sweep ({} writes).".format(
                        backend_name, max_writes
                    ),
                    file=sys.stderr,
                )
        if max_writes > 0:
            step = max(1, fault_step)
            fp_start = fault_start if fault_start is not None else 0
            # CLI slicing selects from the calibrated write domain; it must
            # never expand that bounded domain and allocate unplanned points.
            fp_end = (
                min(fault_end, max_writes)
                if fault_end is not None
                else max_writes
            )
            fault_points = list(range(fp_start, fp_end, step))
            if (
                max_writes - 1 not in fault_points
                and fault_end is None
                and fp_start < max_writes
            ):
                fault_points.append(max_writes - 1)
        elif include_read_bit_flip:
            fault_points = _derive_read_fault_points(
                profile,
                fault_step=fault_step,
                fault_start=fault_start,
                fault_end=fault_end,
            )
        else:
            fault_points = []

    pre_sample_strategy: Optional[str] = None
    pre_sample_write_points: Optional[Tuple[int, ...]] = None
    pre_sample_erase_points: Optional[Tuple[int, ...]] = None
    if fault_start is None and fault_end is None and fault_step == 1:
        if distinct_states_requested:
            pre_sample_strategy = "distinct_states"
            pre_sample_write_points = tuple(int(p) for p in fault_points)
            pre_sample_erase_points = (
                tuple(int(p) for p in distinct_selected_erase_fps)
                if distinct_selected_erase_fps is not None
                else None
            )
        elif use_heuristic:
            pre_sample_strategy = "heuristic"
            pre_sample_write_points = tuple(int(p) for p in fault_points)

    if quick and not effective_quick_use_heuristic:
        fault_points = quick_subset_with_pins(fault_points, "program")
    if max_cuts is not None and len(fault_points) > max_cuts:
        fault_points = [
            point
            for point, _fault_type in sample_operation_cuts(
                [(point, "w") for point in fault_points],
                max_cuts=max_cuts,
                pinned_cuts=pinned_operation_cuts,
            )
        ]
    if len(fault_points) > MAX_PROFILE_FAULT_POINTS:
        raise ProfileError(
            "fault plan exceeds safety limit {} base points".format(
                MAX_PROFILE_FAULT_POINTS
            )
        )

    # -------------------------------------------------------------------
    # Build combined fault point list
    # -------------------------------------------------------------------
    explicit_points = list(getattr(profile.fault_sweep, "points", []) or [])
    fault_types_list: Optional[List[str]] = None
    has_mixed_types = (
        bool(explicit_points)
        or (include_erases and total_erases > 0)
        or include_bit_corruption
        or include_silent_write_failure
        or include_driver_error
        or include_rc_injection
        or include_write_disturb
        or include_wear_leveling
        or include_write_rejection
        or include_reset_at_time
        or include_read_bit_flip
        or include_command_drop
        or include_swap_progress
        or include_security_state_erase
        or include_instruction_skip
        or include_i2c_faults
        or include_otp_faults
        or include_nvs_corruption
        or include_timed_bit_corruption
        or profile.fault_sweep.phase2_fault.enabled
        or profile.fault_sweep.multi_fault.enabled
        or include_metadata_fault
        or profile.fault_sweep.hook_fault.enabled
        or profile.fault_sweep.confirm_cycle.enabled
    )
    clustered_bit_count = 0
    swap_progress_summary: Optional[Dict[str, Any]] = None
    security_state_erase_summary: Optional[Dict[str, Any]] = None
    is_mram_backend = bool(
        profile.flash_backend and "mram" in profile.flash_backend.lower()
    )
    allow_erase_points = include_erase_fault_points or not is_mram_backend
    p2_config = profile.fault_sweep.phase2_fault
    if has_mixed_types:
        write_fps: List[Tuple[int, str]] = []
        p2_first_codes = [
            FAULT_TYPE_NAME_TO_CODE[ft] for ft in p2_config.first_fault_types
        ]
        state_search_enabled = bool(
            p2_config.enabled and p2_config.state_search.enabled
        )
        if explicit_points:
            explicit_combined = [
                (int(pt_idx), FAULT_TYPE_NAME_TO_CODE[pt_type])
                for pt_idx, pt_type in explicit_points
            ]
            explicit_combined = sample_operation_cuts(
                explicit_combined,
                max_cuts=max_cuts,
                pinned_cuts=pinned_operation_cuts,
            )
            write_fps = [(fp, ft) for fp, ft in explicit_combined if ft == "w"]
            combined = _BoundedFaultPointList(explicit_combined)
        else:
            if include_power_loss and not (
                p2_config.enabled
                and (p2_config.pairs or p2_config.chains or state_search_enabled)
            ):
                write_fps = [(fp, 'w') for fp in fault_points] if max_writes > 0 else []
            combined = _BoundedFaultPointList(write_fps)
        swap_progress_count = 0

        # Security-state erase-domain selector.  It emits ordinary power-loss
        # points and only annotates their wire label with the semantic phase;
        # the runtime therefore uses the existing reboot path.
        if include_security_state_erase and not explicit_points:
            security_write_entries = [row for row in load_clean_write_trace(trace_file) if row.get("kind") != "store"]
            security_erase_entries = load_clean_erase_trace(erase_trace_file)
            try:
                security_cutpoints, security_state_erase_summary = (
                    select_security_state_erase_cutpoints(
                        getattr(profile, "persistent_state_layout", None),
                        security_write_entries,
                        security_erase_entries,
                        flash_base=flash_base_for_profile(profile),
                        max_writes=max_writes,
                        trace_address_map=getattr(
                            profile.memory, "trace_address_map", None
                        ),
                    )
                )
            except ValueError as exc:
                raise ProfileError(
                    "security_state_erase campaign preflight failed: {}".format(exc)
                ) from exc
            for cutpoint in security_cutpoints:
                combined.append((cutpoint["fault_at"], cutpoint["wire_type"]))
            if not security_cutpoints:
                print(
                    "Skipping security_state_erase: no shared security erase units found.",
                    file=sys.stderr,
                )

        if include_swap_progress and not explicit_points:
            swap_entries = [row for row in load_clean_write_trace(trace_file) if row.get("kind") != "store"]
            erase_entries = load_clean_erase_trace(erase_trace_file)
            if swap_entries:
                flash_base = flash_base_for_profile(profile)
                slot_ranges = sorted(
                    (
                        int(slot.base) - flash_base,
                        int(slot.base) - flash_base + int(slot.size),
                    )
                    for slot in profile.memory.slots.values()
                )
                erase_map = _build_swap_progress_erase_map(profile, erase_entries)
                summary_source = "erase_trace" if erase_entries else "write_pattern"
                swap_fps = find_swap_progress_boundaries(swap_entries, erase_map, slot_ranges)
                swap_fps = _slice_explicit_points(
                    swap_fps,
                    fault_step=fault_step,
                    fault_start=fault_start,
                    fault_end=fault_end,
                )
                swap_progress_summary = summarize_swap_progress_inference(
                    profile,
                    swap_entries,
                    erase_entries,
                    erase_map,
                    slot_ranges,
                    swap_fps,
                    source=summary_source,
                )
                if quick and not effective_quick_use_heuristic:
                    swap_fps = quick_subset_with_pins(swap_fps, "program")
                if distinct_states_requested:
                    if not include_power_loss:
                        combined.extend(
                            (fp, FAULT_TYPE_NAME_TO_CODE["swap_progress"])
                            for fp in fault_points
                        )
                        swap_progress_count = len(fault_points)
                else:
                    combined.extend(
                        (fp, FAULT_TYPE_NAME_TO_CODE["swap_progress"])
                        for fp in swap_fps
                    )
                    swap_progress_count = len(swap_fps)
            elif erase_entries:
                flash_base = flash_base_for_profile(profile)
                slot_ranges = sorted(
                    (
                        int(slot.base) - flash_base,
                        int(slot.base) - flash_base + int(slot.size),
                    )
                    for slot in profile.memory.slots.values()
                )
                erase_map = _build_swap_progress_erase_map(profile, erase_entries)
                swap_fps = find_swap_progress_boundaries_from_erases(
                    erase_entries,
                    slot_ranges,
                )
                swap_fps = _slice_explicit_points(
                    swap_fps,
                    fault_step=fault_step,
                    fault_start=fault_start,
                    fault_end=fault_end,
                )
                swap_progress_summary = summarize_swap_progress_inference(
                    profile,
                    [],
                    erase_entries,
                    erase_map,
                    slot_ranges,
                    swap_fps,
                    source="erase_trace",
                )
                if quick and not effective_quick_use_heuristic:
                    swap_fps = quick_subset_with_pins(swap_fps, "program")
                if distinct_states_requested and not include_power_loss:
                    combined.extend(
                        (fp, FAULT_TYPE_NAME_TO_CODE["swap_progress"])
                        for fp in fault_points
                    )
                    swap_progress_count = len(fault_points)
                elif not distinct_states_requested:
                    combined.extend(
                        (fp, FAULT_TYPE_NAME_TO_CODE["swap_progress"])
                        for fp in swap_fps
                    )
                    swap_progress_count = len(swap_fps)
            else:
                swap_progress_summary = {
                    "status": "unavailable",
                    "reason": "no calibration trace available",
                }
                print(
                    "Skipping swap_progress fault points: no calibration trace available.",
                    file=sys.stderr,
                )

        # Erase-based fault points.
        is_mram_backend = (
            profile.flash_backend
            and "mram" in profile.flash_backend.lower()
        )
        erase_count = sum(1 for _, ft in combined if ft == "e") if explicit_points else 0
        atomicity_count = sum(1 for _, ft in combined if ft == "a") if explicit_points else 0
        allow_erase_points = include_erase_fault_points or not is_mram_backend
        if not explicit_points and include_erases and total_erases > 0 and allow_erase_points:
            if distinct_states_requested and distinct_selected_erase_fps is not None:
                erase_fps = list(distinct_selected_erase_fps)
            else:
                erase_fps = list(range(0, total_erases))
                erase_fps = _slice_explicit_points(
                    erase_fps,
                    fault_step=fault_step,
                    fault_start=fault_start,
                    fault_end=fault_end,
                )
            if quick and not effective_quick_use_heuristic:
                erase_fps = quick_subset_with_pins(erase_fps, "erase")
            if max_cuts is not None and len(erase_fps) > max_cuts:
                erase_fps = [
                    point
                    for point, _fault_type in sample_operation_cuts(
                        [(point, "e") for point in erase_fps],
                        max_cuts=max_cuts,
                        pinned_cuts=pinned_operation_cuts,
                    )
                ]
            include_standalone_erases = (
                "interrupted_erase" in fault_types
                or (
                    include_erase_fault_points
                    and not (
                        p2_config.enabled
                        and (
                            p2_config.pairs
                            or p2_config.chains
                            or state_search_enabled
                        )
                    )
                )
            )
            if include_standalone_erases:
                combined.extend((ep, 'e') for ep in erase_fps)
                erase_count = len(erase_fps)
            if include_multi_sector_atomicity:
                combined.extend((ep, 'a') for ep in erase_fps)
                atomicity_count = len(erase_fps)
        elif include_erases and is_mram_backend and not include_erase_fault_points:
            print(
                "Skipping erase fault points: MRAM backend '{}' has no "
                "page erases.".format(profile.flash_backend),
                file=sys.stderr,
            )

        # Bit-corruption fault points.
        bit_count = 0
        clustered_bit_count = 0
        if include_bit_corruption:
            bit_fps = list(fault_points)
            if quick and not effective_quick_use_heuristic:
                bit_fps = quick_subset(bit_fps)

            combined.extend((bp, 'b') for bp in bit_fps)
            bit_count = len(bit_fps)

            dist = profile.fault_sweep.fault_distribution
            if dist is not None and dist.mode == "clustered":
                slot_base = 0
                wg = profile.memory.write_granularity
                if profile.memory.slots:
                    staging = profile.memory.slots.get(
                        "staging",
                        next(iter(profile.memory.slots.values())),
                    )
                    slot_base = staging.base

                filtered = apply_clustered_distribution(
                    fault_points=bit_fps,
                    distribution=dist,
                    write_granularity=wg,
                    slot_base=slot_base,
                )
                for fp, cseed in filtered:
                    combined.append((fp, "b:{}".format(cseed)))
                clustered_bit_count = len(filtered)

        silent_count = 0
        if include_silent_write_failure:
            silent_fps = list(fault_points)
            if quick and not effective_quick_use_heuristic:
                silent_fps = quick_subset(silent_fps)
            combined.extend((sp, 's') for sp in silent_fps)
            silent_count = len(silent_fps)

        driver_error_count = 0
        if include_driver_error:
            driver_error_fps = list(fault_points)
            if quick and not effective_quick_use_heuristic:
                driver_error_fps = quick_subset(driver_error_fps)
            combined.extend((gp, 'g') for gp in driver_error_fps)
            driver_error_count = len(driver_error_fps)

        rc_injection_count = 0
        if include_rc_injection:
            rc_injection_fps = list(fault_points)
            if quick and not effective_quick_use_heuristic:
                rc_injection_fps = quick_subset(rc_injection_fps)
            combined.extend((xp, 'x') for xp in rc_injection_fps)
            rc_injection_count = len(rc_injection_fps)

        disturb_count = 0
        if include_write_disturb:
            disturb_fps = list(fault_points)
            if quick and not effective_quick_use_heuristic:
                disturb_fps = quick_subset(disturb_fps)
            combined.extend((dp, 'd') for dp in disturb_fps)
            disturb_count = len(disturb_fps)

        wear_count = 0
        if include_wear_leveling:
            wear_fps = list(fault_points)
            if quick and not effective_quick_use_heuristic:
                wear_fps = quick_subset(wear_fps)
            combined.extend((wp, 'l') for wp in wear_fps)
            wear_count = len(wear_fps)

        rejection_count = 0
        if include_write_rejection:
            rejection_fps = list(fault_points)
            if quick and not effective_quick_use_heuristic:
                rejection_fps = quick_subset(rejection_fps)
            combined.extend((rp, 'r') for rp in rejection_fps)
            rejection_count = len(rejection_fps)

        timed_reset_count = 0
        if include_reset_at_time:
            timed_reset_fps = list(fault_points)
            if not timed_reset_fps:
                timed_reset_fps = [0]
            if quick and not effective_quick_use_heuristic:
                timed_reset_fps = quick_subset(timed_reset_fps)
            combined.extend((tp, 't') for tp in timed_reset_fps)
            timed_reset_count = len(timed_reset_fps)

        read_flip_count = 0
        if include_read_bit_flip:
            read_flip_fps = list(fault_points)
            if quick and not effective_quick_use_heuristic:
                read_flip_fps = quick_subset(read_flip_fps)
            combined.extend((fp, 'f') for fp in read_flip_fps)
            read_flip_count = len(read_flip_fps)

        command_drop_count = 0
        if include_command_drop:
            command_drop_fps = list(fault_points)
            if quick and not effective_quick_use_heuristic:
                command_drop_fps = quick_subset(command_drop_fps)
            combined.extend((fp, 'k') for fp in command_drop_fps)
            command_drop_count = len(command_drop_fps)

        # I2C bus fault injection.
        i2c_fault_count = 0
        if include_i2c_faults and total_i2c_transactions > 0:
            i2c_fps = list(range(total_i2c_transactions))
            i2c_fps = _slice_explicit_points(
                i2c_fps,
                fault_step=fault_step,
                fault_start=fault_start,
                fault_end=fault_end,
            )
            if quick and not effective_quick_use_heuristic:
                i2c_fps = quick_subset(i2c_fps)
            for i2c_ft in i2c_fault_types:
                i2c_code = FAULT_TYPE_NAME_TO_CODE[i2c_ft]
                combined.extend((fp, i2c_code) for fp in i2c_fps)
                i2c_fault_count += len(i2c_fps)

        # OTP fault injection.
        otp_fault_count = 0
        if include_otp_faults and total_otp_blows > 0:
            otp_fps = list(range(total_otp_blows))
            otp_fps = _slice_explicit_points(
                otp_fps,
                fault_step=fault_step,
                fault_start=fault_start,
                fault_end=fault_end,
            )
            if quick and not effective_quick_use_heuristic:
                otp_fps = quick_subset(otp_fps)
            for otp_ft in otp_fault_types:
                otp_code = FAULT_TYPE_NAME_TO_CODE[otp_ft]
                combined.extend((fp, otp_code) for fp in otp_fps)
                otp_fault_count += len(otp_fps)
        elif include_otp_faults and total_otp_blows == 0:
            print(
                "Skipping OTP fault points: calibration found 0 OTP blows.",
                file=sys.stderr,
            )

        # NVS corruption variants.
        nvs_fault_count = 0
        if include_nvs_corruption:
            nvs_cfg = profile.fault_sweep.nvs_corruption
            if nvs_cfg.enabled and profile.nvs_region is not None:
                nvs_variants = nvs_cfg.variant_specs()
                for vi, _variant in enumerate(nvs_variants):
                    combined.append((vi, "nv:{}".format(vi)))
                    nvs_fault_count += 1
            elif not nvs_cfg.enabled:
                print(
                    "nvs_corruption in fault_types but nvs_corruption "
                    "config not enabled; skipping.",
                    file=sys.stderr,
                )
            elif profile.nvs_region is None:
                print(
                    "nvs_corruption in fault_types but no nvs_region "
                    "configured; skipping.",
                    file=sys.stderr,
                )

        # Instruction-skip fault injection.
        instruction_skip_count = 0
        literal_pool_excluded = 0
        if include_instruction_skip:
            isc = profile.fault_sweep.instruction_skip_config
            if isc is not None and isc.target_addresses:
                # Classify halfwords as code vs literal pool data.
                literal_pools: set = set()
                read_halfword = None
                elf_path = profile.bootloader_elf
                if elf_path and repo_root is not None:
                    elf_path = profile.resolve_path(repo_root, elf_path)
                if elf_path:
                    try:
                        read_halfword = make_elf_halfword_reader(elf_path)
                    except Exception as exc:
                        print(
                            "WARNING: failed to read bootloader ELF for width-aware "
                            "instruction_skip planning ({}); falling back to "
                            "halfword enumeration".format(exc),
                            file=sys.stderr,
                        )
                if not isc.include_literal_pools:
                    if elf_path:
                        from thumb_classify import find_literal_pools

                        literal_pools = find_literal_pools(
                            elf_path, isc.target_addresses
                        )
                    else:
                        print(
                            "WARNING: no bootloader ELF — literal pool "
                            "filtering disabled",
                            file=sys.stderr,
                        )

                skip_ranges: List[List[int]] = []
                sc = isc.skip_count if isc.skip_count > 0 else 1
                instruction_candidate_total = 0
                for region_start, region_end in isc.target_addresses:
                    region_point_upper_bound = max(
                        0,
                        (int(region_end) - int(region_start) + 1) // 2,
                    )
                    instruction_candidate_total += region_point_upper_bound
                    if instruction_candidate_total > MAX_PROFILE_FAULT_POINTS:
                        raise ProfileError(
                            "instruction-skip regions exceed safety limit {} "
                            "candidate points".format(MAX_PROFILE_FAULT_POINTS)
                        )
                    region_skip_addrs: List[int] = []
                    if read_halfword is not None:
                        candidate_addrs = enumerate_instruction_skip_addresses(
                            read_halfword,
                            region_start,
                            region_end,
                            skip_count=sc,
                        )
                        for addr in candidate_addrs:
                            patch_plan = build_instruction_skip_patch_plan(
                                read_halfword,
                                addr,
                                sc,
                                patch_model="nop",
                            )
                            patch_addrs = patch_plan.get("patched_addresses", [])
                            if any(int(patch_addr) in literal_pools for patch_addr in patch_addrs):
                                literal_pool_excluded += 1
                                continue
                            region_skip_addrs.append(addr)
                    else:
                        end = region_end - (sc - 1) * 2
                        for addr in range(region_start, max(end, region_start), 2):
                            hits_pool = any(
                                (addr + i * 2) in literal_pools
                                for i in range(sc)
                            )
                            if hits_pool:
                                literal_pool_excluded += 1
                                continue
                            region_skip_addrs.append(addr)
                    skip_ranges.append(region_skip_addrs)
                if (
                    quick
                    and not effective_quick_use_heuristic
                    and fault_step == 1
                    and fault_start is None
                    and fault_end is None
                ):
                    skip_addrs = _quick_subset_instruction_skip_ranges(
                        skip_ranges,
                        read_halfword=read_halfword,
                    )
                else:
                    skip_addrs = [
                        addr
                        for region_skip_addrs in skip_ranges
                        for addr in region_skip_addrs
                    ]
                    skip_addrs = _slice_explicit_points(
                        skip_addrs,
                        fault_step=fault_step,
                        fault_start=fault_start,
                        fault_end=fault_end,
                    )
                    if quick and not effective_quick_use_heuristic:
                        skip_addrs = quick_subset(skip_addrs)
                for addr in skip_addrs:
                    combined.append((addr, "i:0x{:X}".format(addr)))
                instruction_skip_count = len(skip_addrs)

        # Timed bit-corruption (TOCTOU) fault injection.
        timed_bit_corruption_count = 0
        if include_timed_bit_corruption:
            tbc = getattr(profile.fault_sweep, "timed_bit_corruption_config", None)
            if tbc is not None and tbc.pairs:
                for pair in tbc.pairs:
                    trigger = pair.get("trigger", {})
                    corrupt_addr = pair.get("corrupt_address", 0)
                    bit_flips = pair.get("bit_flips", 1)
                    # If trigger has a symbol, resolve it the same way
                    # instruction_skip does.  Otherwise use the address directly.
                    trigger_addr = trigger.get("address", 0)
                    if trigger_addr:
                        combined.append((
                            trigger_addr,
                            "tb:0x{:X}:0x{:X}:{}".format(
                                trigger_addr, corrupt_addr, bit_flips
                            ),
                        ))
                        timed_bit_corruption_count += 1

        # Metadata fault injection.
        metadata_count = 0
        if include_metadata_fault:
            _setup_writes = setup_writes
            if _setup_writes == 0:
                _setup_writes = len(profile.pre_boot_state)
            if _setup_writes > MAX_PROFILE_FAULT_POINTS:
                raise ProfileError(
                    "metadata fault plan exceeds safety limit {} points".format(
                        MAX_PROFILE_FAULT_POINTS
                    )
                )
            if _setup_writes > 0:
                mf_types = profile.fault_sweep.metadata_fault.fault_types
                mf_fps = list(range(0, _setup_writes))
                mf_fps = _slice_explicit_points(
                    mf_fps,
                    fault_step=fault_step,
                    fault_start=fault_start,
                    fault_end=fault_end,
                )
                if quick and not effective_quick_use_heuristic:
                    mf_fps = quick_subset(mf_fps)
                for mf_fp in mf_fps:
                    for mf_name in mf_types:
                        mf_code = FAULT_TYPE_NAME_TO_CODE[mf_name]
                        combined.append((mf_fp, "m:{}".format(mf_code)))
                        metadata_count += 1

        # Hook fault injection.
        hook_count = 0
        hf_config = profile.fault_sweep.hook_fault
        if (
            hf_config.enabled
            and profile.fault_sweep.boot_cycle_hook
            and profile.fault_sweep.boot_cycles > 1
        ):
            hook_max = (
                hf_config.max_points
                if hf_config.max_points > 0
                else min(50, max(max_writes, 1))
            )
            hook_max = stage_limit("h", "w", hook_max)
            hf_types = [FAULT_TYPE_NAME_TO_CODE[ft] for ft in hf_config.fault_types]
            hook_fps = list(range(0, hook_max))
            hook_fps = _slice_explicit_points(
                hook_fps,
                fault_step=fault_step,
                fault_start=fault_start,
                fault_end=fault_end,
            )
            if quick and not effective_quick_use_heuristic:
                hook_fps = quick_subset(hook_fps)
            for hf_fp in hook_fps:
                for hf_code in hf_types:
                    combined.append((hf_fp, "h:{}:{}".format(hf_fp, hf_code)))
                    hook_count += 1

        # Confirm-cycle fault injection.
        confirm_count = 0
        cc_config = profile.fault_sweep.confirm_cycle
        if cc_config.enabled and cc_config.confirm_function:
            cc_max = (
                cc_config.max_points
                if cc_config.max_points > 0
                else min(50, max(max_writes, 1))
            )
            cc_max = stage_limit("cc", "w", cc_max)
            cc_types = [FAULT_TYPE_NAME_TO_CODE[ft] for ft in cc_config.fault_types]
            cc_fps = list(range(0, cc_max))
            cc_fps = _slice_explicit_points(
                cc_fps,
                fault_step=fault_step,
                fault_start=fault_start,
                fault_end=fault_end,
            )
            if quick and not effective_quick_use_heuristic:
                cc_fps = quick_subset(cc_fps)
            for cc_fp in cc_fps:
                for cc_code in cc_types:
                    combined.append((cc_fp, "cc:{}:{}".format(cc_fp, cc_code)))
                    confirm_count += 1

        # Phase 2 recovery fault injection.
        phase2_count = 0
        if state_search_enabled:
            combined.append((0, "rs"))
            phase2_count = 1
        elif p2_config.enabled and (
            write_fps
            or (
                distinct_states_requested
                and fault_points
                and "w" in p2_first_codes
            )
            or include_reset_at_time
            or p2_config.pairs
            or p2_config.chains
            or (
                "e" in p2_first_codes
                and include_erase_fault_points
                and total_erases > 0
            )
        ):
            p2_max = p2_config.max_points if p2_config.max_points > 0 else min(50, max(max_writes, 1))
            p2_type_codes = [
                FAULT_TYPE_NAME_TO_CODE[ft] for ft in p2_config.fault_types
            ]

            p2_timed_codes = [c for c in p2_type_codes if c == "t"]
            p2_write_codes = [c for c in p2_type_codes if c != "t"]

            if p2_config.chains:
                seen_chains: set = set()
                cut_to_state = (
                    (first_cut_states_summary or {}).get("cut_to_state") or {}
                )
                cut_to_rep = (
                    (first_cut_states_summary or {}).get("cut_to_representative")
                    or {}
                )
                for chain in p2_config.chains:
                    effective_chain = list(chain)
                    if distinct_states_requested and effective_chain:
                        c0_at, c0_type = effective_chain[0]
                        c0_code = FAULT_TYPE_NAME_TO_CODE[c0_type]
                        c0_key = "{}:{}".format(c0_code, c0_at)
                        if c0_key not in cut_to_state:
                            raise ProfileError(
                                "phase2_fault.chains first cut {} is outside the "
                                "calibrated distinct-state candidate set".format(
                                    c0_key
                                )
                            )
                        st_id = cut_to_state[c0_key]
                        if st_id not in distinct_selected_state_ids:
                            continue
                        rep_label = cut_to_rep.get(c0_key)
                        if rep_label and ":" in rep_label:
                            rep_code, rep_idx_text = rep_label.split(":", 1)
                            rep_type = (
                                "interrupted_erase"
                                if rep_code == "e"
                                else "power_loss"
                            )
                            effective_chain[0] = (int(rep_idx_text), rep_type)
                        dedup_key = (st_id, tuple(effective_chain[1:]))
                        if dedup_key in seen_chains:
                            continue
                        seen_chains.add(dedup_key)
                    fields = ["pc"]
                    for ordinal, (cut_at, cut_type) in enumerate(effective_chain):
                        code = FAULT_TYPE_NAME_TO_CODE[cut_type]
                        if ordinal:
                            require_stage_index(":".join(fields), code, cut_at)
                        fields.extend(
                            (str(cut_at), code)
                        )
                    combined.append((effective_chain[0][0], ":".join(fields)))
                    phase2_count += 1
            elif p2_config.pairs:
                seen_pairs: set = set()
                cut_to_state = (
                    (first_cut_states_summary or {}).get("cut_to_state") or {}
                )
                cut_to_rep = (
                    (first_cut_states_summary or {}).get("cut_to_representative")
                    or {}
                )
                typed_pairs = getattr(p2_config, "typed_pairs", None)
                pair_specs = (
                    typed_pairs
                    if isinstance(typed_pairs, (list, tuple))
                    and len(typed_pairs) == len(p2_config.pairs)
                    else [
                        (p1_fp, None, p2_fp, None)
                        for p1_fp, p2_fp in p2_config.pairs
                    ]
                )
                for p1_fp, p1_explicit_type, p2_fp, p2_explicit_type in pair_specs:
                    entry_p1_codes = (
                        [FAULT_TYPE_NAME_TO_CODE[p1_explicit_type]]
                        if p1_explicit_type
                        else p2_first_codes
                    )
                    entry_p2_codes = (
                        [FAULT_TYPE_NAME_TO_CODE[p2_explicit_type]]
                        if p2_explicit_type
                        else p2_type_codes
                    )
                    for p1_code in entry_p1_codes:
                        eff_p1_fp = p1_fp
                        eff_p1_code = p1_code
                        st_id = "{}:{}".format(p1_code, p1_fp)
                        if distinct_states_requested:
                            c_key = "{}:{}".format(p1_code, p1_fp)
                            if c_key not in cut_to_state:
                                raise ProfileError(
                                    "phase2_fault.pairs first cut {} is outside "
                                    "the calibrated distinct-state candidate "
                                    "set".format(c_key)
                                )
                            st_id = cut_to_state[c_key]
                            if st_id not in distinct_selected_state_ids:
                                continue
                            rep_label = cut_to_rep.get(c_key)
                            if rep_label and ":" in rep_label:
                                rep_c, rep_i = rep_label.split(":", 1)
                                eff_p1_code = rep_c
                                eff_p1_fp = int(rep_i)
                        for p2_code in entry_p2_codes:
                            require_stage_index(
                                "p2:{}:{}".format(eff_p1_fp, eff_p1_code),
                                p2_code, p2_fp,
                            )
                            if distinct_states_requested:
                                dedup_key = (st_id, p2_fp, p2_code)
                                if dedup_key in seen_pairs:
                                    continue
                                seen_pairs.add(dedup_key)
                            enc = "p2:{}:{}:{}:{}".format(
                                eff_p1_fp, p2_fp, eff_p1_code, p2_code
                            )
                            combined.append((eff_p1_fp, enc))
                            phase2_count += 1
            elif p2_write_codes:
                p1_representatives = []
                if "w" in p2_first_codes:
                    if distinct_states_requested:
                        p1_representatives.extend(
                            (fp, "w") for fp in fault_points
                        )
                    elif effective_quick_use_heuristic:
                        p1_representatives.extend(
                            (fp, "w") for fp, _ in write_fps
                        )
                    else:
                        p1_representatives.extend(
                            (fp, "w")
                            for fp in quick_subset([fp for fp, _ in write_fps])
                        )
                if "e" in p2_first_codes and include_erase_fault_points:
                    if (
                        distinct_states_requested
                        and distinct_selected_erase_fps is not None
                    ):
                        erase_first_points = list(distinct_selected_erase_fps)
                    else:
                        erase_first_points = _slice_explicit_points(
                            list(range(total_erases)),
                            fault_step=fault_step,
                            fault_start=fault_start,
                            fault_end=fault_end,
                        )
                    if distinct_states_requested and (
                        not quick or effective_quick_use_heuristic
                    ):
                        p1_representatives.extend(
                            (fp, "e") for fp in erase_first_points
                        )
                    else:
                        p1_representatives.extend(
                            (fp, "e") for fp in (
                                quick_subset_with_pins(erase_first_points, "erase")
                                if quick else quick_subset(erase_first_points)
                            )
                        )
                for p1_fp, p1_code in p1_representatives:
                    for p2_code in p2_write_codes:
                        measured_max = stage_limit(
                            "p2:{}:{}".format(p1_fp, p1_code), p2_code, p2_max
                        )
                        measured_range = list(range(measured_max))
                        if quick and not effective_quick_use_heuristic:
                            measured_range = quick_subset(measured_range)
                        for p2_fp in measured_range:
                            enc = "p2:{}:{}:{}:{}".format(
                                p1_fp, p2_fp, p1_code, p2_code
                            )
                            combined.append((p1_fp, enc))
                            phase2_count += 1

            if p2_timed_codes and not p2_config.pairs and not p2_config.chains:
                if p2_first_codes == ["w"]:
                    # Preserve the historical timed-reset grid exactly.
                    timed_p1_fps = list(fault_points) if fault_points else [0]
                    if effective_quick_use_heuristic:
                        timed_p1_reps = [(fp, "t") for fp in timed_p1_fps]
                    else:
                        timed_p1_reps = [
                            (fp, "t") for fp in quick_subset(timed_p1_fps)
                        ]
                else:
                    timed_p1_reps = []
                    if "w" in p2_first_codes:
                        timed_p1_reps.extend(
                            (fp, "w")
                            for fp in quick_subset(
                                list(fault_points) if fault_points else [0]
                            )
                        )
                    if "e" in p2_first_codes and include_erase_fault_points:
                        timed_p1_reps.extend(
                            (fp, "e")
                            for fp in quick_subset(
                                _slice_explicit_points(
                                    list(range(total_erases)),
                                    fault_step=fault_step,
                                    fault_start=fault_start,
                                    fault_end=fault_end,
                                )
                            )
                        )
                timed_p2_range = list(range(0, p2_max))
                if quick and not effective_quick_use_heuristic:
                    timed_p2_range = quick_subset(timed_p2_range)
                for p1_fp, p1_code in timed_p1_reps:
                    for p2_fp in timed_p2_range:
                        enc = "p2:{}:{}:{}:t".format(
                            p1_fp, p2_fp, p1_code
                        )
                        combined.append((p1_fp, enc))
                        phase2_count += 1

        combined = _BoundedFaultPointList(
            sample_operation_cuts(
                list(combined),
                max_cuts=max_cuts,
                pinned_cuts=pinned_operation_cuts,
            )
        )
        fault_points = [fp for fp, _ in combined]
        fault_types_list = [ft for _, ft in combined]
        parts = ["{} writes".format(len(write_fps))]
        if erase_count:
            parts.append("{} erases".format(erase_count))
        if atomicity_count:
            parts.append("{} multi-sector".format(atomicity_count))
        if bit_count:
            bit_label = "{} bit-corrupt".format(bit_count)
            if clustered_bit_count:
                bit_label += " (clustered)"
            parts.append(bit_label)
        if silent_count:
            parts.append("{} silent-write".format(silent_count))
        if driver_error_count:
            parts.append("{} driver-error".format(driver_error_count))
        if rc_injection_count:
            parts.append("{} rc-injection".format(rc_injection_count))
        if disturb_count:
            parts.append("{} disturb".format(disturb_count))
        if wear_count:
            parts.append("{} wear-level".format(wear_count))
        if rejection_count:
            parts.append("{} write-reject".format(rejection_count))
        if timed_reset_count:
            parts.append("{} timed-reset".format(timed_reset_count))
        if read_flip_count:
            parts.append("{} read-flip".format(read_flip_count))
        if command_drop_count:
            parts.append("{} command-drop".format(command_drop_count))
        if swap_progress_count:
            parts.append("{} swap-progress".format(swap_progress_count))
        if security_state_erase_summary:
            parts.append(
                "{} security-state erase cutpoints".format(
                    len(security_state_erase_summary.get("cutpoints", []))
                )
            )
        if i2c_fault_count:
            parts.append("{} i2c-fault".format(i2c_fault_count))
        if otp_fault_count:
            parts.append("{} otp-fault".format(otp_fault_count))
        if nvs_fault_count:
            parts.append("{} nvs-corruption".format(nvs_fault_count))
        if timed_bit_corruption_count:
            parts.append(
                "{} timed-bit-corruption".format(timed_bit_corruption_count)
            )
        if instruction_skip_count:
            isc_label = "{} instruction-skip".format(instruction_skip_count)
            if literal_pool_excluded:
                isc_label += " ({} literal-pool excluded)".format(
                    literal_pool_excluded
                )
            parts.append(isc_label)
        if phase2_count:
            parts.append("{} phase2-recovery".format(phase2_count))
        if metadata_count:
            parts.append("{} metadata-fault".format(metadata_count))
        if hook_count:
            parts.append("{} hook-fault".format(hook_count))
        if confirm_count:
            parts.append("{} confirm-cycle".format(confirm_count))
        if not point_ids_only:
            print(
                "Running {} requested runtime fault points ({}) for '{}'...".format(
                    len(fault_points),
                    " + ".join(parts),
                    profile.name,
                ),
                file=sys.stderr,
            )
    else:
        if max_cuts is not None:
            sampled = sample_operation_cuts(
                [(point, "w") for point in fault_points],
                max_cuts=max_cuts,
                pinned_cuts=pinned_operation_cuts,
            )
            fault_points = [point for point, _fault_type in sampled]
        if not point_ids_only:
            print(
                "Running {} requested runtime fault points for '{}'...".format(
                    len(fault_points), profile.name
                ),
                file=sys.stderr,
            )

    if getattr(profile.memory, "word_wear", None):
        # Whatever put a mechanism into the effective settings, the memory
        # models count programs for single power-loss cuts and interrupted
        # erases only: a nested cut or a fault that lets its program complete
        # would leave the counts wrong.
        other_mechanisms = sorted(
            set(str(code) for code in (fault_types_list or ()))
            - {"w", "e"}
        )
        if other_mechanisms:
            raise ProfileError(
                "memory.word_wear is supported for single power_loss and "
                "interrupted_erase cuts only; the plan holds {}".format(
                    ", ".join(other_mechanisms)
                )
            )

    if point_ids_only:
        return FaultPlan(
            fault_points=fault_points,
            fault_types_list=fault_types_list,
            heuristic_summary=None,
            pre_sample_strategy=pre_sample_strategy,
            pre_sample_write_points=pre_sample_write_points,
            pre_sample_erase_points=pre_sample_erase_points,
        )

    cut_rotation = getattr(profile.fault_sweep, "cut_rotation", None)
    cut_rotation_summary: Optional[Dict[str, Any]] = None
    rotation_modes: Optional[List[Optional[str]]] = None
    if cut_rotation:
        if quick:
            raise ProfileError(
                "cut rotation cannot be combined with --quick: a quick run "
                "samples three cuts per family and has no rotation to divide"
            )
        if mode_overrides:
            raise ProfileError(
                "cut rotation assigns the torn-word mode of every cut; remove "
                "the torn-word overrides or the rotation"
            )
        if distinct_states_requested:
            raise ProfileError(
                "cut rotation is not supported with sweep_strategy: distinct_states"
            )
        if profile.fault_sweep.phase2_fault.state_search.enabled:
            raise ProfileError(
                "cut rotation does not apply to recovery-state search; use "
                "state_search.shard_count and shard_index"
            )
        if getattr(profile.fault_sweep.marginal_operations, "enabled", False):
            raise ProfileError(
                "cut rotation is not supported with fault_sweep.marginal_operations: "
                "a marginal operation completes and then decays, so its row is "
                "not a cut taken under a torn-word mode"
            )
        if str(profile.fault_sweep.evaluation_mode or "").strip().lower() == "state":
            raise ProfileError(
                "cut rotation requires evaluation_mode 'execute': state "
                "evaluation does not apply the torn-word mode of a cut"
            )
        (
            rotation_operation_digests,
            rotation_operation_counts,
            rotation_erase_positions,
        ) = _cut_rotation_operation_digests(calibration)
        rotated, rotation_modes, cut_rotation_summary = rotate_operation_cuts(
            list(
                zip(
                    fault_points,
                    fault_types_list
                    if fault_types_list is not None
                    else ["w"] * len(fault_points),
                )
            ),
            count=int(cut_rotation["count"]),
            index=int(cut_rotation["index"]),
            modes=[mode for mode, _weight in mode_choices],
            scalar_mode=_configured_scalar_torn_word(profile),
            campaign_sha256=cut_rotation_campaign_sha256(profile, repo_root),
            operations=rotation_operation_digests,
        )
        untraced = sorted(
            kind
            for kind, value in cut_rotation_summary["operations_sha256"].items()
            if value is None
        )
        if untraced:
            # Without the trace the plan's identity could not tell two builds
            # apart whose operations moved or changed. That holds for a kind
            # the plan does not cut as well: an erase between two programs
            # changes what a program cut leaves.
            raise ProfileError(
                "cut rotation needs the calibration trace of the {} operations "
                "of the campaign, and calibration saved none".format(
                    " and ".join(untraced)
                )
            )
        for kind, entry in cut_rotation_summary["kinds"].items():
            if entry["cuts"] and max(entry["cuts"]) >= rotation_operation_counts[kind]:
                raise ProfileError(
                    "cut rotation plans {} cut {} but the calibration trace holds "
                    "{} {} operation(s)".format(
                        kind, max(entry["cuts"]), rotation_operation_counts[kind], kind
                    )
                )
        # The erase history is part of the identity whichever kind is cut, so
        # the saved trace has to hold every erase calibration counted, each
        # placed among the writes, and no later than the traced programs
        # reach. A shorter file would hash as a campaign that erases less.
        counted_erases = int(getattr(calibration, "total_erases", 0) or 0)
        if rotation_operation_counts["erase"] < counted_erases:
            raise ProfileError(
                "cut rotation needs the whole erase history: the calibration "
                "trace holds {} erase operation(s) and calibration counted {}".format(
                    rotation_operation_counts["erase"], counted_erases
                )
            )
        if any(position is None for position in rotation_erase_positions):
            raise ProfileError(
                "cut rotation needs the position of every traced erase among the "
                "writes, and the calibration erase trace does not record it"
            )
        if rotation_erase_positions and (
            max(rotation_erase_positions) > rotation_operation_counts["program"]
        ):
            raise ProfileError(
                "cut rotation cannot place the traced erases: one comes after {} "
                "write(s) and the calibration trace holds {} program "
                "operation(s)".format(
                    max(rotation_erase_positions), rotation_operation_counts["program"]
                )
            )
        fault_points = [point for point, _fault_type in rotated]
        if fault_types_list is not None:
            fault_types_list = [fault_type for _point, fault_type in rotated]
        print(
            "Cut rotation {} of {}: {} runtime fault points for '{}'.".format(
                cut_rotation_summary["index"],
                cut_rotation_summary["count"],
                len(fault_points),
                profile.name,
            ),
            file=sys.stderr,
        )

    effective_ft_list = (
        list(fault_types_list)
        if fault_types_list is not None
        else ["w"] * len(fault_points)
    )

    torn_word_modes = None
    if mode_choices and rotation_modes is not None:
        torn_word_modes = rotation_modes
    elif mode_choices:
        torn_word_modes = assign_operation_cut_modes(
            list(zip(fault_points, effective_ft_list)),
            choices=mode_choices,
            seed=mode_seed,
            overrides=mode_overrides,
        )
        if planned_distinct_modes:
            for index, (point, fault_type) in enumerate(
                zip(fault_points, effective_ft_list)
            ):
                planned_mode = planned_distinct_modes.get(
                    (str(operation_kind_for_fault_type(fault_type)), int(point))
                )
                if planned_mode is not None:
                    torn_word_modes[index] = planned_mode
        if measure_stage is not None and reuse_plan is not None and reuse_plan.torn_word_modes:
            prefix_modes = {
                (operation_kind_for_fault_type(code), int(point)): mode
                for point, code, mode in zip(
                    reuse_plan.fault_points,
                    reuse_plan.fault_types_list or ["w"] * len(reuse_plan.fault_points),
                    reuse_plan.torn_word_modes,
                ) if mode is not None
            }
            torn_word_modes = [
                prefix_modes.get((operation_kind_for_fault_type(code), int(point)), mode)
                for point, code, mode in zip(fault_points, effective_ft_list, torn_word_modes)
            ]

    # With such an option the computed states would claim an identity the
    # cuts do not have, so none is reported.
    if first_cut_states_summary is None and not unmodelled_cut_state and (
        (trace_file and os.path.isfile(str(trace_file)))
        or (program_trace_file and os.path.isfile(str(program_trace_file)))
    ):
        try:
            from first_cut_states import analyze_profile_first_cut_states

            is_mram_for_erases = bool(
                profile.flash_backend and "mram" in profile.flash_backend.lower()
            )
            allow_erase_candidates = include_erase_fault_points or not is_mram_for_erases
            summary_p2_config = profile.fault_sweep.phase2_fault
            if summary_p2_config.enabled and summary_p2_config.state_search.enabled:
                # Recovery-state search reports its generation-1 state counts
                # directly. A host-side all-write summary would mask them in
                # canonical point accounting.
                cand_writes = False
                cand_erases = False
            elif summary_p2_config.enabled and summary_p2_config.chains:
                cand_writes = any(
                    chain and chain[0][1] == "power_loss"
                    for chain in summary_p2_config.chains
                )
                cand_erases = any(
                    chain and chain[0][1] == "interrupted_erase"
                    for chain in summary_p2_config.chains
                )
            elif summary_p2_config.enabled and summary_p2_config.pairs:
                cand_writes = "power_loss" in summary_p2_config.first_fault_types
                cand_erases = (
                    "interrupted_erase" in summary_p2_config.first_fault_types
                    and include_erase_fault_points
                )
            else:
                cand_writes = bool(include_power_loss or include_swap_progress)
                cand_erases = bool(
                    include_erases and total_erases > 0 and allow_erase_candidates
                )
            if cand_writes or cand_erases:
                summary_allowed_writes = None
                summary_allowed_erases = None
                if fault_start is not None or fault_end is not None or fault_step != 1:
                    summary_allowed_writes = set(
                        _slice_explicit_points(
                            list(range(max(0, max_writes))),
                            fault_step=fault_step,
                            fault_start=fault_start,
                            fault_end=fault_end,
                        )
                    )
                    summary_allowed_erases = set(
                        _slice_explicit_points(
                            list(range(max(0, total_erases))),
                            fault_step=fault_step,
                            fault_start=fault_start,
                            fault_end=fault_end,
                        )
                    )
                elif summary_p2_config.enabled and summary_p2_config.chains:
                    summary_allowed_writes = {
                        int(chain[0][0])
                        for chain in summary_p2_config.chains
                        if chain and chain[0][1] == "power_loss"
                    }
                    summary_allowed_erases = {
                        int(chain[0][0])
                        for chain in summary_p2_config.chains
                        if chain and chain[0][1] == "interrupted_erase"
                    }
                elif summary_p2_config.enabled and summary_p2_config.pairs:
                    configured_first_cuts = {
                        int(first_cut)
                        for first_cut, _second_cut in summary_p2_config.pairs
                    }
                    summary_allowed_writes = (
                        configured_first_cuts
                        if "power_loss" in summary_p2_config.first_fault_types
                        else set()
                    )
                    summary_allowed_erases = (
                        configured_first_cuts
                        if "interrupted_erase"
                        in summary_p2_config.first_fault_types
                        else set()
                    )
                summary_planned_modes = planned_modes_for_candidates(
                    summary_allowed_writes,
                    summary_allowed_erases,
                    include_candidate_writes=cand_writes,
                    include_candidate_erases=cand_erases,
                )
                if torn_word_modes:
                    executed_mode_overlay = dict(summary_planned_modes or {})
                    for point, fault_type, exec_mode in zip(
                        fault_points, effective_ft_list, torn_word_modes
                    ):
                        if exec_mode is None:
                            continue
                        op_kind = operation_kind_for_fault_type(fault_type)
                        if op_kind is None:
                            continue
                        executed_mode_overlay[(str(op_kind), int(point))] = str(
                            exec_mode
                        )
                    summary_planned_modes = executed_mode_overlay
                first_cut_states_summary = analyze_profile_first_cut_states(
                    profile,
                    trace_file=trace_file,
                    erase_trace_file=erase_trace_file,
                    program_trace_file=program_trace_file,
                    tracking_base_file=tracking_base_file,
                    total_writes=max_writes,
                    total_erases=total_erases,
                    include_writes=cand_writes,
                    include_erases=cand_erases,
                    backend_name=calibration.backend_name or profile.flash_backend,
                    allowed_write_indices=summary_allowed_writes,
                    allowed_erase_indices=summary_allowed_erases,
                    torn_word_modes=summary_planned_modes,
                    torn_word_overrides=mode_overrides,
                    repo_root=repo_root,
                    writeback_capacity=calibration.writeback_capacity,
                )
        except Exception:
            first_cut_states_summary = None

    from fault_types import _fault_type_label
    from point_counts import build_point_counts, requested_point_kinds_for_profile

    req_info = requested_point_kinds_for_profile(profile)
    zero_kinds: List[str] = []
    if p2_config.enabled and p2_config.state_search.enabled:
        if "state_search_single_cut" in req_info["kinds"] and max_writes <= 0:
            zero_kinds.append("state_search_single_cut")
        if "state_search_single_cut_erase" in req_info["kinds"] and (
            total_erases <= 0 or not allow_erase_points
        ):
            zero_kinds.append("state_search_single_cut_erase")
    else:
        pc_block = build_point_counts(
            [],
            planned_fault_types=effective_ft_list,
            profile=profile,
        )
        for z_kind in pc_block.get("zero_point_kinds") or []:
            if z_kind not in zero_kinds:
                zero_kinds.append(z_kind)
        planned_ft_names: set[str] = set()
        for wc in effective_ft_list:
            lbl = _fault_type_label(wc)
            planned_ft_names.add(lbl)
            if lbl == "bit_corruption_clustered":
                planned_ft_names.add("bit_corruption")
        for req_ft in req_info["fault_types"]:
            if req_ft not in planned_ft_names and req_ft not in zero_kinds:
                zero_kinds.append(req_ft)

    if zero_kinds and bool(
        getattr(profile.fault_sweep, "require_planned_points_per_kind", False)
    ):
        raise ProfileError(
            "requested fault kind(s) yielded zero planned points: {}".format(
                ", ".join(zero_kinds)
            )
        )

    from replay_cross_check import select_replay_cross_check_cuts

    trace_replay_cross_check_plan = select_replay_cross_check_cuts(
        fault_points=fault_points,
        fault_types_list=effective_ft_list,
        every=getattr(profile.fault_sweep, "trace_replay_cross_check_every", 100),
        config=getattr(profile.fault_sweep, "trace_replay_cross_check", None),
    )

    return FaultPlan(
        fault_points=fault_points,
        fault_types_list=fault_types_list,
        heuristic_summary=heuristic_summary,
        swap_progress_summary=swap_progress_summary,
        security_state_erase_summary=security_state_erase_summary,
        clustered_bit_count=clustered_bit_count,
        first_cut_states_summary=first_cut_states_summary,
        zero_point_fault_kinds=tuple(zero_kinds),
        torn_word_modes=torn_word_modes,
        trace_replay_cross_check_plan=trace_replay_cross_check_plan,
        pre_sample_strategy=pre_sample_strategy,
        pre_sample_write_points=pre_sample_write_points,
        pre_sample_erase_points=pre_sample_erase_points,
        cut_rotation_summary=cut_rotation_summary,
        secondary_stage_bounds=secondary_stage_bounds,
    )

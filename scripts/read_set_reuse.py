# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Read-set outcome cache and verification helpers for recovery state search.

This module runs both under host CPython 3 and inside Renode's IronPython 2.7.
Avoid type annotations, dataclasses, and Python 3-only syntax.
"""

from __future__ import division

import base64
import binascii
import hashlib

from recovery_state import PersistentState, _STATE_CHUNK_SIZE


def merge_byte_spans(spans):
    """Merge overlapping or adjacent (offset, length) byte spans."""
    normalized = []
    for item in spans or ():
        start = int(item[0])
        length = int(item[1])
        if length <= 0:
            continue
        if start < 0:
            length += start
            start = 0
        if length <= 0:
            continue
        normalized.append((start, start + length))
    if not normalized:
        return ()
    normalized.sort()
    merged = []
    cur_start, cur_end = normalized[0]
    for start, end in normalized[1:]:
        if start <= cur_end:
            if end > cur_end:
                cur_end = end
        else:
            merged.append((cur_start, cur_end - cur_start))
            cur_start, cur_end = start, end
    merged.append((cur_start, cur_end - cur_start))
    return tuple(merged)


def subtract_byte_spans(spans, excluded):
    """Return merged (offset, length) spans in ``spans`` not covered by ``excluded``."""
    base = merge_byte_spans(spans)
    if not base:
        return ()
    cut = merge_byte_spans(excluded)
    if not cut:
        return base
    remaining = []
    cut_idx = 0
    cut_len = len(cut)
    for b_start, b_length in base:
        cur = b_start
        b_end = b_start + b_length
        while cut_idx < cut_len:
            c_start, c_length = cut[cut_idx]
            c_end = c_start + c_length
            if c_end <= cur:
                cut_idx += 1
                continue
            if c_start >= b_end:
                break
            if c_start > cur:
                remaining.append((cur, c_start - cur))
            if c_end >= b_end:
                cur = b_end
                break
            cur = c_end
            cut_idx += 1
        if cur < b_end:
            remaining.append((cur, b_end - cur))
    return tuple(remaining)


def format_byte_spans(spans):
    """Format (offset, length) spans as 'start:length' lines for C# trackers."""
    merged = merge_byte_spans(spans)
    if not merged:
        return ""
    return "\n".join("{}:{}".format(int(start), int(length)) for start, length in merged)


def compute_complement_spans(total_length, observed_spans):
    """Return merged (offset, length) spans covering [0, total_length) outside observed_spans."""
    total = int(total_length)
    if total <= 0:
        return ()
    merged = merge_byte_spans(observed_spans)
    if not merged:
        return ()
    comp = []
    cursor = 0
    for start, length in merged:
        s = max(0, min(total, int(start)))
        e = max(s, min(total, int(start) + int(length)))
        if s > cursor:
            comp.append((cursor, s - cursor))
        if e > cursor:
            cursor = e
    if cursor < total:
        comp.append((cursor, total - cursor))
    return tuple(comp)


def compute_immutable_region_digest(
    state, region_name, observed_spans, program_unit=4
):
    """Hash all bytes and uncorrectable marks in region_name outside observed_spans.

    Uses PersistentState's precomputed chunk SHA-256 leaves for full chunks so
    checking an immutable XIP code image outside declared persistent ranges is
    fast and exact.
    """
    region = state.region(region_name)
    comp_spans = compute_complement_spans(region.length, observed_spans)
    hasher = hashlib.sha256()
    hasher.update("immutable:{}:{}".format(region_name, int(region.length)).encode("ascii"))
    chunk_size = region.chunk_size
    leaves = region.levels[0]
    for start, length in comp_spans:
        hasher.update(":S{}:{}".format(int(start), int(length)).encode("ascii"))
        for chunk_idx, in_start, in_end in _split_span_by_chunk(
            start, length, chunk_size
        ):
            chunk = region.chunks[chunk_idx]
            if in_start == 0 and in_end == len(chunk):
                hasher.update(b"L")
                hasher.update(leaves[chunk_idx])
            else:
                hasher.update(
                    "B{}:{}:{}".format(int(chunk_idx), int(in_start), int(in_end)).encode("ascii")
                )
                hasher.update(_to_bytes(chunk[in_start:in_end]))
    if state.uncorrectable_words:
        unit = max(1, int(program_unit))
        comp_units = _units_overlapping_spans(comp_spans, unit)
        outside_marks = sorted(
            int(off)
            for rname, off in state.uncorrectable_words
            if str(rname) == str(region_name) and int(off) in comp_units
        )
        if outside_marks:
            hasher.update(
                ("U:" + ",".join(str(o) for o in outside_marks)).encode("ascii")
            )
    return hasher.hexdigest()


def parse_byte_spans(text):
    """Parse 'start:length' lines emitted by PersistentReadSetTracker."""
    if not text:
        return ()
    spans = []
    for raw_line in str(text).splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        start_s, length_s = line.split(":", 1)
        start = int(start_s.strip(), 0)
        length = int(length_s.strip(), 0)
        if length > 0:
            spans.append((start, length))
    return merge_byte_spans(spans)


def _align_down(value, unit):
    unit = max(1, int(unit))
    return (int(value) // unit) * unit


def _units_overlapping_spans(spans, program_unit):
    unit = max(1, int(program_unit))
    units = set()
    for start, length in spans or ():
        if length <= 0:
            continue
        first = _align_down(start, unit)
        last = _align_down(start + length - 1, unit)
        pos = first
        while pos <= last:
            units.add(pos)
            pos += unit
    return frozenset(units)


def _split_span_by_chunk(start, length, chunk_size):
    """Yield (chunk_idx, in_chunk_start, in_chunk_end) slices."""
    end = start + length
    pos = start
    while pos < end:
        chunk_idx = pos // chunk_size
        in_start = pos % chunk_size
        take = min(end - pos, chunk_size - in_start)
        yield chunk_idx, in_start, in_start + take
        pos += take


def _to_bytes(value):
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    return bytes(bytearray(value))


def _diff_bytes_spans(pre_bytes, post_bytes, extra_written_spans=()):
    """Return sorted contiguous (offset, post_slice_bytes) for all changed or written bytes."""
    n = min(len(pre_bytes), len(post_bytes))
    changed_spans = []
    pos = 0
    while pos < n:
        if pre_bytes[pos] != post_bytes[pos]:
            start = pos
            pos += 1
            while pos < n and pre_bytes[pos] != post_bytes[pos]:
                pos += 1
            changed_spans.append((start, pos - start))
        else:
            pos += 1
    if len(post_bytes) > n:
        changed_spans.append((n, len(post_bytes) - n))
    all_spans = merge_byte_spans(list(changed_spans) + list(extra_written_spans or ()))
    writes = []
    for start, length in all_spans:
        end = min(len(post_bytes), start + length)
        if end > start:
            writes.append((int(start), _to_bytes(post_bytes[start:end])))
    return tuple(writes)


def compute_state_delta_from_bytes(
    pre_state,
    post_bytes_by_region,
    post_uncorrectable_words=(),
    post_persistent_values=None,
    written_spans_by_region=None,
    program_unit=4,
    pre_bytes_by_region=None,
):
    """Compute a sound state delta from pre_state to post-boot raw bytes/marks.

    Every byte that changed OR appears in written_spans_by_region is recorded in
    the delta so same-value overwrites still produce exact post-boot bytes when
    applied to a different candidate state that matched on the read set.
    """
    written_spans_by_region = written_spans_by_region or {}
    pre_bytes_map = pre_bytes_by_region or pre_state.materialize()
    writes_by_region = {}
    written_units = set()
    unit = max(1, int(program_unit))

    for region_obj in pre_state.regions:
        region_name = region_obj.name
        pre_raw = _to_bytes(pre_bytes_map[region_name])
        post_raw = _to_bytes(post_bytes_by_region[region_name])
        extra = merge_byte_spans(written_spans_by_region.get(region_name) or ())
        writes = _diff_bytes_spans(pre_raw, post_raw, extra)
        if writes:
            writes_by_region[region_name] = writes
            for start, data in writes:
                for u in _units_overlapping_spans(((start, len(data)),), unit):
                    written_units.add((region_name, u))

    pre_marks = set(
        (str(r), int(o)) for r, o in (pre_state.uncorrectable_words or ())
    )
    post_marks = set(
        (str(r), int(o)) for r, o in (post_uncorrectable_words or ())
    )
    cleared_marks = sorted((pre_marks - post_marks) | (written_units - post_marks))
    added_marks = sorted((post_marks - pre_marks) | (post_marks & written_units))

    pre_vals = dict(pre_state.persistent_values or ())
    if post_persistent_values is None:
        post_vals = dict(pre_vals)
    elif isinstance(post_persistent_values, dict):
        post_vals = dict(
            (str(k), _to_bytes(v))
            for k, v in post_persistent_values.items()
        )
    else:
        post_vals = dict(
            (str(k), _to_bytes(v))
            for k, v in post_persistent_values
        )
    updated_vals = {}
    for k, v in sorted(post_vals.items()):
        if pre_vals.get(k) != v:
            updated_vals[k] = v
    removed_vals = tuple(sorted(set(pre_vals.keys()) - set(post_vals.keys())))

    return {
        "writes_by_region": writes_by_region,
        "cleared_uncorrectable_words": tuple(cleared_marks),
        "added_uncorrectable_words": tuple(added_marks),
        "updated_persistent_values": updated_vals,
        "removed_persistent_values": removed_vals,
    }


def compute_state_delta(
    pre_state, post_state, written_spans_by_region=None, program_unit=4
):
    """Compute a sound state delta between two PersistentState objects."""
    if (
        pre_state is post_state
        and not written_spans_by_region
    ):
        return {
            "writes_by_region": {},
            "cleared_uncorrectable_words": (),
            "added_uncorrectable_words": (),
            "updated_persistent_values": {},
            "removed_persistent_values": (),
        }
    return compute_state_delta_from_bytes(
        pre_state,
        post_state.materialize(),
        post_uncorrectable_words=post_state.uncorrectable_words,
        post_persistent_values=post_state.persistent_values,
        written_spans_by_region=written_spans_by_region,
        program_unit=program_unit,
    )


def apply_state_delta(state, delta):
    """Apply a state delta produced by compute_state_delta to candidate state."""
    if not delta:
        return state
    updated = state
    writes_by_region = delta.get("writes_by_region") or {}
    for region_name in sorted(writes_by_region.keys()):
        writes = writes_by_region[region_name]
        if writes:
            updated = updated.write_many(region_name, writes)
    cleared = set(delta.get("cleared_uncorrectable_words") or ())
    added = set(delta.get("added_uncorrectable_words") or ())
    new_marks = (set(updated.uncorrectable_words or ()) - cleared) | added
    new_vals = dict(updated.persistent_values or ())
    for name in delta.get("removed_persistent_values") or ():
        new_vals.pop(name, None)
    for name, value in (delta.get("updated_persistent_values") or {}).items():
        new_vals[str(name)] = _to_bytes(value)
    if (
        frozenset(new_marks) != updated.uncorrectable_words
        or new_vals != dict(updated.persistent_values or ())
    ):
        updated = PersistentState(
            updated.regions,
            uncorrectable_words=new_marks,
            persistent_values=new_vals,
        )
    return updated


def _serialize_delta(delta):
    if not delta:
        return None
    writes = {}
    for region_name, items in sorted((delta.get("writes_by_region") or {}).items()):
        writes[str(region_name)] = [
            [int(offset), base64.b64encode(_to_bytes(data)).decode("ascii")]
            for offset, data in items
        ]
    return {
        "writes_by_region": writes,
        "cleared_uncorrectable_words": [
            [str(r), int(o)]
            for r, o in (delta.get("cleared_uncorrectable_words") or ())
        ],
        "added_uncorrectable_words": [
            [str(r), int(o)]
            for r, o in (delta.get("added_uncorrectable_words") or ())
        ],
        "updated_persistent_values": dict(
            (str(k), base64.b64encode(_to_bytes(v)).decode("ascii"))
            for k, v in sorted((delta.get("updated_persistent_values") or {}).items())
        ),
        "removed_persistent_values": list(
            delta.get("removed_persistent_values") or ()
        ),
    }


def _deserialize_delta(raw):
    if not raw or not isinstance(raw, dict):
        return None
    writes = {}
    for region_name, items in (raw.get("writes_by_region") or {}).items():
        writes[str(region_name)] = tuple(
            (int(offset), base64.b64decode(str(data_b64)))
            for offset, data_b64 in items
        )
    return {
        "writes_by_region": writes,
        "cleared_uncorrectable_words": tuple(
            (str(r), int(o))
            for r, o in (raw.get("cleared_uncorrectable_words") or ())
        ),
        "added_uncorrectable_words": tuple(
            (str(r), int(o))
            for r, o in (raw.get("added_uncorrectable_words") or ())
        ),
        "updated_persistent_values": dict(
            (str(k), base64.b64decode(str(v_b64)))
            for k, v_b64 in (raw.get("updated_persistent_values") or {}).items()
        ),
        "removed_persistent_values": tuple(
            str(k) for k in (raw.get("removed_persistent_values") or ())
        ),
    }


class ReadSetEntry(object):
    """Recorded read set and outcome deltas for one booted donor state."""

    def __init__(
        self,
        donor_index,
        donor_identity,
        stimulus_setup_key,
        spans_by_region,
        chunk_checks,
        read_units_by_region,
        expected_uncorrectable_in_read,
        expected_persistent_values,
        read_byte_count,
        has_recovery_trace=True,
        final_state_delta=None,
        trace_base_delta=None,
        program_unit=4,
    ):
        self.donor_index = int(donor_index)
        self.donor_identity = str(donor_identity)
        self.stimulus_setup_key = stimulus_setup_key
        self.spans_by_region = dict(
            (str(r), tuple((int(s), int(l)) for s, l in spans))
            for r, spans in spans_by_region.items()
        )
        self.chunk_checks = tuple(chunk_checks)
        self.read_units_by_region = dict(
            (str(r), frozenset(units))
            for r, units in read_units_by_region.items()
        )
        self.expected_uncorrectable_in_read = frozenset(expected_uncorrectable_in_read)
        self.expected_persistent_values = dict(expected_persistent_values or {})
        self.read_byte_count = int(read_byte_count)
        self.has_recovery_trace = bool(has_recovery_trace)
        self.final_state_delta = final_state_delta
        self.trace_base_delta = trace_base_delta
        self.program_unit = max(1, int(program_unit))

    @classmethod
    def from_donor_state(
        cls,
        donor_index,
        donor_state,
        stimulus_setup_key,
        spans_by_region,
        has_recovery_trace=True,
        final_state_delta=None,
        trace_base_delta=None,
        program_unit=4,
    ):
        normalized_spans = {}
        chunk_checks = []
        read_units_by_region = {}
        total_bytes = 0
        unit = max(1, int(program_unit))

        for region_name in sorted((spans_by_region or {}).keys()):
            spans = merge_byte_spans(spans_by_region[region_name])
            if not spans:
                continue
            region = donor_state.region(region_name)
            clamped = []
            for start, length in spans:
                end = min(region.length, start + length)
                if end > start:
                    clamped.append((start, end - start))
            if not clamped:
                continue
            clamped_tuple = tuple(clamped)
            normalized_spans[region_name] = clamped_tuple
            read_units_by_region[region_name] = _units_overlapping_spans(
                clamped_tuple, unit
            )
            chunk_size = region.chunk_size
            leaves = region.levels[0]
            for start, length in clamped_tuple:
                total_bytes += length
                for chunk_idx, in_start, in_end in _split_span_by_chunk(
                    start, length, chunk_size
                ):
                    chunk = region.chunks[chunk_idx]
                    if in_start == 0 and in_end == len(chunk):
                        chunk_checks.append(
                            (region_name, chunk_idx, in_start, in_end, chunk, leaves[chunk_idx])
                        )
                    else:
                        chunk_checks.append(
                            (region_name, chunk_idx, in_start, in_end, chunk[in_start:in_end], None)
                        )

        expected_marks = frozenset(
            (str(r), int(o))
            for r, o in (donor_state.uncorrectable_words or ())
            if int(o) in read_units_by_region.get(str(r), ())
        )
        return cls(
            donor_index=donor_index,
            donor_identity=donor_state.identity_hex(),
            stimulus_setup_key=stimulus_setup_key,
            spans_by_region=normalized_spans,
            chunk_checks=chunk_checks,
            read_units_by_region=read_units_by_region,
            expected_uncorrectable_in_read=expected_marks,
            expected_persistent_values=dict(donor_state.persistent_values or {}),
            read_byte_count=total_bytes,
            has_recovery_trace=has_recovery_trace,
            final_state_delta=final_state_delta,
            trace_base_delta=trace_base_delta,
            program_unit=unit,
        )

    def matches(self, candidate_state):
        if dict(candidate_state.persistent_values or ()) != self.expected_persistent_values:
            return False
        cand_marks = candidate_state.uncorrectable_words
        if cand_marks or self.expected_uncorrectable_in_read:
            cand_in_read = frozenset(
                (str(r), int(o))
                for r, o in (cand_marks or ())
                if int(o) in self.read_units_by_region.get(str(r), ())
            )
            if cand_in_read != self.expected_uncorrectable_in_read:
                return False
        regions_by_name = dict((r.name, r) for r in candidate_state.regions)
        for region_name, chunk_idx, in_start, in_end, expected_bytes, expected_leaf in self.chunk_checks:
            region = regions_by_name.get(region_name)
            if region is None or chunk_idx >= len(region.chunks):
                return False
            if expected_leaf is not None:
                if region.levels[0][chunk_idx] != expected_leaf:
                    return False
            else:
                if region.chunks[chunk_idx][in_start:in_end] != expected_bytes:
                    return False
        return True

    def serialize(self):
        return {
            "donor_index": self.donor_index,
            "donor_identity": self.donor_identity,
            "stimulus_setup_key": self.stimulus_setup_key,
            "spans_by_region": dict(
                (r, [[s, l] for s, l in spans])
                for r, spans in sorted(self.spans_by_region.items())
            ),
            "chunk_checks": [
                [
                    region_name,
                    int(chunk_idx),
                    int(in_start),
                    int(in_end),
                    base64.b64encode(_to_bytes(expected_bytes)).decode("ascii"),
                    None if expected_leaf is None else binascii.hexlify(expected_leaf).decode("ascii"),
                ]
                for region_name, chunk_idx, in_start, in_end, expected_bytes, expected_leaf in self.chunk_checks
            ],
            "expected_uncorrectable_in_read": [
                [str(r), int(o)]
                for r, o in sorted(self.expected_uncorrectable_in_read)
            ],
            "expected_persistent_values": dict(
                (str(k), base64.b64encode(_to_bytes(v)).decode("ascii"))
                for k, v in sorted(self.expected_persistent_values.items())
            ),
            "read_byte_count": self.read_byte_count,
            "has_recovery_trace": self.has_recovery_trace,
            "final_state_delta": _serialize_delta(self.final_state_delta),
            "trace_base_delta": _serialize_delta(self.trace_base_delta),
            "program_unit": self.program_unit,
        }

    @classmethod
    def deserialize(cls, raw):
        unit = max(1, int(raw.get("program_unit", 4)))
        spans_by_region = dict(
            (str(r), tuple((int(s), int(l)) for s, l in spans))
            for r, spans in (raw.get("spans_by_region") or {}).items()
        )
        read_units_by_region = dict(
            (r, _units_overlapping_spans(spans, unit))
            for r, spans in spans_by_region.items()
        )
        chunk_checks = [
            (
                str(item[0]),
                int(item[1]),
                int(item[2]),
                int(item[3]),
                base64.b64decode(str(item[4])),
                None if item[5] is None else binascii.unhexlify(str(item[5])),
            )
            for item in (raw.get("chunk_checks") or ())
        ]
        return cls(
            donor_index=int(raw["donor_index"]),
            donor_identity=str(raw["donor_identity"]),
            stimulus_setup_key=raw.get("stimulus_setup_key"),
            spans_by_region=spans_by_region,
            chunk_checks=chunk_checks,
            read_units_by_region=read_units_by_region,
            expected_uncorrectable_in_read=frozenset(
                (str(r), int(o))
                for r, o in (raw.get("expected_uncorrectable_in_read") or ())
            ),
            expected_persistent_values=dict(
                (str(k), base64.b64decode(str(v)))
                for k, v in (raw.get("expected_persistent_values") or {}).items()
            ),
            read_byte_count=int(raw.get("read_byte_count", 0)),
            has_recovery_trace=bool(raw.get("has_recovery_trace", True)),
            final_state_delta=_deserialize_delta(raw.get("final_state_delta")),
            trace_base_delta=_deserialize_delta(raw.get("trace_base_delta")),
            program_unit=unit,
        )


class ReadSetCache(object):
    """Deterministic cache of donor read sets keyed by stimulus/setup."""

    def __init__(self, max_entries=4096, program_unit=4):
        self.max_entries = max(1, int(max_entries))
        self.program_unit = max(1, int(program_unit))
        self._buckets = {}
        self._total_entries = 0
        self._recorded_keys = set()

    @property
    def entry_count(self):
        return self._total_entries

    def record(
        self,
        donor_index,
        donor_state,
        stimulus_setup_key,
        spans_by_region,
        has_recovery_trace=True,
        final_state_delta=None,
        trace_base_delta=None,
    ):
        if self._total_entries >= self.max_entries:
            return None
        dedup_key = (
            stimulus_setup_key,
            donor_state.identity_hex(),
            bool(has_recovery_trace),
        )
        if dedup_key in self._recorded_keys:
            return None
        entry = ReadSetEntry.from_donor_state(
            donor_index=donor_index,
            donor_state=donor_state,
            stimulus_setup_key=stimulus_setup_key,
            spans_by_region=spans_by_region,
            has_recovery_trace=has_recovery_trace,
            final_state_delta=final_state_delta,
            trace_base_delta=trace_base_delta,
            program_unit=self.program_unit,
        )
        self._buckets.setdefault(stimulus_setup_key, []).append(entry)
        self._recorded_keys.add(dedup_key)
        self._total_entries += 1
        return entry

    def lookup(self, candidate_state, stimulus_setup_key, require_recovery_trace=False):
        entries = self._buckets.get(stimulus_setup_key)
        if not entries:
            return None
        for entry in entries:
            if require_recovery_trace and not entry.has_recovery_trace:
                continue
            if entry.matches(candidate_state):
                return entry
        return None

    def serialize(self):
        all_entries = []
        for key in sorted(self._buckets.keys(), key=lambda item: str(item)):
            for entry in self._buckets[key]:
                all_entries.append(entry.serialize())
        return {
            "max_entries": self.max_entries,
            "program_unit": self.program_unit,
            "entries": all_entries,
        }

    @classmethod
    def deserialize(cls, raw):
        if not raw or not isinstance(raw, dict):
            return cls()
        cache = cls(
            max_entries=int(raw.get("max_entries", 4096)),
            program_unit=int(raw.get("program_unit", 4)),
        )
        for item in raw.get("entries") or ():
            entry = ReadSetEntry.deserialize(item)
            key = entry.stimulus_setup_key
            if isinstance(key, list):
                key = tuple(key)
                entry.stimulus_setup_key = key
            cache._buckets.setdefault(key, []).append(entry)
            cache._recorded_keys.add(
                (key, entry.donor_identity, bool(entry.has_recovery_trace))
            )
            cache._total_entries += 1
        return cache


def _canonical_cycle_summary(cycles):
    if not isinstance(cycles, (list, tuple)):
        return None
    normalized = []
    for item in cycles:
        if not isinstance(item, dict):
            normalized.append(item)
            continue
        normalized.append({
            "cycle": item.get("cycle"),
            "boot_outcome": item.get("boot_outcome"),
            "boot_slot": item.get("boot_slot"),
            "reset_kind": item.get("reset_kind"),
            "semantic_state": item.get("semantic_state"),
            "infrastructure_error": bool(item.get("infrastructure_error", False)),
        })
    return normalized


def _canonical_operation_signature(op):
    kind = str(op.get("kind") or "")
    region = str(op.get("region", "nvm"))
    offset = int(op.get("offset", 0))
    if kind == "erase":
        return (kind, region, offset, int(op.get("erase_size", 0)))
    return (
        kind,
        region,
        offset,
        int(op.get("width", 0)),
        int(op.get("completed_value", op.get("value", 0))),
    )


def compare_read_set_verification(
    donor_result,
    donor_operations,
    expected_final_state,
    actual_result,
    actual_operations,
    actual_final_state,
    check_operations=True,
):
    """Compare a reused donor prediction against a live verification boot."""
    differences = []
    for field in (
        "boot_outcome",
        "boot_slot",
        "fault_class",
        "infrastructure_error",
    ):
        expected_val = donor_result.get(field)
        actual_val = actual_result.get(field)
        if field == "infrastructure_error":
            expected_val = bool(expected_val)
            actual_val = bool(actual_val)
        if expected_val != actual_val:
            differences.append({
                "field": field,
                "expected": expected_val,
                "observed": actual_val,
            })

    for probe_field in ("fault_semantic_state", "semantic_state"):
        if donor_result.get(probe_field) != actual_result.get(probe_field):
            differences.append({
                "field": probe_field,
                "expected": donor_result.get(probe_field),
                "observed": actual_result.get(probe_field),
            })

    donor_cycles = _canonical_cycle_summary(donor_result.get("boot_cycles"))
    actual_cycles = _canonical_cycle_summary(actual_result.get("boot_cycles"))
    if donor_cycles != actual_cycles:
        differences.append({
            "field": "boot_cycles",
            "expected": donor_cycles,
            "observed": actual_cycles,
        })

    if check_operations and donor_operations is not None and actual_operations is not None:
        donor_sigs = [_canonical_operation_signature(op) for op in donor_operations]
        actual_sigs = [_canonical_operation_signature(op) for op in actual_operations]
        if donor_sigs != actual_sigs:
            first_diff = None
            for idx in range(min(len(donor_sigs), len(actual_sigs))):
                if donor_sigs[idx] != actual_sigs[idx]:
                    first_diff = {
                        "index": idx,
                        "expected": list(donor_sigs[idx]),
                        "observed": list(actual_sigs[idx]),
                    }
                    break
            differences.append({
                "field": "recovery_operations",
                "expected_count": len(donor_sigs),
                "observed_count": len(actual_sigs),
                "first_difference": first_diff,
            })

    if expected_final_state is not None and actual_final_state is not None:
        if expected_final_state.identity_hex() != actual_final_state.identity_hex():
            detail = {
                "field": "final_persistent_state",
                "expected_identity": expected_final_state.identity_hex(),
                "observed_identity": actual_final_state.identity_hex(),
            }
            exp_map = expected_final_state.materialize()
            act_map = actual_final_state.materialize()
            for rname in sorted(set(exp_map.keys()) | set(act_map.keys())):
                eb = _to_bytes(exp_map.get(rname, b""))
                ab = _to_bytes(act_map.get(rname, b""))
                if eb != ab:
                    limit = min(len(eb), len(ab))
                    diff_off = limit
                    for i in range(limit):
                        if eb[i] != ab[i]:
                            diff_off = i
                            break
                    detail["first_byte_difference"] = {
                        "region": rname,
                        "offset": diff_off,
                        "expected": None if diff_off >= len(eb) else ("0x{:02X}".format(bytearray(eb)[diff_off])),
                        "observed": None if diff_off >= len(ab) else ("0x{:02X}".format(bytearray(ab)[diff_off])),
                    }
                    break
            if expected_final_state.uncorrectable_words != actual_final_state.uncorrectable_words:
                detail["expected_uncorrectable_words"] = sorted(
                    [r, int(o)] for r, o in expected_final_state.uncorrectable_words
                )
                detail["observed_uncorrectable_words"] = sorted(
                    [r, int(o)] for r, o in actual_final_state.uncorrectable_words
                )
            differences.append(detail)

    if differences:
        return {"matched": False, "differences": differences}
    return {"matched": True}

# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Pure helpers for deterministic recovery-state exploration."""

from __future__ import division

import binascii
import copy
import hashlib
import heapq
from array import array
from bisect import bisect_left, bisect_right
from collections import defaultdict, deque

from recovery_trace_comparison import RecoveryTraceMismatch
from recovery_checkpoint import SnapshotWriter, restore_snapshots, validate_checkpoint
from chain_keys import (
    TraceKeys,
    canonical,
    entry_id as chain_entry_id,
    normalize_key_driver_functions,
)
from recovery_state import (
    normalize_trace,
    apply_completed_operation,
    apply_interrupted_operation,
)
from compact_trace import CompactTrace, compact_trace, normalize_compact_trace
from read_set_reuse import (
    ReadSetCache,
    apply_state_delta,
    compute_state_delta,
    compare_read_set_verification,
)

_VIRTUAL_PARENT_BASE = 1000000000


class RecoverySearchError(ValueError):
    pass


SUPPORTED_SEARCH_ORDERS = ("breadth_first", "coverage_guided", "best_first", "write_site")
DEFERRED_REPLAY_REASONS = ("replay_entry_limit", "replay_wall_time_limit")
# ``reason`` of a ``budget_exhausted`` replay record whose boot before the
# entry's last cut was cut off by the per-boot point budget.
POINT_BUDGET_REPLAY_REASON = "point_budget_exceeded"
STOPPED_REASONS = (
    "complete",
    "replay_complete",
    "plan_complete",
    "max_wall_time_s",
    "max_new_states",
    "coverage_plateau",
    "point_budget_exceeded",
    "determinism_preflight",
    "first_cut_selection_error",
    "in_progress",
    "recovery_state_cross_check_mismatch",
    "recovery_state_read_set_mismatch",
    "recovery_state_determinism_preflight",
    "recovery_coverage_parity",
    "recovery_state_cross_check_cut_not_reached",
)
# Orders that may boot a deeper state before a shallower one.
GENERATION_INTERLEAVING_ORDERS = ("best_first", "write_site")
REGION_TIERS = ("metadata", "boundary", "bulk")
_FRONTIER_PROJECTION_MAX_STEPS = 4096
_FRONTIER_PROJECTION_MAX_SECONDS = 2.0

try:
    _string_types = (basestring,)
except NameError:
    _string_types = (str,)

try:
    _integer_types = (int, long)
except NameError:
    _integer_types = (int,)


def _is_int(value):
    return isinstance(value, _integer_types) and not isinstance(value, bool)


def _normalize_coverage_unit(unit):
    if _is_int(unit):
        return int(unit) & ~1
    text = str(unit).strip()
    if not text:
        raise RecoverySearchError("coverage unit must not be empty")
    try:
        return int(text, 0) & ~1
    except ValueError:
        return text


def _coverage_signature(units):
    digest = hashlib.sha256()
    digest.update(b"tardigrade-recovery-search-cov-v1\0")
    for item in sorted((str(u) for u in (units or ()))):
        digest.update(item.encode("utf-8"))
        digest.update(b"\0")
    return binascii.hexlify(digest.digest()).decode("ascii")


def _deserialize_signature(raw_sig):
    if not raw_sig:
        return ()
    if isinstance(raw_sig, _string_types):
        return str(raw_sig)
    if (
        isinstance(raw_sig, (list, tuple))
        and len(raw_sig) == 64
        and all(
            isinstance(ch, _string_types)
            and len(ch) == 1
            and ch in "0123456789abcdefABCDEF"
            for ch in raw_sig
        )
    ):
        return "".join(str(ch) for ch in raw_sig)
    return tuple(_normalize_coverage_unit(u) for u in raw_sig)


def _extract_result_coverage_units(result):
    if not isinstance(result, dict):
        return None
    cov = result.get("recovery_coverage")
    if isinstance(cov, dict) and "executed_pcs" in cov:
        return cov.get("executed_pcs")
    signals = result.get("signals")
    if isinstance(signals, dict) and "recovery_coverage_pcs" in signals:
        return signals.get("recovery_coverage_pcs")
    return None


def _byte_value(value):
    if isinstance(value, _string_types):
        if len(value) != 1:
            raise RecoverySearchError("persistent byte value is not one character")
        return ord(value)
    return int(value) & 0xFF


def _hex_value(value):
    return "".join("{:02x}".format(_byte_value(item)) for item in value)


def search_cut_paths(row):
    search = row["recovery_state_search"]
    chains = [search["chain"]] + search.get("equivalent_chains", [])
    return [tuple((cut["operation_index"], cut["fault_type"]) for cut in chain["cuts"])
            for chain in chains]


def _final_cut_address(row):
    try:
        return int(str(row.get("fault_address") or "0"), 0)
    except Exception:
        return 0


def passing_siblings(records):
    """Match canonical failures to passing paths in the same parent and index domain."""
    if not any(status == "failure" for _, _, status in records):
        return
    parents = {}
    for row, paths, _ in records:
        state = (row.get("recovery_state_search") or {}).get("state_identity")
        if state:
            for path in paths:
                parents[path] = state

    def group(row, path):
        search = bool(row.get("recovery_state_search"))
        prefix = path[:-1]
        parent = parents.get(prefix, prefix) if search else prefix
        return search, parent, path[-1][1]

    passed = defaultdict(dict)
    multi_cut_passed = []
    for row, paths, status in records:
        if status == "pass":
            for path in paths:
                passed[group(row, path)][path[-1][0]] = row
                if len(path) >= 2:
                    multi_cut_passed.append((bool(row.get("recovery_state_search")), path, row))
    indices = dict((key, sorted(rows)) for key, rows in passed.items())
    for row, paths, status in records:
        if status != "failure":
            continue
        path = paths[0]
        key = group(row, path)
        index = path[-1][0]
        ordered = indices.get(key, [])
        pos = bisect_left(ordered, index)
        nearby = [i for i in ordered[max(0, pos - 1):pos + 2] if i != index]
        chosen = min(nearby, key=lambda i: (abs(i - index), i)) if nearby else None
        if chosen is not None:
            yield row, passed[key].get(chosen), chosen
            continue
        if len(path) >= 2:
            search = bool(row.get("recovery_state_search"))
            row_addr = _final_cut_address(row)
            candidates = [
                (cand_path, cand_row)
                for cand_search, cand_path, cand_row in multi_cut_passed
                if cand_search == search
                and len(cand_path) == len(path)
                and cand_path[:-2] == path[:-2]
                and cand_path[-2][1] == path[-2][1]
                and cand_path[-1][1] == path[-1][1]
                and cand_path != path
            ]
            if candidates:
                best_path, best_row = min(
                    candidates,
                    key=lambda item: (
                        abs(item[0][-2][0] - path[-2][0]),
                        item[0][-2][0],
                        0 if (row_addr and _final_cut_address(item[1]) == row_addr) else 1,
                        abs(item[0][-1][0] - index),
                        item[0][-1][0],
                    ),
                )
                yield row, best_row, best_path[-1][0]
                continue
        yield row, None, None


DEFAULT_STATE_COMPARISON_MAX_RANGES = 64
DEFAULT_STATE_COMPARISON_MAX_PREVIEW_BYTES = 64


def bound_state_comparison(
    comparison,
    max_ranges=DEFAULT_STATE_COMPARISON_MAX_RANGES,
    max_preview_bytes=DEFAULT_STATE_COMPARISON_MAX_PREVIEW_BYTES,
):
    """Cap ``comparison['ranges']`` and hex previews in-place before attribution."""
    if not isinstance(comparison, dict):
        return comparison
    ranges = comparison.get("ranges")
    if not isinstance(ranges, list) or not ranges:
        return comparison
    max_r = max(1, int(max_ranges))
    max_hex_chars = max(2, int(max_preview_bytes) * 2)
    existing_total_ranges = comparison.get("total_ranges")
    existing_total_bytes = comparison.get("total_differing_bytes")
    existing_truncated = bool(comparison.get("truncated", False))

    computed_total_ranges = len(ranges)
    computed_total_bytes = 0
    for span in ranges:
        if not isinstance(span, dict):
            continue
        raw_len = span.get("length")
        if isinstance(raw_len, int) and not isinstance(raw_len, bool) and raw_len > 0:
            computed_total_bytes += raw_len
        else:
            computed_total_bytes += len(str(span.get("failing_hex") or "")) // 2

    truncated = existing_truncated
    if len(ranges) > max_r:
        ranges = ranges[:max_r]
        comparison["ranges"] = ranges
        truncated = True

    for span in ranges:
        if not isinstance(span, dict):
            continue
        f_hex = str(span.get("failing_hex") or "")
        p_hex = str(span.get("passing_hex") or "")
        if len(f_hex) > max_hex_chars or len(p_hex) > max_hex_chars:
            full_len = max(len(f_hex), len(p_hex)) // 2
            span.setdefault("length", full_len)
            span["failing_hex"] = f_hex[:max_hex_chars]
            span["passing_hex"] = p_hex[:max_hex_chars]
            span["hex_truncated"] = True
            truncated = True

    if existing_total_ranges is None or truncated:
        comparison["total_ranges"] = (
            max(int(existing_total_ranges), computed_total_ranges)
            if isinstance(existing_total_ranges, int)
            and not isinstance(existing_total_ranges, bool)
            else computed_total_ranges
        )
    if existing_total_bytes is None or truncated:
        comparison["total_differing_bytes"] = (
            max(int(existing_total_bytes), computed_total_bytes)
            if isinstance(existing_total_bytes, int)
            and not isinstance(existing_total_bytes, bool)
            else computed_total_bytes
        )
    if "truncated" not in comparison or truncated:
        comparison["truncated"] = bool(truncated)
    return comparison


def compare_persistent_states(
    failing,
    passing,
    max_ranges=DEFAULT_STATE_COMPARISON_MAX_RANGES,
    max_preview_bytes=DEFAULT_STATE_COMPARISON_MAX_PREVIEW_BYTES,
):
    """Compare the actual pre-recovery states retained by the explorer."""
    max_r = max(1, int(max_ranges))
    max_preview = max(1, int(max_preview_bytes))
    kept_ranges = []
    totals = [0, 0]

    def _record_run(left_region, right_region, run_start, run_end):
        run_len = run_end - run_start
        if run_len <= 0:
            return
        totals[0] += 1
        totals[1] += run_len
        if len(kept_ranges) < max_r:
            kept_ranges.append((left_region, right_region, run_start, run_end))

    for left in failing.regions:
        right = passing.region(left.name)
        if (left.base_address, left.length) != (right.base_address, right.length):
            raise RecoverySearchError("sibling states have incompatible region geometry")
        start = None
        for index, (bad, good) in enumerate(zip(left.chunks, right.chunks)):
            offset = index * left.chunk_size
            if bad == good:
                if start is not None:
                    _record_run(left, right, start, offset)
                    start = None
                continue
            for i in range(len(bad)):
                if bad[i] != good[i]:
                    if start is None:
                        start = offset + i
                elif start is not None:
                    _record_run(left, right, start, offset + i)
                    start = None
        if start is not None:
            _record_run(left, right, start, left.length)

    def addresses(state, marks):
        return ["0x{:08X}".format(state.region(name).base_address + offset)
                for name, offset in sorted(marks)]

    any_hex_truncated = False
    serialized_ranges = []
    for left, right, start, end in kept_ranges:
        byte_len = end - start
        preview_len = min(byte_len, max_preview)
        span = {
            "region": left.name,
            "address": "0x{:08X}".format(left.base_address + start),
            "failing_hex": binascii.hexlify(left.read(start, preview_len)).decode("ascii"),
            "passing_hex": binascii.hexlify(right.read(start, preview_len)).decode("ascii"),
        }
        if preview_len < byte_len:
            span["length"] = byte_len
            span["hex_truncated"] = True
            any_hex_truncated = True
        serialized_ranges.append(span)

    total_ranges, total_differing_bytes = totals[0], totals[1]
    truncated = (total_ranges > len(kept_ranges)) or any_hex_truncated
    bad_values, good_values = dict(failing.persistent_values), dict(passing.persistent_values)
    return {
        "status": "compared_persistent_state",
        "ranges": serialized_ranges,
        "total_ranges": total_ranges,
        "total_differing_bytes": total_differing_bytes,
        "truncated": truncated,
        "uncorrectable_only_in_failing": addresses(failing, failing.uncorrectable_words - passing.uncorrectable_words),
        "uncorrectable_only_in_passing": addresses(passing, passing.uncorrectable_words - failing.uncorrectable_words),
        "persistent_values": [
            {"name": name,
             "failing_hex": _hex_value(bad_values[name]) if name in bad_values else None,
             "passing_hex": _hex_value(good_values[name]) if name in good_values else None}
            for name in sorted(set(bad_values) | set(good_values))
            if bad_values.get(name) != good_values.get(name)
        ],
    }


def select_first_cuts(total_writes, first_cuts):
    total_writes = max(0, int(total_writes))
    config = first_cuts or {}
    mode = str(config.get("mode", "quick")).strip().lower()
    excluded = 0
    if mode == "quick":
        if total_writes <= 3:
            selected = list(range(total_writes))
        else:
            selected = sorted(set((0, total_writes // 2, total_writes - 1)))
    elif mode in ("all", "distinct_states"):
        selected = list(range(total_writes))
    elif mode == "ranges":
        selected_set = set()
        for item in config.get("ranges", []):
            start = int(item["start"])
            end = int(item["end"])
            for index in range(start, end + 1):
                if index < total_writes:
                    selected_set.add(index)
                else:
                    excluded += 1
        selected = sorted(selected_set)
    else:
        raise RecoverySearchError("unknown first-cut mode {!r}".format(mode))
    return selected, excluded


def select_first_cut_operations(operations, first_cuts):
    """Select typed first cuts from the write and erase trace domains."""
    config = first_cuts or {}
    fault_types = config.get("fault_types") or ("power_loss",)
    kinds = []
    for fault_type in fault_types:
        normalized = str(fault_type).strip().lower()
        if normalized == "power_loss":
            kind = "write"
        elif normalized == "interrupted_erase":
            kind = "erase"
        else:
            raise RecoverySearchError(
                "unsupported first-cut fault type {!r}".format(fault_type)
            )
        if kind not in kinds:
            kinds.append(kind)

    if str(config.get("mode", "quick")).strip().lower() == "keys":
        requested = config.get("keys") or ()
        if not isinstance(requested, (list, tuple)) or not requested:
            raise RecoverySearchError("key first-cut selection requires at least one key")
        driver_functions = tuple(config.get("driver_functions") or ())
        trace_keys = TraceKeys(
            [operation.get("corpus_key") for operation in operations]
        )
        selected = []
        for position, key in enumerate(requested):
            if not isinstance(key, dict):
                raise RecoverySearchError(
                    "first-cut key {} is not a mapping".format(position)
                )
            lookup_key = (
                normalize_key_driver_functions(key, driver_functions)
                if driver_functions
                else key
            )
            resolution = trace_keys.resolve(lookup_key)
            status = str(resolution.get("status") or "not_found")
            if status != "exact":
                detail = resolution.get("reason")
                if not detail and resolution.get("differences"):
                    detail = "differences: {}".format(
                        ", ".join(str(item) for item in resolution["differences"])
                    )
                raise RecoverySearchError(
                    "first-cut key {} resolved as {}{}; exact call-context "
                    "resolution is required".format(
                        position,
                        status,
                        ": " + str(detail) if detail else "",
                    )
                )
            observed = resolution["observed"]
            kind = str(observed["kind"])
            if kind not in kinds:
                raise RecoverySearchError(
                    "first-cut key {} resolves to {}, but that operation domain "
                    "is not enabled by first_fault_types".format(position, kind)
                )
            point = (kind, int(observed["index_hint"]))
            if point not in selected:
                selected.append(point)
        return tuple(selected), {"write": 0, "erase": 0}

    counts = dict((kind, 0) for kind in ("write", "erase"))
    for operation in _operation_fields(operations, {"kind"}):
        kind = str(operation.get("kind") or "")
        if kind in counts:
            counts[kind] += 1

    selected = []
    excluded = {"write": 0, "erase": 0}
    for kind in kinds:
        indices, excluded_count = select_first_cuts(counts[kind], config)
        selected.extend((kind, index) for index in indices)
        excluded[kind] = excluded_count
    return tuple(selected), excluded


def build_first_cut_selection_error_result(
    message,
    first_cuts_config=None,
    order="breadth_first",
    replay_only=False,
    corpus_configured=False,
    corpus_entries_available=0,
    workers=None,
):
    """Build a structured configuration-error row when first-cut selection fails."""
    text = str(message or "first-cut key selection failed")
    summary = {
        "order": str(order or "breadth_first"),
        "replay_only": bool(replay_only),
        "complete": False,
        "stopped_reason": "first_cut_selection_error",
        "error": text,
        "first_cuts_selected": 0,
        "first_cut_programs_selected": 0,
        "first_cut_erases_selected": 0,
        "first_cut_states_computed": 0,
        "first_cut_program_states_computed": 0,
        "first_cut_erase_states_computed": 0,
        "states_computed": 0,
        "states_booted": 0,
        "single_cut_states_booted": 0,
        "single_cut_program_states_booted": 0,
        "single_cut_erase_states_booted": 0,
        "deeper_cut_states_booted": 0,
        "states_reused": 0,
        "states_reused_exact": 0,
        "states_reused_by_read_set": 0,
        "cross_checks_run": 0,
        "cross_checks_passed": 0,
        "cross_check_wall_s": 0.0,
        "corpus": {
            "configured": bool(corpus_configured),
            "replay_boots_counted_in_states_booted": False,
            "entries_available": int(corpus_entries_available or 0),
            "entries_replayed": 0,
            "entries_approximate": 0,
            "entries_not_found": 0,
            "entries_deferred": 0,
            "replay_boots": 0,
            "exploration_boots": 0,
            "replay_elapsed_s": 0.0,
            "records": [],
        },
    }
    if isinstance(first_cuts_config, dict) and first_cuts_config.get("mode"):
        summary["first_cut_mode"] = str(first_cuts_config.get("mode")).strip().lower()
    if workers is not None:
        summary["workers"] = int(workers)
    return {
        "fault_at": 0,
        "fault_requested": 0,
        "fault_type": "rs",
        "fault_injected": False,
        "boot_outcome": "infra_error",
        "fault_class": "infrastructure_error",
        "infrastructure_error": True,
        "error_kind": "first_cut_selection_error",
        "error": text,
        "signals": {},
        "recovery_state_search_summary": summary,
    }


def operation_in_address_ranges(operation, flash_base, address_ranges):
    if not address_ranges:
        return True
    start = int(flash_base) + int(operation["offset"])
    length = (
        int(operation["width"])
        if operation["kind"] == "write"
        else int(operation["erase_size"])
    )
    end = start + length
    return any(
        end > int(item["start"]) and start <= int(item["end"])
        for item in address_ranges
    )


def recovery_operation_kinds(recovery_fault_types):
    normalized_recovery_fault_types = tuple(
        str(fault_type).strip().lower()
        for fault_type in recovery_fault_types
    )
    unsupported_recovery_fault_types = sorted(
        set(normalized_recovery_fault_types)
        - set(("power_loss", "interrupted_erase"))
    )
    if unsupported_recovery_fault_types:
        raise RecoverySearchError(
            "unsupported recovery cut type(s) {!r}".format(
                unsupported_recovery_fault_types
            )
        )
    return frozenset(
        kind
        for fault_type, kind in (
            ("power_loss", "write"),
            ("interrupted_erase", "erase"),
        )
        if fault_type in normalized_recovery_fault_types
    )


def _recovery_exclusion(operation, kinds, flash_base, ranges):
    if operation["kind"] not in kinds:
        return "recovery_operations_excluded_by_fault_type"
    if not operation_in_address_ranges(operation, flash_base, ranges):
        return "recovery_operations_excluded_by_address"
    return None


_FILTER_FIELDS = frozenset(("kind", "offset", "width", "erase_size"))


def _operation_fields(operations, fields):
    return operations.iter_fields(fields) if isinstance(operations, CompactTrace) else operations


def _count_recovery_candidates(operations, kinds, flash_base, ranges):
    return sum(
        1 for operation in _operation_fields(operations, _FILTER_FIELDS)
        if _recovery_exclusion(operation, kinds, flash_base, ranges) is None
    )


def recovery_trace_size(operations, tracking_start, flash_base, config):
    kinds = recovery_operation_kinds(config.get("fault_types") or ("power_loss",))
    ranges = config.get("address_ranges") or ()
    return {
        "address": "0x{:08X}".format(tracking_start),
        "traced_operations": sum(op.get("kind") != "store" for op in operations),
        "candidate_operations": _count_recovery_candidates(
            operations, kinds, flash_base, ranges
        ),
    }


def format_cut(operation, flash_base, fault_type="power_loss"):
    operation_kind = str(operation["kind"])
    operation_index = int(operation["operation_index"])
    address = int(flash_base) + int(operation["offset"])
    cut = {
        "operation": operation_kind,
        "operation_index": operation_index,
        "trace_sequence": int(operation.get("sequence", operation_index)),
        "address": "0x{:08X}".format(address & 0xFFFFFFFF),
        "fault_type": (
            "interrupted_erase" if operation_kind == "erase" else str(fault_type)
        ),
    }
    if operation.get("pc"):
        cut["pc"] = str(operation["pc"])
    if operation.get("call_context"):
        cut["call_context"] = str(operation["call_context"])
    if operation.get("corpus_key"):
        cut["corpus_key"] = copy.deepcopy(operation["corpus_key"])
    if operation.get("write_site"):
        cut["write_site"] = [
            None if name is None else str(name) for name in operation["write_site"]
        ]
    return cut


def _call_context_return_address(call_context):
    """Return the link-register field of a 'pc@lr@sp@...' call context."""
    if isinstance(call_context, dict):
        raw = call_context.get("lr")
    else:
        parts = str(call_context or "").split("@")
        raw = parts[1] if len(parts) > 1 else None
    try:
        value = int(str(raw), 0) & 0xFFFFFFFF
    except (TypeError, ValueError):
        return ""
    return "0x{:08X}".format(value) if value else ""


def write_site_key(item):
    """Identify the write site of a traced operation or of a formatted cut.

    A resolved site is the writing function and its caller. Without symbols
    the site is the operation's program counter and link register. Without a
    recorded program counter every operation of one kind shares one site.
    """
    kind = str(item.get("kind") or item.get("operation") or "write")
    site = item.get("write_site")
    if isinstance(site, (list, tuple)) and len(site) == 2 and site[0]:
        return (kind, "function", str(site[0]), str(site[1] or ""))
    pc = item.get("pc")
    if pc:
        return (
            kind,
            "address",
            str(pc),
            _call_context_return_address(item.get("call_context")),
        )
    return (kind, "unknown", "", "")


class OperationIndex(object):
    """Pre-normalized, address-indexed operation trace for O(log N) range attribution."""

    __slots__ = ("entries", "by_cut", "raw_by_cut", "buckets")

    def __init__(self, entries, by_cut, raw_by_cut, buckets):
        self.entries = entries
        self.by_cut = by_cut
        self.raw_by_cut = raw_by_cut
        self.buckets = buckets

    def __bool__(self):
        return bool(self.entries)

    __nonzero__ = __bool__

    def lookup_seq(self, cut):
        if cut is None:
            return None
        entry = self.by_cut.get((cut[0], int(cut[1])))
        return entry["_seq"] if entry is not None else None

    def lookup_raw(self, kind, op_index):
        return self.raw_by_cut.get((kind, int(op_index)))

    def find_overlapping(self, start, end):
        overlapping = []
        for exact_size, max_size, b_starts, b_ops in self.buckets:
            if exact_size is not None:
                lo = bisect_right(b_starts, start - exact_size)
                hi = bisect_left(b_starts, end)
                if lo < hi:
                    overlapping.extend(b_ops[lo:hi])
            else:
                lo = bisect_right(b_starts, start - max_size)
                hi = bisect_left(b_starts, end)
                for idx in range(lo, hi):
                    item = b_ops[idx]
                    if start < item["_end"]:
                        overlapping.append(item)
        if len(overlapping) > 1:
            overlapping.sort(key=lambda item: item["_ord"])
        return overlapping


def build_operation_index(operations, flash_base=0):
    """Normalize trace operations once and index them by start address for bisect overlap queries."""
    if isinstance(operations, OperationIndex):
        return operations
    entries = []
    by_cut = {}
    raw_by_cut = {}
    if not operations:
        return OperationIndex(entries, by_cut, raw_by_cut, ())

    size_groups = {}
    for seq_idx, op in enumerate(operations):
        kind = str(op.get("kind") or op.get("operation") or "").lower()
        if not kind:
            if "write_index" in op:
                kind = "write"
            elif "erase_index" in op:
                kind = "erase"
        if kind not in ("write", "erase"):
            continue
        if "operation_index" in op:
            op_index = int(op["operation_index"])
        elif kind == "write" and "write_index" in op:
            op_index = int(op["write_index"]) - 1
        elif kind == "erase" and "erase_index" in op:
            op_index = int(op["erase_index"]) - 1
        else:
            continue
        if "address" in op and op["address"] is not None:
            addr = int(str(op["address"]), 0)
        elif "program_address" in op and op["program_address"] is not None:
            addr = int(str(op["program_address"]), 0)
        else:
            off = int(op.get("offset", op.get("flash_offset", 0)))
            addr = int(flash_base) + off
        if kind == "write":
            size = int(op.get("width", op.get("program_width", 4)) or 4)
        else:
            size = int(op.get("erase_size", op.get("size", 4096)) or 4096)
        if size <= 0:
            size = 4
        ord_idx = len(entries)
        entry = {
            "operation": kind,
            "operation_index": op_index,
            "address": "0x{:08X}".format(addr & 0xFFFFFFFF),
            "size": size,
            "_start": addr,
            "_end": addr + size,
            "_seq": int(op.get("sequence", seq_idx)),
            "_ord": ord_idx,
        }
        if op.get("pc"):
            entry["pc"] = str(op["pc"])
        if op.get("call_context"):
            entry["call_context"] = str(op["call_context"])
        entries.append(entry)
        cut_key = (kind, op_index)
        if cut_key not in by_cut:
            by_cut[cut_key] = entry
            raw_by_cut[cut_key] = op
        size_groups.setdefault(size, []).append(entry)

    buckets = []
    if len(size_groups) <= 32:
        for size, group in size_groups.items():
            group.sort(key=lambda item: (item["_start"], item["_ord"]))
            starts = [item["_start"] for item in group]
            buckets.append((size, size, starts, group))
    else:
        # Collapse arbitrary distinct sizes into <=32 power-of-two size classes
        # so queries stay bounded by O(log N) even on synthetic varied widths.
        pow_groups = {}
        for size, group in size_groups.items():
            max_sz = 1 << max(0, (size - 1).bit_length())
            pow_groups.setdefault(max_sz, []).extend(group)
        for max_sz, group in pow_groups.items():
            group.sort(key=lambda item: (item["_start"], item["_ord"]))
            starts = [item["_start"] for item in group]
            buckets.append((None, max_sz, starts, group))

    return OperationIndex(entries, by_cut, raw_by_cut, tuple(buckets))


def attribute_ranges_to_operations(
    ranges,
    operations,
    flash_base=0,
    fail_cut=None,
    pass_cut=None,
    operation_index=None,
):
    """Map each differing byte range to the trace operation that produced it."""
    if not ranges:
        return
    if operation_index is not None:
        index = operation_index
    elif isinstance(operations, OperationIndex):
        index = operations
    elif operations:
        index = build_operation_index(operations, flash_base=flash_base)
    else:
        return
    if not index:
        return

    fail_seq = index.lookup_seq(fail_cut)
    pass_seq = index.lookup_seq(pass_cut)
    lo_seq = (
        min(fail_seq, pass_seq)
        if fail_seq is not None and pass_seq is not None
        else None
    )
    hi_seq = (
        max(fail_seq, pass_seq)
        if fail_seq is not None and pass_seq is not None
        else (fail_seq if fail_seq is not None else pass_seq)
    )

    for span in ranges:
        if "operation" in span:
            continue
        try:
            start = int(str(span["address"]), 0)
        except Exception:
            continue
        raw_span_len = span.get("length")
        span_len = max(
            1,
            int(raw_span_len)
            if (isinstance(raw_span_len, int) and not isinstance(raw_span_len, bool) and raw_span_len > 0)
            else (len(str(span.get("failing_hex") or "")) // 2),
        )
        end = start + span_len
        overlapping = index.find_overlapping(start, end)
        if not overlapping:
            continue
        covering_start = [
            item
            for item in overlapping
            if item["_start"] <= start < item["_end"]
        ]
        if covering_start:
            overlapping = covering_start
        chosen = None
        if lo_seq is not None and hi_seq is not None:
            window = [
                item
                for item in overlapping
                if lo_seq <= item["_seq"] <= hi_seq
            ]
            if window:
                if fail_seq is not None:
                    exact_fail = [
                        item for item in window if item["_seq"] == fail_seq
                    ]
                    if exact_fail:
                        chosen = exact_fail[-1]
                if chosen is None:
                    chosen = window[-1]
        if chosen is None and hi_seq is not None:
            before_hi = [
                item for item in overlapping if item["_seq"] <= hi_seq
            ]
            if before_hi:
                chosen = before_hi[-1]
        if chosen is None:
            chosen = overlapping[-1]
        public_op = {
            "operation": chosen["operation"],
            "operation_index": chosen["operation_index"],
            "address": chosen["address"],
            "size": chosen["size"],
        }
        if chosen.get("pc"):
            public_op["pc"] = chosen["pc"]
        if chosen.get("call_context"):
            public_op["call_context"] = chosen["call_context"]
        span["operation"] = public_op


def format_chain(chain):
    cuts = [dict(cut) for cut in chain]
    result = {
        "cuts": cuts,
        "cut_count": len(cuts),
        "text": " -> ".join(
            "{}[{}]@{}".format(
                cut["operation"], cut["operation_index"], cut["address"]
            )
            for cut in cuts
        ),
    }
    if len(cuts) == 2:
        pair = [cuts[0]["operation_index"], cuts[1]["operation_index"]]
        result["phase2_fault_pair"] = pair
        result["phase2_fault_pair_yaml"] = "- [{}, {}]".format(pair[0], pair[1])
        result["phase2_fault_pair_first_fault_type"] = cuts[0]["fault_type"]
        result["phase2_fault_pair_fault_type"] = cuts[1]["fault_type"]
        result["phase2_fault_yaml"] = (
            "first_fault_types: [{}]\n"
            "fault_types: [{}]\n"
            "pairs:\n"
            "  - [{}, {}]"
        ).format(
            cuts[0]["fault_type"], cuts[1]["fault_type"], pair[0], pair[1]
        )
    elif len(cuts) > 2:
        explicit = [
            [int(cut["operation_index"]), str(cut["fault_type"])]
            for cut in cuts
        ]
        inline = ", ".join(
            "[{}, {}]".format(operation_index, fault_type)
            for operation_index, fault_type in explicit
        )
        result["phase2_fault_chain"] = explicit
        result["phase2_fault_chain_yaml"] = "- [{}]".format(inline)
        result["phase2_fault_yaml"] = "chains:\n  - [{}]".format(inline)
    return result


class StateVerdictCache(object):
    def __init__(self):
        self._entries = {}

    def get(self, state):
        return self._entries.get(state.identity())

    def remember(self, state, entry):
        key = state.identity()
        if key in self._entries:
            raise RecoverySearchError("persistent state was already evaluated")
        self._entries[key] = entry
        return key

    def __len__(self):
        return len(self._entries)


class SearchWallTimeReached(Exception):
    """The next operation does not fit within the search's wall budget."""


class SearchBudget(object):
    def __init__(self, max_new_states, max_wall_time_s, clock):
        self.max_new_states = int(max_new_states)
        self.max_wall_time_s = float(max_wall_time_s)
        self.clock = clock
        self.started_at = float(clock())
        self.booted = 0
        self.longest_s = {"boot": 0.0, "cross_check": 0.0}

    def wall_time_s(self):
        return max(0.0, float(self.clock()) - self.started_at)

    def wall_expired(self):
        return self.wall_time_s() >= self.max_wall_time_s

    def work_fits(self, kind, remaining_s=None):
        if remaining_s is None:
            remaining_s = self.max_wall_time_s - self.wall_time_s()
        return remaining_s > 0 and self.longest_s[kind] <= remaining_s

    def require_time(self, kind, remaining_s=None):
        if not self.work_fits(kind, remaining_s):
            raise SearchWallTimeReached()

    def measure(self, kind, work, *args):
        started = self.clock()
        result = work(*args)
        self.longest_s[kind] = max(self.longest_s[kind], self.clock() - started)
        return result

    def boot_limit_reached(self):
        return self.booted >= self.max_new_states

    def can_boot(self):
        return self.work_fits("boot") and not self.boot_limit_reached()

    def record_boot(self):
        if not self.can_boot():
            raise RecoverySearchError("cannot boot a state after a search bound")
        self.booted += 1


def first_persistent_difference(
    expected,
    observed_regions,
    observed_uncorrectable,
    observed_persistent_values=None,
):
    expected_regions = expected.materialize()
    for region in expected.regions:
        observed = observed_regions.get(region.name)
        if observed is None:
            return {
                "kind": "missing_region",
                "region": region.name,
                "address": "0x{:08X}".format(region.base_address & 0xFFFFFFFF),
            }
        observed = bytes(bytearray(observed))
        wanted = expected_regions[region.name]
        common = min(len(wanted), len(observed))
        for offset in range(common):
            wanted_value = _byte_value(wanted[offset])
            observed_value = _byte_value(observed[offset])
            if wanted_value != observed_value:
                return {
                    "kind": "bytes",
                    "region": region.name,
                    "offset": offset,
                    "address": "0x{:08X}".format(
                        (region.base_address + offset) & 0xFFFFFFFF
                    ),
                    "expected": "0x{:02X}".format(wanted_value),
                    "observed": "0x{:02X}".format(observed_value),
                }
        if len(wanted) != len(observed):
            return {
                "kind": "region_length",
                "region": region.name,
                "address": "0x{:08X}".format(
                    (region.base_address + common) & 0xFFFFFFFF
                ),
                "expected": len(wanted),
                "observed": len(observed),
            }
    expected_marks = set(expected.uncorrectable_words)
    observed_marks = set(
        (str(region), int(offset)) for region, offset in observed_uncorrectable
    )
    if expected_marks != observed_marks:
        missing = sorted(expected_marks - observed_marks)
        extra = sorted(observed_marks - expected_marks)
        region_name, offset = (missing or extra)[0]
        region = expected.region(region_name)
        return {
            "kind": "uncorrectable_words",
            "region": region_name,
            "offset": offset,
            "address": "0x{:08X}".format(
                (region.base_address + offset) & 0xFFFFFFFF
            ),
            "expected_marked": bool(missing),
            "observed_marked": bool(extra),
        }
    expected_values = dict(expected.persistent_values)
    observed_values = dict(
        (str(name), bytes(bytearray(value)))
        for name, value in (observed_persistent_values or {}).items()
    )
    if expected_values != observed_values:
        differing_names = sorted(
            name
            for name in set(expected_values) | set(observed_values)
            if expected_values.get(name) != observed_values.get(name)
        )
        name = differing_names[0]
        expected_value = expected_values.get(name)
        observed_value = observed_values.get(name)
        return {
            "kind": "persistent_value",
            "name": name,
            "expected": (
                None if expected_value is None else _hex_value(expected_value)
            ),
            "observed": (
                None if observed_value is None else _hex_value(observed_value)
            ),
        }
    return None


def attach_search_metadata(result, chain, state, generation, reused=False):
    target = copy.deepcopy(result) if reused else result
    metadata = {
        "generation": int(generation),
        "state_identity": state.identity_hex(),
        "reused": bool(reused),
        "chain": format_chain(chain),
    }
    target["recovery_state_search"] = metadata
    target["fault_requested"] = 0
    target["fault_type"] = "rs"
    if chain:
        target["fault_at"] = int(chain[0]["operation_index"])
        target["fault_address"] = chain[-1]["address"]
        first_op = str(chain[0].get("operation") or "").strip().lower()
        first_ft = str(chain[0].get("fault_type") or "").strip().lower()
        target["operation_kind"] = (
            "erase"
            if (
                first_op == "erase"
                or first_ft in ("e", "a", "interrupted_erase", "multi_sector_atomicity")
            )
            else "program"
        )
    return target


def add_equivalent_chain(result, chain, cross_check=None, extra=None):
    metadata = result.setdefault("recovery_state_search", {})
    equivalent = metadata.setdefault("equivalent_chains", [])
    formatted = format_chain(chain)
    for existing in equivalent:
        if existing.get("cuts") == formatted.get("cuts"):
            if cross_check is not None:
                existing["cross_check"] = copy.deepcopy(cross_check)
            if isinstance(extra, dict):
                for key, value in extra.items():
                    existing[key] = copy.deepcopy(value)
            return
    if cross_check is not None:
        formatted["cross_check"] = copy.deepcopy(cross_check)
    if isinstance(extra, dict):
        for key, value in extra.items():
            formatted[key] = copy.deepcopy(value)
    equivalent.append(formatted)


def _normalize_region_pair(item):
    if item is None:
        return None
    if isinstance(item, dict):
        if "start" in item and "end" in item:
            start = int(item["start"])
            end = int(item["end"])
        elif "base" in item and "size" in item:
            start = int(item["base"])
            end = start + int(item["size"])
        elif "address" in item and "size" in item:
            start = int(item["address"])
            end = start + int(item["size"])
        else:
            return None
        return (start, end) if end > start else None
    if isinstance(item, (tuple, list)) and len(item) == 2:
        start = int(item[0])
        end = int(item[1])
        return (start, end) if end > start else None
    if hasattr(item, "start") and hasattr(item, "end"):
        start = int(item.start)
        end = int(item.end)
        return (start, end) if end > start else None
    if hasattr(item, "base") and hasattr(item, "size"):
        start = int(item.base)
        end = start + int(item.size)
        return (start, end) if end > start else None
    if hasattr(item, "address") and hasattr(item, "size"):
        start = int(item.address)
        end = start + int(item.size)
        return (start, end) if end > start else None
    return None


def _normalize_region_list(items):
    if not items:
        return ()
    if isinstance(items, dict):
        values = [items[k] for k in sorted(items.keys())]
    else:
        values = list(items)
    result = []
    for item in values:
        pair = _normalize_region_pair(item)
        if pair is not None:
            result.append(pair)
    return tuple(result)


def _range_overlaps(start, end, ranges):
    for r_start, r_end in ranges:
        if r_start < end and start < r_end:
            return True
    return False


def classify_trace_operation_tiers(
    operations,
    flash_base=0,
    page_size=4096,
    slot_ranges=(),
    critical_regions=(),
    metadata_regions=(),
    bootloader_region=None,
    trailer_regions=(),
    boundary_regions=(),
    discontinuity_window=3,
    tier2_step=3,
    tier3_step=100,
    erase_geometry=None,
):
    """Classify every operation in a trace into a heuristic region tier.

    Returns a tuple of ``(tier_rank, sub_tier, region_tier)`` with one entry
    per operation:
    - Tier 0 (``"metadata"``):
      - ``sub_tier = 0``: ``bootloader_region``, ``critical_regions``, and
        declared ``metadata_regions``
      - ``sub_tier = 1``: slot trailer regions
      - ``sub_tier = 2``: heuristic discontinuity / same-address overwrite cuts
    - Tier 1 (``"boundary"``):
      - ``sub_tier = 0``: slot boundary region stride anchors / endpoints
      - ``sub_tier = 1``: remaining slot boundary region cuts
    - Tier 2 (``"bulk"``):
      - ``sub_tier = 0``: bulk page entry/exit anchors and stride samples
      - ``sub_tier = 1``: interior bulk data cuts
    """
    ops = tuple(_operation_fields(
        operations or (), _FILTER_FIELDS.union(("tier_key", "region_tier"))
    ))
    n = len(ops)
    if n == 0:
        return ()

    if all(
        isinstance(op, dict) and "tier_key" in op and "region_tier" in op
        for op in ops
    ):
        return tuple(
            (int(op["tier_key"][0]), int(op["tier_key"][1]), str(op["region_tier"]))
            for op in ops
        )

    page_size = max(1, int(page_size))
    flash_base = int(flash_base)
    discontinuity_window = max(0, int(discontinuity_window))
    tier2_step = max(1, int(tier2_step))
    tier3_step = max(1, int(tier3_step))

    norm_slots = _normalize_region_list(slot_ranges)
    norm_critical = _normalize_region_list(critical_regions)
    norm_metadata = _normalize_region_list(metadata_regions)
    norm_boot = _normalize_region_pair(bootloader_region)
    norm_trailers = list(_normalize_region_list(trailer_regions))
    norm_trailer_tails = list(norm_trailers)
    norm_boundaries = list(_normalize_region_list(boundary_regions))

    critical_and_metadata = list(norm_critical) + list(norm_metadata)
    if norm_boot is not None:
        critical_and_metadata.append(norm_boot)

    tail_bytes = min(64, max(16, page_size // 16))
    for slot_start, slot_end in norm_slots:
        slot_size = slot_end - slot_start
        if slot_size <= 0:
            continue
        unit, last_start = (erase_geometry(slot_end - 1) if erase_geometry is not None
                            else (page_size, slot_end - page_size))
        if erase_geometry is not None and last_start > slot_start:
            t_size = slot_end - last_start
            b_size = min(2 * unit, max(1, (slot_size - t_size) // 2))
            norm_trailers.append((last_start, slot_end))
            norm_trailer_tails.append((max(slot_start, slot_end - tail_bytes), slot_end))
        elif slot_size > 2 * page_size:
            t_size = page_size
            b_size = min(2 * page_size, max(1, (slot_size - t_size) // 2))
            norm_trailers.append((slot_end - t_size, slot_end))
            p_start = max(slot_start, slot_end - tail_bytes)
            if p_start < slot_end:
                norm_trailer_tails.append((p_start, slot_end))
        elif slot_size >= 4:
            t_size = max(1, slot_size // 4)
            b_size = max(1, slot_size // 4)
            norm_trailers.append((slot_end - t_size, slot_end))
            norm_trailer_tails.append((slot_end - t_size, slot_end))
        else:
            t_size = 0
            b_size = 0
        if b_size > 0:
            norm_boundaries.append((slot_start, slot_start + b_size))

    critical_and_metadata = tuple(critical_and_metadata)
    norm_trailers = tuple(norm_trailers)
    norm_trailer_tails = tuple(norm_trailer_tails)
    norm_boundaries = tuple(norm_boundaries)
    has_explicit_regions = bool(
        norm_slots
        or critical_and_metadata
        or norm_trailers
        or norm_boundaries
    )

    spans = []
    addr_positions = defaultdict(list)
    pages = []
    in_trailer_indices = []
    for idx, op in enumerate(ops):
        op_start = flash_base + int(op["offset"])
        if op.get("kind") == "erase":
            op_len = max(1, int(op.get("erase_size", page_size)))
        else:
            op_len = max(1, int(op.get("width", 1)))
        op_end = op_start + op_len
        spans.append((op_start, op_end))
        if op.get("kind") != "erase":
            addr_positions[op_start].append(idx)
        pages.append(erase_geometry(op_start)[1] if erase_geometry is not None else op_start // page_size)
        if _range_overlaps(op_start, op_end, norm_trailers):
            in_trailer_indices.append(idx)

    trailer_anchor_indices = set(
        in_trailer_indices[:2] + in_trailer_indices[-2:]
    )

    overwrite_indices = set()
    if not has_explicit_regions:
        for positions in addr_positions.values():
            if len(positions) > 1:
                overwrite_indices.update(positions)

    # Compute sequential same-page run lengths to identify bulk-to-metadata
    # discontinuity transitions when no explicit slot or metadata layout is given.
    run_lengths = [1] * n
    run_start = 0
    for idx in range(1, n + 1):
        if idx < n and pages[idx] == pages[run_start]:
            continue
        length = idx - run_start
        for k in range(run_start, idx):
            run_lengths[k] = length
        run_start = idx

    discontinuity_window_indices = set()
    if not has_explicit_regions:
        for idx in range(1, n):
            prev_start = spans[idx - 1][0]
            cur_start = spans[idx][0]
            if abs(cur_start - prev_start) > (erase_geometry(cur_start)[0] if erase_geometry is not None else page_size) and (
                run_lengths[idx - 1] >= 4 or run_lengths[idx] >= 4
            ):
                lo = max(0, idx - discontinuity_window)
                hi = min(n - 1, idx + discontinuity_window)
                for k in range(lo, hi + 1):
                    if run_lengths[k] <= 4:
                        discontinuity_window_indices.add(k)

    # First/last operation in each page for page entry/exit anchors.
    page_first_last = set()
    cur_page = None
    for idx in range(n):
        p = pages[idx]
        if p != cur_page:
            page_first_last.add(idx)
            if idx > 0:
                page_first_last.add(idx - 1)
            cur_page = p
    if n > 0:
        page_first_last.add(n - 1)

    classified = []
    for idx, op in enumerate(ops):
        if "tier_key" in op and "region_tier" in op:
            classified.append(
                (
                    int(op["tier_key"][0]),
                    int(op["tier_key"][1]),
                    str(op["region_tier"]),
                )
            )
            continue
        op_start, op_end = spans[idx]
        if _range_overlaps(op_start, op_end, critical_and_metadata):
            classified.append((0, 0, "metadata"))
        elif _range_overlaps(op_start, op_end, norm_trailer_tails):
            classified.append((0, 0, "metadata"))
        elif _range_overlaps(op_start, op_end, norm_trailers):
            sub_tier = (
                0
                if (
                    op.get("kind") == "erase"
                    or idx in trailer_anchor_indices
                )
                else 1
            )
            classified.append((0, sub_tier, "metadata"))
        elif idx in overwrite_indices or idx in discontinuity_window_indices:
            classified.append((0, 2, "metadata"))
        elif _range_overlaps(op_start, op_end, norm_boundaries):
            if (
                op.get("kind") == "erase"
                or idx == 0
                or idx == n - 1
                or idx in page_first_last
            ):
                sub_tier = 0
            elif idx % tier2_step == 0:
                sub_tier = 1
            else:
                sub_tier = 2
            classified.append((1, sub_tier, "boundary"))
        else:
            sub_tier = (
                0
                if (
                    op.get("kind") == "erase"
                    or idx == 0
                    or idx == n - 1
                    or idx in page_first_last
                    or (idx % tier3_step == 0)
                )
                else 1
            )
            classified.append((2, sub_tier, "bulk"))
    return tuple(classified)


def _completed_op_bytes(operation, erase_fill):
    if operation["kind"] in ("write", "store"):
        width = int(operation["width"])
        val = int(operation["completed_value"])
        return bytes(
            bytearray((val >> (8 * index)) & 0xFF for index in range(width))
        )
    size = int(operation["erase_size"])
    fill_byte = int(erase_fill) & 0xFF
    return bytes(bytearray((fill_byte,) * size))


_PREFIX_FIELDS = _FILTER_FIELDS.union(("region", "completed_value"))


class _OperationTiers(object):
    """Store tier classifications with one small index per operation."""

    def __init__(self, tiers):
        self._values = tuple(dict.fromkeys(tiers))
        lookup = dict((tier, index) for index, tier in enumerate(self._values))
        typecode = "B" if len(self._values) <= 256 else "I"
        self._indexes = array(typecode, (lookup[tier] for tier in tiers))

    def __len__(self):
        return len(self._indexes)

    def __getitem__(self, index):
        return self._values[self._indexes[index]]


class _PrefixWalker(object):
    """Fast random-access completed-prefix evaluator over an operation trace."""

    def __init__(
        self,
        base_state,
        operations,
        erase_fill,
        stride=256,
        start_index=0,
        completed_erases=0,
    ):
        self.base_state = base_state
        self.operations = operations
        self.erase_fill = int(erase_fill) & 0xFF
        self.stride = max(16, int(stride))
        self.start_index = int(start_index)
        self.completed_erases = int(completed_erases)
        if self.start_index < 0 or self.start_index > len(self.operations):
            raise RecoverySearchError(
                "prefix walker start index is outside the trace"
            )
        if self.completed_erases < 0:
            raise RecoverySearchError("completed erase count must be non-negative")
        self._checkpoints = [
            (self.start_index, base_state, self.completed_erases)
        ]
        self._last = (self.start_index, base_state, self.completed_erases)

    def _advance_batch(self, state, erases, start_idx, end_idx):
        if start_idx >= end_idx or state is None:
            return state, erases
        ops = self.operations
        if end_idx - start_idx == 1:
            op = ops[start_idx]
            return (
                apply_completed_operation(state, op, self.erase_fill),
                erases + (1 if op["kind"] == "erase" else 0),
            )
        cur_region = None
        writes = []
        clear_ranges = []
        has_marks = bool(state.uncorrectable_words)
        if isinstance(ops, CompactTrace):
            operations = ops.iter_fields(_PREFIX_FIELDS, start_idx, end_idx)
        else:
            operations = (ops[idx] for idx in range(start_idx, end_idx))
        for op in operations:
            if op["kind"] == "erase":
                erases += 1
            region_name = str(op.get("region", "nvm"))
            offset = int(op["offset"])
            data = _completed_op_bytes(op, self.erase_fill)
            if cur_region is not None and region_name != cur_region:
                state = state.write_many(
                    cur_region,
                    writes,
                    clear_ranges=clear_ranges if has_marks else (),
                )
                has_marks = bool(state.uncorrectable_words)
                writes = []
                clear_ranges = []
            cur_region = region_name
            writes.append((offset, data))
            if has_marks and data and op["kind"] != "store":
                clear_ranges.append((offset, len(data)))
        if writes and cur_region is not None:
            state = state.write_many(
                cur_region,
                writes,
                clear_ranges=clear_ranges if has_marks else (),
            )
        return state, erases

    def prefix_at(self, target_index):
        target_index = int(target_index)
        if target_index < self.start_index or target_index > len(self.operations):
            raise RecoverySearchError(
                "prefix walker target index is outside its trace range"
            )
        if self.base_state is None or target_index == self.start_index:
            return self.base_state, self.completed_erases
        last_idx, last_state, last_erases = self._last
        if target_index == last_idx:
            return last_state, last_erases
        if last_idx < target_index <= last_idx + 16:
            state, erases = self._advance_batch(
                last_state, last_erases, last_idx, target_index
            )
            self._last = (target_index, state, erases)
            return state, erases

        # Ensure stride checkpoints exist from this walker's explicit anchor.
        target_cp = (target_index - self.start_index) // self.stride
        while len(self._checkpoints) - 1 < target_cp:
            cp_idx, cp_state, cp_erases = self._checkpoints[-1]
            next_idx = min(len(self.operations), cp_idx + self.stride)
            next_state, next_erases = self._advance_batch(
                cp_state, cp_erases, cp_idx, next_idx
            )
            self._checkpoints.append((next_idx, next_state, next_erases))
            if next_idx >= len(self.operations):
                break

        cp_pos = min(target_cp, len(self._checkpoints) - 1)
        base_idx, base_state, base_erases = self._checkpoints[cp_pos]
        if (
            last_idx <= target_index
            and last_idx > base_idx
        ):
            base_idx, base_state, base_erases = last_idx, last_state, last_erases
        state, erases = self._advance_batch(
            base_state, base_erases, base_idx, target_index
        )
        self._last = (target_index, state, erases)
        return state, erases

    state_at = prefix_at


class RecoveryStateExplorer(object):
    """Breadth-first exploration with one boot per persistent state.

    ``boot_state`` receives ``(state, chain, generation)`` and returns the
    ordinary runtime result, the recovery operation trace, and optionally the
    complete persistent state captured when that trace began. The optional
    state equals ``state`` for boot-start tracing. The trace is used only after
    the result has been retained in the verdict cache, so equivalent paths
    never cause another recovery boot.
    """

    _reuse_corpus_states = True
    _PREFIX_WALKERS_RETAINED = 8
    _PREFIX_WALKER_STRIDE = 512
    _PREFIX_BATCH_OPERATIONS = 256

    # Retained traces are column-stored; each read returns an equal operation
    # dictionary. See docs/writing-profiles.md "State search memory".
    _normalize_trace = staticmethod(normalize_compact_trace)

    def __init__(
        self,
        initial_state,
        calibration_operations,
        first_cuts,
        max_cuts,
        max_new_states,
        max_wall_time_s,
        clock,
        boot_state,
        flash_base=0,
        address_ranges=(),
        backend_kind="flash",
        torn_word_mode="half",
        torn_word_for_cut=None,
        erase_fill=0xFF,
        corruption_seed=0,
        page_size=4096,
        erase_geometry=None,
        program_unit=4,
        recovery_fault_types=("power_loss",),
        cross_check_every=0,
        cross_check=None,
        plan_only=False,
        replay_only=False,
        order="breadth_first",
        max_boots_without_new_coverage=None,
        coverage_for_result=None,
        initial_coverage=(),
        slot_ranges=None,
        slots=None,
        critical_regions=(),
        metadata_regions=(),
        bootloader_region=None,
        trailer_regions=(),
        boundary_regions=(),
        starvation_guard_interval=4,
        corpus_entries=(),
        corpus_configured=False,
        corpus_replay_max_entries=0,
        corpus_replay_max_wall_time_s=None,
        read_set_reuse=False,
        read_set_verify_every=10,
        read_set_max_entries=4096,
        determinism_verified=None,
        read_tracking_complete=True,
        read_tracking_incomplete_reason=None,
        untracked_regions=(),
        stimulus_setup_key=None,
        verify_read_set_reuse=None,
        prefetch_frontier=None,
        replay_corpus_parallel=None,
        driver_functions=(),
    ):
        self.driver_functions = tuple(driver_functions or ())
        self._replay_corpus_parallel = replay_corpus_parallel
        self.initial_state = initial_state
        self.calibration_operations = self._normalize_trace(calibration_operations)
        self.first_cuts = tuple(
            (str(item[0]), int(item[1]))
            if isinstance(item, (tuple, list)) and len(item) == 2
            else ("write", int(item))
            for item in first_cuts
        )
        self.max_cuts = int(max_cuts)
        self.boot_state = boot_state
        self._prefetch_frontier = prefetch_frontier
        self.flash_base = int(flash_base)
        self.address_ranges = tuple(address_ranges or ())
        self.backend_kind = str(backend_kind)
        self.torn_word_mode = str(torn_word_mode)
        self.torn_word_for_cut = torn_word_for_cut
        self.erase_fill = int(erase_fill) & 0xFF
        self.corruption_seed = int(corruption_seed) & 0xFFFFFFFF
        self.page_size = int(page_size)
        self.erase_geometry = erase_geometry
        self.program_unit = int(program_unit)
        self.slot_ranges = _normalize_region_list(
            slot_ranges if slot_ranges is not None else slots
        )
        self.critical_regions = _normalize_region_list(critical_regions)
        self.metadata_regions = _normalize_region_list(metadata_regions)
        self.bootloader_region = _normalize_region_pair(bootloader_region)
        self.trailer_regions = _normalize_region_list(trailer_regions)
        self.boundary_regions = _normalize_region_list(boundary_regions)
        self.starvation_guard_interval = max(0, int(starvation_guard_interval))
        normalized_order = str(order or "breadth_first").strip().lower()
        if normalized_order not in SUPPORTED_SEARCH_ORDERS:
            raise RecoverySearchError(
                "unsupported state_search order {!r}; expected one of {}".format(
                    order, list(SUPPORTED_SEARCH_ORDERS)
                )
            )
        self.order = normalized_order
        if max_boots_without_new_coverage is not None:
            if not _is_int(max_boots_without_new_coverage) or int(
                max_boots_without_new_coverage
            ) < 1:
                raise RecoverySearchError(
                    "max_boots_without_new_coverage must be a positive integer"
                )
            self.max_boots_without_new_coverage = int(
                max_boots_without_new_coverage
            )
        else:
            self.max_boots_without_new_coverage = None
        self.coverage_for_result = coverage_for_result
        self.initial_coverage = frozenset(
            _normalize_coverage_unit(u) for u in (initial_coverage or ())
        )
        self.recovery_operation_kinds = recovery_operation_kinds(recovery_fault_types)
        self.cross_check_every = int(cross_check_every)
        self.cross_check = cross_check
        self._boot_times = []
        self.plan_only = bool(plan_only)
        self.replay_only = bool(replay_only)
        if self.plan_only and self.replay_only:
            raise RecoverySearchError(
                "plan_only and replay_only cannot both be enabled"
            )
        # A replay-only run will never explore replayed states. Do not retain
        # their snapshots or enqueue their traces in the frontier caches.
        self._reuse_corpus_states = bool(
            self._reuse_corpus_states and not self.replay_only
        )
        self.budget = SearchBudget(max_new_states, max_wall_time_s, clock)
        self._seen = {}
        self._booted_states = {}
        self._state_result_index = {}
        self._trace_bases = {}
        self._state_tier = {}
        self._traces = []
        # A frame retains the completed prefix immediately before its next cut.
        # Parent None denotes the calibration trace; other parents index results.
        self._frames = deque([(None, 0, initial_state, 0)] if self.calibration_operations else [])
        self._pending = deque()
        self._computed_frontier = {}
        self._prior_elapsed = 0.0
        self._resumed = False
        self._deeper_cross_check_candidates = 0
        self._cross_check_wall_s = 0.0
        self._seen_coverage = set(self.initial_coverage)
        self._recovery_coverage_seen = set()
        self._unit_first_boot = {}
        self._unit_boot_count = {}
        self._seen_signatures = (
            set([_coverage_signature(self.initial_coverage)])
            if self.initial_coverage
            else set()
        )
        self._signature_boot_count = {}
        self._expanded_signatures = set()
        self._productive_signatures = set()
        self._parent_cov = {}
        self._consecutive_boots_without_new_coverage = 0
        self._discovery_counter = 0
        self._current_cov_parent = None
        self._corpus_replay_active = False
        self._coverage_tracking_active = bool(
            self.order == "coverage_guided"
            or self.max_boots_without_new_coverage is not None
            or self.coverage_for_result is not None
            or self.initial_coverage
        )
        self._bf_tiers_cache = {}
        self._bf_schedule_cache = {}
        # Number of filtered-out operations at the head of each schedule.
        self._bf_excluded_counts = {}
        self._bf_walkers = {}
        self._bf_walker_order = deque()
        self._bf_gen1_expanded = set()
        self._bf_gen1_trace_cursor = 0
        self._bf_starvation_active = False
        self._bf_last_starvation_boot = -1
        self._bf_gen1_state_to_index = None
        self._last_expanded_parent = None
        self._last_expanded_index = None
        self._last_expand_batched = False
        self._last_skipped_exclusions = {}
        self._site_reset()
        self.corpus_entries = tuple(corpus_entries or ())
        self.corpus_configured = bool(corpus_configured)
        self.corpus_replay_max_entries = max(0, int(corpus_replay_max_entries or 0))
        self.corpus_replay_max_wall_time_s = (
            None
            if corpus_replay_max_wall_time_s is None
            else float(corpus_replay_max_wall_time_s)
        )
        self._corpus_replayed = False
        self._corpus_replay_active = False
        self._corpus_replay_needs_trace = True
        self._chain_corpus_write = None
        self._corpus_prior_states_booted = 0
        self._determinism_verified = bool(determinism_verified is True)
        if isinstance(read_set_reuse, dict):
            self._read_set_requested = bool(read_set_reuse.get("enabled", True))
            self.read_set_verify_every = max(
                1, int(read_set_reuse.get("verify_every", read_set_verify_every))
            )
            self.read_set_max_entries = max(
                1, int(read_set_reuse.get("max_entries", read_set_max_entries))
            )
        else:
            self._read_set_requested = bool(read_set_reuse)
            self.read_set_verify_every = max(1, int(read_set_verify_every))
            self.read_set_max_entries = max(1, int(read_set_max_entries))
        self._stimulus_setup_key = stimulus_setup_key
        self._verify_read_set_reuse = verify_read_set_reuse
        self._read_set_cache = ReadSetCache(
            max_entries=self.read_set_max_entries,
            program_unit=self.program_unit,
        )
        self._read_set_seen = {}
        self._read_set_virtual_parents = {}
        self._read_set_hits = 0
        self._read_set_determinism_verified = determinism_verified
        self._read_set_tracking_complete = bool(read_tracking_complete)
        self._read_set_tracking_incomplete_reason = (
            None
            if read_tracking_incomplete_reason is None
            else str(read_tracking_incomplete_reason)
        )
        self._read_set_untracked_regions = [
            dict(item) for item in (untracked_regions or ())
        ]
        self._read_set_active = False
        self._read_set_refused_reason = None
        self._point_budget_truncated = False
        self.results = []
        self.summary = {
            "order": self.order,
            "replay_only": self.replay_only,
            "max_boots_without_new_coverage": self.max_boots_without_new_coverage,
            "first_cuts_selected": len(self.first_cuts),
            "first_cut_programs_selected": sum(
                1 for kind, _index in self.first_cuts if kind == "write"
            ),
            "first_cut_erases_selected": sum(
                1 for kind, _index in self.first_cuts if kind == "erase"
            ),
            "first_cut_states_computed": 0,
            "first_cut_program_states_computed": 0,
            "first_cut_erase_states_computed": 0,
            "states_computed": 0,
            "states_booted": 0,
            "single_cut_states_booted": 0,
            "single_cut_program_states_booted": 0,
            "single_cut_erase_states_booted": 0,
            "deeper_cut_states_booted": 0,
            "states_reused": 0,
            "states_reused_exact": 0,
            "states_reused_by_read_set": 0,
            "program_first_states_reused": 0,
            "erase_first_states_reused": 0,
            "recovery_operations_seen": 0,
            "recovery_operations_considered": 0,
            "recovery_operations_excluded_by_fault_type": 0,
            "recovery_operations_excluded_by_address": 0,
            "recovery_operations_excluded_by_max_cuts": 0,
            "states_excluded_by_max_new_states": 0,
            "states_excluded_by_wall_time": 0,
            "states_excluded_by_coverage_plateau": 0,
            "unexpanded_states_at_wall_time": 0,
            "unexpanded_states_at_coverage_plateau": 0,
            "cross_check_every": self.cross_check_every,
            "cross_checks_run": 0,
            "cross_checks_passed": 0,
            "cross_check_wall_s": 0.0,
            "coverage_units_reached": 0,
            "boots_reaching_new_coverage": 0,
            "consecutive_boots_without_new_coverage": 0,
            "max_consecutive_boots_without_new_coverage": 0,
            "coverage_by_boot": [],
            "stopped_reason": None,
            "corpus": {
                "configured": self.corpus_configured,
                "replay_boots_counted_in_states_booted": bool(
                    self._reuse_corpus_states
                ),
                "entries_available": len(self.corpus_entries),
                "entries_replayed": 0,
                "entries_approximate": 0,
                "entries_not_found": 0,
                "entries_deferred": 0,
                "replay_boots": 0,
                "exploration_boots": 0,
                "replay_elapsed_s": 0.0,
                "records": [],
            },
        }
        if self._read_set_requested:
            self.summary["read_set_reuse"] = {
                "requested": True,
                "active": False,
                "refused_reason": None,
                "read_tracking_complete": self._read_set_tracking_complete,
                "read_tracking_incomplete_reason": self._read_set_tracking_incomplete_reason,
                "untracked_regions": list(self._read_set_untracked_regions),
                "determinism_verified": bool(self._read_set_determinism_verified is True),
                "verify_every": self.read_set_verify_every,
                "entries_recorded": 0,
                "hits": 0,
                "verifications_run": 0,
                "verifications_passed": 0,
                "verifications_failed": 0,
                "total_read_bytes_recorded": 0,
                "max_read_bytes_recorded": 0,
            }
            self.configure_read_set_reuse(
                determinism_verified=self._read_set_determinism_verified,
                read_tracking_complete=self._read_set_tracking_complete,
                read_tracking_incomplete_reason=self._read_set_tracking_incomplete_reason,
                untracked_regions=self._read_set_untracked_regions,
            )
        if self.order == "write_site":
            self.summary["write_site"] = {
                "cuts_taken": 0,
                "cuts_by_resolution": {"function": 0, "address": 0, "unknown": 0},
                "site_paths_cut": 0,
                "booted_as_first_cut": 0,
                "trace_reboots": 0,
            }

    @staticmethod
    def _corpus_point_ids(entry):
        points = []
        for raw in entry.get("point_ids") or ():
            text = str(raw).strip().lower()
            if len(text) < 4 or text[0] not in "we" or text[1] != "[" or text[-1] != "]":
                raise RecoverySearchError("invalid corpus point id {!r}".format(raw))
            try:
                index = int(text[2:-1])
            except ValueError:
                raise RecoverySearchError("invalid corpus point id {!r}".format(raw))
            points.append(("write" if text[0] == "w" else "erase", index))
        return points

    @staticmethod
    def _corpus_operation_position(operations, observed):
        for index, operation in enumerate(operations):
            key = operation.get("corpus_key")
            if key is not None and canonical(key) == canonical(observed):
                return index
        for index, operation in enumerate(operations):
            if (
                operation.get("kind") == observed.get("kind")
                and int(operation.get("operation_index", -1))
                == int(observed.get("index_hint", -2))
            ):
                return index
        return None

    def _resolve_corpus_cut(self, entry, cut_index, operations):
        keys = entry.get("keys") or ()
        if keys:
            key = keys[cut_index]
            driver_functions = tuple(getattr(self, "driver_functions", ()) or ())
            lookup_key = (
                normalize_key_driver_functions(key, driver_functions)
                if driver_functions
                else key
            )
            trace_keys = TraceKeys([operation.get("corpus_key") for operation in operations])
            resolution = trace_keys.resolve(lookup_key)
            if resolution.get("observed") is not None:
                position = self._corpus_operation_position(operations, resolution["observed"])
                if position is None:
                    return None, {
                        "status": "not_found",
                        "reason": "resolved corpus key has no operation in the current trace",
                    }, key
                return position, resolution, key
            return None, resolution, key

        points = self._corpus_point_ids(entry)
        kind, operation_index = points[cut_index]
        matches = [
            index
            for index, operation in enumerate(operations)
            if operation.get("kind") == kind
            and int(operation.get("operation_index", -1)) == operation_index
        ]
        if len(matches) == 1:
            observed = operations[matches[0]].get("corpus_key")
            if observed is None:
                return None, {
                    "status": "not_found",
                    "reason": "point-id operation has no firmware function key",
                }, {"kind": kind, "index_hint": operation_index}
            return matches[0], {
                "status": "exact",
                "observed": observed,
                "imported_from": entry["point_ids"][cut_index],
            }, {"kind": kind, "index_hint": operation_index}
        return None, {
            "status": "not_found",
            "reason": "The {} this cut landed on no longer happens".format(
                "write" if kind == "write" else "erase"
            ),
        }, {"kind": kind, "index_hint": operation_index}

    def set_determinism_verified(self, verified):
        """Record whether determinism preflight passed for this search."""
        self._determinism_verified = bool(verified)

    def _commit_corpus_boot(
        self, state, chain, booted, elapsed_s=None, has_deeper_cut=False
    ):
        """Commit one completed corpus replay boot into explorer state in serial order.

        ``has_deeper_cut`` says the entry has a further cut to resolve in this
        boot's recovery trace. A boot cut off by the point budget has a
        truncated trace: it is neither expanded by exploration nor used to
        resolve that further cut, and the search reports
        ``point_budget_exceeded`` when either was skipped.
        """
        generation = len(chain)
        self.budget.booted += 1
        if elapsed_s is not None:
            self.budget.longest_s["boot"] = max(
                self.budget.longest_s["boot"], max(0.0, float(elapsed_s))
            )
        if len(booted) == 2:
            result, operations = booted
            trace_base_state = state
        elif len(booted) == 3:
            result, operations, trace_base_state = booted
        else:
            raise RecoverySearchError(
                "boot_state must return result, operations, and optional trace base"
            )
        if isinstance(result, dict):
            result.pop("_read_set_observation", None)
        attach_search_metadata(result, chain, state, generation)
        result["corpus_replay_step"] = True
        parent = len(self.results)
        normalized = self._normalize_trace(operations)
        self.results.append(result)
        self._traces.append(normalized)
        budget_truncated = self._result_timed_out_by_point_budget(result)
        if budget_truncated and has_deeper_cut:
            self._point_budget_truncated = True
        if not self._reuse_corpus_states:
            return result, normalized, trace_base_state
        identity = state.identity_hex()
        self._seen[identity] = result
        self._state_result_index[identity] = parent
        self._trace_bases[parent] = trace_base_state
        self._booted_states[identity] = {"state": state, "parent": None, "chain": chain}
        if budget_truncated:
            if generation < self.max_cuts:
                self._point_budget_truncated = True
        elif normalized:
            self._frames.append((parent, 0, trace_base_state, 0))
        self.summary["states_booted"] += 1
        if generation == 1:
            self.summary["single_cut_states_booted"] += 1
            field = (
                "single_cut_erase_states_booted"
                if chain[0].get("operation") == "erase"
                else "single_cut_program_states_booted"
            )
            self.summary[field] += 1
        else:
            self.summary["deeper_cut_states_booted"] += 1
        self._record_boot_coverage(parent, result, state, chain, generation)
        return result, normalized, trace_base_state

    def _corpus_boot(
        self, state, chain, operation, needs_trace=True, has_deeper_cut=False
    ):
        """Boot one replay step without consulting computed verdict caches."""
        generation = len(chain)
        self._corpus_replay_active = True
        self._corpus_replay_needs_trace = bool(needs_trace)
        try:
            booted = self.budget.measure(
                "boot", self.boot_state, state, chain, generation
            )
        finally:
            self._corpus_replay_active = False
            self._corpus_replay_needs_trace = True
        return self._commit_corpus_boot(
            state, chain, booted, has_deeper_cut=has_deeper_cut
        )

    def _replay_corpus(self):
        if self._corpus_replayed or not self.corpus_entries:
            return
        self._corpus_replayed = True
        self._corpus_prior_states_booted = int(self.summary.get("states_booted", 0))
        self.summary["corpus"] = {
            "configured": self.corpus_configured,
            "replay_boots_counted_in_states_booted": bool(
                self._reuse_corpus_states
            ),
            "entries_available": len(self.corpus_entries),
            "entries_replayed": 0,
            "entries_approximate": 0,
            "entries_not_found": 0,
            "entries_deferred": 0,
            "replay_max_entries": self.corpus_replay_max_entries,
            "replay_max_wall_time_s": self.corpus_replay_max_wall_time_s,
            "deferred_reason": None,
            "replay_boots": 0,
            "prefix_boots_reused": 0,
            "exploration_boots": 0,
            "replay_elapsed_s": 0.0,
            "records": [],
        }
        started = self.budget.clock()
        replay_boots_before = self.budget.booted
        records = self.summary["corpus"]["records"]
        prefix_dedup_enabled = bool(self._determinism_verified)
        prefix_cache = {}
        prefix_boots_reused = 0
        # Identify proper prefixes shared with deeper entries in the replay
        # window so a shorter entry booted before a longer entry captures the
        # recovery trace once instead of forcing a second boot.
        deeper_key_prefixes = set()
        deeper_point_prefixes = set()
        if prefix_dedup_enabled:
            window = self.corpus_entries[:self.corpus_replay_max_entries]
            for planned_entry in window:
                p_keys = planned_entry.get("keys") or ()
                for depth in range(1, len(p_keys)):
                    deeper_key_prefixes.add(chain_entry_id(p_keys[:depth]))
                p_points = planned_entry.get("point_ids") or ()
                for depth in range(1, len(p_points)):
                    deeper_point_prefixes.add(tuple(p_points[:depth]))

        def defer_entries(entries, reason):
            # This also records a wall-time stop partway through the last
            # entry, when there are no untouched entries left to defer.
            self.summary["corpus"]["deferred_reason"] = reason
            for deferred in entries:
                records.append({
                    "entry_id": str(deferred.get("id") or ""),
                    "status": "deferred",
                    "reason": str(reason),
                })
                self.summary["corpus"]["entries_deferred"] += 1

        if self._replay_corpus_parallel is not None and not self.plan_only:
            prefix_boots_reused = int(
                self._replay_corpus_parallel(
                    self,
                    started,
                    prefix_dedup_enabled,
                    deeper_key_prefixes,
                    deeper_point_prefixes,
                    defer_entries,
                )
            )
        else:
            for entry_ordinal, entry in enumerate(self.corpus_entries):
                if entry_ordinal >= self.corpus_replay_max_entries:
                    defer_entries(
                        self.corpus_entries[entry_ordinal:], "replay_entry_limit"
                    )
                    break
                if (
                    self.corpus_replay_max_wall_time_s is not None
                    and self.budget.clock() - started >= self.corpus_replay_max_wall_time_s
                ):
                    defer_entries(
                        self.corpus_entries[entry_ordinal:], "replay_wall_time_limit"
                    )
                    break
                expected_cuts = len(entry.get("keys") or entry.get("point_ids") or ())
                record = {
                    "entry_id": str(entry.get("id") or ""),
                    "status": "replayed",
                    "previous_outcome": entry.get("last_outcome"),
                    "resolutions": [],
                    "resolved_keys": [],
                }
                operations = self.calibration_operations
                trace_base = self.initial_state
                chain = ()
                final_result = None
                replay_wall_time_exhausted = False
                for cut_index in range(expected_cuts):
                    position, resolution, requested_key = self._resolve_corpus_cut(
                        entry, cut_index, operations
                    )
                    public_resolution = dict(resolution)
                    observed = public_resolution.pop("observed", None)
                    if observed is not None:
                        public_resolution["observed_key"] = observed
                    record["resolutions"].append(public_resolution)
                    if position is None:
                        record["status"] = "not_found"
                        record["key"] = requested_key
                        self.summary["corpus"]["entries_not_found"] += 1
                        break
                    observed = resolution["observed"]
                    record["resolved_keys"].append(observed)
                    operation = operations[position]
                    if self.plan_only:
                        if cut_index + 1 < expected_cuts:
                            record["status"] = "plan_requires_recovery_trace"
                        break
                    walker = _PrefixWalker(trace_base, operations, self.erase_fill)
                    prefix, erases = walker.state_at(position)
                    candidate = apply_interrupted_operation(
                        prefix,
                        operation,
                        backend_kind=self.backend_kind,
                        torn_word_mode=self._mode_for_cut(operation, cut_index + 1, chain),
                        erase_fill=self.erase_fill,
                        corruption_seed=self.corruption_seed,
                        total_erases=erases,
                        page_size=self.page_size,
                        erase_geometry=self.erase_geometry,
                        program_unit=self.program_unit,
                    )
                    chain = chain + (format_cut(operation, self.flash_base),)
                    is_final_cut = (cut_index + 1 == expected_cuts)
                    generation = cut_index + 1
                    configured_prefix = (entry.get("keys") or ())[:cut_index + 1]
                    prefix_id = chain_entry_id(
                        configured_prefix or record["resolved_keys"]
                    )
                    point_prefix = tuple((entry.get("point_ids") or ())[:cut_index + 1])
                    shared_deeper = bool(
                        prefix_dedup_enabled
                        and (
                            prefix_id in deeper_key_prefixes
                            or (point_prefix and point_prefix in deeper_point_prefixes)
                        )
                    )
                    if not is_final_cut or shared_deeper:
                        needs_trace = True
                    elif self.replay_only or not self._reuse_corpus_states:
                        needs_trace = False
                    elif self.order == "best_first":
                        needs_trace = True
                    else:
                        needs_trace = generation < self.max_cuts
                    prefix_key = None
                    if prefix_dedup_enabled:
                        prefix_key = (
                            candidate.identity_hex(),
                            tuple(
                                (
                                    str(c.get("operation", "")),
                                    int(c.get("operation_index", 0)),
                                    int(c.get("trace_sequence", 0)),
                                    str(c.get("address", "")),
                                )
                                for c in chain
                            ),
                        )
                    if prefix_dedup_enabled and not is_final_cut:
                        cached = prefix_cache.get(prefix_key)
                        if cached is not None and (not needs_trace or cached["has_trace"]):
                            final_result = cached["result"]
                            operations = cached["operations"]
                            trace_base = cached["trace_base"]
                            prefix_boots_reused += 1
                            continue
                    if self.corpus_replay_max_wall_time_s is not None:
                        elapsed_s = self.budget.clock() - started
                        if not self.budget.work_fits("boot", self.corpus_replay_max_wall_time_s - elapsed_s):
                            record["status"] = "budget_exhausted"
                            self.summary["corpus"]["entries_deferred"] += 1
                            replay_wall_time_exhausted = True
                            break
                    final_result, operations, trace_base = self._corpus_boot(
                        candidate, chain, operation, needs_trace=needs_trace,
                        has_deeper_cut=not is_final_cut,
                    )
                    budget_truncated = self._result_timed_out_by_point_budget(
                        final_result
                    )
                    # A boot the point budget cut off has a truncated trace:
                    # no other entry reuses it as its prefix.
                    if (
                        prefix_dedup_enabled
                        and prefix_key is not None
                        and not budget_truncated
                    ):
                        prev_cached = prefix_cache.get(prefix_key)
                        if prev_cached is None or (
                            needs_trace and not prev_cached["has_trace"]
                        ):
                            prefix_cache[prefix_key] = {
                                "result": final_result,
                                "operations": operations,
                                "trace_base": trace_base,
                                "has_trace": bool(needs_trace),
                            }
                    # Every physical replay boot carries its configured prefix
                    # identity and accumulated resolution evidence. Without this,
                    # intermediate rows look like live exploration and can
                    # incorrectly use positional matching.
                    prefix_resolutions = copy.deepcopy(record["resolutions"])
                    final_result["corpus_replay"] = {
                        "entry_id": record["entry_id"],
                        "prefix_entry_id": prefix_id,
                        "final": False,
                        "previous_outcome": entry.get("last_outcome"),
                        "previous_signature": copy.deepcopy(entry.get("signature")),
                        "resolutions": prefix_resolutions,
                    }
                    if entry.get("keys"):
                        final_result["corpus_replay"]["recorded_keys"] = (
                            copy.deepcopy(list(configured_prefix))
                        )
                    elif entry.get("point_ids"):
                        final_result["corpus_replay"]["recorded_point_ids"] = (
                            copy.deepcopy(list(entry["point_ids"]))
                        )
                    if budget_truncated and not is_final_cut:
                        # The next cut cannot be resolved in a truncated
                        # trace. The entry has no complete replay in this run.
                        record["status"] = "budget_exhausted"
                        record["reason"] = POINT_BUDGET_REPLAY_REASON
                        self.summary["corpus"]["entries_deferred"] += 1
                        break
                if record["status"] == "replayed" and final_result is not None:
                    final_result["corpus_replay"] = {
                        "entry_id": record["entry_id"],
                        "prefix_entry_id": chain_entry_id(
                            (entry.get("keys") or record["resolved_keys"])
                        ),
                        "final": True,
                        "previous_outcome": entry.get("last_outcome"),
                        "previous_signature": copy.deepcopy(entry.get("signature")),
                        "resolutions": copy.deepcopy(record["resolutions"]),
                    }
                    if entry.get("keys"):
                        final_result["corpus_replay"]["recorded_keys"] = copy.deepcopy(
                            list(entry["keys"])
                        )
                    elif entry.get("point_ids"):
                        final_result["corpus_replay"]["recorded_point_ids"] = (
                            copy.deepcopy(list(entry["point_ids"]))
                        )
                    self.summary["corpus"]["entries_replayed"] += 1
                    if any(
                        isinstance(res, dict) and res.get("status") == "approximate"
                        for res in (record.get("resolutions") or ())
                    ):
                        self.summary["corpus"]["entries_approximate"] += 1
                records.append(record)
                if replay_wall_time_exhausted:
                    defer_entries(
                        self.corpus_entries[entry_ordinal + 1:],
                        "replay_wall_time_limit",
                    )
                    break
        replay_boots = self.budget.booted - replay_boots_before
        self.summary["corpus"]["replay_boots"] = replay_boots
        self.summary["corpus"]["prefix_boots_reused"] = prefix_boots_reused
        replay_elapsed = max(0.0, self.budget.clock() - started)
        self.summary["corpus"]["replay_elapsed_s"] = round(replay_elapsed, 3)
        # Exploration has an independent count budget. Replayed boots remain
        # in total accounting but do not reduce the configured exploration cap.
        if self._reuse_corpus_states:
            self.budget.max_new_states += replay_boots
            self.budget.max_wall_time_s += replay_elapsed
        else:
            self.budget.booted = replay_boots_before
            self.budget.started_at += replay_elapsed

    def _mode_for_cut(self, operation, generation, chain):
        if self.torn_word_for_cut is None:
            return self.torn_word_mode
        return str(self.torn_word_for_cut(operation, generation, chain))

    def _eligible_count(self, operations):
        return _count_recovery_candidates(
            operations, self.recovery_operation_kinds, self.flash_base, self.address_ranges
        )

    def _maybe_cross_check(
        self, state, chain, generation, operation, selection_ordinal=None
    ):
        selected = (
            int(selection_ordinal)
            if selection_ordinal is not None
            else self.summary["states_booted"] + 1
        )
        if (
            generation < 2
            or self.cross_check is None
            or self.cross_check_every <= 0
            or (
                self.summary["cross_checks_run"] > 0
                and selected % self.cross_check_every != 0
            )
        ):
            return None
        self.budget.require_time("cross_check")
        self.summary["cross_checks_run"] += 1
        cross_check_started = self.budget.clock()
        try:
            outcome = self.budget.measure(
                "cross_check", self.cross_check, state, chain, generation, operation
            )
        except RecoveryTraceMismatch:
            raise
        except Exception as exc:
            raise RecoverySearchError(
                "live cross-check failed for {}: {}".format(
                    format_chain(chain)["text"], exc
                )
            )
        finally:
            self._cross_check_wall_s = (
                float(getattr(self, "_cross_check_wall_s", 0.0))
                + max(0.0, self.budget.clock() - cross_check_started)
            )
            self.summary["cross_check_wall_s"] = round(self._cross_check_wall_s, 6)
        self.summary["cross_checks_passed"] += 1
        return outcome

    def _coverage_plateau_reached(self):
        return (
            self.max_boots_without_new_coverage is not None
            and self._consecutive_boots_without_new_coverage
            >= self.max_boots_without_new_coverage
        )

    def _record_boot_coverage(self, parent_id, result, state, chain, generation):
        if self.coverage_for_result is not None:
            raw_units = self.coverage_for_result(result, state, chain, generation)
            units = (
                None
                if raw_units is None
                else tuple(_normalize_coverage_unit(u) for u in raw_units)
            )
        else:
            units = _extract_result_coverage_units(result)

        boot_ordinal = int(self.summary["states_booted"])
        entry = {}
        if units is None:
            if self.order == "coverage_guided":
                raise RecoverySearchError(
                    "state_search order 'coverage_guided' requires recovery coverage data on each booted state"
                )
            if self.max_boots_without_new_coverage is not None:
                raise RecoverySearchError(
                    "max_boots_without_new_coverage requires recovery coverage data on each booted state"
                )
            entry["coverage_units"] = frozenset()
            entry["coverage_signature"] = ()
            entry["reached_new_signature"] = False
            entry["new_coverage_units"] = ()
            entry["new_coverage_count"] = 0
            entry["diverged_from_prior_recovery"] = False
            entry["boot_ordinal"] = boot_ordinal
            entry["discovery_ordinal"] = int(self._discovery_counter)
            self._discovery_counter += 1
            self._parent_cov[parent_id] = {
                "entry": entry,
                "generation": int(generation),
                "children_booted": 0,
                "productive_children": 0,
                "failure_children": 0,
                "child_stall": 0,
                "bf_stall": 0,
            }
            return entry

        self._coverage_tracking_active = True
        had_prior_recovery_coverage = bool(self._recovery_coverage_seen)
        unit_set = frozenset(units)
        signature = _coverage_signature(unit_set)
        reached_new_signature = bool(
            signature and signature not in self._seen_signatures
        )
        if signature:
            self._seen_signatures.add(signature)
            self._signature_boot_count[signature] = (
                int(self._signature_boot_count.get(signature, 0)) + 1
            )
        new_units = tuple(
            sorted(
                (u for u in unit_set if u not in self._seen_coverage),
                key=lambda item: (str(type(item)), item),
            )
        )
        new_recovery_units = tuple(
            sorted(
                (u for u in unit_set if u not in self._recovery_coverage_seen),
                key=lambda item: (str(type(item)), item),
            )
        )
        for u in unit_set:
            self._seen_coverage.add(u)
            self._recovery_coverage_seen.add(u)
            self._unit_boot_count[u] = int(self._unit_boot_count.get(u, 0)) + 1
            if u not in self._unit_first_boot:
                self._unit_first_boot[u] = boot_ordinal

        if new_units:
            self._consecutive_boots_without_new_coverage = 0
            self.summary["boots_reaching_new_coverage"] += 1
        else:
            self._consecutive_boots_without_new_coverage += 1
        if (
            self._consecutive_boots_without_new_coverage
            > self.summary["max_consecutive_boots_without_new_coverage"]
        ):
            self.summary["max_consecutive_boots_without_new_coverage"] = (
                self._consecutive_boots_without_new_coverage
            )
        self.summary["consecutive_boots_without_new_coverage"] = (
            self._consecutive_boots_without_new_coverage
        )
        self.summary["coverage_units_reached"] = len(self._seen_coverage)

        formatted_chain = format_chain(chain)
        self.summary["coverage_by_boot"].append(
            {
                "boot_index": boot_ordinal,
                "generation": int(generation),
                "chain": formatted_chain["text"],
                "state_identity": state.identity_hex(),
                "boot_coverage_units": len(unit_set),
                "new_coverage_units": len(new_units),
                "cumulative_coverage_units": len(self._seen_coverage),
                "cumulative_recovery_coverage_units": len(
                    self._recovery_coverage_seen
                ),
                "consecutive_boots_without_new_coverage": (
                    self._consecutive_boots_without_new_coverage
                ),
            }
        )
        if isinstance(result.get("recovery_state_search"), dict):
            result["recovery_state_search"]["coverage"] = {
                "boot_index": boot_ordinal,
                "boot_coverage_units": len(unit_set),
                "new_coverage_units": len(new_units),
                "cumulative_coverage_units": len(self._seen_coverage),
                "cumulative_recovery_coverage_units": len(
                    self._recovery_coverage_seen
                ),
                "reached_new_coverage": bool(new_units),
            }

        entry["coverage_units"] = unit_set
        entry["coverage_signature"] = signature
        entry["reached_new_signature"] = reached_new_signature
        entry["new_coverage_units"] = new_units
        entry["new_coverage_count"] = len(new_units)
        entry["diverged_from_prior_recovery"] = bool(
            had_prior_recovery_coverage and new_recovery_units
        )
        entry["boot_ordinal"] = boot_ordinal
        entry["discovery_ordinal"] = int(self._discovery_counter)
        self._discovery_counter += 1
        self._parent_cov[parent_id] = {
            "entry": entry,
            "generation": int(generation),
            "children_booted": 0,
            "productive_children": 0,
            "failure_children": 0,
            "child_stall": 0,
            "bf_stall": 0,
        }
        return entry

    def configure_read_set_reuse(
        self,
        determinism_verified=None,
        read_tracking_complete=None,
        read_tracking_incomplete_reason=None,
        untracked_regions=None,
        observed_persistent_ranges=None,
        immutable_region_sha256=None,
    ):
        """Evaluate gating conditions for read-set reuse and update summary."""
        if not self._read_set_requested:
            self._read_set_active = False
            self._read_set_refused_reason = None
            return False
        if determinism_verified is not None:
            self._determinism_verified = bool(determinism_verified)
            self._read_set_determinism_verified = bool(determinism_verified)
        if read_tracking_complete is not None:
            self._read_set_tracking_complete = bool(read_tracking_complete)
        if read_tracking_incomplete_reason is not None:
            self._read_set_tracking_incomplete_reason = str(
                read_tracking_incomplete_reason
            )
        if untracked_regions is not None:
            self._read_set_untracked_regions = [
                dict(item) for item in untracked_regions
            ]
        refused = None
        if self.plan_only or self.replay_only:
            refused = "unsupported_in_plan_or_replay_only"
        elif not self._read_set_tracking_complete:
            refused = (
                self._read_set_tracking_incomplete_reason
                or "incomplete_read_tracking"
            )
        elif self._read_set_determinism_verified is not True:
            refused = "determinism_check_not_passed"
        self._read_set_refused_reason = refused
        self._read_set_active = refused is None
        report = self.summary.setdefault("read_set_reuse", {
            "requested": True,
            "active": False,
            "refused_reason": None,
            "read_tracking_complete": True,
            "read_tracking_incomplete_reason": None,
            "untracked_regions": [],
            "determinism_verified": False,
            "verify_every": self.read_set_verify_every,
            "entries_recorded": 0,
            "hits": 0,
            "verifications_run": 0,
            "verifications_passed": 0,
            "verifications_failed": 0,
            "total_read_bytes_recorded": 0,
            "max_read_bytes_recorded": 0,
        })
        report["active"] = bool(self._read_set_active)
        report["refused_reason"] = refused
        report["read_tracking_complete"] = bool(self._read_set_tracking_complete)
        report["read_tracking_incomplete_reason"] = (
            self._read_set_tracking_incomplete_reason
        )
        report["untracked_regions"] = [
            dict(item) for item in self._read_set_untracked_regions
        ]
        report["determinism_verified"] = bool(
            self._read_set_determinism_verified is True
        )
        if observed_persistent_ranges:
            report["observed_persistent_ranges"] = [
                dict(item) for item in observed_persistent_ranges
            ]
        if immutable_region_sha256:
            report["immutable_region_sha256"] = str(immutable_region_sha256)
        return self._read_set_active

    def _disable_read_set_reuse(self, reason, untracked_regions=None):
        self._read_set_tracking_complete = False
        if not self._read_set_tracking_incomplete_reason:
            self._read_set_tracking_incomplete_reason = str(
                reason or "incomplete_read_tracking"
            )
        if untracked_regions:
            self._read_set_untracked_regions = [
                dict(item) for item in untracked_regions
            ]
        self._read_set_active = False
        if not self._read_set_refused_reason:
            self._read_set_refused_reason = self._read_set_tracking_incomplete_reason
        report = self.summary.get("read_set_reuse")
        if isinstance(report, dict):
            report["active"] = False
            report["refused_reason"] = self._read_set_refused_reason
            report["read_tracking_complete"] = False
            report["read_tracking_incomplete_reason"] = (
                self._read_set_tracking_incomplete_reason
            )
            if untracked_regions:
                report["untracked_regions"] = [
                    dict(item) for item in untracked_regions
                ]

    def _resolve_stimulus_setup_key(self, state, chain, generation):
        if callable(self._stimulus_setup_key):
            return self._stimulus_setup_key(state, chain, int(generation))
        if self._stimulus_setup_key is not None:
            return self._stimulus_setup_key
        return "default"

    def _parent_meta(self, parent):
        vparent = self._read_set_virtual_parents.get(parent)
        if vparent is not None:
            return vparent
        return self.results[parent]["recovery_state_search"]

    def _parent_trace(self, parent):
        vparent = self._read_set_virtual_parents.get(parent)
        if vparent is not None:
            return self._traces[vparent["donor_index"]]
        return self._traces[parent]

    def _lookup_read_set_entry(self, state, chain, generation):
        if not self._read_set_active:
            return None
        setup_key = self._resolve_stimulus_setup_key(state, chain, generation)
        require_trace = int(generation) < self.max_cuts
        return self._read_set_cache.lookup(
            state, setup_key, require_recovery_trace=require_trace
        )

    @staticmethod
    def _result_timed_out_by_point_budget(result):
        if not isinstance(result, dict):
            return False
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
            stop_reason = str(signals.get("phase2_stop_reason") or "")
            if stop_reason.startswith("wall_timeout(") and "point_budget" in stop_reason:
                return True
        for cycle in result.get("boot_cycles") or ():
            if isinstance(cycle, dict):
                if cycle.get("point_budget_exceeded") is True:
                    return True
                cs = cycle.get("signals")
                if isinstance(cs, dict) and cs.get("point_budget_exceeded") is True:
                    return True
        return False

    def _restored_rows_truncated_by_point_budget(self):
        """Recompute ``_point_budget_truncated`` from restored result rows.

        Applies the conditions ``_boot`` and ``_commit_corpus_boot`` apply when
        a boot is committed, so a resumed search reports what the uninterrupted
        one does even when its checkpoint did not save the flag.
        """
        for result in self.results:
            if not self._result_timed_out_by_point_budget(result):
                continue
            generation = int(result["recovery_state_search"]["generation"])
            if not result.get("corpus_replay_step"):
                if generation < self.max_cuts:
                    return True
                continue
            replay = result.get("corpus_replay")
            if isinstance(replay, dict) and replay.get("final") is False:
                # The entry had a further cut to resolve in this boot's trace.
                return True
            if self._reuse_corpus_states and generation < self.max_cuts:
                return True
        return False

    def _record_boot_read_set(
        self, parent, state, chain, generation, result, trace_base_state, obs
    ):
        if not self._read_set_requested or not isinstance(obs, dict):
            return
        if isinstance(result, dict) and (
            result.get("boot_outcome") == "timeout"
            or self._result_timed_out_by_point_budget(result)
        ):
            return
        if obs.get("complete") is False:
            reason = str(obs.get("incomplete_reason") or "incomplete_read_tracking")
            self._disable_read_set_reuse(
                reason, untracked_regions=obs.get("untracked_regions")
            )
            result["recovery_state_search"]["read_set"] = {
                "complete": False,
                "incomplete_reason": reason,
            }
            return
        if not self._read_set_active or obs.get("complete") is not True:
            return
        spans_by_region = obs.get("spans_by_region")
        if not isinstance(spans_by_region, dict):
            self._disable_read_set_reuse("incomplete_read_tracking:missing_read_spans")
            result["recovery_state_search"]["read_set"] = {
                "complete": False,
                "incomplete_reason": "incomplete_read_tracking:missing_read_spans",
            }
            return
        missing_regions = [
            region_obj.name
            for region_obj in state.regions
            if region_obj.name not in spans_by_region
        ]
        if missing_regions:
            reason = "incomplete_read_tracking:region={}:missing_read_spans".format(
                missing_regions[0]
            )
            self._disable_read_set_reuse(
                reason,
                untracked_regions=[
                    {"region": r, "reason": "missing_read_spans"}
                    for r in missing_regions
                ],
            )
            result["recovery_state_search"]["read_set"] = {
                "complete": False,
                "incomplete_reason": reason,
            }
            return
        setup_key = obs.get("stimulus_setup_key")
        if setup_key is None:
            setup_key = self._resolve_stimulus_setup_key(state, chain, generation)
        has_trace = bool(
            obs.get("has_recovery_trace", int(generation) < self.max_cuts)
        )
        final_delta = obs.get("final_state_delta")
        if final_delta is None and obs.get("final_state") is not None:
            final_delta = compute_state_delta(
                state,
                obs["final_state"],
                written_spans_by_region=obs.get("written_spans_by_region"),
                program_unit=self.program_unit,
            )
        trace_base_delta = None
        if (
            trace_base_state is not None
            and trace_base_state is not state
            and trace_base_state.identity_hex() != state.identity_hex()
        ):
            trace_base_delta = compute_state_delta(
                state, trace_base_state, program_unit=self.program_unit
            )
        entry = self._read_set_cache.record(
            donor_index=parent,
            donor_state=state,
            stimulus_setup_key=setup_key,
            spans_by_region=spans_by_region,
            has_recovery_trace=has_trace,
            final_state_delta=final_delta,
            trace_base_delta=trace_base_delta,
        )
        if entry is not None:
            report = self.summary["read_set_reuse"]
            report["entries_recorded"] = self._read_set_cache.entry_count
            report["total_read_bytes_recorded"] += entry.read_byte_count
            if entry.read_byte_count > report["max_read_bytes_recorded"]:
                report["max_read_bytes_recorded"] = entry.read_byte_count
            result["recovery_state_search"]["read_set"] = {
                "complete": True,
                "read_bytes": entry.read_byte_count,
                "span_count": sum(
                    len(spans) for spans in entry.spans_by_region.values()
                ),
            }

    def _verify_read_set_hit(self, state, chain, generation, entry):
        donor_idx = entry.donor_index
        donor_result = self.results[donor_idx]
        donor_ops = self._traces[donor_idx]
        self.budget.require_time("boot")
        report = self.summary["read_set_reuse"]
        report["verifications_run"] += 1
        if self._verify_read_set_reuse is not None:
            actual = self.budget.measure(
                "boot", self._verify_read_set_reuse, state, chain, generation, entry
            )
        else:
            actual = self.budget.measure(
                "boot", self.boot_state, state, chain, generation
            )
        actual_final_state = None
        if len(actual) == 2:
            actual_result, actual_ops = actual
        elif len(actual) == 3:
            actual_result, actual_ops, third = actual
            if self._verify_read_set_reuse is not None:
                actual_final_state = third
        else:
            raise RecoverySearchError(
                "read-set verification boot must return (result, operations[, final_state])"
            )
        actual_obs = None
        if isinstance(actual_result, dict):
            actual_obs = actual_result.pop("_read_set_observation", None)
        if actual_final_state is None and isinstance(actual_obs, dict):
            if actual_obs.get("final_state") is not None:
                actual_final_state = actual_obs["final_state"]
            elif actual_obs.get("final_state_delta") is not None:
                actual_final_state = apply_state_delta(
                    state, actual_obs["final_state_delta"]
                )
        expected_final_state = (
            apply_state_delta(state, entry.final_state_delta)
            if entry.final_state_delta is not None
            else None
        )
        check_ops = bool(
            entry.has_recovery_trace
            and int(generation) < self.max_cuts
        )
        comparison = compare_read_set_verification(
            donor_result=donor_result,
            donor_operations=donor_ops,
            expected_final_state=expected_final_state,
            actual_result=actual_result,
            actual_operations=actual_ops,
            actual_final_state=actual_final_state,
            check_operations=check_ops,
        )
        if not comparison.get("matched"):
            report["verifications_failed"] += 1
            detail = {
                "classification": "read_set_reuse_mismatch",
                "donor_state_identity": entry.donor_identity,
                "candidate_state_identity": state.identity_hex(),
                "chain": format_chain(chain),
                "differences": comparison.get("differences") or [],
            }
            report["last_mismatch"] = detail
            raise RecoveryTraceMismatch(
                "read-set reuse verification disagreed with live boot for {}".format(
                    format_chain(chain)["text"]
                ),
                detail,
                "recovery_state_read_set_mismatch",
            )
        report["verifications_passed"] += 1
        return {
            "verified": True,
            "matched": True,
            "donor_state_identity": entry.donor_identity,
            "final_state_checked": bool(
                expected_final_state is not None and actual_final_state is not None
            ),
        }

    def _enqueue_read_set_virtual_parent(
        self, donor_idx, state, chain, generation, entry, parent=None, index=None
    ):
        donor_trace = self._traces[donor_idx]
        if int(generation) >= self.max_cuts or not donor_trace:
            return False
        identity = state.identity_hex()
        vid = _VIRTUAL_PARENT_BASE + len(self._read_set_virtual_parents)
        self._read_set_virtual_parents[vid] = {
            "donor_index": int(donor_idx),
            "generation": int(generation),
            "state_identity": identity,
            "chain": format_chain(chain),
            "reused": True,
            "reuse_kind": "read_set",
        }
        reused_trace_base = apply_state_delta(state, entry.trace_base_delta)
        self._trace_bases[vid] = reused_trace_base
        self._frames.append((vid, 0, reused_trace_base, 0))
        if donor_idx in self._parent_cov:
            donor_node = self._parent_cov[donor_idx]
            self._parent_cov[vid] = {
                "entry": dict(donor_node["entry"]),
                "generation": int(generation),
                "children_booted": 0,
                "productive_children": 0,
                "failure_children": 0,
                "child_stall": 0,
                "bf_stall": 0,
            }
        if self.order == "best_first" and index is not None:
            self._state_tier[identity] = self._cut_region_tier(parent, index)
        return True

    def _boot(
        self,
        state,
        chain,
        generation,
        operation=None,
        cross_check_ordinal=None,
    ):
        self.budget.require_time("boot")
        checks_run = self.summary["cross_checks_run"]
        checks_passed = self.summary["cross_checks_passed"]
        checked = self._maybe_cross_check(
            state, chain, generation, operation, selection_ordinal=cross_check_ordinal,
        )
        try:
            self.budget.require_time("boot")
        except SearchWallTimeReached:
            # The visit is still pending. Keep the timing observation, and
            # count the proof when its associated boot can be committed.
            self.summary["cross_checks_run"] = checks_run
            self.summary["cross_checks_passed"] = checks_passed
            raise
        started = self.budget.clock() if self.plan_only else None
        booted = self.budget.measure("boot", self.boot_state, state, chain, generation)
        self.budget.booted += 1
        if self.plan_only:
            self._boot_times.append(max(0.0, self.budget.clock() - started))
        if len(booted) == 2:
            result, operations = booted
            trace_base_state = state
        elif len(booted) == 3:
            result, operations, trace_base_state = booted
        else:
            raise RecoverySearchError(
                "boot_state must return result, operations, and optional trace base"
            )
        read_set_obs = (
            result.pop("_read_set_observation", None)
            if isinstance(result, dict)
            else None
        )
        attach_search_metadata(result, chain, state, generation)
        if self._resumed:
            result["recovery_state_search"]["resume_origin"] = "after_resume"
        if checked is not None and checked is not False:
            result["recovery_state_search"]["cross_check"] = checked
        parent = len(self.results)
        identity = state.identity_hex()
        self._seen[identity] = result
        self._state_result_index[identity] = parent
        self._trace_bases[parent] = trace_base_state
        self.results.append(result)
        self._traces.append(self._normalize_trace(operations))
        if self._result_timed_out_by_point_budget(result):
            if int(generation) < self.max_cuts:
                self._point_budget_truncated = True
        elif self._traces[-1]:
            self._frames.append((parent, 0, trace_base_state, 0))
        self.summary["states_booted"] += 1
        if generation == 1:
            self.summary["single_cut_states_booted"] += 1
            if chain and chain[0].get("operation") == "erase":
                self.summary["single_cut_erase_states_booted"] += 1
            else:
                self.summary["single_cut_program_states_booted"] += 1
        else:
            self.summary["deeper_cut_states_booted"] += 1
        self._record_boot_read_set(
            parent, state, chain, generation, result, trace_base_state, read_set_obs
        )
        return self._record_boot_coverage(parent, result, state, chain, generation)

    def _source(self, parent):
        if parent is None:
            return self.calibration_operations, ()
        chain = self._parent_meta(parent)["chain"]["cuts"]
        return self._parent_trace(parent), tuple(chain)

    def cross_check_source(self, cuts):
        """Look up the original parent boot only when a live check disagrees."""
        path = [c["trace_sequence"] for c in cuts[:-1]]
        for index, result in enumerate(self.results):
            meta = result["recovery_state_search"]
            if path == [c["trace_sequence"] for c in meta["chain"]["cuts"]]:
                ops = self._traces[index]
                return (ops[:cuts[-1]["trace_sequence"] + 1], len(ops),
                        result.get("recovery_boot_start_identity"),
                        result.get("recovery_trace_base_identity"))
        raise RecoverySearchError("missing computed-source recovery trace")

    def preflight_states(self, count):
        """Walk calibration once and sample the first distinct selected states."""
        if count <= 0:
            return
        selected = set(self.first_cuts)
        seen = set()
        prefix = self.initial_state
        erases = 0
        for op in self.calibration_operations:
            if (op["kind"], op["operation_index"]) in selected:
                state = self._interrupted_state(prefix, op, (), erases)
                identity = state.identity_hex()
                if identity not in seen:
                    yield state, (format_cut(op, self.flash_base),)
                    seen.add(identity)
                    if len(seen) == count:
                        return
            prefix = apply_completed_operation(prefix, op, self.erase_fill)
            erases += op["kind"] == "erase"

    def _interrupted_state(self, prefix, op, chain, erases):
        return apply_interrupted_operation(
            prefix, op, backend_kind=self.backend_kind,
            torn_word_mode=self._mode_for_cut(op, len(chain) + 1, chain),
            erase_fill=self.erase_fill, corruption_seed=self.corruption_seed,
            total_erases=erases, page_size=self.page_size, program_unit=self.program_unit,
            erase_geometry=self.erase_geometry,
        )

    def _promote_to_shallower_chain(
        self, prior, parent, index, state, chain, generation, operation, ordinal
    ):
        identity = state.identity_hex()
        prior_meta = prior["recovery_state_search"]
        prior_gen = int(prior_meta["generation"])
        checked = None
        if ordinal is not None:
            checked = self._maybe_cross_check(
                state, chain, generation, operation, ordinal
            )
        old_chain_dict = prior_meta["chain"]
        old_cuts = tuple(old_chain_dict["cuts"])
        old_cross_check = prior_meta.pop("cross_check", None)

        self._count_reuse(self.summary, old_cuts)
        add_equivalent_chain(prior, old_cuts, old_cross_check)

        prior_meta["generation"] = int(generation)
        prior_meta["chain"] = format_chain(chain)
        if chain:
            prior["fault_at"] = int(chain[0]["operation_index"])
            prior["fault_address"] = chain[-1]["address"]
        if prior_gen > 1 and generation == 1:
            self.summary["deeper_cut_states_booted"] = max(
                0, int(self.summary["deeper_cut_states_booted"]) - 1
            )
            self.summary["single_cut_states_booted"] += 1
            if chain and chain[0].get("operation") == "erase":
                self.summary["single_cut_erase_states_booted"] += 1
            else:
                self.summary["single_cut_program_states_booted"] += 1

        if ordinal is None and generation == 2 and old_cross_check is not None:
            checked = old_cross_check
        if checked is not None and checked is not False:
            prior_meta["cross_check"] = checked

        if identity in self._booted_states:
            self._booted_states[identity]["parent"] = parent
            self._booted_states[identity]["chain"] = chain
        if self.order == "best_first":
            self._state_tier[identity] = self._cut_region_tier(parent, index)

        parent_id = self._state_result_index.get(identity)
        if parent_id is None:
            for idx, r in enumerate(self.results):
                if r.get("recovery_state_search", {}).get("state_identity") == identity:
                    parent_id = idx
                    self._state_result_index[identity] = idx
                    break
        if parent_id is not None:
            if parent_id in self._parent_cov:
                self._parent_cov[parent_id]["generation"] = int(generation)
            if prior_gen >= self.max_cuts and generation < self.max_cuts:
                in_frames = any(f[0] == parent_id for f in self._frames)
                if not in_frames:
                    if (
                        hasattr(self, "edges")
                        and identity in getattr(self, "edges", {})
                        and not self._traces[parent_id]
                    ):
                        terminal_count = int(
                            getattr(self, "terminal", {}).get(identity, 0)
                        )
                        self.summary["recovery_operations_excluded_by_max_cuts"] = max(
                            0,
                            int(self.summary["recovery_operations_excluded_by_max_cuts"])
                            - terminal_count,
                        )
                        excluded_type, excluded_addr = getattr(
                            self, "filters", {}
                        ).get(identity, (0, 0))
                        self.summary["recovery_operations_excluded_by_fault_type"] += (
                            excluded_type
                        )
                        self.summary["recovery_operations_excluded_by_address"] += (
                            excluded_addr
                        )
                        self.summary["recovery_operations_seen"] += (
                            excluded_type + excluded_addr
                        )
                        edge_map = self.edges[identity]
                        self._traces[parent_id] = tuple(
                            edge_map[k] for k in sorted(edge_map)
                        )
                    else:
                        if self.order == "write_site" and not self._traces[parent_id]:
                            self._site_retrace(
                                prior, parent_id, state, chain, generation
                            )
                        eligible = self._eligible_count(self._traces[parent_id])
                        self.summary["recovery_operations_excluded_by_max_cuts"] = max(
                            0,
                            int(self.summary["recovery_operations_excluded_by_max_cuts"])
                            - eligible,
                        )
                    if self._traces[parent_id]:
                        trace_base = self._trace_bases.get(parent_id, state)
                        self._frames.append((parent_id, 0, trace_base, 0))
                        self._bf_schedule_cache.pop(parent_id, None)
                        self._bf_excluded_counts.pop(parent_id, None)
                        self._bf_tiers_cache.pop(parent_id, None)
                        self._drop_prefix_walker(parent_id)

    def _visit(self, parent, index, state):
        operations, prefix = self._source(parent)
        operation = operations[index]
        chain = prefix + (format_cut(operation, self.flash_base),)
        generation = len(chain)
        ordinal = None
        if generation > 2:
            ordinal = self._deeper_cross_check_candidates + 1
        identity = state.identity_hex()
        prior = self._seen.get(identity)
        if prior is None:
            prior_rs = self._read_set_seen.get(identity)
            if prior_rs is not None:
                donor_idx = int(prior_rs["donor_index"])
                donor_result = self.results[donor_idx]
                checked = None
                if ordinal is not None:
                    checked = self._maybe_cross_check(
                        state, chain, generation, operation, ordinal
                    )
                    self._deeper_cross_check_candidates = ordinal
                if (
                    generation < self.max_cuts
                    and not prior_rs.get("expanded")
                ):
                    entry = self._lookup_read_set_entry(state, chain, generation)
                    if entry is not None:
                        prior_rs["expanded"] = self._enqueue_read_set_virtual_parent(
                            entry.donor_index, state, chain, generation, entry, parent, index
                        )
                        donor_result = self.results[entry.donor_index]
                    else:
                        # Shallower chain needs a trace not captured by earlier donor; boot it.
                        prior_rs = None
                if prior_rs is not None:
                    self._count_reuse(self.summary, chain, reuse_kind="exact")
                    add_equivalent_chain(
                        donor_result,
                        chain,
                        checked,
                        extra={
                            "reuse_kind": "exact",
                            "state_identity": identity,
                            "donor_state_identity": donor_result["recovery_state_search"]["state_identity"],
                        },
                    )
                    return

            rs_entry = self._lookup_read_set_entry(state, chain, generation)
            if rs_entry is not None:
                checked = None
                if ordinal is not None:
                    checked = self._maybe_cross_check(
                        state, chain, generation, operation, ordinal
                    )
                next_hit_ordinal = self._read_set_hits + 1
                verification = None
                if (
                    self.read_set_verify_every > 0
                    and (next_hit_ordinal - 1) % self.read_set_verify_every == 0
                ):
                    verification = self._verify_read_set_hit(
                        state, chain, generation, rs_entry
                    )
                self._read_set_hits = next_hit_ordinal
                if ordinal is not None:
                    self._deeper_cross_check_candidates = ordinal
                donor_idx = rs_entry.donor_index
                donor_result = self.results[donor_idx]
                self._count_reuse(self.summary, chain, reuse_kind="read_set")
                self.summary["read_set_reuse"]["hits"] += 1
                expanded = self._enqueue_read_set_virtual_parent(
                    donor_idx, state, chain, generation, rs_entry, parent, index
                )
                self._read_set_seen[identity] = {
                    "donor_index": donor_idx,
                    "generation": int(generation),
                    "expanded": bool(expanded),
                }
                extra = {
                    "reuse_kind": "read_set",
                    "state_identity": identity,
                    "donor_state_identity": rs_entry.donor_identity,
                    "read_bytes": rs_entry.read_byte_count,
                }
                if verification is not None:
                    extra["read_set_verification"] = verification
                add_equivalent_chain(donor_result, chain, checked, extra=extra)
                return

            child_entry = self._boot(state, chain, generation, operation, ordinal)
            if ordinal is not None:
                self._deeper_cross_check_candidates = ordinal
            self._booted_states[identity] = {
                "state": state,
                "parent": parent,
                "chain": chain,
            }
            if self.order == "best_first":
                self._state_tier[identity] = self._cut_region_tier(parent, index)
            if parent is not None and parent in self._parent_cov:
                pnode = self._parent_cov[parent]
                pnode["children_booted"] += 1
                psig = pnode["entry"].get("coverage_signature", ())
                if psig:
                    self._expanded_signatures.add(psig)
                child_result = self.results[-1]
                child_outcome = child_result.get("boot_outcome")
                child_failed = child_outcome not in (None, "success")
                if child_failed:
                    pnode["failure_children"] = (
                        int(pnode.get("failure_children", 0)) + 1
                    )
                has_new_cov = bool(
                    child_entry is not None
                    and int(child_entry.get("new_coverage_count", 0)) > 0
                )
                if has_new_cov:
                    pnode["productive_children"] += 1
                    pnode["child_stall"] = 0
                    if psig:
                        self._productive_signatures.add(psig)
                else:
                    pnode["child_stall"] += 1
                if has_new_cov or child_failed:
                    pnode["bf_stall"] = 0
                else:
                    pnode["bf_stall"] = int(pnode.get("bf_stall", 0)) + 1
            return
        if self.order in GENERATION_INTERLEAVING_ORDERS and generation < int(
            prior["recovery_state_search"]["generation"]
        ):
            self._promote_to_shallower_chain(
                prior, parent, index, state, chain, generation, operation, ordinal
            )
            if ordinal is not None:
                self._deeper_cross_check_candidates = ordinal
            return
        checked = None
        if ordinal is not None:
            checked = self._maybe_cross_check(state, chain, generation, operation, ordinal)
            self._deeper_cross_check_candidates = ordinal
        self._count_reuse(self.summary, chain)
        add_equivalent_chain(prior, chain, checked)

    @staticmethod
    def _count_reuse(summary, chain, reuse_kind="exact"):
        summary["states_reused"] += 1
        if reuse_kind == "read_set":
            summary["states_reused_by_read_set"] = (
                int(summary.get("states_reused_by_read_set", 0)) + 1
            )
        else:
            summary["states_reused_exact"] = (
                int(summary.get("states_reused_exact", 0)) + 1
            )
        field = ("erase_first_states_reused" if chain[0]["operation"] == "erase"
                 else "program_first_states_reused")
        summary[field] += 1

    def _selected(self, operation, first, selected, counts):
        if first:
            if (operation["kind"], operation["operation_index"]) not in selected:
                return False
            counts["first_cut_states_computed"] += 1
            field = ("first_cut_erase_states_computed" if operation["kind"] == "erase"
                     else "first_cut_program_states_computed")
            counts[field] += 1
        else:
            counts["recovery_operations_seen"] += 1
            exclusion = _recovery_exclusion(
                operation, self.recovery_operation_kinds, self.flash_base, self.address_ranges
            )
            if exclusion:
                counts[exclusion] += 1
                return False
            counts["recovery_operations_considered"] += 1
        counts["states_computed"] += 1
        return True

    def _bf_trace_tiers(self, parent):
        cached = self._bf_tiers_cache.get(parent)
        if cached is not None:
            return cached
        operations, _ = self._source(parent)
        classified = classify_trace_operation_tiers(
            operations,
            flash_base=self.flash_base,
            page_size=self.page_size,
            erase_geometry=self.erase_geometry,
            slot_ranges=self.slot_ranges,
            critical_regions=self.critical_regions,
            metadata_regions=self.metadata_regions,
            bootloader_region=self.bootloader_region,
            trailer_regions=self.trailer_regions,
            boundary_regions=self.boundary_regions,
        )
        tiers = _OperationTiers(classified)
        self._bf_tiers_cache[parent] = tiers
        return tiers

    def _cut_region_tier(self, parent, index):
        tiers = self._bf_trace_tiers(parent)
        if 0 <= index < len(tiers):
            return tiers[index][2]
        return "bulk"

    def _cut_tier_key(self, parent, index):
        tiers = self._bf_trace_tiers(parent)
        if 0 <= index < len(tiers):
            rank, sub_tier, _ = tiers[index]
            return (rank, sub_tier)
        return (2, 1)

    def _bf_schedule(self, parent, selected):
        cached = self._bf_schedule_cache.get(parent)
        if cached is not None:
            return cached
        operations, _ = self._source(parent)
        tiers = self._bf_trace_tiers(parent)
        if parent is None:
            eligible = [
                idx
                for idx, op in enumerate(_operation_fields(operations, {"kind", "operation_index"}))
                if (op["kind"], op["operation_index"]) in selected
            ]
            ordered = array(
                "i",
                sorted(
                    eligible,
                    key=lambda idx: (tiers[idx][0], tiers[idx][1], idx),
                ),
            )
        else:
            excluded = []
            eligible = []
            erase_indices = set()
            for idx, op in enumerate(_operation_fields(operations, _FILTER_FIELDS)):
                if (
                    _recovery_exclusion(
                        op,
                        self.recovery_operation_kinds,
                        self.flash_base,
                        self.address_ranges,
                    )
                    is not None
                ):
                    excluded.append(idx)
                else:
                    eligible.append(idx)
                    if op["kind"] == "erase":
                        erase_indices.add(idx)
            self._bf_excluded_counts[parent] = len(excluded)
            ordered = array("i", excluded)
            ordered.extend(
                sorted(
                    eligible,
                    key=lambda idx: (
                        tiers[idx][0],
                        tiers[idx][1],
                        0 if idx in erase_indices else 1,
                        idx,
                    ),
                )
            )
        self._bf_schedule_cache[parent] = ordered
        return ordered

    def _get_prefix_walker(self, parent, base_state):
        walker = self._bf_walkers.get(parent)
        if walker is None:
            operations, _ = self._source(parent)
            walker = _PrefixWalker(
                base_state, operations, self.erase_fill, stride=self._PREFIX_WALKER_STRIDE
            )
            self._bf_walkers[parent] = walker
            if len(self._bf_walkers) > self._PREFIX_WALKERS_RETAINED:
                del self._bf_walkers[self._bf_walker_order.popleft()]
        else:
            self._bf_walker_order.remove(parent)
        self._bf_walker_order.append(parent)
        return walker

    def _drop_prefix_walker(self, parent):
        if self._bf_walkers.pop(parent, None) is not None:
            self._bf_walker_order.remove(parent)

    def _ensure_bf_gen1_state_map(self, selected):
        if self._bf_gen1_state_to_index is not None:
            return
        mapping = {}
        operations = self.calibration_operations
        if self.initial_state is None:
            for idx, op in enumerate(operations):
                if (op["kind"], op["operation_index"]) not in selected:
                    continue
                target = op.get("target")
                if target is not None and hasattr(target, "identity_hex"):
                    ident = target.identity_hex()
                    if ident not in mapping:
                        mapping[ident] = idx
            self._bf_gen1_state_to_index = mapping
            return
        if len(self.first_cuts) > 64:
            self._bf_gen1_state_to_index = mapping
            return
        walker = self._get_prefix_walker(None, self.initial_state)
        for idx, op in enumerate(operations):
            if (op["kind"], op["operation_index"]) not in selected:
                continue
            prefix, erases = walker.state_at(idx)
            cand = apply_interrupted_operation(
                prefix,
                op,
                backend_kind=self.backend_kind,
                torn_word_mode=self._mode_for_cut(op, 1, ()),
                erase_fill=self.erase_fill,
                corruption_seed=self.corruption_seed,
                total_erases=erases,
                page_size=self.page_size,
                erase_geometry=self.erase_geometry,
                program_unit=self.program_unit,
            )
            ident = cand.identity_hex()
            if ident not in mapping:
                mapping[ident] = idx
        self._bf_gen1_state_to_index = mapping

    def _expand_gen1_index(self, frames, gen1_idx, selected, counts):
        g_frame_pos = None
        for pos, f in enumerate(frames):
            if f[0] is None:
                g_frame_pos = pos
                break
        if g_frame_pos is None:
            return None
        _, g_cursor, g_base, _ = frames[g_frame_pos]
        self._bf_gen1_expanded.add(gen1_idx)
        g_schedule = self._bf_schedule(None, selected)
        while (
            g_cursor < len(g_schedule)
            and g_schedule[g_cursor] in self._bf_gen1_expanded
        ):
            g_cursor += 1
        if g_cursor < len(g_schedule):
            frames[g_frame_pos] = (None, g_cursor, g_base, 0)
        else:
            del frames[g_frame_pos]
        op = self.calibration_operations[gen1_idx]
        self._last_expanded_parent = None
        self._last_expanded_index = gen1_idx
        if not self._selected(op, True, selected, counts):
            return None
        key = (None, gen1_idx)
        candidate = self._computed_frontier.pop(key, None)
        if candidate is None:
            if "target" in op:
                candidate = op["target"]
            else:
                walker = self._get_prefix_walker(None, g_base)
                prefix, erases = walker.state_at(gen1_idx)
                candidate = apply_interrupted_operation(
                    prefix,
                    op,
                    backend_kind=self.backend_kind,
                    torn_word_mode=self._mode_for_cut(op, 1, ()),
                    erase_fill=self.erase_fill,
                    corruption_seed=self.corruption_seed,
                    total_erases=erases,
                    page_size=self.page_size,
                    erase_geometry=self.erase_geometry,
                    program_unit=self.program_unit,
                )
        return None, gen1_idx, candidate

    def _expand(self, frames, selected, counts, preview=False):
        self._last_expanded_parent = None
        self._last_expanded_index = None
        self._last_expand_batched = False
        self._last_skipped_exclusions = {}
        if self.order == "write_site" and not self.plan_only:
            return self._expand_write_site(frames, selected, counts, preview)
        if self.plan_only or (self.order != "best_first" and preview):
            parent, index, prefix, erases = frames.popleft()
            self._last_expanded_parent = parent
            operations, chain = self._source(parent)
            if len(chain) >= self.max_cuts:
                counts[
                    "recovery_operations_excluded_by_max_cuts"
                ] += self._eligible_count(operations)
                return
            self._last_expanded_index = index
            op = operations[index]
            if index + 1 < len(operations):
                completed = apply_completed_operation(prefix, op, self.erase_fill)
                frames.appendleft((parent, index + 1, completed, erases + (op["kind"] == "erase")))
            elif not preview and parent is not None and parent in self._parent_cov:
                psig = self._parent_cov[parent]["entry"].get("coverage_signature", ())
                if psig:
                    self._expanded_signatures.add(psig)
            if not self._selected(op, parent is None, selected, counts):
                return None
            key = (parent, index)
            candidate = self._computed_frontier.get(key)
            if candidate is None:
                candidate = apply_interrupted_operation(
                    prefix, op, backend_kind=self.backend_kind,
                    torn_word_mode=self._mode_for_cut(op, len(chain) + 1, chain),
                    erase_fill=self.erase_fill, corruption_seed=self.corruption_seed,
                    total_erases=erases, page_size=self.page_size, program_unit=self.program_unit,
                    erase_geometry=self.erase_geometry,
                )
            if not preview:
                self._computed_frontier.pop(key, None)
            return parent, index, candidate

        if self.order != "best_first":
            self._last_expand_batched = True
            parent, index, prefix, erases = frames.popleft()
            self._last_expanded_parent = parent
            operations, chain = self._source(parent)
            if len(chain) >= self.max_cuts:
                counts[
                    "recovery_operations_excluded_by_max_cuts"
                ] += self._eligible_count(operations)
                return None

            target = index
            batch_start = index
            progressed = False
            while target < len(operations):
                # The ordinary loop checks the wall deadline before every
                # logical operation. Keep that bound while coalescing the
                # completed prefix, and retain the first unconsumed cursor so
                # a checkpoint can resume without recounting shard evidence.
                if progressed and self.budget.wall_expired():
                    if target != batch_start:
                        walker = _PrefixWalker(
                            prefix,
                            operations,
                            self.erase_fill,
                            stride=self._PREFIX_WALKER_STRIDE,
                            start_index=batch_start,
                            completed_erases=erases,
                        )
                        prefix, erases = walker.state_at(target)
                    frames.appendleft((parent, target, prefix, erases))
                    return None

                op = operations[target]
                self._last_expanded_index = target
                if self._selected(op, parent is None, selected, counts):
                    break
                if parent is not None:
                    exclusion = _recovery_exclusion(
                        op,
                        self.recovery_operation_kinds,
                        self.flash_base,
                        self.address_ranges,
                    )
                    if exclusion is not None:
                        self._last_skipped_exclusions[exclusion] = (
                            int(self._last_skipped_exclusions.get(exclusion, 0))
                            + 1
                        )
                target += 1
                progressed = True

                # Bound the work done after a deadline check. Re-anchoring
                # also releases intermediate prefix checkpoints on very long
                # excluded spans.
                if (
                    target < len(operations)
                    and target - batch_start >= self._PREFIX_BATCH_OPERATIONS
                ):
                    walker = _PrefixWalker(
                        prefix,
                        operations,
                        self.erase_fill,
                        stride=self._PREFIX_WALKER_STRIDE,
                        start_index=batch_start,
                        completed_erases=erases,
                    )
                    prefix, erases = walker.state_at(target)
                    batch_start = target
            if target >= len(operations):
                if parent is not None and parent in self._parent_cov:
                    psig = self._parent_cov[parent]["entry"].get(
                        "coverage_signature", ()
                    )
                    if psig:
                        self._expanded_signatures.add(psig)
                return None

            op = operations[target]
            if target != batch_start:
                walker = _PrefixWalker(
                    prefix,
                    operations,
                    self.erase_fill,
                    stride=self._PREFIX_WALKER_STRIDE,
                    start_index=batch_start,
                    completed_erases=erases,
                )
                prefix, erases = walker.state_at(target)
            if target + 1 < len(operations):
                next_prefix = apply_completed_operation(
                    prefix, op, self.erase_fill
                )
                next_erases = erases + (op["kind"] == "erase")
                frames.appendleft((parent, target + 1, next_prefix, next_erases))
            elif parent is not None and parent in self._parent_cov:
                psig = self._parent_cov[parent]["entry"].get(
                    "coverage_signature", ()
                )
                if psig:
                    self._expanded_signatures.add(psig)

            key = (parent, target)
            candidate = self._computed_frontier.get(key)
            if candidate is None:
                candidate = apply_interrupted_operation(
                    prefix,
                    op,
                    "power_loss",
                    self.backend_kind,
                    self._mode_for_cut(op, len(chain) + 1, chain),
                    self.erase_fill,
                    self.corruption_seed,
                    erases,
                    self.page_size,
                    self.program_unit,
                )
            self._computed_frontier.pop(key, None)
            return parent, target, candidate

        parent, cursor, base_state, _ = frames.popleft()
        self._last_expanded_parent = parent
        operations, chain = self._source(parent)
        if len(chain) >= self.max_cuts:
            counts["recovery_operations_excluded_by_max_cuts"] += self._eligible_count(operations)
            return None
        schedule = self._bf_schedule(parent, selected)
        if parent is None:
            index = None
            if not preview and self._bf_starvation_active:
                while self._bf_gen1_trace_cursor < len(operations):
                    cand_idx = self._bf_gen1_trace_cursor
                    self._bf_gen1_trace_cursor += 1
                    cand_op = operations[cand_idx]
                    if (
                        cand_op["kind"],
                        cand_op["operation_index"],
                    ) in selected and cand_idx not in self._bf_gen1_expanded:
                        index = cand_idx
                        break
            if index is None:
                while (
                    cursor < len(schedule)
                    and schedule[cursor] in self._bf_gen1_expanded
                ):
                    cursor += 1
                if cursor >= len(schedule):
                    return None
                index = schedule[cursor]
                next_cursor = cursor + 1
            else:
                next_cursor = cursor
            if not preview:
                self._bf_gen1_expanded.add(index)
            while (
                next_cursor < len(schedule)
                and schedule[next_cursor] in self._bf_gen1_expanded
            ):
                next_cursor += 1
            if next_cursor < len(schedule):
                frames.appendleft((parent, next_cursor, base_state, 0))
            op = operations[index]
            self._last_expanded_index = index
            if not self._selected(op, True, selected, counts):
                return None
            key = (parent, index)
            candidate = self._computed_frontier.get(key)
            if candidate is None:
                if "target" in op:
                    candidate = op["target"]
                else:
                    walker = self._get_prefix_walker(parent, base_state)
                    prefix, erases = walker.state_at(index)
                    candidate = apply_interrupted_operation(
                        prefix,
                        op,
                        backend_kind=self.backend_kind,
                        torn_word_mode=self._mode_for_cut(
                            op, len(chain) + 1, chain
                        ),
                        erase_fill=self.erase_fill,
                        corruption_seed=self.corruption_seed,
                        total_erases=erases,
                        page_size=self.page_size,
                        erase_geometry=self.erase_geometry,
                        program_unit=self.program_unit,
                    )
            if not preview:
                self._computed_frontier.pop(key, None)
            return parent, index, candidate

        if cursor >= len(schedule):
            if not preview and parent in self._parent_cov:
                psig = self._parent_cov[parent]["entry"].get(
                    "coverage_signature", ()
                )
                if psig:
                    self._expanded_signatures.add(psig)
            return None
        index = schedule[cursor]
        op = operations[index]
        is_excluded = (
            _recovery_exclusion(
                op,
                self.recovery_operation_kinds,
                self.flash_base,
                self.address_ranges,
            )
            is not None
        )
        if is_excluded:
            # The schedule lists every filtered-out operation first, and no
            # other frame can outrank this one until they are drained, so take
            # them together instead of re-ranking all frames for each one.
            self._last_expand_batched = True
            end = max(cursor + 1, self._bf_excluded_counts[parent])
            next_cursor = cursor
            while next_cursor < end:
                if (
                    not preview
                    and next_cursor > cursor
                    and self.budget.wall_expired()
                ):
                    break
                index = schedule[next_cursor]
                exclusion = _recovery_exclusion(
                    operations[index],
                    self.recovery_operation_kinds,
                    self.flash_base,
                    self.address_ranges,
                )
                counts["recovery_operations_seen"] += 1
                counts[exclusion] += 1
                self._last_skipped_exclusions[exclusion] = (
                    int(self._last_skipped_exclusions.get(exclusion, 0)) + 1
                )
                next_cursor += 1
            if next_cursor < len(schedule):
                frames.appendleft((parent, next_cursor, base_state, 0))
            elif not preview and parent in self._parent_cov:
                psig = self._parent_cov[parent]["entry"].get(
                    "coverage_signature", ()
                )
                if psig:
                    self._expanded_signatures.add(psig)
            self._last_expanded_index = index
            return None

        key = (parent, index)
        candidate = self._computed_frontier.get(key)
        if candidate is None:
            if "target" in op:
                candidate = op["target"]
            else:
                walker = self._get_prefix_walker(parent, base_state)
                prefix, erases = walker.state_at(index)
                candidate = self._interrupted_state(prefix, op, chain, erases)
        if not preview:
            self._ensure_bf_gen1_state_map(selected)
            cand_id = candidate.identity_hex()
            gen1_idx = self._bf_gen1_state_to_index.get(cand_id)
            if (
                gen1_idx is not None
                and cand_id not in self._seen
                and gen1_idx not in self._bf_gen1_expanded
                and any(f[0] is None for f in frames)
            ):
                self._computed_frontier[key] = candidate
                frames.appendleft((parent, cursor, base_state, 0))
                return self._expand_gen1_index(
                    frames, gen1_idx, selected, counts
                )

        next_cursor = cursor + 1
        if next_cursor < len(schedule):
            frames.appendleft((parent, next_cursor, base_state, 0))
        elif not preview and parent in self._parent_cov:
            psig = self._parent_cov[parent]["entry"].get(
                "coverage_signature", ()
            )
            if psig:
                self._expanded_signatures.add(psig)
        self._last_expanded_index = index
        if not self._selected(op, False, selected, counts):
            return None
        if not preview:
            self._computed_frontier.pop(key, None)
        return parent, index, candidate

    # Write-site order -------------------------------------------------------
    #
    # A cut's site path is the write site of every cut in its chain. The
    # search always takes the candidate whose site path has led to the fewest
    # recovery boots, so the first cut at each new site, after each distinct
    # sequence of earlier sites, precedes a further cut at a site already cut.
    # A candidate whose state was already booted costs no boot and does not
    # count. Ties go to the shallower chain, then to the earlier occurrence of
    # the site within its own trace, then to the earlier parent and operation.

    def _site_reset(self):
        self._site_taken = {}
        self._site_path_counts = {}
        self._site_queues = {}
        self._site_remaining = {}
        self._site_base = {}
        self._site_buckets = {}
        self._site_heap = []
        self._site_frame_count = -1
        self._site_first_cut_states = None

    def _site_serialize(self):
        def rank(item):
            return -1 if item[0] is None else int(item[0])

        return {
            "taken": [
                [parent, sorted(int(index) for index in indices)]
                for parent, indices in sorted(self._site_taken.items(), key=rank)
            ],
            "path_counts": [
                [[list(site) for site in path], int(count)]
                for path, count in sorted(self._site_path_counts.items())
            ],
        }

    def _site_deserialize(self, raw):
        if not isinstance(raw, dict):
            raise RecoverySearchError(
                "state search checkpoint has no write_site order state"
            )
        for parent, indices in raw.get("taken") or ():
            key = None if parent is None else int(parent)
            self._site_taken[key] = set(int(index) for index in indices)
        for path, count in raw.get("path_counts") or ():
            key = tuple(tuple(str(part) for part in site) for site in path)
            self._site_path_counts[key] = int(count)

    def _site_retrace(self, prior, parent_id, state, chain, generation):
        """Boot a state again to record the recovery trace it has to offer.

        A boot at the last generation may be run without operation tracing.
        When a shorter chain later reaches the same state, its recovery cuts
        are in scope and the trace is recorded by one more boot. That boot
        adds no state, so it does not count against max_new_states.
        """
        booted = self.boot_state(state, chain, generation)
        self._traces[parent_id] = self._normalize_trace(booted[1])
        if len(booted) == 3:
            self._trace_bases[parent_id] = booted[2]
        self.summary["write_site"]["trace_reboots"] += 1
        prior["recovery_state_search"]["trace_reboot"] = {
            "boot_outcome": booted[0].get("boot_outcome"),
            "matches_first_boot": booted[0].get("boot_outcome")
            == prior.get("boot_outcome"),
        }

    def _site_parent_path(self, parent):
        if parent is None:
            return ()
        cuts = self._parent_meta(parent)["chain"]["cuts"]
        return tuple(write_site_key(cut) for cut in cuts)

    def _site_offer(self, path):
        bucket = self._site_buckets.get(path)
        if bucket:
            ordinal, rank, index = bucket[0]
            heapq.heappush(
                self._site_heap,
                (
                    self._site_path_counts.get(path, 0),
                    len(path),
                    ordinal,
                    rank,
                    index,
                    path,
                ),
            )

    def _site_register(self, parent, base_state, selected, counts):
        """Index a trace's remaining cut candidates by site; False if none."""
        operations, chain = self._source(parent)
        if len(chain) >= self.max_cuts:
            counts["recovery_operations_excluded_by_max_cuts"] += self._eligible_count(
                operations
            )
            return False
        taken = self._site_taken.setdefault(parent, set())
        prefix = self._site_parent_path(parent)
        rank = -1 if parent is None else int(parent)
        queues = {}
        occurrences = {}
        remaining = 0
        for index, op in enumerate(operations):
            if parent is None:
                eligible = (op["kind"], op["operation_index"]) in selected
            else:
                eligible = (
                    _recovery_exclusion(
                        op,
                        self.recovery_operation_kinds,
                        self.flash_base,
                        self.address_ranges,
                    )
                    is None
                )
            if not eligible:
                if index not in taken:
                    # Counted once here; an excluded operation is never a cut.
                    self._selected(op, parent is None, selected, counts)
                    taken.add(index)
                continue
            site = write_site_key(op)
            ordinal = occurrences.get(site, 0)
            occurrences[site] = ordinal + 1
            if index in taken:
                continue
            queues.setdefault(site, deque()).append((ordinal, index))
            remaining += 1
        self._site_queues[parent] = queues
        self._site_remaining[parent] = remaining
        self._site_base[parent] = base_state
        for site, queue in queues.items():
            path = prefix + (site,)
            ordinal, index = queue.popleft()
            heapq.heappush(
                self._site_buckets.setdefault(path, []), (ordinal, rank, index)
            )
            self._site_offer(path)
        return remaining > 0

    def _site_take(self):
        """Pop the candidate with the least-booted site path.

        The caller settles the path's count and then offers the path again.
        """
        heap = self._site_heap
        while heap:
            count, _depth, ordinal, rank, index, path = heapq.heappop(heap)
            bucket = self._site_buckets.get(path)
            if (
                not bucket
                or bucket[0] != (ordinal, rank, index)
                or self._site_path_counts.get(path, 0) != count
            ):
                # Superseded by a later offer for the same site path.
                continue
            heapq.heappop(bucket)
            parent = None if rank < 0 else rank
            taken = self._site_taken[parent]
            queue = self._site_queues[parent].get(path[-1])
            while queue:
                next_ordinal, next_index = queue.popleft()
                if next_index not in taken:
                    heapq.heappush(bucket, (next_ordinal, rank, next_index))
                    break
            if index in taken:
                # A first cut already booted out of turn; see _site_first_cut.
                if bucket:
                    self._site_offer(path)
                else:
                    del self._site_buckets[path]
                continue
            return parent, index, path, ordinal
        return None

    # Above this many first cuts the search does not compute them all up front.
    _SITE_FIRST_CUT_MAP_LIMIT = 65536

    def _site_first_cut(self, identity, selected):
        """Return a selected first cut, not yet taken, that leaves this state.

        A last-generation boot records no operation trace. When the state a
        last-generation cut leaves is also the state of a pending first cut,
        booting it as that first cut records its trace in the same boot.
        """
        mapping = self._site_first_cut_states
        if mapping is None:
            mapping = {}
            if len(selected) <= self._SITE_FIRST_CUT_MAP_LIMIT:
                walker = (
                    None
                    if self.initial_state is None
                    else _PrefixWalker(
                        self.initial_state, self.calibration_operations, self.erase_fill
                    )
                )
                for index, op in enumerate(self.calibration_operations):
                    if (op["kind"], op["operation_index"]) not in selected:
                        continue
                    if "target" in op:
                        state = op["target"]
                    elif walker is None:
                        continue
                    else:
                        prefix, erases = walker.state_at(index)
                        state = self._interrupted_state(prefix, op, (), erases)
                    mapping.setdefault(state.identity_hex(), index)
            self._site_first_cut_states = mapping
        index = mapping.get(identity)
        if (
            index is None
            or None not in self._site_base
            or index in self._site_taken.get(None, ())
        ):
            return None
        return index

    @staticmethod
    def _site_drop_frame(frames, parent):
        for position, frame in enumerate(frames):
            if frame[0] == parent:
                del frames[position]
                return

    def _site_candidate(self, parent, index, base_state, preview):
        operations, chain = self._source(parent)
        op = operations[index]
        key = (parent, index)
        candidate = self._computed_frontier.get(key)
        if candidate is None:
            if "target" in op:
                candidate = op["target"]
            else:
                walker = self._get_prefix_walker(parent, base_state)
                prefix, erases = walker.state_at(index)
                candidate = self._interrupted_state(prefix, op, chain, erases)
        if not preview:
            self._computed_frontier.pop(key, None)
        return candidate

    def _preview_write_site(self, frames, selected, counts):
        # The frontier projection only counts what is left, in trace order,
        # and leaves the order's own bookkeeping untouched.
        parent, cursor, base_state, position = frames.popleft()
        operations, chain = self._source(parent)
        if parent not in self._site_queues and len(chain) >= self.max_cuts:
            counts["recovery_operations_excluded_by_max_cuts"] += self._eligible_count(
                operations
            )
            return None
        taken = self._site_taken.get(parent, ())
        index = int(position)
        while index < len(operations) and index in taken:
            index += 1
        if index >= len(operations):
            return None
        following = index + 1
        while following < len(operations) and following in taken:
            following += 1
        if following < len(operations):
            frames.appendleft((parent, cursor, base_state, following))
        self._last_expanded_parent = parent
        self._last_expanded_index = index
        if not self._selected(operations[index], parent is None, selected, counts):
            return None
        return parent, index, self._site_candidate(parent, index, base_state, True)

    def _expand_write_site(self, frames, selected, counts, preview=False):
        if preview:
            return self._preview_write_site(frames, selected, counts)
        if len(frames) != self._site_frame_count:
            exhausted = []
            for position, frame in enumerate(frames):
                parent = frame[0]
                if parent in self._site_queues:
                    continue
                if not self._site_register(parent, frame[2], selected, counts):
                    exhausted.append(position)
            for position in reversed(exhausted):
                del frames[position]
            self._site_frame_count = len(frames)
        taken = self._site_take()
        if taken is None:
            return None
        parent, index, path, ordinal = taken
        candidate = self._site_candidate(parent, index, self._site_base[parent], False)
        report = self.summary["write_site"]
        operations, chain = self._source(parent)
        if (
            parent is not None
            and len(chain) + 1 >= self.max_cuts
            and self._needs_boot(parent, candidate)
        ):
            first = self._site_first_cut(candidate.identity_hex(), selected)
            if first is not None:
                # Leave the deeper cut in place; it becomes an equivalent
                # chain of the first cut that is booted in its stead. The
                # boot still counts for the site path that was ranked.
                heapq.heappush(
                    self._site_buckets.setdefault(path, []),
                    (ordinal, int(parent), index),
                )
                parent, index = None, first
                operations, chain = self._source(None)
                candidate = self._site_candidate(
                    None, index, self._site_base[None], False
                )
                report["booted_as_first_cut"] += 1
        self._site_taken[parent].add(index)
        self._site_remaining[parent] -= 1
        if self._site_remaining[parent] <= 0:
            self._site_drop_frame(frames, parent)
            self._site_frame_count = len(frames)
            self._site_base.pop(parent, None)
            self._drop_prefix_walker(parent)
            if parent is not None and parent in self._parent_cov:
                psig = self._parent_cov[parent]["entry"].get("coverage_signature", ())
                if psig:
                    self._expanded_signatures.add(psig)
        self._last_expanded_parent = parent
        self._last_expanded_index = index
        self._selected(operations[index], parent is None, selected, counts)
        report["cuts_taken"] += 1
        report["cuts_by_resolution"][path[-1][1]] += 1
        if self._needs_boot(parent, candidate):
            self._site_path_counts[path] = self._site_path_counts.get(path, 0) + 1
            report["site_paths_cut"] = len(self._site_path_counts)
        self._site_offer(path)
        return parent, index, candidate

    def _best_first_frame_priority_key(self, frame, selected):
        parent, cursor = frame[0], int(frame[1])
        operations, chain = self._source(parent)
        if len(chain) >= self.max_cuts:
            return (-2, 0 if parent is None else int(parent))
        schedule = self._bf_schedule(parent, selected)
        if parent is None:
            while (
                cursor < len(schedule)
                and schedule[cursor] in self._bf_gen1_expanded
            ):
                cursor += 1
            if cursor >= len(schedule):
                return (-2, -1)
            trace_index = schedule[cursor]
        else:
            if cursor >= len(schedule):
                return (-2, int(parent))
            trace_index = schedule[cursor]
            # The schedule lists every filtered-out operation first, so the
            # cursor position answers the filter without reading the trace.
            if cursor < self._bf_excluded_counts[parent]:
                return (-1, int(parent), int(trace_index))

        cut_tier_rank, cut_sub_tier = self._cut_tier_key(parent, trace_index)
        if parent is None:
            stall_bucket = 0
            novelty_rank = 1
            if cut_tier_rank == 0:
                tier_group = 0
            elif cut_tier_rank == 1 and cut_sub_tier == 0:
                tier_group = 1
            elif cut_tier_rank == 1:
                tier_group = 2
            else:
                tier_group = 3
            sub_tier_order = (cut_sub_tier, 1)
            secondary_key = (
                0,
                0,
                0,
                0,
                0,
                0,
                10**9,
                10**9,
                0,
                0,
                0,
                -1,
                int(trace_index),
            )
            return (
                0,
                tier_group,
                cut_tier_rank,
                stall_bucket,
                novelty_rank,
                sub_tier_order,
                secondary_key,
            )

        pnode = self._parent_cov.get(parent)
        if pnode is None:
            return (
                0,
                3,
                cut_tier_rank,
                2,
                2,
                (cut_sub_tier, 0),
                (int(parent), int(trace_index)),
            )
        entry = pnode["entry"]
        new_count = int(entry.get("new_coverage_count", 0))
        reached_new = 1 if new_count > 0 else 0
        reached_new_sig = 1 if entry.get("reached_new_signature") else 0
        diverged = 1 if entry.get("diverged_from_prior_recovery") else 0
        productive_children = int(pnode.get("productive_children", 0))
        failure_children = int(pnode.get("failure_children", 0))
        children_booted = int(pnode.get("children_booted", 0))
        bf_stall = int(pnode.get("bf_stall", 0))
        generation = int(pnode.get("generation", 1))
        discovery_ordinal = int(entry.get("discovery_ordinal", 0))
        signature = entry.get("coverage_signature", ())
        signature_productive = (
            1 if signature and signature in self._productive_signatures else 0
        )
        sig_unexpanded = (
            1
            if (signature and signature not in self._expanded_signatures)
            else 0
        )
        sig_frequency = (
            int(self._signature_boot_count.get(signature, 10**9))
            if signature
            else 10**9
        )
        units = entry.get("coverage_units") or ()
        if units:
            min_unit_frequency = min(
                int(self._unit_boot_count.get(u, 1)) for u in units
            )
        else:
            min_unit_frequency = 10**9

        if self._coverage_tracking_active:
            has_novel_coverage = bool(
                reached_new
                or reached_new_sig
                or diverged
                or productive_children > 0
            )
            if bf_stall == 0 and (
                has_novel_coverage or failure_children > 0
            ):
                stall_bucket = 0
                novelty_rank = 0
            else:
                stall_bucket = 1
                novelty_rank = 2
        else:
            if bf_stall < 2:
                stall_bucket = 0
                novelty_rank = 0 if failure_children > 0 else 1
            else:
                stall_bucket = 1
                novelty_rank = 2

        if cut_tier_rank == 0 and stall_bucket == 0:
            tier_group = 0
        elif cut_tier_rank == 1 and cut_sub_tier == 0 and stall_bucket == 0:
            tier_group = 1
        elif cut_tier_rank <= 1:
            tier_group = 2
        else:
            tier_group = 3

        sub_tier_order = (cut_sub_tier, 0)
        secondary_key = (
            -failure_children,
            -productive_children,
            -diverged,
            -reached_new,
            -reached_new_sig,
            bf_stall,
            sig_frequency,
            min_unit_frequency,
            generation,
            -new_count,
            children_booted,
            discovery_ordinal,
            int(trace_index),
        )
        return (
            0,
            tier_group,
            cut_tier_rank,
            stall_bucket,
            novelty_rank,
            sub_tier_order,
            secondary_key,
        )

    def _select_best_first_frame(self, frames, selected):
        if not frames:
            return
        # First check if any frame has priority < 0 (max_cuts or excluded op
        # or exhausted schedule) so those are drained in 0 boots before
        # starvation guard or normal selection.
        best_idx = 0
        best_key = None
        gen1_frame_idx = None
        for idx, frame in enumerate(frames):
            if frame[0] is None:
                gen1_frame_idx = idx
            key = self._best_first_frame_priority_key(frame, selected)
            if best_key is None or key < best_key:
                best_key = key
                best_idx = idx
        if best_key is not None and best_key[0] < 0:
            if best_idx > 0:
                chosen = frames[best_idx]
                del frames[best_idx]
                frames.appendleft(chosen)
            return

        if (
            self.starvation_guard_interval > 0
            and gen1_frame_idx is not None
            and (
                (
                    self.summary["states_booted"] > 0
                    and (self.summary["states_booted"] + 1)
                    % self.starvation_guard_interval
                    == 0
                    and self._bf_last_starvation_boot
                    != self.summary["states_booted"]
                )
                or self._bf_starvation_active
            )
        ):
            self._bf_starvation_active = True
            if gen1_frame_idx > 0:
                chosen = frames[gen1_frame_idx]
                del frames[gen1_frame_idx]
                frames.appendleft(chosen)
            return

        if best_idx > 0:
            chosen = frames[best_idx]
            del frames[best_idx]
            frames.appendleft(chosen)

    def _compute_tier_and_generation_counts(self, results, selected):
        eval_by_gen = {}
        eval_by_tier = {"metadata": 0, "boundary": 0, "bulk": 0}
        cal_tiers = self._bf_trace_tiers(None)
        cal_seq_to_idx = dict(
            (int(op.get("sequence", idx)), idx)
            for idx, op in enumerate(self.calibration_operations)
        )
        for row in results:
            meta = row.get("recovery_state_search") or {}
            gen = int(meta.get("generation", 1))
            gen_key = str(gen)
            eval_by_gen[gen_key] = int(eval_by_gen.get(gen_key, 0)) + 1
            identity = meta.get("state_identity")
            tier = self._state_tier.get(identity)
            if tier not in eval_by_tier:
                cuts = (meta.get("chain") or {}).get("cuts") or ()
                if cuts:
                    seq = int(cuts[-1].get("trace_sequence", -1))
                    if gen == 1 and seq in cal_seq_to_idx:
                        idx = cal_seq_to_idx[seq]
                        if 0 <= idx < len(cal_tiers):
                            tier = cal_tiers[idx][2]
            if tier not in eval_by_tier:
                tier = "metadata"
            eval_by_tier[tier] = int(eval_by_tier.get(tier, 0)) + 1

        unexp_by_gen = {}
        unexp_by_tier = {"metadata": 0, "boundary": 0, "bulk": 0}
        unexp_parents_by_gen = {}
        unexp_parents_by_tier = {"metadata": 0, "boundary": 0, "bulk": 0}

        for parent, index, _state in self._pending:
            if parent is None:
                t_gen = 1
            else:
                p_meta = self._parent_meta(parent) or {}
                t_gen = int(p_meta.get("generation", 1)) + 1
            g_key = str(t_gen)
            unexp_by_gen[g_key] = int(unexp_by_gen.get(g_key, 0)) + 1
            t_tier = self._cut_region_tier(parent, index)
            if t_tier not in unexp_by_tier:
                t_tier = "metadata"
            unexp_by_tier[t_tier] = int(unexp_by_tier.get(t_tier, 0)) + 1

        for frame in self._frames:
            parent, cursor = frame[0], int(frame[1])
            operations, chain = self._source(parent)
            if len(chain) >= self.max_cuts:
                continue
            schedule = self._bf_schedule(parent, selected)
            if parent is None:
                rem = [
                    idx
                    for idx in schedule[cursor:]
                    if idx not in self._bf_gen1_expanded
                ]
                t_gen = 1
                p_gen_key = "0"
                p_tier = "metadata"
            else:
                rem = schedule[max(cursor, self._bf_excluded_counts[parent]):]
                p_meta = self._parent_meta(parent) or {}
                p_gen = int(p_meta.get("generation", 1))
                t_gen = p_gen + 1
                p_gen_key = str(p_gen)
                p_id = p_meta.get("state_identity")
                p_tier = self._state_tier.get(p_id, "metadata")
                if p_tier not in unexp_parents_by_tier:
                    p_tier = "metadata"
            if rem:
                unexp_parents_by_gen[p_gen_key] = (
                    int(unexp_parents_by_gen.get(p_gen_key, 0)) + 1
                )
                unexp_parents_by_tier[p_tier] = (
                    int(unexp_parents_by_tier.get(p_tier, 0)) + 1
                )
                g_key = str(t_gen)
                unexp_by_gen[g_key] = (
                    int(unexp_by_gen.get(g_key, 0)) + len(rem)
                )
                for idx in rem:
                    c_tier = self._cut_region_tier(parent, idx)
                    if c_tier not in unexp_by_tier:
                        c_tier = "metadata"
                    unexp_by_tier[c_tier] = (
                        int(unexp_by_tier.get(c_tier, 0)) + 1
                    )

        return {
            "evaluated_states_by_generation": eval_by_gen,
            "evaluated_states_by_tier": eval_by_tier,
            "unexpanded_states_by_generation": unexp_by_gen,
            "unexpanded_states_by_tier": unexp_by_tier,
            "unexpanded_parent_states_by_generation": unexp_parents_by_gen,
            "unexpanded_parent_states_by_tier": unexp_parents_by_tier,
        }

    def _parent_priority_key(self, node):
        entry = node["entry"]
        new_count = int(entry.get("new_coverage_count", 0))
        reached_new = 1 if new_count > 0 else 0
        reached_new_sig = 1 if entry.get("reached_new_signature") else 0
        diverged = 1 if entry.get("diverged_from_prior_recovery") else 0
        productive_children = int(node.get("productive_children", 0))
        child_stall = int(node.get("child_stall", 0))
        children_booted = int(node.get("children_booted", 0))
        signature = entry.get("coverage_signature", ())
        signature_productive = (
            1 if signature and signature in self._productive_signatures else 0
        )
        sig_unexpanded = (
            1
            if (signature and signature not in self._expanded_signatures)
            else 0
        )
        sig_frequency = (
            int(self._signature_boot_count.get(signature, 10**9))
            if signature
            else 10**9
        )
        units = entry.get("coverage_units") or ()
        if units:
            min_unit_frequency = min(
                int(self._unit_boot_count.get(u, 1)) for u in units
            )
        else:
            min_unit_frequency = 10**9

        has_new_path = 1 if (reached_new or reached_new_sig) else 0
        if has_new_path and child_stall == 0:
            tier = 0
        elif signature_productive and child_stall == 0:
            tier = 1
        elif signature_productive or productive_children > 0:
            tier = 2
        elif has_new_path:
            tier = 3
        elif child_stall == 0:
            tier = 4
        else:
            tier = 5

        return (
            tier,
            -diverged,
            -reached_new,
            -reached_new_sig,
            -sig_unexpanded,
            -productive_children,
            child_stall,
            sig_frequency,
            min_unit_frequency,
            -new_count,
            children_booted,
            int(node["generation"]),
            int(entry.get("discovery_ordinal", 0)),
        )

    def _select_best_coverage_frame(self, frames):
        if not frames or frames[0][0] is None:
            return
        best_idx = 0
        best_key = None
        for idx, frame in enumerate(frames):
            parent = frame[0]
            if parent is None:
                return
            _ops, chain = self._source(parent)
            if len(chain) >= self.max_cuts:
                key = (-1,)
            else:
                pnode = self._parent_cov.get(parent)
                if pnode is None:
                    key = (99, int(parent))
                else:
                    key = self._parent_priority_key(pnode)
            if best_key is None or key < best_key:
                best_key = key
                best_idx = idx
        if best_idx > 0:
            chosen = frames[best_idx]
            del frames[best_idx]
            frames.appendleft(chosen)

    def _needs_boot(self, parent, state):
        identity = state.identity_hex()
        if identity in self._seen:
            return False
        if identity in self._read_set_seen:
            generation = 1 if parent is None else int(self._parent_meta(parent)["generation"]) + 1
            prior_rs = self._read_set_seen[identity]
            if generation < self.max_cuts and not prior_rs.get("expanded"):
                if self._lookup_read_set_entry(state, None, generation) is None:
                    return True
            return False
        if self._read_set_active:
            generation = 1 if parent is None else int(self._parent_meta(parent)["generation"]) + 1
            if self._lookup_read_set_entry(state, None, generation) is not None:
                return False
        return True

    def _serialize_coverage_state(self):
        parent_cov = {}
        for parent_id, node in sorted(
            self._parent_cov.items(),
            key=lambda kv: (-1 if kv[0] is None else int(kv[0])),
        ):
            entry = node["entry"]
            key = "null" if parent_id is None else str(int(parent_id))
            parent_cov[key] = {
                "generation": int(node["generation"]),
                "children_booted": int(node["children_booted"]),
                "productive_children": int(node["productive_children"]),
                "failure_children": int(node.get("failure_children", 0)),
                "child_stall": int(node["child_stall"]),
                "bf_stall": int(node.get("bf_stall", 0)),
                "entry": {
                    "coverage_units": sorted(
                        entry.get("coverage_units") or (),
                        key=lambda item: (str(type(item)), item),
                    ),
                    "coverage_signature": list(
                        entry.get("coverage_signature") or ()
                    ),
                    "reached_new_signature": bool(
                        entry.get("reached_new_signature")
                    ),
                    "new_coverage_units": list(
                        entry.get("new_coverage_units") or ()
                    ),
                    "new_coverage_count": int(
                        entry.get("new_coverage_count", 0)
                    ),
                    "diverged_from_prior_recovery": bool(
                        entry.get("diverged_from_prior_recovery")
                    ),
                    "boot_ordinal": int(entry.get("boot_ordinal", 0)),
                    "discovery_ordinal": int(
                        entry.get("discovery_ordinal", 0)
                    ),
                },
            }
        return {
            "coverage_tracking_active": bool(self._coverage_tracking_active),
            "seen_coverage": sorted(
                self._seen_coverage, key=lambda item: (str(type(item)), item)
            ),
            "recovery_coverage_seen": sorted(
                self._recovery_coverage_seen,
                key=lambda item: (str(type(item)), item),
            ),
            "unit_first_boot": [
                [u, int(b)]
                for u, b in sorted(
                    self._unit_first_boot.items(),
                    key=lambda kv: (str(type(kv[0])), kv[0]),
                )
            ],
            "unit_boot_count": [
                [u, int(c)]
                for u, c in sorted(
                    self._unit_boot_count.items(),
                    key=lambda kv: (str(type(kv[0])), kv[0]),
                )
            ],
            "seen_signatures": [
                list(sig)
                for sig in sorted(
                    self._seen_signatures,
                    key=lambda s: [
                        (str(type(item)), item) for item in s
                    ],
                )
            ],
            "signature_boot_count": [
                [list(sig), int(count)]
                for sig, count in sorted(
                    self._signature_boot_count.items(),
                    key=lambda kv: [
                        (str(type(item)), item) for item in kv[0]
                    ],
                )
            ],
            "expanded_signatures": [
                list(sig)
                for sig in sorted(
                    self._expanded_signatures,
                    key=lambda s: [
                        (str(type(item)), item) for item in s
                    ],
                )
            ],
            "productive_signatures": [
                list(sig)
                for sig in sorted(
                    self._productive_signatures,
                    key=lambda s: [
                        (str(type(item)), item) for item in s
                    ],
                )
            ],
            "parent_cov": parent_cov,
            "consecutive_boots_without_new_coverage": int(
                self._consecutive_boots_without_new_coverage
            ),
            "discovery_counter": int(self._discovery_counter),
            "current_cov_parent": self._current_cov_parent,
        }

    def _deserialize_coverage_state(self, cov_state):
        if not isinstance(cov_state, dict):
            return
        self._coverage_tracking_active = bool(
            cov_state.get("coverage_tracking_active", True)
        )
        self._seen_coverage = set(
            _normalize_coverage_unit(u)
            for u in (cov_state.get("seen_coverage") or ())
        )
        self._recovery_coverage_seen = set(
            _normalize_coverage_unit(u)
            for u in (cov_state.get("recovery_coverage_seen") or ())
        )
        self._unit_first_boot = {}
        for item in cov_state.get("unit_first_boot") or ():
            if isinstance(item, dict):
                u, b = item["unit"], item["first_boot"]
            else:
                u, b = item
            self._unit_first_boot[_normalize_coverage_unit(u)] = int(b)
        self._unit_boot_count = {}
        for item in cov_state.get("unit_boot_count") or ():
            if isinstance(item, dict):
                u, c = item["unit"], item["boot_count"]
            else:
                u, c = item
            self._unit_boot_count[_normalize_coverage_unit(u)] = int(c)
        if "seen_signatures" in cov_state:
            self._seen_signatures = set(
                _deserialize_signature(sig)
                for sig in (cov_state.get("seen_signatures") or ())
            )
        if "signature_boot_count" in cov_state:
            self._signature_boot_count = dict(
                (_deserialize_signature(sig), int(count))
                for sig, count in (cov_state.get("signature_boot_count") or ())
            )
        if "expanded_signatures" in cov_state:
            self._expanded_signatures = set(
                _deserialize_signature(sig)
                for sig in (cov_state.get("expanded_signatures") or ())
            )
        if "productive_signatures" in cov_state:
            self._productive_signatures = set(
                _deserialize_signature(sig)
                for sig in (cov_state.get("productive_signatures") or ())
            )
        if "parent_cov" in cov_state and isinstance(
            cov_state["parent_cov"], dict
        ):
            self._parent_cov = {}
            for key, node in cov_state["parent_cov"].items():
                parent_id = None if key == "null" else int(key)
                raw_entry = node.get("entry") or {}
                self._parent_cov[parent_id] = {
                    "generation": int(node.get("generation", 1)),
                    "children_booted": int(node.get("children_booted", 0)),
                    "productive_children": int(
                        node.get("productive_children", 0)
                    ),
                    "failure_children": int(node.get("failure_children", 0)),
                    "child_stall": int(node.get("child_stall", 0)),
                    "bf_stall": int(node.get("bf_stall", 0)),
                    "entry": {
                        "coverage_units": frozenset(
                            _normalize_coverage_unit(u)
                            for u in (raw_entry.get("coverage_units") or ())
                        ),
                        "coverage_signature": _deserialize_signature(
                            raw_entry.get("coverage_signature")
                        ),
                        "reached_new_signature": bool(
                            raw_entry.get("reached_new_signature")
                        ),
                        "new_coverage_units": tuple(
                            _normalize_coverage_unit(u)
                            for u in (
                                raw_entry.get("new_coverage_units") or ()
                            )
                        ),
                        "new_coverage_count": int(
                            raw_entry.get("new_coverage_count", 0)
                        ),
                        "diverged_from_prior_recovery": bool(
                            raw_entry.get("diverged_from_prior_recovery")
                        ),
                        "boot_ordinal": int(raw_entry.get("boot_ordinal", 0)),
                        "discovery_ordinal": int(
                            raw_entry.get("discovery_ordinal", 0)
                        ),
                    },
                }
        self._consecutive_boots_without_new_coverage = int(
            cov_state.get("consecutive_boots_without_new_coverage", 0)
        )
        if "discovery_counter" in cov_state:
            self._discovery_counter = int(cov_state["discovery_counter"])
        self._current_cov_parent = cov_state.get("current_cov_parent")
        self.summary["consecutive_boots_without_new_coverage"] = (
            self._consecutive_boots_without_new_coverage
        )
        self.summary["coverage_units_reached"] = len(self._seen_coverage)

    def export_coverage_checkpoint(self):
        """Export deterministic coverage and search state for checkpoint/merge."""
        serialized = self._serialize_coverage_state()
        return {
            "schema_version": 1,
            "order": self.order,
            "max_boots_without_new_coverage": self.max_boots_without_new_coverage,
            "initial_coverage": sorted(
                self.initial_coverage, key=lambda item: (str(type(item)), item)
            ),
            "seen_coverage": serialized["seen_coverage"],
            "recovery_coverage_seen": serialized["recovery_coverage_seen"],
            "unit_first_boot": [
                {"unit": u, "first_boot": int(b)}
                for u, b in serialized["unit_first_boot"]
            ],
            "unit_boot_count": [
                {"unit": u, "boot_count": int(c)}
                for u, c in serialized["unit_boot_count"]
            ],
            "seen_signatures": serialized["seen_signatures"],
            "signature_boot_count": serialized["signature_boot_count"],
            "expanded_signatures": serialized["expanded_signatures"],
            "productive_signatures": serialized["productive_signatures"],
            "parent_cov": serialized["parent_cov"],
            "consecutive_boots_without_new_coverage": serialized[
                "consecutive_boots_without_new_coverage"
            ],
            "discovery_counter": serialized["discovery_counter"],
            "current_cov_parent": serialized["current_cov_parent"],
            "visited_state_identities": sorted(
                self._seen.keys()
            ),
            "coverage_by_boot": copy.deepcopy(self.summary["coverage_by_boot"]),
            "summary": copy.deepcopy(self.summary),
        }

    def restore_coverage_checkpoint(self, checkpoint):
        """Restore prior coverage state into this explorer before running."""
        if not isinstance(checkpoint, dict):
            raise RecoverySearchError("checkpoint must be a dict")
        self._deserialize_coverage_state(checkpoint)

    def checkpoint(self, inputs, elapsed_s=None, compact_traces=False, snapshot_writer=None):
        """Return the resumable search state.

        Traces are plain operation lists unless ``compact_traces`` is set, in
        which case they stay ``CompactTrace`` objects for a writer that
        expands one trace at a time.
        """
        if self.plan_only or self.replay_only or (not self._pending and not self._frames):
            return None
        snapshots = snapshot_writer if snapshot_writer is not None else SnapshotWriter()
        visits = [[parent, index, snapshots.reference(state)]
                  for parent, index, state in self._pending]
        frames = [[parent, index, snapshots.reference(prefix), erases]
                  for parent, index, prefix, erases in self._frames]
        data = {
            "version": 1, "inputs": inputs, "results": self.results,
            "recovery_traces": (
                list(self._traces) if compact_traces
                else [list(trace) for trace in self._traces]
            ),
            "pending_visits": visits,
            "computed_frontier": [[parent, index, snapshots.reference(state)]
                                  for (parent, index), state in self._computed_frontier.items()],
            "trace_queue": frames, "snapshots": snapshots.states, "chunks": snapshots.chunks,
            "corpus_replayed": self._corpus_replayed,
            "point_budget_truncated": bool(self._point_budget_truncated),
            "cross_check_position": self._deeper_cross_check_candidates,
            "counters": self.summary,
            "elapsed_s": self._elapsed if elapsed_s is None else elapsed_s,
            "longest_work_s": dict(self.budget.longest_s),
            "limits": {"max_new_states": self.budget.max_new_states,
                       "max_wall_time_s": self.budget.max_wall_time_s},
        }
        if self._coverage_tracking_active or self.order == "best_first":
            data["coverage_state"] = self._serialize_coverage_state()
        if self.order == "best_first":
            data["best_first_state"] = {
                "gen1_expanded": sorted(int(i) for i in self._bf_gen1_expanded),
                "gen1_trace_cursor": int(self._bf_gen1_trace_cursor),
                "starvation_active": bool(self._bf_starvation_active),
                "last_starvation_boot": int(self._bf_last_starvation_boot),
                "state_tier": dict(
                    (str(k), str(v)) for k, v in sorted(self._state_tier.items())
                ),
            }
        if self.order == "write_site":
            data["write_site_state"] = self._site_serialize()
        if self._read_set_requested:
            data["read_set_state"] = {
                "active": bool(self._read_set_active),
                "refused_reason": self._read_set_refused_reason,
                "tracking_complete": bool(self._read_set_tracking_complete),
                "tracking_incomplete_reason": self._read_set_tracking_incomplete_reason,
                "untracked_regions": list(self._read_set_untracked_regions),
                "determinism_verified": self._read_set_determinism_verified,
                "hits": int(self._read_set_hits),
                "seen": dict(
                    (str(k), dict(v)) for k, v in sorted(self._read_set_seen.items())
                ),
                "virtual_parents": dict(
                    (str(int(k)), copy.deepcopy(v))
                    for k, v in sorted(self._read_set_virtual_parents.items())
                ),
                "cache": self._read_set_cache.serialize(),
            }
        if self._chain_corpus_write is not None:
            data["chain_corpus_write"] = self._chain_corpus_write
        if snapshot_writer is not None:
            data["_snapshot_order"] = list(snapshots._state_order)
        return data

    def restore(self, checkpoint, inputs):
        if self.plan_only or self.replay_only:
            mode = "plan_only" if self.plan_only else "replay_only"
            raise RecoverySearchError(
                "{} cannot resume a state search checkpoint".format(mode)
            )
        partition = checkpoint.get("shard", {})
        for field, default in (("shard_index", 0), ("shard_count", 1)):
            if partition.get(field, default) != getattr(self, field, default):
                raise RecoverySearchError("state search checkpoint mismatch: " + field)
        validate_checkpoint(checkpoint, inputs)
        snapshots = restore_snapshots(checkpoint)
        self._chain_corpus_write = checkpoint.get("chain_corpus_write")
        self.results = checkpoint["results"]
        self._traces = [compact_trace(trace) for trace in checkpoint["recovery_traces"]]
        self.summary = checkpoint["counters"]
        checkpoint_corpus = self.summary.get("corpus") or {}
        if checkpoint.get("corpus_replayed", checkpoint_corpus.get("entries_available")):
            # A snapshot taken before replay has no committed corpus results.
            # Once replay finishes, resume continues at the saved frontier.
            self._corpus_replayed = True
            self._corpus_prior_states_booted = 0
        self._state_result_index = {}
        for idx, result in enumerate(self.results):
            metadata = result["recovery_state_search"]
            metadata["resume_origin"] = "before_resume"
            if not self._reuse_corpus_states and result.get("corpus_replay_step"):
                continue
            self._seen[metadata["state_identity"]] = result
            self._state_result_index[metadata["state_identity"]] = idx
        # A checkpoint written before the flag was saved carries it only in
        # its rows.
        self._point_budget_truncated = bool(
            checkpoint.get("point_budget_truncated")
            or self._restored_rows_truncated_by_point_budget()
        )
        self._pending = deque((parent, index, snapshots[key])
                              for parent, index, key in checkpoint["pending_visits"])
        self._frames = deque((parent, index, snapshots[key], erases)
                             for parent, index, key, erases in checkpoint["trace_queue"])
        self._trace_bases = {}
        for parent, _index, base_state, _erases in self._frames:
            if parent is not None:
                self._trace_bases[parent] = base_state
        self._computed_frontier = dict(((parent, index), snapshots[key])
                                       for parent, index, key in checkpoint["computed_frontier"])
        self._deeper_cross_check_candidates = checkpoint["cross_check_position"]
        self._cross_check_wall_s = float(self.summary.get("cross_check_wall_s", 0.0) or 0.0)
        self.summary["cross_check_wall_s"] = round(self._cross_check_wall_s, 6)
        self.budget.max_new_states += checkpoint["limits"]["max_new_states"]
        self.budget.max_wall_time_s += checkpoint["limits"]["max_wall_time_s"]
        self.budget.booted = self.summary["states_booted"]
        self.budget.longest_s.update(checkpoint.get("longest_work_s", {}))
        self._prior_elapsed = checkpoint["elapsed_s"]
        self._resumed = True
        self._bf_tiers_cache = {}
        self._bf_schedule_cache = {}
        self._bf_excluded_counts = {}
        self._bf_walkers = {}
        self._bf_walker_order = deque()
        self._bf_gen1_state_to_index = None
        self._read_set_seen = {}
        self._read_set_virtual_parents = {}
        self._read_set_hits = 0
        self._read_set_cache = ReadSetCache(
            max_entries=self.read_set_max_entries,
            program_unit=self.program_unit,
        )
        if "read_set_state" in checkpoint and isinstance(
            checkpoint["read_set_state"], dict
        ):
            rs_state = checkpoint["read_set_state"]
            self._read_set_active = bool(rs_state.get("active", False))
            self._read_set_refused_reason = rs_state.get("refused_reason")
            self._read_set_tracking_complete = bool(
                rs_state.get("tracking_complete", True)
            )
            self._read_set_tracking_incomplete_reason = rs_state.get(
                "tracking_incomplete_reason"
            )
            self._read_set_untracked_regions = [
                dict(item) for item in (rs_state.get("untracked_regions") or ())
            ]
            self._read_set_determinism_verified = rs_state.get(
                "determinism_verified"
            )
            self._read_set_hits = int(rs_state.get("hits", 0))
            self._read_set_seen = dict(
                (str(k), dict(v))
                for k, v in (rs_state.get("seen") or {}).items()
            )
            self._read_set_virtual_parents = dict(
                (int(k), copy.deepcopy(v))
                for k, v in (rs_state.get("virtual_parents") or {}).items()
            )
            self._read_set_cache = ReadSetCache.deserialize(rs_state.get("cache"))
        self._site_reset()
        if self.order == "write_site":
            self._site_deserialize(checkpoint.get("write_site_state"))
        if "coverage_state" in checkpoint:
            self._deserialize_coverage_state(checkpoint["coverage_state"])
        if "best_first_state" in checkpoint and isinstance(
            checkpoint["best_first_state"], dict
        ):
            bf_state = checkpoint["best_first_state"]
            self._bf_gen1_expanded = set(
                int(i) for i in (bf_state.get("gen1_expanded") or ())
            )
            self._bf_gen1_trace_cursor = int(
                bf_state.get("gen1_trace_cursor", 0)
            )
            self._bf_starvation_active = bool(
                bf_state.get("starvation_active", False)
            )
            self._bf_last_starvation_boot = int(
                bf_state.get("last_starvation_boot", -1)
            )
            raw_tiers = bf_state.get("state_tier") or {}
            if isinstance(raw_tiers, dict):
                self._state_tier = dict(
                    (str(k), str(v)) for k, v in raw_tiers.items()
                )

    def _trace_counts(self, index):
        operations = self._traces[index]
        return len(operations), self._eligible_count(operations)

    def _first_cut_traces(self, results):
        rows = []
        for index, result in enumerate(results):
            if result.get("corpus_replay_step"):
                continue
            meta = result["recovery_state_search"]
            if meta["generation"] != 1:
                if self.order in GENERATION_INTERLEAVING_ORDERS:
                    continue
                break
            total, candidates = self._trace_counts(index)
            rows.append({
                "first_cut": meta["chain"]["cuts"][0],
                "equivalent_first_cuts": [c["cuts"][0] for c in meta.get("equivalent_chains", [])
                                          if c["cut_count"] == 1],
                "trace_operations": total,
                "generation_two_candidates": candidates,
            })
        return rows

    def _check_plan_time(self):
        if self.budget.wall_expired():
            raise RecoverySearchError("incomplete state_search plan: max_wall_time_s reached")

    def _plan_generation_two(self, rows, selected):
        identities = set()
        new_states = 0
        for parent, row in enumerate(rows):
            children = set()
            candidates_before = self.summary["recovery_operations_considered"]
            while self._frames and self._frames[0][0] == parent:
                self._check_plan_time()
                visit = self._expand(self._frames, selected, self.summary)
                if visit:
                    children.add(visit[2].identity_hex())
            new = sum(1 for key in children if key not in self._seen and key not in identities)
            identities.update(children)
            candidates = self.summary["recovery_operations_considered"] - candidates_before
            reused = candidates - new
            new_states += new
            row.update({
                "distinct_candidate_states": len(children),
                "new_states": new,
                "reused_candidates": reused,
                "recovery_boots_through_generation_two": 1 + new,
                "measured_boot_s": self._boot_times[parent],
            })
            self.summary["states_reused"] += reused
            self.summary["states_reused_exact"] = (
                int(self.summary.get("states_reused_exact", 0)) + reused
            )
            kind = "erase" if row["first_cut"]["operation"] == "erase" else "program"
            self.summary[kind + "_first_states_reused"] += reused
        self._check_plan_time()
        boots = len(rows) + new_states
        candidates = self.summary["recovery_operations_considered"]
        measured = sum(self._boot_times)
        plan = {
            "trace_operations": self.summary["recovery_operations_seen"],
            "generation_two_candidates": candidates,
            "distinct_candidate_states": len(identities),
            "new_states": new_states,
            "reused_candidates": candidates - new_states,
            "recovery_boots_through_generation_two": boots,
            "measured_first_cut_boot_s": measured,
            "estimated_recovery_boot_time_s": round(measured / len(rows) * boots, 3) if rows else None,
        }
        if self.max_cuts > 2:
            plan["deeper_counts"] = "not_estimated"
        return plan

    def compare_boot_snapshots(self):
        # Final host-side invariant checks may disqualify a successful boot.
        # Bind each comparison to its sibling identity for the host to verify.
        records = []
        states = {}
        chains = {}
        parent_ops = {}
        for identity, row in self._seen.items():
            if row is None:
                continue
            booted_entry = self._booted_states.get(identity)
            if booted_entry is None:
                continue
            outcome = row.get("boot_outcome")
            status = "other"
            if outcome == "success":
                status = "pass"
            elif outcome in (
                "no_boot", "hard_fault", "bus_fault", "wrong_pc",
                "misaligned_vtor", "wrong_image", "previous_image", "memory_checks_unmet",
            ):
                status = "failure"
            records.append((row, search_cut_paths(row), status))
            states[id(row)] = booted_entry["state"]
            chains[id(row)] = booted_entry.get("chain") or ()
            parent = booted_entry.get("parent")
            parent_ops[id(row)] = (
                self.calibration_operations
                if parent is None
                else self._parent_trace(parent)
            )
        cal_index = build_operation_index(self.calibration_operations, flash_base=self.flash_base)
        op_index_cache = {}

        def _index_for(ops):
            if not ops:
                return cal_index
            key = id(ops)
            cached = op_index_cache.get(key)
            if cached is None:
                cached = build_operation_index(ops, flash_base=self.flash_base)
                op_index_cache[key] = cached
            return cached

        for row, sibling, chosen_index in passing_siblings(records):
            if sibling is not None:
                comparison = compare_persistent_states(states[id(row)], states[id(sibling)])
                row_chain = chains.get(id(row)) or ()
                fail_cut = (
                    (row_chain[-1]["operation"], int(row_chain[-1]["operation_index"]))
                    if row_chain else None
                )
                pass_cut = (
                    (row_chain[-1]["operation"], int(chosen_index))
                    if row_chain and chosen_index is not None else None
                )
                row_ops = parent_ops.get(id(row))
                attribute_ranges_to_operations(
                    comparison.get("ranges"),
                    row_ops or self.calibration_operations,
                    flash_base=self.flash_base,
                    fail_cut=fail_cut,
                    pass_cut=pass_cut,
                    operation_index=_index_for(row_ops),
                )
                if any("operation" not in r for r in comparison.get("ranges") or ()):
                    sib_ops = parent_ops.get(id(sibling))
                    attribute_ranges_to_operations(
                        comparison.get("ranges"),
                        sib_ops or self.calibration_operations,
                        flash_base=self.flash_base,
                        operation_index=_index_for(sib_ops),
                    )
                    attribute_ranges_to_operations(
                        comparison.get("ranges"),
                        self.calibration_operations,
                        flash_base=self.flash_base,
                        operation_index=cal_index,
                    )
                row["_sibling_snapshot_comparison"] = {
                    "sibling": sibling["recovery_state_search"]["state_identity"],
                    "comparison": comparison,
                }

    def _omitted_visits(self, reason, selected, summary):
        for visit in self._pending:
            yield visit
        if reason not in ("max_new_states", "coverage_plateau"):
            return

        # The report can inspect a prefix of the frontier without consuming
        # the checkpoints' visits, trace cursors or already computed states.
        frames = deque(self._frames)
        deadline = min(
            self.budget.max_wall_time_s,
            self._elapsed + _FRONTIER_PROJECTION_MAX_SECONDS,
        )
        steps = 0
        candidates = len(self._pending)
        last_expanded = (self._last_expanded_parent, self._last_expanded_index)
        try:
            while (
                frames
                and steps < _FRONTIER_PROJECTION_MAX_STEPS
                and self.budget.wall_time_s() < deadline
            ):
                steps += 1
                visit = self._expand(frames, selected, summary, preview=True)
                if visit is not None:
                    candidates += 1
                    yield visit
        finally:
            self._last_expanded_parent, self._last_expanded_index = last_expanded
        if frames:
            summary["frontier_projection"] = {
                "complete": False,
                "stopped_reason": (
                    "step_limit" if steps >= _FRONTIER_PROJECTION_MAX_STEPS else "time_limit"
                ),
                "expansion_steps": steps,
                "candidates_examined": candidates,
            }

    def _project_omitted_frontier(self, reason, selected, summary):
        omitted = set()
        results = self.results
        by_id = None
        for parent, index, state in self._omitted_visits(reason, selected, summary):
            if by_id is None:
                results = [
                    dict(r, recovery_state_search=copy.deepcopy(r["recovery_state_search"]))
                    for r in results
                ]
                by_id = dict((r["recovery_state_search"]["state_identity"], r) for r in results)
            identity = state.identity_hex()
            if identity in omitted or identity in self._seen or identity in self._read_set_seen:
                operations, prefix = self._source(parent)
                chain = prefix + (format_cut(operations[index], self.flash_base),)
                self._count_reuse(summary, chain, reuse_kind="exact")
                if identity in by_id:
                    add_equivalent_chain(by_id[identity], chain)
                elif identity in self._read_set_seen:
                    donor_idx = int(self._read_set_seen[identity]["donor_index"])
                    if 0 <= donor_idx < len(results):
                        add_equivalent_chain(results[donor_idx], chain)
            else:
                operations, prefix = self._source(parent)
                chain = prefix + (format_cut(operations[index], self.flash_base),)
                rs_entry = self._lookup_read_set_entry(state, chain, len(chain))
                if rs_entry is not None:
                    self._count_reuse(summary, chain, reuse_kind="read_set")
                    if 0 <= rs_entry.donor_index < len(results):
                        add_equivalent_chain(
                            results[rs_entry.donor_index],
                            chain,
                            extra={
                                "reuse_kind": "read_set",
                                "state_identity": identity,
                                "donor_state_identity": rs_entry.donor_identity,
                                "read_bytes": rs_entry.read_byte_count,
                            },
                        )
                else:
                    omitted.add(identity)
        return results, len(omitted)

    def _operation_is_selected_readonly(self, operation, first, selected):
        """Pure read-only predicate matching _selected() without mutating counts."""
        if first:
            return (operation["kind"], operation["operation_index"]) in selected
        exclusion = _recovery_exclusion(
            operation,
            self.recovery_operation_kinds,
            self.flash_base,
            self.address_ranges,
        )
        return not exclusion

    def _prefetch_owns_candidate(self, _parent, _candidate_state, _chain, _generation):
        return True

    def peek_independent_frontier_candidates(self, limit, selected):
        """Non-destructively peek up to ``limit`` upcoming distinct boot candidates.

        Never mutates ``_frames``, ``_pending``, ``_seen``, ``_read_set_seen``,
        or any explorer counters. Candidates are returned in canonical next-boot
        order as ``(state, chain, generation)`` tuples.
        """
        cap = int(limit or 0)
        if cap <= 0:
            return []
        remaining_budget = max(
            0, int(self.budget.max_new_states) - int(self.summary.get("states_booted", 0))
        )
        cap = min(cap, remaining_budget)
        if cap <= 0:
            return []

        candidates = []
        queued_identities = set()

        def _consider(parent, index, candidate_state):
            operations, prefix_chain = self._source(parent)
            op = operations[index]
            chain = prefix_chain + (format_cut(op, self.flash_base),)
            generation = len(chain)
            identity = candidate_state.identity_hex()
            if identity in queued_identities:
                return False
            if identity in self._seen or identity in self._read_set_seen:
                return False
            if not self._prefetch_owns_candidate(parent, candidate_state, chain, generation):
                return False
            if self._read_set_active:
                if self._lookup_read_set_entry(candidate_state, chain, generation) is not None:
                    return False
            queued_identities.add(identity)
            candidates.append((candidate_state, chain, generation))
            return len(candidates) >= cap

        for pending_parent, pending_index, pending_state in self._pending:
            if _consider(pending_parent, pending_index, pending_state):
                return candidates

        if self.order == "best_first":
            ordered_frames = sorted(
                list(self._frames),
                key=lambda frame: self._best_first_frame_priority_key(frame, selected),
                reverse=True,
            )
            for frame in ordered_frames:
                parent, cursor, base_prefix, _erases = frame
                operations, chain = self._source(parent)
                if len(chain) >= self.max_cuts:
                    continue
                schedule = self._bf_schedule(parent, selected)
                walker = self._get_prefix_walker(parent, base_prefix)
                pos = int(cursor)
                while pos < len(schedule):
                    trace_index = schedule[pos]
                    pos += 1
                    if parent is None and trace_index in self._bf_gen1_expanded:
                        continue
                    op = operations[trace_index]
                    if not self._operation_is_selected_readonly(
                        op, parent is None, selected
                    ):
                        continue
                    key = (parent, trace_index)
                    candidate = self._computed_frontier.get(key)
                    if candidate is None:
                        prefix_at, erases_at = walker.state_at(trace_index)
                        candidate = apply_interrupted_operation(
                            prefix_at,
                            op,
                            backend_kind=self.backend_kind,
                            torn_word_mode=self._mode_for_cut(
                                op, len(chain) + 1, chain
                            ),
                            erase_fill=self.erase_fill,
                            corruption_seed=self.corruption_seed,
                            total_erases=erases_at,
                            page_size=self.page_size,
                            erase_geometry=self.erase_geometry,
                            program_unit=self.program_unit,
                        )
                    if _consider(parent, trace_index, candidate):
                        return candidates
            return candidates

        for frame in list(self._frames):
            parent, start_idx, prefix, erases = frame
            operations, chain = self._source(parent)
            if len(chain) >= self.max_cuts:
                continue
            cur_prefix = prefix
            cur_erases = erases
            taken_set = (
                self._site_taken.get(parent, ())
                if self.order == "write_site"
                else ()
            )
            for idx in range(int(start_idx), len(operations)):
                op = operations[idx]
                if idx not in taken_set and self._operation_is_selected_readonly(
                    op, parent is None, selected
                ):
                    key = (parent, idx)
                    candidate = self._computed_frontier.get(key)
                    if candidate is None:
                        candidate = apply_interrupted_operation(
                            cur_prefix,
                            op,
                            backend_kind=self.backend_kind,
                            torn_word_mode=self._mode_for_cut(
                                op, len(chain) + 1, chain
                            ),
                            erase_fill=self.erase_fill,
                            corruption_seed=self.corruption_seed,
                            total_erases=cur_erases,
                            page_size=self.page_size,
                            erase_geometry=self.erase_geometry,
                            program_unit=self.program_unit,
                        )
                    if _consider(parent, idx, candidate):
                        return candidates
                cur_prefix = apply_completed_operation(cur_prefix, op, self.erase_fill)
                if op["kind"] == "erase":
                    cur_erases += 1
        return candidates

    def run(self, on_progress=None, preflight_exhausted=False):
        self.budget.started_at = self.budget.clock() - self._prior_elapsed
        if not preflight_exhausted:
            self._replay_corpus()
        selected = set(self.first_cuts)
        reason = "replay_complete" if self.replay_only else "complete"
        while not self.replay_only and (self._pending or self._frames):
            if preflight_exhausted or self.budget.wall_expired():
                reason = "max_wall_time_s"
                break
            if self.plan_only and not self._pending and self._frames[0][0] is not None:
                break
            if on_progress is not None:
                on_progress(self.budget.wall_time_s())
            if self._pending:
                parent, index, state = self._pending[0]
                if self.budget.boot_limit_reached() and self._needs_boot(parent, state):
                    reason = "max_new_states"
                    break
                if self._coverage_plateau_reached() and self._needs_boot(parent, state):
                    reason = "coverage_plateau"
                    break
                will_boot = self._needs_boot(parent, state)
                previous_boots = self.summary["states_booted"]
                if self._prefetch_frontier is not None and will_boot:
                    self._prefetch_frontier(self, selected)
                try:
                    self._visit(parent, index, state)
                except SearchWallTimeReached:
                    reason = "max_wall_time_s"
                    break
                self._pending.popleft()
                if (
                    self.order == "best_first"
                    and self._bf_starvation_active
                    and will_boot
                ):
                    self._bf_last_starvation_boot = int(previous_boots)
                    self._bf_starvation_active = False
                if will_boot:
                    self._current_cov_parent = None
            else:
                if (
                    self.order == "coverage_guided"
                    and self._frames
                    and self._frames[0][0] is not None
                    and (
                        self._current_cov_parent is None
                        or self._frames[0][0] != self._current_cov_parent
                    )
                ):
                    self._select_best_coverage_frame(self._frames)
                    self._current_cov_parent = self._frames[0][0]
                elif (
                    self.order == "best_first"
                    and not self.plan_only
                    and self._frames
                ):
                    self._select_best_first_frame(self._frames, selected)
                visit = self._expand(self._frames, selected, self.summary)
                if visit:
                    self._pending.append(visit)

        if reason in ("complete", "replay_complete") and self._point_budget_truncated:
            reason = "point_budget_exceeded"
        if self.plan_only:
            if reason != "complete":
                raise RecoverySearchError("incomplete state_search plan: " + reason + " reached")
            rows = self._first_cut_traces(self.results)
            plan = self._plan_generation_two(rows, selected)
            reason = "plan_complete"
        self._elapsed = self.budget.wall_time_s()
        summary = dict(self.summary)
        summary["corpus"] = copy.deepcopy(self.summary["corpus"])
        if isinstance(self.summary.get("read_set_reuse"), dict):
            summary["read_set_reuse"] = copy.deepcopy(self.summary["read_set_reuse"])
        summary["corpus"]["exploration_boots"] = max(
            0,
            int(summary["states_booted"])
            - int(self._corpus_prior_states_booted)
            - (int(summary["corpus"].get("replay_boots", 0)) if self._reuse_corpus_states else 0),
        )
        if self.replay_only:
            results, omitted_count = list(self.results), 0
        else:
            results, omitted_count = self._project_omitted_frontier(
                reason, selected, summary
            )
        summary["first_cut_traces"] = (
            rows
            if self.plan_only
            else ([] if self.replay_only else self._first_cut_traces(results))
        )
        summary["complete"] = reason in (
            "complete", "plan_complete", "replay_complete"
        )
        if reason == "max_wall_time_s":
            summary["states_excluded_by_wall_time"] = omitted_count
            summary["unexpanded_states_at_wall_time"] = len(self._frames)
        elif reason == "max_new_states":
            summary["states_excluded_by_max_new_states"] = omitted_count
        elif reason == "coverage_plateau":
            summary["states_excluded_by_coverage_plateau"] = omitted_count
            summary["unexpanded_states_at_coverage_plateau"] = len(self._frames)
        if self.order == "best_first":
            summary.update(
                self._compute_tier_and_generation_counts(results, selected)
            )
        summary["stopped_reason"] = reason
        summary["unique_states_seen"] = (
            len(self._seen) + len(self._read_set_seen) + omitted_count
        )
        if self.plan_only:
            summary["generation_two_plan"] = plan
            summary["unique_states_seen"] = plan["recovery_boots_through_generation_two"]
        summary["elapsed_s"] = round(self._elapsed, 3)
        summary["longest_work_s"] = dict(self.budget.longest_s)
        if results:
            results = list(results)
            results[0] = dict(results[0], recovery_state_search_summary=dict(summary))
        return results, summary

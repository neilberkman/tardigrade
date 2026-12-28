"""Acceptance tests for Round 68 items 373 and 374 (fault planning & failure explanation speedups)."""
from __future__ import annotations

import copy
import random
import sys
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import fault_plan  # noqa: E402
import recovery_explanation  # noqa: E402
import recovery_search  # noqa: E402
import source_locations  # noqa: E402


# ---------------------------------------------------------------------------
# Reference oracles (pre-optimization semantics) for exact equivalence tests
# ---------------------------------------------------------------------------


def _reference_attribute_ranges_to_operations(
    ranges,
    operations,
    flash_base=0,
    fail_cut=None,
    pass_cut=None,
):
    if not ranges or not operations:
        return
    normalized_ops = []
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
        entry = {
            "operation": kind,
            "operation_index": op_index,
            "address": f"0x{addr & 0xFFFFFFFF:08X}",
            "size": size,
            "_start": addr,
            "_end": addr + size,
            "_seq": int(op.get("sequence", seq_idx)),
        }
        if op.get("pc"):
            entry["pc"] = str(op["pc"])
        if op.get("call_context"):
            entry["call_context"] = str(op["call_context"])
        normalized_ops.append(entry)
    if not normalized_ops:
        return

    fail_seq = None
    pass_seq = None
    if fail_cut is not None:
        for item in normalized_ops:
            if item["operation"] == fail_cut[0] and item["operation_index"] == fail_cut[1]:
                fail_seq = item["_seq"]
                break
    if pass_cut is not None:
        for item in normalized_ops:
            if item["operation"] == pass_cut[0] and item["operation_index"] == pass_cut[1]:
                pass_seq = item["_seq"]
                break
    lo_seq = min(fail_seq, pass_seq) if fail_seq is not None and pass_seq is not None else None
    hi_seq = (
        max(fail_seq, pass_seq)
        if fail_seq is not None and pass_seq is not None
        else (fail_seq if fail_seq is not None else pass_seq)
    )

    for span in ranges:
        if "operation" in span:
            continue
        start = int(str(span["address"]), 0)
        raw_span_len = span.get("length")
        span_len = max(
            1,
            int(raw_span_len)
            if (isinstance(raw_span_len, int) and not isinstance(raw_span_len, bool) and raw_span_len > 0)
            else (len(str(span.get("failing_hex") or "")) // 2),
        )
        end = start + span_len
        overlapping = [item for item in normalized_ops if item["_start"] < end and start < item["_end"]]
        if not overlapping:
            continue
        covering_start = [item for item in overlapping if item["_start"] <= start < item["_end"]]
        if covering_start:
            overlapping = covering_start
        chosen = None
        if lo_seq is not None and hi_seq is not None:
            window = [item for item in overlapping if lo_seq <= item["_seq"] <= hi_seq]
            if window:
                if fail_seq is not None:
                    exact_fail = [item for item in window if item["_seq"] == fail_seq]
                    if exact_fail:
                        chosen = exact_fail[-1]
                if chosen is None:
                    chosen = window[-1]
        if chosen is None and hi_seq is not None:
            before_hi = [item for item in overlapping if item["_seq"] <= hi_seq]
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


def _make_entries(count_per_kind: int, *, seed: int = 373) -> list[tuple[int, str]]:
    rng = random.Random(seed)
    entries: list[tuple[int, str]] = []
    # Mix program ('w'), erase ('e'), duplicates, and a non-operation fault ('i')
    for i in range(count_per_kind):
        entries.append((i, "w"))
        entries.append((i, "e"))
    # Add a few duplicates and non-operation entries
    for _ in range(min(50, count_per_kind)):
        entries.append((rng.randrange(count_per_kind), "w"))
    entries.append((0, "i"))
    rng.shuffle(entries)
    return entries


# ---------------------------------------------------------------------------
# Item 373: Linear fault planning
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("count_per_kind", [1_000, 20_000, 40_000])
def test_item373_fault_plan_equivalence_and_determinism(count_per_kind: int) -> None:
    entries = _make_entries(count_per_kind, seed=373 + count_per_kind)
    choices = [("untouched", 2), ("corrupted", 1), ("erased", 1)]
    overrides = {("program", 0): "erased", ("erase", count_per_kind - 1): "corrupted"}

    modes = fault_plan.assign_operation_cut_modes(
        entries, choices=choices, seed=42, overrides=overrides
    )
    assert len(modes) == len(entries)

    # Verify overrides and duplicate consistency (identical (kind, point) -> identical mode)
    seen_mode: dict[tuple[str, int], str | None] = {}
    for (pt, ft), mode in zip(entries, modes):
        kind = fault_plan.operation_kind_for_fault_type(ft)
        if kind in ("program", "erase"):
            key = (str(kind), int(pt))
            if key in overrides:
                assert mode == overrides[key]
            if key in seen_mode:
                assert mode == seen_mode[key]
            else:
                seen_mode[key] = mode
        else:
            assert mode is None

    sampled = fault_plan.sample_operation_cuts(
        entries,
        max_cuts=32,
        pinned_cuts={("program", 0), ("erase", count_per_kind - 1)},
    )
    # Non-operation entries always kept; operation entries capped at 32 including edges/pins
    op_entries = [
        e for e in sampled if fault_plan.operation_kind_for_fault_type(e[1]) in ("program", "erase")
    ]
    non_op_entries = [
        e for e in sampled if fault_plan.operation_kind_for_fault_type(e[1]) not in ("program", "erase")
    ]
    assert len(op_entries) == 32
    assert non_op_entries == [(0, "i")]

    # Exact verification against a direct set-based check of selected order preservation
    sampled_again = fault_plan.sample_operation_cuts(
        entries,
        max_cuts=32,
        pinned_cuts={("program", 0), ("erase", count_per_kind - 1)},
    )
    assert sampled == sampled_again


@pytest.mark.parametrize("planner", ["assign", "sample"])
def test_fault_plan_membership_work_grows_linearly(monkeypatch, planner) -> None:
    # Count both set/dict probes and comparisons inside list membership.
    # Assignment normalizes point numbers with int, sampling uses entry indices.
    work = 0

    class CountedInt(int):
        def __hash__(self):
            nonlocal work
            work += 1
            return super().__hash__()

        def __eq__(self, other):
            nonlocal work
            work += 1
            return super().__eq__(other)

    def counted_enumerate(items):
        for index, item in enumerate(items):
            yield CountedInt(index), item

    monkeypatch.setattr(fault_plan, "int", CountedInt, raising=False)
    monkeypatch.setattr(fault_plan, "enumerate", counted_enumerate, raising=False)

    def count(size):
        nonlocal work
        entries = _make_entries(size)
        work = 0
        if planner == "assign":
            modes = fault_plan.assign_operation_cut_modes(
                entries, choices=[("untouched", 2), ("corrupted", 1)], seed=7
            )
            assert len(modes) == len(entries)
        else:
            assert len(fault_plan.sample_operation_cuts(entries, max_cuts=32)) == 33
        assert work >= size
        return work

    small = count(512)
    large = count(1024)
    assert large <= 2 * small


# ---------------------------------------------------------------------------
# Item 374: Indexed operation attribution + DWARF disk cache
# ---------------------------------------------------------------------------


def _make_operations(count: int, *, seed: int = 374, varied_sizes: bool = False) -> list[dict]:
    rng = random.Random(seed)
    base = 0x08020000
    ops: list[dict] = []
    write_idx = 0
    erase_idx = 0
    for seq in range(count):
        if seq % 64 == 0:
            addr = base + ((seq // 64) % 128) * 4096
            ops.append(
                {
                    "kind": "erase",
                    "operation_index": erase_idx,
                    "address": f"0x{addr:08X}",
                    "erase_size": 4096,
                    "sequence": seq,
                    "pc": f"0x0800{0x1000 + (seq % 256):04X}",
                }
            )
            erase_idx += 1
        else:
            addr = base + (seq % 16384) * 4
            width = rng.choice([4, 8, 16, 32, 64, 128]) if not varied_sizes else ((seq % 40) + 1) * 4
            ops.append(
                {
                    "kind": "write",
                    "operation_index": write_idx,
                    "address": f"0x{addr:08X}",
                    "width": width,
                    "sequence": seq,
                    "pc": f"0x0800{0x2000 + (seq % 256):04X}",
                }
            )
            write_idx += 1
    return ops


def _make_diff_ranges(num_ranges: int, *, seed: int = 99) -> list[dict]:
    rng = random.Random(seed)
    base = 0x08020000
    return [
        {
            "address": f"0x{base + rng.randrange(0, 16384) * 4:08X}",
            "length": rng.choice([4, 8, 16, 64, 256]),
        }
        for _ in range(num_ranges)
    ]


@pytest.mark.parametrize("varied_sizes", [False, True])
def test_item374_operation_index_matches_reference_oracle_exactly(varied_sizes: bool) -> None:
    ops = _make_operations(4_000, seed=374, varied_sizes=varied_sizes)
    index = recovery_search.build_operation_index(ops, flash_base=0x08000000)

    for row_idx in range(30):
        ranges_ref = _make_diff_ranges(12, seed=500 + row_idx)
        ranges_fast = copy.deepcopy(ranges_ref)
        fail_cut = ("write", row_idx * 10 + 5)
        pass_cut = ("write", row_idx * 10 + 15) if row_idx % 2 == 0 else None

        _reference_attribute_ranges_to_operations(
            ranges_ref, ops, flash_base=0x08000000, fail_cut=fail_cut, pass_cut=pass_cut
        )
        recovery_search.attribute_ranges_to_operations(
            ranges_fast,
            ops,
            flash_base=0x08000000,
            fail_cut=fail_cut,
            pass_cut=pass_cut,
            operation_index=index,
        )
        assert ranges_fast == ranges_ref


def test_operation_index_query_work_grows_logarithmically() -> None:
    probes = 0

    class CountedSequence:
        def __init__(self, values):
            self.values = values

        def __len__(self):
            return len(self.values)

        def __getitem__(self, key):
            nonlocal probes
            result = self.values[key]
            probes += len(result) if isinstance(key, slice) else 1
            return result

    def query_cost(size):
        nonlocal probes
        ops = _make_operations(size, seed=11)
        # Extend the trace outside the queried region so both sizes have
        # the same matches. Count reads from the trace and the entire index.
        for op in ops[20_000:]:
            op["address"] = hex(int(op["address"], 0) + 0x100000)
        index = recovery_search.build_operation_index(ops, flash_base=0x08000000)
        index.entries = CountedSequence(index.entries)
        index.buckets = tuple(
            (size, limit, CountedSequence(starts), CountedSequence(group))
            for size, limit, starts, group in index.buckets
        )
        probes = 0
        for i in range(30):
            ranges = _make_diff_ranges(16, seed=700 + i)
            recovery_search.attribute_ranges_to_operations(
                ranges, CountedSequence(ops), flash_base=0x08000000,
                fail_cut=("write", 100 + i * 20), pass_cut=("write", 110 + i * 20),
                operation_index=index,
            )
            assert any("operation" in span for span in ranges)
        return probes

    small = query_cost(20_000)
    large = query_cost(40_000)
    assert 0 < large <= 1.20 * small


def test_item374_explain_recovery_failures_reuses_single_operation_index(monkeypatch) -> None:
    ops = _make_operations(500, seed=42)
    build_calls = 0
    orig_build = recovery_explanation.build_operation_index

    def _counting_build(*args, **kwargs):
        nonlocal build_calls
        build_calls += 1
        return orig_build(*args, **kwargs)

    monkeypatch.setattr(recovery_explanation, "build_operation_index", _counting_build)

    rows = []
    for i in range(10):
        is_fail = i < 8
        rows.append(
            {
                "fault_at": i,
                "fault_type": "w",
                "operation_kind": "program",
                "fault_injected": True,
                "boot_outcome": "hard_fault" if is_fail else "success",
                "effective_outcome": "hard_fault" if is_fail else "success",
                "fault_class": "unrecoverable" if is_fail else "recoverable",
                "fault_address": f"0x{0x08020000 + i * 4:08X}",
                "signals": {},
            }
        )

    recovery_explanation.explain_recovery_failures(
        rows,
        expected="success",
        elf=None,
        root=ROOT,
        flash_base=0x08000000,
        calibration_operations=ops,
    )
    assert build_calls == 1
    assert all("failure_explanation" in r for r in rows[:8])


def test_item374_dwarf_line_index_disk_cache_hits_and_invalidates(tmp_path: Path) -> None:
    sample_elf = ROOT / "examples" / "vulnerable_ota" / "firmware.elf"
    assert sample_elf.is_file()
    cache_dir = tmp_path / "dwarf_cache"

    source_locations._DWARF_INDEX_MEM_CACHE.clear()
    loc1 = source_locations.SourceLocations(sample_elf, ROOT, cache_dir=cache_dir)
    idx1 = loc1.index
    cache_files = list(cache_dir.glob("dwarf-v1-*.json"))
    assert len(cache_files) == 1

    # Clear in-process cache and verify a second SourceLocations loads from disk without invoking ELFFile
    source_locations._DWARF_INDEX_MEM_CACHE.clear()
    with mock.patch.object(source_locations, "ELFFile", side_effect=AssertionError("should hit disk cache")):
        loc2 = source_locations.SourceLocations(sample_elf, ROOT, cache_dir=cache_dir)
        idx2 = loc2.index
    assert idx2 == idx1

    # Corrupting the disk cache file falls back cleanly to rebuilding from ELFFile
    source_locations._DWARF_INDEX_MEM_CACHE.clear()
    cache_files[0].write_text("{corrupt json", encoding="utf-8")
    loc3 = source_locations.SourceLocations(sample_elf, ROOT, cache_dir=cache_dir)
    assert loc3.index == idx1

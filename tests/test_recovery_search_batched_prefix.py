# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import copy
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import recovery_search  # noqa: E402
from audit_report import summarize_runtime_sweep  # noqa: E402
from merge_state_search import merge_reports  # noqa: E402
from recovery_search import RecoveryStateExplorer  # noqa: E402
from recovery_search_shard import ShardedRecoveryStateExplorer  # noqa: E402
from recovery_state import PersistentState, merge_operation_traces  # noqa: E402


def _write(index, offset, value):
    return {
        "write_index": index,
        "offset": offset,
        "value": value,
        "width": 1,
    }


def _erase(index, offset, size, writes_at):
    return {
        "erase_index": index,
        "offset": offset,
        "erase_size": size,
        "writes_at_this_point": writes_at,
    }


def _wide_write(index, offset, value):
    return {
        "write_index": index,
        "offset": offset,
        "value": value,
        "width": 4,
    }


_BATCHED_EXPAND = RecoveryStateExplorer._expand


def _sequential_expand(self, frames, selected, counts, preview=False):
    """Pre-batching expansion used as an exact differential oracle."""
    self._last_expanded_parent = None
    self._last_expanded_index = None
    if self.order == "write_site" and not self.plan_only:
        return self._expand_write_site(frames, selected, counts, preview)
    if self.order != "best_first" or self.plan_only:
        parent, index, prefix, erases = frames.popleft()
        self._last_expanded_parent = parent
        operations, chain = self._source(parent)
        if len(chain) >= self.max_cuts:
            counts["recovery_operations_excluded_by_max_cuts"] += (
                self._eligible_count(operations)
            )
            return None
        self._last_expanded_index = index
        operation = operations[index]
        if index + 1 < len(operations):
            completed = recovery_search.apply_completed_operation(
                prefix, operation, self.erase_fill
            )
            frames.appendleft((
                parent,
                index + 1,
                completed,
                erases + (operation["kind"] == "erase"),
            ))
        elif not preview and parent is not None and parent in self._parent_cov:
            signature = self._parent_cov[parent]["entry"].get(
                "coverage_signature", ()
            )
            if signature:
                self._expanded_signatures.add(signature)
        if not self._selected(operation, parent is None, selected, counts):
            return None
        key = (parent, index)
        candidate = self._computed_frontier.get(key)
        if candidate is None:
            candidate = recovery_search.apply_interrupted_operation(
                prefix,
                operation,
                backend_kind=self.backend_kind,
                torn_word_mode=self._mode_for_cut(
                    operation, len(chain) + 1, chain
                ),
                erase_fill=self.erase_fill,
                corruption_seed=self.corruption_seed,
                total_erases=erases,
                page_size=self.page_size,
                program_unit=self.program_unit,
            )
        if not preview:
            self._computed_frontier.pop(key, None)
        return parent, index, candidate
    # The best-first schedule puts filtered-out operations first; hide all but
    # the next one so the batch degenerates to one operation per call.
    parent, cursor = frames[0][:2]
    if parent is None or parent not in self._bf_excluded_counts:
        self._bf_schedule(parent, selected)
    excluded = self._bf_excluded_counts.get(parent)
    if excluded is not None and cursor < excluded:
        self._bf_excluded_counts[parent] = cursor + 1
    try:
        return _BATCHED_EXPAND(self, frames, selected, counts, preview)
    finally:
        if excluded is not None:
            self._bf_excluded_counts[parent] = excluded


def _fixture_options(order="breadth_first"):
    calibration = merge_operation_traces(
        [_write(1, 0, 0x10), _write(2, 0, 0x20)], []
    )
    recovery = merge_operation_traces(
        [
            _write(1, 2, 0x01),
            _write(2, 0, 0x02),
            _write(3, 3, 0x03),
            _write(4, 0, 0x04),
        ],
        [
            _erase(1, 0, 1, 0),
            _erase(2, 1, 1, 2),
        ],
    )

    def boot(_state, _chain, generation):
        return (
            {
                "fault_injected": True,
                "boot_outcome": "success",
                "signals": {},
                "recovery_coverage": {
                    "executed_pcs": [0x1000 + generation * 4]
                },
            },
            recovery if generation == 1 else (),
        )

    return {
        "initial_state": PersistentState.from_bytes(b"\xff" * 4),
        "calibration_operations": calibration,
        "first_cuts": (0, 1),
        "max_cuts": 2,
        "max_new_states": 50,
        "max_wall_time_s": 30,
        "clock": lambda: 0.0,
        "boot_state": boot,
        "backend_kind": "mram",
        "torn_word_mode": "untouched",
        "recovery_fault_types": ("power_loss",),
        "address_ranges": ({"start": 0, "end": 0},),
        "order": order,
    }


def _run_sequential(monkeypatch, explorer):
    with monkeypatch.context() as patch:
        patch.setattr(RecoveryStateExplorer, "_expand", _sequential_expand)
        return explorer.run()


@pytest.mark.parametrize(
    "order", ["breadth_first", "coverage_guided", "best_first"]
)
def test_batched_prefix_matches_sequential_rows_and_report_exactly(
    monkeypatch, order
):
    options = _fixture_options(order)
    expected_rows, expected_summary = _run_sequential(
        monkeypatch, RecoveryStateExplorer(**options)
    )
    actual_rows, actual_summary = RecoveryStateExplorer(**options).run()

    assert actual_rows == expected_rows
    assert actual_summary == expected_summary


@pytest.mark.parametrize(
    "order", ["breadth_first", "coverage_guided", "best_first"]
)
def test_batched_prefix_preserves_checkpoint_state_and_frontier(monkeypatch, order):
    options = dict(_fixture_options(order), max_new_states=3)
    expected = RecoveryStateExplorer(**options)
    _run_sequential(monkeypatch, expected)
    expected_checkpoint = expected.checkpoint({"fixture": "batched-prefix"})

    actual = RecoveryStateExplorer(**options)
    actual.run()
    actual_checkpoint = actual.checkpoint({"fixture": "batched-prefix"})

    for field in (
        "results",
        "recovery_traces",
        "pending_visits",
        "computed_frontier",
        "trace_queue",
        "snapshots",
        "chunks",
        "cross_check_position",
    ):
        assert actual_checkpoint[field] == expected_checkpoint[field]


def _report(explorer, rows):
    runtime = summarize_runtime_sweep(
        rows, expected_fault_points=1, expected_control_points=0
    )
    expect = {
        "control_outcome": "success",
        "should_find_issues": False,
        "mode": "regression",
    }
    return {
        "state_search_shard": {
            **explorer.partition,
            "firmware_sha256": "1" * 64,
            "profile_sha256": "2" * 64,
            "tardigrade_revision": "3" * 40,
            "renode_version": "1.17.0",
            "report_context": {
                "expect": expect,
                "page_size": 4096,
                "slots": {},
                "planned_fault_types": ["rs"],
                "total_writes": 2,
                "calibration_point_coverage": {},
            },
        },
        "summary": {"runtime_sweep": runtime},
        "runtime_sweep_results": rows,
        "expect": expect,
        "profile": "batched_prefix_fixture",
        "calibrated_writes": 2,
        "fault_points_tested": 1,
    }


def _shard_reports(monkeypatch, sequential, order):
    reports = []
    partitions = []
    for shard_index in range(2):
        explorer = ShardedRecoveryStateExplorer(
            **_fixture_options(order), shard_index=shard_index, shard_count=2
        )
        if sequential:
            rows, summary = _run_sequential(monkeypatch, explorer)
        else:
            rows, summary = explorer.run()
        reports.append(_report(explorer, rows))
        partitions.append((copy.deepcopy(explorer.partition), summary))
    return reports, partitions


@pytest.mark.parametrize("order", ["breadth_first", "best_first"])
def test_sharded_batched_exclusions_and_merge_match_sequential(monkeypatch, order):
    expected_reports, expected_partitions = _shard_reports(monkeypatch, True, order)
    actual_reports, actual_partitions = _shard_reports(monkeypatch, False, order)

    for report in actual_reports:
        expansion = report["runtime_sweep_results"][0]["shard_expansion"]
        assert expansion["excluded_by_fault_type"] == 2
        assert expansion["excluded_by_address"] == 2

    assert actual_partitions == expected_partitions
    assert merge_reports(actual_reports) == merge_reports(expected_reports)


def test_plan_wall_deadline_is_checked_at_each_excluded_prefix_operation(
    monkeypatch,
):
    clock = [0.0]
    visited = []
    complete = recovery_search.apply_completed_operation

    def charged_complete(prefix, operation, fill):
        visited.append(operation["operation_index"])
        clock[0] += 1.0
        return complete(prefix, operation, fill)

    monkeypatch.setattr(
        recovery_search, "apply_completed_operation", charged_complete
    )
    operations = merge_operation_traces(
        [_write(index + 1, 0, index) for index in range(32)], []
    )
    explorer = RecoveryStateExplorer(
        PersistentState.from_bytes(b"\xff"),
        operations,
        first_cuts=(0, 31),
        max_cuts=2,
        max_new_states=1,
        max_wall_time_s=3,
        clock=lambda: clock[0],
        boot_state=lambda *_: ({}, ()),
        torn_word_mode="untouched",
        plan_only=True,
    )

    with pytest.raises(
        recovery_search.RecoverySearchError,
        match="incomplete state_search plan: max_wall_time_s",
    ):
        explorer.run()
    assert visited == [0, 1, 2]


def test_batched_prefix_matches_sequential_for_overlapping_wide_mram_writes_and_ecc(
    monkeypatch,
):
    recovery = merge_operation_traces(
        [
            _wide_write(1, 0, 0xF0F0F0F0),
            _wide_write(2, 2, 0xCCCCCCCC),
            _wide_write(3, 4, 0xAAAAAAAA),
        ],
        [],
    )

    def boot(_state, _chain, generation):
        return (
            {"fault_injected": True, "boot_outcome": "success", "signals": {}},
            recovery if generation == 1 else (),
        )

    options = {
        "initial_state": PersistentState.from_bytes(
            b"\xff" * 8, uncorrectable_words=(0, 5)
        ),
        "calibration_operations": merge_operation_traces(
            [_wide_write(1, 4, 0x00000000)], []
        ),
        "first_cuts": (0,),
        "max_cuts": 2,
        "max_new_states": 10,
        "max_wall_time_s": 30,
        "clock": lambda: 0.0,
        "boot_state": boot,
        "backend_kind": "mram",
        "torn_word_mode": "untouched",
        "recovery_fault_types": ("power_loss",),
        "address_ranges": ({"start": 6, "end": 6},),
        "order": "breadth_first",
    }
    expected = _run_sequential(
        monkeypatch, RecoveryStateExplorer(**options)
    )
    actual = RecoveryStateExplorer(**options).run()

    assert actual == expected


@pytest.mark.parametrize("order", ["breadth_first", "best_first"])
def test_batched_excluded_tail_stops_resumably_at_wall_deadline(order):
    excluded_count = 1023

    class TailClock:
        def __init__(self):
            self.value = 0.0
            self.ticking = False

        def __call__(self):
            if self.ticking:
                self.value += 0.25
            return self.value

    clock = TailClock()
    tail = merge_operation_traces(
        [_write(1, 0, 0x0F), *[
            _write(index + 2, 1, index)
            for index in range(excluded_count)
        ]],
        [],
    )

    def boot(_state, _chain, generation):
        # best_first drains the excluded operations before the next boot.
        if generation == (1 if order == "best_first" else 2):
            clock.ticking = True
        return (
            {"fault_injected": True, "boot_outcome": "success", "signals": {}},
            tail if generation == 1 else (),
        )

    options = {
        "initial_state": PersistentState.from_bytes(b"\xff\xff"),
        "calibration_operations": merge_operation_traces(
            [_write(1, 0, 0xF0)], []
        ),
        "first_cuts": (0,),
        "max_cuts": 2,
        "max_new_states": 20,
        "max_wall_time_s": 2,
        "clock": clock,
        "boot_state": boot,
        "backend_kind": "mram",
        "torn_word_mode": "programmed",
        "recovery_fault_types": ("power_loss",),
        "address_ranges": ({"start": 0, "end": 0},),
        "order": order,
        "shard_index": 0,
        "shard_count": 2,
    }
    interrupted = ShardedRecoveryStateExplorer(**options)
    partial_rows, partial_summary = interrupted.run()

    assert partial_summary["stopped_reason"] == "max_wall_time_s"
    partial_expansion = partial_rows[0]["shard_expansion"]
    assert 0 < partial_expansion["excluded_by_address"] < excluded_count
    checkpoint = interrupted.checkpoint({"fixture": "excluded-tail"})
    assert checkpoint is not None
    assert checkpoint["trace_queue"]

    resumed_options = dict(options, clock=lambda: 0.0, max_wall_time_s=30)
    resumed = ShardedRecoveryStateExplorer(**resumed_options)
    resumed.restore(checkpoint, {"fixture": "excluded-tail"})
    resumed_rows, _ = resumed.run()
    for row in resumed_rows:
        row["recovery_state_search"].pop("resume_origin", None)

    full_options = dict(options, clock=lambda: 0.0, max_wall_time_s=30)
    full = ShardedRecoveryStateExplorer(**full_options)
    full_rows, _ = full.run()

    def without_run_summary(rows):
        normalized = copy.deepcopy(rows)
        for row in normalized:
            row.pop("recovery_state_search_summary", None)
        return normalized

    assert without_run_summary(resumed_rows) == without_run_summary(full_rows)
    resumed_partition = copy.deepcopy(resumed.partition)
    full_partition = copy.deepcopy(full.partition)
    assert resumed_partition.pop("max_new_states") == 40
    assert full_partition.pop("max_new_states") == 20
    assert resumed_partition == full_partition
    assert (
        resumed_rows[0]["shard_expansion"]["excluded_by_address"]
        == excluded_count
    )


def test_dense_selected_trace_avoids_prefix_walker(monkeypatch):
    created = []
    original = recovery_search._PrefixWalker

    class CountingWalker(original):
        def __init__(self, *args, **kwargs):
            created.append(1)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(recovery_search, "_PrefixWalker", CountingWalker)
    dense = merge_operation_traces(
        [_write(index + 1, 0, index) for index in range(64)], []
    )

    def boot(_state, _chain, generation):
        return (
            {"fault_injected": True, "boot_outcome": "success", "signals": {}},
            dense if generation == 1 else (),
        )

    rows, summary = RecoveryStateExplorer(
        PersistentState.from_bytes(b"\xff"),
        merge_operation_traces([_write(1, 0, 0)], []),
        first_cuts=(0,),
        max_cuts=2,
        max_new_states=100,
        max_wall_time_s=30,
        clock=lambda: 0.0,
        boot_state=boot,
        backend_kind="mram",
        torn_word_mode="untouched",
        recovery_fault_types=("power_loss",),
        address_ranges=({"start": 0, "end": 0},),
    ).run()

    assert len(rows) > 1
    assert summary["recovery_operations_considered"] == 64
    assert created == []


def test_best_first_ranks_frames_per_candidate_not_per_excluded_operation(monkeypatch):
    excluded_count = 2000
    trace = merge_operation_traces(
        [_write(1, 0, 0x0F), *[
            _write(index + 2, 1, index % 256) for index in range(excluded_count)
        ]],
        [],
    )
    selections = []
    select = RecoveryStateExplorer._select_best_first_frame

    def counting_select(self, frames, selected):
        selections.append(len(frames))
        return select(self, frames, selected)

    monkeypatch.setattr(
        RecoveryStateExplorer, "_select_best_first_frame", counting_select
    )
    _, summary = RecoveryStateExplorer(
        PersistentState.from_bytes(b"\xff\xff"),
        merge_operation_traces([_write(1, 0, 0xF0)], []),
        first_cuts=(0,),
        max_cuts=2,
        max_new_states=20,
        max_wall_time_s=30,
        clock=lambda: 0.0,
        boot_state=lambda _state, _chain, generation: (
            {"fault_injected": True, "boot_outcome": "success", "signals": {}},
            trace if generation == 1 else (),
        ),
        backend_kind="mram",
        torn_word_mode="programmed",
        recovery_fault_types=("power_loss",),
        address_ranges=({"start": 0, "end": 0},),
        order="best_first",
    ).run()

    assert summary["complete"]
    assert summary["recovery_operations_excluded_by_address"] == excluded_count
    assert summary["recovery_operations_considered"] == 1
    assert len(selections) < 10

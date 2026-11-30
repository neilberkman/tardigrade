# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Memory a best-first state search keeps for the traces it may still cut."""

import gc
import json
from pathlib import Path
import sys
import tracemalloc

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from recovery_search import RecoveryStateExplorer
from recovery_state import PersistentState, merge_operation_traces, normalize_trace

TRACE_WRITES = 1500
FIRST_CUTS = 24
FLASH = 0x10000


def _call_context(pc, step):
    # Shaped like the runtime's context: return addresses, then the stack
    # words, in which a copy loop changes only its counters.
    stack = "".join(
        "{:08x}".format(word)
        for word in (
            [0x20000000, 0x0800A000 + (step & 0xFF), step, step * 4]
            + [0x2000F000 + 4 * index for index in range(60)]
        )
    )
    return "0x{:08X}@0x08001243@0x38002688@0x00000000@0x00000000@{}".format(pc, stack)


def _trace(writes, base_offset, value_seed, time_seed):
    return merge_operation_traces(
        [
            {
                "write_index": index + 1,
                "offset": base_offset + 4 * index,
                "width": 4,
                "value": (value_seed * 2654435761 + index * 40503) & 0xFFFFFFFF,
                "pc": 0x080107EA + 4 * (index % 3),
                "virtual_us_since_reset": float(time_seed + 50 * index),
                "call_context": _call_context(0x080107EA + 4 * (index % 3), index),
            }
            for index in range(writes)
        ],
        [],
    )


def _search(normalize=None):
    baseline = PersistentState.from_bytes(b"\xff" * FLASH)
    calibration = _trace(FIRST_CUTS, 0x100, 1, 1000)

    def boot(state, chain, generation):
        first = int(chain[0]["operation_index"])
        result = {
            "boot_outcome": "success" if first % 3 else "no_boot",
            "boot_slot": "exec",
        }
        if generation >= 2:
            return result, ()
        return result, _trace(TRACE_WRITES, 0x4000 + 0x10 * first, first + 7, 5000 + first)

    class Explorer(RecoveryStateExplorer):
        pass

    if normalize is not None:
        Explorer._normalize_trace = staticmethod(normalize)
    return Explorer(
        baseline,
        calibration,
        first_cuts=tuple(range(FIRST_CUTS)),
        max_cuts=2,
        max_new_states=20,
        max_wall_time_s=60,
        clock=lambda: 0.0,
        boot_state=boot,
        order="best_first",
        page_size=0x1000,
        slot_ranges=[{"start": 0x0000, "end": FLASH}],
        address_ranges=[{"start": 0x4000, "end": 0x4FFF}],
        starvation_guard_interval=0,
    )


def _run_measured(normalize=None):
    gc.collect()
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        explorer = _search(normalize)
        results, summary = explorer.run()
        # The process-wide cache of decoded string blocks has a fixed size
        # and does not belong to any one trace.
        compact = sys.modules.get("compact_trace")
        if compact is not None:
            compact._blob_cache.clear()
            compact._blob_cache_order.clear()
        gc.collect()
        retained = tracemalloc.get_traced_memory()[0] - before
    finally:
        tracemalloc.stop()
    operations = len(explorer.calibration_operations) + sum(
        len(trace) for trace in explorer._traces
    )
    return explorer, results, summary, retained, operations


def test_best_first_search_retains_traces_compactly_with_identical_results():
    dict_explorer, dict_results, dict_summary, dict_bytes, dict_ops = _run_measured(
        normalize_trace
    )
    explorer, results, summary, retained, operations = _run_measured()

    assert summary["stopped_reason"] == dict_summary["stopped_reason"] == "max_new_states"
    assert summary["states_booted"] == 20
    assert summary["single_cut_states_booted"] >= 16
    assert operations == dict_ops >= 16 * TRACE_WRITES
    assert json.dumps(results, sort_keys=True) == json.dumps(dict_results, sort_keys=True)
    assert json.dumps(summary, sort_keys=True) == json.dumps(dict_summary, sort_keys=True)
    assert json.dumps(explorer.checkpoint({}), sort_keys=True) == json.dumps(
        dict_explorer.checkpoint({}), sort_keys=True
    )

    # One dictionary per operation, with its own stack context string, costs
    # over a kilobyte. Column storage stays far below that.
    assert dict_bytes / dict_ops > 1000
    assert retained / operations < 150, (retained, operations)
    assert retained * 8 < dict_bytes
    assert len(explorer._bf_walkers) <= 8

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


def _corpus_key(offset, index):
    return {
        "kind": "write",
        "function": "copy_record",
        "call_chain": ["update", "copy_slot", "copy_record"],
        "target": {"range": "nvm", "offset": offset},
        "occurrence": index + 1,
        "index_hint": index,
    }


def _trace(
    writes,
    base_offset,
    value_seed,
    time_seed,
    word_size=4,
    corpus_keys=False,
):
    value_mask = (1 << (8 * word_size)) - 1
    wide_bit = 1 << (8 * word_size - 1) if word_size > 8 else 0

    def operation(index):
        offset = base_offset + word_size * index
        value = (
            value_seed * 2654435761 + index * 40503
        ) & value_mask
        value |= wide_bit
        result = {
            "write_index": index + 1,
            "offset": offset,
            "width": word_size,
            "value": value,
            "pc": 0x080107EA + 4 * (index % 3),
            "virtual_us_since_reset": float(time_seed + 50 * index),
            "call_context": _call_context(
                0x080107EA + 4 * (index % 3), index
            ),
        }
        if word_size > 8:
            result["pre_program_value"] = value_mask
            result["completed_value"] = value
        if corpus_keys:
            result["corpus_key"] = _corpus_key(offset, index)
        return result

    return merge_operation_traces(
        [operation(index) for index in range(writes)],
        [],
    )


def _search(
    normalize=None,
    word_size=4,
    corpus_keys=False,
    trace_writes=TRACE_WRITES,
    first_cuts=FIRST_CUTS,
    max_new_states=20,
):
    baseline = PersistentState.from_bytes(b"\xff" * FLASH)
    calibration = _trace(
        first_cuts, 0x100, 1, 1000, word_size, corpus_keys
    )

    def boot(state, chain, generation):
        first = int(chain[0]["operation_index"])
        result = {
            "boot_outcome": "success" if first % 3 else "no_boot",
            "boot_slot": "exec",
        }
        if generation >= 2:
            return result, ()
        return result, _trace(
            trace_writes,
            0x4000 + word_size * first,
            first + 7,
            5000 + first,
            word_size,
            corpus_keys,
        )

    class Explorer(RecoveryStateExplorer):
        pass

    if normalize is not None:
        Explorer._normalize_trace = staticmethod(normalize)
    return Explorer(
        baseline,
        calibration,
        first_cuts=tuple(range(first_cuts)),
        max_cuts=2,
        max_new_states=max_new_states,
        max_wall_time_s=60,
        clock=lambda: 0.0,
        boot_state=boot,
        order="best_first",
        page_size=0x1000,
        slot_ranges=[{"start": 0x0000, "end": FLASH}],
        address_ranges=[{
            "start": 0x4000,
            "end": FLASH if word_size > 4 else 0x4FFF,
        }],
        backend_kind="mram" if word_size > 4 else "flash",
        program_unit=word_size,
        starvation_guard_interval=0,
    )


def _run_measured(normalize=None, **search_options):
    gc.collect()
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        explorer = _search(normalize, **search_options)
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


def test_16_byte_mram_search_compacts_wide_values_and_corpus_keys():
    options = {
        "word_size": 16,
        "corpus_keys": True,
        "trace_writes": 600,
        "first_cuts": 12,
        "max_new_states": 12,
    }
    dict_explorer, dict_results, dict_summary, dict_bytes, dict_ops = (
        _run_measured(normalize_trace, **options)
    )
    explorer, results, summary, retained, operations = _run_measured(**options)

    assert summary["stopped_reason"] == dict_summary["stopped_reason"] == (
        "max_new_states"
    )
    assert operations == dict_ops >= 8 * options["trace_writes"]
    assert json.dumps(results, sort_keys=True) == json.dumps(
        dict_results, sort_keys=True
    )
    assert json.dumps(summary, sort_keys=True) == json.dumps(
        dict_summary, sort_keys=True
    )
    assert json.dumps(explorer.checkpoint({}), sort_keys=True) == json.dumps(
        dict_explorer.checkpoint({}), sort_keys=True
    )
    assert explorer.calibration_operations[0]["width"] == 16
    assert explorer.calibration_operations[0]["value"] > (1 << 64)
    assert explorer.calibration_operations[0]["corpus_key"]["call_chain"] == [
        "update", "copy_slot", "copy_record"
    ]
    assert retained / operations < 300, (retained, operations)
    assert retained * 4 < dict_bytes

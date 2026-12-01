# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import ast
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from recovery_state import normalize_trace


def _operations():
    marker = object()
    return [
        {"kind": "write", "region": "nvm", "offset": 4, "sequence": 0, "value": 7,
         "completed_value": 0xFFFFFFFF, "pc": "0x08000100",
         "virtual_us_since_reset": 1.5, "call_context": "x" * 600,
         "optional_text": "z" * 600},
        {"kind": "erase", "region": "nvm", "offset": 4096, "sequence": 1,
         "erase_size": 4096, "virtual_us_since_reset": 2.0},
        # Values that have no typed column are held as they are.
        {"kind": "write", "region": "nvm", "offset": 8, "sequence": 2,
         "value": 1 << 70, "completed_value": -3, "pc": None,
         "virtual_us_since_reset": 3, "call_context": "é\ud800" * 20},
        {"kind": "write", "region": "nvm", "offset": 12, "sequence": 3,
         "value": True, "completed_value": (1 << 64) - 1, "pc": "0x08000104",
         "write_site": ["copy", None], "corpus_key": {"site": 1},
         "target": marker, "virtual_us_since_reset": 4.25,
         "call_context": "y" * 33},
        # Key order differs from the first operation.
        {"sequence": 4, "offset": 16, "kind": "write", "region": "nvm",
         "value": 0x1_0000_0001, "completed_value": 9, "call_context": "short"},
    ]


def _same(left, right):
    assert len(left) == len(right)
    for mine, theirs in zip(left, right):
        assert list(mine.items()) == list(theirs.items())
        for key in theirs:
            assert type(mine[key]) is type(theirs[key])
            if key == "corpus_key":
                assert mine[key] == theirs[key]
            elif not isinstance(theirs[key], (int, float, str)):
                assert mine[key] is theirs[key]


def test_operations_read_back_equal_in_key_order_and_type():
    from compact_trace import CompactTrace

    operations = _operations()
    trace = CompactTrace(operations)
    _same(list(trace), operations)
    _same([trace[i] for i in range(len(operations))], operations)
    _same(trace[1:4], operations[1:4])
    assert list(trace.iter_fields({"offset", "optional_text"}, 1, 3)) == [
        {"offset": 4096}, {"offset": 8},
    ]
    _same([trace[-1]], operations[-1:])
    assert len(trace) == 5 and trace and not CompactTrace(())
    assert trace == operations and trace == tuple(operations)
    assert trace != operations[:-1]
    with pytest.raises(IndexError):
        trace[5]
    with pytest.raises(TypeError):
        hash(trace)


def test_reads_return_new_dictionaries():
    from compact_trace import CompactTrace

    trace = CompactTrace(_operations())
    first = trace[0]
    first["offset"] = 99
    assert trace[0]["offset"] == 4


def test_long_strings_survive_block_compression_across_blocks():
    from compact_trace import CompactTrace

    operations = [
        {"kind": "write", "offset": index, "call_context": "ctx-{:05d}-".format(index) * 8}
        for index in range(1000)
    ]
    trace = CompactTrace(operations)
    assert list(trace) == operations
    # Random access decodes and caches individual blocks.
    for index in (999, 0, 512, 256, 1, 998, 300):
        assert trace[index] == operations[index]


def test_normalized_trace_matches_normalize_trace():
    from compact_trace import compact_trace, normalize_compact_trace

    raw = [
        {"kind": "write", "write_index": 1, "offset": 0, "width": 4, "value": "0x10",
         "pc": 0x08000101, "call_context": "a" * 100, "virtual_us_since_reset": 12.0},
        {"kind": "erase", "erase_index": 1, "offset": 4096, "erase_size": 4096,
         "writes_at_this_point": 1},
        {"kind": "write", "write_index": 2, "offset": 4, "width": 8, "value": (1 << 64) - 1,
         "write_site": ["f", "g"], "corpus_key": {"a": 1}},
    ]
    expected = normalize_trace(raw)
    trace = normalize_compact_trace(raw)
    _same_values = list(trace)
    assert _same_values == list(expected)
    assert [list(op) for op in trace] == [list(op) for op in expected]
    assert json.dumps(list(trace)) == json.dumps(list(expected))
    assert compact_trace(trace) is trace


def test_spilled_traces_reload_from_files_and_stay_equal(tmp_path):
    import compact_trace
    from compact_trace import CompactTrace

    long_strings = [
        {"kind": "write", "region": "nvm", "offset": 4 * index, "sequence": index,
         "value": (index * 2654435761) & 0xFFFFFFFF, "virtual_us_since_reset": index / 4.0,
         "call_context": "0x0800{:04X}@stack-{:06d}-".format(index % 7, index) * 6}
        for index in range(300)
    ]
    compact_trace.configure_spill(str(tmp_path), resident=1, min_operations=100)
    try:
        # Preserve values held by reference while the typed columns spill.
        marker = object()
        long_strings[10]["marker"] = marker
        traces = [CompactTrace(long_strings[shift:]) for shift in (0, 10, 20)]
        small = CompactTrace(long_strings[:50])
        assert len(list(tmp_path.iterdir())) == 3
        assert all(trace._decoders is None for trace in traces)
        assert small._decoders is not None
        # Interleaved reads reload and evict traces; every read stays exact.
        for index in (0, 5, 250, 99):
            for shift, trace in zip((0, 10, 20), traces):
                assert trace[index] == long_strings[shift + index]
        assert sum(trace._decoders is not None for trace in traces) == 1
        for shift, trace in zip((0, 10, 20), traces):
            assert list(trace) == long_strings[shift:]
            assert len(trace) == 300 - shift
        assert traces[1][0]["marker"] is marker
    finally:
        compact_trace.discard_spill()
    assert not tmp_path.exists()
    assert CompactTrace(long_strings)._decoders is not None


def test_wide_word_values_and_corpus_keys_use_spillable_columns(tmp_path):
    import compact_trace
    from compact_trace import CompactTrace

    operations = [
        {
            "kind": "write",
            "offset": 16 * index,
            "width": 16,
            "value": (1 << 120) | index,
            "pre_program_value": (1 << 127) | index,
            "completed_value": (1 << 112) | index,
            "corpus_key": {
                "kind": "write",
                "function": "copy_record",
                "call_chain": ["dispatch", "worker-{}".format(index % 5)],
                "target": {"offset": 16 * index},
                "occurrence": index + 1,
                "index_hint": index,
            },
        }
        for index in range(200)
    ]
    compact_trace.configure_spill(str(tmp_path), resident=1, min_operations=1)
    try:
        trace = CompactTrace(operations)
        assert trace._columns is None
        assert trace._extras == {}
        assert list(trace) == operations
        assert trace._columns["value"].higher
        assert type(trace._columns["corpus_key"]).__name__ == "_JsonColumn"
    finally:
        compact_trace.discard_spill()


def test_checkpoint_stream_preserves_the_version_one_document():
    from compact_trace import CompactTrace
    from recovery_checkpoint import json_digest, trace_json_digest, write_checkpoint_json

    operations = _operations()[:3] * 103
    ordinary = {"version": 1, "recovery_traces": [operations, [], operations[:2]],
                "calibration_operations": operations, "results": [{"id": "example"}]}
    compact = dict(ordinary, recovery_traces=[CompactTrace(operations), CompactTrace(), operations[:2]],
                   calibration_operations=CompactTrace(operations))
    output = io.StringIO()
    write_checkpoint_json(output, compact)
    assert output.getvalue() == json.dumps(ordinary, separators=(",", ":"))
    assert trace_json_digest(compact["calibration_operations"]) == json_digest(operations)


def test_native_capture_preserves_write_and_erase_records_and_rejects_truncation():
    from compact_trace import normalize_compact_trace
    from recovery_state import iter_merged_operation_traces

    path = ROOT / "scripts" / "run_runtime_fault_sweep.py"
    functions = {"_state_search_native_writes", "_state_search_compact_native_trace",
                 "_state_search_erases_from_map", "_state_search_timestamp_operation"}
    nodes = [node for node in ast.parse(path.read_text()).body
             if getattr(node, "name", "") in functions]
    namespace = dict(
        flash_geometry=lambda: (0x1000, 4096),
        iter_merged_operation_traces=iter_merged_operation_traces,
        normalize_compact_trace=normalize_compact_trace,
        _state_search_read_erase_map=lambda _: {1: {
            "flash_offset": 0, "erase_size": 256, "writes_at_this_point": 1,
            "pc": "0x1200", "call_context": "erase",
        }},
    )
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)
    store = SimpleNamespace(
        WriteTraceCount=2,
        DrainWriteTraceContexts=lambda: iter([
            SimpleNamespace(Item1=1, Item2=4, Item3=3, Item4=4, Item5=0, Item6=None),
            SimpleNamespace(Item1=2, Item2=8, Item3=(1 << 64) - 1, Item4=8,
                            Item5=0x1234, Item6="  context  "),
        ]),
    )
    clock = SimpleNamespace(Microseconds=lambda erase, index: 1.5 if erase else index)
    capture = namespace["_state_search_compact_native_trace"]
    actual = capture(store, clock)
    expected = normalize_trace([
        {"kind": "write", "write_index": 1, "offset": 4, "width": 4, "value": 3,
         "virtual_us_since_reset": 1.0},
        {"kind": "erase", "erase_index": 1, "offset": 0, "erase_size": 256,
         "writes_at_this_point": 1, "pc": "0x1200", "call_context": "erase",
         "virtual_us_since_reset": 1.5},
        {"kind": "write", "write_index": 2, "offset": 8, "width": 8,
         "value": (1 << 64) - 1, "pc": "0x1234", "call_context": "context",
         "virtual_us_since_reset": 2.0},
    ])
    _same(actual, expected)
    assert normalize_compact_trace(actual) is actual
    store.WriteTraceCount = 3
    with pytest.raises(RuntimeError, match="count disagrees"):
        capture(store, clock)


def test_native_mram_capture_streams_16_byte_program_records() -> None:
    from compact_trace import CompactTrace, normalize_compact_trace
    from recovery_state import iter_merged_operation_traces

    path = ROOT / "scripts" / "run_runtime_fault_sweep.py"
    functions = {
        "_decode_exact_program_bytes",
        "_program_bytes_hex",
        "_iter_native_mram_program_trace",
        "_little_endian_trace_value",
        "_state_search_erases_from_map",
        "_state_search_capture_trace",
    }
    nodes = [
        node for node in ast.parse(path.read_text()).body
        if getattr(node, "name", "") in functions
    ]
    records = [
        SimpleNamespace(
            Index=index + 1,
            Offset=16 * index,
            Width=16,
            Intended=bytes(range(index, index + 16)),
            PreProgram=bytes([0xFF] * 16),
            PostProgram=bytes(range(index, index + 16)),
            Faulted=False,
            PC=0x08001000 + 4 * index,
            CallContext="ctx-{}".format(index),
        )
        for index in range(3)
    ]

    class Store:
        Size = 0x1000
        ProgramUnitSize = 16
        ProgramTraceCount = len(records)

        def DrainProgramTraceContexts(self):
            return iter(records)

        def ProgramTraceToString(self):
            raise AssertionError("native capture must not build the CSV string")

    store = Store()
    namespace = {
        "backend": {"kind": "mram", "bus_base": 0x10000000},
        "_state_search_trace_target": lambda: store,
        "_state_search_read_erase_map": lambda _target: {},
        "iter_merged_operation_traces": iter_merged_operation_traces,
        "normalize_compact_trace": normalize_compact_trace,
        "to_py_bytes": bytes,
        "fmt_u32": lambda value: "0x{:08X}".format(value),
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)

    trace = namespace["_state_search_capture_trace"]()

    assert isinstance(trace, CompactTrace)
    assert len(trace) == 3
    assert trace._extras == {}
    assert trace[2]["width"] == 16
    assert trace[2]["value"] > (1 << 64)
    assert trace[2]["call_context"] == "ctx-2"

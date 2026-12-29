from pathlib import Path
import sys

import pytest


ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from writeback_reconstruction import (
    AmbiguousWriteEvent,
    normalise_write_event,
    parse_write_trace_record,
    reconstruct_committed_snapshot,
    validate_erase_trace_data,
    validate_write_trace_width,
    is_unsupported_writeback_fault_type,
    is_known_writeback_fault_type,
)



@pytest.mark.parametrize("width", [1, 2, 4, 8])
def test_persistent_stores_replay_without_program_credit(tmp_path, width):
    import io
    from writeback_reconstruction import PersistentStore, export_write_trace
    stream = io.StringIO()
    export_write_trace(stream, [PersistentStore(0, 4, 0x13 if width < 4 else 0x10000013, width),
                               (1, 4, 0x10000015, 4, 0x20000012)])
    path = tmp_path / "trace.csv"
    path.write_text(stream.getvalue())
    from writeback_reconstruction import decode_write_trace_rows, write_trace_event
    rows = list(decode_write_trace_rows(io.StringIO(stream.getvalue()), require_contiguous=True))
    events = [write_trace_event(row) for row in rows]
    assert rows[0]['kind'] == 'store' and rows[1]['write_index'] == 1
    initial = bytearray(16)
    initial[4:8] = (0x10000015).to_bytes(4, 'little')
    image, pending = reconstruct_committed_snapshot(initial, events, [], 0,
        0x10000000, 16, 0, torn_word_mode='untouched')
    assert image[4:8] == (0x10000013).to_bytes(4, 'little')
    assert pending == 0
    image, pending = reconstruct_committed_snapshot(initial, events, [], 1,
        0x10000000, 16, 0)
    assert image[4:8] == initial[4:8] and pending == 0



def test_stores_between_programs_and_erases_keep_device_order():
    from writeback_reconstruction import PersistentStore
    events = [(1, 8, 1, 4), PersistentStore(1, 4, 0x13, 4, 0),
              PersistentStore(1, 4, 0x17, 4, 1), (2, 4, 0x15, 4)]
    image, discarded = reconstruct_committed_snapshot(bytes(16), events, [(0, 1, 8)],
        1, 0x10000000, 16, 0, torn_word_mode='untouched')
    assert image[4] == 0x17 and image[8] == 1 and discarded == 0


def test_committed_write_then_erase_then_pending_write_is_erased():
    baseline = bytes([0xFF] * 32)
    trace = [
        (1, 0, 0x11223344, 4),
        (2, 8, 0xAABBCCDD, 4),  # commits event 1 with capacity=1
        (3, 0, 0x55667788, 4),  # pending when the fault occurs
    ]
    erases = [(0, 2, 4)]

    committed, discarded = reconstruct_committed_snapshot(
        baseline, trace, erases, 3, 0x08000000, 16, 1
    )

    assert discarded == 1
    assert committed[0:4] == b"\xff\xff\xff\xff"
    assert committed[8:12] == b"\xdd\xcc\xbb\xaa"


@pytest.mark.parametrize("erase_flushes", [False, True])
def test_runtime_python_replay_matches_committed_snapshots(monkeypatch, erase_flushes):
    import ast
    import functools
    import sys
    from types import SimpleNamespace
    from writeback_reconstruction import CommittedStateReplay, iter_committed_prefix
    from recovery_state import completed_writes_before_cut

    runtime = ROOT / "scripts/run_runtime_fault_sweep.py"
    names = {"writeback_apply_to_trace_snapshot", "_native_writeback_replay",
             "_native_writeback_replay_capability"}
    functions = [node for node in ast.parse(runtime.read_text()).body
                 if isinstance(node, ast.FunctionDef) and node.name in names]
    monkeypatch.setitem(sys.modules, "System", SimpleNamespace(
        Byte=int, Array=SimpleNamespace(CreateInstance=lambda _type, size: bytearray(size))))
    baseline = b"\xff" * 64
    image = bytearray(baseline)
    namespace = dict(CommittedStateReplay=CommittedStateReplay,
        iter_committed_prefix=iter_committed_prefix,
        completed_writes_before_cut=completed_writes_before_cut,
        _validated_writeback_trace=validate_write_trace_width,
        _validated_erase_trace=functools.partial(validate_erase_trace_data, flash_size=64),
        writeback_capacity=lambda: 2, _writeback_barriers={0x08000014},
        writeback_erase_flushes=erase_flushes,
        backend={"kind": "fast"}, trace_file_bin_path=None,
        _native_writeback_replay_eligibility=None,
        _runtime_erase_fill_byte=lambda: 0xFF, log=lambda _message: None,
        writeback_record_barrier_event=lambda *_args: None)
    def store(offset, data):
        image[offset:offset + len(data)] = data
    namespace["_replay_storage_write_bytes"] = store
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(runtime), "exec"), namespace)
    trace = [parse_write_trace_record(line) for line in (
        "1,0,1,4", "2,8,2,4", "3,16,3,4", "4,0,4,4", "5,20,5,4", "6,24,6,4")]
    erases = validate_erase_trace_data([(0, 3, 8)], flash_size=64)
    for point in range(len(trace) + 1):
        image[:] = baseline
        _, injected, address, discarded = namespace["writeback_apply_to_trace_snapshot"](
            None, trace, erases, point, 0x08000000, 16)
        expected, pending = reconstruct_committed_snapshot(baseline, trace, erases,
            point, 0x08000000, 16, 2, barriers=(0x08000014,),
            erase_flushes_domain=erase_flushes)
        assert image == expected
        assert discarded == pending
        assert injected == (point < len(trace))
        assert address == (0x08000000 + trace[point][1] if injected else 0)


def test_large_pending_window_preserves_only_committed_trailer_write():
    baseline = bytes([0xFF] * 64)
    trace = []
    for write_index in range(1, 100001):
        offset = 16
        value = write_index
        if write_index == 67232:
            offset, value = 0, 0x11111111
        elif write_index == 67233:
            offset, value = 4, 0x22222222
        elif write_index == 100000:
            offset, value = 8, 0x33333333
        trace.append((write_index, offset, value, 4))

    committed, discarded = reconstruct_committed_snapshot(
        baseline, trace, [], 100000, 0x08000000, 0x20000, 32768
    )

    assert discarded == 32768
    assert committed[0:4] == b"\x11\x11\x11\x11"
    assert committed[4:12] == b"\xff" * 8


def test_byte_and_halfword_pending_events_do_not_touch_neighbours():
    baseline = bytes([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80])
    trace = [
        (1, 1, 0xAB, 1),
        (2, 4, 0xCDEF, 2),
    ]

    committed, discarded = reconstruct_committed_snapshot(
        baseline, trace, [], 2, 0x08000000, 16, 1
    )

    assert discarded == 1
    assert committed == bytes([0x10, 0xAB, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80])


def test_eight_byte_program_event_is_supported_for_nvm_backends():
    event = normalise_write_event((1, 0, 0x8877665544332211, 8))
    assert event == (1, 0, 0x8877665544332211, 8)


def test_eight_byte_reconstruction_preserves_only_committed_event():
    baseline = bytes([0xFF] * 24)
    trace = [
        (1, 0, 0x8877665544332211, 8),
        (2, 8, 0x0102030405060708, 8),
    ]
    committed, discarded = reconstruct_committed_snapshot(
        baseline, trace, [], 2, 0x10000000, 4096, 1
    )
    assert discarded == 1
    assert committed[:8] == b"\x11\x22\x33\x44\x55\x66\x77\x88"
    assert committed[8:] == b"\xFF" * 16


def test_trailing_erase_at_fault_boundary_is_applied():
    baseline = bytes([0x00] * 16)
    trace = [(1, 0, 0x11223344, 4)]
    committed, discarded = reconstruct_committed_snapshot(
        baseline, trace, [(0, 0, 4)], 1, 0x10000000, 4096, 8
    )
    assert discarded == 1
    assert committed == b"\xFF" * 4 + b"\x00" * 12


def test_legacy_trace_requires_explicit_backend_width():
    assert validate_write_trace_width([(1, 0, 1)], legacy_width=4) == [(1, 0, 1, 4)]
    with pytest.raises(AmbiguousWriteEvent):
        validate_write_trace_width([(1, 0, 1)])


def test_write_trace_parser_accepts_colon_comma_and_width_records():
    assert parse_write_trace_record('1:16:287454020') == (1, 16, 287454020)
    assert parse_write_trace_record('1,16,287454020') == (1, 16, 287454020)
    assert parse_write_trace_record('1,16,13124,2') == (1, 16, 13124, 2)
    assert parse_write_trace_record('1:16:287454020:4') == (1, 16, 287454020, 4)
    assert parse_write_trace_record('1:16:4294967041:4') == (1, 16, 0xFFFFFF01, 4)


def test_model_trace_formats_and_robot_reconstruction(capsys):
    from types import SimpleNamespace
    # Literal program records from the five WriteTraceToString implementations.
    samples = (
        ('FaultTracker.cs', '1:4:268435713:4', '1:4:268435713:4:0x2000000E'),
        ('MappedMRAMTracker.cs', '1:4:268435713:4', '1:4:268435713:4:0x2000000E'),
        ('NVMemoryController.cs', '1:4:268435713:4', '1:4:268435713:4:0x2000000E'),
        ('CustomMemoryFaultTracker.cs', '1:4:268435713:4', '1:4:268435713:4:0x2000000E'),
        ('CFIFlash.cs', '1,4,268435713,4', None),
    )
    for filename, plain, with_pc in samples:
        source = (ROOT / 'peripherals' / filename).read_text()
        if filename == 'CFIFlash.cs':
            assert '"{0},{1},{2},4"' in source
        else:
            body = source.split('public string WriteTraceToString()', 1)[1].split('\n        }\n', 1)[0]
            assert '.Append(":0x")' in body and '.ToString("X8")' in body
            assert body.count(".Append(':')") == 3
        assert parse_write_trace_record(plain) == (1, 4, 268435713, 4)
        if with_pc:
            assert parse_write_trace_record(with_pc) == (1, 4, 268435713, 4, 0x2000000E)
    for legacy in ('1:4:268435713', '1,4,268435713'):
        assert parse_write_trace_record(legacy) == (1, 4, 268435713)
    # Literal wide-unit output from NVMemory, CustomMemory and mapped MRAM.
    wide_records = (
        ('1:0:1157425246505017344:16:0x2000040A', (1, 0, 1157425246505017344, 16, 0x2000040A)),
        ('1:0:7884799568630120448:32:0x100040FC', (1, 0, 7884799568630120448, 32, 0x100040FC)),
        ('1:256:6075997274826165297:16:0x10000044', (1, 256, 6075997274826165297, 16, 0x10000044)),
    )
    for record, expected in wide_records:
        assert parse_write_trace_record(record) == expected
    # Context is emitted separately, never as another program field.
    import ast
    runtime = ROOT / 'scripts/run_runtime_fault_sweep.py'
    tree = ast.parse(runtime.read_text())
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_iter_call_context_records')
    ns = {}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(runtime), 'exec'), ns)
    context = '1:0x2000000E@0x10000001@0x20001000@0x00000000@0x00000000@00112233'
    assert dict(ns['_iter_call_context_records']([context])) == {1: context.split(':', 1)[1]}
    for filename in ('FaultTracker.cs', 'CFIFlash.cs'):
        assert '"store:{0}:{1}:{2}:{3}:{4}:{5}' in (ROOT / 'peripherals' / filename).read_text()
    # Run the Robot case's own Python command against literal model output.
    trace = 'store:0:0:4:268435969:4:536870920\n1:4:268435713:4:0x2000000E\n'
    flash = bytearray(16)
    flash[4:8] = (268435713).to_bytes(4, 'little')
    controller = SimpleNamespace(WriteTraceToString=lambda: trace, FlashSize=16,
                                 FlashBaseAddress=0x10000000, PageSize=16)
    memory = SimpleNamespace(ReadBytes=lambda offset, count: flash[offset:offset+count])
    robot = (ROOT / 'tests/write_trace_widths.robot').read_text()
    line = next(line for line in robot.splitlines() if 'es=[w.parse_write_trace_record' in line)
    command = line.split('python "', 1)[1].rsplit('"', 1)[0].replace('${CURDIR}', str(ROOT / 'tests'))
    exec(command, {'monitor': SimpleNamespace(Machine={'sysbus.faultFlash': controller, 'sysbus.flash': memory})})
    assert capsys.readouterr().out.strip() == '268435969'


def test_write_trace_parser_rejects_records_no_model_emits():
    for record in ('1:16', '1:16:2:4:', '1:16:2::0x20000012',
                   '1:16:2:4:0x20000012:context', '1,16,2,4,0x20000012',
                   '1:16:2:4:context', '0:16:2:4', 'store:0:0:4:2:4:-1'):
        with pytest.raises(AmbiguousWriteEvent, match='invalid write trace record'):
            parse_write_trace_record(record)


def test_write_trace_parser_rejects_extra_fields():
    with pytest.raises(AmbiguousWriteEvent, match="invalid write trace record"):
        parse_write_trace_record('1:16:287454020:4:unexpected')
    with pytest.raises(AmbiguousWriteEvent, match="more than four fields"):
        normalise_write_event((1, 16, 287454020, 4, 99))


def test_erase_trace_validation_rejects_negative_and_out_of_bounds_records():
    with pytest.raises(ValueError):
        validate_erase_trace_data([(-1, 0, 4)], flash_size=16, page_size=4)
    with pytest.raises(ValueError):
        validate_erase_trace_data([(14, 0, 4)], flash_size=16, page_size=4)
    with pytest.raises(ValueError, match="more than four fields"):
        validate_erase_trace_data([(0, 0, 4, 1, 99)], flash_size=16, page_size=4)


def test_erase_trace_validation_can_reject_non_monotonic_native_records():
    entries = [(0, 2, 4), (4, 1, 4)]
    assert validate_erase_trace_data(entries, flash_size=16, page_size=4)
    with pytest.raises(ValueError):
        validate_erase_trace_data(
            entries, flash_size=16, page_size=4, require_monotonic=True
        )


def test_unsupported_writeback_lifecycle_prefixes_are_explicitly_rejected():
    for fault_type in (
        "m:w",
        "m:b",
        "h:3:b",
        "cc:2:w",
        "p2:4:5:w:e",
        "p2:4:5:b:b",
        "mf:1:2",
        "c:4:7",
    ):
        assert is_unsupported_writeback_fault_type(fault_type)
    assert not is_unsupported_writeback_fault_type("w")
    assert not is_unsupported_writeback_fault_type("nv:0")


def test_unknown_or_malformed_writeback_fault_types_fail_closed():
    for fault_type in ("", "bogus", "h", "p2", "unknown:1"):
        assert not is_known_writeback_fault_type(fault_type)
        assert is_unsupported_writeback_fault_type(fault_type)
    for fault_type in ("w", "w:ss:4", "b:17", "nv:0", "h:3:w"):
        assert is_known_writeback_fault_type(fault_type)


def test_writeback_erase_and_atomicity_faults_are_explicitly_unsupported():
    for fault_type in ("e", "a", "interrupted_erase", "multi_sector_atomicity"):
        assert is_unsupported_writeback_fault_type(fault_type)


@pytest.mark.parametrize(
    "trace",
    [
        [(-1, 0, 1, 4)],
        [(1, -1, 1, 4)],
        [(2, 0, 1, 4), (2, 4, 2, 4)],
        [(2, 0, 1, 4), (1, 4, 2, 4)],
    ],
)
def test_write_trace_validation_rejects_negative_duplicate_and_out_of_order(trace):
    with pytest.raises((ValueError, AmbiguousWriteEvent)):
        validate_write_trace_width(trace, flash_size=16)


def test_write_trace_validation_rejects_width_span_beyond_each_image():
    with pytest.raises(ValueError, match="baseline"):
        validate_write_trace_width(
            [(1, 3, 0x12345678, 4)], flash_size=16, baseline_size=6
        )
    with pytest.raises(ValueError, match="snapshot"):
        validate_write_trace_width(
            [(1, 3, 0x12345678, 4)], flash_size=16, snapshot_size=6
        )


def test_reconstruction_rejects_bad_trace_before_replay_mutation():
    with pytest.raises(ValueError, match="baseline"):
        reconstruct_committed_snapshot(
            bytes([0xFF] * 8), [(1, 7, 0x1234, 2)], [], 1,
            0x08000000, 4, 1,
        )


def test_reconstruction_rejects_out_of_order_erases_before_replay():
    with pytest.raises(ValueError, match="not monotonic"):
        reconstruct_committed_snapshot(
            bytes([0xFF] * 16),
            [(1, 0, 0x12345678, 4)],
            [(0, 2, 4), (4, 1, 4)],
            1,
            0x08000000,
            4,
            1,
        )

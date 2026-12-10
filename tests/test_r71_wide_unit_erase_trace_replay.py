# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for wide-unit (> 8 B) trace replay across erase and program cuts."""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any, Dict, List

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RUNTIME = SCRIPTS / "run_runtime_fault_sweep.py"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from recovery_state import (  # noqa: E402
    PersistentState,
    apply_completed_operation,
    apply_interrupted_operation,
    completed_writes_before_cut,
    merge_operation_traces,
)


def _renode_test_bin() -> str | None:
    env_bin = os.environ.get("RENODE_TEST")
    if env_bin and Path(env_bin).exists():
        return env_bin
    return shutil.which("renode-test")


def _renode_e2e_available() -> bool:
    return bool(_renode_test_bin() and shutil.which("arm-none-eabi-gcc"))


def _load_runtime_symbols(names: set[str], extra_globals: Dict[str, Any]) -> Dict[str, Any]:
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    selected = [
        node
        for node in tree.body
        if (
            (isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names)
            or (
                isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id in names for t in node.targets)
            )
        )
    ]
    ns = dict(extra_globals)
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"),
        ns,
        ns,
    )
    return ns


def _make_wide_value(width: int, seed_byte: int) -> int:
    val = 0
    for idx in range(width):
        val |= ((seed_byte + idx * 13) & 0xFF) << (8 * idx)
    return val


def _replay_builder_namespace(
    *,
    storage: bytearray,
    write_trace: List[tuple],
    erase_trace: List[tuple],
    program_unit: int,
    backend_kind: str = "mram",
    base_addr: int = 0x10000000,
    torn_mode: str = "half",
    explicit_flash_torn: bool = False,
    inherited_marks: tuple = (),
) -> Dict[str, Any]:
    class FakeBackendData:
        ProgramUnitSize = program_unit
        CorruptionSeed = 0

    env = {
        "backend": {
            "kind": backend_kind,
            "data": FakeBackendData(),
            "bus_base": base_addr,
        },
        "trace_data_loaded": list(write_trace),
        "erase_trace_loaded": list(erase_trace),
        "torn_word": torn_mode if explicit_flash_torn else "fixed",
        "torn_word_seed": 11,
        "torn_word_explicit": explicit_flash_torn,
        "mram_torn_word": torn_mode,
        "mram_torn_word_seed": 11,
        "PersistentState": PersistentState,
        "apply_interrupted_operation": apply_interrupted_operation,
        "completed_writes_before_cut": completed_writes_before_cut,
        "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
        "to_py_bytes": lambda b: bytearray(b),
        "to_clr_bytes": lambda b: bytes(b),
        "_program_bytes_hex": lambda b: bytes(b).hex(),
        "_validated_writeback_trace": lambda evs: list(evs),
        "_replay_storage_read_bytes": lambda off, sz: bytes(storage[off : off + sz]),
        "_replay_storage_write_bytes": lambda off, data: storage.__setitem__(
            slice(off, off + len(data)), data
        ),
        "_get_calibration_op_pc": lambda _ft, _idx: None,
        "_get_calibration_op_call_context": lambda _ft, _idx: None,
        "_snapshot_mram_uncorrectable_offsets": lambda: list(inherited_marks),
        "_mram_uncorrectable_target": lambda: None,
        "_require_mram_uncorrectable_support": lambda: None,
        "_require_torn_word_support": lambda: None,
    }
    return _load_runtime_symbols(
        {
            "_trace_replay_read_value",
            "_trace_replay_write_value",
            "_trace_replay_erase_region",
            "_corrupt_mram_torn_bytes",
            "_trace_replay_mram_torn_value",
            "_trace_replay_keep_one_to_zero_transitions",
            "_trace_replay_next_lcg",
            "_flash_torn_partial_value",
            "_trace_replay_flash_torn_value",
            "_trace_replay_build_seed",
            "_trace_replay_apply_write_fault",
            "_build_trace_replay_write_fault_snapshot",
            "_deferred_mram_erase_replay_fault_evidence",
            "_recovery_model_backend_kind",
            "_recovery_model_program_unit",
            "_recovery_model_erase_torn_word",
            "EraseCutWriteTraceError",
            "_erase_cut_write_trace_shortfall",
            "_build_trace_replay_erase_snapshot",
            "_build_trace_replay_power_loss_snapshot",
        },
        env,
    )


# ---------------------------------------------------------------------------
# Proof Test 1: 16- and 32-byte program events interleaved with sector erases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("unit_width", [16, 32])
@pytest.mark.parametrize("torn_mode", ["half", "untouched", "programmed", "corrupted", "uncorrectable"])
def test_wide_unit_erase_and_program_replay_matches_reference(
    unit_width: int, torn_mode: str
) -> None:
    """Erase and program cuts with 16- and 32-byte writes match recovery_state byte-for-byte."""
    sector_size = 256
    flash_size = sector_size * 4
    base_addr = 0x10000000
    erase_fill = 0xFF
    initial = bytearray((0x20 + i) & 0xFF for i in range(flash_size))
    storage = bytearray(initial)

    # Interleave 4 sector erases with wide-unit program events (2 per sector).
    write_trace: List[tuple] = []
    erase_trace: List[tuple] = []
    w_idx = 0
    for sector in range(4):
        sector_off = sector * sector_size
        erase_trace.append((sector_off, w_idx, sector_size))
        for unit in range(2):
            w_idx += 1
            write_trace.append(
                (
                    w_idx,
                    sector_off + unit * unit_width,
                    _make_wide_value(unit_width, 0x41 + sector * 7 + unit * 3),
                    unit_width,
                )
            )

    ns = _replay_builder_namespace(
        storage=storage,
        write_trace=write_trace,
        erase_trace=erase_trace,
        program_unit=unit_width,
        backend_kind="mram",
        base_addr=base_addr,
        torn_mode=torn_mode,
    )

    write_ops = [
        {"write_index": i, "offset": o, "value": v, "width": w}
        for i, o, v, w in write_trace
    ]
    erase_ops = [
        {"erase_index": idx, "offset": o, "writes_at_this_point": wap, "erase_size": sz}
        for idx, (o, wap, sz) in enumerate(erase_trace, start=1)
    ]
    merged_ops = merge_operation_traces(write_ops, erase_ops)

    # Verify every erase cut (especially cuts 1..3 after wide programs!).
    for cut_idx in range(len(erase_trace)):
        storage[:] = initial
        (
            _clr,
            snap_bytes,
            injected,
            fault_addr,
            actual_erases,
            uncorr_offsets,
            _uncorr_addrs,
            mram_ev,
            writes_applied,
        ) = ns["_build_trace_replay_erase_snapshot"](
            cut_idx, "e", base_addr, flash_size, sector_size, erase_fill
        )
        assert injected is True
        assert actual_erases == cut_idx
        assert writes_applied == erase_trace[cut_idx][1]
        assert fault_addr == base_addr + erase_trace[cut_idx][0]
        assert bytes(storage) == bytes(snap_bytes)
        assert mram_ev is not None

        oracle = PersistentState.from_bytes(bytes(initial), name="nvm", base_address=base_addr)
        expected_state = None
        for op in merged_ops:
            if op["kind"] == "erase" and op["operation_index"] == cut_idx:
                expected_state = apply_interrupted_operation(
                    oracle,
                    op,
                    fault_type="e",
                    backend_kind="mram",
                    torn_word_mode=torn_mode,
                    erase_fill=erase_fill,
                    corruption_seed=11,
                    page_size=sector_size,
                    program_unit=unit_width,
                )
                break
            oracle = apply_completed_operation(oracle, op, erase_fill=erase_fill)
        assert expected_state is not None
        assert bytes(snap_bytes) == bytes(expected_state.region("nvm").materialize())
        expected_uncorr = sorted(int(off) for _r, off in expected_state.uncorrectable_words)
        assert uncorr_offsets == expected_uncorr

    # Also verify program cuts through the unified power-loss builder.
    for cut_idx in range(len(write_trace)):
        storage[:] = initial
        (
            _clr,
            snap_bytes,
            injected,
            fault_addr,
            actual_writes,
            _writes_applied,
            _pre_val,
            _snap_word,
            _torn,
            torn_width,
            uncorr_offsets,
            _uncorr_addrs,
        ) = ns["_build_trace_replay_power_loss_snapshot"](
            cut_idx, "w", base_addr, flash_size, sector_size, erase_fill
        )
        assert injected is True
        assert actual_writes == cut_idx
        assert torn_width == unit_width
        assert fault_addr == base_addr + write_trace[cut_idx][1]
        assert bytes(storage) == bytes(snap_bytes)

        oracle = PersistentState.from_bytes(bytes(initial), name="nvm", base_address=base_addr)
        expected_state = None
        for op in merged_ops:
            if op["kind"] == "write" and op["operation_index"] == cut_idx:
                expected_state = apply_interrupted_operation(
                    oracle,
                    op,
                    fault_type="w",
                    backend_kind="mram",
                    torn_word_mode=torn_mode,
                    erase_fill=erase_fill,
                    corruption_seed=11,
                    page_size=sector_size,
                    program_unit=unit_width,
                )
                break
            oracle = apply_completed_operation(oracle, op, erase_fill=erase_fill)
        assert expected_state is not None
        assert bytes(snap_bytes) == bytes(expected_state.region("nvm").materialize())
        expected_uncorr = sorted(int(off) for _r, off in expected_state.uncorrectable_words)
        assert uncorr_offsets == expected_uncorr


# Marks left on the cut unit / erased span by the MRAM peripheral models
# (CustomMemoryFaultTracker, MappedMRAMTracker, NVMemory), written out from
# their rules rather than computed by the code under test.
_MRAM_PROGRAM_CUT_KEEPS_INHERITED_MARK = {
    "half": False,
    "half_retain": False,
    "untouched": True,
    "erased": False,
    "programmed": False,
    "uncorrectable": True,
    "corrupted": False,
}
_MRAM_ERASE_CUT_MARKS_IN_SPAN = {
    # Inherited marks sit on the first unit (32) and the last unit (56) of the
    # 32-byte span [32, 64); units are 8 bytes.
    "half": [56],
    "half_retain": [56],
    "untouched": [32, 56],
    "erased": [],
    "programmed": [],
    "uncorrectable": [32, 40, 48, 56],
    "corrupted": [],
}


@pytest.mark.parametrize("torn_mode", sorted(_MRAM_PROGRAM_CUT_KEEPS_INHERITED_MARK))
def test_replayed_mram_cuts_handle_inherited_marks_like_the_peripheral_models(
    torn_mode: str,
) -> None:
    flash_size = 96
    base_addr = 0x10000000
    initial = bytearray((0x20 + i) & 0xFF for i in range(flash_size))
    storage = bytearray(initial)
    write_trace = [
        (1, 8, _make_wide_value(8, 0x41), 8),
        (2, 16, _make_wide_value(8, 0x51), 8),
    ]
    erase_trace = [(32, 2, 32)]
    # 8 and 16 are programmed by the trace, 32 and 56 lie in the erased span,
    # 80 is never touched.
    inherited = (8, 16, 32, 56, 80)
    ns = _replay_builder_namespace(
        storage=storage,
        write_trace=write_trace,
        erase_trace=erase_trace,
        program_unit=8,
        backend_kind="mram",
        base_addr=base_addr,
        torn_mode=torn_mode,
        inherited_marks=inherited,
    )

    # Program cut on the second write: the first write completed and cleared
    # the mark on 8; the erase has not started.
    out = ns["_build_trace_replay_power_loss_snapshot"](
        1, "w", base_addr, flash_size, 32, 0x00
    )
    assert out[2] is True
    expected = [32, 56, 80]
    if _MRAM_PROGRAM_CUT_KEEPS_INHERITED_MARK[torn_mode]:
        expected = [16] + expected
    assert out[10] == expected
    if torn_mode == "untouched":
        assert bytes(out[1][16:24]) == bytes(initial[16:24])

    # Erase cut: both writes completed and cleared 8 and 16.
    storage[:] = initial
    out = ns["_build_trace_replay_erase_snapshot"](
        0, "e", base_addr, flash_size, 32, 0x00
    )
    assert out[2] is True
    assert out[5] == _MRAM_ERASE_CUT_MARKS_IN_SPAN[torn_mode] + [80]


# ---------------------------------------------------------------------------
# Proof Test 3: Real out-of-bounds vs unsupported widths across all builders
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_width", [0, -4, 3, 5, 6, 12, 24, (1 << 20) * 2])
def test_unsupported_width_raises_width_message_in_all_builders(bad_width: int) -> None:
    """Widths a backend cannot have raise 'unsupported trace write width <N>' identically."""
    flash_size = 64
    storage = bytearray([0xFF] * flash_size)
    write_trace = [(1, 0, 0x11, bad_width)]
    erase_trace = [(0, 0, 32), (32, 1, 32)]
    ns = _replay_builder_namespace(
        storage=storage,
        write_trace=write_trace,
        erase_trace=erase_trace,
        program_unit=4,
    )
    pattern = f"unsupported trace write width {bad_width}"

    with pytest.raises(ValueError, match=pattern):
        ns["_trace_replay_read_value"](bytearray(flash_size), 0, bad_width)
    with pytest.raises(ValueError, match=pattern):
        ns["_trace_replay_write_value"](bytearray(flash_size), 0, 0, bad_width)
    with pytest.raises(ValueError, match=pattern):
        ns["_build_trace_replay_erase_snapshot"](1, "e", 0x10000000, flash_size, 32, 0xFF)
    with pytest.raises(ValueError, match=pattern):
        ns["_build_trace_replay_power_loss_snapshot"](0, "w", 0x10000000, flash_size, 32, 0xFF)
    with pytest.raises(ValueError, match=pattern):
        ns["_build_trace_replay_write_fault_snapshot"](0, "s", 0x10000000, flash_size, 32, 0xFF)


@pytest.mark.parametrize("bad_offset,width", [(60, 8), (-4, 4), (64, 4)])
def test_out_of_bounds_event_raises_bounds_message_in_all_builders(
    bad_offset: int, width: int
) -> None:
    """An 8-byte event ending past the image (or negative offset) raises the bounds message."""
    flash_size = 64
    storage = bytearray([0xFF] * flash_size)
    write_trace = [(1, bad_offset, 0x0102030405060708 & ((1 << (8 * width)) - 1), width)]
    erase_trace = [(0, 0, 32), (32, 1, 32)]
    ns = _replay_builder_namespace(
        storage=storage,
        write_trace=write_trace,
        erase_trace=erase_trace,
        program_unit=width,
    )
    pattern = "trace write event is outside the replay image"

    with pytest.raises(ValueError, match=pattern):
        ns["_trace_replay_read_value"](bytearray(flash_size), bad_offset, width)
    with pytest.raises(ValueError, match=pattern):
        ns["_trace_replay_write_value"](bytearray(flash_size), bad_offset, 0, width)
    with pytest.raises(ValueError, match=pattern):
        ns["_build_trace_replay_erase_snapshot"](1, "e", 0x10000000, flash_size, 32, 0xFF)
    with pytest.raises(ValueError, match=pattern):
        ns["_build_trace_replay_power_loss_snapshot"](0, "w", 0x10000000, flash_size, 32, 0xFF)
    with pytest.raises(ValueError, match=pattern):
        ns["_build_trace_replay_write_fault_snapshot"](0, "s", 0x10000000, flash_size, 32, 0xFF)


def test_out_of_bounds_target_erase_raises_erase_bounds_message() -> None:
    flash_size = 64
    storage = bytearray([0xFF] * flash_size)
    ns = _replay_builder_namespace(
        storage=storage,
        write_trace=[],
        erase_trace=[(48, 0, 32)],
        program_unit=4,
    )
    with pytest.raises(ValueError, match="trace erase event is outside the replay image"):
        ns["_build_trace_replay_erase_snapshot"](0, "e", 0x10000000, flash_size, 32, 0xFF)


# ---------------------------------------------------------------------------
# Proof Test 4: Narrow 4-byte-event snapshots unchanged
# ---------------------------------------------------------------------------


def test_narrow_four_byte_campaign_snapshots_unchanged() -> None:
    """4-byte program and erase cuts produce exact legacy-matching snapshots."""
    flash_size = 64
    page_size = 16
    base_addr = 0x10000000
    initial = bytearray(range(flash_size))
    storage = bytearray(initial)
    write_trace = [
        (1, 0, 0x11223344, 4),
        (2, 16, 0x55667788, 4),
        (3, 32, 0xAABBCCDD, 4),
    ]
    erase_trace = [
        (0, 0, 16),
        (16, 1, 16),
        (32, 2, 16),
    ]
    ns = _replay_builder_namespace(
        storage=storage,
        write_trace=write_trace,
        erase_trace=erase_trace,
        program_unit=4,
        backend_kind="fast",
        base_addr=base_addr,
        torn_mode="fixed",
        explicit_flash_torn=False,
    )

    # Power-loss at cut 2 (write 3): erase 0 (0..15=FF), write 1 (0..3=44 33 22 11),
    # erase 1 (16..31=FF), write 2 (16..19=88 77 66 55), erase 2 (32..47=FF), cut before write 3.
    storage[:] = initial
    _clr, snap_w, inj_w, addr_w, act_w, *_ = ns["_build_trace_replay_power_loss_snapshot"](
        2, "w", base_addr, flash_size, page_size, 0xFF
    )
    assert inj_w is True
    assert addr_w == base_addr + 32
    assert act_w == 2
    expected_w = bytearray(initial)
    expected_w[0:16] = b"\xFF" * 16
    expected_w[0:4] = b"\x44\x33\x22\x11"
    expected_w[16:32] = b"\xFF" * 16
    expected_w[16:20] = b"\x88\x77\x66\x55"
    expected_w[32:48] = b"\xFF" * 16
    assert bytes(snap_w) == bytes(expected_w)

    # Interrupted erase at cut 2: erase 0, write 1, erase 1, write 2, then half-erased 32..39=FF.
    storage[:] = initial
    _clr, snap_e, inj_e, addr_e, act_e, *_ = ns["_build_trace_replay_erase_snapshot"](
        2, "e", base_addr, flash_size, page_size, 0xFF
    )
    assert inj_e is True
    assert addr_e == base_addr + 32
    assert act_e == 2
    expected_e = bytearray(initial)
    expected_e[0:16] = b"\xFF" * 16
    expected_e[0:4] = b"\x44\x33\x22\x11"
    expected_e[16:32] = b"\xFF" * 16
    expected_e[16:20] = b"\x88\x77\x66\x55"
    expected_e[32:40] = b"\xFF" * 8
    assert bytes(snap_e) == bytes(expected_e)


# ---------------------------------------------------------------------------
# Wide-unit write_trace.csv loaders (32/64-byte CustomMemoryFaultTracker rows)
# ---------------------------------------------------------------------------


def test_wide_unit_write_trace_loaders_accept_power_of_two_and_reject_invalid(
    tmp_path: Path,
) -> None:
    """Clean write-trace CSV, calibration cache, and runtime loaders accept 32/64-byte rows."""
    from calibration_cache import load_calibration, save_calibration
    from renode_runner import CalibrationResult
    from trace_utils import is_supported_write_trace_width, load_clean_write_trace

    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"))
    wanted = {"load_trace_data", "parse_write_trace_map"}
    nodes = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    rt_ns: dict[str, object] = {
        "flash_geometry": lambda: (0x08000000, 0x1000),
        "parse_write_trace_record": lambda line: tuple(
            int(part, 0) for part in line.split(":")
        ),
        "fmt_u32": lambda value: f"0x{int(value) & 0xFFFFFFFF:08X}",
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(RUNTIME), "exec"), rt_ns)
    load_trace_data = rt_ns["load_trace_data"]
    parse_write_trace_map = rt_ns["parse_write_trace_map"]

    for good_width in (1, 2, 4, 8, 16, 32, 64, 1 << 20):
        assert is_supported_write_trace_width(good_width)
    for bad_width in (0, -4, 3, 5, 6, 12, 24, (1 << 20) * 2, True):
        assert not is_supported_write_trace_width(bad_width)

    wide_csv = tmp_path / "wide_trace.csv"
    wide_csv.write_text(
        "write_index,flash_offset,value,width,pc\n"
        "1,0,0x0102030405060708,32,0x08000100\n"
        "2,32,0x1122334455667788,64,\n",
        encoding="utf-8",
    )
    entries = load_clean_write_trace(str(wide_csv), flash_size=0x1000)
    assert [(e["write_index"], e["flash_offset"], e["width"]) for e in entries] == [
        (1, 0, 32),
        (2, 32, 64),
    ]
    assert load_trace_data(str(wide_csv)) == [
        (1, 0, 0x0102030405060708, 32),
        (2, 32, 0x1122334455667788, 64),
    ]
    trace_map = parse_write_trace_map("1:0:72623859790382856:32:0x08000100")
    assert trace_map[1]["width"] == 32
    assert trace_map[1]["value"] == "0x0102030405060708"

    # Calibration cache round-trip with 32-byte write trace + matching exact program trace.
    prog_csv = tmp_path / "wide_program_trace.csv"
    prog_csv.write_text(
        "write_index,program_address,offset,width,intended_hex,"
        "pre_program_hex,post_program_hex,faulted,pc\n"
        f"1,0x08000000,0,32,{'aa' * 32},{'ff' * 32},{'aa' * 32},false,0x08000100\n",
        encoding="utf-8",
    )
    wide_single_csv = tmp_path / "wide_single_trace.csv"
    wide_single_csv.write_text(
        "write_index,flash_offset,value,width,pc\n"
        "1,0,0xaaaaaaaaaaaaaaaa,32,0x08000100\n",
        encoding="utf-8",
    )
    cache_path = tmp_path / "cal_cache.json"
    cal = CalibrationResult(
        total_writes=1,
        total_erases=0,
        setup_writes=0,
        trace_file=str(wide_single_csv),
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        program_trace_file=str(prog_csv),
    )
    save_calibration(str(cache_path), cal, "wide-unit-key")
    restore_dir = tmp_path / "restored"
    restore_dir.mkdir()
    restored = load_calibration(
        str(cache_path),
        "wide-unit-key",
        restore_dir,
        allow_unsigned=True,
    )
    assert restored is not None
    assert restored.total_writes == 1
    assert restored.trace_file is not None
    assert load_clean_write_trace(restored.trace_file)[0]["width"] == 32

    for bad_width in (0, -4, 3, 24, (1 << 20) * 2):
        bad_csv = tmp_path / f"bad_{bad_width}.csv"
        bad_csv.write_text(
            f"write_index,flash_offset,value,width\n1,0,1,{bad_width}\n",
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match=f"unsupported write width {bad_width}"):
            load_clean_write_trace(str(bad_csv))
        with pytest.raises(ValueError, match=f"unsupported write width {bad_width}"):
            load_trace_data(str(bad_csv))
        bad_cal = CalibrationResult(
            total_writes=1,
            total_erases=0,
            setup_writes=0,
            trace_file=str(bad_csv),
            erase_trace_file=None,
            trace_file_bin=None,
            erase_trace_file_bin=None,
        )
        with pytest.raises(ValueError, match=f"unsupported write width {bad_width}"):
            save_calibration(str(tmp_path / f"bad_{bad_width}.json"), bad_cal, "bad-key")


# ---------------------------------------------------------------------------
# Proof Test 2: Real-Renode E2E 32-byte CustomMemoryFaultTracker demo
# ---------------------------------------------------------------------------

_WIDE_UNIT_MEMORY_CS = """\
using System;
using Antmicro.Renode.Core;
using Antmicro.Renode.Peripherals;
using Antmicro.Renode.Peripherals.Bus;

namespace Antmicro.Renode.Peripherals.Memory
{
    public sealed class WideUnitCustomMemory : IExecutableIO, IBytePeripheral,
                                               IWordPeripheral, IDoubleWordPeripheral,
                                               IKnownSize
    {
        public WideUnitCustomMemory(long size, byte eraseFill = 0xFF)
        {
            Size = size;
            EraseFill = eraseFill;
            backing = new byte[size];
            for(var i = 0; i < backing.Length; i++) backing[i] = eraseFill;
        }

        public long Size { get; }
        public byte EraseFill { get; }

        public Action<long, int, bool> ReadHook { get; set; }
        public Func<long, int, bool> UncorrectableReadHook { get; set; }
        public Func<long, byte[], byte[], byte[]> ProgramHook { get; set; }
        public Func<long, int, byte[], byte[]> EraseHook { get; set; }

        public byte[] RawReadBytes(long offset, int count)
        {
            var result = new byte[count];
            Array.Copy(backing, (int)offset, result, 0, count);
            return result;
        }

        public void RawWriteBytes(long offset, byte[] data, int startingIndex, int count)
            => Array.Copy(data, startingIndex, backing, (int)offset, count);

        public byte ReadByte(long offset)
        {
            if(UncorrectableReadHook != null && UncorrectableReadHook(offset, 1)) return 0;
            ReadHook?.Invoke(offset, 1, false);
            return backing[offset];
        }

        public ushort ReadWord(long offset)
        {
            if(UncorrectableReadHook != null && UncorrectableReadHook(offset, 2)) return 0;
            ReadHook?.Invoke(offset, 2, false);
            return (ushort)(backing[offset] | (backing[offset + 1] << 8));
        }

        public uint ReadDoubleWord(long offset)
        {
            if(UncorrectableReadHook != null && UncorrectableReadHook(offset, 4)) return 0;
            ReadHook?.Invoke(offset, 4, false);
            return (uint)(backing[offset] | (backing[offset + 1] << 8)
                | (backing[offset + 2] << 16) | (backing[offset + 3] << 24));
        }

        public ulong ReadQuadWord(long offset)
            => (ulong)ReadDoubleWord(offset) | ((ulong)ReadDoubleWord(offset + 4) << 32);

        public byte[] ReadBytes(long offset, int count, IPeripheral context = null)
        {
            if(context != null)
            {
                if(UncorrectableReadHook != null && UncorrectableReadHook(offset, count)) return new byte[count];
                ReadHook?.Invoke(offset, count, false);
            }
            return RawReadBytes(offset, count);
        }

        public void WriteByte(long offset, byte value) => CommitProgram(offset, new[] { value });
        public void WriteWord(long offset, ushort value) => CommitProgram(offset, new[] { (byte)(value & 0xFF), (byte)((value >> 8) & 0xFF) });
        public void WriteDoubleWord(long offset, uint value) => CommitProgram(offset, new[] {
            (byte)(value & 0xFF), (byte)((value >> 8) & 0xFF),
            (byte)((value >> 16) & 0xFF), (byte)((value >> 24) & 0xFF),
        });

        public void WriteQuadWord(long offset, ulong value)
        {
            var buf = new byte[8];
            for(var i = 0; i < 8; i++) buf[i] = (byte)((value >> (8 * i)) & 0xFF);
            CommitProgram(offset, buf);
        }

        public void WriteBytes(long offset, byte[] data, int startingIndex, int count, IPeripheral context = null)
        {
            if(context == null) { RawWriteBytes(offset, data, startingIndex, count); return; }
            var intended = new byte[count];
            Array.Copy(data, startingIndex, intended, 0, count);
            CommitProgram(offset, intended);
        }

        public void CommitProgram(long offset, byte[] intended)
        {
            var pre = RawReadBytes(offset, intended.Length);
            var effective = ProgramHook != null ? ProgramHook(offset, pre, intended) : intended;
            if(effective == null) return;
            Array.Copy(effective, 0, backing, (int)offset, effective.Length);
        }

        public void EraseRange(long offset, int length)
        {
            var pre = RawReadBytes(offset, length);
            byte[] effective;
            if(EraseHook != null)
            {
                effective = EraseHook(offset, length, pre);
                if(effective == null) return;
            }
            else
            {
                effective = new byte[length];
                for(var i = 0; i < length; i++) effective[i] = EraseFill;
            }
            Array.Copy(effective, 0, backing, (int)offset, effective.Length);
        }

        public void Reset() { }

        private readonly byte[] backing;
    }

    public sealed class WideUnitController : IDoubleWordPeripheral, IKnownSize
    {
        public WideUnitController(WideUnitCustomMemory targetMemory)
        {
            this.targetMemory = targetMemory;
            this.buffer = new byte[32];
        }

        public long Size => 0x100;

        public uint ReadDoubleWord(long offset)
        {
            if(offset == 0x20) return targetOffset;
            return 0;
        }

        public void WriteDoubleWord(long offset, uint value)
        {
            if(offset >= 0 && offset < 32 && (offset % 4) == 0)
            {
                var idx = (int)offset;
                buffer[idx] = (byte)(value & 0xFF);
                buffer[idx + 1] = (byte)((value >> 8) & 0xFF);
                buffer[idx + 2] = (byte)((value >> 16) & 0xFF);
                buffer[idx + 3] = (byte)((value >> 24) & 0xFF);
                return;
            }
            if(offset == 0x20)
            {
                targetOffset = value;
                return;
            }
            if(offset == 0x24)
            {
                if(value == 1)
                {
                    var intended = new byte[32];
                    Array.Copy(buffer, 0, intended, 0, 32);
                    targetMemory.CommitProgram(targetOffset, intended);
                }
                else if(value == 2)
                {
                    targetMemory.EraseRange(targetOffset, 256);
                }
            }
        }

        public void Reset()
        {
            targetOffset = 0;
            Array.Clear(buffer, 0, buffer.Length);
        }

        private readonly WideUnitCustomMemory targetMemory;
        private readonly byte[] buffer;
        private uint targetOffset;
    }
}
"""

_WIDE_COPY_LD = """\
ENTRY(Reset_Handler)
SECTIONS
{
    .vectors 0x10004000 : { KEEP(*(.vectors)) }
    .text : { *(.text*) *(.rodata*) }
    /DISCARD/ : { *(.comment) *(.ARM.exidx*) *(.ARM.attributes) }
}
"""

_WIDE_COPY_C = """\
#include <stdint.h>

#define REG32(addr) (*(volatile uint32_t *)(addr))
#define SCB_VTOR       REG32(0xE000ED08u)
#define CTRL_BASE      0x40010000u
#define CTRL_BUF(i)    REG32(CTRL_BASE + (i) * 4u)
#define CTRL_ADDR      REG32(CTRL_BASE + 0x20u)
#define CTRL_CMD       REG32(CTRL_BASE + 0x24u)

#define NVM_BASE       0x10000000u
#define STAGING_BASE   0x10004000u
#define SECTOR_SIZE    256u
#define UNIT_SIZE      32u
#define NUM_SECTORS    16u  /* 4 KiB in-place copy */
#define COMMIT_OFF     0x2000u
#define COMMIT_MAGIC   0xC0FFEE42u
#define INITIAL_WORD0  0x33323130u
#define BOOT_MARKER    REG32(0x20000040u)
#define RECOVERED_CNT  REG32(0x20000044u)
#define BOOTED_MAGIC   0xB007C0DEu

void Reset_Handler(void);
void Fault_Handler(void);
void Default_Handler(void);

__attribute__((used, section(".vectors")))
static const uintptr_t vector_table[16] = {
    0x20002000u,
    (uintptr_t)Reset_Handler,
    (uintptr_t)Default_Handler,
    (uintptr_t)Fault_Handler,
    (uintptr_t)Fault_Handler,
    (uintptr_t)Fault_Handler,
    (uintptr_t)Default_Handler,
    0, 0, 0, 0,
    (uintptr_t)Default_Handler,
    0, 0,
    (uintptr_t)Default_Handler,
    (uintptr_t)Default_Handler,
};

void Fault_Handler(void) {
    for (;;) { __asm__ volatile("wfi"); }
}

void Default_Handler(void) {
    for (;;) { __asm__ volatile("wfi"); }
}

void Reset_Handler(void) {
    if (REG32(NVM_BASE + COMMIT_OFF) == COMMIT_MAGIC || REG32(NVM_BASE) != INITIAL_WORD0) {
        uint32_t valid = 0u;
        for (uint32_t s = 0u; s < NUM_SECTORS; ++s) {
            if (REG32(NVM_BASE + s * SECTOR_SIZE) == (0xA55A0000u | s)) {
                valid += 1u;
            }
        }
        RECOVERED_CNT = valid;
        SCB_VTOR = STAGING_BASE;
        BOOT_MARKER = BOOTED_MAGIC;
        for (;;) { __asm__ volatile("wfi"); }
    }

    uint32_t sector_words[SECTOR_SIZE / 4u];
    for (uint32_t s = 0u; s < NUM_SECTORS; ++s) {
        uint32_t s_off = s * SECTOR_SIZE;
        for (uint32_t w = 0u; w < SECTOR_SIZE / 4u; ++w) {
            uint32_t orig = REG32(NVM_BASE + s_off + w * 4u);
            sector_words[w] = (w == 0u) ? (0xA55A0000u | s) : (orig ^ 0x5A5A5A5Au);
        }
        CTRL_ADDR = s_off;
        CTRL_CMD = 2u; /* Erase 256-byte sector */
        for (uint32_t u = 0u; u < SECTOR_SIZE / UNIT_SIZE; ++u) {
            for (uint32_t k = 0u; k < UNIT_SIZE / 4u; ++k) {
                CTRL_BUF(k) = sector_words[u * (UNIT_SIZE / 4u) + k];
            }
            CTRL_ADDR = s_off + u * UNIT_SIZE;
            CTRL_CMD = 1u; /* Program 32-byte unit */
        }
    }

    for (uint32_t k = 0u; k < UNIT_SIZE / 4u; ++k) {
        CTRL_BUF(k) = (k == 0u) ? COMMIT_MAGIC : (0xCAFE0000u | k);
    }
    CTRL_ADDR = COMMIT_OFF;
    CTRL_CMD = 1u;

    RECOVERED_CNT = NUM_SECTORS;
    SCB_VTOR = STAGING_BASE;
    BOOT_MARKER = BOOTED_MAGIC;
    for (;;) { __asm__ volatile("wfi"); }
}
"""


@pytest.mark.skipif(
    not _renode_e2e_available(),
    reason="requires real Renode (RENODE_TEST/renode-test) and arm-none-eabi-gcc",
)
def test_e2e_item480_wide_unit_custom_memory_erase_replay_and_cross_check(
    tmp_path: Path,
) -> None:
    """Real Renode demo: 32-byte CustomMemoryFaultTracker in-place copy with erase replay + cross-checks."""
    build_dir = tmp_path / "fx"
    build_dir.mkdir()
    cs_path = build_dir / "WideUnitCustomMemory.cs"
    cs_path.write_text(_WIDE_UNIT_MEMORY_CS, encoding="utf-8")
    (build_dir / "firmware.ld").write_text(_WIDE_COPY_LD, encoding="utf-8")
    (build_dir / "firmware.c").write_text(_WIDE_COPY_C, encoding="utf-8")
    (build_dir / "platform.repl").write_text(
        textwrap.dedent(
            """\
            cpu: CPU.CortexM @ sysbus
                cpuType: "cortex-m4"
                nvic: nvic

            nvic: IRQControllers.NVIC @ sysbus 0xE000E000
                -> cpu@0

            bootrom: Memory.MappedMemory @ sysbus 0x00000000
                size: 0x2000

            customMem: Memory.WideUnitCustomMemory @ sysbus 0x10000000
                size: 0x8000
                eraseFill: 0xFF

            wideCtrl: Memory.WideUnitController @ sysbus 0x40010000
                targetMemory: customMem

            tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40020000
                TargetPeripheral: customMem
                FlashBaseAddress: 0x10000000
                FlashSize: 0x8000
                ProgramUnitSize: 32
                PageSize: 256
                EraseFill: 0xFF

            sram: Memory.MappedMemory @ sysbus 0x20000000
                size: 0x2000
            """
        ),
        encoding="utf-8",
    )

    elf = build_dir / "firmware.elf"
    staging_bin = build_dir / "staging.bin"
    exec_bin = build_dir / "exec.bin"
    exec_bin.write_bytes(bytes((0x30 + (i & 0xFF)) & 0xFF for i in range(4096)))

    subprocess.run(
        [
            "arm-none-eabi-gcc",
            "-mcpu=cortex-m4",
            "-mthumb",
            "-Os",
            "-g",
            "-ffreestanding",
            "-nostdlib",
            "-T",
            str(build_dir / "firmware.ld"),
            "-Wl,--build-id=none",
            "-o",
            str(elf),
            str(build_dir / "firmware.c"),
        ],
        check=True,
    )
    subprocess.run(
        ["arm-none-eabi-objcopy", "-O", "binary", str(elf), str(staging_bin)],
        check=True,
    )

    profile_path = tmp_path / "wide_unit_copy.yaml"
    profile_path.write_text(
        textwrap.dedent(
            f"""\
            schema_version: 1
            name: wide_unit_32b_copy
            platform: {build_dir / 'platform.repl'}
            extra_peripherals:
              - {cs_path}
            flash_backend: tracker
            bootloader:
              elf: {elf}
              entry: 0x10004000
            memory:
              sram: {{ start: 0x20000000, end: 0x20002000 }}
              write_granularity: 32
              page_size: 256
              erase_fill: 0xFF
              slots:
                exec: {{ base: 0x10000000, size: 0x4000 }}
                staging: {{ base: 0x10004000, size: 0x4000 }}
            images:
              exec: {exec_bin}
              staging: {staging_bin}
            success_criteria:
              vtor_in_slot: staging
              marker_address: 0x20000040
              marker_value: 0xB007C0DE
            fault_sweep:
              mode: runtime
              evaluation_mode: execute
              fault_types: [power_loss, interrupted_erase]
              mram_torn_word: [half, untouched, programmed]
              max_writes: auto
              max_writes_cap: 256
              sweep_strategy: exhaustive
              run_duration: "4.0"
              calibration_time_slice: "0.2"
              calibration_stop:
                success_criteria: true
              phase1_time_slice: "0.2"
              phase2_time_slice: "0.1"
              progress_stall_timeout_s: 0.4
              trace_replay_cross_check:
                first: true
                last: true
            """
        ),
        encoding="utf-8",
    )

    renode_bin = _renode_test_bin()
    assert renode_bin is not None

    def _run(out_path: Path, extra: List[str]) -> Dict[str, Any]:
        cmd = [
            sys.executable,
            str(ROOT / "scripts" / "audit_bootloader.py"),
            "--profile",
            str(profile_path),
            "--output",
            str(out_path),
            "--renode-test",
            renode_bin,
            "--workers",
            "1",
            "--max-cuts",
            "8",
            "--no-assert-verdict",
            *extra,
        ]
        res = subprocess.run(
            cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=300, check=False
        )
        if res.returncode != 0 or not out_path.exists():
            pytest.fail(
                f"audit failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
        return json.loads(out_path.read_text(encoding="utf-8"))

    rep_replay = _run(tmp_path / "replay.json", [])
    rep_live = _run(tmp_path / "live.json", ["--no-trace-replay"])

    assert rep_replay["verdict"] == rep_live["verdict"]

    # Every erase cut (including those after 32-byte programs) must be judged cleanly.
    replay_erases = {
        int(r["fault_at"]): r
        for r in rep_replay["runtime_sweep_results"]
        if r.get("fault_type") == "e"
    }
    live_erases = {
        int(r["fault_at"]): r
        for r in rep_live["runtime_sweep_results"]
        if r.get("fault_type") == "e"
    }
    assert len(replay_erases) >= 4
    assert any(idx > 0 for idx in replay_erases), "Expected erase cuts after 32-byte programs"
    assert set(replay_erases) == set(live_erases)

    for idx in sorted(replay_erases):
        rr = replay_erases[idx]
        lr = live_erases[idx]
        assert not rr.get("infrastructure_error"), rr.get("error")
        assert rr["boot_outcome"] == lr["boot_outcome"]
        assert rr["fault_class"] == lr["fault_class"]
        assert rr["fault_address"] == lr["fault_address"]
        assert rr["fault_snapshot"] == lr["fault_snapshot"]
        assert rr["signals"].get("trace_replay_mode") == "python"

    # Cross-checks for first & last program AND first & last erase cuts must all match.
    cc = rep_replay["summary"]["runtime_sweep"]["trace_replay_cross_check"]
    assert cc["status"] == "passed"
    assert cc["checked"] >= 4
    assert cc["matched"] == cc["checked"]
    assert cc.get("not_run", 0) == 0

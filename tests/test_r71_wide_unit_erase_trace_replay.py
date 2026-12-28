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

from test_runtime_fault_sweep_loader import load_runtime_symbols  # noqa: E402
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
    return load_runtime_symbols(
        {
            "_trace_replay_read_value",
            "_trace_replay_write_value",
            "_trace_replay_erase_region",
            "_trace_replay_mram_torn_value",
            "_trace_replay_keep_one_to_zero_transitions",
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


@pytest.mark.parametrize(
    "width,seed,offset,program_hex,erase_hex",
    [
        (4, 17, 8, "2313f333", "efdf3fff"),
        (16, 0, 16, "37333b33333333333371323333333333", "fbfff7ffffffffffffbdfeffffffffff"),
    ],
)
def test_corrupted_mram_matches_fixed_program_and_erase_vectors(
    width, seed, offset, program_hex, erase_hex
):
    initial = b"\x55" * (offset + width)
    value = int.from_bytes(b"\x33" * width, "little")
    write, erase = merge_operation_traces(
        [dict(write_index=1, offset=offset, width=width, value=value)],
        [dict(erase_index=1, offset=offset, erase_size=width, writes_at_this_point=1)],
    )
    storage = bytearray(initial)
    replay = _replay_builder_namespace(
        storage=storage, write_trace=[(1, offset, value, width)],
        erase_trace=[(offset, 1, width)], program_unit=width, torn_mode="corrupted",
    )
    replay["mram_torn_word_seed"] = seed
    state = PersistentState.from_bytes(initial, name="nvm")
    for op, code, builder, expected_hex in [
        (write, "w", "_build_trace_replay_power_loss_snapshot", program_hex),
        (erase, "e", "_build_trace_replay_erase_snapshot", erase_hex),
    ]:
        storage[:] = initial
        replay[builder](0, code, 0x10000000, len(initial), width, 0xFF)
        assert storage[offset:].hex() == expected_hex
        computed = apply_interrupted_operation(
            state, op, backend_kind="mram", torn_word_mode="corrupted",
            program_unit=width, corruption_seed=seed, erase_fill=0xFF,
        )
        assert computed.read("nvm", offset, width).hex() == expected_hex
        state = apply_completed_operation(state, op)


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


# ---------------------------------------------------------------------------
# fault_sweep.mram_torn_word_adjacent
# ---------------------------------------------------------------------------

_ADJ_CHOICES = [("untouched", 1), ("uncorrectable", 1), ("corrupted", 1)]
_ADJ_BASE = 0x10000000
_ADJ_SIZE = 256


def _adjacent_trace():
    """Three 8-byte programs of consecutive units, then one far away."""
    return [
        (1, 16, _make_wide_value(8, 0x41), 8),
        (2, 24, _make_wide_value(8, 0x51), 8),
        (3, 32, _make_wide_value(8, 0x61), 8),
        (4, 128, _make_wide_value(8, 0x71), 8),
    ]


def _write_program_trace_csv(path: Path, initial: bytes, writes) -> None:
    """Write the calibration program trace the MRAM models export."""
    image = bytearray(initial)
    lines = [
        "write_index,program_address,offset,width,intended_hex,"
        "pre_program_hex,post_program_hex,faulted"
    ]
    for index, offset, value, width in writes:
        intended = bytes((value >> (8 * i)) & 0xFF for i in range(width))
        pre = bytes(image[offset:offset + width])
        image[offset:offset + width] = intended
        lines.append(
            "{},0x{:08X},{},{},{},{},{},false".format(
                index, _ADJ_BASE + offset, offset, width,
                intended.hex(), pre.hex(), intended.hex(),
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _adjacent_namespace(tmp_path, storage, writes, erases, cut_mode, *, adjacent=True):
    trace_path = tmp_path / "program_trace.csv"
    _write_program_trace_csv(trace_path, bytes(storage), writes)
    ns = _replay_builder_namespace(
        storage=storage,
        write_trace=writes,
        erase_trace=erases,
        program_unit=8,
        backend_kind="mram",
        base_addr=_ADJ_BASE,
        torn_mode=cut_mode,
    )
    from recovery_state import (
        adjacent_program_before_cut,
        adjacent_torn_word_mode,
        apply_adjacent_torn_program,
    )

    ns.update(
        {
            "os": os,
            "mram_torn_word_adjacent": adjacent,
            "mram_torn_word_choices": list(_ADJ_CHOICES),
            "program_trace_file_path": str(trace_path),
            "erase_trace_file_path": "",
            "adjacent_program_before_cut": adjacent_program_before_cut,
            "adjacent_torn_word_mode": adjacent_torn_word_mode,
            "apply_adjacent_torn_program": apply_adjacent_torn_program,
            "_adjacent_torn_word_record": None,
            "_mram_program_trace_loaded": None,
            "_mram_program_trace_loaded_path": None,
            "_mram_uncorrectable_target": lambda: object(),
        }
    )
    # Define the helpers in the builder's own globals, as in the runtime.
    wanted = {
        "_decode_exact_program_bytes",
        "_little_endian_trace_value",
        "load_mram_program_trace_data",
        "_cached_mram_program_trace_data",
        "_apply_mram_adjacent_torn_word",
        "_record_point_mram_torn_word",
    }
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    selected = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in selected} == wanted
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"), ns, ns)
    return ns


def _replay_cut(ns, storage, initial, cut):
    storage[:] = initial
    out = ns["_build_trace_replay_power_loss_snapshot"](
        cut, "w", _ADJ_BASE, _ADJ_SIZE, 32, 0xFF
    )
    return bytes(out[1]), list(out[10])


def test_adjacent_program_is_torn_in_a_second_mode_on_replayed_cuts(tmp_path: Path) -> None:
    from recovery_state import adjacent_torn_word_mode

    initial = bytes((0x20 + i) & 0xFF for i in range(_ADJ_SIZE))
    writes = _adjacent_trace()
    storage = bytearray(initial)
    ns = _adjacent_namespace(tmp_path, storage, writes, [], "untouched")

    # Cut 1 interrupts write 2 (unit 24); write 1 (unit 16) adjoins it.
    image, marks = _replay_cut(ns, storage, initial, 1)
    adjacent_mode = adjacent_torn_word_mode("untouched", _ADJ_CHOICES, 11, 1)
    assert adjacent_mode in ("uncorrectable", "corrupted")
    record = ns["_adjacent_torn_word_record"]
    assert record == {
        "mode": adjacent_mode,
        "write_index": 1,
        "address": "0x{:08X}".format(_ADJ_BASE + 16),
        "width": 8,
    }
    intended_first = bytes((writes[0][2] >> (8 * i)) & 0xFF for i in range(8))
    assert image[24:32] == initial[24:32]  # the cut unit: untouched
    if adjacent_mode == "uncorrectable":
        assert image[16:24] == initial[16:24]
        assert marks == [16]
    else:
        assert image[16:24] != intended_first and image[16:24] != initial[16:24]
        assert marks == []
    assert image[:16] == initial[:16] and image[32:] == initial[32:]

    # The record reaches the fault point's row with the cut's own mode.
    row = ns["_record_point_mram_torn_word"]({"fault_at": 1}, "untouched")
    assert row["mram_torn_word"] == "untouched"
    assert row["mram_torn_word_adjacent"] == record


def test_adjacent_draw_uses_its_own_domain() -> None:
    from recovery_state import adjacent_torn_word_mode

    assert [
        adjacent_torn_word_mode("untouched", _ADJ_CHOICES, 7, index)
        for index in range(4)
    ] == ["uncorrectable", "corrupted", "uncorrectable", "corrupted"]


def test_adjacent_mode_never_equals_the_cut_mode_and_is_stable() -> None:
    from recovery_state import adjacent_torn_word_mode

    for cut_mode, _weight in _ADJ_CHOICES:
        picks = [adjacent_torn_word_mode(cut_mode, _ADJ_CHOICES, 7, i) for i in range(64)]
        assert cut_mode not in picks
        assert len(set(picks)) == 2
        assert picks == [
            adjacent_torn_word_mode(cut_mode, _ADJ_CHOICES, 7, i) for i in range(64)
        ]


def test_cut_without_an_adjacent_program_is_left_as_before(tmp_path: Path) -> None:
    initial = bytes((0x20 + i) & 0xFF for i in range(_ADJ_SIZE))
    writes = _adjacent_trace()
    storage = bytearray(initial)
    on = _adjacent_namespace(tmp_path, storage, writes, [], "untouched")
    off = _adjacent_namespace(tmp_path, storage, writes, [], "untouched", adjacent=False)

    # Cut 0 has no earlier program; cut 3 interrupts the far write.
    for cut in (0, 3):
        assert _replay_cut(on, storage, initial, cut) == _replay_cut(off, storage, initial, cut)
        assert on["_adjacent_torn_word_record"] is None

    # An erase issued between the two programs breaks the adjacency.
    erased = _adjacent_namespace(tmp_path, storage, writes, [(64, 1, 32)], "untouched")
    _replay_cut(erased, storage, initial, 1)
    assert erased["_adjacent_torn_word_record"] is None

    # With the option off nothing beside the cut unit changes on any cut.
    image, marks = _replay_cut(off, storage, initial, 1)
    intended_first = bytes((writes[0][2] >> (8 * i)) & 0xFF for i in range(8))
    assert image[16:24] == intended_first and marks == []
    assert off["_adjacent_torn_word_record"] is None


def _live_program_events(ns, initial, writes, cut, after_cut=()):
    """The faulted run's programs, parsed from the text the memory model exports.

    ``writes`` are the programs the run made up to the one at ``cut``, the
    interrupted program. ``after_cut`` are programs the firmware went on to
    make past a cut that does not stop the CPU.
    """
    wanted = {"parse_mram_program_trace", "parse_call_context_map", "_program_bytes_hex"}
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    selected = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in selected} == wanted
    parser_ns = dict(ns)
    parser_ns.setdefault("fmt_u32", lambda value: "0x{:08X}".format(value))
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"), parser_ns)
    image = bytearray(initial)
    lines = []
    for position, (index, offset, value, width) in enumerate(writes[: cut + 1]):
        intended = bytes((value >> (8 * i)) & 0xFF for i in range(width))
        pre = bytes(image[offset:offset + width])
        faulted = position == cut
        if not faulted:
            image[offset:offset + width] = intended
        lines.append(
            "{}:{}:{}:{}:{}:{}:{}".format(
                index, offset, width, intended.hex(), pre.hex(),
                bytes(image[offset:offset + width]).hex(), "1" if faulted else "0",
            )
        )
    for index, offset, value, width in after_cut:
        intended = bytes((value >> (8 * i)) & 0xFF for i in range(width))
        pre = bytes(image[offset:offset + width])
        image[offset:offset + width] = intended
        lines.append(
            "{}:{}:{}:{}:{}:{}:0".format(
                index, offset, width, intended.hex(), pre.hex(), intended.hex()
            )
        )
    return parser_ns["parse_mram_program_trace"]("\n".join(lines), len(initial), _ADJ_BASE)


@pytest.mark.parametrize("cut_mode", ["untouched", "uncorrectable", "corrupted"])
@pytest.mark.parametrize("cut", [1, 2])
def test_live_cut_snapshot_gets_the_same_adjacent_outcome_as_replay(
    tmp_path: Path, cut_mode: str, cut: int
) -> None:
    initial = bytes((0x20 + i) & 0xFF for i in range(_ADJ_SIZE))
    writes = _adjacent_trace()
    storage = bytearray(initial)
    with_adjacent = _adjacent_namespace(tmp_path, storage, writes, [], cut_mode)
    without = _adjacent_namespace(tmp_path, storage, writes, [], cut_mode, adjacent=False)

    replay_image, replay_marks = _replay_cut(with_adjacent, storage, initial, cut)
    replay_record = dict(with_adjacent["_adjacent_torn_word_record"])

    # A live cut leaves what the peripheral tore: the interrupted unit only.
    live_image, live_marks = _replay_cut(without, storage, initial, cut)
    assert (live_image, live_marks) != (replay_image, replay_marks)
    image = bytearray(live_image)
    marks = set(live_marks)
    record = with_adjacent["_apply_mram_adjacent_torn_word"](
        cut, image, marks,
        live_events=_live_program_events(with_adjacent, initial, writes, cut),
        live_erases=[],
    )

    assert record == replay_record
    assert bytes(image) == replay_image
    assert sorted(marks) == replay_marks


def _live_erase(offset, writes_at, size=8):
    """One erase as the runtime reports it from the faulted run's trace."""
    return {"flash_offset": offset, "writes_at_this_point": writes_at, "erase_size": size}


def test_live_cut_places_erases_from_the_faulted_run_not_from_calibration(
    tmp_path: Path,
) -> None:
    initial = bytes((0x20 + i) & 0xFF for i in range(_ADJ_SIZE))
    writes = _adjacent_trace()
    storage = bytearray(initial)

    # Calibration saw no erase between the first two programs. The faulted
    # run erased another unit between them, which ends the adjacency.
    ns = _adjacent_namespace(tmp_path, storage, writes, [], "half")
    image = bytearray(initial)
    marks: set = set()
    record = ns["_apply_mram_adjacent_torn_word"](
        1, image, marks,
        live_events=_live_program_events(ns, initial, writes, 1),
        live_erases=[_live_erase(128, 1)],
    )
    assert record is None and bytes(image) == initial and marks == set()
    assert ns["_adjacent_torn_word_record"] is None

    # The converse: calibration had that erase between them, the faulted run
    # issued it before the first program, so the pair stands.
    moved = _adjacent_namespace(tmp_path, storage, writes, [(128, 1, 8)], "half")
    plain = _adjacent_namespace(tmp_path, storage, writes, [], "half", adjacent=False)
    live_image, live_marks = _replay_cut(plain, storage, initial, 1)
    image = bytearray(live_image)
    marks = set(live_marks)
    record = moved["_apply_mram_adjacent_torn_word"](
        1, image, marks,
        live_events=_live_program_events(moved, initial, writes, 1),
        live_erases=[_live_erase(128, 0)],
    )
    assert record is not None and record["write_index"] == 1
    assert bytes(image) != live_image

    # Without the run's erases their place among its programs is unknown.
    with pytest.raises(Exception, match="requires the erases of the faulted run"):
        ns["_apply_mram_adjacent_torn_word"](
            1, bytearray(initial), set(),
            live_events=_live_program_events(ns, initial, writes, 1),
        )


def test_live_cut_needs_no_calibration_trace(tmp_path: Path) -> None:
    # A component audit with a fixed write count, or --no-trace-replay, runs
    # live cuts without the calibration trace files.
    initial = bytes((0x20 + i) & 0xFF for i in range(_ADJ_SIZE))
    writes = _adjacent_trace()
    storage = bytearray(initial)
    reference = _adjacent_namespace(tmp_path, storage, writes, [], "uncorrectable")
    plain = _adjacent_namespace(tmp_path, storage, writes, [], "uncorrectable", adjacent=False)
    replay_image, replay_marks = _replay_cut(reference, storage, initial, 1)
    live_image, live_marks = _replay_cut(plain, storage, initial, 1)

    ns = _adjacent_namespace(tmp_path, storage, writes, [], "uncorrectable")
    live_events = _live_program_events(ns, initial, writes, 1)
    ns["program_trace_file_path"] = ""
    ns["erase_trace_file_path"] = ""
    image = bytearray(live_image)
    marks = set(live_marks)
    assert ns["_apply_mram_adjacent_torn_word"](
        1, image, marks, live_events=live_events, live_erases=[]
    ) is not None
    assert bytes(image) == replay_image and sorted(marks) == replay_marks


def test_live_cut_follows_the_programs_of_the_faulted_run(tmp_path: Path) -> None:
    initial = bytes((0x20 + i) & 0xFF for i in range(_ADJ_SIZE))
    writes = _adjacent_trace()
    storage = bytearray(initial)
    ns = _adjacent_namespace(tmp_path, storage, writes, [], "half")
    ns["mram_torn_word_choices"] = [("half", 1), ("corrupted", 1)]

    # The faulted run put its second program 16 bytes further on than
    # calibration did: the two units no longer adjoin and nothing is torn.
    moved = [writes[0], (2, 40, writes[1][2], 8)] + writes[2:]
    image = bytearray(initial)
    assert ns["_apply_mram_adjacent_torn_word"](
        1, image, set(),
        live_events=_live_program_events(ns, initial, moved, 1), live_erases=[],
    ) is None
    assert bytes(image) == initial

    # Same place, other data than calibration wrote: the torn unit is made
    # from what this run intended to program there.
    other_data = [(1, 16, 0x0102030405060708, 8)] + writes[1:]
    image = bytearray(initial)
    image[16:24] = (0x0102030405060708).to_bytes(8, "little")
    record = ns["_apply_mram_adjacent_torn_word"](
        1, image, set(),
        live_events=_live_program_events(ns, initial, other_data, 1), live_erases=[],
    )
    assert record["mode"] == "corrupted"
    flipped = bytes(image[16:24])
    assert flipped != (0x0102030405060708).to_bytes(8, "little")
    assert 3 <= sum(
        bin(a ^ b).count("1")
        for a, b in zip(flipped, (0x0102030405060708).to_bytes(8, "little"))
    ) <= 5


def test_live_cut_ignores_programs_the_firmware_makes_after_the_cut(tmp_path: Path) -> None:
    initial = bytes((0x20 + i) & 0xFF for i in range(_ADJ_SIZE))
    writes = _adjacent_trace()
    storage = bytearray(initial)
    with_adjacent = _adjacent_namespace(tmp_path, storage, writes, [], "uncorrectable")
    plain = _adjacent_namespace(tmp_path, storage, writes, [], "uncorrectable", adjacent=False)
    replay_image, replay_marks = _replay_cut(with_adjacent, storage, initial, 1)
    replay_record = dict(with_adjacent["_adjacent_torn_word_record"])
    live_image, live_marks = _replay_cut(plain, storage, initial, 1)

    # An uncorrectable cut leaves the CPU running: recovery code programs on,
    # past the last write calibration ever saw and at other places.
    live_events = _live_program_events(
        with_adjacent, initial, writes, 1,
        after_cut=[(3, 64, 0x1111, 8), (9, 16, 0x2222, 8)],
    )
    image = bytearray(live_image)
    marks = set(live_marks)
    record = with_adjacent["_apply_mram_adjacent_torn_word"](
        1, image, marks, live_events=live_events, live_erases=[]
    )

    assert record == replay_record
    assert bytes(image) == replay_image and sorted(marks) == replay_marks


def test_live_cut_takes_the_previous_bytes_from_the_faulted_run(tmp_path: Path) -> None:
    initial = bytes((0x20 + i) & 0xFF for i in range(_ADJ_SIZE))
    writes = _adjacent_trace()
    storage = bytearray(initial)
    ns = _adjacent_namespace(tmp_path, storage, writes, [], "half")
    ns["mram_torn_word_choices"] = [("half", 1), ("untouched", 1)]

    # The faulted run found other bytes in unit 16 than calibration did
    # (same programs, same places): the unit goes back to what this run saw.
    live_initial = bytearray(initial)
    live_initial[16:24] = bytes(range(0xA0, 0xA8))
    live_events = _live_program_events(ns, bytes(live_initial), writes, 1)
    image = bytearray(live_initial)
    image[16:24] = bytes((writes[0][2] >> (8 * i)) & 0xFF for i in range(8))

    record = ns["_apply_mram_adjacent_torn_word"](
        1, image, set(), live_events=live_events, live_erases=[]
    )

    assert record["mode"] == "untouched" and record["write_index"] == 1
    assert bytes(image[16:24]) == bytes(range(0xA0, 0xA8))


def test_adjacent_outcome_needs_the_program_trace_on_a_live_cut(tmp_path: Path) -> None:
    initial = bytes((0x20 + i) & 0xFF for i in range(_ADJ_SIZE))
    storage = bytearray(initial)
    ns = _adjacent_namespace(tmp_path, storage, _adjacent_trace(), [], "untouched")
    ns["program_trace_file_path"] = str(tmp_path / "absent.csv")

    with pytest.raises(Exception, match="requires the calibration program trace"):
        ns["_apply_mram_adjacent_torn_word"](1, bytearray(initial), set())


def _debug_adjacent_namespace(tmp_path, cut_mode, cut, recorded="missing"):
    """The debug replay's cut step over a memory model double at a live cut.

    ``recorded`` is what the report row says about the adjoining program: a
    mapping, None for a row that records none, or "missing" when the replay
    was given no record at all.
    """
    import json as _json
    from types import SimpleNamespace

    initial = bytes((0x20 + i) & 0xFF for i in range(_ADJ_SIZE))
    writes = _adjacent_trace()
    storage = bytearray(initial)
    ns = _adjacent_namespace(tmp_path, storage, writes, [], cut_mode)
    plain = _adjacent_namespace(tmp_path, storage, writes, [], cut_mode, adjacent=False)
    live_image, live_marks = _replay_cut(plain, storage, initial, cut)

    # What the model exports after the faulted run, in its own text format.
    events = _live_program_events(ns, initial, writes, cut)
    text = "\n".join(
        "{}:{}:{}:{}:{}:{}:{}".format(
            e["write_index"], e["offset"], e["program_width"], e["intended_bytes"],
            e["pre_program_bytes"], e["post_program_bytes"], "1" if e["faulted"] else "0",
        )
        for e in events
    )
    expected_file = tmp_path / "debug_expected_state.json"
    if recorded != "missing":
        expected_file.write_text(_json.dumps({"mram_torn_word_adjacent": recorded}))
    wanted = {
        "parse_mram_program_trace", "parse_call_context_map", "_program_bytes_hex",
        "_apply_live_mram_adjacent_torn_word", "_debug_run_cut_segment",
    }
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    selected = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in selected} == wanted
    ns.update(
        {
            "json": _json,
            "fmt_u32": lambda value: "0x{:08X}".format(value),
            "to_py_bytes": bytes,
            "to_clr_bytes": bytes,
            "debug_mode": True,
            "debug_expected_state_file": str(expected_file) if recorded != "missing" else "",
            # A debug replay runs the cut under its recorded single mode, with
            # no list to draw from and no calibration traces.
            "mram_torn_word_choices": [],
            "program_trace_file_path": "",
            "backend": {
                "kind": "mram",
                "bus_base": _ADJ_BASE,
                "backend_sysbus_name": "sysbus.mram",
                "data": SimpleNamespace(
                    Size=_ADJ_SIZE, EraseFill=0xFF, ProgramTraceToString=lambda: text
                ),
            },
            "_debug_run_cut_segment_live": lambda *args, **kwargs: (
                {
                    "flash": bytes(live_image),
                    "uncorrectable_offsets": list(live_marks),
                    "uncorrectable_addresses": [],
                },
                {"fault_address": 0},
            ),
        }
    )
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"), ns, ns)
    return ns, initial, bytes(live_image), list(live_marks)


@pytest.mark.parametrize("stop_at_this_cut", [False, True])
def test_debug_replay_applies_the_neighbour_the_report_row_records(
    tmp_path: Path, stop_at_this_cut: bool
) -> None:
    # The row was made under a list the reloaded profile does not have: its
    # neighbour is `untouched`, whatever a draw from another list would give.
    recorded = {
        "address": "0x{:08X}".format(_ADJ_BASE + 16), "mode": "untouched",
        "width": 8, "write_index": 1,
    }
    ns, initial, live_image, live_marks = _debug_adjacent_namespace(
        tmp_path, "programmed", 1, recorded=recorded
    )

    snapshot, _meta = ns["_debug_run_cut_segment"](
        0, 1, "w", None, stop_at_this_cut=stop_at_this_cut
    )

    image = bytes(snapshot["flash"])
    assert image[16:24] == initial[16:24]  # back to what it held before its program
    assert image[:16] + image[24:] == live_image[:16] + live_image[24:]
    assert snapshot["uncorrectable_offsets"] == live_marks == []
    assert ns["_adjacent_torn_word_record"] == recorded


def test_debug_replay_of_a_row_without_a_neighbour_changes_nothing(tmp_path: Path) -> None:
    # A pair exists in the replayed run, but the row records none (its own run
    # had an erase between the two programs): the snapshot stays as cut.
    ns, _initial, live_image, live_marks = _debug_adjacent_namespace(
        tmp_path, "programmed", 1, recorded=None
    )
    snapshot, _meta = ns["_debug_run_cut_segment"](0, 1, "w", None)
    assert bytes(snapshot["flash"]) == live_image
    assert snapshot["uncorrectable_offsets"] == live_marks
    assert ns["_adjacent_torn_word_record"] is None

    # The first program has no program before it, in any run.
    first, _initial, first_image, _marks = _debug_adjacent_namespace(
        tmp_path, "programmed", 0, recorded=None
    )
    snapshot, _meta = first["_debug_run_cut_segment"](0, 0, "w", None, stop_at_this_cut=True)
    assert bytes(snapshot["flash"]) == first_image


def test_debug_replay_refuses_a_record_its_run_does_not_reproduce(tmp_path: Path) -> None:
    elsewhere = {
        "address": "0x{:08X}".format(_ADJ_BASE + 64), "mode": "untouched",
        "width": 8, "write_index": 1,
    }
    ns, *_rest = _debug_adjacent_namespace(tmp_path, "programmed", 1, recorded=elsewhere)
    with pytest.raises(Exception, match="has no program 1 at .* to tear"):
        ns["_debug_run_cut_segment"](0, 1, "w", None)

    missing, *_rest = _debug_adjacent_namespace(tmp_path, "programmed", 1)
    with pytest.raises(Exception, match="needs the report row's record"):
        missing["_debug_run_cut_segment"](0, 1, "w", None)


def _adjacent_campaign_report(tmp_path: Path):
    """A report of the handled example run with the adjacent mode: w[0] plain, w[1] with a neighbour."""
    import json as _json

    import yaml

    source = ROOT / "examples" / "mram_ecc_record_recovery" / "profile_handled.yaml"
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    data["platform"] = str((ROOT / data["platform"]).resolve())
    data["bootloader"]["elf"] = str((ROOT / data["bootloader"]["elf"]).resolve())
    for name, rel in list((data.get("images") or {}).items()):
        data["images"][name] = str((ROOT / rel).resolve())
    # The run was made with --torn-word-mode untouched,programmed; the
    # profile's own list holds neither the cut's mode nor a neighbour mode.
    data["fault_sweep"]["mram_torn_word"] = ["uncorrectable", "half"]
    data["fault_sweep"]["mram_torn_word_adjacent"] = True
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    adjacent = {"address": "0x10100200", "mode": "untouched", "width": 8, "write_index": 1}

    def row(point, record):
        entry = {
            "fault_at": point, "fault_type": "w", "fault_injected": True,
            "boot_outcome": "success", "boot_slot": "exec", "signals": {},
            "mram_torn_word": "programmed",
        }
        if record is not None:
            entry["mram_torn_word_adjacent"] = record
        return entry

    report = tmp_path / "report.json"
    report.write_text(
        _json.dumps(
            {
                "profile": data["name"],
                "profile_path": str(profile_path),
                "runtime_sweep_results": [row(0, None), row(1, adjacent)],
            }
        ),
        encoding="utf-8",
    )
    return profile_path, report, adjacent


def test_replay_target_of_an_adjacent_campaign_carries_the_rows_record(tmp_path: Path) -> None:
    import json as _json

    from debug_point import build_debug_robot_vars, resolve_debug_target

    _profile_path, report, adjacent = _adjacent_campaign_report(tmp_path)

    for point, record in (("0", None), ("1", adjacent)):
        target = resolve_debug_target(report=report, point=point, repo_root=ROOT)
        fault_sweep = target.profile.fault_sweep
        assert fault_sweep.mram_torn_word == "programmed"  # also what an export names
        assert not fault_sweep.mram_torn_word_choices
        robot_vars, _base = build_debug_robot_vars(
            target, repo_root=ROOT, stop_at="recovery-reset", port=3333,
            ready_file=tmp_path / "run{}".format(point) / "ready.json", timeout_s=30,
        )
        values = dict(item.split(":", 1) for item in robot_vars)
        assert values["MRAM_TORN_WORD"] == "programmed"
        assert not values.get("MRAM_TORN_WORD_CHOICES")
        assert values["MRAM_TORN_WORD_ADJACENT"] == "true"
        expected = _json.loads(Path(values["DEBUG_EXPECTED_STATE_FILE"]).read_text())
        assert expected["mram_torn_word_adjacent"] == record


def test_reproduction_block_of_an_adjacent_campaign_resolves_to_its_row_or_is_refused(
    tmp_path: Path,
) -> None:
    import json as _json

    import export_repro
    from debug_point import DebugError, resolve_debug_target
    from report_points import reproduction

    profile_path, report, adjacent = _adjacent_campaign_report(tmp_path)
    rows = _json.loads(report.read_text(encoding="utf-8"))["runtime_sweep_results"]
    block = _json.dumps(reproduction(rows[1]))
    assert _json.loads(block) == {"FAULT_POINTS_CSV": "1", "FAULT_TYPE_CSV": "w"}

    # With its report the block is the row: the same record, the same mode.
    by_point = resolve_debug_target(report=report, point="1", repo_root=ROOT)
    by_block = resolve_debug_target(report=report, reproduction=block, repo_root=ROOT)
    assert by_block.row == by_point.row
    assert by_block.row["mram_torn_word_adjacent"] == adjacent
    assert by_block.profile.fault_sweep.mram_torn_word == "programmed"
    # So the offline export of it is refused like the point selector's.
    for selector in ({"point": "1"}, {"reproduction": block}):
        target = export_repro.resolve_export_target(report=report, repo_root=ROOT, **selector)
        with pytest.raises(export_repro.ExportReproError, match="without the emulator"):
            export_repro.reconstruct_persistent_state(target, repo_root=ROOT, renode_test="")

    # Without a row nothing records the adjoining program: no replay, no bundle.
    with pytest.raises(DebugError, match="without its report row"):
        resolve_debug_target(reproduction=block, profile=profile_path, repo_root=ROOT)
    with pytest.raises(export_repro.ExportReproError, match="cannot export .* without its report row"):
        export_repro.resolve_export_target(
            reproduction=block, profile=profile_path, repo_root=ROOT
        )
    # A block the report holds no row for.
    other = _json.dumps({"FAULT_POINTS_CSV": "3", "FAULT_TYPE_CSV": "w"})
    with pytest.raises(DebugError, match="without its report row"):
        resolve_debug_target(report=report, reproduction=other, repo_root=ROOT)


def test_offline_export_of_an_adjacent_row_is_refused_without_the_emulator(tmp_path: Path) -> None:
    from types import SimpleNamespace

    import export_repro

    target = SimpleNamespace(
        row={"mram_torn_word_adjacent": {"mode": "untouched", "write_index": 1}},
        point_name="w[1]",
        pre_recovery_state=None,
        checkpoint_snapshot=None,
    )
    original = export_repro._decode_preloaded_state_from_target
    export_repro._decode_preloaded_state_from_target = lambda *_a, **_k: None
    try:
        with pytest.raises(export_repro.ExportReproError, match="without the emulator"):
            export_repro.reconstruct_persistent_state(
                target, repo_root=ROOT, renode_test="", report_data={}
            )
    finally:
        export_repro._decode_preloaded_state_from_target = original


def _adjacent_example_profile(tmp_path: Path, **fault_sweep):
    """The handled MRAM example with the adjacent mode on, loaded from a temp copy."""
    import yaml

    from profile_loader import load_profile

    source = ROOT / "examples" / "mram_ecc_record_recovery" / "profile_handled.yaml"
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    data["platform"] = str((ROOT / data["platform"]).resolve())
    data["bootloader"]["elf"] = str((ROOT / data["bootloader"]["elf"]).resolve())
    for name, rel in list((data.get("images") or {}).items()):
        data["images"][name] = str((ROOT / rel).resolve())
    data["fault_sweep"]["mram_torn_word"] = ["untouched", "uncorrectable"]
    data["fault_sweep"]["mram_torn_word_adjacent"] = True
    data["fault_sweep"].update(fault_sweep)
    path = tmp_path / "adjacent_profile.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return load_profile(path, repo_root=ROOT)


def _override_args(**values):
    import argparse

    args = argparse.Namespace(
        torn_word_mode=None, rotation_count=None, rotation_index=None,
        evaluation_mode=None, robot_var=[], no_trace_replay=False,
    )
    for key, value in values.items():
        setattr(args, key, value)
    return args


@pytest.mark.parametrize(
    ("overrides", "eval_mode", "message"),
    [
        # --evaluation-mode state is applied after the profile was validated.
        ({"evaluation_mode": "state"}, "state", "requires evaluation mode 'execute'"),
        # --torn-word-mode with one mode replaces the profile's list.
        ({"torn_word_mode": ["untouched"]}, "execute", "the effective setting is a single mode"),
    ],
)
def test_adjacent_mode_is_checked_on_the_effective_settings(
    tmp_path: Path, overrides, eval_mode, message
) -> None:
    from audit_bootloader import _apply_cli_profile_overrides, _validate_pre_calibration_profile
    from profile_loader import ProfileError

    profile = _adjacent_example_profile(tmp_path)
    args = _override_args(**overrides)
    _apply_cli_profile_overrides(profile, args, ROOT)
    assert profile.fault_sweep.mram_torn_word_adjacent is True

    with pytest.raises(ProfileError, match=message):
        _validate_pre_calibration_profile(
            profile, ROOT, eval_mode=eval_mode, strict=False, args=args
        )


def test_adjacent_mode_refuses_distinct_state_selection_and_state_claims(
    tmp_path: Path,
) -> None:
    from fault_plan import CalibrationInputs, build_fault_plan
    from profile_loader import ProfileError

    # Three 8-byte programs, two of them to the same unit: the computed state
    # of every cut is the same, and only the adjacent outcome tells them apart.
    initial = (ROOT / "examples" / "mram_ecc_record_recovery" / "initial_mram.bin").read_bytes()
    trace = tmp_path / "program_trace.csv"
    _write_program_trace_csv(
        trace, initial, [(1, 0x200, 0, 8), (2, 0x200, 0, 8), (3, 0x208, 0, 8)]
    )
    calibration = CalibrationInputs(max_writes=3, program_trace_file=str(trace))

    with pytest.raises(ProfileError, match="distinct_states is not supported with fault_sweep.mram_torn_word_adjacent"):
        build_fault_plan(
            _adjacent_example_profile(tmp_path, sweep_strategy="distinct_states"),
            calibration,
            repo_root=ROOT,
        )

    plan = build_fault_plan(_adjacent_example_profile(tmp_path), calibration, repo_root=ROOT)
    assert plan.fault_points == [0, 1, 2]
    assert plan.first_cut_states_summary is None

    plain = _adjacent_example_profile(tmp_path, mram_torn_word_adjacent=False)
    assert build_fault_plan(plain, calibration, repo_root=ROOT).first_cut_states_summary is not None

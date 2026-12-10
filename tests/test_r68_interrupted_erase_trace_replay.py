# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Tests for Round 68 item 375: interrupted_erase trace replay."""

from __future__ import annotations

import ast
import json
import os
import shutil
import struct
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

from fault_types import TRACE_REPLAY_FAULT_TYPES, TRACE_REPLAY_WIRE_CODES  # noqa: E402
from recovery_state import (  # noqa: E402
    PersistentState,
    apply_completed_operation,
    apply_interrupted_operation,
    merge_operation_traces,
)
from renode_runner import _is_trace_replay_batch  # noqa: E402
from sweep import _is_trace_replay_execute_batch  # noqa: E402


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
            (isinstance(node, ast.FunctionDef) and node.name in names)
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


# ---------------------------------------------------------------------------
# Unit tests
# ---------------------------------------------------------------------------


def test_interrupted_erase_registered_for_trace_replay() -> None:
    assert "interrupted_erase" in TRACE_REPLAY_FAULT_TYPES
    assert "e" in TRACE_REPLAY_WIRE_CODES
    ns = _load_runtime_symbols({"_TRACE_REPLAY_SUPPORTED_FAULT_TYPES"}, {})
    assert "e" in ns["_TRACE_REPLAY_SUPPORTED_FAULT_TYPES"]

    # Both batch detectors accept erase-only and mixed write+erase batches.
    assert _is_trace_replay_batch(
        trace_file=None,
        trace_file_bin=None,
        erase_trace_file="erases.csv",
        fault_types_list=["e", "e"],
    )
    assert _is_trace_replay_batch(
        trace_file="writes.csv",
        trace_file_bin=None,
        erase_trace_file="erases.csv",
        fault_types_list=["w", "e"],
    )
    assert _is_trace_replay_execute_batch(
        trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin="erases.bin",
        fault_types_list=["e"],
    )
    assert _is_trace_replay_execute_batch(
        trace_file="writes.csv",
        trace_file_bin=None,
        erase_trace_file="erases.csv",
        fault_types_list=["w", "e"],
    )


def test_load_erase_trace_bin_data_decodes_triples(tmp_path: Path) -> None:
    bin_path = tmp_path / "erases.bin"
    bin_path.write_bytes(
        struct.pack("<III", 0, 0x1000, 0x1000) + struct.pack("<III", 4, 0x2000, 0x1000)
    )
    ns = _load_runtime_symbols({"_load_erase_trace_bin_data"}, {})
    entries = ns["_load_erase_trace_bin_data"](str(bin_path))
    assert entries == [(0x1000, 0, 0x1000), (0x2000, 4, 0x1000)]

    bad_path = tmp_path / "bad.bin"
    bad_path.write_bytes(b"\x00" * 7)
    with pytest.raises(ValueError, match="multiple of 12"):
        ns["_load_erase_trace_bin_data"](str(bad_path))


@pytest.mark.parametrize(
    ("backend_kind", "erase_fill", "torn_mode", "explicit_flash_torn"),
    [
        ("fast", 0xFF, "half", False),
        ("fast", 0xFF, "untouched", True),
        ("fast", 0xFF, "programmed", True),
        ("fast", 0xFF, "partial_bits", True),
        ("mram", 0x00, "half", False),
        ("mram", 0x00, "corrupted", False),
        ("mram", 0x00, "uncorrectable", False),
    ],
)
def test_build_trace_replay_erase_snapshot_matches_recovery_state_oracle(
    backend_kind: str,
    erase_fill: int,
    torn_mode: str,
    explicit_flash_torn: bool,
) -> None:
    """_build_trace_replay_erase_snapshot matches apply_interrupted_operation byte-for-byte."""
    flash_size = 64
    page_size = 16
    base_addr = 0x10000000
    initial = bytearray(range(flash_size))
    storage = bytearray(initial)

    write_trace = [
        (1, 0, 0x11223344, 4),
        (2, 16, 0x55667788, 4),
        (3, 32, 0xAABBCCDD, 4),
        (4, 48, 0x13572468, 4),
    ]
    # Interleaved erases, including two consecutive erases at writes_at_this_point == 2.
    erase_trace = [
        (0, 1, 16),   # erase 0 after write 1
        (16, 2, 16),  # erase 1 after write 2
        (32, 2, 16),  # erase 2 after write 2 (same boundary, later in source order)
        (48, 4, 16),  # erase 3 after write 4
    ]

    class FakeBackendData:
        ProgramUnitSize = 4

    env = {
        "backend": {"kind": backend_kind, "data": FakeBackendData(), "bus_base": base_addr},
        "trace_data_loaded": list(write_trace),
        "erase_trace_loaded": list(erase_trace),
        "torn_word": torn_mode if explicit_flash_torn else "fixed",
        "torn_word_seed": 7,
        "torn_word_explicit": explicit_flash_torn,
        "mram_torn_word": torn_mode,
        "mram_torn_word_seed": 7,
        "PersistentState": PersistentState,
        "apply_interrupted_operation": apply_interrupted_operation,
        "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
        "to_py_bytes": lambda b: bytes(b),
        "to_clr_bytes": lambda b: bytes(b),
        "_program_bytes_hex": lambda b: bytes(b).hex(),
        "_validated_writeback_trace": lambda evs: list(evs),
        "_replay_storage_read_bytes": lambda off, sz: bytes(storage[off : off + sz]),
        "_replay_storage_write_bytes": lambda off, data: storage.__setitem__(
            slice(off, off + len(data)), data
        ),
        "_get_calibration_op_pc": lambda ft, idx: "0x000010{:02X}".format(idx) if ft == "e" else None,
        "_get_calibration_op_call_context": lambda ft, idx: "erase_fn+0x4" if ft == "e" else None,
        "_snapshot_mram_uncorrectable_offsets": lambda: [],
    }
    ns = _load_runtime_symbols(
        {
            "_trace_replay_erase_region",
            "_trace_replay_write_value",
            "_deferred_mram_erase_replay_fault_evidence",
            "_recovery_model_backend_kind",
            "_recovery_model_program_unit",
            "_recovery_model_erase_torn_word",
            "_build_trace_replay_erase_snapshot",
        },
        env,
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

    for cut_idx in range(len(erase_trace)):
        storage[:] = initial
        (
            _clr,
            snap_bytes,
            injected,
            fault_addr,
            actual_erases,
            uncorr_offsets,
            uncorr_addrs,
            mram_ev,
            _writes_applied,
        ) = ns["_build_trace_replay_erase_snapshot"](
            cut_idx, "e", base_addr, flash_size, page_size, erase_fill
        )
        assert injected is True
        assert actual_erases == cut_idx
        assert fault_addr == base_addr + erase_trace[cut_idx][0]
        assert bytes(storage) == bytes(snap_bytes)

        # Compare against the recovery_state oracle.
        oracle = PersistentState.from_bytes(bytes(initial), name="nvm", base_address=base_addr)
        expected_state = None
        for op in merged_ops:
            if op["kind"] == "erase" and op["operation_index"] == cut_idx:
                expected_state = apply_interrupted_operation(
                    oracle,
                    op,
                    fault_type="e",
                    backend_kind=backend_kind,
                    torn_word_mode=torn_mode,
                    erase_fill=erase_fill,
                    corruption_seed=7,
                    page_size=page_size,
                    program_unit=4,
                )
                break
            oracle = apply_completed_operation(oracle, op, erase_fill=erase_fill)
        assert expected_state is not None
        assert bytes(snap_bytes) == bytes(expected_state.region("nvm").materialize())
        expected_uncorr = sorted(int(off) for _r, off in expected_state.uncorrectable_words)
        assert uncorr_offsets == expected_uncorr
        if backend_kind == "mram":
            assert mram_ev is not None
            assert mram_ev["operation_kind"] == "erase"
            assert mram_ev["selected_erase_index"] == cut_idx
            assert mram_ev["backend_erase_index"] == cut_idx + 1
            assert mram_ev["fault_pc"] == f"0x000010{cut_idx:02X}"
            assert mram_ev["fault_call_context"] == "erase_fn+0x4"
            if torn_mode == "uncorrectable":
                assert mram_ev["word_marked_uncorrectable"] is True
                assert len(uncorr_addrs) == page_size // 4
        else:
            assert mram_ev is None

    # Out-of-range erase index produces fault_injected=False with all ops applied cleanly.
    storage[:] = initial
    _clr, snap_bytes, injected, fault_addr, actual_erases, uncorr_offsets, _ua, mram_ev, _wa = (
        ns["_build_trace_replay_erase_snapshot"](
            len(erase_trace), "e", base_addr, flash_size, page_size, erase_fill
        )
    )
    assert injected is False
    assert fault_addr == 0
    assert actual_erases == len(erase_trace)
    assert mram_ev is None
    oracle = PersistentState.from_bytes(bytes(initial), name="nvm", base_address=base_addr)
    for op in merged_ops:
        oracle = apply_completed_operation(oracle, op, erase_fill=erase_fill)
    assert snap_bytes == bytes(oracle.region("nvm").materialize())


def test_erase_only_trace_and_native_fallback() -> None:
    """Erase-only traces (zero writes) replay cleanly and native replay defers 'e' to Python."""
    flash_size = 32
    base_addr = 0x10000000
    storage = bytearray([0xAA] * flash_size)

    class FakeBackendData:
        ProgramUnitSize = 4

    env = {
        "backend": {"kind": "fast", "data": FakeBackendData(), "bus_base": base_addr},
        "trace_data_loaded": [],
        "erase_trace_loaded": [(0, 0, 16), (16, 0, 16)],
        "torn_word": "fixed",
        "torn_word_seed": 0,
        "torn_word_explicit": False,
        "mram_torn_word": "half",
        "mram_torn_word_seed": 0,
        "_TRACE_REPLAY_SUPPORTED_FAULT_TYPES": frozenset(("w", "e")),
        "_base_fault_type_code": lambda ft: str(ft).split(":", 1)[0],
        "PersistentState": PersistentState,
        "apply_interrupted_operation": apply_interrupted_operation,
        "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
        "to_py_bytes": lambda b: bytes(b),
        "to_clr_bytes": lambda b: bytes(b),
        "_program_bytes_hex": lambda b: bytes(b).hex(),
        "_replay_storage_read_bytes": lambda off, sz: bytes(storage[off : off + sz]),
        "_replay_storage_write_bytes": lambda off, data: storage.__setitem__(
            slice(off, off + len(data)), data
        ),
    }
    ns = _load_runtime_symbols(
        {
            "_trace_replay_erase_region",
            "_trace_replay_write_value",
            "_deferred_mram_erase_replay_fault_evidence",
            "_recovery_model_backend_kind",
            "_recovery_model_program_unit",
            "_recovery_model_erase_torn_word",
            "_build_trace_replay_erase_snapshot",
            "run_trace_replay_fault_native",
        },
        env,
    )
    assert ns["run_trace_replay_fault_native"](0, fault_type="e") is None
    _clr, snap_bytes, injected, fault_addr, actual_erases, _uo, _ua, _ev, writes_applied = (
        ns["_build_trace_replay_erase_snapshot"](1, "e", base_addr, flash_size, 16, 0xFF)
    )
    assert injected is True
    assert writes_applied == 0
    assert actual_erases == 1
    assert fault_addr == base_addr + 16
    # Page 0 fully erased (0xFF), page 1 half-erased (first 8 bytes 0xFF, last 8 bytes 0xAA).
    assert snap_bytes == bytes([0xFF] * 16 + [0xFF] * 8 + [0xAA] * 8)


def _erase_cut_states(
    backend_data: Any,
    backend_kind: str,
    initial: bytes,
    erase_trace: List[tuple],
    *,
    erase_fill: int,
    page_size: int,
    mram_torn_word: str = "half",
    torn_word: str = "fixed",
    torn_word_explicit: bool = False,
    seed: int = 11,
) -> tuple:
    """Rebuild erase cut 0 through both runtime paths that compute it from traces.

    Returns ``((bytes, marks) from _build_trace_replay_erase_snapshot,
    (bytes, marks) from _computed_erase_cross_check_state)``.
    """
    base_addr = 0x10000000
    storage = bytearray(initial)
    env = {
        "backend": {"kind": backend_kind, "data": backend_data, "bus_base": base_addr},
        "trace_data_loaded": [],
        "erase_trace_loaded": list(erase_trace),
        "torn_word": torn_word,
        "torn_word_seed": seed,
        "torn_word_explicit": torn_word_explicit,
        "mram_torn_word": mram_torn_word,
        "mram_torn_word_seed": seed,
        "tracking_start_address_config": 0,
        "PersistentState": PersistentState,
        "apply_interrupted_operation": apply_interrupted_operation,
        "apply_completed_operation": apply_completed_operation,
        "merge_operation_traces": merge_operation_traces,
        "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
        "to_py_bytes": lambda b: bytes(b),
        "to_clr_bytes": lambda b: bytes(b),
        "_program_bytes_hex": lambda b: bytes(b).hex(),
        "_validated_writeback_trace": lambda evs: list(evs),
        "_replay_storage_read_bytes": lambda off, sz: bytes(storage[off : off + sz]),
        "_replay_storage_write_bytes": lambda off, data: storage.__setitem__(
            slice(off, off + len(data)), data
        ),
        "_replay_storage_geometry": lambda: (base_addr, len(initial), page_size, erase_fill),
        "_replay_cross_check_expected_traces": lambda: ([], list(erase_trace)),
        "reload_images_cached": lambda: storage.__setitem__(slice(0, len(initial)), initial),
        "_hash_bypass_active": False,
        "_clear_mram_uncorrectable_words": lambda: None,
        "_snapshot_mram_uncorrectable_offsets": lambda: [],
        "_require_mram_uncorrectable_support": lambda: None,
        "_require_torn_word_support": lambda: None,
    }
    ns = _load_runtime_symbols(
        {
            "_trace_replay_erase_region",
            "_trace_replay_write_value",
            "_deferred_mram_erase_replay_fault_evidence",
            "_recovery_model_backend_kind",
            "_recovery_model_program_unit",
            "_recovery_model_erase_torn_word",
            "_build_trace_replay_erase_snapshot",
            "_computed_erase_cross_check_state",
        },
        env,
    )
    out = ns["_build_trace_replay_erase_snapshot"](
        0, "e", base_addr, len(initial), page_size, erase_fill
    )
    assert out[2] is True
    replayed = (bytes(out[1]), list(out[5]))
    computed_state = ns["_computed_erase_cross_check_state"](0, "e")
    computed = (
        bytes(computed_state.region("nvm").materialize()),
        sorted(int(off) for _region, off in computed_state.uncorrectable_words),
    )
    return replayed, computed


def _nvmemory_corrupted_word(word: bytes, erase_index: int, word_offset: int, seed: int) -> bytes:
    """NVMemory.ApplyCorruptedTornWord, transcribed from NVMemoryController.cs."""
    out = bytearray(word)
    total_bits = len(out) * 8
    state = seed if seed != 0 else 0x5A3C96A5
    state ^= (erase_index * 2654435761) & 0xFFFFFFFF
    state ^= (word_offset * 2246822519) & 0xFFFFFFFF
    if state == 0:
        state = 0x9E3779B9
    state = (state * 1103515245 + 12345) & 0xFFFFFFFF
    flip_count = min(total_bits, 3 + state % 3)
    flipped = [False] * total_bits
    for _ in range(flip_count):
        state = (state * 1103515245 + 12345) & 0xFFFFFFFF
        bit = state % total_bits
        while flipped[bit]:
            bit = (bit + 1) % total_bits
        flipped[bit] = True
        out[bit // 8] ^= 1 << (bit % 8)
    return bytes(out)


def test_erase_cut_on_an_nvmemory_backend_uses_its_word_size() -> None:
    """NVMemory declares WordSize and no ProgramUnitSize; its erase cut works in WordSize units."""

    class NVMemory:
        WordSize = 8
        EnforceWordWriteSemantics = True

    assert not hasattr(NVMemory, "ProgramUnitSize")
    initial = bytes((0x20 + i) & 0xFF for i in range(64))
    erase_trace = [(0, 0, 32)]
    seed = 11

    # NVMemory.ApplyTornEraseToStorage, "uncorrectable": bytes stay, every
    # WordSize unit of the span is marked.
    for result in _erase_cut_states(
        NVMemory(), "mram", initial, erase_trace,
        erase_fill=0x00, page_size=32, mram_torn_word="uncorrectable", seed=seed,
    ):
        assert result == (initial, [0, 8, 16, 24])

    # "corrupted": the span is filled with EraseFill, then each WordSize unit
    # gets 3 to 5 bit flips seeded by the one-based erase index and the unit
    # offset.
    expected = bytearray(initial)
    for unit in range(0, 32, 8):
        expected[unit : unit + 8] = _nvmemory_corrupted_word(b"\x00" * 8, 1, unit, seed)
    for result in _erase_cut_states(
        NVMemory(), "mram", initial, erase_trace,
        erase_fill=0x00, page_size=32, mram_torn_word="corrupted", seed=seed,
    ):
        assert result == (bytes(expected), [])


def test_erase_cut_on_cfiflash_leaves_the_sector_as_the_peripheral_does() -> None:
    """CFIFlash.CompleteErase changes bytes only in programmed, erased and partial_bits modes."""

    class CFIFlash:
        ProgramUnitSize = 4
        TornWordMode = "fixed"

    class NRF52NVMC:
        ProgramUnitSize = 4

    initial = bytes((0x20 + i) & 0xFF for i in range(64))
    erase_trace = [(0, 0, 32)]
    erased_sector = b"\xFF" * 32 + initial[32:]
    half_erased = b"\xFF" * 16 + initial[16:]

    cases = [
        # torn_word not set in the profile: CFIFlash runs its default, fixed,
        # whatever mram_torn_word says.
        ({"mram_torn_word": "half"}, initial),
        ({"mram_torn_word": "erased"}, initial),
        ({"torn_word": "fixed", "torn_word_explicit": True}, initial),
        ({"torn_word": "untouched", "torn_word_explicit": True}, initial),
        ({"torn_word": "programmed", "torn_word_explicit": True}, erased_sector),
    ]
    for kwargs, expected in cases:
        for result in _erase_cut_states(
            CFIFlash(), "fast", initial, erase_trace,
            erase_fill=0xFF, page_size=32, **kwargs
        ):
            assert result == (expected, []), kwargs

    # Every other flash backend erases the first half of the span in fixed mode.
    for kwargs in ({"mram_torn_word": "half"}, {"torn_word": "fixed", "torn_word_explicit": True}):
        for result in _erase_cut_states(
            NRF52NVMC(), "fast", initial, erase_trace,
            erase_fill=0xFF, page_size=32, **kwargs
        ):
            assert result == (half_erased, []), kwargs


def test_recovery_model_helpers_describe_the_backend_once_for_every_caller() -> None:
    def helpers(kind: str, data: Any, **overrides: Any) -> Dict[str, Any]:
        env = {
            "backend": {"kind": kind, "data": data},
            "torn_word": "fixed",
            "torn_word_seed": 3,
            "torn_word_explicit": False,
            "mram_torn_word": "half",
            "mram_torn_word_seed": 5,
        }
        env.update(overrides)
        return _load_runtime_symbols(
            {
                "_recovery_model_backend_kind",
                "_recovery_model_program_unit",
                "_recovery_model_erase_torn_word",
            },
            env,
        )

    CFIFlash = type("CFIFlash", (), {"ProgramUnitSize": 4})
    NVMemory = type("NVMemory", (), {"WordSize": 8})
    Tracker = type("MappedMRAMTracker", (), {"ProgramUnitSize": 16, "WordSize": 8})
    Plain = type("NRF52NVMC", (), {})

    assert helpers("fast", CFIFlash())["_recovery_model_backend_kind"]() == "cfi"
    assert helpers("fast", Plain())["_recovery_model_backend_kind"]() == "fast"
    assert helpers("mram", NVMemory())["_recovery_model_backend_kind"]() == "mram"
    assert helpers("slow", NVMemory())["_recovery_model_backend_kind"]() == "mram"

    assert helpers("mram", NVMemory())["_recovery_model_program_unit"]() == 8
    assert helpers("mram", Tracker())["_recovery_model_program_unit"]() == 16
    assert helpers("fast", Plain())["_recovery_model_program_unit"]() == 4

    assert helpers("mram", NVMemory())["_recovery_model_erase_torn_word"]() == ("half", 5)
    assert helpers("fast", Plain())["_recovery_model_erase_torn_word"]() == ("half", 5)
    assert helpers("fast", CFIFlash())["_recovery_model_erase_torn_word"]() == ("fixed", 3)
    assert helpers(
        "fast", Plain(), torn_word="programmed", torn_word_explicit=True
    )["_recovery_model_erase_torn_word"]() == ("programmed", 3)

    # Every runtime function that hands a backend kind or program unit to the
    # recovery-state model takes it from these helpers.
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    called: Dict[str, set] = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            called[node.name] = {
                inner.func.id
                for inner in ast.walk(node)
                if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name)
            }
    for function_name in (
        "_build_trace_replay_erase_snapshot",
        "_computed_erase_cross_check_state",
        "run_recovery_state_search",
        "run_recovery_state_search_worker",
    ):
        assert "_recovery_model_backend_kind" in called[function_name], function_name
        assert "_recovery_model_program_unit" in called[function_name], function_name
    assert "_recovery_model_program_unit" in called["_state_search_boot_state"]


# ---------------------------------------------------------------------------
# Real-Renode E2E test (runs in CI runtime-self-update-e2e; auto-skipped if no Renode)
# ---------------------------------------------------------------------------

_COPY_FIRMWARE_LD = """\
ENTRY(Reset_Handler)
SECTIONS
{
    .vectors 0x1000C000 : { KEEP(*(.vectors)) }
    .text : { *(.text*) *(.rodata*) }
    .journal 0x10000000 : { KEEP(*(.journal)) }
    /DISCARD/ : { *(.comment) *(.ARM.exidx*) *(.ARM.attributes) }
}
"""

_COPY_PLATFORM_REPL = """\
cpu: CPU.CortexM @ sysbus
    cpuType: "cortex-m4"
    nvic: nvic

nvic: IRQControllers.NVIC @ sysbus 0xE000E000
    -> cpu@0

bootrom: Memory.MappedMemory @ sysbus 0x00000000
    size: 0x2000

flash: Memory.MappedMemory @ sysbus 0x10000000
    size: 0x10000

sram: Memory.MappedMemory @ sysbus 0x20000000
    size: 0x2000

faultFlash: Miscellaneous.NRF52NVMC @ sysbus 0x4001E000
    Flash: flash
    FlashBaseAddress: 0x10000000
    FlashSize: 0x10000
    EraseFill: 0xFF
    PageSize: 4096
"""

_COPY_FIRMWARE_C = """\
#include <stdint.h>

#define REG32(addr) (*(volatile uint32_t *)(addr))
#define NVMC_CONFIG     REG32(0x4001E504u)
#define NVMC_ERASEPAGE  REG32(0x4001E508u)
#define SCB_VTOR        REG32(0xE000ED08u)

#define FLASH_BASE      0x10000000u
#define STAGING_BASE    0x1000C000u
#define PAGE_SIZE       0x1000u
#define NUM_PAGES       12u
#define COMMIT_ADDR     0x1000F000u
#define COMMIT_MAGIC    0xC0FFEE42u
#define BOOT_MARKER     REG32(0x20000040u)
#define RECOVERED_PAGES REG32(0x20000044u)
#define BOOTED_MAGIC    0xB007C0DEu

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

__attribute__((used, section(".journal")))
static const uint32_t initial_pages[4] = {
    0x11111111u, 0x22222222u, 0x33333333u, 0x44444444u,
};

void Fault_Handler(void) {
    for (;;) { __asm__ volatile("wfi"); }
}

void Default_Handler(void) {
    for (;;) { __asm__ volatile("wfi"); }
}

__attribute__((noinline)) static void program_word(uint32_t addr, uint32_t value) {
    NVMC_CONFIG = 1u;
    __asm__ volatile("b 1f\\n1:");
    REG32(addr) = value;
    NVMC_CONFIG = 0u;
}

static void burn_cycles(uint32_t count) {
    volatile uint32_t acc = 0u;
    for (uint32_t i = 0u; i < count; ++i) {
        acc += (i ^ 0x5Au);
    }
}

void Reset_Handler(void) {
    /* On a boot where page 0 has already been touched or committed, perform quick
     * recovery check without repeating the long copy loop. */
    if (REG32(COMMIT_ADDR) == COMMIT_MAGIC || REG32(FLASH_BASE) != 0x11111111u) {
        uint32_t valid = 0u;
        for (uint32_t p = 0u; p < NUM_PAGES; ++p) {
            uint32_t w = REG32(FLASH_BASE + p * PAGE_SIZE);
            if (w == (0xA5A50000u | p)) {
                valid += 1u;
            }
        }
        RECOVERED_PAGES = valid;
        SCB_VTOR = STAGING_BASE;
        BOOT_MARKER = BOOTED_MAGIC;
        for (;;) { __asm__ volatile("wfi"); }
    }

    /* Long copy-style operation: 12 page erases paired with 12 page programs,
     * with heavy CPU work between operations so live Phase 1 is much slower than
     * trace replay. */
    for (uint32_t p = 0u; p < NUM_PAGES; ++p) {
        uint32_t page_addr = FLASH_BASE + p * PAGE_SIZE;
        burn_cycles(180000u);
        NVMC_CONFIG = 2u;
        NVMC_ERASEPAGE = page_addr;
        NVMC_CONFIG = 0u;
        burn_cycles(40000u);
        program_word(page_addr, 0xA5A50000u | p);
    }
    program_word(COMMIT_ADDR, COMMIT_MAGIC);
    RECOVERED_PAGES = NUM_PAGES;
    SCB_VTOR = STAGING_BASE;
    BOOT_MARKER = BOOTED_MAGIC;
    for (;;) { __asm__ volatile("wfi"); }
}
"""


def _strip_row_timing(row: Dict[str, Any]) -> Dict[str, Any]:
    cleaned = {}
    skip_top = {
        "boot_time_breakdown",
        "trace_replay_cross_check",
        "boot_role",
        "debug_trailer",
    }
    skip_sig = {
        "phase1_ms",
        "phase2_ms",
        "reload_ms",
        "replay_ms",
        "reset_ms",
        "setup_ms",
        "emulation_ms",
        "total_ms",
        "p2_iters",
        "trace_replay_mode",
        "erase_fault_mode",
        "mram_torn_word_mode",
        "wall_time_breakdown",
        "phase2_elapsed_s",
        "phase2_wall_time_breakdown",
        "phase2_first_persistent_read",
        "phase2_emulated_s",
        "phase2_instructions",
        "phase2_iters",
        "phase2_stop_reason",
    }
    for k, v in row.items():
        if k in skip_top:
            continue
        if k == "signals" and isinstance(v, dict):
            cleaned[k] = {
                sk: sv
                for sk, sv in v.items()
                if sk not in skip_sig and not sk.startswith("phase1_")
            }
        else:
            cleaned[k] = v
    return cleaned


@pytest.mark.skipif(
    not _renode_e2e_available(),
    reason="requires real Renode (RENODE_TEST/renode-test) and arm-none-eabi-gcc",
)
def test_e2e_item375_erase_trace_replay_matches_live_and_speeds_up_chunk(tmp_path: Path) -> None:
    """Proves Item 375 tests 1 (identical rows + passing cross-checks) and 2 (erase chunk within 20% of program chunk)."""
    build_dir = tmp_path / "fx"
    build_dir.mkdir()
    (build_dir / "platform.repl").write_text(_COPY_PLATFORM_REPL, encoding="utf-8")
    (build_dir / "firmware.ld").write_text(_COPY_FIRMWARE_LD, encoding="utf-8")
    (build_dir / "firmware.c").write_text(_COPY_FIRMWARE_C, encoding="utf-8")
    elf = build_dir / "firmware.elf"
    rom_bin = build_dir / "bootrom.bin"
    journal_bin = build_dir / "journal.bin"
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
        ["arm-none-eabi-objcopy", "-O", "binary", "-R", ".journal", str(elf), str(rom_bin)],
        check=True,
    )
    subprocess.run(
        ["arm-none-eabi-objcopy", "-O", "binary", "-j", ".journal", str(elf), str(journal_bin)],
        check=True,
    )
    profile_path = tmp_path / "copy_erase_replay.yaml"
    profile_path.write_text(
        textwrap.dedent(
            f"""\
            schema_version: 1
            name: copy_erase_replay
            platform: {build_dir / 'platform.repl'}
            flash_backend: faultFlash
            bootloader:
              elf: {elf}
              entry: 0x1000C000
            memory:
              sram: {{ start: 0x20000000, end: 0x20002000 }}
              write_granularity: 4
              page_size: 0x1000
              slots:
                exec: {{ base: 0x10000000, size: 0xC000 }}
                staging: {{ base: 0x1000C000, size: 0x4000 }}
            images:
              exec: {journal_bin}
              staging: {rom_bin}
            success_criteria:
              vtor_in_slot: staging
              marker_address: 0x20000040
              marker_value: 0xB007C0DE
            fault_sweep:
              mode: runtime
              evaluation_mode: execute
              fault_types: [power_loss, interrupted_erase]
              max_writes: auto
              max_writes_cap: 64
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
            "16",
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

    if rep_replay["verdict"] != rep_live["verdict"]:
        bad_rows = [
            {
                "point_id": r.get("point_id"),
                "fault_type": r.get("fault_type"),
                "fault_at": r.get("fault_at"),
                "boot_outcome": r.get("boot_outcome"),
                "error": r.get("error"),
                "cross_check": r.get("trace_replay_cross_check"),
            }
            for r in rep_replay.get("runtime_sweep_results") or []
            if r.get("boot_outcome") == "infrastructure_error"
            or (r.get("trace_replay_cross_check") or {}).get("matched") is False
        ]
        pytest.fail(
            f"verdict mismatch: replay={rep_replay['verdict']!r} vs live={rep_live['verdict']!r}\n"
            f"cross_check_summary={rep_replay['summary']['runtime_sweep'].get('trace_replay_cross_check')}\n"
            f"bad_rows={json.dumps(bad_rows, indent=2)}"
        )

    # Cross-checks must have executed and passed for both program and erase cuts.
    cc = rep_replay["summary"]["runtime_sweep"]["trace_replay_cross_check"]
    assert cc["status"] == "passed"
    assert cc["checked"] >= 4
    assert cc["matched"] == cc["checked"]

    replay_erase_rows = {
        int(r["fault_at"]): r
        for r in rep_replay["runtime_sweep_results"]
        if r.get("fault_type") == "e"
    }
    live_erase_rows = {
        int(r["fault_at"]): r
        for r in rep_live["runtime_sweep_results"]
        if r.get("fault_type") == "e"
    }
    assert len(replay_erase_rows) == 8
    assert set(replay_erase_rows) == set(live_erase_rows)

    for idx in sorted(replay_erase_rows):
        rr = replay_erase_rows[idx]
        lr = live_erase_rows[idx]
        assert rr["signals"].get("trace_replay_mode") == "python"
        assert rr["boot_outcome"] == lr["boot_outcome"]
        assert rr["fault_class"] == lr["fault_class"]
        assert rr["fault_address"] == lr["fault_address"]
        assert rr["fault_snapshot"] == lr["fault_snapshot"]
        assert _strip_row_timing(rr) == _strip_row_timing(lr), (
            f"replayed erase cut {idx} differed from live execute row"
        )

    # Item 375 Test 2: non-cross-checked erase cut times are within 20% of program cut times
    # (and strictly faster than live erase execution).
    replay_prog_ms = [
        int(r["signals"]["total_ms"])
        for r in rep_replay["runtime_sweep_results"]
        if r.get("fault_type") == "w" and "trace_replay_cross_check" not in r
    ]
    replay_erase_ms = [
        int(r["signals"]["total_ms"])
        for r in rep_replay["runtime_sweep_results"]
        if r.get("fault_type") == "e" and "trace_replay_cross_check" not in r
    ]
    assert len(replay_prog_ms) == len(replay_erase_ms) >= 4
    prog_sum = max(1, sum(replay_prog_ms))
    erase_sum = sum(replay_erase_ms)
    # Allow a tiny absolute slack (150ms total across 6 cuts) for CI jitter on very fast boots.
    assert erase_sum <= prog_sum * 1.20 + 150, (
        f"expected replayed erase chunk ({erase_sum}ms) within 20% of program chunk ({prog_sum}ms)"
    )

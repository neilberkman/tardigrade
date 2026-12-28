# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""A MappedMRAMTracker is an MRAM backend whatever its sysbus name is.

The backend kind selects both how the sweep resets the peripheral between
cuts and which function computes the word an interrupted program leaves
behind, so the torn-word table below is evaluated for a tracker registered
as ``tracker``: first the kind the sweep resolves, then the trace replay and
the computed recovery state that kind selects.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RUNTIME = SCRIPTS / "run_runtime_fault_sweep.py"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from recovery_state import PersistentState, apply_interrupted_operation  # noqa: E402


def _runtime_functions(names, namespace):
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    wanted = set(names)
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in selected} == wanted
    module = ast.Module(body=selected, type_ignores=[])
    exec(compile(module, str(RUNTIME), "exec"), namespace, namespace)
    return namespace


class MappedMRAMTracker:
    """Stand-in with the model's class name and the members the sweep reads."""

    ProgramUnitSize = 4
    EraseFill = 0x00
    MramTornWordMode = "half"
    PerWriteAccurate = True


class NVMemory:
    EnforceWordWriteSemantics = True
    WordSize = 8


class NVMemoryController:
    Nvm = NVMemory()
    Flash = None


class OTPMemory:
    pass


class NRF52NVMC:
    Flash = object()
    MramTornWordMode = "half"


class _Machine:
    def __init__(self, peripherals):
        self._peripherals = peripherals

    def __getitem__(self, name):
        return self._peripherals[name]


class _Monitor:
    def __init__(self, flash_backend, peripheral):
        self._variables = {"flash_backend": flash_backend, "nvm_controller": ""}
        name = flash_backend
        if not name.startswith("sysbus."):
            name = "sysbus." + name
        self.Machine = _Machine({name: peripheral})

    def GetVariable(self, name):
        return self._variables.get(name, "")


def _resolve_kind(flash_backend, peripheral):
    namespace = {
        "monitor": _Monitor(flash_backend, peripheral),
        "get_optional_var": lambda name, default="": default,
        "log": lambda message: None,
    }
    _runtime_functions(("resolve_backend",), namespace)
    return namespace["resolve_backend"]()["kind"]


def _replay_functions():
    return _runtime_functions(("_trace_replay_mram_torn_value",), {})


def test_tracker_kind_does_not_depend_on_its_sysbus_name():
    for name in ("tracker", "sysbus.tracker", "images_tracker", "mramTracker", "mram"):
        assert _resolve_kind(name, MappedMRAMTracker()) == "mram", name
    # Other models also select their own runtime path.
    assert _resolve_kind("nvm", NVMemory()) == "mram"
    assert _resolve_kind("mram", NVMemory()) == "mram"
    assert _resolve_kind("nvm_ctrl", NVMemoryController()) == "slow"
    assert _resolve_kind("faultFlash", NRF52NVMC()) == "fast"
    assert _resolve_kind("otp", object()) == "fast"
    assert _resolve_kind("fuses", OTPMemory()) == "otp"


# (mode, erase fill, word size, bytes before the program, intended bytes,
#  bytes the documentation says the interrupted word holds, uncorrectable mark)
# docs/writing-profiles.md, "MRAM torn-word mode".
_OLD4, _NEW4 = "11223344", "a1b2c3d4"
_OLD8, _NEW8 = "1122334455667788", "a1b2c3d4e5f60718"
_OLD16 = "00112233445566778899aabbccddeeff"
_NEW16 = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
TORN_WORD_TABLE = [
    # half: lower half new, upper half EraseFill.
    ("half", 0x00, 4, _OLD4, _NEW4, "a1b20000", False),
    ("half", 0xFF, 4, _OLD4, _NEW4, "a1b2ffff", False),
    ("half", 0x00, 8, _OLD8, _NEW8, "a1b2c3d400000000", False),
    ("half", 0xFF, 8, _OLD8, _NEW8, "a1b2c3d4ffffffff", False),
    ("half", 0x00, 16, _OLD16, _NEW16, "0f1e2d3c4b5a69780000000000000000", False),
    ("half", 0xFF, 16, _OLD16, _NEW16, "0f1e2d3c4b5a6978ffffffffffffffff", False),
    ("half", 0x00, 2, "1122", "a1b2", "a100", False),
    ("half", 0xFF, 2, "1122", "a1b2", "a1ff", False),
    # half_retain: lower half new, upper half as before the program.
    ("half_retain", 0x00, 4, _OLD4, _NEW4, "a1b23344", False),
    ("half_retain", 0xFF, 4, _OLD4, _NEW4, "a1b23344", False),
    ("half_retain", 0x00, 8, _OLD8, _NEW8, "a1b2c3d455667788", False),
    ("half_retain", 0xFF, 16, _OLD16, _NEW16, "0f1e2d3c4b5a69788899aabbccddeeff", False),
    # untouched: the word as it was before the program.
    ("untouched", 0x00, 4, _OLD4, _NEW4, _OLD4, False),
    ("untouched", 0xFF, 8, _OLD8, _NEW8, _OLD8, False),
    ("untouched", 0x00, 16, _OLD16, _NEW16, _OLD16, False),
    # erased: EraseFill throughout.
    ("erased", 0x00, 4, _OLD4, _NEW4, "00000000", False),
    ("erased", 0xFF, 4, _OLD4, _NEW4, "ffffffff", False),
    ("erased", 0x00, 8, _OLD8, _NEW8, "0000000000000000", False),
    ("erased", 0xFF, 16, _OLD16, _NEW16, "ff" * 16, False),
    # programmed: the full intended word.
    ("programmed", 0x00, 4, _OLD4, _NEW4, _NEW4, False),
    ("programmed", 0xFF, 8, _OLD8, _NEW8, _NEW8, False),
    ("programmed", 0x00, 16, _OLD16, _NEW16, _NEW16, False),
    # uncorrectable: the word as it was, marked unreadable.
    ("uncorrectable", 0x00, 4, _OLD4, _NEW4, _OLD4, True),
    ("uncorrectable", 0xFF, 8, _OLD8, _NEW8, _OLD8, True),
    ("uncorrectable", 0x00, 16, _OLD16, _NEW16, _OLD16, True),
]


@pytest.mark.parametrize(
    "mode,erase_fill,width,old_hex,new_hex,expected_hex,marked", TORN_WORD_TABLE
)
def test_interrupted_word_on_plain_name_tracker(
    mode, erase_fill, width, old_hex, new_hex, expected_hex, marked
):
    old, new, expected = (bytes.fromhex(text) for text in (old_hex, new_hex, expected_hex))
    assert len(old) == len(new) == len(expected) == width
    offset = 2 * width

    kind = _resolve_kind("tracker", MappedMRAMTracker())
    assert kind == "mram"

    # Trace replay in the sweep.
    replayed = _replay_functions()["_trace_replay_mram_torn_value"](
        int.from_bytes(new, "little"),
        width,
        erase_fill,
        mode=mode,
        previous_value=int.from_bytes(old, "little"),
        seed=0,
        write_index=3,
        offset=offset,
    )
    assert replayed.to_bytes(width, "little").hex() == expected_hex

    # Computed recovery state (state search and the erase cross-check).
    image = bytearray(b"\x5a" * (4 * width))
    image[offset:offset + width] = old
    state = PersistentState.from_bytes(image, name="nvm", base_address=0x10100000)
    computed = apply_interrupted_operation(
        state,
        {
            "kind": "write",
            "write_index": 3,
            "offset": offset,
            "value": int.from_bytes(new, "little"),
            "width": width,
        },
        fault_type="w",
        backend_kind=kind,
        torn_word_mode=mode,
        erase_fill=erase_fill,
        program_unit=width,
    )
    assert bytes(computed.read("nvm", offset, width)).hex() == expected_hex
    assert bytes(computed.read("nvm", 0, offset)) == b"\x5a" * offset
    assert (("nvm", offset) in set(computed.uncorrectable_words)) is marked


# (seed, one-based write index, storage offset, intended bytes, bytes left by
#  the live MappedMRAMTracker). Recorded from the fixture's profile_modes sweep
#  under Renode 1.17.0, where the live cross-check matched for both cuts.
CORRUPTED_TABLE = [
    (5, 41, 0x9C, "1c41668b", "0c41a68b"),
    (5, 50, 0xC0, "5a7fa4c9", "5e5facc9"),
]


@pytest.mark.parametrize("seed,write_index,offset,new_hex,expected_hex", CORRUPTED_TABLE)
@pytest.mark.parametrize("erase_fill", [0x00, 0xFF])
def test_corrupted_word_on_plain_name_tracker(
    erase_fill, seed, write_index, offset, new_hex, expected_hex
):
    new, expected = bytes.fromhex(new_hex), bytes.fromhex(expected_hex)
    width = len(new)
    old = bytes(width)
    flipped = sum(bin(a ^ b).count("1") for a, b in zip(new, expected))
    assert 3 <= flipped <= 5

    kind = _resolve_kind("tracker", MappedMRAMTracker())
    assert kind == "mram"

    replayed = _replay_functions()["_trace_replay_mram_torn_value"](
        int.from_bytes(new, "little"),
        width,
        erase_fill,
        mode="corrupted",
        previous_value=int.from_bytes(old, "little"),
        seed=seed,
        write_index=write_index,
        offset=offset,
    )
    assert replayed.to_bytes(width, "little").hex() == expected_hex

    state = PersistentState.from_bytes(
        bytearray(0x100), name="nvm", base_address=0x10100000
    )
    computed = apply_interrupted_operation(
        state,
        {
            "kind": "write",
            "write_index": write_index,
            "offset": offset,
            "value": int.from_bytes(new, "little"),
            "width": width,
        },
        fault_type="w",
        backend_kind=kind,
        torn_word_mode="corrupted",
        erase_fill=erase_fill,
        corruption_seed=seed,
        program_unit=width,
    )
    assert bytes(computed.read("nvm", offset, width)).hex() == expected_hex
    assert not set(computed.uncorrectable_words)

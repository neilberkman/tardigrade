# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from pathlib import Path
import sys

import pytest


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from recovery_state import (
    PersistentState,
    RegionState,
    RecoveryStateComputer,
    RecoveryStateError,
    apply_completed_operation,
    apply_interrupted_operation,
    completed_writes_before_cut,
    merge_operation_traces,
)


def write(index=1, offset=0, value=0x44332211, width=4):
    return {
        "kind": "write",
        "write_index": index,
        "offset": offset,
        "value": value,
        "width": width,
    }


def erase(index=1, offset=0, size=8, writes_at=0):
    return {
        "kind": "erase",
        "erase_index": index,
        "offset": offset,
        "erase_size": size,
        "writes_at_this_point": writes_at,
    }


def raw(state):
    return state.materialize()["nvm"]


def test_merge_operation_traces_puts_erases_at_their_write_boundary():
    operations = merge_operation_traces(
        [write(1, 0), write(2, 4)],
        [erase(1, 8, 4, writes_at=0), erase(2, 12, 4, writes_at=1)],
    )

    assert [(op["kind"], op["operation_index"]) for op in operations] == [
        ("erase", 0),
        ("write", 0),
        ("erase", 1),
        ("write", 1),
    ]
    assert [op["sequence"] for op in operations] == list(range(4))


def test_merge_operation_traces_accepts_full_width_hex_values():
    operations = merge_operation_traces(
        [write(value="0xFFFFFF01")],
        [],
    )
    assert operations[0]["value"] == 0xFFFFFF01


def test_merge_operation_traces_preserves_one_wide_program_operation():
    intended = bytes.fromhex("00112233445566778899aabbccddeeff")
    completed = bytes.fromhex("ffeeddccbbaa99887766554433221100")
    operations = merge_operation_traces(
        [
            write(
                value=int.from_bytes(intended, "little"),
                width=16,
            )
            | {"completed_value": int.from_bytes(completed, "little")}
        ],
        [],
    )

    assert len(operations) == 1
    assert operations[0]["width"] == 16
    assert operations[0]["value"] == int.from_bytes(intended, "little")
    state = PersistentState.from_bytes(b"\xAA" * 16)
    assert raw(apply_completed_operation(state, operations[0])) == completed


@pytest.mark.parametrize("width", [0, 3, (1 << 20) + 1])
def test_merge_operation_traces_rejects_invalid_program_width(width):
    with pytest.raises(RecoveryStateError, match="positive, bounded power of two"):
        merge_operation_traces([write(width=width)], [])


def test_merge_operation_traces_rejects_ambiguous_order():
    with pytest.raises(RecoveryStateError, match="strictly increasing"):
        merge_operation_traces([write(1), write(1, 4)], [])


def test_a_write_cut_follows_exactly_its_index_in_completed_writes():
    # No bound applies: an index past any write limit still names its own write.
    for cut_index in (0, 1, 255, 256, 19684):
        assert completed_writes_before_cut("write", cut_index) == cut_index
        assert completed_writes_before_cut("WRITE", cut_index, [3, 9]) == cut_index


def test_an_erase_cut_follows_the_writes_its_erase_recorded():
    counts = [0, 0, 6, 6, 10]
    assert [
        completed_writes_before_cut("erase", cut_index, counts)
        for cut_index in range(len(counts))
    ] == counts
    # Keyed by the one-based erase number, as a trace with erase_index has it.
    assert completed_writes_before_cut("erase", 2, {1: 0, 3: 6}) == 6
    with pytest.raises(RecoveryStateError, match="no erase at zero-based index 5"):
        completed_writes_before_cut("erase", 5, counts)
    with pytest.raises(RecoveryStateError, match="no erase at zero-based index 1"):
        completed_writes_before_cut("erase", 1, {1: 0, 3: 6})
    with pytest.raises(RecoveryStateError, match="no erase at zero-based index 0"):
        completed_writes_before_cut("erase", 0)


@pytest.mark.parametrize(
    "cut_kind, cut_index, message",
    [
        ("write", -1, "non-negative"),
        ("erase", -1, "non-negative"),
        ("program", 0, "write or erase"),
    ],
)
def test_completed_writes_before_cut_rejects_what_is_not_a_cut(
    cut_kind, cut_index, message
):
    with pytest.raises(RecoveryStateError, match=message):
        completed_writes_before_cut(cut_kind, cut_index, [0])


def test_completed_writes_before_cut_agrees_with_the_merged_device_order():
    writes = [write(index=index, offset=4 * index) for index in range(1, 7)]
    erases = [
        erase(index=1, offset=64, writes_at=0),
        erase(index=2, offset=72, writes_at=0),
        erase(index=3, offset=80, writes_at=2),
        erase(index=4, offset=88, writes_at=2),
        erase(index=5, offset=96, writes_at=6),
    ]
    operations = merge_operation_traces(writes, erases)
    counts = [item["writes_at_this_point"] for item in erases]

    assert len(operations) == len(writes) + len(erases)
    for position, operation in enumerate(operations):
        writes_before = sum(
            1 for earlier in operations[:position] if earlier["kind"] == "write"
        )
        assert (
            completed_writes_before_cut(
                operation["kind"], operation["operation_index"], counts
            )
            == writes_before
        )


def test_completed_operations_replay_write_and_erase_and_clear_ecc_marks():
    state = PersistentState.from_bytes(
        bytes(range(16)), uncorrectable_words=(0, 8)
    )
    state = apply_completed_operation(state, write(offset=0), erase_fill=0xEE)
    state = apply_completed_operation(state, erase(offset=8, size=4), erase_fill=0xEE)

    assert raw(state) == b"\x11\x22\x33\x44\x04\x05\x06\x07" + b"\xEE" * 4 + bytes(range(12, 16))
    assert state.uncorrectable_words == frozenset()


def test_derived_state_fast_path_matches_fully_validated_state():
    alpha = bytes((index & 0xFF) for index in range(8192))
    beta = b"\xA5" * 8192
    original = PersistentState(
        [
            RegionState.from_bytes("alpha", 0x1000, alpha),
            RegionState.from_bytes("beta", 0x4000, beta),
        ],
        uncorrectable_words=(
            ("alpha", 4095),
            ("alpha", 8191),
            ("beta", 7),
        ),
        persistent_values={"epoch": b"\x07"},
    )

    updated = original.write_many(
        "alpha",
        ((4095, b"\x11\x22"), (8190, b"\x33\x44")),
        clear_ranges=((4095, 2), (8190, 2)),
    )
    expected_alpha = bytearray(alpha)
    expected_alpha[4095:4097] = b"\x11\x22"
    expected_alpha[8190:8192] = b"\x33\x44"
    expected = PersistentState(
        [
            RegionState.from_bytes("alpha", 0x1000, expected_alpha),
            RegionState.from_bytes("beta", 0x4000, beta),
        ],
        uncorrectable_words=(("beta", 7),),
        persistent_values={"epoch": b"\x07"},
    )

    assert updated.materialize() == expected.materialize()
    assert updated.uncorrectable_words == expected.uncorrectable_words
    assert updated.persistent_values == expected.persistent_values
    assert updated.identity() == expected.identity()
    assert updated.region("beta") is original.region("beta")
    assert original.materialize()["alpha"] == alpha


@pytest.mark.parametrize(
    ("mode", "expected", "marked"),
    [
        ("half", b"\x11\x22\xEE\xEE", False),
        ("half_retain", b"\x11\x22\x30\x40", False),
        ("untouched", b"\x10\x20\x30\x40", False),
        ("erased", b"\xEE\xEE\xEE\xEE", False),
        ("programmed", b"\x11\x22\x33\x44", False),
        ("uncorrectable", b"\x10\x20\x30\x40", True),
    ],
)
def test_mram_power_loss_modes(mode, expected, marked):
    state = PersistentState.from_bytes(b"\x10\x20\x30\x40")
    result = apply_interrupted_operation(
        state,
        write(),
        backend_kind="mram",
        torn_word_mode=mode,
        erase_fill=0xEE,
    )

    assert raw(result) == expected
    assert (("nvm", 0) in result.uncorrectable_words) is marked


def test_mram_corrupted_mode_matches_deterministically_and_changes_data():
    state = PersistentState.from_bytes(b"\x10\x20\x30\x40")
    one = apply_interrupted_operation(
        state,
        write(),
        backend_kind="mram",
        torn_word_mode="corrupted",
        corruption_seed=0x1234,
    )
    two = apply_interrupted_operation(
        state,
        write(),
        backend_kind="mram",
        torn_word_mode="corrupted",
        corruption_seed=0x1234,
    )

    assert raw(one) == raw(two)
    assert raw(one) != b"\x11\x22\x33\x44"


@pytest.mark.parametrize(
    ("mode", "expected", "marked"),
    [
        ("half", bytes(range(8)) + b"\xEE" * 8, False),
        ("half_retain", bytes(range(8)) + bytes(range(0xA8, 0xB0)), False),
        ("untouched", bytes(range(0xA0, 0xB0)), True),
        ("erased", b"\xEE" * 16, False),
        ("programmed", bytes(range(16)), False),
        ("uncorrectable", bytes(range(0xA0, 0xB0)), True),
        ("corrupted", None, False),
    ],
)
def test_mram_power_loss_modes_apply_to_one_16_byte_program(
    mode, expected, marked
):
    before = bytes(range(0xA0, 0xB0))
    intended = bytes(range(16))
    state = PersistentState.from_bytes(
        before, uncorrectable_words=(0,)
    )
    result = apply_interrupted_operation(
        state,
        write(value=int.from_bytes(intended, "little"), width=16),
        backend_kind="mram",
        torn_word_mode=mode,
        erase_fill=0xEE,
        corruption_seed=0x1234,
    )

    if mode == "corrupted":
        assert raw(result) != intended
        assert 3 <= sum(
            (left ^ right).bit_count()
            for left, right in zip(raw(result), intended)
        ) <= 5
    else:
        assert raw(result) == expected
    assert (("nvm", 0) in result.uncorrectable_words) is marked


# Uncorrectable marks after a power-loss program cut of one MRAM unit, as
# CustomMemoryFaultTracker, MappedMRAMTracker and NVMemory leave them: only an
# untouched cut keeps a mark the unit already carried, only an uncorrectable
# cut sets one, every other mode rewrites the unit and drops it.
MRAM_PROGRAM_CUT_MARK_ON_CUT_UNIT = {
    "half": {"marked_before": False, "clean_before": False},
    "half_retain": {"marked_before": False, "clean_before": False},
    "untouched": {"marked_before": True, "clean_before": False},
    "erased": {"marked_before": False, "clean_before": False},
    "programmed": {"marked_before": False, "clean_before": False},
    "uncorrectable": {"marked_before": True, "clean_before": True},
    "corrupted": {"marked_before": False, "clean_before": False},
}


@pytest.mark.parametrize("mode", sorted(MRAM_PROGRAM_CUT_MARK_ON_CUT_UNIT))
@pytest.mark.parametrize("marked_before", [True, False])
def test_mram_program_cut_marks_follow_the_peripheral_models(mode, marked_before):
    before = bytes(range(0xA0, 0xB8))
    marks = [16] + ([8] if marked_before else [])
    state = PersistentState.from_bytes(before, uncorrectable_words=marks)
    result = apply_interrupted_operation(
        state,
        write(offset=8, value=0x0706050403020100, width=8),
        backend_kind="mram",
        torn_word_mode=mode,
        erase_fill=0xEE,
        corruption_seed=0x1234,
    )

    expected_on_cut_unit = MRAM_PROGRAM_CUT_MARK_ON_CUT_UNIT[mode][
        "marked_before" if marked_before else "clean_before"
    ]
    assert (("nvm", 8) in result.uncorrectable_words) is expected_on_cut_unit
    # A mark on another unit is never touched by the cut.
    assert ("nvm", 16) in result.uncorrectable_words
    if mode == "untouched":
        assert raw(result) == before


@pytest.mark.parametrize(
    ("mode", "expected_marks"),
    [
        # Units 8 and 12 are the first half of the erased span, 16 and 20 the
        # second half, 28 lies outside it.
        ("untouched", {8, 20, 28}),
        ("erased", {28}),
        ("programmed", {28}),
        ("corrupted", {28}),
        ("half", {20, 28}),
        ("half_retain", {20, 28}),
        ("uncorrectable", {8, 12, 16, 20, 28}),
    ],
)
def test_mram_erase_cut_marks_follow_the_peripheral_models(mode, expected_marks):
    state = PersistentState.from_bytes(
        bytes(range(32)), uncorrectable_words=(8, 20, 28)
    )
    result = apply_interrupted_operation(
        state,
        erase(offset=8, size=16),
        fault_type="interrupted_erase",
        backend_kind="mram",
        torn_word_mode=mode,
        erase_fill=0xEE,
        corruption_seed=0x1234,
        program_unit=4,
    )

    assert {offset for _region, offset in result.uncorrectable_words} == expected_marks


def test_multi_sector_atomicity_clears_marks_in_the_erased_half_and_neighbor_quarter():
    state = PersistentState.from_bytes(
        bytes(range(48)), uncorrectable_words=(8, 20, 24, 28, 40)
    )
    result = apply_interrupted_operation(
        state,
        erase(offset=8, size=16),
        fault_type="multi_sector_atomicity",
        backend_kind="mram",
        torn_word_mode="uncorrectable",
        erase_fill=0xEE,
        program_unit=4,
    )

    # Half of the span [8, 16) and a quarter of the next span [24, 28) are erased.
    assert {offset for _region, offset in result.uncorrectable_words} == {20, 28, 40}
    assert raw(result)[8:16] == b"\xEE" * 8
    assert raw(result)[24:28] == b"\xEE" * 4


def test_flash_untouched_program_cut_clears_the_mark_like_the_flash_model():
    # STM32L4FlashController clears the double-word's mark on every program
    # cut except an uncorrectable one.
    before = bytes(range(0xA0, 0xB0))
    for mode, marked in (("untouched", False), ("fixed", False), ("uncorrectable", True)):
        state = PersistentState.from_bytes(before, uncorrectable_words=(8,))
        result = apply_interrupted_operation(
            state,
            write(offset=8, value=0, width=8),
            backend_kind="fast",
            torn_word_mode=mode,
        )
        assert raw(result) == before
        assert (("nvm", 8) in result.uncorrectable_words) is marked, mode


def test_flash_power_loss_leaves_target_write_untouched():
    state = PersistentState.from_bytes(b"\x10\x20\x30\x40")
    result = apply_interrupted_operation(state, write(), backend_kind="flash")
    assert raw(result) == raw(state)


@pytest.mark.parametrize(
    ("fault_type", "predicate"),
    [
        ("bit_corruption", lambda before, after: after[:4] not in (before[:4], b"\x00" * 4)),
        ("silent_write_failure", lambda before, after: after[:4] == b"\x00" * 4 and after[4:] == before[4:]),
        ("write_rejection", lambda before, after: after == before),
        ("driver_error", lambda before, after: after == before),
        ("write_disturb", lambda before, after: after[:4] == b"\x00" * 4 and after[4:8] != before[4:8]),
        ("wear_leveling_corruption", lambda before, after: after[:4] != before[:4] and after != before),
    ],
)
def test_computed_write_fault_types(fault_type, predicate):
    before = b"\xFF" * 16
    state = PersistentState.from_bytes(before)
    result = apply_interrupted_operation(
        state,
        write(offset=0, value=0),
        fault_type=fault_type,
        corruption_seed=7,
        page_size=16,
    )
    assert predicate(before, raw(result))


@pytest.mark.parametrize(
    ("mode", "expected", "marks"),
    [
        ("half", b"\xEE" * 4 + b"\x04\x05\x06\x07", frozenset()),
        ("half_retain", b"\xEE" * 4 + b"\x04\x05\x06\x07", frozenset()),
        ("untouched", bytes(range(8)), frozenset()),
        ("erased", b"\xEE" * 8, frozenset()),
        ("programmed", b"\xEE" * 8, frozenset()),
        ("uncorrectable", bytes(range(8)), frozenset((("nvm", 0), ("nvm", 4)))),
    ],
)
def test_interrupted_erase_modes(mode, expected, marks):
    state = PersistentState.from_bytes(bytes(range(8)))
    result = apply_interrupted_operation(
        state,
        erase(size=8),
        fault_type="interrupted_erase",
        backend_kind="mram",
        torn_word_mode=mode,
        erase_fill=0xEE,
        program_unit=4,
    )

    assert raw(result) == expected
    assert result.uncorrectable_words == marks


@pytest.mark.parametrize(
    ("mode", "completes"),
    [
        ("fixed", False),
        ("half", False),
        ("half_retain", False),
        ("untouched", False),
        ("uncorrectable", False),
        ("corrupted", False),
        ("erased", True),
        ("programmed", True),
    ],
)
def test_cfi_interrupted_erase_changes_bytes_only_in_modes_cfiflash_implements(
    mode, completes
):
    # CFIFlash.CompleteErase fills the sector for programmed and erased,
    # applies partial_bits, and otherwise leaves bytes alone; it has no
    # uncorrectable marks.
    before = bytes(range(16))
    state = PersistentState.from_bytes(before)
    result = apply_interrupted_operation(
        state,
        erase(size=8),
        fault_type="interrupted_erase",
        backend_kind="cfi",
        torn_word_mode=mode,
        erase_fill=0xFF,
        corruption_seed=7,
        program_unit=4,
    )

    assert raw(result) == (b"\xFF" * 8 + before[8:] if completes else before)
    assert result.uncorrectable_words == frozenset()


def test_cfi_partial_bits_erase_matches_the_other_flash_backends():
    state = PersistentState.from_bytes(bytes(range(16)))
    kwargs = dict(
        fault_type="interrupted_erase",
        torn_word_mode="partial_bits",
        erase_fill=0xFF,
        corruption_seed=7,
        program_unit=4,
    )
    cfi = apply_interrupted_operation(state, erase(size=8), backend_kind="cfi", **kwargs)
    fast = apply_interrupted_operation(state, erase(size=8), backend_kind="fast", **kwargs)
    assert raw(cfi) == raw(fast)
    assert raw(cfi)[:8] not in (bytes(range(8)), b"\xFF" * 8)


def test_corrupted_erase_is_deterministic_and_not_plain_erased_fill():
    state = PersistentState.from_bytes(bytes(range(8)))
    one = apply_interrupted_operation(
        state,
        erase(size=8),
        fault_type="interrupted_erase",
        torn_word_mode="corrupted",
        erase_fill=0xEE,
        corruption_seed=9,
        program_unit=4,
    )
    two = apply_interrupted_operation(
        state,
        erase(size=8),
        fault_type="interrupted_erase",
        torn_word_mode="corrupted",
        erase_fill=0xEE,
        corruption_seed=9,
        program_unit=4,
    )
    assert raw(one) == raw(two)
    assert raw(one) != b"\xEE" * 8


def test_multi_sector_atomicity_erases_half_target_and_quarter_neighbor():
    state = PersistentState.from_bytes(bytes(range(16)))
    result = apply_interrupted_operation(
        state,
        erase(offset=0, size=8),
        fault_type="multi_sector_atomicity",
        erase_fill=0xEE,
    )
    assert raw(result) == b"\xEE" * 4 + bytes(range(4, 8)) + b"\xEE" * 2 + bytes(range(10, 16))


def test_identity_includes_all_regions_uncorrectable_words_and_persistent_values():
    baseline = PersistentState.from_bytes(b"abcd")
    same = PersistentState.from_bytes(b"abcd")
    marked = PersistentState.from_bytes(b"abcd", uncorrectable_words=(0,))
    valued = PersistentState.from_bytes(
        b"abcd", persistent_values={"latch": b"1"}
    )

    assert baseline.identity() == same.identity()
    assert baseline.identity() != marked.identity()
    assert baseline.identity() != valued.identity()


def test_state_identity_preserves_character_octets_from_ironpython():
    raw_bytes = bytes(range(256))
    expected = PersistentState.from_bytes(
        raw_bytes, persistent_values={"otp": raw_bytes[::-1]}
    )
    # IronPython returns one character per octet from zlib and base64.
    restored = PersistentState.from_bytes(
        raw_bytes.decode("latin-1"),
        persistent_values={"otp": raw_bytes[::-1].decode("latin-1")},
    )
    assert restored.identity() == expected.identity()


def test_identity_changes_only_the_merkle_path_for_a_write():
    state = PersistentState.from_bytes(b"a" * 4096 + b"b" * 4096)
    changed = state.write("nvm", 4096, b"Z")

    assert state.region().levels[0][0] == changed.region().levels[0][0]
    assert state.region().levels[0][1] != changed.region().levels[0][1]
    assert state.identity() != changed.identity()


def test_recovery_state_computer_cuts_before_each_operation_and_advances_prefix():
    state = PersistentState.from_bytes(b"\xFF" * 8)
    operations = merge_operation_traces(
        [write(1, 0, 0xAAAAAAAA), write(2, 4, 0xBBBBBBBB)], []
    )
    candidates = list(RecoveryStateComputer(state, operations).iter_cut_states())

    assert raw(candidates[0][1]) == b"\xFF" * 8
    assert raw(candidates[1][1]) == b"\xAA" * 4 + b"\xFF" * 4
    assert raw(RecoveryStateComputer(state, operations).final_state()) == b"\xAA" * 4 + b"\xBB" * 4


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("fixed", b"\xEE" * 4 + bytes(range(4, 8))),
        ("untouched", bytes(range(8))),
        ("programmed", b"\xEE" * 8),
        ("partial_bits", None),
    ],
)
def test_recovery_state_computer_computes_erase_first_cut_per_flash_outcome(
    mode, expected
):
    baseline = bytes(range(8))
    computer = RecoveryStateComputer(
        PersistentState.from_bytes(baseline),
        [erase(size=8)],
        backend_kind="flash",
        torn_word_mode=mode,
        erase_fill=0xEE,
        corruption_seed=17,
        program_unit=4,
    )

    operation, candidate = next(iter(computer.iter_cut_states()))

    assert operation["kind"] == "erase"
    if expected is None:
        assert raw(candidate) not in (baseline, b"\xEE" * 8)
    else:
        assert raw(candidate) == expected

#!/usr/bin/env python3
"""Static checks for the phase-two MRAM Renode examples."""

from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "phase2_mram_parity"
sys.path.insert(0, str(ROOT / "scripts"))

from fault_plan import CalibrationInputs, build_fault_plan  # noqa: E402
from profile_loader import load_profile  # noqa: E402


def test_counter_profile_plans_a_live_pair_for_the_counter_and_completion_writes() -> None:
    profile = load_profile(EXAMPLE / "profile_counter.yaml", strict=True)
    calibration = CalibrationInputs(max_writes=1, backend_name="mramTracker")

    for quick in (False, True):
        plan = build_fault_plan(profile, calibration, quick=quick)
        assert plan.fault_points == [0]
        assert plan.fault_types_list == ["p2:0:1:w:w"]

    diagnostic = load_profile(EXAMPLE / "profile_counter_plan.yaml", strict=True)
    search = diagnostic.fault_sweep.phase2_fault.state_search
    assert search.plan_only is True
    assert search.cross_check_every == 1
    assert search.address_ranges == [(0x10100120, 0x10100127)]


def test_uncorrectable_profile_targets_one_phase_two_pair() -> None:
    profile = load_profile(EXAMPLE / "profile_uncorrectable.yaml")
    assert profile.fault_sweep.mram_torn_word == "uncorrectable"
    assert profile.fault_sweep.boot_cycles == 1
    assert profile.fault_sweep.phase2_fault.pairs == [(0, 1)]


def test_followup_profile_runs_hook_for_two_cycles() -> None:
    profile = load_profile(EXAMPLE / "profile_followup.yaml")
    assert profile.fault_sweep.mram_torn_word == "uncorrectable"
    assert profile.fault_sweep.boot_cycles == 2
    assert profile.fault_sweep.phase2_fault.pairs == [(0, 1)]
    assert profile.fault_sweep.boot_cycle_hook.endswith("phase2_mram_parity/hook.py")
    assert profile.state_probe.script.endswith("phase2_mram_parity/state_probe.py")


def test_state_search_profile_deduplicates_uncorrectable_states() -> None:
    profile = load_profile(EXAMPLE / "profile_state_search.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    assert profile.platform.endswith("cortex_m0_mram_tracked.repl")
    assert profile.flash_backend == "mramTracker"
    assert profile.fault_sweep.mram_torn_word == "uncorrectable"
    assert search.enabled is True
    assert search.first_cut_mode == "ranges"
    assert search.first_cut_ranges == [(0, 0), (2, 2)]
    assert search.max_cuts == 2
    assert search.cross_check_every == 1


def test_wide_state_search_profiles_cover_required_mram_outcomes() -> None:
    for mode in ("half", "uncorrectable", "corrupted"):
        profile = load_profile(
            EXAMPLE / "profile_state_search_16_{}.yaml".format(mode)
        )
        search = profile.fault_sweep.phase2_fault.state_search
        assert profile.platform.endswith("cortex_m0_mram_tracked_16.repl")
        assert profile.memory.write_granularity == 16
        assert profile.fault_sweep.mram_torn_word == mode
        assert profile.fault_sweep.trace_replay_cross_check_every == 1
        assert search.first_cut_mode == "all"
        assert search.max_cuts == 2
        assert search.address_ranges == [(0x10100100, 0x1010011F)]
        assert search.cross_check_every == 1
        if mode in ("half", "uncorrectable"):
            assert profile.bootloader_elf.endswith("firmware_two_unit.elf")


def test_wide_trace_replay_profile_cross_checks_every_cut() -> None:
    profile = load_profile(EXAMPLE / "profile_trace_replay_16_half.yaml")
    assert profile.memory.write_granularity == 16
    assert profile.fault_sweep.phase2_fault.state_search.enabled is False
    assert profile.fault_sweep.trace_replay_cross_check_every == 1


def test_deferred_profiles_reach_a_fixed_tracking_boundary() -> None:
    profile_names = [
        "profile_deferred_state_search_16_{}.yaml".format(mode)
        for mode in ("half", "uncorrectable", "corrupted")
    ] + ["profile_deferred_trace_replay_16_half.yaml"]
    for profile_name in profile_names:
        profile = load_profile(EXAMPLE / profile_name)
        assert profile.bootloader_elf.endswith("firmware_deferred.elf")
        assert profile.fault_sweep.tracking_start_address == 0x10000200
        assert profile.fault_sweep.trace_replay_cross_check_every == 1


def test_deferred_uncorrectable_profile_expects_its_recovery_finding() -> None:
    profile = load_profile(
        EXAMPLE / "profile_deferred_state_search_16_uncorrectable.yaml"
    )
    assert profile.expect.should_find_issues is True


def test_deferred_gate_not_reached_profile_checks_every_deeper_state() -> None:
    profile = load_profile(
        EXAMPLE / "profile_deferred_gate_not_reached.yaml"
    )
    search = profile.fault_sweep.phase2_fault.state_search
    assert profile.bootloader_elf.endswith(
        "firmware_deferred_early_success.elf"
    )
    assert profile.fault_sweep.tracking_start_address == 0x10000200
    assert profile.fault_sweep.mram_torn_word_choices == (
        ("half", 1),
        ("programmed", 1),
    )
    assert profile.fault_sweep.mram_torn_word_seed == 1
    assert search.max_cuts == 3
    assert search.cross_check_every == 1


def test_exec_slot_fixture_has_a_valid_cortex_m_vector() -> None:
    slot = (EXAMPLE / "slot.bin").read_bytes()
    stack_pointer, reset_vector = struct.unpack_from("<II", slot)
    assert stack_pointer == 0x20002000
    assert reset_vector & 1
    assert 0x10100000 <= (reset_vector & ~1) < 0x10100100

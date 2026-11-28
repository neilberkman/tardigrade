# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""The coverage parity fixture profiles load and scope the firmware they name."""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

FIXTURE = ROOT / "examples" / "recovery_coverage_parity"


def _coverage(name: str):
    from profile_loader import load_profile

    profile = load_profile(FIXTURE / name)
    return profile, profile.fault_sweep.recovery_coverage


def test_counter_profile_leaves_the_mechanism_to_the_parity_check() -> None:
    profile, coverage = _coverage("profile.yaml")

    assert coverage.enabled is True
    assert coverage.mechanism == "auto"
    assert coverage.to_runtime_dict()["mechanism"] == "auto"
    functions = {item["name"] for item in coverage.scope["functions"]}
    assert {"Reset_Handler", "cut_fence"} <= functions
    # The optimizer may rename the settling loop; it has to be in scope.
    assert any(name.startswith("settle") for name in functions)
    assert profile.fault_sweep.phase2_fault.state_search.determinism_preflight == 1


def test_fault_loop_profile_records_with_the_block_begin_hook() -> None:
    profile, coverage = _coverage("profile_fault_loop.yaml")

    assert coverage.mechanism == "block_begin_hook"
    assert "HardFault_Handler" in {item["name"] for item in coverage.scope["functions"]}
    assert profile.fault_sweep.mram_torn_word == "uncorrectable"
    setup = (FIXTURE / "setup_fault_loop.resc").read_text(encoding="utf-8")
    assert "SetHookAtBlockBegin" in setup

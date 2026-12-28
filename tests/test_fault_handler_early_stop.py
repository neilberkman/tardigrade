# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import ast
import base64
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from profile_loader import ProfileError, _parse_fault_handler_early_stop, load_profile  # noqa: E402


def _load_runtime_helpers(names):
    source = (SCRIPTS / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    tree = ast.parse(source, filename="run_runtime_fault_sweep.py")
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in names
    ]
    assert {node.name for node in selected} == set(names)
    module = ast.Module(body=selected, type_ignores=[])
    namespace = {"as_int": int}
    exec(compile(module, "run_runtime_fault_sweep.py", "exec"), namespace)
    return namespace


def test_parse_fault_handler_early_stop_forms_and_validation():
    assert _parse_fault_handler_early_stop(None) == {
        "mode": "off",
        "symbols": [],
        "addresses": [],
    }
    assert _parse_fault_handler_early_stop(False) == {
        "mode": "off",
        "symbols": [],
        "addresses": [],
    }
    assert _parse_fault_handler_early_stop(True) == {
        "mode": "self_branch",
        "symbols": [],
        "addresses": [],
    }
    assert _parse_fault_handler_early_stop("any") == {
        "mode": "any",
        "symbols": [],
        "addresses": [],
    }
    assert _parse_fault_handler_early_stop({
        "mode": "self_branch",
        "symbols": ["Error_Handler"],
        "addresses": ["0x08000201"],
    }) == {
        "mode": "self_branch",
        "symbols": ["Error_Handler"],
        "addresses": [0x08000200],
    }

    with pytest.raises(ProfileError, match="fault_handler_early_stop"):
        _parse_fault_handler_early_stop("bogus")
    with pytest.raises(ProfileError, match="unknown key"):
        _parse_fault_handler_early_stop({"mode": "any", "extra": 1})
    with pytest.raises(ProfileError, match="symbols"):
        _parse_fault_handler_early_stop({"symbols": [""]})


def test_profile_loader_emits_fault_handler_early_stop_and_skip_followup_vars(tmp_path):
    (tmp_path / "app.bin").write_bytes(b"\x00" * 64)
    from tests.test_resolve_symbol import _write_minimal_elf32

    _write_minimal_elf32(tmp_path / "boot.elf", [("Error_Handler", 0x201, 0x12)])
    (tmp_path / "plat.repl").write_text('using "platforms/cortex_m4_flash_fast.repl"\n', encoding="utf-8")
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        """
schema_version: 1
name: early_stop_test
platform: plat.repl
flash_backend: faultFlash
bootloader:
  elf: boot.elf
  entry: 0x00000000
memory:
  sram: { start: 0x20000000, end: 0x20004000 }
  page_size: 0x1000
  slots:
    exec: { base: 0x00000000, size: 0x1000 }
images:
  exec: app.bin
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  boot_cycles: 2
  fault_handler_early_stop:
    mode: self_branch
    symbols: [Error_Handler]
    addresses: [0x00000200]
  skip_followup_on_terminal_fault: true
success_criteria:
  vtor_in_slot: exec
expect:
  control_outcome: success
""".lstrip(),
        encoding="utf-8",
    )

    profile = load_profile(profile_path, strict=True)
    assert profile.fault_sweep.fault_handler_early_stop == {
        "mode": "self_branch",
        "symbols": ["Error_Handler"],
        "addresses": [0x00000200],
    }
    assert profile.fault_sweep.skip_followup_on_terminal_fault is True

    robot_vars = dict(
        item.split(":", 1)
        for item in profile.robot_vars(tmp_path)
        if ":" in item
    )
    assert robot_vars["SKIP_FOLLOWUP_ON_TERMINAL_FAULT"] == "true"
    decoded = json.loads(
        base64.b64decode(robot_vars["FAULT_HANDLER_EARLY_STOP_B64"]).decode("utf-8")
    )
    assert decoded == {
        "mode": "self_branch",
        "symbols": ["Error_Handler"],
        "addresses": [0x00000200],
    }


def test_resolve_provable_fault_self_branch_target():
    ns = _load_runtime_helpers(
        {"_read_halfword_safe", "_resolve_provable_fault_self_branch_target"}
    )

    class FakeBus:
        def __init__(self, halfwords):
            self.halfwords = dict(halfwords)

        def ReadWord(self, addr):
            if addr not in self.halfwords:
                raise KeyError(addr)
            return self.halfwords[addr]

    # Direct Thumb-16 b . (0xE7FE)
    # Trampoline at 0x200: b +8 -> PC(0x200) + 4 + 4 = 0x208 -> 0xE7FE (imm11=2 -> 0xE002)
    # Thumb-32 b.w . at 0x300: 0xF7FF 0xBFFE
    # Recoverable handler at 0x400: push {r4, lr} (0xB510)
    ns["bus"] = FakeBus({
        0x100: 0xE7FE,
        0x200: 0xE002,
        0x208: 0xE7FE,
        0x300: 0xF7FF,
        0x302: 0xBFFE,
        0x400: 0xB510,
    })
    resolve = ns["_resolve_provable_fault_self_branch_target"]

    assert resolve(0x101) == (0x100, "0xE7FE")
    assert resolve(0x201) == (0x208, "0xE7FE")
    assert resolve(0x301) == (0x300, "0xF7FFBFFE")
    assert resolve(0x401) is None


def test_is_unrecoverable_terminal_fault_for_followup_skip():
    ns = _load_runtime_helpers({"_is_unrecoverable_terminal_fault_for_followup_skip"})
    pred = ns["_is_unrecoverable_terminal_fault_for_followup_skip"]

    # Terminal fault with 0 writes and 0 erases -> skip allowed
    assert pred(
        "hardfault",
        "hardfault",
        {},
        {"reason": "fault_handler_early_stop(fault_handler_self_branch)", "erases": 0},
        0,
    ) is True
    assert pred("no_boot", "cpu_lockup", {"cpu_lockup": True}, {"reason": "cpu_lockup"}, 0) is True
    assert pred(
        "no_boot",
        "hardfault",
        {},
        {"reason": "budget", "terminal_self_branch_observation": {"rule": "fault_handler_self_branch"}},
        0,
    ) is True

    # Must NOT skip when boot succeeded, NVM was modified, hook exists, or fault is not terminal
    assert pred(
        "success",
        "recovered",
        {},
        {"reason": "fault_handler_early_stop(fault_handler_self_branch)"},
        0,
    ) is False
    assert pred(
        "hardfault",
        "hardfault",
        {},
        {"reason": "fault_handler_early_stop(fault_handler_self_branch)", "erases": 0},
        1,
    ) is False
    assert pred(
        "hardfault",
        "hardfault",
        {},
        {"reason": "fault_handler_early_stop(fault_handler_self_branch)", "erases": 1},
        0,
    ) is False
    assert pred("no_boot", "timeout", {}, {"reason": "budget", "erases": 0}, 0) is False

    ns["boot_cycle_hook"] = "scripts/custom_hook.py"
    assert pred(
        "hardfault",
        "hardfault",
        {},
        {"reason": "fault_handler_early_stop(fault_handler_self_branch)", "erases": 0},
        0,
    ) is False

    # Absent/unknown recovery_writes must fail closed (never treat None as 0).
    ns["boot_cycle_hook"] = None
    assert pred(
        "no_boot",
        "cpu_lockup",
        {"cpu_lockup": True},
        {"reason": "cpu_lockup", "erases": 0},
        None,
    ) is False


def test_build_fault_result_followup_skip_uses_recovery_writes_not_phase1_actual_writes():
    """Item 164 acceptance tests: single-cut follow-up skip uses Phase-2 recovery writes, failing closed when absent."""
    from types import SimpleNamespace

    cycle1_runs = []

    def fake_followup(
        boot_outcome, boot_slot, signals, initial_status=None, saved_flash=None,
        fault_injected=False, label="", effective_criteria=None,
        cycle_wall_timeout=None, skip_if_initial_failed=False,
    ):
        if not skip_if_initial_failed:
            cycle1_runs.append(label)
            return [{"cycle": 0, "boot_outcome": boot_outcome}, {"cycle": 1, "boot_outcome": boot_outcome}], {}, 1
        return [{"cycle": 0, "boot_outcome": boot_outcome}], {}, 0

    ns = _load_runtime_helpers(
        {"_is_unrecoverable_terminal_fault_for_followup_skip", "_build_fault_result"}
    )
    ns.update({
        "_time": SimpleNamespace(time=lambda: 0.0),
        "classify_fault_result": lambda o, _s, _sig, effective_criteria=None: "cpu_lockup" if o == "no_boot" else o,
        "merge_verification_probe_signals": lambda _s: None,
        "skip_followup_on_terminal_fault": True,
        "boot_cycles": 2,
        "boot_cycle_hook": None,
        "run_followup_boot_cycles": fake_followup,
        "set_multiboot_cycles_run": lambda s, recs: s.__setitem__("multiboot_cycles_run", len(recs)),
        "collect_semantic_state": lambda _ctx: None,
        "postmortem_dump_no_boot": False,
        "resume_trace_no_boot": False,
        "fmt_u32": lambda v: "0x{:08X}".format(int(v)),
        "as_int": int,
        "log": lambda _m: None,
        "backend": {"kind": "mram"},
        "_writeback_snapshot_reconstruction_status": None,
        "_apply_rc_injection_result_contract": lambda *_a, **_kw: None,
        "writeback_active": lambda: False,
        "durability_model": "direct",
    })

    # Acceptance Test 1: fault_at=5 (Phase-1 actual_writes=5) with recovery_writes=0, erases=0 -> skips cycle 1.
    sig1 = {"cpu_lockup": True}
    ns["_build_fault_result"](
        fault_at=5,
        fault_type="w",
        fault_injected=True,
        fault_address=0x10100014,
        actual_writes=5,
        signals=sig1,
        boot_outcome="no_boot",
        boot_slot=None,
        p2_status={"reason": "cpu_lockup", "writes": 0, "erases": 0},
        followup_label="fp5_followup",
        recovery_writes=0,
    )
    assert sig1.get("followup_skipped_on_terminal_fault") is True
    assert "fp5_followup" not in cycle1_runs

    # Acceptance Test 2: fault_at=0 (Phase-1 actual_writes=0) with recovery_writes=4 -> does NOT skip; cycle 1 runs.
    sig2 = {"cpu_lockup": True}
    ns["_build_fault_result"](
        fault_at=0,
        fault_type="w",
        fault_injected=True,
        fault_address=0x10100000,
        actual_writes=0,
        signals=sig2,
        boot_outcome="no_boot",
        boot_slot=None,
        p2_status={"reason": "cpu_lockup", "writes": 4, "erases": 0},
        followup_label="fp0_followup",
        recovery_writes=4,
    )
    assert "followup_skipped_on_terminal_fault" not in sig2
    assert "fp0_followup" in cycle1_runs

    # Fail-closed: fault_at=0 (Phase-1 actual_writes=0) with recovery_writes absent/unknown -> does NOT skip.
    sig3 = {"cpu_lockup": True}
    ns["_build_fault_result"](
        fault_at=0,
        fault_type="w",
        fault_injected=True,
        fault_address=0x10100000,
        actual_writes=0,
        signals=sig3,
        boot_outcome="no_boot",
        boot_slot=None,
        p2_status={"reason": "cpu_lockup", "erases": 0},
        followup_label="fp0_unknown_followup",
    )
    assert "followup_skipped_on_terminal_fault" not in sig3
    assert "fp0_unknown_followup" in cycle1_runs

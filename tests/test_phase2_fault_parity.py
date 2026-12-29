#!/usr/bin/env python3
"""Regression coverage for parity between one-cut and phase-two faults."""

from __future__ import annotations

import ast
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest


from test_runtime_fault_sweep_loader import with_provisioning

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts" / "run_runtime_fault_sweep.py"
sys.path.insert(0, str(ROOT / "scripts"))

from fault_plan import CalibrationInputs, build_fault_plan  # noqa: E402
from fault_types import _OTP_WIRE_CODE_TO_BLOW_MODE  # noqa: E402
from profile_loader import load_profile  # noqa: E402
from profile_loader import ProfileError  # noqa: E402
from recovery_state import completed_writes_before_cut  # noqa: E402


def _load_phase2_fault(namespace: dict) -> None:
    from stage_measurements import (
        completed_stage_measurement, reusable_stage_measurement, stage_measurement_context,
    )
    namespace.update(
        completed_stage_measurement=completed_stage_measurement,
        reusable_stage_measurement=reusable_stage_measurement,
        stage_measurement_context=stage_measurement_context,
    )
    tree = ast.parse(RUNNER.read_text(encoding="utf-8"))
    namespace["_OTP_WIRE_CODE_TO_BLOW_MODE"] = _OTP_WIRE_CODE_TO_BLOW_MODE
    mapping = next(
        node for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "_WRITE_FAULT_MODE" for target in node.targets)
    )
    exec(compile(ast.Module(body=[mapping], type_ignores=[]), str(RUNNER), "exec"), namespace)
    functions = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in {
            "run_phase2_fault", "run_cascading_fault", "_capture_fault_flash", "_snapshot_current_flash"
        }
    ]
    exec(
        compile(ast.Module(body=with_provisioning(functions), type_ignores=[]), str(RUNNER), "exec"),
        namespace,
        namespace,
    )


def _load_phase2_fault_chain(namespace: dict) -> None:
    from stage_measurements import (
        completed_stage_measurement, reusable_stage_measurement, stage_measurement_context,
    )
    namespace.update(
        completed_stage_measurement=completed_stage_measurement,
        reusable_stage_measurement=reusable_stage_measurement,
        stage_measurement_context=stage_measurement_context,
    )
    tree = ast.parse(RUNNER.read_text(encoding="utf-8"))
    names = {
        "_secondary_stage_measurement",
        "_phase2_chain_snapshot",
        "_capture_fault_flash",
        "_snapshot_current_flash",
        "_phase2_chain_restore",
        "_phase2_chain_cross_check",
        "_phase2_chain_skip_result",
        "_phase2_chain_evaluated_result",
        "run_phase2_fault_chain",
        "run_cascading_fault",
        "_recovery_tracking_start",
    }
    functions = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in names
    ]
    exec(
        compile(ast.Module(body=with_provisioning(functions), type_ignores=[]), str(RUNNER), "exec"),
        namespace,
        namespace,
    )


def _load_phase2_state_fault(namespace: dict) -> None:
    tree = ast.parse(RUNNER.read_text(encoding="utf-8"))
    names = {"_phase2_state_skip_result", "run_phase2_state_fault"}
    functions = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in names
    ]
    exec(
        compile(ast.Module(body=with_provisioning(functions), type_ignores=[]), str(RUNNER), "exec"),
        namespace,
        namespace,
    )


def _load_state_search_preflight(namespace: dict) -> None:
    tree = ast.parse(RUNNER.read_text(encoding="utf-8"))
    namespace.setdefault("tracking_start_address_config", 0)
    namespace.setdefault("recovery_tracking_start_address", None)
    names = {"_state_search_trace_target", "_state_search_preflight"}
    functions = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in names
    ]
    exec(
        compile(ast.Module(body=with_provisioning(functions), type_ignores=[]), str(RUNNER), "exec"),
        namespace,
        namespace,
    )


def _load_state_search_live_cross_check(namespace: dict) -> None:
    tree = ast.parse(RUNNER.read_text(encoding="utf-8"))
    function = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_state_search_live_cross_check"
    )
    exec(
        compile(ast.Module(body=with_provisioning([function]), type_ignores=[]), str(RUNNER), "exec"),
        namespace,
        namespace,
    )


class _StatePhase2Runtime:
    def __init__(self) -> None:
        self.calls: list[int] = []
        self.ns = {
            "_time": time,
            "fmt_u32": lambda value: "0x{:08x}".format(int(value) & 0xFFFFFFFF),
            "log": lambda _message: None,
            "run_state_fault": self._run_state_fault,
        }
        _load_phase2_state_fault(self.ns)

    def _run_state_fault(self, fault_at: int) -> dict:
        self.calls.append(fault_at)
        if fault_at < 0:
            return {
                "fault_injected": False,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_class": "recoverable",
                "actual_writes": 16,
                "signals": {"vector_valid": True, "copy_completed": True},
                "semantic_state": {"stage": "state_mode", "segment": "final"},
                "effective_success_criteria": {"vtor_slot": "exec"},
            }
        return {
            "fault_injected": True,
            "fault_address": "0x{:08x}".format(0x10002000 + fault_at * 4),
            "boot_outcome": "hard_fault",
            "boot_slot": None,
            "fault_class": "unrecoverable",
            "actual_writes": fault_at,
            "signals": {"vector_valid": False, "copy_completed": False},
            "semantic_state": {"stage": "state_mode", "cut": fault_at},
        }

    def run(self, p1: int, p2: int, p1_type: str = "w", p2_type: str = "w") -> dict:
        return self.ns["run_phase2_state_fault"](p1, p2, p1_type, p2_type)


class _FakeMram:
    Size = 64
    TotalPageErases = 0
    FaultFlashSnapshot = None

    def __init__(self) -> None:
        self.storage = bytearray(self.Size)
        self.TotalWordWrites = 0
        self.FaultFired = False
        self.marks: set[int] = set()
        self.fault_marks: set[int] = set()
        self.reads: list[dict] = []
        self.Nvm = self

    def ReadBytes(self, offset: int, count: int) -> bytes:
        return bytes(self.storage[offset:offset + count])


class _FakeController:
    """Storage-forwarding members exposed by the real NVMemoryController."""

    def __init__(self, nvm: _FakeMram) -> None:
        self.Nvm = nvm
        self.Flash = nvm
        self.FlashSize = nvm.Size

    @property
    def FaultFlashSnapshot(self):
        return self.Nvm.FaultFlashSnapshot

    @FaultFlashSnapshot.setter
    def FaultFlashSnapshot(self, value):
        self.Nvm.FaultFlashSnapshot = value


class _Phase2Runtime:
    def __init__(self, *, boot_cycles: int = 1, backend_kind: str = "mram",
                 missing_snapshot_cut: int | None = None, post_cut_stores: bool = False) -> None:
        self.missing_snapshot_cut = missing_snapshot_cut
        self.post_cut_stores = post_cut_stores
        self.restored_flash: list[bytes] = []
        self.frozen_flash: list[bytes] = []
        self.nvm = _FakeMram()
        self.data = self.nvm if backend_kind == "mram" else _FakeController(self.nvm)
        self.cpu = SimpleNamespace(
            IsHalted=False,
            GetRegisterUnsafe=lambda _reg: 0x10000001,
        )
        self.modes_at_cut: list[str] = []
        self.marks_seen_by_boot: dict[str, set[int]] = {}
        self.boot_labels = []
        self.semantic_contexts: list[dict] = []
        self.followup_calls: list[dict] = []
        self.hook_calls: list[int] = []
        self.current_cut = 0
        self.last_injected = True
        self.missed_chain_cut: int | None = None
        self.miss_pair_second = False
        self.miss_reason = "hard_fault"
        self.measurement_writes = 2
        self.measurement_erases = 1
        self.flash_choices: dict[int, str] = {}
        self.sweep_tracking_gates: list[object] = []
        self.ns = {
            "_time": time,
            "get_effective_criteria": lambda _code: {"vtor_in_slot": "exec"},
            "monitor": SimpleNamespace(Machine={"sysbus.cpu": self.cpu}, Parse=lambda _cmd: None),
            "bus": SimpleNamespace(ReadDoubleWord=lambda _addr: 0x10000000),
            "backend": {"kind": backend_kind, "data": self.data},
            "log": lambda _message: None,
            "restore_phase1_baseline": self._restore_phase1,
            "_reset_trial_boot_history": lambda *_a: None,
            "_machine_reset": self._restore_phase1,
            "reload_images_cached": lambda: None,
            "apply_pre_boot_state": lambda: None,
            "was_write_fault_injected": lambda: self.last_injected,
            "was_erase_fault_injected": lambda: self.last_injected,
            "restore_flash_and_boot": self._restore_flash_and_boot,
            "tracking_start_address_config": 0,
            "recovery_tracking_start_address": None,
            "reset_nvmc_for_sweep": lambda **kwargs: self.sweep_tracking_gates.append(
                kwargs.get("tracking_start")
            ),
            "reset_nvmc_for_recovery": lambda **_kwargs: None,
            "arm_fault": self._arm_fault,
            "arm_erase_fault": self._arm_fault,
            "disarm_fault": lambda: None,
            "disarm_write_fault": lambda: None,
            "disarm_erase_fault": lambda: None,
            "was_fault_injected": lambda: self.last_injected,
            "was_write_fault_injected": lambda: self.last_injected,
            "was_erase_fault_injected": lambda: self.last_injected,
            "get_total_writes": lambda: self.nvm.TotalWordWrites,
            "get_total_erases": lambda: self.nvm.TotalPageErases,
            "get_last_write_address": lambda: 0x10000000 + self.current_cut * 8,
            "run_until_done": self._run_until_done,
            "arm_vtor_watchpoint": lambda: None,
            "disarm_vtor_watchpoint": lambda: None,
            "phase1_wall_timeout": lambda default_s: default_s,
            "phase1_max_iters": lambda default_s: 100,
            "phase2_time_slice": "0.01",
            "phase2_wall_timeout_s": 1.0,
            "max_writes_cap": 100,
            "completed_writes_before_cut": completed_writes_before_cut,
            "fault_points": [0, 1],
            "_hash_bypass_active": False,
            "apply_hash_bypass": lambda: None,
            "parse_duration_seconds": lambda default: default,
            "as_int": int,
            "fmt_u32": lambda value: "0x{:08x}".format(int(value) & 0xFFFFFFFF),
            "evaluate_boot_outcome": self._evaluate_boot_outcome,
            "merge_stop_status_signals": self._merge_stop_status_signals,
            "collect_semantic_state": self._collect_semantic_state,
            "classify_fault_result": self._classify_fault_result,
            "postmortem_dump_no_boot": False,
            "resume_trace_no_boot": False,
            "build_postmortem_partition_dump": lambda **_kwargs: {},
            "run_resume_trace_from_snapshot": lambda *_args: {},
            "boot_cycles": boot_cycles,
            "run_followup_boot_cycles": self._run_followup_boot_cycles,
            "set_multiboot_cycles_run": self._set_multiboot_cycles_run,
            "_snapshot_mram_fault_uncorrectable_offsets": self._fault_offsets,
            "_snapshot_mram_fault_uncorrectable_addresses": self._fault_addresses,
            "_snapshot_mram_uncorrectable_addresses": self._addresses,
            "_restore_mram_uncorrectable_offsets": self._restore_offsets,
            "_clear_mram_uncorrectable_words": self.nvm.marks.clear,
            "_clear_mram_uncorrectable_read_log": self.nvm.reads.clear,
            "_attach_uncorrectable_read_signals": self._attach_uncorrectable,
            "mram_torn_word": "half",
            "mram_torn_word_choices": [],
            "mram_torn_word_seed": 0,
            "_select_point_mram_torn_word": self._select_mode,
            "_select_point_torn_word": self._select_flash_mode,
            "_erase_fault_capability_error": lambda require_trace=True: None,
            "to_py_bytes": bytes,
        }
        _load_phase2_fault(self.ns)
        _load_phase2_fault_chain(self.ns)

    def _restore_phase1(self) -> None:
        self.current_cut = 0
        self.nvm.marks.clear()
        self.nvm.fault_marks.clear()
        self.nvm.reads.clear()
        self.nvm.TotalWordWrites = 0

    def _restore_flash_and_boot(self, _saved_flash: bytes) -> None:
        self.restored_flash.append(bytes(_saved_flash))
        self.nvm.storage[:] = _saved_flash
        # A reset/reload drops peripheral-only ECC metadata.
        self.nvm.marks.clear()
        self.nvm.fault_marks.clear()
        self.nvm.reads.clear()

    def _arm_fault(self, *_args, **_kwargs) -> None:
        self.current_cut += 1
        self.modes_at_cut.append(self.ns["mram_torn_word"])

    def _run_until_done(self, _cpu, *, label: str, **_kwargs) -> dict:
        self.marks_seen_by_boot[label] = set(self.nvm.marks)
        if label.startswith("debug_cut_"):
            self.last_injected = True
            self._apply_cut(self.current_cut * 8)
            return {"reason": "fault_fired", "emulated_s": 0.01}
        self.boot_labels.append(label)
        if label.startswith("secondary_"):
            self.nvm.TotalWordWrites = self.measurement_writes
            self.nvm.TotalPageErases = self.measurement_erases
            return {"reason": "vtor_captured", "emulated_s": 0.03,
                    "writes": self.measurement_writes, "erases": self.measurement_erases}
        if label.startswith("pchain_cut_"):
            ordinal = int(label.split("_")[2])
            if ordinal == self.missed_chain_cut:
                self.last_injected = False
                return {"reason": self.miss_reason, "emulated_s": 0.02}
            self.last_injected = True
            self.nvm.TotalWordWrites = 1
            self.nvm.marks.clear()
            self._apply_cut(self.current_cut * 8)
            return {"reason": "fault_fired", "emulated_s": 0.01}
        if label.startswith("pchain_final_"):
            return {"reason": "vtor_captured", "emulated_s": 0.03}
        if "_p1_" in label or label.endswith("_p1"):
            self.last_injected = True
            self.nvm.TotalWordWrites = 1
            self._apply_cut(8)
            return {"reason": "fault_fired", "emulated_s": 0.01}
        if "_p2_" in label or label.endswith("_p2"):
            # The recovery boot observes cut one's word and then repairs it
            # before cut two interrupts a different program operation.
            if 8 in self.nvm.marks:
                self.nvm.reads.append(
                    {"word_address": "0x10000008", "pc": "0x10000040"}
                )
            self.nvm.marks.discard(8)
            self.nvm.TotalWordWrites = 1
            if self.miss_pair_second:
                self.last_injected = False
                return {"reason": self.miss_reason, "emulated_s": 0.02}
            self.last_injected = True
            self._apply_cut(16)
            return {"reason": "fault_fired", "emulated_s": 0.02}
        return {"reason": "vtor_captured", "emulated_s": 0.03}

    def _apply_cut(self, offset: int) -> None:
        if self.ns["mram_torn_word"] == "uncorrectable":
            self.nvm.marks.add(offset)
        self.nvm.fault_marks = set(self.nvm.marks)
        self.nvm.storage[offset % self.nvm.Size] = self.current_cut
        self.nvm.FaultFlashSnapshot = self.nvm.ReadBytes(0, self.nvm.Size)
        self.frozen_flash.append(self.nvm.FaultFlashSnapshot)
        if self.current_cut == self.missing_snapshot_cut:
            self.nvm.FaultFlashSnapshot = None
        if self.post_cut_stores:
            self.nvm.storage[-1] = 0xA5

    def _evaluate_boot_outcome(self, *_args, **kwargs):
        reason = (kwargs.get("p2_status") or {}).get("reason")
        if reason == "hard_fault":
            return "hard_fault", None, {"expectations_met": False}
        if reason == "no_boot":
            return "no_boot", None, {"expectations_met": False}
        return "success", "exec", {"expectations_met": True}

    @staticmethod
    def _classify_fault_result(outcome, _slot, _signals, **_kwargs):
        return (
            "unrecoverable"
            if outcome in {"hard_fault", "no_boot"}
            else "recoverable"
        )

    @staticmethod
    def _merge_stop_status_signals(signals: dict, prefix: str, status: dict) -> None:
        signals[prefix + "_stop_reason"] = status.get("reason")

    def _collect_semantic_state(self, context: dict):
        self.semantic_contexts.append(dict(context))
        return {
            "stage": context["stage"],
            "cycle": context.get("cycle"),
            "phase2_cut": context.get("phase2_cut"),
            "uncorrectable_offsets": sorted(self.nvm.marks),
        }

    def _run_followup_boot_cycles(self, outcome, slot, signals, **kwargs):
        self.followup_calls.append(dict(kwargs))
        if self.ns["boot_cycles"] <= 1:
            return None, None, 0
        cycle0 = {
            "cycle": 0,
            "boot_outcome": outcome,
            "boot_slot": slot,
            "signals": dict(signals),
            "semantic_state": self._collect_semantic_state(
                {"stage": "boot_cycle", "cycle": 0}
            ),
        }
        self.hook_calls.append(1)
        cycle1 = {
            "cycle": 1,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {"hook_effect": "written"},
            "semantic_state": self._collect_semantic_state(
                {"stage": "boot_cycle", "cycle": 1}
            ),
        }
        return [cycle0, cycle1], {"status": "stable_success"}, 4

    @staticmethod
    def _set_multiboot_cycles_run(signals: dict, records) -> None:
        signals["multiboot_cycles_run"] = max(0, len(records or []) - 1)

    def _fault_offsets(self) -> list[int]:
        return sorted(self.nvm.fault_marks)

    def _fault_addresses(self) -> list[str]:
        return ["0x{:08x}".format(0x10000000 + off) for off in self._fault_offsets()]

    def _addresses(self) -> list[str]:
        return ["0x{:08x}".format(0x10000000 + off) for off in sorted(self.nvm.marks)]

    def _restore_offsets(self, offsets) -> None:
        self.nvm.marks = {int(offset) for offset in offsets}

    def _attach_uncorrectable(self, signals, _outcome, **kwargs) -> None:
        marked = list(kwargs.get("marked_at_fault") or [])
        if marked:
            signals["uncorrectable_words_at_fault"] = marked
        if self.nvm.reads:
            signals["uncorrectable_read"] = {
                "read_count": len(self.nvm.reads),
                "word_addresses": [entry["word_address"] for entry in self.nvm.reads],
                "reads": list(self.nvm.reads),
            }

    def _select_mode(self, fault_at: int, fault_type: str = "w"):
        choices = self.ns["mram_torn_word_choices"]
        if not choices:
            return None
        mode = dict(choices)[int(fault_at)]
        self.ns["mram_torn_word"] = mode
        return mode

    def _select_flash_mode(self, fault_at: int, fault_type: str = "w"):
        return self.flash_choices.get(int(fault_at))

    def run(
        self,
        p1: int = 0,
        p2: int = 1,
        p1_type: str = "w",
        p2_type: str = "w",
        cross_check_expected=None,
    ) -> dict:
        return self.ns["run_phase2_fault"](
            p1,
            p2,
            p1_type,
            p2_type,
            cross_check_expected=cross_check_expected,
        )

    def run_chain(
        self,
        cuts: list[tuple[int, str]],
        cross_check_expected=None,
    ) -> dict:
        return self.ns["run_phase2_fault_chain"](
            cuts, cross_check_expected=cross_check_expected
        )


@pytest.mark.parametrize("backend_kind", ["mram", "fast", "slow"])
@pytest.mark.parametrize("cut", [1, 2, 3])
@pytest.mark.parametrize("operation", ["w", "e"])
def test_live_chain_rejects_a_missing_frozen_cut_snapshot(backend_kind, cut, operation):
    runtime = _Phase2Runtime(backend_kind=backend_kind, missing_snapshot_cut=cut)
    result = runtime.run_chain([(0, operation), (1, operation), (2, operation)])
    assert result.get("infrastructure_error") is True
    assert result["error_kind"] == "missing_power_cut_snapshot"
    assert backend_kind in result["error"]
    assert "chain cut {}".format(cut) in result["error"]
    assert "missing frozen" in result["error"]
    assert len(runtime.restored_flash) == cut - 1


@pytest.mark.parametrize("backend_kind", ["mram", "fast"])
@pytest.mark.parametrize("cut", [1, 2])
@pytest.mark.parametrize("operation", ["w", "e"])
def test_live_pair_rejects_a_missing_frozen_cut_snapshot(backend_kind, cut, operation):
    runtime = _Phase2Runtime(backend_kind=backend_kind, missing_snapshot_cut=cut)
    result = runtime.run(p1_type=operation, p2_type=operation)
    assert result.get("infrastructure_error") is True
    assert result["error_kind"] == "missing_power_cut_snapshot"
    assert "live pair cut {}".format(cut) in result["error"]
    assert len(runtime.restored_flash) == cut - 1


@pytest.mark.parametrize("cut", [1, 2])
def test_cascade_rejects_a_missing_frozen_cut_snapshot(cut):
    runtime = _Phase2Runtime(backend_kind="fast", missing_snapshot_cut=cut)
    runtime.measurement_erases = 2
    result = runtime.ns["run_cascading_fault"](0, 1)
    assert result.get("infrastructure_error") is True
    assert result["error_kind"] == "missing_power_cut_snapshot"
    assert "cascade cut {}".format(cut) in result["error"]
    assert len(runtime.restored_flash) == 2 * (cut - 1)


def test_cascade_captures_frozen_marks_before_clearing_the_cut_flags():
    from test_mram_fault_evidence import _MarkedMram
    from test_runtime_fault_sweep_loader import load_runtime_symbols

    class LaterStoresClearMarks(_Phase2Runtime):
        def _apply_cut(self, offset):
            super()._apply_cut(offset)
            self.nvm.FaultFired = True
            self.nvm.marks.clear()

    runtime = LaterStoresClearMarks(backend_kind='fast')
    runtime.nvm.WriteFaultMode = 0
    runtime.nvm.MarkWordUncorrectable = runtime.nvm.marks.add
    runtime.nvm.UncorrectableWordsToString = lambda: _MarkedMram(
        0x10000000, runtime.nvm.marks).UncorrectableWordsToString()
    runtime.nvm.FaultUncorrectableWordsToString = lambda: _MarkedMram(
        0x10000000, runtime.nvm.fault_marks).UncorrectableWordsToString()
    runtime.ns = load_runtime_symbols({
        'run_cascading_fault',
        '_begin_boot_tree', '_snapshot_mram_fault_uncorrectable_offsets',
        '_snapshot_mram_fault_uncorrectable_entries', '_mram_uncorrectable_target',
        '_parse_uncorrectable_words_table',
    }, dict(runtime.ns, _phase_setup_runs=set()))
    runtime.ns['mram_torn_word'] = 'uncorrectable'
    runtime.measurement_erases = 2
    result = runtime.ns['run_cascading_fault'](0, 1)
    assert not result.get('infrastructure_error')
    assert runtime.marks_seen_by_boot['cascade_w0_e1_p2'] == {8}
    assert runtime.marks_seen_by_boot['cascade_w0_e1_p3'] == {16}


@pytest.mark.parametrize("exact_stop", [False, True])
@pytest.mark.parametrize("code", ["w", "e"])
def test_debug_replay_refuses_a_fired_cut_without_a_frozen_snapshot(exact_stop, code):
    runtime = _Phase2Runtime(missing_snapshot_cut=1)
    runtime.cpu.SetHookAtBlockBegin = lambda callback: None
    runtime.cpu.ClearHookAtBlockBegin = lambda: None
    runtime.nvm.RestoreSnapshotRaw = lambda image: runtime.nvm.storage.__setitem__(slice(None), image)
    runtime.ns.update({
        "writeback_active": lambda: False, "_base_fault_type_code": lambda code: code,
        "_fault_uses_rc_injection_return_hook": lambda code: False,
        "reset_rc_injection_state": lambda **kwargs: None,
        "_I2C_WIRE_CODE_TO_FAULT_TYPE": {}, "_OTP_WIRE_CODES": (),
        "runfor_watchdog_timeout_s": 1,
        "_run_for_with_watchdog": lambda cpu, *args, **kwargs: (
            runtime._run_until_done(cpu, label="debug_cut_slice") and None
        ),
    })
    names = {
        "_debug_cut_is_reset_boundary", "_debug_prepare_and_arm_cut", "_debug_has_cut_fired",
        "_debug_run_cut_segment_live", "_debug_run_cut_segment", "_debug_apply_snapshot_in_place",
    }
    functions = [node for node in ast.parse(RUNNER.read_text()).body
                 if isinstance(node, ast.FunctionDef) and node.name in names]
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(RUNNER), "exec"), runtime.ns)
    with pytest.raises(RuntimeError, match="backend mram debug cut 1.*missing frozen"):
        runtime.ns["_debug_run_cut_segment"](0, 0, code, None, stop_at_this_cut=exact_stop)


@pytest.mark.parametrize("chain", [False, True])
def test_live_recovery_restores_frozen_bytes_despite_later_stores(chain):
    runtime = _Phase2Runtime(backend_kind="fast", post_cut_stores=True)
    if chain:
        result = runtime.run_chain([(0, "w"), (1, "w"), (2, "w")])
    else:
        result = runtime.run()
    assert result["fault_injected"] is True
    assert runtime.restored_flash == runtime.frozen_flash
    assert all(image[-1] == 0 for image in runtime.restored_flash)
    missing = _Phase2Runtime(backend_kind="fast", missing_snapshot_cut=1)
    failed = missing.run_chain([(0, "w"), (1, "w"), (2, "w")]) if chain else missing.run()
    assert failed.get("error_kind") == "missing_power_cut_snapshot"


@pytest.mark.parametrize("recovery_fault", ["w", "b"])
def test_live_pair_restores_cut_snapshots_and_keeps_continuing_recovery_writes(recovery_fault):
    from recovery_state import PersistentState, apply_interrupted_operation, decode_pre_recovery_state

    initial = PersistentState.from_bytes(bytes([0x3C] * 64), base_address=0x10000000)
    first = apply_interrupted_operation(initial, {
        "kind": "write", "offset": 8, "width": 8, "write_index": 1, "value": 0xA5A5A5A5A5A5A5A5,
    }, backend_kind="mram", torn_word_mode="half", erase_fill=0)
    second = apply_interrupted_operation(first, {
        "kind": "write", "offset": 16, "width": 8, "write_index": 2, "value": 0xA5A5A5A5A5A5A5A5,
    }, fault_type="power_loss" if recovery_fault == "w" else "bit_corruption",
       backend_kind="mram", torn_word_mode="half", erase_fill=0)
    snapshots = [bytes(state.materialize()["nvm"]) for state in (first, second)]
    post_segment = bytes([0xA5] * 64)

    class CapturedMram(_FakeMram):
        def ReadBytes(self, offset, count):
            # Guest stores that reach the model after its fault callback.
            return post_segment[offset:offset + count]

    class SnapshotRuntime(_Phase2Runtime):
        def _run_until_done(self, cpu, *, label, **kwargs):
            status = super()._run_until_done(cpu, label=label, **kwargs)
            if "_p1_" in label:
                self.nvm.FaultFlashSnapshot = snapshots[0]
            elif "_p2_" in label:
                self.nvm.FaultFlashSnapshot = snapshots[1]
                if recovery_fault == "b":
                    status["reason"] = "vtor_captured"
            return status

        def _restore_flash_and_boot(self, saved_flash):
            restored.append(bytes(saved_flash))
            super()._restore_flash_and_boot(saved_flash)

    restored = []
    runtime = SnapshotRuntime()
    runtime.nvm = CapturedMram()
    runtime.data = runtime.nvm
    runtime.ns["backend"]["data"] = runtime.nvm
    runtime.ns["flash_geometry"] = lambda: (0x10000000, 64)
    runtime.ns["mram_torn_word"] = "half"
    tree = ast.parse(RUNNER.read_text())
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef)
             and node.name == "_encode_pre_recovery_state"]
    exec(compile(ast.Module(body=with_provisioning(nodes), type_ignores=[]), str(RUNNER), "exec"), runtime.ns)
    result = runtime.ns["run_phase2_fault"](0, 1, p2_fault_type=recovery_fault)
    expected = second if recovery_fault == "w" else PersistentState.from_bytes(
        post_segment, base_address=0x10000000,
    )
    assert restored == [snapshots[0], bytes(expected.materialize()["nvm"])]
    assert decode_pre_recovery_state(result["_pre_recovery_state"]).identity_hex() == expected.identity_hex()


def test_execute_phase2_fault_uses_controller_storage_for_all_segments() -> None:
    runtime = _Phase2Runtime(backend_kind="slow")

    result = runtime.run()

    assert runtime.data.Nvm is runtime.nvm
    assert runtime.data.Flash is runtime.nvm
    assert runtime.current_cut == 2
    assert result["fault_injected"] is True
    assert result["phase2_fault"]["p1_injected"] is True
    assert result["phase2_fault"]["p2_injected"] is True
    assert result["boot_outcome"] == "success"


@pytest.mark.parametrize("measured", [0, 1, 4])
def test_cascade_refuses_an_erase_index_outside_the_measured_recovery(measured):
    runtime = _Phase2Runtime(backend_kind="fast")
    runtime.measurement_erases = measured
    with pytest.raises(RuntimeError, match="erase index {} is outside measured count {}".format(measured, measured)):
        runtime.ns["run_cascading_fault"](0, measured)
    if measured:
        row = runtime.ns["run_cascading_fault"](0, measured - 1)
        assert row["fault_injected"] is True
        assert row["cascade"]["stage_bounds"] == {
            "operation": "erase", "measured": measured, "cap": None,
            "planned_range": measured,
        }


def test_cascade_measures_a_shared_first_cut_once():
    runtime = _Phase2Runtime(backend_kind="fast")
    runtime.measurement_erases = 2
    for index in (0, 1):
        row = runtime.ns["run_cascading_fault"](0, index)
        assert row["fault_injected"] is True
    assert runtime.boot_labels.count("secondary_cascade_measurement") == 1


def test_cascade_remeasures_a_prefix_when_its_torn_word_outcome_changes():
    runtime = _Phase2Runtime(backend_kind="fast")
    runtime.measurement_erases = 2
    assert runtime.ns["run_cascading_fault"](0, 1)["fault_injected"] is True
    runtime.ns["mram_torn_word"] = "untouched"
    runtime.measurement_erases = 1
    with pytest.raises(RuntimeError, match="erase index 1 is outside measured count 1"):
        runtime.ns["run_cascading_fault"](0, 1)
    assert runtime.boot_labels.count("secondary_cascade_measurement") == 2


def test_execute_phase2_fault_chain_sequences_every_cut_before_final_boot() -> None:
    runtime = _Phase2Runtime()
    runtime.ns["mram_torn_word_choices"] = [
        (3, "uncorrectable"),
        (9, "erased"),
        (4, "uncorrectable"),
    ]

    result = runtime.run_chain([(3, "w"), (9, "w"), (4, "w")])

    assert runtime.modes_at_cut == ["uncorrectable", "erased", "uncorrectable"]
    assert runtime.marks_seen_by_boot["pchain_cut_2_9_w"] == {8}
    assert runtime.marks_seen_by_boot["pchain_cut_3_4_w"] == set()
    assert runtime.marks_seen_by_boot["pchain_final_3"] == {24}
    assert [cut["fault_at"] for cut in result["phase2_fault_chain"]["cuts"]] == [
        3,
        9,
        4,
    ]
    assert [
        cut.get("mram_torn_word")
        for cut in result["phase2_fault_chain"]["cuts"]
    ] == ["uncorrectable", "erased", "uncorrectable"]
    assert result["phase2_fault_chain"]["cut_count"] == 3
    assert result["fault_type"] == "pc"
    assert result["fault_injected"] is True


def test_chain_second_cut_hard_fault_matches_uninjected_pair_boot() -> None:
    pair_runtime = _Phase2Runtime()
    pair_runtime.miss_pair_second = True
    pair = pair_runtime.run(0, 99)

    chain_runtime = _Phase2Runtime()
    chain_runtime.missed_chain_cut = 2
    chain = chain_runtime.run_chain([(0, "w"), (99, "w"), (1, "w")])

    assert (chain["boot_outcome"], chain["fault_class"]) == (
        pair["boot_outcome"],
        pair["fault_class"],
    ) == ("hard_fault", "unrecoverable")
    metadata = chain["phase2_fault_chain"]
    assert metadata["cut_count"] == 1
    assert metadata["requested_cut_count"] == 3
    assert metadata["first_unreached_cut"] == 2
    assert [cut["fault_at"] for cut in metadata["cuts"]] == [0]
    assert metadata["first_unreached_cut_record"]["fault_at"] == 99
    assert metadata["first_unreached_cut_record"]["unreached_reason"] == (
        "no_write_at_index"
    )
    assert chain["fault_injected"] is True
    assert "skip_reason" not in chain


def test_chain_third_cut_miss_matches_two_cut_pair_final_boot() -> None:
    pair_runtime = _Phase2Runtime(boot_cycles=2)
    pair = pair_runtime.run(0, 1)

    chain_runtime = _Phase2Runtime(boot_cycles=2)
    chain_runtime.missed_chain_cut = 3
    chain_runtime.miss_reason = "vtor_captured"
    chain = chain_runtime.run_chain([(0, "w"), (1, "w"), (99, "w")])

    assert (chain["boot_outcome"], chain["fault_class"]) == (
        pair["boot_outcome"],
        pair["fault_class"],
    ) == ("success", "recoverable")
    metadata = chain["phase2_fault_chain"]
    assert metadata["first_unreached_cut"] == 3
    assert [cut["fault_at"] for cut in metadata["cuts"]] == [0, 1]
    assert [record["cycle"] for record in chain["boot_cycles"]] == [0, 1]
    assert len(chain_runtime.followup_calls) == 1


def test_chain_missed_first_cut_remains_a_skip() -> None:
    runtime = _Phase2Runtime()
    runtime.missed_chain_cut = 1

    result = runtime.run_chain([(99, "w"), (1, "w"), (2, "w")])

    assert result["boot_outcome"] == "skipped"
    assert result["fault_class"] == "skipped"
    assert result["fault_injected"] is False
    assert result["skip_reason"] == "phase2_chain_cut1_no_write_at_index"


def test_chain_missed_third_cut_keeps_postmortem_and_resume_trace() -> None:
    runtime = _Phase2Runtime()
    runtime.missed_chain_cut = 3
    runtime.miss_reason = "no_boot"
    runtime.ns["postmortem_dump_no_boot"] = True
    runtime.ns["resume_trace_no_boot"] = True

    result = runtime.run_chain([(0, "w"), (1, "w"), (99, "w")])

    assert result["boot_outcome"] == "no_boot"
    assert result["postmortem_partition_dump"] == {}
    assert result["resume_trace"] == {}


def test_chain_cross_check_reports_missed_computed_cut_as_infrastructure() -> None:
    runtime = _Phase2Runtime()
    runtime.missed_chain_cut = 3
    expected = SimpleNamespace(identity_hex=lambda: "computed-state")

    result = runtime.run_chain(
        [(0, "w"), (1, "w"), (99, "w")],
        cross_check_expected=expected,
    )

    status = result["phase2_fault_chain"]["cross_check_persistent_state"]
    assert result["boot_outcome"] == "hard_fault"
    assert result.get("infrastructure_error") is True
    assert result["error_kind"] == "recovery_state_cross_check_cut_not_reached"
    assert status["matched"] is False
    assert status["first_unreached_cut"] == 3
    assert status["live_boot_outcome"] == "hard_fault"
    assert "cut 3" in status["error"]


def test_pair_cross_check_reports_missed_computed_cut_as_infrastructure() -> None:
    runtime = _Phase2Runtime()
    runtime.miss_pair_second = True
    expected = SimpleNamespace(identity_hex=lambda: "computed-state")

    result = runtime.run(0, 99, cross_check_expected=expected)

    status = result["phase2_fault"]["cross_check_persistent_state"]
    assert result["boot_outcome"] == "hard_fault"
    assert result.get("infrastructure_error") is True
    assert result["error_kind"] == "recovery_state_cross_check_cut_not_reached"
    assert status["matched"] is False
    assert status["first_unreached_cut"] == 2
    assert status["live_boot_outcome"] == "hard_fault"
    assert "cut 2" in status["error"]


def test_live_pair_cross_check_uses_frozen_marks_after_later_programs_clear_live_marks():
    from recovery_search import first_persistent_difference
    from recovery_state import PersistentState

    control = _Phase2Runtime()
    control.ns["mram_torn_word"] = "uncorrectable"
    control.run()
    expected = PersistentState.from_bytes(
        control.restored_flash[-1], base_address=0x10000000,
        uncorrectable_words=tuple(
            ("nvm", offset) for offset in control.marks_seen_by_boot["p2fault_p3_0_1"]
        ),
    )

    class LaterPrograms(_Phase2Runtime):
        def _apply_cut(self, offset):
            super()._apply_cut(offset)
            self.nvm.marks.clear()

    runtime = LaterPrograms()
    runtime.ns["mram_torn_word"] = "uncorrectable"
    runtime.ns["_snapshot_mram_uncorrectable_offsets"] = lambda: sorted(runtime.nvm.marks)
    runtime.ns["first_persistent_difference"] = first_persistent_difference
    result = runtime.run(cross_check_expected=expected)
    assert result["phase2_fault"]["cross_check_persistent_state"]["matched"] is True


def test_matched_pair_cross_check_defers_recovery_boot_to_explorer() -> None:
    runtime = _Phase2Runtime()
    expected = SimpleNamespace(identity_hex=lambda: "computed-state")
    runtime.ns["first_persistent_difference"] = lambda *_args: None
    runtime.ns["_snapshot_mram_uncorrectable_offsets"] = runtime._fault_offsets
    runtime.ns["_state_search_begin_live_trace"] = lambda _diagnostic: object()
    runtime.ns["_state_search_finish_live_trace"] = (
        lambda _diagnostic, _observation, _cut=None: ("start", (), "base")
    )

    result = runtime.ns["run_phase2_fault"](
        0,
        1,
        cross_check_expected=expected,
        diagnostic={},
    )

    assert result == {
        "phase2_fault": {
            "cross_check_persistent_state": {
                "matched": True,
                "state_identity": "computed-state",
            }
        }
    }
    assert "p2fault_p3_0_1" not in runtime.marks_seen_by_boot


def test_matched_chain_cross_check_defers_final_boot_to_explorer() -> None:
    runtime = _Phase2Runtime()
    expected = SimpleNamespace(identity_hex=lambda: "computed-state")
    runtime.ns["first_persistent_difference"] = lambda *_args: None
    runtime.ns["_state_search_begin_live_trace"] = lambda _diagnostic: object()
    runtime.ns["_state_search_finish_live_trace"] = (
        lambda _diagnostic, _observation, _cut=None: ("start", (), "base")
    )

    result = runtime.ns["run_phase2_fault_chain"](
        [(0, "w"), (1, "w"), (2, "w")],
        cross_check_expected=expected,
        diagnostic={},
    )

    assert result == {
        "phase2_fault_chain": {
            "cross_check_persistent_state": {
                "matched": True,
                "state_identity": "computed-state",
            }
        }
    }
    assert "pchain_final_3" not in runtime.marks_seen_by_boot


def test_pair_and_chain_cross_check_defer_live_trace_materialization_to_mismatch() -> None:
    expected = SimpleNamespace(identity_hex=lambda: "computed-state")
    for is_chain in (False, True):
        # 1. Matched cross-check ends tracing without materializing the trace.
        rt_ok = _Phase2Runtime()
        events_ok: list[str] = []
        rt_ok.ns["first_persistent_difference"] = lambda *_args: None
        rt_ok.ns["_snapshot_mram_uncorrectable_offsets"] = rt_ok._fault_offsets
        rt_ok.ns["_state_search_begin_live_trace"] = lambda _d: "obs"
        rt_ok.ns["_state_search_end_live_trace"] = lambda _d: events_ok.append("end")
        rt_ok.ns["_state_search_materialize_live_trace"] = lambda _o, _c=None: (
            events_ok.append("materialize") or ("start", (), "base")
        )
        diag_ok: dict[str, object] = {}
        if is_chain:
            rt_ok.ns["run_phase2_fault_chain"]([(0, "w"), (1, "w"), (2, "w")], cross_check_expected=expected, diagnostic=diag_ok)
        else:
            rt_ok.ns["run_phase2_fault"](0, 1, cross_check_expected=expected, diagnostic=diag_ok)
        assert "end" in events_ok
        assert "materialize" not in events_ok
        assert "live" not in diag_ok

        # 2. Mismatched cross-check materializes diagnostic['live'] before returning.
        rt_bad = _Phase2Runtime()
        events_bad: list[str] = []
        rt_bad.ns["first_persistent_difference"] = lambda *_args: {"kind": "bytes", "offset": 0}
        rt_bad.ns["_snapshot_mram_uncorrectable_offsets"] = rt_bad._fault_offsets
        rt_bad.ns["_state_search_begin_live_trace"] = lambda _d: "obs"
        rt_bad.ns["_state_search_end_live_trace"] = lambda _d: events_bad.append("end")
        rt_bad.ns["_state_search_materialize_live_trace"] = lambda _o, _c=None: (
            events_bad.append("materialize") or ("start", [{"kind": "write"}], "base")
        )
        diag_bad: dict[str, object] = {}
        if is_chain:
            rt_bad.ns["run_phase2_fault_chain"]([(0, "w"), (1, "w"), (2, "w")], cross_check_expected=expected, diagnostic=diag_bad)
            assert diag_bad.get("ordinal") == 3
        else:
            rt_bad.ns["run_phase2_fault"](0, 1, cross_check_expected=expected, diagnostic=diag_bad)
            assert diag_bad.get("ordinal") == 2
        assert events_bad.count("materialize") == 1
        assert diag_bad.get("live") == ("start", [{"kind": "write"}], "base")


def test_deferred_state_search_pair_cross_check_reuses_tracking_gate() -> None:
    runtime = _Phase2Runtime()
    runtime.miss_pair_second = True
    runtime.ns["tracking_start_address_config"] = 0x20000400
    expected = SimpleNamespace(identity_hex=lambda: "computed-state")

    runtime.run(0, 99, cross_check_expected=expected)

    assert runtime.sweep_tracking_gates == [None, 0x20000400]


def test_deferred_state_search_chain_cross_check_gates_every_segment() -> None:
    runtime = _Phase2Runtime()
    runtime.missed_chain_cut = 3
    runtime.ns["tracking_start_address_config"] = 0x20000400
    expected = SimpleNamespace(identity_hex=lambda: "computed-state")

    runtime.run_chain(
        [(0, "w"), (1, "w"), (99, "w")],
        cross_check_expected=expected,
    )

    assert runtime.sweep_tracking_gates == [0x20000400] * 3


def test_state_search_live_cross_check_routes_deeper_chains_to_chain_injector() -> None:
    calls = []
    expected_state = object()

    def run_chain(cuts, cross_check_expected=None):
        calls.append((cuts, cross_check_expected))
        return {
            "phase2_fault_chain": {
                "cross_check_persistent_state": {"matched": True}
            }
        }

    namespace = {
        "run_phase2_fault": lambda *_args, **_kwargs: None,
        "run_phase2_fault_chain": run_chain,
        "log": lambda _message: None,
    }
    _load_state_search_live_cross_check(namespace)
    chain = [
        {"operation_index": 3, "operation": "write"},
        {"operation_index": 7, "operation": "erase"},
        {"operation_index": 2, "operation": "write"},
    ]

    status = namespace["_state_search_live_cross_check"](
        expected_state, chain, 3, None
    )

    assert calls == [([(3, "w"), (7, "e"), (2, "w")], expected_state)]
    assert status == {"matched": True}


@pytest.mark.parametrize("is_chain", [False, True])
def test_state_search_live_cross_check_keeps_the_missing_cut_snapshot_error(is_chain):
    from recovery_search import first_persistent_difference
    from recovery_state import PersistentState

    cuts = [(0, "w"), (1, "w"), (2, "w")] if is_chain else [(0, "w"), (1, "w")]
    control = _Phase2Runtime()
    control.run_chain(cuts) if is_chain else control.run()
    expected = PersistentState.from_bytes(control.restored_flash[-1], base_address=0x10000000)
    runtime = _Phase2Runtime(missing_snapshot_cut=1)
    runtime.ns["first_persistent_difference"] = first_persistent_difference
    runtime.ns["_snapshot_mram_uncorrectable_offsets"] = lambda: sorted(runtime.nvm.marks)
    names = {"_base_fault_type_code", "_debug_cut_role_record", "_debug_cut_role_records"}
    functions = [node for node in ast.parse(RUNNER.read_text()).body
                 if isinstance(node, ast.FunctionDef) and node.name in names]
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(RUNNER), "exec"), runtime.ns)
    _load_state_search_live_cross_check(runtime.ns)
    recorded_cuts = runtime.ns["_debug_cut_role_records"](cuts)
    with pytest.raises(RuntimeError, match="backend mram.*cut 1.*missing frozen"):
        runtime.ns["_state_search_live_cross_check"](expected, recorded_cuts, len(cuts), None)


def test_state_search_live_cross_check_names_a_computed_cut_not_reached_live() -> None:
    def run_chain(_cuts, cross_check_expected=None):
        assert cross_check_expected is expected_state
        return {
            "phase2_fault_chain": {
                "cross_check_persistent_state": {
                    "matched": False,
                    "infrastructure_error": True,
                    "error": (
                        "recovery state cross-check infrastructure error at cut 3"
                    ),
                    "first_unreached_cut": 3,
                    "live_boot_outcome": "hard_fault",
                }
            }
        }

    expected_state = object()
    namespace = {
        "run_phase2_fault": lambda *_args, **_kwargs: None,
        "run_phase2_fault_chain": run_chain,
        "log": lambda _message: None,
    }
    _load_state_search_live_cross_check(namespace)

    with pytest.raises(RuntimeError, match="infrastructure error at cut 3"):
        namespace["_state_search_live_cross_check"](
            expected_state,
            [
                {"operation_index": 0, "operation": "write"},
                {"operation_index": 1, "operation": "write"},
                {"operation_index": 99, "operation": "write"},
            ],
            3,
            None,
        )


def test_state_search_live_pair_check_names_a_computed_cut_not_reached() -> None:
    def run_pair(*_args, **kwargs):
        assert kwargs["cross_check_expected"] is expected_state
        return {
            "phase2_fault": {
                "cross_check_persistent_state": {
                    "matched": False,
                    "infrastructure_error": True,
                    "error": (
                        "recovery state cross-check infrastructure error at cut 2"
                    ),
                    "first_unreached_cut": 2,
                    "live_boot_outcome": "hard_fault",
                }
            }
        }

    expected_state = object()
    namespace = {
        "run_phase2_fault": run_pair,
        "run_phase2_fault_chain": lambda *_args, **_kwargs: None,
        "log": lambda _message: None,
    }
    _load_state_search_live_cross_check(namespace)

    with pytest.raises(RuntimeError, match="infrastructure error at cut 2"):
        namespace["_state_search_live_cross_check"](
            expected_state,
            [
                {"operation_index": 0, "operation": "write"},
                {"operation_index": 99, "operation": "write"},
            ],
            2,
            None,
        )


def test_phase2_fault_chain_carries_separate_otp_state_between_segments() -> None:
    runtime = _Phase2Runtime()

    class FakeOtp:
        def __init__(self) -> None:
            self.value = bytearray(b"\x00")
            self.restored = []

        def TestSnapshot(self):
            return bytes(self.value)

        def TestRestore(self, value) -> None:
            self.value[:] = bytes(value)
            self.restored.append(bytes(value))

    otp = FakeOtp()
    runtime.ns["backend"]["otp"] = otp
    original_run = runtime._run_until_done

    def run_and_update_otp(cpu, *, label, **kwargs):
        status = original_run(cpu, label=label, **kwargs)
        if label.startswith("pchain_cut_"):
            otp.value[0] += 1
        return status

    runtime.ns["run_until_done"] = run_and_update_otp

    runtime.run_chain([(0, "w"), (1, "w"), (2, "w")])

    assert otp.restored == [b"\x01", b"\x02", b"\x03"]


def test_phase2_fault_chain_refuses_an_unsupported_erase_segment() -> None:
    runtime = _Phase2Runtime()
    runtime.ns["_erase_fault_capability_error"] = (
        lambda require_trace=True: "backend lacks interrupted-erase members"
    )

    with pytest.raises(
        RuntimeError,
        match="phase2 chain erase cut is unsupported: backend lacks",
    ):
        runtime.run_chain([(0, "w"), (1, "e"), (2, "w")])


def test_state_search_accepts_complete_controller_backed_nvm() -> None:
    trace = SimpleNamespace(
        WriteTraceClear=lambda: None,
        WriteTraceEnabled=False,
        WriteTraceCount=0,
        WriteTraceToString=lambda: "",
        EraseTraceClear=lambda: None,
        EraseTraceEnabled=False,
        EraseTraceCount=0,
        EraseTraceToString=lambda: "",
    )
    namespace = {
        "phase2_state_search": {"enabled": True},
        "backend": {
            "kind": "slow",
            "data": SimpleNamespace(Nvm=trace),
            "controller": None,
            "otp": None,
            "write_trace_width_explicit": True,
            "per_write_accurate": True,
        },
        "durability_model": "direct",
        "trace_file_path": "/calibration/trace.csv",
        "os": SimpleNamespace(path=SimpleNamespace(exists=lambda _path: True)),
    }
    _load_state_search_preflight(namespace)

    namespace["_state_search_preflight"]()

    assert namespace["_state_search_trace_target"]() is trace


def test_state_search_accepts_mram_exact_program_trace_without_generic_width() -> None:
    trace = SimpleNamespace(
        ProgramTraceClear=lambda: None,
        ProgramTraceCount=0,
        ProgramTraceToString=lambda: "",
        EraseTraceClear=lambda: None,
        EraseTraceEnabled=False,
        EraseTraceCount=0,
        EraseTraceToString=lambda: "",
    )
    namespace = {
        "phase2_state_search": {"enabled": True},
        "backend": {
            "kind": "mram",
            "data": trace,
            "controller": None,
            "otp": None,
            "write_trace_width_explicit": False,
            "per_write_accurate": True,
        },
        "durability_model": "direct",
        "trace_file_path": "/calibration/ambiguous_trace.csv",
        "program_trace_file_path": "/calibration/program_trace.csv",
        "os": SimpleNamespace(path=SimpleNamespace(exists=lambda _path: True)),
    }
    _load_state_search_preflight(namespace)

    namespace["_state_search_preflight"]()


def test_state_search_refuses_recovery_erase_cuts_without_injection_capability() -> None:
    trace = SimpleNamespace(
        ProgramTraceClear=lambda: None,
        ProgramTraceCount=0,
        ProgramTraceToString=lambda: "",
        EraseTraceClear=lambda: None,
        EraseTraceEnabled=False,
        EraseTraceCount=0,
        EraseTraceToString=lambda: "",
    )
    namespace = {
        "phase2_state_search": {
            "enabled": True,
            "first_cuts": {"fault_types": ["power_loss"]},
            "fault_types": ["power_loss", "interrupted_erase"],
        },
        "backend": {
            "kind": "mram",
            "data": trace,
            "controller": None,
            "otp": None,
            "write_trace_width_explicit": False,
            "per_write_accurate": True,
        },
        "durability_model": "direct",
        "trace_file_path": "/calibration/ambiguous_trace.csv",
        "program_trace_file_path": "/calibration/program_trace.csv",
        "os": SimpleNamespace(path=SimpleNamespace(exists=lambda _path: True)),
        "_erase_fault_capability_error": lambda require_trace=True: (
            "backend lacks interrupted-erase fault injection members"
        ),
    }
    _load_state_search_preflight(namespace)

    with pytest.raises(
        RuntimeError,
        match=(
            "recovery state search recovery erase cuts are unsupported: "
            "backend lacks interrupted-erase fault injection members"
        ),
    ):
        namespace["_state_search_preflight"]()


def test_state_search_accepts_mram_trace_with_complete_deferred_base() -> None:
    trace = SimpleNamespace(
        ProgramTraceClear=lambda: None,
        ProgramTraceCount=0,
        ProgramTraceToString=lambda: "",
        EraseTraceClear=lambda: None,
        EraseTraceEnabled=False,
        EraseTraceCount=0,
        EraseTraceToString=lambda: "",
    )
    namespace = {
        "phase2_state_search": {"enabled": True},
        "backend": {
            "kind": "mram",
            "data": trace,
            "controller": None,
            "otp": None,
            "write_trace_width_explicit": False,
            "per_write_accurate": True,
        },
        "durability_model": "direct",
        "trace_file_path": "/calibration/ambiguous_trace.csv",
        "program_trace_file_path": "/calibration/program_trace.csv",
        "tracking_start_address_config": 0x20000400,
        "_tracking_base_capability_error": lambda: None,
        "_load_tracking_base_state": lambda required, feature: (
            "complete-base" if required else None
        ),
        "os": SimpleNamespace(path=SimpleNamespace(exists=lambda _path: True)),
    }
    _load_state_search_preflight(namespace)

    namespace["_state_search_preflight"]()


@pytest.mark.parametrize(
    ("capability_error", "load_error", "message"),
    [
        (
            "backend lacks tracking-base snapshot members",
            None,
            "cannot cover complete persistent state",
        ),
        (
            None,
            "deferred tracking base snapshot artifact is missing",
            "snapshot artifact is missing",
        ),
    ],
)
def test_state_search_refuses_incomplete_deferred_tracking_base(
    capability_error, load_error, message
) -> None:
    trace = SimpleNamespace(
        ProgramTraceClear=lambda: None,
        ProgramTraceCount=0,
        ProgramTraceToString=lambda: "",
        EraseTraceClear=lambda: None,
        EraseTraceEnabled=False,
        EraseTraceCount=0,
        EraseTraceToString=lambda: "",
    )

    def load_base(required, feature):
        assert required is True
        assert feature == "recovery state search"
        if load_error is not None:
            raise RuntimeError(load_error)
        return "base"

    namespace = {
        "phase2_state_search": {"enabled": True},
        "backend": {
            "kind": "mram",
            "data": trace,
            "controller": None,
            "otp": None,
            "write_trace_width_explicit": False,
            "per_write_accurate": True,
        },
        "durability_model": "direct",
        "trace_file_path": "/calibration/ambiguous_trace.csv",
        "program_trace_file_path": "/calibration/program_trace.csv",
        "tracking_start_address_config": 0x20000400,
        "_tracking_base_capability_error": lambda: capability_error,
        "_load_tracking_base_state": load_base,
        "os": SimpleNamespace(path=SimpleNamespace(exists=lambda _path: True)),
    }
    _load_state_search_preflight(namespace)

    with pytest.raises(RuntimeError, match=message):
        namespace["_state_search_preflight"]()


@pytest.mark.parametrize(
    ("missing_member", "path_exists", "message"),
    [
        ("ProgramTraceToString", True, "ProgramTraceToString"),
        (None, False, "calibration MRAM program trace CSV"),
    ],
)
def test_state_search_refuses_incomplete_mram_program_provenance(
    missing_member, path_exists, message
) -> None:
    members = {
        "ProgramTraceClear": lambda: None,
        "ProgramTraceCount": 0,
        "ProgramTraceToString": lambda: "",
        "EraseTraceClear": lambda: None,
        "EraseTraceEnabled": False,
        "EraseTraceCount": 0,
        "EraseTraceToString": lambda: "",
    }
    if missing_member is not None:
        members.pop(missing_member)
    namespace = {
        "phase2_state_search": {"enabled": True},
        "backend": {
            "kind": "mram",
            "data": SimpleNamespace(**members),
            "controller": None,
            "otp": None,
            "write_trace_width_explicit": False,
            "per_write_accurate": True,
        },
        "durability_model": "direct",
        "trace_file_path": "/calibration/ambiguous_trace.csv",
        "program_trace_file_path": "/calibration/program_trace.csv",
        "os": SimpleNamespace(
            path=SimpleNamespace(exists=lambda _path: path_exists)
        ),
    }
    _load_state_search_preflight(namespace)

    with pytest.raises(RuntimeError, match=message):
        namespace["_state_search_preflight"]()


@pytest.mark.parametrize("measured,cap", [(2, 5), (9, 5), (0, 5)])
@pytest.mark.parametrize("quick", [False, True])
@pytest.mark.parametrize("code", ["w", "e"])
def test_phase2_grid_uses_measured_range_before_sampling(measured, cap, quick, code):
    profile = load_profile(ROOT / "profiles/esp_idf_ota_rollback_phase2fault.yaml")
    profile.fault_sweep.phase2_fault.max_points = cap
    profile.fault_sweep.phase2_fault.fault_types = [
        "power_loss" if code == "w" else "interrupted_erase"
    ]

    def measure(request):
        _, first, first_code = request.split(":")
        runtime = _Phase2Runtime()
        runtime.measurement_writes = measured
        runtime.measurement_erases = measured
        return runtime.ns["run_phase2_fault"](
            int(first), 0, first_code, measure_only=True,
        )["stage_measurement"]

    plan = build_fault_plan(
        profile, CalibrationInputs(max_writes=8, total_erases=2),
        quick=quick, measure_stage=measure,
    )
    points = [int(wire.split(":")[2]) for wire in plan.fault_types_list
              if wire.startswith("p2:")]
    assert all(0 <= point < min(measured, cap) for point in points)
    assert set(points) == (set() if measured == 0 else
                           {0, min(measured, cap) // 2, min(measured, cap) - 1}
                           if quick else set(range(min(measured, cap))))
    assert plan.secondary_stage_bounds
    assert all(bound["measured"] == measured and bound["cap"] == cap
               and bound["planned_range"] == min(measured, cap)
               for bound in plan.secondary_stage_bounds)


@pytest.mark.parametrize("selection", ["pairs", "chains"])
def test_explicit_phase2_indices_are_refused_after_measurement(selection):
    profile = load_profile(ROOT / "profiles/esp_idf_ota_rollback_phase2fault.yaml")
    config = profile.fault_sweep.phase2_fault
    config.pairs = [(0, 2)] if selection == "pairs" else []
    config.chains = [[(0, "power_loss"), (2, "power_loss")]] if selection == "chains" else []

    def measure(request):
        runtime = _Phase2Runtime()
        if selection == "pairs":
            return runtime.ns["run_phase2_fault"](0, 0, measure_only=True)["stage_measurement"]
        return runtime.ns["run_phase2_fault_chain"]([(0, "w")], measure_only=True)["stage_measurement"]

    with pytest.raises(ProfileError, match="index 2 is outside measured count 2"):
        build_fault_plan(profile, CalibrationInputs(max_writes=8), measure_stage=measure)
    if selection == "pairs":
        config.pairs = [(0, 1)]
    else:
        config.chains = [[(0, "power_loss"), (1, "power_loss")]]
    plan = build_fault_plan(profile, CalibrationInputs(max_writes=8), measure_stage=measure)
    assert any(wire.startswith(("p2:", "pc:")) for wire in plan.fault_types_list)


def test_phase2_grid_measures_each_first_cut_separately():
    profile = load_profile(ROOT / "profiles/esp_idf_ota_rollback_phase2fault.yaml")
    profile.fault_sweep.phase2_fault.first_fault_types = ["power_loss"]
    profile.fault_sweep.phase2_fault.max_points = 5
    calls = []

    def measure(request):
        calls.append(request)
        _, first, code = request.split(":")
        runtime = _Phase2Runtime()
        runtime.measurement_writes = int(first) + 1
        return runtime.ns["run_phase2_fault"](
            int(first), 0, code, measure_only=True,
        )["stage_measurement"]

    plan = build_fault_plan(profile, CalibrationInputs(max_writes=8), measure_stage=measure)
    assert calls == ["p2:0:w", "p2:4:w", "p2:7:w"]
    assert [bound["measured"] for bound in plan.secondary_stage_bounds] == [1, 5, 8]
    assert all(int(wire.split(":")[2]) < min(int(wire.split(":")[1]) + 1, 5)
               for wire in plan.fault_types_list if wire.startswith("p2:"))


def test_secondary_measurement_refuses_an_unfinished_boot():
    runtime = _Phase2Runtime()
    with pytest.raises(RuntimeError, match="measurement did not complete"):
        runtime.ns["_secondary_stage_measurement"]({"reason": "budget"})


@pytest.mark.parametrize("evidence", [
    {"terminal_self_branch_observation": {"rule": "fault_handler_self_branch"}},
    {"fault_handler_early_stop": {"detected": True}},
])
def test_secondary_measurement_accepts_a_proven_terminal_recovery(evidence):
    runtime = _Phase2Runtime()
    row = runtime.ns["_secondary_stage_measurement"]({"reason": "budget", **evidence})
    assert row["stage_measurement"]["program"] == runtime.nvm.TotalWordWrites
    assert row["stage_measurement"]["erase"] == runtime.nvm.TotalPageErases


def test_controller_state_mode_plans_nine_two_cut_points(tmp_path: Path) -> None:
    base = ROOT / "profiles" / "naive_bare_copy.yaml"
    path = tmp_path / "controller_state_phase2.yaml"
    path.write_text(
        f"base_profile: {base}\n"
        "name: controller_state_phase2\n"
        "fault_sweep:\n"
        "  phase2_fault:\n"
        "    enabled: true\n"
        "    fault_types: [power_loss]\n"
        "    max_points: 12\n",
        encoding="utf-8",
    )
    profile = load_profile(path, repo_root=ROOT)
    plan = build_fault_plan(
        profile,
        CalibrationInputs(max_writes=profile.fault_sweep.max_writes),
        quick=True,
    )
    phase2_types = [
        fault_type
        for fault_type in plan.fault_types_list or []
        if fault_type.startswith("p2:")
    ]

    assert profile.flash_backend == "nvm_ctrl"
    assert profile.fault_sweep.evaluation_mode == "state"
    assert len(phase2_types) == 9
    for fault_type in phase2_types:
        _, p1_raw, p2_raw, p1_type, p2_type = fault_type.split(":")
        runtime = _StatePhase2Runtime()
        result = runtime.run(
            int(p1_raw), int(p2_raw), p1_type=p1_type, p2_type=p2_type
        )
        assert result["fault_injected"] is True
        assert result["boot_outcome"] == "success"
        assert runtime.calls == [int(p1_raw), int(p2_raw), -1]


def test_controller_state_mode_runs_both_cuts_and_final_copy_without_runfor() -> None:
    runtime = _StatePhase2Runtime()

    result = runtime.run(3, 9)

    assert runtime.calls == [3, 9, -1]
    assert result["fault_injected"] is True
    assert result["boot_outcome"] == "success"
    assert result["boot_slot"] == "exec"
    assert result["fault_class"] == "recoverable"
    assert result["phase2_fault"]["p1_injected"] is True
    assert result["phase2_fault"]["p2_injected"] is True
    assert result["phase2_fault"]["p1_fault_address"] == "0x1000200c"
    assert result["phase2_fault"]["p2_fault_address"] == "0x10002024"
    assert result["phase2_fault"]["p2_total_ops"] == 10
    assert result["signals"]["trace_replay_mode"] == "state"
    assert result["signals"]["copy_completed"] is True
    assert result["phase2_fault"]["p1_fault_semantic_state"]["cut"] == 3
    assert result["phase2_fault"]["p2_fault_semantic_state"]["cut"] == 9
    assert result["semantic_state"]["segment"] == "final"


def test_controller_state_mode_keeps_non_program_second_cuts_refused() -> None:
    runtime = _StatePhase2Runtime()

    result = runtime.run(3, 1, p2_type="e")

    assert runtime.calls == []
    assert result["skip_reason"] == "phase2_state_mode_fault_type_unsupported"
    assert result["phase2_fault"]["skip_reason"] == (
        "state_mode_fault_type_unsupported"
    )


def test_phase2_dispatch_routes_only_controller_state_mode_to_state_model() -> None:
    source = RUNNER.read_text(encoding="utf-8")

    assert "evaluation_mode == 'state' and backend.get('kind') == 'slow'" in source
    assert "return run_phase2_state_fault(p1_at, p2_at, p1_type, p2_type)" in source


def test_phase2_fault_restores_uncorrectable_words_for_both_later_boots() -> None:
    runtime = _Phase2Runtime()
    runtime.ns["mram_torn_word"] = "uncorrectable"

    result = runtime.run()

    assert runtime.marks_seen_by_boot["p2fault_p2_0_1"] == {8}
    assert runtime.marks_seen_by_boot["p2fault_p3_0_1"] == {16}
    assert result["phase2_fault"]["p1_fault_semantic_state"][
        "uncorrectable_offsets"
    ] == [8]
    assert result["phase2_fault"]["p2_fault_semantic_state"][
        "uncorrectable_offsets"
    ] == [16]
    recovery = result["phase2_fault"]["recovery_boot_signals"]
    assert recovery["uncorrectable_read"]["read_count"] == 1
    assert recovery["uncorrectable_read"]["word_addresses"] == ["0x10000008"]
    assert recovery["uncorrectable_read"]["reads"][0]["pc"] == "0x10000040"


def test_phase2_fault_runs_followup_boots_and_probes_each_boundary() -> None:
    runtime = _Phase2Runtime(boot_cycles=2)

    result = runtime.run()

    assert [record["cycle"] for record in result["boot_cycles"]] == [0, 1]
    assert result["boot_cycles"][1]["signals"]["hook_effect"] == "written"
    assert result["multi_boot_analysis"] == {"status": "stable_success"}
    assert runtime.hook_calls == [1]
    boundary_cuts = [
        context.get("phase2_cut")
        for context in runtime.semantic_contexts
        if context.get("stage") == "fault_snapshot"
    ]
    assert boundary_cuts == [1, 2]
    boot_cycles = [
        context.get("cycle")
        for context in runtime.semantic_contexts
        if context.get("stage") == "boot_cycle"
    ]
    assert boot_cycles == [0, 1]


def test_phase2_fault_draws_and_records_each_cuts_torn_word_mode() -> None:
    runtime = _Phase2Runtime()
    runtime.ns["mram_torn_word_choices"] = [(3, "uncorrectable"), (9, "erased")]

    result = runtime.run(3, 9)

    assert runtime.modes_at_cut == ["uncorrectable", "erased"]
    assert result["phase2_fault"]["p1_mram_torn_word"] == "uncorrectable"
    assert result["phase2_fault"]["p2_mram_torn_word"] == "erased"
    assert result["mram_torn_word"] == "uncorrectable"


def test_phase2_erase_first_cut_draws_records_and_carries_uncorrectable_words() -> None:
    runtime = _Phase2Runtime()
    runtime.ns["mram_torn_word_choices"] = [(3, "uncorrectable"), (9, "erased")]

    result = runtime.run(3, 9, "e", "w")

    assert runtime.modes_at_cut == ["uncorrectable", "erased"]
    assert runtime.marks_seen_by_boot["p2fault_p2_3_9"] == {8}
    assert result["phase2_fault"]["p1_fault_type"] == "e"
    assert result["phase2_fault"]["p1_mram_torn_word"] == "uncorrectable"
    assert result["phase2_fault"]["p2_mram_torn_word"] == "erased"


def test_phase2_erase_first_cut_records_each_flash_outcome_draw() -> None:
    runtime = _Phase2Runtime()
    runtime.flash_choices = {3: "partial_bits", 9: "programmed"}

    result = runtime.run(3, 9, "e", "w")

    assert result["torn_word"] == "partial_bits"
    assert result["phase2_fault"]["p1_torn_word"] == "partial_bits"
    assert result["phase2_fault"]["p2_torn_word"] == "programmed"


def test_erase_first_capability_check_names_missing_injection_and_trace() -> None:
    tree = ast.parse(RUNNER.read_text(encoding="utf-8"))
    function = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_erase_fault_capability_error"
    )
    namespace = {"backend": {"kind": "fast", "data": SimpleNamespace()}}
    exec(
        compile(ast.Module(body=with_provisioning([function]), type_ignores=[]), str(RUNNER), "exec"),
        namespace,
    )
    check = namespace["_erase_fault_capability_error"]

    assert check() == "backend lacks interrupted-erase fault injection members"

    injection_only = SimpleNamespace(
        FaultAtPageErase=0,
        EraseFaultMode=0,
        EraseFaultFired=False,
        TotalPageErases=0,
    )
    namespace["backend"] = {"kind": "fast", "data": injection_only}
    assert check() == "backend lacks erase tracing members"

"""Tests for declarative machine_properties and read-only boot_cycle_hook skipping."""

from __future__ import annotations

import ast
import base64
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from profile_loader import ProfileError, load_profile


RUNTIME_SWEEP_PATH = SCRIPTS_DIR / "run_runtime_fault_sweep.py"


def _load_runtime_functions(*names: str, extra_globals: dict | None = None) -> dict:
    source = RUNTIME_SWEEP_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(RUNTIME_SWEEP_PATH))
    selected = []
    wanted = set(names)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in wanted:
            selected.append(node)
    missing = wanted - {n.name for n in selected}
    assert not missing, f"missing runtime functions: {sorted(missing)}"
    mod = ast.Module(body=selected, type_ignores=[])
    ns = dict(extra_globals or {})
    exec(compile(mod, str(RUNTIME_SWEEP_PATH), "exec"), ns, ns)
    return ns


def _write_minimal_profile(tmp_path: Path, overrides: dict | None = None) -> Path:
    repl = tmp_path / "board.repl"
    repl.write_text('using "platforms/cortex_m4_flash_fast.repl"\n', encoding="utf-8")
    elf = tmp_path / "boot.elf"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 60)
    img_exec = tmp_path / "exec.bin"
    img_exec.write_bytes(b"\x00\x00\x02\x20\x01\x01\x00\x10" + b"\x11" * 248)
    img_staging = tmp_path / "staging.bin"
    img_staging.write_bytes(b"\x00\x00\x02\x20\x01\x01\x00\x10" + b"\x22" * 248)

    data: dict = {
        "schema_version": 1,
        "name": "machine_props_test",
        "platform": "board.repl",
        "flash_backend": "faultFlash",
        "bootloader": {"elf": "boot.elf", "entry": "0x10000000"},
        "memory": {
            "sram": {"start": "0x20000000", "end": "0x20020000"},
            "slots": {
                "exec": {"base": "0x10000000", "size": "0x10000"},
                "staging": {"base": "0x10010000", "size": "0x10000"},
            },
            "write_granularity": 4,
        },
        "images": {"exec": "exec.bin", "staging": "staging.bin"},
        "success_criteria": {"vtor_in_slot": "exec"},
        "fault_sweep": {
            "mode": "runtime",
            "evaluation_mode": "execute",
            "boot_cycles": 2,
            "skip_followup_on_terminal_fault": True,
        },
        "strict_validation": True,
    }
    if overrides:
        for k, v in overrides.items():
            if k == "fault_sweep" and isinstance(v, dict):
                data["fault_sweep"].update(v)
            else:
                data[k] = v
    prof_path = tmp_path / "profile.yaml"
    prof_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return prof_path


def _var_map(robot_vars: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for entry in robot_vars:
        key, _, val = entry.partition(":")
        out[key] = val
    return out


class TestMachinePropertiesProfileParsing:
    def test_parses_machine_properties_and_emits_robot_var(self, tmp_path: Path):
        prof_path = _write_minimal_profile(
            tmp_path,
            {
                "machine_properties": {
                    "sysbus.cpu": {"PerformanceInMips": 150},
                    "sysbus.resetctl": {"ResetModelHook": True, "Mode": "Strict"},
                }
            },
        )
        prof = load_profile(prof_path)
        assert prof.machine_properties == {
            "sysbus.cpu": {"PerformanceInMips": 150},
            "sysbus.resetctl": {"ResetModelHook": True, "Mode": "Strict"},
        }
        rv = _var_map(prof.robot_vars(tmp_path))
        assert "MACHINE_PROPERTIES_B64" in rv
        decoded = json.loads(base64.b64decode(rv["MACHINE_PROPERTIES_B64"]).decode("utf-8"))
        assert decoded == prof.machine_properties
        assert rv.get("SKIP_FOLLOWUP_ON_TERMINAL_FAULT") == "true"

    def test_peripheral_properties_alias_supported(self, tmp_path: Path):
        prof_path = _write_minimal_profile(
            tmp_path,
            {"peripheral_properties": {"sysbus.cpu": {"PerformanceInMips": 80}}},
        )
        prof = load_profile(prof_path)
        assert prof.machine_properties == {"sysbus.cpu": {"PerformanceInMips": 80}}

    def test_rejects_both_machine_and_peripheral_properties(self, tmp_path: Path):
        prof_path = _write_minimal_profile(
            tmp_path,
            {
                "machine_properties": {"sysbus.cpu": {"PerformanceInMips": 80}},
                "peripheral_properties": {"sysbus.cpu": {"PerformanceInMips": 150}},
            },
        )
        with pytest.raises(ProfileError, match="not both"):
            load_profile(prof_path)

    @pytest.mark.parametrize(
        "bad_value,match",
        [
            (["sysbus.cpu"], "expected mapping"),
            ({"": {"PerformanceInMips": 80}}, "non-empty strings"),
            ({"sysbus.cpu": {}}, "non-empty mapping"),
            ({"sysbus.cpu": {"bad name!": 80}}, "invalid property name"),
            ({"sysbus.cpu": {"PerformanceInMips": [80]}}, "expected scalar"),
            ({"sysbus.cpu": {"PerformanceInMips": None}}, "expected scalar"),
            ({"sysbus.cpu": {"PerformanceInMips": float("inf")}}, "must be finite"),
        ],
    )
    def test_rejects_invalid_machine_properties(self, tmp_path: Path, bad_value, match: str):
        prof_path = _write_minimal_profile(tmp_path, {"machine_properties": bad_value})
        with pytest.raises(ProfileError, match=match):
            load_profile(prof_path)

    def test_machine_properties_preserved_across_initial_states(self, tmp_path: Path):
        prof_path = _write_minimal_profile(
            tmp_path,
            {
                "machine_properties": {"sysbus.cpu": {"PerformanceInMips": 150}},
                "initial_states": [{"name": "s1", "description": "seed 1"}],
            },
        )
        prof = load_profile(prof_path)
        resolved = prof.resolve_initial_state(prof.initial_states[0])
        assert resolved.machine_properties == {"sysbus.cpu": {"PerformanceInMips": 150}}

    def test_boot_cycle_hook_mapping_readonly_sets_skip_flag(self, tmp_path: Path):
        hook = tmp_path / "hook.py"
        hook.write_text("# read-only check\n", encoding="utf-8")
        prof_path = _write_minimal_profile(
            tmp_path,
            {
                "fault_sweep": {
                    "boot_cycle_hook": {
                        "path": "hook.py",
                        "mutates_state": False,
                    }
                }
            },
        )
        prof = load_profile(prof_path)
        assert prof.fault_sweep.boot_cycle_hook == str(hook.resolve())
        assert prof.fault_sweep.boot_cycle_hook_mutates_state is False
        assert prof.fault_sweep.boot_cycle_hook_skip_on_terminal_fault is True
        rv = _var_map(prof.robot_vars(tmp_path))
        assert rv.get("BOOT_CYCLE_HOOK_SKIP_ON_TERMINAL_FAULT") == "true"

    def test_boot_cycle_hook_string_defaults_to_mutating_and_no_skip(self, tmp_path: Path):
        hook = tmp_path / "hook.py"
        hook.write_text("# mutating hook\n", encoding="utf-8")
        prof_path = _write_minimal_profile(
            tmp_path,
            {"fault_sweep": {"boot_cycle_hook": "hook.py"}},
        )
        prof = load_profile(prof_path)
        assert prof.fault_sweep.boot_cycle_hook_mutates_state is True
        assert prof.fault_sweep.boot_cycle_hook_skip_on_terminal_fault is False
        rv = _var_map(prof.robot_vars(tmp_path))
        assert "BOOT_CYCLE_HOOK_SKIP_ON_TERMINAL_FAULT" not in rv

    def test_boot_cycle_hook_flat_flag_and_conflict_checks(self, tmp_path: Path):
        hook = tmp_path / "hook.py"
        hook.write_text("# check\n", encoding="utf-8")
        prof_path = _write_minimal_profile(
            tmp_path,
            {
                "fault_sweep": {
                    "boot_cycle_hook": "hook.py",
                    "boot_cycle_hook_skip_on_terminal_fault": True,
                }
            },
        )
        prof = load_profile(prof_path)
        assert prof.fault_sweep.boot_cycle_hook_skip_on_terminal_fault is True

        conflict_path = _write_minimal_profile(
            tmp_path,
            {
                "fault_sweep": {
                    "boot_cycle_hook": {"script": "hook.py", "skip_on_terminal_fault": True},
                    "boot_cycle_hook_skip_on_terminal_fault": False,
                }
            },
        )
        with pytest.raises(ProfileError, match="cannot set both"):
            load_profile(conflict_path)

        orphan_path = _write_minimal_profile(
            tmp_path,
            {"fault_sweep": {"boot_cycle_hook_skip_on_terminal_fault": True}},
        )
        with pytest.raises(ProfileError, match="requires fault_sweep.boot_cycle_hook"):
            load_profile(orphan_path)


class TestMachinePropertiesRuntimeBehavior:
    def test_apply_machine_properties_updates_cpu_and_step_limit(self):
        cpu = SimpleNamespace(PerformanceInMips=100)
        resetctl = SimpleNamespace(
            ResetModelHook=False,
            Sub=SimpleNamespace(Threshold=1),
        )
        machine = {
            "sysbus.cpu": cpu,
            "sysbus.resetctl": resetctl,
        }
        ns = _load_runtime_functions(
            "_resolve_machine_property_peripheral",
            "_coerce_machine_property_value",
            "apply_machine_properties",
            "resolve_runtime_step_limit",
            extra_globals={
                "monitor": SimpleNamespace(Machine=machine),
                "machine_properties": {
                    "sysbus.cpu": {"PerformanceInMips": 150},
                    "resetctl": {"ResetModelHook": True, "Sub.Threshold": 7},
                },
                "get_optional_var": lambda _k, default="": default,
            },
        )
        before = ns["resolve_runtime_step_limit"](0, "0.5", cpu)
        assert before["performance_mips"] == 100.0
        assert before["value"] == 800_000_000

        applied = ns["apply_machine_properties"]()
        assert applied == 3
        assert cpu.PerformanceInMips == 150
        assert resetctl.ResetModelHook is True
        assert resetctl.Sub.Threshold == 7

        after = ns["resolve_runtime_step_limit"](0, "0.5", cpu)
        assert after["performance_mips"] == 150.0
        assert after["value"] == 1_200_000_000

    def test_apply_machine_properties_rejects_missing_peripheral_or_attr(self):
        machine = {"sysbus.cpu": SimpleNamespace(PerformanceInMips=100)}
        ns = _load_runtime_functions(
            "_resolve_machine_property_peripheral",
            "_coerce_machine_property_value",
            "apply_machine_properties",
            extra_globals={"monitor": SimpleNamespace(Machine=machine)},
        )
        with pytest.raises(RuntimeError, match="not found on machine"):
            ns["apply_machine_properties"](
                properties={"sysbus.missing": {"Flag": True}}
            )
        with pytest.raises(RuntimeError, match="has no property"):
            ns["apply_machine_properties"](
                properties={"sysbus.cpu": {"DoesNotExist": 1}}
            )

    def test_skip_followup_stays_active_with_machine_properties_and_readonly_hook(self):
        ns = _load_runtime_functions(
            "_is_unrecoverable_terminal_fault_for_followup_skip",
            extra_globals={
                "machine_properties": {"sysbus.cpu": {"PerformanceInMips": 150}},
                "boot_cycle_hook": "",
                "boot_cycle_hook_skip_on_terminal_fault": False,
            },
        )
        fn = ns["_is_unrecoverable_terminal_fault_for_followup_skip"]
        status = {"reason": "cpu_lockup", "erases": 0}

        # Declarative machine_properties with no boot_cycle_hook: skip stays active.
        assert fn("hard_fault", "unrecoverable", {}, status, 0) is True
        # Non-zero persistent writes prevent skipping.
        assert fn("hard_fault", "unrecoverable", {}, status, 1) is False
        # Non-zero erases prevent skipping.
        assert fn("hard_fault", "unrecoverable", {}, {"reason": "cpu_lockup", "erases": 1}, 0) is False

        # Default mutating boot_cycle_hook disables skipping.
        ns["boot_cycle_hook"] = "/tmp/hook.py"
        ns["boot_cycle_hook_skip_on_terminal_fault"] = False
        assert fn("hard_fault", "unrecoverable", {}, status, 0) is False

        # Read-only / skip_on_terminal_fault boot_cycle_hook re-enables skipping.
        ns["boot_cycle_hook_skip_on_terminal_fault"] = True
        assert fn("hard_fault", "unrecoverable", {}, status, 0) is True

    def test_build_fault_result_uses_recovery_writes_for_followup_skip(self):
        seen_writes = []
        skip_flags = []

        def fake_classify(outcome, _slot, _signals, effective_criteria=None):
            return "unrecoverable"

        def fake_skip_pred(outcome, fclass, signals, p2_status, rec_writes):
            seen_writes.append(rec_writes)
            return int(rec_writes or 0) == 0 and p2_status.get("reason") == "unmapped_fetch"

        def fake_followup(
            boot_outcome, boot_slot, signals, initial_status=None,
            fault_injected=False, label="", effective_criteria=None,
            cycle_wall_timeout=None, skip_if_initial_failed=False,
        ):
            skip_flags.append(skip_if_initial_failed)
            return [{"cycle": 0, "boot_outcome": boot_outcome}], {}, 0

        ns = _load_runtime_functions(
            "_build_fault_result",
            extra_globals={
                "_time": SimpleNamespace(time=lambda: 0.0),
                "classify_fault_result": fake_classify,
                "merge_verification_probe_signals": lambda _s: None,
                "skip_followup_on_terminal_fault": True,
                "boot_cycles": 2,
                "_is_unrecoverable_terminal_fault_for_followup_skip": fake_skip_pred,
                "run_followup_boot_cycles": fake_followup,
                "set_multiboot_cycles_run": lambda s, recs: s.__setitem__("multiboot_cycles_run", len(recs)),
                "collect_semantic_state": lambda _ctx: None,
                "postmortem_dump_no_boot": False,
                "resume_trace_no_boot": False,
                "fmt_u32": lambda v: f"0x{int(v):08X}",
                "as_int": int,
                "log": lambda _m: None,
                "backend": {"kind": "mram"},
                "_writeback_snapshot_reconstruction_status": None,
                "_apply_rc_injection_result_contract": lambda *_a, **_kw: None,
                "writeback_active": lambda: False,
                "durability_model": "direct",
            },
        )
        signals = {}
        # Phase-1 actual_writes=5 must not prevent skipping when cycle-0 recovery_writes=0.
        ns["_build_fault_result"](
            fault_at=4,
            fault_type="w",
            fault_injected=True,
            fault_address=0x10100004,
            actual_writes=5,
            signals=signals,
            boot_outcome="no_boot",
            boot_slot=None,
            p2_status={"reason": "unmapped_fetch", "writes": 0, "erases": 0},
            extra_fields={"recovery_writes": 0},
        )
        assert seen_writes == [0]
        assert skip_flags == [True]
        assert signals.get("followup_skipped_on_terminal_fault") is True

        # When cycle-0 recovery_writes > 0, follow-up must NOT be skipped.
        signals2 = {}
        ns["_build_fault_result"](
            fault_at=4,
            fault_type="w",
            fault_injected=True,
            fault_address=0x10100004,
            actual_writes=5,
            signals=signals2,
            boot_outcome="no_boot",
            boot_slot=None,
            p2_status={"reason": "unmapped_fetch", "writes": 2, "erases": 0},
            extra_fields={"recovery_writes": 2},
        )
        assert seen_writes == [0, 2]
        assert skip_flags == [True, False]
        assert "followup_skipped_on_terminal_fault" not in signals2

    def test_export_repro_includes_machine_properties(self, tmp_path: Path):
        import hashlib
        import export_repro

        prof_path = _write_minimal_profile(
            tmp_path,
            {
                "machine_properties": {
                    "sysbus.cpu": {"PerformanceInMips": 150},
                    "sysbus.resetctl": {"ResetModelHook": True},
                }
            },
        )
        nvm_bytes = b"\xff" * 0x20000
        snap_path = tmp_path / "fault_snap.bin"
        snap_path.write_bytes(nvm_bytes)
        report = {
            "schema_version": 2,
            "profile": "machine_props_test",
            "profile_path": str(prof_path),
            "runtime_sweep_results": [
                {
                    "fault_at": 1,
                    "fault_type": "w",
                    "fault_injected": True,
                    "fault_address": "0x10000004",
                    "boot_outcome": "no_boot",
                    "boot_slot": None,
                    "fault_class": "unrecoverable",
                    "fault_snapshot_file": str(snap_path),
                    "fault_snapshot_sha256": hashlib.sha256(nvm_bytes).hexdigest(),
                    "signals": {},
                }
            ],
            "summary": {"runtime_sweep": {}},
            "verdict": "FAIL",
        }
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        bundle_dir = tmp_path / "bundle"
        export_repro.export_reproducer(
            report=report_path,
            profile=prof_path,
            output=bundle_dir,
            point="w:1",
            repo_root=tmp_path,
        )
        meta = json.loads((bundle_dir / "state" / "persistent_state.json").read_text(encoding="utf-8"))
        assert meta["recovery_config"]["machine_properties"] == {
            "sysbus.cpu": {"PerformanceInMips": 150},
            "sysbus.resetctl": {"ResetModelHook": True},
        }
        runner_src = (bundle_dir / "reproduce_recovery.py").read_text(encoding="utf-8")
        assert "_apply_repro_machine_properties()" in runner_src


#!/usr/bin/env python3
"""Unit tests for multi-phase update_sequence support."""

from __future__ import annotations

import ast
import hashlib
import json
import tempfile
import textwrap
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"

import sys

sys.path.insert(0, str(SCRIPTS))

from profile_loader import ProfileError, load_profile  # noqa: E402
from export_repro import _recovery_success_context  # noqa: E402
from fault_inject import FaultResult  # noqa: E402
from invariants import check_reference_state_atomicity  # noqa: E402
from recovery_state import completed_writes_before_cut  # noqa: E402
from sweep import validate_runtime_fault_mode_compat  # noqa: E402


class UpdateSequenceSchemaTest(unittest.TestCase):
    def _write_profile(self, tempdir: Path, body: str) -> Path:
        path = tempdir / "profile.yaml"
        path.write_text(textwrap.dedent(body), encoding="utf-8")
        return path

    def _write_image(self, tempdir: Path, name: str, fill: int) -> Path:
        path = tempdir / name
        path.write_bytes(bytes([fill]) * 8192)
        return path

    def test_update_phase_refuses_an_effect_missing_from_the_storage_model(self) -> None:
        import yaml

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Derive a phase campaign from a tracked, loadable profile.
            raw = yaml.safe_load((ROOT / "examples/phase2_mram_parity/profile_followup.yaml").read_text())
            raw["update_sequence"] = [
                {"name": "prepare", "fault_injection": False,
                 "success_criteria": {"expected_image": "exec"}},
                {"name": "campaign", "fault_injection": True,
                 "fault_types": ["power_loss", "silent_write_failure"]},
            ]
            path = root / "profile.yaml"
            path.write_text(yaml.safe_dump(raw))
            with self.assertRaisesRegex(ProfileError, r"update_sequence\[1\].fault_types.*silent_write_failure.*NVMemory.*selected by"):
                load_profile(path, repo_root=ROOT)
            raw["update_sequence"][1]["fault_types"] = ["power_loss"]
            path.write_text(yaml.safe_dump(raw))
            self.assertTrue(load_profile(path, repo_root=ROOT))

    def test_update_sequence_infers_fault_phase_start_images_and_robot_payload(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            v1 = self._write_image(tempdir, "v1.bin", 0x11)
            v2 = self._write_image(tempdir, "v2.bin", 0x22)
            v3 = self._write_image(tempdir, "v3.bin", 0x33)
            hook = tempdir / "confirm.py"
            hook.write_text("pass\n", encoding="utf-8")
            setup = tempdir / "phase_setup.resc"
            setup.write_text("# phase setup\n", encoding="utf-8")

            profile_path = self._write_profile(
                tempdir,
                f"""
                schema_version: 1
                name: multi_phase
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: {{ start: 0x20000000, end: 0x20020000 }}
                  write_granularity: 4
                  slots:
                    exec: {{ base: 0x10000000, size: 0x2000 }}
                    staging: {{ base: 0x10002000, size: 0x2000 }}
                images:
                  exec: {v1}
                success_criteria:
                  vtor_in_slot: exec
                  image_hash: true
                  expected_image: staging
                fault_sweep:
                  mode: runtime
                  evaluation_mode: execute
                  fault_types: [power_loss]
                invariants: [reference_state_atomicity]
                invariant_config:
                  reference_state_atomicity:
                    control:
                      fault_site:
                        phase: second_upgrade_faulted
                        outcomes: [hard_fault]
                        ranges:
                          - {{ start: 0x10000000, end: 0x1000000f }}
                        address_path: crash.stacked_pc
                update_sequence:
                  - name: initial_upgrade
                    images:
                      staging: {v2}
                    setup_script: {setup}
                    pre_boot_state:
                      - {{ address: 0x10003FF0, u32: 0x12345678 }}
                    success_criteria:
                      vtor_in_slot: exec
                      image_hash: true
                      expected_image: staging
                      terminal_after_reset: false
                    boot_cycles: 2
                    boot_cycle_hook: {hook}
                    fault_injection: false
                  - name: second_upgrade_faulted
                    images:
                      staging: {v3}
                    pre_boot_state:
                      - {{ address: 0x10003FF0, u32: 0x87654321 }}
                    success_criteria:
                      vtor_in_slot: exec
                      image_hash: false
                      terminal_after_reset: true
                    boot_cycles: 3
                    fault_injection: true
                    fault_types: [power_loss, bit_corruption]
                expect:
                  should_find_issues: false
                """,
            )

            profile = load_profile(profile_path)
            self.assertTrue(profile.has_update_sequence)
            self.assertEqual(profile.faulted_update_phase.name, "second_upgrade_faulted")
            self.assertEqual(profile.fault_sweep.boot_cycles, 3)
            self.assertEqual(profile.fault_sweep.fault_types, ["power_loss", "bit_corruption"])
            self.assertEqual(profile.images["exec"], str(v2))
            self.assertEqual(profile.images["staging"], str(v3))
            recovery_criteria, recovery_images = _recovery_success_context(profile)
            self.assertFalse(recovery_criteria.has_image_scoped_checks)
            self.assertTrue(recovery_criteria.terminal_after_reset)
            self.assertEqual(recovery_images["staging"], str(v3))

            robot_vars = profile.robot_vars(ROOT)
            seq_var = next(v for v in robot_vars if v.startswith("UPDATE_SEQUENCE_FILE:"))
            seq_path = Path(seq_var.split(":", 1)[1])
            payload = json.loads(seq_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["fault_phase_index"], 1)
            self.assertEqual(payload["phases"][0]["start_images"]["exec"], str(v1))
            self.assertEqual(payload["phases"][0]["start_images"]["staging"], str(v2))
            self.assertEqual(payload["phases"][0]["setup_script"], str(setup))
            self.assertEqual(payload["phases"][1]["start_images"]["exec"], str(v2))
            self.assertEqual(payload["phases"][1]["start_images"]["staging"], str(v3))
            self.assertEqual(payload["phases"][1]["fault_types"], ["power_loss", "bit_corruption"])
            self.assertEqual(payload["control_fault_site"]["phase"], "second_upgrade_faulted")
            self.assertEqual(
                payload["control_fault_site"]["address_path"],
                "crash.stacked_pc",
            )
            self.assertEqual(payload["phases"][0]["boot_cycle_hook"], str(hook))
            self.assertFalse(
                payload["phases"][0]["success_criteria"]["terminal_after_reset"]
            )
            self.assertTrue(
                payload["phases"][1]["success_criteria"]["terminal_after_reset"]
            )

    def test_expected_fault_control_uses_runtime_phase_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            v1 = self._write_image(tempdir, "v1.bin", 0x11)
            v2 = self._write_image(tempdir, "v2.bin", 0x22)
            v3 = self._write_image(tempdir, "v3.bin", 0x33)
            profile_path = self._write_profile(
                tempdir,
                f"""
                schema_version: 1
                name: expected_fault_control
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: {{ start: 0x20000000, end: 0x20020000 }}
                  write_granularity: 4
                  slots:
                    exec: {{ base: 0x10000000, size: 0x2000 }}
                    staging: {{ base: 0x10002000, size: 0x2000 }}
                images:
                  exec: {v1}
                success_criteria:
                  vtor_in_slot: exec
                fault_sweep:
                  mode: runtime
                  evaluation_mode: execute
                  fault_types: [power_loss]
                invariants: [reference_state_atomicity]
                invariant_config:
                  reference_state_atomicity:
                    control:
                      fault_site:
                        phase: expected_fault
                        outcomes: [hard_fault]
                        ranges:
                          - {{ start: 0x1200, end: 0x12ff }}
                update_sequence:
                  - name: expected_fault
                    images:
                      staging: {v2}
                    success_criteria:
                      vtor_in_slot: exec
                      expected_image: staging
                    fault_injection: false
                  - name: campaign
                    images:
                      staging: {v3}
                    success_criteria:
                      vtor_in_slot: exec
                    fault_injection: true
                """,
            )
            profile = load_profile(profile_path)
            payload = profile.update_sequence_runtime_payload(ROOT)
            self.assertEqual(
                payload["control_fault_site"],
                {
                    "phase": "expected_fault",
                    "outcomes": ["hard_fault"],
                    "ranges": [{"start": 0x1200, "end": 0x12FF}],
                },
            )

            source = (ROOT / "scripts" / "run_runtime_fault_sweep.py").read_text(
                encoding="utf-8"
            )
            tree = ast.parse(source)
            functions = [
                node for node in tree.body
                if isinstance(node, ast.FunctionDef)
                and node.name in {
                    "_run_clean_update_phase",
                    "_validate_update_sequence_control_fault_site",
                    "ensure_update_sequence_fault_baseline",
                }
            ]
            cpu = SimpleNamespace(
                IsHalted=False,
                GetRegisterUnsafe=lambda _reg: 0x00001234,
            )
            namespace = {
                "integer_types": (int,),
                "string_types": (str,),
                "update_sequence_control_fault_site": payload["control_fault_site"],
                "update_sequence_enabled": True,
                "_cached_update_sequence_fault_flash": None,
                "_update_sequence_phase_results": [],
                "update_sequence_phases": payload["phases"],
                "_apply_phase_context": lambda _phase: None,
                "_prepare_update_phase_start_state": lambda _phase, _idx: None,
                "_snapshot_current_flash": lambda: b"baseline",
                "restore_flash_and_boot": lambda _flash: None,
                "_apply_update_phase_pre_boot": lambda _phase: None,
                "_hash_bypass_active": False,
                "apply_hash_bypass": lambda: None,
                "monitor": SimpleNamespace(Machine={"sysbus.cpu": cpu}),
                "reset_nvmc_for_recovery": lambda: None,
                "disarm_fault": lambda: None,
                "arm_vtor_watchpoint": lambda: None,
                "phase1_wall_timeout": lambda default_s=4.0: default_s,
                "phase1_max_iters": lambda default_s=4.0: 10,
                "run_until_done": lambda *_args, **_kwargs: {
                    "reason": "hard_fault",
                },
                "_copy_on_boot_vtor_settle_iters": lambda: 0,
                "disarm_vtor_watchpoint": lambda: None,
                "as_int": int,
                "bus": SimpleNamespace(ReadDoubleWord=lambda _addr: 0x0000C000),
                "evaluate_boot_outcome": lambda *_args, **_kwargs: (
                    "hard_fault", None, {
                        "pc": "0x00001800",
                        "fault_pc": "0x00001234",
                    }
                ),
                "run_followup_boot_cycles": lambda *_args, **_kwargs: (
                    [], {"status": "terminal"}, 0
                ),
                "success_image_hash": False,
                "expected_exec_sha256": "",
                "success_image_hash_slot": "exec",
                "compute_slot_hash": lambda _slot: "",
                "collect_semantic_state": lambda _context: {"crash_log": ""},
                "log": lambda _msg: None,
            }
            exec(
                compile(ast.Module(body=functions, type_ignores=[]), str(ROOT), "exec"),
                namespace,
            )

            self.assertTrue(namespace["ensure_update_sequence_fault_baseline"]())
            records = namespace["_update_sequence_phase_results"]
            self.assertEqual(records, [{
                "phase_name": "expected_fault",
                "fault_injection": False,
                "semantic_state": {"crash_log": ""},
                "boot_outcome": "hard_fault",
                "final_outcome": "hard_fault",
                "fault_address": "0x00001234",
            }])
            control = FaultResult(
                fault_at=-1,
                boot_outcome="success",
                boot_slot="exec",
                nvm_state={"crash_log": ""},
                raw_log="",
                is_control=True,
            )
            check_reference_state_atomicity(
                control,
                invariant_config=profile.invariant_config,
                result_dict={
                    "semantic_state": {"crash_log": ""},
                    "update_sequence": {"phase_records": records},
                },
            )

            with self.assertRaisesRegex(RuntimeError, "outside control fault_site"):
                namespace["_validate_update_sequence_control_fault_site"](
                    "expected_fault",
                    {
                        "boot_outcome": "hard_fault",
                        "final_outcome": "hard_fault",
                        "fault_address": "0x2200",
                    },
                )

    def test_fault_phase_record_keeps_control_outcome_and_fault_site(self) -> None:
        source = (ROOT / "scripts" / "run_runtime_fault_sweep.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        function = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "annotate_update_sequence_result"
        )
        namespace = {
            "update_sequence_fault_phase": {"name": "operation"},
            "_update_sequence_summary": lambda: {
                "phase_records": [{
                    "phase_name": "prepare",
                    "fault_injection": False,
                    "semantic_state": {"ready": True},
                }],
            },
        }
        exec(
            compile(ast.Module(body=[function], type_ignores=[]), str(ROOT), "exec"),
            namespace,
        )

        result = namespace["annotate_update_sequence_result"]({
            "boot_outcome": "hard_fault",
            "multi_boot_analysis": {"final_outcome": "hard_fault"},
            "fault_address": "0x08012004",
            "fault_pc": "0x08012004",
            "semantic_state": {"crash": {"stacked_pc": "0x08012004"}},
        })

        assert result["update_sequence"]["phase_records"][-1] == {
            "phase_name": "operation",
            "fault_injection": True,
            "semantic_state": {"crash": {"stacked_pc": "0x08012004"}},
            "boot_outcome": "hard_fault",
            "final_outcome": "hard_fault",
            "fault_address": "0x08012004",
            "fault_pc": "0x08012004",
        }

    def test_clean_phase_prefers_fault_entry_pc_and_supports_address_pattern(self) -> None:
        source = (ROOT / "scripts" / "run_runtime_fault_sweep.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        functions = [
            node for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name in {
                "_run_clean_update_phase",
                "_validate_update_sequence_control_fault_site",
            }
        ]
        cpu = SimpleNamespace(
            IsHalted=False,
            GetRegisterUnsafe=lambda _reg: 0x08001000,
        )
        namespace = {
            "integer_types": (int,),
            "string_types": (str,),
            "update_sequence_control_fault_site": {
                "phase": "expected_fault",
                "outcomes": ["hard_fault"],
                "address_path": "crash.log",
                "address_pattern": r"pc=(0x[0-9a-fA-F]+)",
                "ranges": [{"start": 0x08012000, "end": 0x0801200F}],
            },
            "_apply_phase_context": lambda _phase: None,
            "_prepare_update_phase_start_state": lambda _phase, _idx: None,
            "_snapshot_current_flash": lambda: b"baseline",
            "restore_flash_and_boot": lambda _flash: None,
            "_apply_update_phase_pre_boot": lambda _phase: None,
            "_hash_bypass_active": False,
            "apply_hash_bypass": lambda: None,
            "monitor": SimpleNamespace(Machine={"sysbus.cpu": cpu}),
            "reset_nvmc_for_recovery": lambda: None,
            "disarm_fault": lambda: None,
            "arm_vtor_watchpoint": lambda: None,
            "phase1_wall_timeout": lambda default_s=4.0: default_s,
            "phase1_max_iters": lambda default_s=4.0: 10,
            "run_until_done": lambda *_args, **_kwargs: {
                "reason": "hard_fault",
                "fault_timing": {
                    "fault_first_active": {
                        "exception": 3,
                        "source": "interrupt_begin",
                        "pc": "0x08012004",
                    }
                },
            },
            "_copy_on_boot_vtor_settle_iters": lambda: 0,
            "disarm_vtor_watchpoint": lambda: None,
            "as_int": int,
            "bus": SimpleNamespace(ReadDoubleWord=lambda _addr: 0x0000C000),
            "evaluate_boot_outcome": lambda *_args, **_kwargs: (
                "hard_fault",
                None,
                {
                    "pc": "0x08001000",
                    "recovery_execution": {
                        "fault_timing": {
                            "fault_first_active": {
                                "exception": 3,
                                "source": "interrupt_begin",
                                "pc": "0x08012004",
                            }
                        }
                    },
                },
            ),
            "run_followup_boot_cycles": lambda *_args, **_kwargs: (
                [], {"status": "terminal"}, 0
            ),
            "success_image_hash": False,
            "expected_exec_sha256": "",
            "success_image_hash_slot": "exec",
            "compute_slot_hash": lambda _slot: "",
            "collect_semantic_state": lambda _context: {
                "crash": {"log": "trap pc=0x08012004 lr=0x08001001"}
            },
            "log": lambda _msg: None,
        }
        exec(
            compile(ast.Module(body=functions, type_ignores=[]), str(ROOT), "exec"),
            namespace,
        )

        clean_result = namespace["_run_clean_update_phase"]({"name": "expected_fault"}, 0)
        self.assertEqual(clean_result["fault_address"], "0x08012004")
        self.assertTrue(
            namespace["_validate_update_sequence_control_fault_site"](
                "expected_fault", clean_result
            )
        )
        with self.assertRaisesRegex(RuntimeError, "did not match address_pattern"):
            namespace["_validate_update_sequence_control_fault_site"](
                "expected_fault",
                {
                    "boot_outcome": "hard_fault",
                    "semantic_state": {"crash": {"log": "trap without pc"}},
                },
            )

    def test_control_execute_uses_declared_page_probe_and_fault_entry_pc(self) -> None:
        source = (ROOT / "scripts" / "run_runtime_fault_sweep.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        function = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "run_execute_fault"
        )
        from test_runtime_fault_sweep_loader import mram_page_runtime
        _, page_ns, _ = mram_page_runtime()
        probes = []
        captured = {}
        cpu = SimpleNamespace(
            IsHalted=False,
            GetRegisterUnsafe=lambda _reg: 0x08001000,
        )
        namespace = {
            "_time": SimpleNamespace(time=lambda: 0.0),
            "writeback_active": lambda: False,
            "_I2C_WIRE_CODE_TO_FAULT_TYPE": {},
            "_fault_uses_rc_injection_return_hook": lambda _ft: False,
            "get_effective_criteria": lambda _ft: None,
            "reset_verification_probes": lambda: None,
            "monitor": SimpleNamespace(Machine={"sysbus.cpu": cpu}),
            "log": lambda _msg: None,
            "restore_phase1_baseline": lambda: None,
            "capture_pre_boot_state_debug": lambda: None,
            "capture_slot_header_debug": lambda addr: probes.append(addr),
            "slot_staging_base": 0x10101000,
            "slot_staging_size": 0x2000,
            "effective_page_size": page_ns["effective_page_size"],
            "erase_geometry_at": page_ns["erase_geometry_at"],
            "reset_rc_injection_state": lambda **_kw: None,
            "reset_nvmc_for_recovery": lambda **_kw: None,
            "disarm_fault": lambda: None,
            "arm_vtor_watchpoint": lambda: None,
            "disarm_vtor_watchpoint": lambda: None,
            "_copy_on_boot_vtor_settle_iters": lambda: 0,
            "_last_phase1_setup_detail": None,
            "run_control_phase1": lambda *_args, **_kwargs: {
                "reason": "pc_captured",
                "fault_timing": {
                    "fault_first_active": {
                        "exception": 3,
                        "source": "interrupt_begin",
                        "pc": "0x08012004",
                    }
                },
            },
            "get_total_writes": lambda: 3,
            "as_int": int,
            "bus": SimpleNamespace(ReadDoubleWord=lambda _addr: 0x10100000),
            "evaluate_boot_outcome": lambda *_args, **_kwargs: (
                "success",
                "exec",
                {
                    "pc": "0x08001000",
                    "recovery_execution": {
                        "fault_timing": {
                            "fault_first_active": {
                                "exception": 3,
                                "source": "interrupt_begin",
                                "pc": "0x08012004",
                            }
                        }
                    },
                },
            ),
            "merge_verification_probe_signals": lambda _signals: None,
            "merge_stop_status_signals": lambda *_args, **_kwargs: None,
            "zero_point_execute_control": False,
            "boundary_setup_env": "",
            "boundary_durable_state_file": "",
            "calibration_mode": False,
            "boundary_phase": "",
            "add_boundary_contract_signals": lambda _signals: None,
            "fmt_u32": lambda value: "0x{:08X}".format(int(value) & 0xFFFFFFFF),
            "_build_fault_result": lambda fault_at, fault_type, fault_injected, fault_address, *args, **kwargs: (
                captured.setdefault("fault_address", fault_address),
                {"fault_address": fault_address, "fault_type": fault_type},
            )[1],
        }
        exec(
            compile(ast.Module(body=[function], type_ignores=[]), str(ROOT), "exec"),
            namespace,
        )

        result = namespace["run_execute_fault"](-1, fault_type="control")
        self.assertEqual(result["fault_address"], "0x08012004")
        self.assertEqual(probes, [0x10101000, 0x10102000])

    def test_control_baseline_phase_must_exist_in_update_sequence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            v1 = self._write_image(tempdir, "v1.bin", 0x11)
            v2 = self._write_image(tempdir, "v2.bin", 0x22)
            profile_path = self._write_profile(
                tempdir,
                f"""
                schema_version: 1
                name: bad_baseline_phase
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: {{ start: 0x20000000, end: 0x20020000 }}
                  write_granularity: 4
                  slots:
                    exec: {{ base: 0x10000000, size: 0x2000 }}
                    staging: {{ base: 0x10002000, size: 0x2000 }}
                images:
                  exec: {v1}
                success_criteria:
                  vtor_in_slot: exec
                fault_sweep:
                  mode: runtime
                  evaluation_mode: execute
                invariants: [reference_state_atomicity]
                invariant_config:
                  reference_state_atomicity:
                    control:
                      baseline:
                        - phase: setup
                          state: {{ ready: true }}
                        - phase: nonexistent_phase
                          state: {{ armed: true }}
                update_sequence:
                  - name: setup
                    images:
                      staging: {v2}
                    success_criteria:
                      vtor_in_slot: exec
                      expected_image: staging
                    fault_injection: false
                  - name: operation
                    fault_injection: true
                """,
            )
            with self.assertRaisesRegex(ProfileError, "nonexistent_phase"):
                load_profile(profile_path)

    def test_update_sequence_requires_single_fault_phase(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            image = self._write_image(tempdir, "img.bin", 0x5A)
            profile_path = self._write_profile(
                tempdir,
                f"""
                schema_version: 1
                name: bad_multi_phase
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: {{ start: 0x20000000, end: 0x20020000 }}
                  write_granularity: 4
                  slots:
                    exec: {{ base: 0x10000000, size: 0x2000 }}
                    staging: {{ base: 0x10002000, size: 0x2000 }}
                images:
                  exec: {image}
                success_criteria:
                  vtor_in_slot: exec
                fault_sweep:
                  mode: runtime
                update_sequence:
                  - name: phase_a
                    fault_injection: true
                  - name: phase_b
                    fault_injection: true
                """,
            )
            with self.assertRaises(ProfileError):
                load_profile(profile_path)

    def test_update_sequence_phase_can_disable_inherited_boot_cycle_hook(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            v1 = self._write_image(tempdir, "v1.bin", 0x11)
            v2 = self._write_image(tempdir, "v2.bin", 0x22)
            hook = tempdir / "confirm.py"
            hook.write_text("pass\n", encoding="utf-8")

            profile_path = self._write_profile(
                tempdir,
                f"""
                schema_version: 1
                name: disable_phase_hook
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: {{ start: 0x20000000, end: 0x20020000 }}
                  write_granularity: 4
                  slots:
                    exec: {{ base: 0x10000000, size: 0x2000 }}
                    staging: {{ base: 0x10002000, size: 0x2000 }}
                images:
                  exec: {v1}
                success_criteria:
                  vtor_in_slot: exec
                  expected_image: staging
                fault_sweep:
                  mode: runtime
                  evaluation_mode: execute
                  boot_cycles: 3
                  boot_cycle_hook: {hook}
                  fault_types: [power_loss]
                update_sequence:
                  - name: clean_without_confirm
                    boot_cycle_hook:
                    images:
                      staging: {v2}
                    success_criteria:
                      vtor_in_slot: exec
                      expected_image: exec
                    fault_injection: false
                  - name: faulted
                    images:
                      staging: {v1}
                    success_criteria:
                      vtor_in_slot: exec
                      expected_image: staging
                    fault_injection: true
                expect:
                  should_find_issues: false
                """,
            )

            profile = load_profile(profile_path)
            payload = profile.update_sequence_runtime_payload(ROOT)
            assert payload is not None
            self.assertEqual(payload["phases"][0]["boot_cycle_hook"], "")
            self.assertEqual(payload["phases"][1]["boot_cycle_hook"], str(hook))

    def test_success_criteria_overrides_accept_fault_families(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            v1 = self._write_image(tempdir, "v1.bin", 0x11)
            v2 = self._write_image(tempdir, "v2.bin", 0x22)

            profile_path = self._write_profile(
                tempdir,
                f"""
                schema_version: 1
                name: family_override_keys
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: {{ start: 0x20000000, end: 0x20020000 }}
                  write_granularity: 4
                  slots:
                    exec: {{ base: 0x10000000, size: 0x2000 }}
                    staging: {{ base: 0x10002000, size: 0x2000 }}
                images:
                  exec: {v1}
                  staging: {v2}
                success_criteria:
                  vtor_in_slot: staging
                  image_hash: true
                  expected_image: staging
                success_criteria_overrides:
                  metadata_fault:
                    vtor_in_slot: any
                    image_hash: false
                  phase2_fault:
                    vtor_in_slot: staging
                    image_hash: false
                  hook_fault:
                    vtor_in_slot: any
                    image_hash: false
                fault_sweep:
                  mode: runtime
                  evaluation_mode: execute
                  boot_cycles: 3
                  boot_cycle_hook: {tempdir / "hook.py"}
                  fault_types: [power_loss]
                  phase2_fault:
                    enabled: true
                    fault_types: [power_loss]
                  hook_fault:
                    enabled: true
                    fault_types: [power_loss]
                  metadata_fault:
                    enabled: true
                    fault_types: [power_loss]
                update_sequence:
                  - name: clean
                    images:
                      staging: {v2}
                    success_criteria:
                      vtor_in_slot: staging
                      image_hash: true
                      expected_image: staging
                    fault_injection: false
                  - name: faulted
                    images:
                      staging: {v1}
                    success_criteria:
                      vtor_in_slot: staging
                      image_hash: true
                      expected_image: staging
                    fault_injection: true
                expect:
                  should_find_issues: false
                """,
            )
            (tempdir / "hook.py").write_text("pass\n", encoding="utf-8")

            profile = load_profile(profile_path)
            self.assertEqual(
                profile.success_criteria_overrides["metadata_fault"]["vtor_in_slot"],
                "any",
            )
            self.assertFalse(profile.success_criteria_overrides["metadata_fault"]["image_hash"])
            self.assertEqual(
                profile.success_criteria_overrides["phase2_fault"]["vtor_in_slot"],
                "staging",
            )
            self.assertFalse(profile.success_criteria_overrides["hook_fault"]["image_hash"])

    def test_update_sequence_fault_phase_must_be_last(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            image = self._write_image(tempdir, "img.bin", 0x6B)
            profile_path = self._write_profile(
                tempdir,
                f"""
                schema_version: 1
                name: bad_order
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: {{ start: 0x20000000, end: 0x20020000 }}
                  write_granularity: 4
                  slots:
                    exec: {{ base: 0x10000000, size: 0x2000 }}
                    staging: {{ base: 0x10002000, size: 0x2000 }}
                images:
                  exec: {image}
                success_criteria:
                  vtor_in_slot: exec
                fault_sweep:
                  mode: runtime
                update_sequence:
                  - name: faulted
                    fault_injection: true
                  - name: trailing_clean
                    fault_injection: false
                """,
            )
            with self.assertRaises(ProfileError):
                load_profile(profile_path)

    def test_clean_phase_requires_expected_image(self) -> None:
        """Clean phases feeding into subsequent phases must declare expected_image."""
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            v1 = self._write_image(tempdir, "v1.bin", 0x44)
            v2 = self._write_image(tempdir, "v2.bin", 0x55)
            profile_path = self._write_profile(
                tempdir,
                f"""
                schema_version: 1
                name: missing_expected_image
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: {{ start: 0x20000000, end: 0x20020000 }}
                  write_granularity: 4
                  slots:
                    exec: {{ base: 0x10000000, size: 0x2000 }}
                    staging: {{ base: 0x10002000, size: 0x2000 }}
                images:
                  exec: {v1}
                success_criteria:
                  vtor_in_slot: exec
                fault_sweep:
                  mode: runtime
                update_sequence:
                  - name: initial_upgrade
                    images:
                      staging: {v2}
                    fault_injection: false
                  - name: faulted_upgrade
                    fault_injection: true
                """,
            )
            with self.assertRaises(ProfileError) as cm:
                load_profile(profile_path)
            self.assertIn("expected_image", str(cm.exception))

    def test_update_sequence_requires_execute_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            v1 = self._write_image(tempdir, "v1.bin", 0x44)
            v2 = self._write_image(tempdir, "v2.bin", 0x55)
            profile_path = self._write_profile(
                tempdir,
                f"""
                schema_version: 1
                name: multi_phase_state_mode
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: {{ start: 0x20000000, end: 0x20020000 }}
                  write_granularity: 4
                  slots:
                    exec: {{ base: 0x10000000, size: 0x2000 }}
                    staging: {{ base: 0x10002000, size: 0x2000 }}
                images:
                  exec: {v1}
                success_criteria:
                  vtor_in_slot: exec
                fault_sweep:
                  mode: runtime
                update_sequence:
                  - name: initial_upgrade
                    images:
                      staging: {v2}
                    success_criteria:
                      vtor_in_slot: exec
                      expected_image: staging
                    fault_injection: false
                  - name: faulted_upgrade
                    fault_injection: true
                """,
            )
            profile = load_profile(profile_path)
            with self.assertRaises(RuntimeError):
                validate_runtime_fault_mode_compat(profile, "state")

    def test_mram_image_hash_digests_use_zero_fill_padding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tempdir = Path(td)
            image = tempdir / "img.bin"
            image.write_bytes(b"\xA5" * 512)
            profile_path = self._write_profile(
                tempdir,
                f"""
                schema_version: 1
                name: mram_digest_padding
                platform: platforms/cortex_m0_mram.repl
                flash_backend: mram
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: {{ start: 0x20000000, end: 0x20020000 }}
                  write_granularity: 4
                  slots:
                    exec: {{ base: 0x10000000, size: 0x3000 }}
                    staging: {{ base: 0x10003000, size: 0x3000 }}
                images:
                  exec: {image}
                success_criteria:
                  vtor_in_slot: exec
                  image_hash: true
                  image_hash_extent: slot
                  expected_image: exec
                fault_sweep:
                  mode: runtime
                """,
            )

            profile = load_profile(profile_path)
            digests = profile._compute_image_digests(ROOT, {"exec": str(image)})
            robot_vars = profile.robot_vars(ROOT)
            padded_size = 0x3000
            raw = image.read_bytes()
            zero_padded = raw + (b"\x00" * (padded_size - len(raw)))
            ff_padded = raw + (b"\xFF" * (padded_size - len(raw)))
            zero_digest = hashlib.sha256(zero_padded).hexdigest()

            self.assertEqual(digests["exec"], zero_digest)
            self.assertNotEqual(digests["exec"], hashlib.sha256(ff_padded).hexdigest())
            self.assertIn(f"IMAGE_EXEC_SHA256:{zero_digest}", robot_vars)
            self.assertIn(f"EXPECTED_EXEC_SHA256:{zero_digest}", robot_vars)

    def test_clean_update_phase_single_boot_cycle_collects_semantic_state(self) -> None:
        source = (ROOT / "scripts" / "run_runtime_fault_sweep.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        wanted = {
            "build_cycle_record",
            "_continue_followup_boot_cycles",
            "run_followup_boot_cycles",
            "_run_clean_update_phase",
        }
        functions = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]
        observed_contexts: list[dict] = []

        def _collect_semantic_state(context):
            observed_contexts.append(dict(context))
            return {
                "target": "mcuboot",
                "stage": context.get("stage"),
                "cycle": context.get("cycle"),
            }

        namespace = {
            "_apply_phase_context": lambda _phase: None,
            "_prepare_update_phase_start_state": lambda _phase, _idx: None,
            "_snapshot_current_flash": lambda: b"\xff" * 64,
            "restore_flash_and_boot": lambda _flash: None,
            "_apply_update_phase_pre_boot": lambda _phase: None,
            "_hash_bypass_active": False,
            "apply_hash_bypass": lambda: None,
            "monitor": SimpleNamespace(
                Machine={
                    "sysbus.cpu": SimpleNamespace(
                        IsHalted=False,
                        GetRegisterUnsafe=lambda _reg: 0x000103E8,
                    )
                }
            ),
            "reset_nvmc_for_recovery": lambda: None,
            "disarm_fault": lambda: None,
            "arm_vtor_watchpoint": lambda: None,
            "phase1_wall_timeout": lambda default_s=4.0: default_s,
            "phase1_max_iters": lambda default_s=4.0: 10,
            "run_until_done": lambda *_args, **_kwargs: {
                "reason": "vtor_captured",
                "iters": 1,
                "emulated_s": 0.5,
                "elapsed_s": 0.5,
            },
            "_copy_on_boot_vtor_settle_iters": lambda: 0,
            "disarm_vtor_watchpoint": lambda: None,
            "as_int": int,
            "bus": SimpleNamespace(ReadDoubleWord=lambda _addr: 0x0000C000),
            "evaluate_boot_outcome": lambda *_args, **_kwargs: (
                "success",
                "exec",
                {"expectations_met": True},
            ),
            "_time": SimpleNamespace(time=lambda: 0.0),
            "boot_cycles": 1,
            "backend": {"kind": "fast"},
            "phase2_wall_timeout_s": 4.0,
            "success_image_hash": False,
            "expected_exec_sha256": "",
            "success_image_hash_slot": "exec",
            "compute_slot_hash": lambda _slot: "",
            "log": lambda _msg: None,
            "collect_semantic_state": _collect_semantic_state,
        }
        module = ast.Module(body=functions, type_ignores=[])
        exec(compile(module, "run_runtime_fault_sweep.py", "exec"), namespace)

        result = namespace["_run_clean_update_phase"]({"name": "clean_phase"}, 0)

        self.assertEqual(result["phase_name"], "clean_phase")
        self.assertEqual(result["final_outcome"], "success")
        self.assertEqual(result["final_slot"], "exec")
        self.assertIsNone(result["multi_boot_analysis"])
        self.assertEqual(
            result["semantic_state"],
            {
                "target": "mcuboot",
                "stage": "update_sequence_phase",
                "cycle": 0,
            },
        )
        self.assertEqual(observed_contexts[-1]["stage"], "update_sequence_phase")
        self.assertEqual(observed_contexts[-1]["cycle"], 0)

    def test_clean_update_phase_retains_first_cycle_infrastructure_error(self) -> None:
        source = (ROOT / "scripts" / "run_runtime_fault_sweep.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_run_clean_update_phase"
        )
        initial_status = {
            "reason": "runfor_infrastructure_error",
            "infrastructure_error": True,
            "error_kind": "runfor_exception",
            "error": "RunFor failed",
        }
        cycle_records = [
            {
                "cycle": 0,
                "boot_outcome": "infra_error",
                "boot_slot": None,
                "infrastructure_error": True,
                "error_kind": "runfor_exception",
                "error": "RunFor failed",
            },
            {
                "cycle": 1,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "semantic_state": {"confirmed": True},
            },
        ]
        analysis = {
            "status": "infra_error",
            "final_outcome": "success",
            "final_slot": "exec",
            "error_kind": "runfor_exception",
            "error": "RunFor failed",
        }
        namespace = {
            "_apply_phase_context": lambda _phase: None,
            "_prepare_update_phase_start_state": lambda _phase, _idx: None,
            "_snapshot_current_flash": lambda: b"\xff" * 64,
            "restore_flash_and_boot": lambda _flash: None,
            "_apply_update_phase_pre_boot": lambda _phase: None,
            "_hash_bypass_active": False,
            "apply_hash_bypass": lambda: None,
            "monitor": SimpleNamespace(
                Machine={
                    "sysbus.cpu": SimpleNamespace(
                        IsHalted=False,
                        GetRegisterUnsafe=lambda _reg: 0x000103E8,
                    )
                }
            ),
            "reset_nvmc_for_recovery": lambda: None,
            "disarm_fault": lambda: None,
            "arm_vtor_watchpoint": lambda: None,
            "phase1_wall_timeout": lambda default_s=4.0: default_s,
            "phase1_max_iters": lambda default_s=4.0: 10,
            "run_until_done": lambda *_args, **_kwargs: dict(initial_status),
            "_copy_on_boot_vtor_settle_iters": lambda: 0,
            "disarm_vtor_watchpoint": lambda: None,
            "as_int": int,
            "bus": SimpleNamespace(ReadDoubleWord=lambda _addr: 0x0000C000),
            "evaluate_boot_outcome": lambda *_args, **_kwargs: (
                "infra_error",
                None,
                {"expectations_met": False},
            ),
            "run_followup_boot_cycles": lambda *_args, **_kwargs: (
                list(cycle_records),
                dict(analysis),
                0,
            ),
            "success_image_hash": False,
            "expected_exec_sha256": "",
            "success_image_hash_slot": "exec",
            "compute_slot_hash": lambda _slot: "",
            "log": lambda _msg: None,
            "collect_semantic_state": lambda _context: None,
        }
        exec(
            compile(ast.Module(body=[function], type_ignores=[]), str(ROOT), "exec"),
            namespace,
        )

        result = namespace["_run_clean_update_phase"]({"name": "prepare"}, 0)

        self.assertEqual(result["boot_outcome"], "infra_error")
        self.assertEqual(result["final_outcome"], "infra_error")
        self.assertTrue(result["infrastructure_error"])
        self.assertEqual(result["error_kind"], "runfor_exception")
        self.assertEqual(result["multi_boot_analysis"]["status"], "infra_error")

    def test_infrastructure_error_refuses_update_sequence_fault_baseline(self) -> None:
        source = (ROOT / "scripts" / "run_runtime_fault_sweep.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "ensure_update_sequence_fault_baseline"
        )
        fault_phase_prepared = []
        namespace = {
            "update_sequence_enabled": True,
            "_cached_update_sequence_fault_flash": None,
            "_update_sequence_phase_results": [],
            "update_sequence_phases": [
                {"name": "prepare", "fault_injection": False},
                {"name": "campaign", "fault_injection": True},
            ],
            "_run_clean_update_phase": lambda _phase, _idx: {
                "phase_name": "prepare",
                "boot_outcome": "infra_error",
                "final_outcome": "success",
                "stop_reason": "runfor_infrastructure_error",
                "multi_boot_analysis": {
                    "status": "infra_error",
                    "final_outcome": "success",
                },
            },
            "_apply_phase_context": lambda _phase: fault_phase_prepared.append(
                "context"
            ),
            "_prepare_update_phase_start_state": (
                lambda _phase, _idx: fault_phase_prepared.append("state")
            ),
            "_snapshot_current_flash": lambda: b"tainted baseline",
            "log": lambda _msg: None,
        }
        exec(
            compile(ast.Module(body=[function], type_ignores=[]), str(ROOT), "exec"),
            namespace,
        )

        with self.assertRaisesRegex(
            RuntimeError,
            r"clean phase 'prepare' had an infrastructure error",
        ):
            namespace["ensure_update_sequence_fault_baseline"]()

        self.assertIsNone(namespace["_cached_update_sequence_fault_flash"])
        self.assertEqual(namespace["_update_sequence_phase_results"], [])
        self.assertEqual(fault_phase_prepared, [])

    def test_clean_phase_record_preserves_stimulus_status_for_clean_phases_policy(
        self,
    ) -> None:
        """Item 174 AT1 & AT2: clean update_sequence phase_records carry stimulus_status."""
        from fault_inject import FaultResult
        from invariants import InvariantViolation, check_stimulus_completion
        from stimulus import StimulusAPI

        source = (ROOT / "scripts" / "run_runtime_fault_sweep.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        wanted = {
            "build_cycle_record",
            "_continue_followup_boot_cycles",
            "run_followup_boot_cycles",
            "_run_clean_update_phase",
            "ensure_update_sequence_fault_baseline",
            "_update_sequence_summary",
            "annotate_update_sequence_result",
        }
        functions = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]

        def _execute_two_phase_sequence(include_confirm_exchange: bool):
            idle_hooks: dict = {}
            delivered: list = []
            stim_api = StimulusAPI(
                peripheral_resolver=lambda _name: delivered.append,
                hook_installer=lambda sym, cb: idle_hooks.__setitem__(sym, cb) or sym,
                hook_remover=lambda sym: idle_hooks.pop(sym, None),
                boot_index_provider=lambda: 0,
                reset_kind_provider=lambda: "power_on",
            )

            def _run_until_done(*_args, **_kwargs):
                if include_confirm_exchange:
                    stim_api.queue_exchange(
                        "uart",
                        [
                            {
                                "frame": b"PING\n",
                                "match_response": lambda resp: resp == "OK",
                            }
                        ],
                        paced=False,
                        boot_index=0,
                        idle_symbol="idle",
                        quiet_gap=0,
                        label="confirm_state",
                    )
                else:
                    stim_api.queue_frame(
                        "uart",
                        b"PING\n",
                        boot_index=0,
                        idle_symbol="idle",
                        quiet_gap=0,
                        response_predicate=lambda resp: resp == "OK",
                    )
                idle_hooks["idle"]()
                stim_api.observe_response("OK")
                return {
                    "reason": "vtor_captured",
                    "iters": 1,
                    "emulated_s": 0.5,
                    "elapsed_s": 0.5,
                }

            phases = [
                {"name": "setup_phase", "fault_injection": False},
                {"name": "fault_phase", "fault_injection": True},
            ]
            namespace = {
                "update_sequence_enabled": True,
                "update_sequence_phases": phases,
                "update_sequence_fault_phase_index": 1,
                "update_sequence_fault_phase": phases[1],
                "_cached_update_sequence_fault_flash": None,
                "_update_sequence_phase_results": [],
                "_apply_phase_context": lambda _phase: None,
                "_prepare_update_phase_start_state": lambda _phase, _idx: None,
                "_snapshot_current_flash": lambda: b"\xff" * 64,
                "restore_flash_and_boot": lambda _flash: None,
                "_apply_update_phase_pre_boot": lambda _phase: None,
                "_validate_update_sequence_control_fault_site": (
                    lambda _name, _res: False
                ),
                "_hash_bypass_active": False,
                "apply_hash_bypass": lambda: None,
                "monitor": SimpleNamespace(
                    Machine={
                        "sysbus.cpu": SimpleNamespace(
                            IsHalted=False,
                            GetRegisterUnsafe=lambda _reg: 0x000103E8,
                        )
                    }
                ),
                "reset_nvmc_for_recovery": lambda: None,
                "disarm_fault": lambda: None,
                "arm_vtor_watchpoint": lambda: None,
                "phase1_wall_timeout": lambda default_s=4.0: default_s,
                "phase1_max_iters": lambda default_s=4.0: 10,
                "run_until_done": _run_until_done,
                "_copy_on_boot_vtor_settle_iters": lambda: 0,
                "disarm_vtor_watchpoint": lambda: None,
                "as_int": int,
                "bus": SimpleNamespace(ReadDoubleWord=lambda _addr: 0x0000C000),
                "evaluate_boot_outcome": lambda *_args, **_kwargs: (
                    "success",
                    "exec",
                    {"expectations_met": True},
                ),
                "_time": SimpleNamespace(time=lambda: 0.0),
                "boot_cycles": 1,
                "backend": {"kind": "fast"},
                "phase2_wall_timeout_s": 4.0,
                "success_image_hash": False,
                "expected_exec_sha256": "",
                "success_image_hash_slot": "exec",
                "compute_slot_hash": lambda _slot: "",
                "log": lambda _msg: None,
                "collect_semantic_state": lambda _context: {"phase_ok": True},
                "stimulus": stim_api,
                "stimulus_require_completion": True,
            }
            exec(
                compile(ast.Module(body=functions, type_ignores=[]), str(ROOT), "exec"),
                namespace,
            )

            self.assertTrue(namespace["ensure_update_sequence_fault_baseline"]())

            control_row = namespace["annotate_update_sequence_result"](
                {
                    "is_control": True,
                    "fault_at": -1,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "semantic_state": {"phase_ok": True},
                    "stimulus_status": {
                        "expected": 1,
                        "completed": 1,
                        "pending": 0,
                        "rejected": 0,
                        "timed_out": 0,
                        "cancelled": 0,
                        "intentionally_cancelled": 0,
                        "producer_failed": 0,
                        "all_completed": True,
                        "failed": False,
                        "errors": [],
                        "exchanges": [],
                    },
                }
            )
            faulted_row = namespace["annotate_update_sequence_result"](
                {
                    "is_control": False,
                    "fault_at": 1,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "semantic_state": {"phase_ok": True},
                    "stimulus_status": {
                        "expected": 1,
                        "completed": 1,
                        "pending": 0,
                        "rejected": 0,
                        "timed_out": 0,
                        "cancelled": 0,
                        "intentionally_cancelled": 0,
                        "producer_failed": 0,
                        "all_completed": True,
                        "failed": False,
                        "errors": [],
                        "exchanges": [],
                    },
                }
            )
            return control_row, faulted_row

        invariant_cfg = {
            "stimulus_completion": {
                "scopes": {
                    "clean_phases": {
                        "require_stimulus_present": True,
                        "require_exchanges": ["confirm_state"],
                    }
                }
            }
        }

        # AT1 & AT2 (pass): clean phase completed labeled exchange "confirm_state".
        ctrl_ok, fault_ok = _execute_two_phase_sequence(include_confirm_exchange=True)
        for row in (ctrl_ok, fault_ok):
            phase0 = row["update_sequence"]["phase_records"][0]
            self.assertEqual(phase0["phase_name"], "setup_phase")
            self.assertIs(phase0["fault_injection"], False)
            st = phase0.get("stimulus_status")
            self.assertIsInstance(st, dict)
            self.assertIs(st["all_completed"], True)
            self.assertTrue(
                any(
                    ex.get("label") == "confirm_state"
                    and ex.get("status") == "completed"
                    for ex in st.get("exchanges", [])
                )
            )
            fr = FaultResult(
                fault_at=row["fault_at"],
                boot_outcome=row["boot_outcome"],
                boot_slot=row["boot_slot"],
                nvm_state=row["semantic_state"],
                raw_log="",
                is_control=row["is_control"],
            )
            check_stimulus_completion(
                fr,
                result_dict=row,
                invariant_config=invariant_cfg,
            )

        # AT2 (fail): removing "confirm_state" from setup_phase fails closed.
        ctrl_missing, fault_missing = _execute_two_phase_sequence(
            include_confirm_exchange=False
        )
        for row in (ctrl_missing, fault_missing):
            fr = FaultResult(
                fault_at=row["fault_at"],
                boot_outcome=row["boot_outcome"],
                boot_slot=row["boot_slot"],
                nvm_state=row["semantic_state"],
                raw_log="",
                is_control=row["is_control"],
            )
            with self.assertRaises(InvariantViolation) as ctx:
                check_stimulus_completion(
                    fr,
                    result_dict=row,
                    invariant_config=invariant_cfg,
                )
            self.assertEqual(
                ctx.exception.details["finding_code"],
                "stimulus_incomplete_clean_phase",
            )
            self.assertEqual(
                ctx.exception.details["reason"],
                "missing_required_exchange",
            )
            self.assertEqual(
                ctx.exception.details["missing_exchanges"],
                ["confirm_state"],
            )

    def test_trace_replay_preserves_update_sequence_phase1_warm_reset_kind(self) -> None:
        """Item 183 AT1: trace replay emits initial_reset_kind='warm' and ['warm', 'power_loss', 'warm'] on update_sequence profiles."""
        import os
        import time as _time
        import types

        sweep_py = ROOT / "scripts" / "run_runtime_fault_sweep.py"
        tree = ast.parse(sweep_py.read_text(encoding="utf-8"), filename=str(sweep_py))
        wanted = {
            "_phase1_initial_reset_kind",
            "_set_next_reset_kind",
            "_reset_trial_boot_history",
            "_sync_boot_reset_kinds_from_domain",
            "_before_machine_reset",
            "_after_machine_reset",
            "annotate_boot_span_result",
            "run_trace_replay_fault_native",
            "effective_page_size",
            "_trace_replay_recovery_decision",
            "_evaluate_trace_replay_recovery",
            "run_trace_replay_fault",
        }
        selected = [
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]
        self.assertEqual({n.name for n in selected}, wanted)

        class _FakeArray:
            @staticmethod
            def CreateInstance(_elem_type, length: int):
                return bytearray(length)

        fake_system = types.ModuleType("System")
        fake_system.Byte = int
        fake_system.Array = _FakeArray
        prev_system = sys.modules.get("System")
        sys.modules["System"] = fake_system
        try:
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                trace_bin = td_path / "trace.bin"
                trace_bin.write_bytes(b"\x00" * 12)

                bus_base = 0x10100000
                flash_size = 0x200
                storage = bytearray([0xFF] * flash_size)
                clean_phase_ran = [False]

                class _FakePowerDomain:
                    def __init__(self) -> None:
                        self.BootCount = 0

                    def StartTrial(self) -> None:
                        self.BootCount = 0

                    def PreparePowerOn(self) -> None:
                        pass

                    def BeginPowerLoss(self) -> None:
                        pass

                    def EndPowerLoss(self) -> None:
                        pass

                class _FakeNativeEngine:
                    LastFaultEncountered = True
                    LastFaultAddress = bus_base + 0x10
                    LastFaultWordValue = 0x12345678

                    def Replay(self, _path, stop_at):
                        return int(stop_at) - 1

                power_domain = _FakePowerDomain()
                ns: dict = {}

                def _sim_machine_reset() -> None:
                    ns["_before_machine_reset"]()
                    power_domain.BootCount += 1
                    ns["_after_machine_reset"]()

                def _reload_images_cached() -> None:
                    storage[:] = bytearray([0xFF] * flash_size)
                    # Simulate cut-0 update_sequence baseline build running a
                    # clean phase whose own boots mutate _trial_boot_reset_kinds.
                    if ns.get("update_sequence_enabled") and not clean_phase_ran[0]:
                        clean_phase_ran[0] = True
                        ns["_reset_trial_boot_history"]("power_on")
                        _sim_machine_reset()
                        ns["_set_next_reset_kind"]("warm")
                        _sim_machine_reset()

                def _build_fault_result(
                    fault_at, fault_type, fault_injected, fault_address,
                    actual_writes, signals, **kw
                ):
                    # Simulate boot_cycles=2: cycle 0 already ran via
                    # restore_flash_and_boot (power_loss), now run follow-up cycle 1 (warm).
                    ns["_set_next_reset_kind"]("warm")
                    _sim_machine_reset()
                    res = {
                        "fault_at": fault_at,
                        "fault_type": fault_type,
                        "fault_injected": fault_injected,
                        "fault_address": "0x{:08X}".format(int(fault_address)),
                        "actual_writes": actual_writes,
                        "signals": dict(signals),
                        "boot_cycles": [
                            {"cycle": 0, "reset_kind": "power_loss"},
                            {"cycle": 1, "reset_kind": "warm"},
                        ],
                    }
                    return ns["annotate_boot_span_result"](res)

                ns.update({
                    "os": os,
                    "_time": _time,
                    "power_domain": power_domain,
                    "_next_reset_kind": "power_on",
                    "_current_boot_reset_kind": "power_on",
                    "_trial_boot_reset_kinds": [],
                    "_reset_domain_boot_count_seen": 0,
                    "update_sequence_enabled": True,
                    "update_sequence_fault_phase": {"name": "faulted_second", "fault_injection": True},
                    "postmortem_layout": {},
                    "backend": {
                        "kind": "mram",
                        "bus_base": bus_base,
                        "data": SimpleNamespace(
                            Size=flash_size,
                            FlashSize=flash_size,
                            PageSize=0x100,
                            EraseFill=0xFF,
                            Flash=SimpleNamespace(ReadBytes=lambda _o, n: bytes(storage[:n])),
                        ),
                    },
                    "tracking_start_address_config": 0,
                    "program_trace_file_path": "",
                    "trace_file_path": "",
                    "erase_trace_file_path": "",
                    "trace_file_bin_path": str(trace_bin),
                    "erase_trace_file_bin_path": "",
                    "trace_data_loaded": [
                        (1, 0x10, 0x11111111, 4),
                        (2, 0x14, 0x22222222, 4),
                        (3, 0x18, 0x33333333, 4),
                    ],
                    "erase_trace_loaded": [],
                    "_writeback_snapshot_reconstruction_status": None,
                    "_TRACE_REPLAY_SUPPORTED_FAULT_TYPES": frozenset(("w", "c", "p")),
                    "_TRACE_REPLAY_WRITE_FAULT_TYPES": frozenset(("c", "p")),
                    "_WRITE_FAULT_MODE": {},
                    "_base_fault_type_code": lambda ft: str(ft),
                    "writeback_active": lambda: False,
                    "_native_write_trace_is_safe": lambda: True,
                    "_native_erase_trace_is_safe": lambda: True,
                    "ensure_trace_replay_engine": lambda: _FakeNativeEngine(),
                    "_validated_writeback_trace": lambda rows: list(rows),
                    "completed_writes_before_cut": completed_writes_before_cut,
                    "log": lambda _msg: None,
                    "monitor": SimpleNamespace(
                        Machine={"sysbus.cpu": SimpleNamespace(IsHalted=False, GetRegisterUnsafe=lambda _r: 0x10100010)}
                    ),
                    "bus": SimpleNamespace(ReadDoubleWord=lambda _addr: 0x10100000),
                    "reload_images_cached": _reload_images_cached,
                    "_hash_bypass_active": False,
                    "capture_metadata_delta_snapshot": lambda: {},
                    "_replay_storage_geometry": lambda: (bus_base, flash_size, 0x100, 0xFF),
                    "_replay_storage_read_bytes": lambda off, length: bytes(storage[off : off + length]),
                    "_replay_storage_write_bytes": lambda off, data: storage.__setitem__(
                        slice(off, off + len(data)), bytearray(data)
                    ),
                    "to_py_bytes": lambda value: bytearray(value) if value is not None else None,
                    "mram_torn_word": "half",
                    "mram_torn_word_seed": 0,
                    "torn_word_explicit": False,
                    "_trace_replay_mram_torn_value": lambda value, *_a, **_kw: value,
                    "_mram_uncorrectable_target": lambda: None,
                    "_snapshot_mram_uncorrectable_offsets": lambda: [],
                    "_restore_mram_uncorrectable_offsets": lambda _offs: None,
                    "_clear_mram_uncorrectable_read_log": lambda: None,
                    "_deferred_mram_replay_fault_evidence": lambda *a, **kw: None,
                    "_run_replay_cross_check_live_cut": lambda *a, **kw: None,
                    "restore_flash_and_boot": lambda _data: _sim_machine_reset(),
                    "collect_semantic_state": lambda _ctx: {},
                    "reset_nvmc_for_recovery": lambda: None,
                    "get_effective_criteria": lambda _ft: {},
                    "arm_vtor_watchpoint": lambda: None,
                    "disarm_vtor_watchpoint": lambda: None,
                    "run_until_done": lambda *a, **kw: {"reason": "vtor_captured", "iters": 1},
                    "phase2_wall_timeout_s": 5.0,
                    "phase2_time_slice": 0.01,
                    "_last_recovery_setup_detail": None,
                    "get_total_writes": lambda: 0,
                    "as_int": int,
                    "evaluate_boot_outcome": lambda *a, **kw: ("success", "exec", {}),
                    "_attach_uncorrectable_read_signals": lambda *a, **kw: None,
                    "merge_stop_status_signals": lambda *a, **kw: None,
                    "fmt_u32": lambda value: "0x{:08X}".format(int(value) & 0xFFFFFFFF),
                    "_build_fault_result": _build_fault_result,
                })
                exec(compile(ast.Module(body=selected, type_ignores=[]), str(sweep_py), "exec"), ns, ns)

                # 1. Python trace replay across 3 write cuts (w[0], w[1], w[2]) on update_sequence.
                for fp in (0, 1, 2):
                    row = ns["run_trace_replay_fault"](fp, "w")
                    self.assertEqual(row["signals"]["trace_replay_mode"], "python")
                    self.assertEqual(row["initial_reset_kind"], "warm")
                    self.assertEqual(row["boot_reset_kinds"], ["warm", "power_loss", "warm"])
                    self.assertEqual(row["final_reset_kind"], "warm")

                # 2. Native trace replay across 3 write cuts on fast backend with update_sequence.
                ns["backend"]["kind"] = "fast"
                clean_phase_ran[0] = False
                for fp in (0, 1, 2):
                    row = ns["run_trace_replay_fault_native"](fp, "w")
                    self.assertIsNotNone(row)
                    self.assertEqual(row["signals"]["trace_replay_mode"], "native")
                    self.assertEqual(row["initial_reset_kind"], "warm")
                    self.assertEqual(row["boot_reset_kinds"], ["warm", "power_loss", "warm"])
                    self.assertEqual(row["final_reset_kind"], "warm")

                # 3. Non-update_sequence profiles keep power_on.
                ns["update_sequence_enabled"] = False
                ns["backend"]["kind"] = "mram"
                row_plain = ns["run_trace_replay_fault"](0, "w")
                self.assertEqual(row_plain["initial_reset_kind"], "power_on")
                self.assertEqual(row_plain["boot_reset_kinds"], ["power_on", "power_loss", "warm"])

                # 4. Explicit reset_kind override on update_sequence_fault_phase is honored.
                ns["update_sequence_enabled"] = True
                ns["update_sequence_fault_phase"] = {
                    "name": "faulted_cold",
                    "fault_injection": True,
                    "reset_kind": "power_on",
                }
                self.assertEqual(ns["_phase1_initial_reset_kind"](), "power_on")
        finally:
            if prev_system is None:
                sys.modules.pop("System", None)
            else:
                sys.modules["System"] = prev_system


if __name__ == "__main__":
    unittest.main()


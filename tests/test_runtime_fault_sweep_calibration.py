#!/usr/bin/env python3
"""Regression guards for adaptive calibration trace capture."""

from __future__ import annotations

import ast
import io
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
PY_PATH = ROOT / "scripts" / "run_runtime_fault_sweep.py"
sys.path.insert(0, str(ROOT / "scripts"))

import renode_runner  # noqa: E402
from profile_loader import load_profile  # noqa: E402


class RuntimeFaultSweepCalibrationTests(unittest.TestCase):
    def test_runfor_infrastructure_error_refuses_partial_calibration(self) -> None:
        profile = SimpleNamespace(
            expect=SimpleNamespace(control_outcome="success"),
            fault_sweep=SimpleNamespace(max_writes_cap=1000),
        )
        result = {
            "total_writes": 17,
            "total_erases": 1,
            "calibration_stop_reason": "runfor_infrastructure_error",
        }
        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            renode_runner, "run_single_point", return_value=result
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                r"reason='runfor_infrastructure_error'.*writes=17, erases=1",
            ):
                renode_runner.run_calibration(
                    repo_root=ROOT,
                    renode_test="renode-test",
                    robot_suite="tests/ota_fault_point.robot",
                    profile=profile,
                    robot_vars=[],
                    work_dir=Path(td),
                    renode_remote_server_dir="",
                )

    def test_measured_writes_survive_plan_cap(self) -> None:
        profile = SimpleNamespace(
            expect=SimpleNamespace(control_outcome="success"),
            fault_sweep=SimpleNamespace(
                max_writes_cap=3,
                calibration_stop=SimpleNamespace(address=None),
            ),
        )
        result = {
            "total_writes": 7,
            "total_erases": 0,
            "calibration_stop_reason": "vtor_captured",
        }
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            renode_runner, "run_single_point", return_value=result
        ), mock.patch("sys.stderr", stderr):
            calibration = renode_runner.run_calibration(
                repo_root=ROOT,
                renode_test="renode-test",
                robot_suite="tests/ota_fault_point.robot",
                profile=profile,
                robot_vars=[],
                work_dir=Path(td),
                renode_remote_server_dir="",
            )

        self.assertEqual(calibration.total_writes, 7)
        self.assertIn("plan will be capped to 3", stderr.getvalue())

    def test_auto_bound_refuses_trace_count_smaller_than_live_count(self) -> None:
        result, _ = self._run_dispatch_calibration_update_sequence(
            on_run_phase=lambda _prepared, phase: (
                (8, 0) if phase == "calibration_p1" else (4, 0)
            ),
            backend_kind="fast",
        )
        profile = load_profile(
            ROOT / "profiles/mcuboot_head_offset_stm32f4_upgrade.yaml"
        )
        with self.assertRaisesRegex(
            RuntimeError,
            r"fault_sweep.max_writes: auto.*count-only.*8.*traced.*4.*"
            r"fault_sweep.max_writes.*integer",
        ):
            renode_runner.build_calibration_result(profile, result)

    def test_nrf_calibration_tracks_stores_outside_the_program_window(self) -> None:
        # The controller Robot case exercises these hooks with CPU stores.
        # Guard their interval here as well as the produced calibration result.
        source = (ROOT / "peripherals/NRF52NVMC.cs").read_text(encoding="utf-8")
        hook = source.split("private void OnCpuMemoryWrite(", 1)[1].split(
            "private ", 1
        )[0]
        self.assertNotIn("if(configValue != 1 || operation", hook)
        outside_wen = hook.split("if(configValue != 1)", 1)[1].split(
            "if(timing != FlashTiming.Off", 1
        )[0]
        self.assertIn("Flash.ReadBytes(rel, checked((int)width))", outside_wen)
        self.assertIn("Array.Copy(stored, 0, operationTraceShadow", outside_wen)
        hook_setup = source.split("private void UpdateMemoryAccessHook(", 1)[1].split(
            "private void OnCpuMemoryWrite(", 1
        )[0]
        self.assertIn("if(WriteTraceEnabled", hook_setup)
        for property_name in ("WriteTraceEnabled", "OperationTraceFastMode"):
            setter = source.split("public bool " + property_name, 1)[1].split(
                "public ", 1
            )[0]
            self.assertIn("UpdateMemoryAccessHook(configValue == 1);", setter)

        result, state = self._run_dispatch_calibration_update_sequence(
            on_run_phase=lambda *_: (1, 0), backend_kind="fast", max_writes_cap=4,
        )
        self.assertEqual(result["count_only_writes"], 1)
        self.assertEqual(result["total_writes"], 1)
        self.assertIn("1,0,1,4,", state["write_trace_csv"])
        for path in (
            "examples/volatile_marker_recovery/profile.yaml",
            "examples/volatile_marker_recovery/profile_marker_only.yaml",
            "examples/recovery_vector_fault/profile.yaml",
        ):
            with self.subTest(profile=path):
                calibration = renode_runner.build_calibration_result(
                    load_profile(ROOT / path), result
                )
                self.assertEqual(calibration.total_writes, 1)
                self.assertFalse(calibration.calibration_capped)

    def test_calibration_exports_wide_model_program_records(self):
        import io
        from writeback_reconstruction import decode_write_trace_rows
        records = (
            ('1:0:1157425246505017344:16:0x2000040A', 16, 1157425246505017344),
            ('1:0:7884799568630120448:32:0x100040FC', 32, 7884799568630120448),
            ('1:256:6075997274826165297:16:0x10000044', 16, 6075997274826165297),
        )
        for record, width, value in records:
            with self.subTest(record=record):
                result, state = self._run_dispatch_calibration_update_sequence(
                    on_run_phase=lambda *_: (1, 0), backend_kind='fast', max_writes_cap=4,
                    trace_records=[record])
                self.assertEqual(result['count_only_writes'], 1)
                self.assertEqual(result['total_writes'], 1)
                self.assertIsNone(result.get('trace_file_bin'))
                row = next(decode_write_trace_rows(io.StringIO(state['write_trace_csv'])))
                self.assertEqual((row['width'], row['value']), (width, value))

    def test_nonprogram_store_trace_preserves_example_program_totals(self):
        result, state = self._run_dispatch_calibration_update_sequence(
            on_run_phase=lambda *_: (1, 0), backend_kind='fast', max_writes_cap=4,
            trace_records=['store:0:0:4:268435475:4:0', '1:4:268435477:4:0x20000012'])
        self.assertEqual(result['count_only_writes'], 1)
        self.assertEqual(result['total_writes'], 1)
        self.assertIsNone(result.get('trace_file_bin'))
        self.assertIn(',store,0', state['write_trace_csv'])
        for relative in ('examples/recovery_vector_fault/profile.yaml',
                         'examples/volatile_marker_recovery/profile.yaml',
                         'examples/volatile_marker_recovery/profile_marker_only.yaml'):
            with self.subTest(profile=relative):
                self.assertEqual(renode_runner.build_calibration_result(load_profile(ROOT / relative), result).total_writes, 1)

        for coarse, traced in ((1, 2), (2, 1)):
            raw, _ = self._run_dispatch_calibration_update_sequence(
                on_run_phase=lambda _ready, phase: ((coarse if phase == 'calibration_p1' else traced), 0),
                backend_kind='fast', max_writes_cap=4)
            with self.assertRaisesRegex(RuntimeError, 'same operation count'):
                renode_runner.build_calibration_result(load_profile(ROOT / 'examples/recovery_vector_fault/profile.yaml'), raw)

    def test_completed_calibration_at_the_cap_is_accepted(self) -> None:
        from trigger_discovery import _calibration_from_raw_data

        result, _ = self._run_dispatch_calibration_update_sequence(
            on_run_phase=lambda *_: (4, 0), backend_kind="fast", max_writes_cap=4,
        )
        profile = load_profile(ROOT / "examples/recovery_vector_fault/profile.yaml")
        self.assertIs(result["calibration_capped"], False)
        self.assertEqual(renode_runner.build_calibration_result(profile, result).total_writes, 4)
        self.assertEqual(_calibration_from_raw_data(profile, result).total_writes, 4)

    def test_auto_bound_refuses_an_observed_program_beyond_the_cap(self) -> None:
        for reason in ("pc_captured", "budget"):
            with self.subTest(reason=reason):
                result, _ = self._run_dispatch_calibration_update_sequence(
                    on_run_phase=lambda *_: (5, 0), backend_kind="fast",
                    max_writes_cap=4, stop_reason=reason,
                )
                profile = load_profile(ROOT / "examples/recovery_vector_fault/profile.yaml")
                self.assertIs(result["calibration_capped"], True)
                with self.assertRaisesRegex(RuntimeError, r"max_writes: auto.*max_writes_cap=4.*Raise"):
                    renode_runner.build_calibration_result(profile, result)

    def test_success_before_configured_address_is_reported(self) -> None:
        profile = SimpleNamespace(
            expect=SimpleNamespace(control_outcome="success"),
            fault_sweep=SimpleNamespace(
                max_writes_cap=1000,
                calibration_stop=SimpleNamespace(address=0x20000480),
            ),
        )
        result = {
            "total_writes": 64,
            "total_erases": 0,
            "calibration_stop_reason": "calibration_stop_success_criteria",
            "calibration_executed_instructions": 12345,
            "calibration_wall_time_breakdown": {
                "run_for_s": 1.25,
                "per_slice_overhead_s": 0.05,
            },
        }
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            renode_runner, "run_single_point", return_value=result
        ), mock.patch("sys.stderr", stderr):
            calibration = renode_runner.run_calibration(
                repo_root=ROOT,
                renode_test="renode-test",
                robot_suite="tests/ota_fault_point.robot",
                profile=profile,
                robot_vars=[],
                work_dir=Path(td),
                renode_remote_server_dir="",
            )

        self.assertEqual(calibration.total_writes, 64)
        self.assertEqual(calibration.executed_instructions, 12345)
        self.assertEqual(
            calibration.wall_time_breakdown,
            {"run_for_s": 1.25, "per_slice_overhead_s": 0.05},
        )
        self.assertIn("before configured address 0x20000480", stderr.getvalue())
        self.assertIn("operation count may be incomplete", stderr.getvalue())

    def test_instruction_limit_error_names_profile_setting_and_value(self) -> None:
        profile = SimpleNamespace(
            expect=SimpleNamespace(control_outcome="success"),
            fault_sweep=SimpleNamespace(max_writes_cap=1000),
        )
        result = {
            "total_writes": 1176,
            "total_erases": 0,
            "calibration_stop_reason": "instruction_limit(9808060)",
            "instruction_limit": 500000,
            "instruction_limit_source": "profile",
        }
        with tempfile.TemporaryDirectory() as td, mock.patch.object(
            renode_runner, "run_single_point", return_value=result
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                r"fault_sweep\.max_step_limit=500000",
            ):
                renode_runner.run_calibration(
                    repo_root=ROOT,
                    renode_test="renode-test",
                    robot_suite="tests/ota_fault_point.robot",
                    profile=profile,
                    robot_vars=[],
                    work_dir=Path(td),
                    renode_remote_server_dir="",
                )

    def test_phase2_trace_capture_reason_gate(self) -> None:
        """Fine tracing follows actual successful run_until_done outcomes."""
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_calibration_phase2_trace_allowed"
        )
        namespace = {
            "_CALIBRATION_TRACE_COMPLETION_REASONS": frozenset(
                ("vtor_captured", "pc_captured")
            )
        }
        exec(
            compile(ast.Module(body=[function], type_ignores=[]), str(PY_PATH), "exec"),
            namespace,
        )
        allowed = namespace["_calibration_phase2_trace_allowed"]

        self.assertTrue(allowed("vtor_captured", True, True))
        self.assertFalse(allowed("vtor_captured", True, False))
        self.assertTrue(allowed("pc_captured", True, False))
        self.assertTrue(allowed("pc_captured", True, True))
        for reason in (
            "vtor",
            "vtor_settled",
            "vtor_captured_hardfault",
            "fault_fired",
            "budget",
            "wall_timeout(600s)",
            "no_progress_stall(20.0s)",
        ):
            with self.subTest(reason=reason):
                self.assertFalse(allowed(reason, True, True))
        self.assertFalse(allowed("vtor_captured", False, True))

    def test_semantic_trace_modes_request_phase2_after_vtor_capture(self) -> None:
        """Erase and mixed selectors retain the trace their planner consumes."""
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn(
            "or (heuristic_trace_required and backend['kind'] == 'fast')",
            text,
        )
        self.assertIn("or calibration_trace_required", text)

    def test_slow_controller_calibration_uses_backing_nvm_trace(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_calibration_trace_target"
        )
        trace = object()
        namespace = {
            "backend": {
                "kind": "slow",
                "data": SimpleNamespace(Nvm=trace),
            }
        }
        exec(
            compile(ast.Module(body=[function], type_ignores=[]), str(PY_PATH), "exec"),
            namespace,
        )

        self.assertIs(namespace["_calibration_trace_target"](), trace)
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("backend['kind'] in ('fast', 'mram', 'slow')", text)
        self.assertIn(
            "calibration_trace_target, 'WriteTraceWidthExplicit'", text,
        )

    def test_fine_trace_enables_address_tracking_for_accurate_pg_backends(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_enable_fine_trace"
        )
        namespace = {}
        exec(
            compile(ast.Module(body=[function], type_ignores=[]), str(PY_PATH), "exec"),
            namespace,
        )

        class Backend:
            PerWriteAccurate = True
            SkipShadowScan = True
            WriteTraceEnabled = False
            EraseTraceEnabled = False

            def __init__(self):
                self.clears = []

            def InvalidateShadow(self):
                self.clears.append("shadow")

            def WriteTraceClear(self):
                self.clears.append("write")

            def EraseTraceClear(self):
                self.clears.append("erase")

        accurate = Backend()
        namespace["_enable_fine_trace"](accurate)
        self.assertFalse(accurate.SkipShadowScan)
        self.assertTrue(accurate.WriteTraceEnabled)
        self.assertTrue(accurate.EraseTraceEnabled)
        self.assertEqual(accurate.clears, ["shadow", "write", "erase"])

        class DirectTraceBackend(Backend):
            OperationTraceFastMode = False
            DiffLookahead = 2147483647

        direct = DirectTraceBackend()
        namespace["_enable_fine_trace"](direct)
        self.assertTrue(direct.OperationTraceFastMode)
        self.assertEqual(direct.DiffLookahead, 32)
        self.assertTrue(direct.SkipShadowScan)
        self.assertTrue(direct.WriteTraceEnabled)
        self.assertTrue(direct.EraseTraceEnabled)
        self.assertEqual(direct.clears, ["write", "erase"])

        class CountOnlyBackend(Backend):
            PerWriteAccurate = False

        count_only = CountOnlyBackend()
        namespace["_enable_fine_trace"](count_only)
        self.assertTrue(count_only.SkipShadowScan)
        self.assertTrue(count_only.WriteTraceEnabled)
        self.assertTrue(count_only.EraseTraceEnabled)
        self.assertEqual(count_only.clears, ["write", "erase"])

    def _run_dispatch_calibration_update_sequence(
        self,
        *,
        on_run_phase,
        calibration_time_slice_explicit: bool = False,
        stop_reason: str = "pc_captured",
        backend_kind: str = "mram",
        trace_write_indices=None,
        max_writes_cap=100000,
        trace_records=None,
        legacy_erase_trace=False,
    ):
        from script_notices import merge_notices
        from profile_loader import FaultSweepConfig
        import json
        import struct
        import time as _time

        defaults = FaultSweepConfig()
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        wanted = {
            "validate_runtime_observation_path",
            "_calibration_phase2_trace_allowed",
            "_enable_fine_trace",
            "_calibration_trace_target",
            "_reset_machine_for_calibration_phase",
            "_execute_main_dispatch",
            "_write_calibration_erase_trace_artifacts",
        }
        selected = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]
        self.assertEqual({n.name for n in selected}, wanted)

        class _FakeTracker:
            WriteTraceWidthExplicit = True
            PerWriteAccurate = True
            OperationTraceFastMode = False
            DiffLookahead = 32
            SkipShadowScan = True
            WriteTraceEnabled = False
            EraseTraceEnabled = False
            TrackingStartAddress = 0
            TrackingStarted = True
            StartHookInstalled = False
            MemoryAccessHookInstalled = False

            def __init__(self):
                self.writes = 0
                self.erases = 0
                self.write_entries = []
                self.erase_entries = []

            def WriteTraceClear(self):
                self.write_entries = []

            def EraseTraceClear(self):
                self.erase_entries = []

            @property
            def WriteTraceCount(self):
                return len(trace_records) if trace_records is not None else len(self.write_entries)

            @property
            def EraseTraceCount(self):
                return len(self.erase_entries)

            def WriteTraceToString(self):
                return "\n".join(trace_records if trace_records is not None else self.write_entries)

            def EraseTraceToString(self):
                return "\n".join(self.erase_entries)

        from test_runtime_fault_sweep_loader import mram_page_runtime
        _, page_namespace, _ = mram_page_runtime()
        tracker = _FakeTracker()
        state = {
            "baseline_restored": False,
            "restore_calls": 0,
            "raw_reset_calls": 0,
            "run_labels": [],
        }

        def restore_phase1_baseline():
            state["restore_calls"] += 1
            state["baseline_restored"] = True

        def raw_machine_reset():
            state["raw_reset_calls"] += 1
            state["baseline_restored"] = False

        def run_until_done(_cpu, label="", **_kw):
            state["run_labels"].append(label)
            writes, erases = on_run_phase(state["baseline_restored"], label)
            tracker.writes += writes
            tracker.erases += erases
            if tracker.WriteTraceEnabled:
                indices = (
                    range(1, writes + 1)
                    if trace_write_indices is None else trace_write_indices
                )
                for idx in indices:
                    tracker.write_entries.append(
                        "{}:{}:{}:4:0x10000100".format(idx, (idx - 1) * 4, idx)
                    )
            if tracker.EraseTraceEnabled:
                for idx in range(1, erases + 1):
                    tracker.erase_entries.append(
                        ("{}:{}:{}" if legacy_erase_trace else "{}:{}:{}:4096:0x10000200").format(idx, (idx - 1) * 4096, idx)
                    )
            return {
                "reason": stop_reason,
                "emulated_time_s": 0.05,
                "emulated_s": 0.05,
                "elapsed_s": 0.01,
                "pc": "0x10000400",
                "executed_instructions": 1000,
                "wall_time_breakdown": {},
            }

        with tempfile.TemporaryDirectory() as td:
            result_path = Path(td) / "cal_result.json"
            fake_cpu = SimpleNamespace(
                IsHalted=False,
                GetRegisterUnsafe=lambda reg: 0x10000400 if reg == 15 else 0,
            )
            fake_bus = SimpleNamespace(ReadDoubleWord=lambda _addr: 0x10000000)
            namespace = {
                "_notice_recorders": {},
                "_notice_directory": "",
                "merge_notices": merge_notices,
                "json": json,
                "struct": struct,
                "_time": _time,
                "calibration_mode": True,
                "max_writes_cap": max_writes_cap,
                "evaluation_mode": "execute",
                "metadata_delta_enabled": bool(defaults.metadata_delta.enabled and defaults.metadata_delta.fields),
                "_confirm_cycle_enabled": defaults.confirm_cycle.enabled,
                "update_sequence_enabled": True,
                "calibration_stop_address": 0,
                "calibration_stop_on_success": False,
                "calibration_time_slice": "0.02",
                "calibration_time_slice_explicit": calibration_time_slice_explicit,
                "run_duration": "1.0",
                "progress_stall_timeout_s": 10.0,
                "fault_types_mode": "both",
                "include_erase_fault_points": False,
                "heuristic_trace_required": False,
                "calibration_trace_required": True,
                "tracking_start_address_config": 0,
                "pre_boot_write_count": 0,
                "durability_model": "direct",
                "result_file": str(result_path),
                "_hash_bypass_active": False,
                "_hash_bypass_symbols_raw": "",
                "_hash_bypass_patches": [],
                "_calibration_stop_state": {},
                "_CALIBRATION_TRACE_COMPLETION_REASONS": frozenset(
                    ("vtor_captured", "pc_captured")
                ),
                "backend": {"kind": backend_kind, "data": tracker, "bus_base": 0x10100000},
                "bus": fake_bus,
                "monitor": SimpleNamespace(Machine={"sysbus.cpu": fake_cpu}),
                "as_int": int,
                "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
                "log": lambda _m: None,
                "get_optional_var": lambda _name, default="": default,
                "_begin_fault_point": lambda: None,
                "_start_boot_timing_context": lambda started_t=None: {"started_t": started_t or 0.0},
                "_record_boot_machine_load_end": lambda _ctx: None,
                "_record_boot_run_end": lambda _ctx: None,
                "_finalize_boot_timing_context": lambda _ctx: {},
                "disarm_fault": lambda: None,
                "restore_phase1_baseline": restore_phase1_baseline,
                "_reset_trial_boot_history": lambda _k="power_on": None,
                "_machine_reset": raw_machine_reset,
                "reload_images": lambda: None,
                "apply_pre_boot_state": lambda: None,
                "apply_hash_bypass": lambda: None,
                "reset_nvmc_for_sweep": lambda: (
                    setattr(tracker, "writes", 0),
                    setattr(tracker, "erases", 0),
                ),
                "_prepare_calibration_stop": lambda: None,
                "get_total_writes": lambda: tracker.writes,
                "get_total_erases": lambda: tracker.erases,
                "get_total_i2c_transactions": lambda: 0,
                "get_total_otp_blows": lambda: 0,
                "_copy_on_boot_vtor_settle_iters": lambda: 0,
                "run_until_done": run_until_done,
                "writeback_active": lambda: False,
                "_calibration_counter_at_stop": lambda _k, cur, base: cur - base,
                "evaluate_boot_outcome": lambda *_a, **_kw: ("success", "exec", {}),
                "parse_write_trace_record": __import__("writeback_reconstruction").parse_write_trace_record,
                "_calibration_event_within_stop": lambda **_kw: True,
                "_writeback_legacy_trace_width": lambda: 4,
                "write_trace_csv_header": lambda has_width=False, has_pc=False: "write_index,flash_offset,value,width,pc",
                "erase_trace_csv_header": __import__('writeback_reconstruction').erase_trace_csv_header,
                "effective_page_size": page_namespace['effective_page_size'],
                "erase_geometry_at": page_namespace['erase_geometry_at'],
                "flash_geometry": page_namespace['flash_geometry'],
                "success_image_hash": False,
                "approved_image_running_config": None,
                "_snapshot_timing_counters": lambda: {},
                "_assemble_boot_time_breakdown": lambda *_a, **_kw: {},
                "add_emulator_start_to_breakdown": lambda bd, _s: bd,
                "_session_emulator_start_and_load_s": 0.0,
                "annotate_boot_span_result": lambda r: r,
                "image_load_provenance": lambda: [],
                "_json_dump_text": lambda payload: json.dumps(payload),
            }
            exec(
                compile(ast.Module(body=selected, type_ignores=[]), str(PY_PATH), "exec"),
                namespace,
            )
            namespace["_execute_main_dispatch"]()
            result = json.loads(result_path.read_text(encoding="utf-8"))
            if result.get("trace_file"):
                state["write_trace_csv"] = Path(result["trace_file"]).read_text(
                    encoding="utf-8"
                )
            if result.get("trace_file_bin"):
                state["write_trace_bin"] = Path(result["trace_file_bin"]).read_bytes()
            if result.get('erase_trace_file'):
                state['erase_trace_csv'] = Path(result['erase_trace_file']).read_text()
            return result, state

    def test_mram_calibration_missing_erase_size_uses_declared_page(self):
        import io
        from writeback_reconstruction import decode_erase_trace_rows
        _, state = self._run_dispatch_calibration_update_sequence(
            on_run_phase=lambda _baseline, _label: (3, 1), legacy_erase_trace=True)
        rows = list(decode_erase_trace_rows(io.StringIO(state['erase_trace_csv'])))
        self.assertTrue(rows)
        self.assertEqual({row['erase_size'] for row in rows}, {4096})

    def test_settled_no_boot_calibration_captures_program_trace_for_cross_checks(self) -> None:
        result, state = self._run_dispatch_calibration_update_sequence(
            on_run_phase=lambda _baseline_ok, _label: (3, 1),
            calibration_time_slice_explicit=True,
            stop_reason="no_boot_settled_writes",
            backend_kind="fast",
        )
        self.assertEqual(state["run_labels"], ["calibration_p1", "calibration_p2"])
        self.assertIn("trace_file", result)
        self.assertEqual(result["total_writes"], 3)
        self.assertEqual(result["total_erases"], 1)

    def test_command_triggered_update_sequence_calibration_phase2_restores_baseline(
        self,
    ) -> None:
        """Item 157 acceptance test 1: command-triggered update_sequence restores baseline in Phase 2."""
        # Without restore_phase1_baseline(), the final phase's setup stimulus is absent
        # so the boot performs 0 writes and 0 erases; with it, it performs 12 writes and 2 erases.
        result, state = self._run_dispatch_calibration_update_sequence(
            on_run_phase=lambda baseline_ok, _label: (12, 2) if baseline_ok else (0, 0),
        )
        self.assertEqual(state["run_labels"], ["calibration_p1", "calibration_p2"])
        self.assertEqual(state["restore_calls"], 2)
        self.assertEqual(state["raw_reset_calls"], 0)
        self.assertEqual(result["total_writes"], 12)
        self.assertEqual(result["total_erases"], 2)

    def test_boot_triggered_update_sequence_calibration_phase2_restores_baseline(
        self,
    ) -> None:
        """Item 157 acceptance test 2: boot-triggered update_sequence calibrates prepared boot, not blank boot."""
        # Prepared baseline writes 14 words / 1 erase; blank boot would write 500 words / 8 erases.
        result, state = self._run_dispatch_calibration_update_sequence(
            on_run_phase=lambda baseline_ok, _label: (14, 1) if baseline_ok else (500, 8),
        )
        self.assertEqual(state["run_labels"], ["calibration_p1", "calibration_p2"])
        self.assertEqual(state["restore_calls"], 2)
        self.assertEqual(state["raw_reset_calls"], 0)
        self.assertEqual(result["total_writes"], 14)
        self.assertEqual(result["total_erases"], 1)

        # When calibration_time_slice_explicit is set and Phase 1 already captured fine trace,
        # Phase 2 is skipped and Phase 1's prepared-boot count is retained directly.
        result_fast, state_fast = self._run_dispatch_calibration_update_sequence(
            on_run_phase=lambda baseline_ok, _label: (14, 1) if baseline_ok else (500, 8),
            calibration_time_slice_explicit=True,
        )
        self.assertEqual(state_fast["run_labels"], ["calibration_p1"])
        self.assertEqual(state_fast["restore_calls"], 1)
        self.assertEqual(result_fast["total_writes"], 14)
        self.assertEqual(result_fast["total_erases"], 1)


if __name__ == "__main__":
    unittest.main()

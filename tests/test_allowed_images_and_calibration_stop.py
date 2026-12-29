#!/usr/bin/env python3
"""Focused coverage for multi-image success and bounded calibration."""

from __future__ import annotations

import ast
import base64
import json
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from types import SimpleNamespace

try:
    import pytest
except ImportError:
    pytest = None
else:
    pytestmark = pytest.mark.requires_toolchain


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from profile_loader import ProfileError, load_profile  # noqa: E402
from result_checks import annotate_result_checks  # noqa: E402
from audit_bootloader import _calibration_stop_summary  # noqa: E402
from renode_runner import CalibrationResult  # noqa: E402
from trigger_discovery import (  # noqa: E402
    _image_digest_for_evidence,
    _trace_less_content_evidence,
)


RUNTIME_PATH = SCRIPTS / "run_runtime_fault_sweep.py"


def _runtime_function(name: str):
    tree = ast.parse(RUNTIME_PATH.read_text(encoding="utf-8"), filename=str(RUNTIME_PATH))
    node = next(
        item
        for item in tree.body
        if isinstance(item, ast.FunctionDef) and item.name == name
    )
    imports = [item for item in tree.body if isinstance(item, ast.ImportFrom)
               and item.module == 'storage_provisioning']
    return compile(ast.Module(body=imports + [node], type_ignores=[]), str(RUNTIME_PATH), "exec")


def test_runtime_symbol_lookup_prefers_symbols_elf() -> None:
    tree = ast.parse(
        RUNTIME_PATH.read_text(encoding="utf-8"), filename=str(RUNTIME_PATH)
    )
    wanted = {
        "_load_elf_symbol_sources",
        "_resolve_elf_symbol_addresses",
    }
    nodes = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    from elf_symbols import runtime_symbol_sources
    sources = runtime_symbol_sources(dict(
        SYMBOLS_ELF=str(ROOT / "examples/recovery_coverage_parity/firmware.elf"),
        BOOTLOADER_ELF=str(ROOT / "examples/vulnerable_ota/firmware.elf")))
    namespace = {
        "_elf_symbol_sources": sources,
        "_symbols_elf_path": str(
            ROOT / "examples/recovery_coverage_parity/firmware.elf"
        ),
        "_bootloader_elf_path": str(
            ROOT / "examples/vulnerable_ota/firmware.elf"
        ),
        "_nm_source_lines": None,
        "_nm_lines": None,
        "log": lambda _message: None,
    }
    exec(
        compile(ast.Module(body=nodes, type_ignores=[]), str(RUNTIME_PATH), "exec"),
        namespace,
    )
    # Reset_Handler exists at 0x10000028 in symbols_elf and 0x10000044 in the
    # bootloader. Only the first source is returned.
    assert namespace["_resolve_elf_symbol_addresses"]("Reset_Handler") == [
        0x10000028
    ]


class AllowedImagesProfileTests(unittest.TestCase):
    def _profile(self, directory: Path, success: str, fault_sweep: str = ""):
        exec_image = directory / "exec.bin"
        staging_image = directory / "staging.bin"
        exec_image.write_bytes(b"old".ljust(256, b"\x11"))
        staging_image.write_bytes(b"new".ljust(256, b"\x22"))
        path = directory / "profile.yaml"
        path.write_text(
            textwrap.dedent(
                """
                schema_version: 1
                name: allowed_images_test
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/vulnerable_ota/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x2000 }
                    staging: { base: 0x10002000, size: 0x2000 }
                images:
                  exec: EXEC_IMAGE
                  staging: STAGING_IMAGE
                success_criteria:
                SUCCESS
                fault_sweep:
                  mode: runtime
                  evaluation_mode: execute
                  max_writes: auto
                  fault_types: [power_loss]
                FAULT_SWEEP
                expect:
                  should_find_issues: false
                """
            )
            .replace("EXEC_IMAGE", exec_image.name)
            .replace("STAGING_IMAGE", staging_image.name)
            .replace("SUCCESS", textwrap.indent(textwrap.dedent(success).strip(), "  "))
            .replace("FAULT_SWEEP", textwrap.indent(textwrap.dedent(fault_sweep).strip(), "  "))
            .strip()
            + "\n",
            encoding="utf-8",
        )
        return path

    def test_allowed_images_encode_exact_names_and_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = self._profile(
                Path(td),
                """
                vtor_in_slot: exec
                image_hash: true
                image_hash_slot: exec
                allowed_images: [exec, staging]
                """,
            )
            profile = load_profile(path, strict=True)
            self.assertEqual(profile.success_criteria.allowed_images, ["exec", "staging"])
            variables = profile.robot_vars(path.parent)
            encoded = next(
                item.split(":", 1)[1]
                for item in variables
                if item.startswith("ALLOWED_IMAGE_HASHES_B64:")
            )
            payload = json.loads(base64.b64decode(encoded).decode("utf-8"))
            self.assertEqual([item["name"] for item in payload], ["exec", "staging"])
            self.assertTrue(all(len(item["sha256"]) == 64 for item in payload))

    def test_allowed_images_reject_ambiguous_or_unknown_declarations(self) -> None:
        invalid = (
            (
                "image_hash: true\nexpected_image: staging\nallowed_images: [exec]",
                "alternatives",
            ),
            ("image_hash: false\nallowed_images: [exec]", "requires"),
            ("image_hash: true\nallowed_images: [missing]", "not present"),
            ("image_hash: true\nallowed_images: [exec, exec]", "duplicate"),
        )
        for success, message in invalid:
            with self.subTest(success=success), tempfile.TemporaryDirectory() as td:
                path = self._profile(Path(td), success)
                with self.assertRaisesRegex(ProfileError, message):
                    load_profile(path, strict=True)

    def test_explicit_previous_image_uses_the_declared_reference(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = self._profile(
                root,
                """
                vtor_in_slot: exec
                image_hash: true
                expected_image: staging
                previous_image: staging
                """,
            )
            profile = load_profile(path, strict=True)
            variables = dict(item.split(":", 1) for item in profile.robot_vars(root))
            digest = variables["PREVIOUS_IMAGE_SHA256"]
            self.assertEqual(digest, variables["IMAGE_STAGING_SHA256"])
            self.assertNotEqual(digest, variables["IMAGE_EXEC_SHA256"])

            path.write_text(path.read_text().replace("previous_image: staging", "previous_image: missing"))
            with self.assertRaisesRegex(ProfileError, "previous_image.*not present"):
                load_profile(path, strict=True)

    def test_calibration_stop_parses_and_emits_runtime_variables(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = self._profile(
                Path(td),
                "vtor_in_slot: exec",
                """
                calibration_stop:
                  address: 0x10000120
                  success_criteria: true
                """,
            )
            profile = load_profile(path, strict=True)
            stop = profile.fault_sweep.calibration_stop
            self.assertEqual(stop.address, 0x10000120)
            self.assertTrue(stop.success_criteria)
            variables = set(profile.robot_vars(ROOT))
            self.assertIn("CALIBRATION_STOP_ADDRESS:0x10000120", variables)
            self.assertIn("CALIBRATION_STOP_ON_SUCCESS:true", variables)

    def test_calibration_stop_rejects_empty_odd_and_state_mode_configs(self) -> None:
        cases = (
            ("calibration_stop: {}", "must configure"),
            ("calibration_stop: { address: 0x10000121 }", "halfword-aligned"),
            (
                "evaluation_mode: state\ncalibration_stop: { success_criteria: true }",
                "requires execute",
            ),
        )
        for fault_sweep, message in cases:
            with self.subTest(fault_sweep=fault_sweep), tempfile.TemporaryDirectory() as td:
                path = self._profile(Path(td), "vtor_in_slot: exec", fault_sweep)
                with self.assertRaisesRegex(ProfileError, message):
                    load_profile(path, strict=True)

    def test_symbolic_tracking_and_calibration_boundaries_use_symbols_elf(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = self._profile(
                root,
                "vtor_in_slot: exec",
                """
                tracking_start_symbol: Reset_Handler
                recovery_tracking_start_symbol: Default_Handler
                calibration_stop:
                  symbol: HardFault_Handler
                """,
            )
            symbol_elf = ROOT / "examples/recovery_coverage_parity/firmware.elf"
            path.write_text(
                path.read_text(encoding="utf-8").replace(
                    "flash_backend: faultFlash",
                    "symbols_elf: {}\nflash_backend: faultFlash".format(symbol_elf),
                ),
                encoding="utf-8",
            )
            profile = load_profile(path)
            sweep = profile.fault_sweep
            self.assertEqual(sweep.tracking_start_symbol, "Reset_Handler")
            self.assertEqual(sweep.tracking_start_address, 0x10000028)
            self.assertEqual(
                sweep.recovery_tracking_start_address, 0x10000010
            )
            self.assertEqual(sweep.calibration_stop.symbol, "HardFault_Handler")
            self.assertEqual(sweep.calibration_stop.address, 0x10000128)
            variables = set(profile.robot_vars(ROOT))
            self.assertIn("TRACKING_START_ADDRESS:0x10000028", variables)
            self.assertIn("RECOVERY_TRACKING_START_ADDRESS:0x10000010", variables)
            self.assertIn("CALIBRATION_STOP_ADDRESS:0x10000128", variables)
            self.assertIn("SYMBOLS_ELF:{}".format(symbol_elf), variables)

    def test_symbolic_boundary_rejects_both_forms(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = self._profile(
                Path(td),
                "vtor_in_slot: exec",
                """
                tracking_start_address: 0x10000020
                tracking_start_symbol: Reset_Handler
                """,
            )
            with self.assertRaisesRegex(ProfileError, "tracking_start_symbol"):
                load_profile(path)

    def test_symbolic_boundary_rejects_unknown_and_duplicated_symbols(self) -> None:
        symbol_elf = ROOT / "examples/recovery_coverage_parity/firmware.elf"
        with tempfile.TemporaryDirectory() as td:
            path = self._profile(
                Path(td),
                "vtor_in_slot: exec",
                "tracking_start_symbol: no_such_boundary",
            )
            path.write_text(
                path.read_text(encoding="utf-8").replace(
                    "flash_backend: faultFlash",
                    "symbols_elf: {}\nflash_backend: faultFlash".format(symbol_elf),
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ProfileError, "tracking_start_symbol"):
                load_profile(path)

        compiler = shutil.which("arm-none-eabi-gcc")
        if compiler is None:
            self.skipTest("arm-none-eabi-gcc is not installed")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name, value in (("a", 1), ("b", 2)):
                (root / (name + ".c")).write_text(
                    "static __attribute__((used,noinline)) unsigned duplicate_boundary(void) "
                    "{{ return {}; }}\n"
                    "unsigned {}_wrapper(void) {{ return duplicate_boundary(); }}\n".format(
                        value, name
                    ),
                    encoding="utf-8",
                )
            (root / "start.c").write_text(
                "typedef void (*handler_t)(void);\n"
                "extern unsigned a_wrapper(void), b_wrapper(void);\n"
                "volatile unsigned sink;\n"
                "void Reset_Handler(void) { sink = a_wrapper() + b_wrapper(); for (;;) {} }\n"
                "__attribute__((section(\".isr_vector\"))) handler_t vector_table[] = "
                "{ (handler_t)0x20002000, Reset_Handler };\n",
                encoding="utf-8",
            )
            duplicate_elf = root / "duplicates.elf"
            subprocess.run(
                [
                    compiler,
                    "-mcpu=cortex-m0plus",
                    "-mthumb",
                    "-Os",
                    "-g",
                    "-ffreestanding",
                    "-nostdlib",
                    "-T",
                    str(ROOT / "examples/recovery_boot_path_parity/linker.ld"),
                    "-o",
                    str(duplicate_elf),
                    str(root / "a.c"),
                    str(root / "b.c"),
                    str(root / "start.c"),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            path = self._profile(
                root,
                "vtor_in_slot: exec",
                "tracking_start_symbol: duplicate_boundary",
            )
            path.write_text(
                path.read_text(encoding="utf-8").replace(
                    "flash_backend: faultFlash",
                    "symbols_elf: {}\nflash_backend: faultFlash".format(
                        duplicate_elf
                    ),
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                ProfileError, "tracking_start_symbol.*duplicated"
            ):
                load_profile(path)

    def test_calibration_address_hook_only_records_first_boundary(self) -> None:
        class Machine:
            def Pause(self):
                raise AssertionError("calibration hook must not pause the machine")

        class Cpu:
            IsHalted = False

        state = {"address_hit": False, "triggered": False}
        namespace = {
            "calibration_mode": True,
            "calibration_stop_address": 0x20000480,
            "_calibration_stop_state": state,
            "get_total_writes": lambda: 1024,
            "get_total_erases": lambda: 0,
            "monitor": SimpleNamespace(Machine=Machine()),
        }
        exec(_runtime_function("_calibration_stop_address_hook"), namespace)

        cpu = Cpu()
        namespace["_calibration_stop_address_hook"](cpu, 0x20000480)

        self.assertTrue(state["address_hit"])
        self.assertTrue(state["triggered"])
        self.assertEqual(state["reason"], "address")
        self.assertEqual(state["writes"], 1024)
        self.assertEqual(state["erases"], 0)
        self.assertFalse(cpu.IsHalted)

        namespace["get_total_writes"] = lambda: 2048
        namespace["get_total_erases"] = lambda: 3
        namespace["_calibration_stop_address_hook"](cpu, 0x20000480)
        self.assertEqual(state["writes"], 1024)
        self.assertEqual(state["erases"], 0)

    def test_native_calibration_stop_imports_backend_snapshot(self) -> None:
        state = {
            "native": True,
            "address_hit": False,
            "triggered": False,
        }
        data = SimpleNamespace(
            TrackingStopHit=True,
            TrackingStopWrites=1024,
            TrackingStopErases=0,
        )
        namespace = {
            "_calibration_stop_state": state,
            "backend": {"data": data},
        }
        exec(_runtime_function("_sync_native_calibration_stop"), namespace)

        namespace["_sync_native_calibration_stop"]()
        self.assertTrue(state["address_hit"])
        self.assertTrue(state["triggered"])
        self.assertEqual(state["reason"], "address")
        self.assertEqual(state["writes"], 1024)
        self.assertEqual(state["erases"], 0)

    def test_native_calibration_stop_avoids_python_cpu_hook(self) -> None:
        class Data:
            TrackingStopAddress = 0
            TrackingStopHit = False
            TrackingStopWrites = 0
            TrackingStopErases = 0

        class Cpu:
            @staticmethod
            def AddHook(_address, _callback):
                raise AssertionError("native stop must not install a Python hook")

        state = {"cpu": None, "hook_installed": False}
        namespace = {
            "_calibration_stop_state": state,
            "_calibration_stop_address_hook": lambda *_args: None,
            "backend": {"data": Data()},
            "calibration_mode": True,
            "calibration_stop_address": 0x20000480,
            "monitor": SimpleNamespace(Machine={"sysbus.cpu": Cpu()}),
        }
        exec(_runtime_function("_prepare_calibration_stop"), namespace)

        namespace["_prepare_calibration_stop"]()
        self.assertTrue(state["native"])
        self.assertFalse(state["hook_installed"])
        self.assertEqual(
            namespace["backend"]["data"].TrackingStopAddress,
            0x20000480,
        )

    def test_calibration_stop_boundary_excludes_later_counters_and_trace(self) -> None:
        state = {
            "triggered": True,
            "writes": 1024,
            "erases": 2,
        }
        namespace = {"_calibration_stop_state": state}
        exec(_runtime_function("_calibration_counter_at_stop"), namespace)
        exec(_runtime_function("_calibration_event_within_stop"), namespace)

        counter = namespace["_calibration_counter_at_stop"]
        within = namespace["_calibration_event_within_stop"]
        self.assertEqual(counter("writes", 1031, 24), 1000)
        self.assertEqual(counter("erases", 4, 1), 1)
        self.assertTrue(within(write_index=1024, erase_index=2))
        self.assertFalse(within(write_index=1025))
        self.assertFalse(within(erase_index=3))

        state["triggered"] = False
        self.assertEqual(counter("writes", 1031, 24), 1007)
        self.assertTrue(within(write_index=9999, erase_index=9999))

    def test_reset_gated_success_terminal_parses_and_emits_runtime_variable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = self._profile(
                Path(td),
                """
                pc_in_slot: exec
                image_hash: true
                image_hash_slot: exec
                allowed_images: [exec, staging]
                terminal_after_reset: true
                """,
            )
            profile = load_profile(path, strict=True)
            self.assertTrue(profile.success_criteria.terminal_after_reset)
            variables = set(profile.robot_vars(path.parent))
            self.assertIn("SUCCESS_TERMINAL_AFTER_RESET:true", variables)
            self.assertIn("MAX_STEP_LIMIT:0", variables)

    def test_reset_gated_success_terminal_requires_execute_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = self._profile(
                Path(td),
                "vtor_in_slot: exec\nterminal_after_reset: true",
                "evaluation_mode: state",
            )
            with self.assertRaisesRegex(ProfileError, "requires execute"):
                load_profile(path, strict=True)

    def test_report_marks_success_before_configured_address(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = self._profile(
                Path(td),
                "vtor_in_slot: exec",
                """
                calibration_stop:
                  address: 0x10000120
                  success_criteria: true
                """,
            )
            profile = load_profile(path, strict=True)
            calibration = CalibrationResult(
                total_writes=64,
                total_erases=0,
                trace_file=None,
                erase_trace_file=None,
                trace_file_bin=None,
                erase_trace_file_bin=None,
                stop_reason="calibration_stop_success_criteria",
            )

            summary = _calibration_stop_summary(profile, calibration)

            self.assertEqual(summary["configured_address"], "0x10000120")
            self.assertFalse(summary["address_reached"])
            self.assertTrue(summary["success_before_address"])

    def test_result_checks_retain_exact_matched_image(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = self._profile(
                Path(td),
                """
                vtor_in_slot: exec
                image_hash: true
                image_hash_slot: exec
                allowed_images: [exec, staging]
                """,
            )
            profile = load_profile(path)
            result = {
                "fault_at": 1,
                "fault_type": "w",
                "fault_injected": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "signals": {"matched_image": "staging"},
            }
            annotate_result_checks([result], profile, ROOT)
            self.assertEqual(result["matched_image"], "staging")


class AllowedImagesDiscoveryTests(unittest.TestCase):
    def _profile(self, directory: Path):
        exec_image = directory / "exec.bin"
        staging_image = directory / "staging.bin"
        exec_image.write_bytes(b"baseline".ljust(0x100, b"\x11"))
        staging_image.write_bytes(b"candidate".ljust(0x100, b"\x22"))
        return SimpleNamespace(
            success_criteria=SimpleNamespace(
                vtor_in_slot="exec",
                pc_in_slot=None,
                marker_address=None,
                marker_value=None,
                image_hash=True,
                image_hash_slot="exec",
                expected_image=None,
                allowed_images=["exec", "staging"],
            ),
            memory=SimpleNamespace(
                slots={
                    "exec": SimpleNamespace(base=0xC000, size=0x2000),
                    "staging": SimpleNamespace(base=0xE000, size=0x2000),
                }
            ),
            images={"exec": str(exec_image), "staging": str(staging_image)},
            flash_backend="faultFlash",
        )

    @staticmethod
    def _data(digest: str, matched_image: str):
        return {
            "total_writes": 2,
            "total_erases": 0,
            "calibration_stop_reason": "calibration_stop_success_criteria",
            "calibration_boot_outcome": "success",
            "calibration_exec_hash": digest,
            "calibration_matched_image": matched_image,
            "boot_slot": "exec",
            "signals": {
                "expectations_met": True,
                "vtor_final": "0x0000C000",
                "vtor_aligned": True,
                "pc": "0x0000C100",
                "image_hash_actual": digest,
                "matched_image": matched_image,
            },
        }

    def test_discovery_records_allowed_candidate_name(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profile = self._profile(Path(td))
            digest = _image_digest_for_evidence(profile, ROOT, "staging")
            evidence = _trace_less_content_evidence(
                profile, self._data(digest, "staging"), ROOT
            )
            self.assertEqual(evidence["kind"], "exact_allowed_image_hash")
            self.assertEqual(evidence["target_image"], "staging")

    def test_discovery_does_not_credit_unchanged_allowed_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            profile = self._profile(Path(td))
            digest = _image_digest_for_evidence(profile, ROOT, "exec")
            self.assertIsNone(
                _trace_less_content_evidence(
                    profile, self._data(digest, "exec"), ROOT
                )
            )


class CalibrationRuntimeBoundaryTests(unittest.TestCase):
    @staticmethod
    def _reset_terminal_runtime(*, reset: bool, checks_ok: bool, max_iters: int = 5):
        state = {"run_calls": 0, "instructions": 0, "hooks": {}}
        sticky_pc = {"captured": False, "value": 0, "slot": None}

        class Monitor:
            def Parse(self, _command):
                state["run_calls"] += 1
                state["instructions"] += 25
                hook = state["hooks"].get(0x100)
                if hook is not None and state["run_calls"] == 1:
                    hook(Cpu(), 0x100)
                if hook is not None and reset and state["run_calls"] == 2:
                    hook(Cpu(), 0x100)

        class Bus:
            @staticmethod
            def ReadDoubleWord(address):
                if address == 4:
                    return 0x101
                return 0

            @staticmethod
            def ReadWord(_address):
                return 0

        class Cpu:
            IsHalted = False

            @property
            def ExecutedInstructions(self):
                return state["instructions"]

            @staticmethod
            def GetRegisterUnsafe(_index):
                return 0x2100

            @staticmethod
            def AddHook(address, callback):
                state["hooks"][address] = callback

            @staticmethod
            def RemoveHook(address, callback):
                if state["hooks"].get(address) is callback:
                    del state["hooks"][address]

        def capture_sticky_pc(value):
            sticky_pc.update(captured=True, value=int(value), slot="exec")

        def success_terminal(_cpu, observation):
            if observation.get("observed") and checks_ok:
                return {
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "signals": {"memory_checks_ok": True},
                }
            return None

        namespace = {
            "_time": SimpleNamespace(time=lambda: 0.0),
            "phase1_time_slice": "0.02",
            "success_pc_slot": "exec",
            "success_vector_offset": 0,
            "success_terminal_after_reset": True,
            "bootloader_entry": 0,
            "slot_ranges": {"exec": (0x2000, 0x3000)},
            "monitor": Monitor(),
            "calibration_mode": False,
            "_calibration_stop_state": {"address_hit": False},
            "calibration_stop_address": 0,
            "check_console_fatal": lambda: None,
            "fault_requires_immediate_stop": lambda: False,
            "was_otp_fault_injected": lambda: False,
            "as_int": int,
            "capture_sticky_pc": capture_sticky_pc,
            "bus": Bus(),
            "sticky_vtor": {"captured": False, "value": 0, "slot": None},
            "sticky_pc": sticky_pc,
            "_calibration_success_stop_observation": lambda _cpu: None,
            "_reset_gated_success_stop_observation": success_terminal,
            "get_total_writes": lambda: state["run_calls"],
            "get_total_erases": lambda: 0,
            "fmt_u32": lambda value: "0x{:08X}".format(int(value)),
            "log": lambda _message: None,
            "capture_console_state": lambda include_recent=False: {
                "attached_names": [],
                "attached_count": 0,
                "last_line": None,
                "last_lines": [],
                "recent_logs": [],
            },
            "progress_stall_timeout_s": 0,
            "max_step_limit": 1000,
            "max_step_limit_resolution": {
                "configured": 1000,
                "source": "profile",
                "performance_mips": 100.0,
            },
            "_recovery_zero_vector_guard": False,
            "expect_control_outcome": "success",
            "no_boot_zero_write_slices": 10,
            "no_boot_min_emulated_s": 0.1,
        }
        exec(_runtime_function("run_until_done"), namespace)
        status = namespace["run_until_done"](
            Cpu(), time_slice="0.02", max_iters=max_iters
        )
        return status, state

    def test_reset_gated_terminal_stops_on_full_success_after_reset(self) -> None:
        short, short_state = self._reset_terminal_runtime(
            reset=True, checks_ok=True, max_iters=5
        )
        long, long_state = self._reset_terminal_runtime(
            reset=True, checks_ok=True, max_iters=50
        )
        self.assertEqual(short["reason"], "success_terminal_after_reset")
        self.assertEqual(long["reason"], "success_terminal_after_reset")
        self.assertEqual(short["iters"], 2)
        self.assertEqual(long["iters"], 2)
        self.assertEqual(short_state["run_calls"], 2)
        self.assertEqual(long_state["run_calls"], 2)
        self.assertTrue(short["reset_observation"]["observed"])
        self.assertEqual(
            short["reset_observation"]["sources"],
            ["boot_entry_reentered"],
        )

    def test_reset_gated_terminal_rejects_missing_reset_or_liveness(self) -> None:
        no_reset, _state = self._reset_terminal_runtime(
            reset=False, checks_ok=True, max_iters=3
        )
        no_liveness, _state = self._reset_terminal_runtime(
            reset=True, checks_ok=False, max_iters=3
        )
        self.assertEqual(no_reset["reason"], "budget")
        self.assertFalse(no_reset["reset_observation"]["observed"])
        self.assertEqual(no_liveness["reason"], "budget")
        self.assertTrue(no_liveness["reset_observation"]["observed"])

    def test_reset_gated_calibration_success_waits_for_address_boundary(self) -> None:
        state = {
            "run_calls": 0,
            "writes": 0,
            "instructions": 0,
            "hooks": {},
            "success_polls": 0,
        }
        calibration_state = {
            "address_hit": False,
            "triggered": False,
            "reason": None,
            "writes": None,
            "erases": None,
        }

        class Monitor:
            def Parse(self, _command):
                state["run_calls"] += 1
                state["writes"] += 64
                state["instructions"] += 25
                boot_hook = state["hooks"].get(0x100)
                if boot_hook is not None:
                    boot_hook(Cpu(), 0x100)
                if state["run_calls"] == 2:
                    calibration_state.update(
                        address_hit=True,
                        triggered=True,
                        reason="address",
                        writes=state["writes"],
                        erases=0,
                    )

        class Bus:
            @staticmethod
            def ReadDoubleWord(address):
                if address == 4:
                    return 0x101
                return 0

            @staticmethod
            def ReadWord(_address):
                return 0

        class Cpu:
            IsHalted = False

            @property
            def ExecutedInstructions(self):
                return state["instructions"]

            @staticmethod
            def GetRegisterUnsafe(_index):
                return 0x2100

            @staticmethod
            def AddHook(address, callback):
                state["hooks"][address] = callback

            @staticmethod
            def RemoveHook(address, callback):
                if state["hooks"].get(address) is callback:
                    del state["hooks"][address]

        def success_observation(_cpu):
            state["success_polls"] += 1
            calibration_state.update(
                triggered=True,
                reason="success_criteria",
                writes=state["writes"],
                erases=0,
            )
            return {"boot_outcome": "success", "signals": {}}

        namespace = {
            "_time": SimpleNamespace(time=lambda: 0.0),
            "phase1_time_slice": "0.02",
            "success_pc_slot": None,
            "success_terminal_after_reset": True,
            "bootloader_entry": 0,
            "slot_ranges": {},
            "monitor": Monitor(),
            "calibration_mode": True,
            "_calibration_stop_state": calibration_state,
            "calibration_stop_address": 0x20000480,
            "check_console_fatal": lambda: None,
            "fault_requires_immediate_stop": lambda: False,
            "was_otp_fault_injected": lambda: False,
            "as_int": int,
            "capture_sticky_pc": lambda _pc: None,
            "bus": Bus(),
            "sticky_vtor": {"captured": False, "value": 0, "slot": None},
            "sticky_pc": {"captured": False, "value": 0, "slot": None},
            "_calibration_success_stop_observation": success_observation,
            "_reset_gated_success_stop_observation": lambda *_args: None,
            "get_total_writes": lambda: state["writes"],
            "get_total_erases": lambda: 0,
            "fmt_u32": lambda value: "0x{:08X}".format(int(value)),
            "log": lambda _message: None,
            "capture_console_state": lambda include_recent=False: {
                "attached_names": [],
                "attached_count": 0,
                "last_line": None,
                "last_lines": [],
                "recent_logs": [],
            },
            "progress_stall_timeout_s": 0,
            "max_step_limit": 1000,
            "max_step_limit_resolution": {
                "configured": 1000,
                "source": "profile",
                "performance_mips": 100.0,
            },
            "_recovery_zero_vector_guard": False,
            "expect_control_outcome": "success",
            "no_boot_zero_write_slices": 10,
            "no_boot_min_emulated_s": 0.1,
        }
        exec(_runtime_function("run_until_done"), namespace)

        status = namespace["run_until_done"](
            Cpu(), time_slice="0.02", max_iters=5
        )

        self.assertEqual(status["reason"], "calibration_stop_address(0x20000480)")
        self.assertEqual(status["writes"], 128)
        self.assertEqual(state["run_calls"], 2)
        self.assertEqual(state["success_polls"], 0)
        self.assertTrue(status["reset_observation"]["observed"])

    def test_reset_gated_terminal_preserves_live_wrong_image_outcome(self) -> None:
        namespace = {
            "success_terminal_after_reset": True,
            "bus": SimpleNamespace(ReadDoubleWord=lambda _address: 0),
            "as_int": int,
            "evaluate_boot_outcome": lambda *_args, **_kwargs: (
                "wrong_image",
                "exec",
                {"liveness_established": True, "content_mismatch": True},
            ),
        }
        exec(
            _runtime_function("_reset_gated_success_stop_observation"),
            namespace,
        )

        observation = namespace["_reset_gated_success_stop_observation"](
            SimpleNamespace(GetRegisterUnsafe=lambda _index: 0),
            {"observed": True},
        )

        self.assertEqual(observation["boot_outcome"], "wrong_image")

    def test_implicit_step_limit_scales_with_runtime_and_cpu_rate(self) -> None:
        namespace = {}
        exec(_runtime_function("resolve_runtime_step_limit"), namespace)
        resolve = namespace["resolve_runtime_step_limit"]
        cpu = SimpleNamespace(PerformanceInMips=100)

        automatic = resolve(0, "5.0", cpu)
        default_duration = resolve(0, "0.5", cpu)
        explicit = resolve(123456, "5.0", cpu)

        self.assertEqual(automatic["value"], 1_000_000_000)
        self.assertEqual(default_duration["value"], 800_000_000)
        self.assertEqual(default_duration["budget_s"], 4.0)
        self.assertEqual(
            automatic["source"], "derived_run_duration_and_cpu_rate"
        )
        self.assertEqual(explicit["value"], 123456)
        self.assertEqual(explicit["source"], "profile")

    def test_tracking_start_discards_writes_before_update(self) -> None:
        class Data:
            TrackingStartAddress = 0x10000100
            TotalWordWrites = 7
            trace_cleared = False
            invalidated = False

            def WriteTraceClear(self):
                self.trace_cleared = True

            def InvalidateShadow(self):
                self.invalidated = True

        class Cpu:
            removed = False

            def RemoveHook(self, _address, _callback):
                self.removed = True

        data = Data()
        cpu = Cpu()
        namespace = {
            "backend": {"data": data},
            "_python_tracking_gate": {
                "address": 0x10000100,
                "cpu": cpu,
                "installed": True,
                "started": False,
            },
            "log": lambda _message: None,
        }
        exec(_runtime_function("_python_tracking_gate_hook"), namespace)
        namespace["_python_tracking_gate_hook"](cpu, 0x100000FE)
        self.assertEqual(data.TotalWordWrites, 7)
        namespace["_python_tracking_gate_hook"](cpu, 0x10000100)
        self.assertEqual(data.TotalWordWrites, 0)
        self.assertTrue(data.trace_cleared)
        self.assertTrue(data.invalidated)

    def test_success_stop_keeps_update_writes_and_excludes_post_reboot_writes(self) -> None:
        state = {"writes": 0, "run_calls": 0, "instructions": 0}

        class Monitor:
            def Parse(self, _command):
                state["run_calls"] += 1
                state["instructions"] += 10
                if state["run_calls"] == 1:
                    state["writes"] += 3  # final update operation included
                else:
                    state["writes"] += 5  # unrelated reboot persistence

        class Bus:
            @staticmethod
            def ReadDoubleWord(_address):
                return 0

        class Cpu:
            IsHalted = False

            @property
            def ExecutedInstructions(self):
                return state["instructions"]

            @staticmethod
            def GetRegisterUnsafe(_index):
                return 0

        calibration_state = {"address_hit": False, "triggered": False}

        def success_observation(_cpu):
            calibration_state["triggered"] = True
            return {"boot_outcome": "success", "signals": {}}

        namespace = {
            "_time": SimpleNamespace(time=lambda: 0.0),
            "phase1_time_slice": "0.02",
            "success_pc_slot": None,
            "slot_ranges": {},
            "monitor": Monitor(),
            "calibration_mode": True,
            "_calibration_stop_state": calibration_state,
            "calibration_stop_address": 0,
            "check_console_fatal": lambda: None,
            "fault_requires_immediate_stop": lambda: False,
            "was_otp_fault_injected": lambda: False,
            "as_int": int,
            "capture_sticky_pc": lambda _pc: None,
            "bus": Bus(),
            "sticky_vtor": {"captured": False, "value": 0, "slot": None},
            "sticky_pc": {"captured": False, "value": 0, "slot": None},
            "_calibration_success_stop_observation": success_observation,
            "get_total_writes": lambda: state["writes"],
            "get_total_erases": lambda: 0,
            "fmt_u32": lambda value: "0x{:08X}".format(int(value)),
            "log": lambda _message: None,
            "capture_console_state": lambda include_recent=False: {
                "attached_names": [],
                "attached_count": 0,
                "last_line": None,
                "last_lines": [],
                "recent_logs": [],
            },
            "progress_stall_timeout_s": 0,
            "max_step_limit": 1,
            "_recovery_zero_vector_guard": False,
            "expect_control_outcome": "success",
            "no_boot_zero_write_slices": 10,
            "no_boot_min_emulated_s": 0.1,
        }
        exec(_runtime_function("run_until_done"), namespace)
        status = namespace["run_until_done"](
            Cpu(), time_slice="0.02", max_iters=5
        )
        self.assertEqual(status["reason"], "calibration_stop_success_criteria")
        self.assertEqual(status["writes"], 3)
        self.assertEqual(status["executed_instructions"], 10)
        self.assertEqual(state["run_calls"], 1)

    def test_instruction_limit_stops_runtime_loop_across_counter_reset(self) -> None:
        state = {"run_calls": 0, "instructions": 0}

        class Monitor:
            def Parse(self, _command):
                state["run_calls"] += 1
                if state["run_calls"] == 1:
                    state["instructions"] = 300
                else:
                    state["instructions"] = 100

        class Bus:
            @staticmethod
            def ReadDoubleWord(_address):
                return 0

        class Cpu:
            IsHalted = False

            @property
            def ExecutedInstructions(self):
                return state["instructions"]

            @staticmethod
            def GetRegisterUnsafe(_index):
                return 0

        namespace = {
            "_time": SimpleNamespace(time=lambda: 0.0),
            "phase1_time_slice": "0.02",
            "success_pc_slot": None,
            "slot_ranges": {},
            "monitor": Monitor(),
            "calibration_mode": False,
            "_calibration_stop_state": {"address_hit": False},
            "calibration_stop_address": 0,
            "check_console_fatal": lambda: None,
            "fault_requires_immediate_stop": lambda: False,
            "was_otp_fault_injected": lambda: False,
            "as_int": int,
            "capture_sticky_pc": lambda _pc: None,
            "bus": Bus(),
            "sticky_vtor": {"captured": False, "value": 0, "slot": None},
            "sticky_pc": {"captured": False, "value": 0, "slot": None},
            "_calibration_success_stop_observation": lambda _cpu: None,
            "get_total_writes": lambda: 0,
            "get_total_erases": lambda: 0,
            "fmt_u32": lambda value: "0x{:08X}".format(int(value)),
            "log": lambda _message: None,
            "capture_console_state": lambda include_recent=False: {
                "attached_names": [],
                "attached_count": 0,
                "last_line": None,
                "last_lines": [],
                "recent_logs": [],
            },
            "progress_stall_timeout_s": 0,
            "max_step_limit": 350,
            "_recovery_zero_vector_guard": False,
            "expect_control_outcome": "success",
            "no_boot_zero_write_slices": 10,
            "no_boot_min_emulated_s": 0.1,
        }
        exec(_runtime_function("run_until_done"), namespace)

        status = namespace["run_until_done"](
            Cpu(), time_slice="0.02", max_iters=5
        )

        self.assertEqual(status["reason"], "instruction_limit(400)")
        self.assertEqual(status["iters"], 2)
        self.assertEqual(status["executed_instructions"], 400)
        self.assertEqual(status["instruction_limit"], 350)

    def test_indirect_branch_observes_application_handoff(self) -> None:
        state = {"run_calls": 0, "instructions": 0, "hooks": {}}
        sticky_pc = {"captured": False, "value": 0, "slot": None}

        def capture_sticky_pc(pc_value):
            pc = int(pc_value) & ~1
            if 0x2000 <= pc < 0x3000:
                sticky_pc.update(captured=True, value=pc, slot="exec")

        class Monitor:
            def Parse(self, _command):
                state["run_calls"] += 1
                state["instructions"] += 30

        class Bus:
            @staticmethod
            def ReadDoubleWord(address):
                if address == 0x2004:
                    return 0x2005
                return 0

            @staticmethod
            def ReadWord(address):
                if address == 0x1004:
                    return 0x4798  # blx r3
                return 0

        class Cpu:
            IsHalted = False

            @property
            def ExecutedInstructions(self):
                return state["instructions"]

            @staticmethod
            def GetRegisterUnsafe(index):
                if index == 3:
                    return 0x2005
                return 0x1004

            @staticmethod
            def AddHook(address, callback):
                state["hooks"][address] = callback

            @staticmethod
            def RemoveHook(address, callback):
                if state["hooks"].get(address) is callback:
                    del state["hooks"][address]

        namespace = {
            "_time": SimpleNamespace(time=lambda: 0.0),
            "phase1_time_slice": "0.02",
            "success_pc_slot": "exec",
            "success_vector_offset": 0,
            "slot_ranges": {"exec": (0x2000, 0x3000)},
            "monitor": Monitor(),
            "calibration_mode": False,
            "_calibration_stop_state": {"address_hit": False},
            "calibration_stop_address": 0,
            "check_console_fatal": lambda: None,
            "fault_requires_immediate_stop": lambda: False,
            "was_otp_fault_injected": lambda: False,
            "as_int": int,
            "capture_sticky_pc": capture_sticky_pc,
            "bus": Bus(),
            "sticky_vtor": {"captured": False, "value": 0, "slot": None},
            "sticky_pc": sticky_pc,
            "_calibration_success_stop_observation": lambda _cpu: None,
            "get_total_writes": lambda: 1,
            "get_total_erases": lambda: 0,
            "fmt_u32": lambda value: "0x{:08X}".format(int(value)),
            "log": lambda _message: None,
            "capture_console_state": lambda include_recent=False: {
                "attached_names": [],
                "attached_count": 0,
                "last_line": None,
                "last_lines": [],
                "recent_logs": [],
            },
            "progress_stall_timeout_s": 0,
            "max_step_limit": 1000,
            "_recovery_zero_vector_guard": False,
            "expect_control_outcome": "success",
            "no_boot_zero_write_slices": 10,
            "no_boot_min_emulated_s": 0.1,
        }
        exec(_runtime_function("run_until_done"), namespace)

        status = namespace["run_until_done"](
            Cpu(), time_slice="0.02", max_iters=5
        )

        self.assertEqual(status["reason"], "pc_captured")
        self.assertEqual(status["iters"], 1)
        self.assertEqual(status["executed_instructions"], 30)
        self.assertEqual(sticky_pc["slot"], "exec")
        self.assertEqual(
            status["pc_handoff_observation"],
            {
                "configured_slot": "exec",
                "vector_table_offset": 0,
                "candidates": [
                    {
                        "source_slot": "exec",
                        "vector_address": "0x00002000",
                        "target_slot": "exec",
                        "installed": True,
                        "initial_sp": "0x00000000",
                        "reset_vector": "0x00002005",
                        "reset_handler": "0x00002004",
                        "target_match": True,
                    }
                ],
                "installed_hooks": ["0x00002004"],
                "hits": [],
                "indirect_branches": [
                    {
                        "pc": "0x00001004",
                        "instruction": "0x4798",
                        "kind": "blx_register",
                        "target_register": "r3",
                        "target": "0x00002005",
                        "matched_reset_vector": True,
                        "canonical_target": "0x00002004",
                        "source_slots": ["exec"],
                    }
                ],
            },
        )
        self.assertEqual(state["hooks"], {})

    def test_machine_reset_disables_counter_preservation_during_runner_reset_and_restores_it(
        self,
    ) -> None:
        class Data:
            PreserveCountersAcrossReset = True
            TotalWordWrites = 1024
            TrackingStartAddress = 0
            configured_tracking_start = 0x200003C0
            tracking_started = True
            shadow_preserved = True

            def Reset(self):
                if self.PreserveCountersAcrossReset:
                    return
                self.TotalWordWrites = 0
                self.TrackingStartAddress = self.configured_tracking_start
                self.tracking_started = False
                self.shadow_preserved = False

        class Controller:
            PreserveCountersAcrossReset = True
            CommandExecutions = 9

            def Reset(self):
                if not self.PreserveCountersAcrossReset:
                    self.CommandExecutions = 0

        data = Data()
        ctrl = Controller()
        reset_observations = []

        class Monitor:
            def Parse(self, command):
                if command == "machine Reset":
                    reset_observations.append(
                        (
                            data.PreserveCountersAcrossReset,
                            ctrl.PreserveCountersAcrossReset,
                        )
                    )
                    data.Reset()
                    ctrl.Reset()

        tracking_gate_calls = []
        python_gate_calls = []
        namespace = {
            "backend": {
                "kind": "mram",
                "data": data,
                "controller": ctrl,
                "backend_sysbus_name": "sysbus.mram_tracker",
            },
            "monitor": Monitor(),
            "refresh_runtime_handles": lambda: None,
            "_configure_tracking_start_address": lambda address=None: (
                tracking_gate_calls.append(address),
                setattr(
                    data,
                    "TrackingStartAddress",
                    0x200003C0 if address is None else address,
                ),
            ),
            "_configure_python_tracking_gate": lambda force=False, address=None: python_gate_calls.append(
                (force, address)
            ),
            "_prepare_calibration_stop": lambda: None,
            "reset_sticky_handoff_state": lambda: None,
        }
        exec(_runtime_function("_set_preserve_counters_across_reset"), namespace)
        exec(_runtime_function("_machine_reset"), namespace)

        namespace["_machine_reset"]()

        self.assertEqual(reset_observations, [(False, False)])
        self.assertEqual(data.TotalWordWrites, 0)
        self.assertEqual(ctrl.CommandExecutions, 0)
        self.assertFalse(data.shadow_preserved)
        self.assertEqual(data.TrackingStartAddress, 0x200003C0)
        self.assertEqual(tracking_gate_calls, [None])
        self.assertEqual(python_gate_calls, [(True, None)])
        self.assertTrue(data.PreserveCountersAcrossReset)
        self.assertTrue(ctrl.PreserveCountersAcrossReset)

        namespace["_machine_reset"](apply_tracking_gate=False)
        self.assertEqual(data.TrackingStartAddress, 0)
        self.assertEqual(tracking_gate_calls, [None, 0])
        self.assertEqual(python_gate_calls, [(True, None), (True, 0)])

    def test_reset_nvmc_for_sweep_and_recovery_clear_counters_and_enable_in_run_preservation(
        self,
    ) -> None:
        class Data:
            PreserveCountersAcrossReset = False
            TotalWordWrites = 1025
            LastFaultInjected = True
            FaultEverFired = True
            WriteFaultMode = 2
            DriverErrorFired = True
            FaultAtWordWrite = 7
            write_trace_clears = 0
            program_trace_clears = 0
            shadow_invalidations = 0

            def WriteTraceClear(self):
                self.write_trace_clears += 1

            def ProgramTraceClear(self):
                self.program_trace_clears += 1

            def InvalidateShadow(self):
                self.shadow_invalidations += 1

        data = Data()
        tracking_gate_calls = []
        python_gate_calls = []
        namespace = {
            "backend": {
                "kind": "mram",
                "data": data,
                "controller": None,
                "backend_sysbus_name": "sysbus.mram_tracker",
            },
            "_DISARM_SENTINEL": 0x7FFFFFFF,
            "_configure_tracking_start_address": lambda address=None: tracking_gate_calls.append(
                address
            ),
            "_configure_python_tracking_gate": lambda force=False, address=None: python_gate_calls.append(
                (force, address)
            ),
            "disarm_controller_fault": lambda: None,
            "disarm_i2c_fault": lambda: None,
        }
        exec(_runtime_function("_set_preserve_counters_across_reset"), namespace)
        exec(_runtime_function("disarm_fault"), namespace)
        exec(_runtime_function("reset_nvmc_for_sweep"), namespace)
        exec(_runtime_function("reset_nvmc_for_recovery"), namespace)

        namespace["reset_nvmc_for_sweep"]()
        self.assertEqual(data.TotalWordWrites, 0)
        self.assertEqual(data.write_trace_clears, 1)
        self.assertEqual(data.program_trace_clears, 1)
        self.assertEqual(data.shadow_invalidations, 1)
        self.assertTrue(data.PreserveCountersAcrossReset)
        self.assertFalse(data.FaultEverFired)
        self.assertEqual(tracking_gate_calls, [None])
        self.assertEqual(python_gate_calls, [(True, None)])

        data.TotalWordWrites = 512
        data.PreserveCountersAcrossReset = False
        data.FaultEverFired = True
        namespace["reset_nvmc_for_recovery"]()
        self.assertEqual(data.TotalWordWrites, 0)
        self.assertEqual(data.write_trace_clears, 2)
        self.assertEqual(data.program_trace_clears, 2)
        self.assertEqual(data.shadow_invalidations, 2)
        self.assertTrue(data.PreserveCountersAcrossReset)
        self.assertFalse(data.FaultEverFired)
        self.assertEqual(data.FaultAtWordWrite, 0x7FFFFFFF)
        self.assertEqual(tracking_gate_calls, [None, 0])
        self.assertEqual(python_gate_calls, [(True, None), (True, 0)])

        data.TotalWordWrites = 17
        namespace["reset_nvmc_for_recovery"](tracking_start=None)
        self.assertEqual(data.TotalWordWrites, 0)
        self.assertEqual(data.FaultAtWordWrite, 0x7FFFFFFF)
        self.assertEqual(tracking_gate_calls, [None, 0, None])
        self.assertEqual(python_gate_calls, [(True, None), (True, 0), (True, None)])

    def test_in_run_firmware_reset_preserves_monotonic_writes_and_reaches_post_reset_fault_index(
        self,
    ) -> None:
        class Tracker:
            def __init__(self):
                self.PreserveCountersAcrossReset = True
                self.TotalWordWrites = 0
                self.FaultAtWordWrite = 1025
                self.FaultEverFired = False
                self.LastFaultWriteIndex = 0
                self.LastFaultProgramAddress = 0
                self.TrackingStartAddress = 0
                self.tracking_started = True
                self.program_trace = []

            def record_write(self, address):
                if not self.tracking_started or self.FaultEverFired:
                    return
                self.TotalWordWrites += 1
                faulted = self.TotalWordWrites == self.FaultAtWordWrite
                self.program_trace.append((self.TotalWordWrites, address, faulted))
                if faulted:
                    self.FaultEverFired = True
                    self.LastFaultWriteIndex = self.TotalWordWrites
                    self.LastFaultProgramAddress = address

            def Reset(self):
                preserve = self.PreserveCountersAcrossReset and not self.FaultEverFired
                if not preserve:
                    self.TotalWordWrites = 0
                    self.program_trace.clear()
                    self.tracking_started = False
                self.FaultEverFired = False

        tracker = Tracker()
        state = {"run_calls": 0, "instructions": 0, "hooks": {}}

        class Monitor:
            def Parse(self, _command):
                state["run_calls"] += 1
                state["instructions"] += 50
                hook = state["hooks"].get(0x100)
                if state["run_calls"] == 1:
                    if hook is not None:
                        hook(Cpu(), 0x100)
                    for index in range(1024):
                        tracker.record_write(0x10100000 + index * 4)
                    tracker.Reset()
                elif state["run_calls"] == 2:
                    if hook is not None:
                        hook(Cpu(), 0x100)
                    tracker.record_write(0x10102000)

        class Bus:
            @staticmethod
            def ReadDoubleWord(address):
                if address == 4:
                    return 0x101
                return 0

            @staticmethod
            def ReadWord(_address):
                return 0

        class Cpu:
            IsHalted = False

            @property
            def ExecutedInstructions(self):
                return state["instructions"]

            @staticmethod
            def GetRegisterUnsafe(_index):
                return 0x10100100

            @staticmethod
            def AddHook(address, callback):
                state["hooks"][address] = callback

            @staticmethod
            def RemoveHook(address, callback):
                if state["hooks"].get(address) is callback:
                    del state["hooks"][address]

        namespace = {
            "_time": SimpleNamespace(time=lambda: 0.0),
            "phase1_time_slice": "0.02",
            "success_pc_slot": "exec",
            "success_vector_offset": 0,
            "success_terminal_after_reset": True,
            "bootloader_entry": 0,
            "slot_ranges": {"exec": (0x10100000, 0x10101000)},
            "monitor": Monitor(),
            "calibration_mode": False,
            "_calibration_stop_state": {"address_hit": False},
            "calibration_stop_address": 0,
            "check_console_fatal": lambda: None,
            "fault_requires_immediate_stop": lambda: tracker.FaultEverFired,
            "was_otp_fault_injected": lambda: False,
            "as_int": int,
            "capture_sticky_pc": lambda _pc: None,
            "bus": Bus(),
            "sticky_vtor": {"captured": False, "value": 0, "slot": None},
            "sticky_pc": {"captured": False, "value": 0, "slot": None},
            "_calibration_success_stop_observation": lambda _cpu: None,
            "_reset_gated_success_stop_observation": lambda *_args: None,
            "get_total_writes": lambda: tracker.TotalWordWrites,
            "get_total_erases": lambda: 0,
            "fmt_u32": lambda value: "0x{:08X}".format(int(value)),
            "log": lambda _message: None,
            "capture_console_state": lambda include_recent=False: {
                "attached_names": [],
                "attached_count": 0,
                "last_line": None,
                "last_lines": [],
                "recent_logs": [],
            },
            "progress_stall_timeout_s": 0,
            "max_step_limit": 1000,
            "max_step_limit_resolution": {
                "configured": 1000,
                "source": "profile",
                "performance_mips": 100.0,
            },
            "_recovery_zero_vector_guard": False,
            "expect_control_outcome": "success",
            "no_boot_zero_write_slices": 10,
            "no_boot_min_emulated_s": 0.1,
        }
        exec(_runtime_function("run_until_done"), namespace)

        status = namespace["run_until_done"](
            Cpu(), time_slice="0.02", max_iters=5
        )

        self.assertEqual(status["reason"], "fault_fired")
        self.assertEqual(status["writes"], 1025)
        self.assertTrue(status["reset_observation"]["observed"])
        self.assertEqual(tracker.LastFaultWriteIndex, 1025)
        self.assertEqual(tracker.LastFaultProgramAddress, 0x10102000)
        self.assertEqual(len(tracker.program_trace), 1025)
        self.assertEqual(tracker.program_trace[-1], (1025, 0x10102000, True))


if __name__ == "__main__":
    unittest.main()

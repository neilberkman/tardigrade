"""Tests for calibration_cache module."""

from __future__ import annotations

import base64
import json
import os
import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

# Ensure scripts/ is on sys.path for imports.
SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from calibration_cache import (
    _file_sha256,
    _read_binary_b64,
    _write_binary_b64,
    compute_cache_key,
    load_calibration,
    save_calibration,
)
from renode_runner import CalibrationResult


class TestFilesha256(unittest.TestCase):
    def test_deterministic(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
            f.write(b"hello world")
            path = f.name
        try:
            h1 = _file_sha256(path)
            h2 = _file_sha256(path)
            self.assertEqual(h1, h2)
            self.assertEqual(len(h1), 64)  # hex SHA-256
        finally:
            os.unlink(path)

    def test_different_content_different_hash(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
            f.write(b"aaa")
            path_a = f.name
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
            f.write(b"bbb")
            path_b = f.name
        try:
            self.assertNotEqual(_file_sha256(path_a), _file_sha256(path_b))
        finally:
            os.unlink(path_a)
            os.unlink(path_b)


class TestBinaryB64RoundTrip(unittest.TestCase):
    def test_round_trip(self):
        data = b"\x00\x01\x02\xff" * 100
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
            f.write(data)
            src = f.name
        try:
            b64 = _read_binary_b64(src)
            self.assertIsNotNone(b64)

            with tempfile.TemporaryDirectory() as td:
                dest = os.path.join(td, "out.bin")
                result_path = _write_binary_b64(b64, dest)
                self.assertEqual(result_path, dest)
                with open(dest, "rb") as f:
                    self.assertEqual(f.read(), data)
        finally:
            os.unlink(src)

    def test_none_input(self):
        self.assertIsNone(_read_binary_b64(None))
        self.assertIsNone(_read_binary_b64(""))
        self.assertIsNone(_write_binary_b64(None, "/tmp/x"))
        self.assertIsNone(_write_binary_b64("", "/tmp/x"))


class TestComputeCacheKey(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        self.elf_path = os.path.join(self.td, "boot.elf")
        self.img_path = os.path.join(self.td, "update.bin")
        self.platform_path = os.path.join(self.td, "platform.repl")
        self.setup_path = os.path.join(self.td, "setup.resc")
        self.hook_path = os.path.join(self.td, "boot-hook.resc")
        with open(self.elf_path, "wb") as f:
            f.write(b"ELF_CONTENT")
        with open(self.img_path, "wb") as f:
            f.write(b"IMAGE_CONTENT")
        with open(self.platform_path, "wb") as f:
            f.write(b"PLATFORM_CONTENT")
        with open(self.setup_path, "wb") as f:
            f.write(b"SETUP_CONTENT")
        with open(self.hook_path, "wb") as f:
            f.write(b"HOOK_CONTENT")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.td)

    def _default_kwargs(self):
        return dict(
            bootloader_elf=self.elf_path,
            images={"update": self.img_path},
            fault_types=["power_loss"],
            flash_backend="nvm",
            memory_slots={"exec": {"base": 0x10000, "size": 0x20000}},
            pre_boot_state=[],
            hash_bypass_symbols=[],
            write_granularity=4,
            platform_files={"main": self.platform_path},
            setup_files={"main": self.setup_path},
            hook_files={"boot_cycle": self.hook_path},
            entry_point=0x10000,
            image_load_addresses={"update": 0x30000},
            tool_versions={"renode": "1.16.1"},
            runtime_config={"run_duration": "0.5", "reset_mode": "warm"},
        )

    def test_deterministic(self):
        k1 = compute_cache_key(**self._default_kwargs())
        k2 = compute_cache_key(**self._default_kwargs())
        self.assertEqual(k1, k2)

    def test_different_elf_different_key(self):
        k1 = compute_cache_key(**self._default_kwargs())
        # Change the ELF content.
        with open(self.elf_path, "wb") as f:
            f.write(b"DIFFERENT_ELF")
        k2 = compute_cache_key(**self._default_kwargs())
        self.assertNotEqual(k1, k2)

    def test_different_fault_types_different_key(self):
        k1 = compute_cache_key(**self._default_kwargs())
        kw = self._default_kwargs()
        kw["fault_types"] = ["bit_corruption"]
        k2 = compute_cache_key(**kw)
        self.assertNotEqual(k1, k2)

    def test_different_image_different_key(self):
        k1 = compute_cache_key(**self._default_kwargs())
        with open(self.img_path, "wb") as f:
            f.write(b"DIFFERENT_IMAGE")
        k2 = compute_cache_key(**self._default_kwargs())
        self.assertNotEqual(k1, k2)

    def test_different_flash_backend_different_key(self):
        k1 = compute_cache_key(**self._default_kwargs())
        kw = self._default_kwargs()
        kw["flash_backend"] = "mram"
        k2 = compute_cache_key(**kw)
        self.assertNotEqual(k1, k2)

    def test_slot_objects_with_attributes(self):
        """SlotConfig-like objects with .base/.size attributes work."""

        class FakeSlot:
            def __init__(self, base, size):
                self.base = base
                self.size = size

        kw = self._default_kwargs()
        kw["memory_slots"] = {"exec": FakeSlot(0x10000, 0x20000)}
        k1 = compute_cache_key(**kw)
        # Should be the same as the dict version with same values.
        k2 = compute_cache_key(**self._default_kwargs())
        self.assertEqual(k1, k2)

    def test_different_write_granularity_different_key(self):
        k1 = compute_cache_key(**self._default_kwargs())
        kw = self._default_kwargs()
        kw["write_granularity"] = 8
        k2 = compute_cache_key(**kw)
        self.assertNotEqual(k1, k2)

    def test_pre_boot_state_affects_key(self):
        k1 = compute_cache_key(**self._default_kwargs())
        kw = self._default_kwargs()
        kw["pre_boot_state"] = [{"address": 0x1000, "u32": 0xDEAD}]
        k2 = compute_cache_key(**kw)
        self.assertNotEqual(k1, k2)

    def test_platform_setup_and_hook_contents_affect_key(self):
        for key, path in (
            ("platform_files", self.platform_path),
            ("setup_files", self.setup_path),
            ("hook_files", self.hook_path),
        ):
            with self.subTest(key=key):
                with open(path, "rb") as stream:
                    original = stream.read()
                k1 = compute_cache_key(**self._default_kwargs())
                with open(path, "wb") as stream:
                    stream.write(original + b"_CHANGED")
                try:
                    k2 = compute_cache_key(**self._default_kwargs())
                    self.assertNotEqual(k1, k2)
                finally:
                    with open(path, "wb") as stream:
                        stream.write(original)

    def test_entry_image_address_tool_and_runtime_inputs_affect_key(self):
        changes = {
            "entry_point": 0x20000,
            "image_load_addresses": {"update": 0x40000},
            "tool_versions": {"renode": "1.17.0"},
            "runtime_config": {"run_duration": "1.0", "reset_mode": "cold"},
        }
        baseline = compute_cache_key(**self._default_kwargs())
        for key, value in changes.items():
            with self.subTest(key=key):
                kwargs = self._default_kwargs()
                kwargs[key] = value
                self.assertNotEqual(baseline, compute_cache_key(**kwargs))

    def test_checkout_location_does_not_affect_file_content_key(self):
        copied_platform = os.path.join(self.td, "same-platform-elsewhere.repl")
        with open(self.platform_path, "rb") as source, open(copied_platform, "wb") as dest:
            dest.write(source.read())
        baseline = compute_cache_key(**self._default_kwargs())
        kwargs = self._default_kwargs()
        kwargs["platform_files"] = {"main": copied_platform}
        self.assertEqual(baseline, compute_cache_key(**kwargs))


class TestSaveLoadCalibration(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp()
        self.cache_path = os.path.join(self.td, "cal_cache.json")
        self.work_dir = Path(self.td) / "work"
        self.work_dir.mkdir()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.td)

    def _make_cal(self, total_writes=100, trace_data=None, trace_bin_data=None):
        trace_file = None
        trace_file_bin = None
        if trace_data is not None:
            trace_file = os.path.join(self.td, "trace.csv")
            with open(trace_file, "wb") as f:
                f.write(trace_data)
            trace_file_bin = os.path.join(self.td, "trace.bin")
            with open(trace_file_bin, "wb") as f:
                f.write(trace_bin_data if trace_bin_data is not None else b"")
        return CalibrationResult(
            total_writes=total_writes,
            total_erases=5,
            trace_file=trace_file,
            erase_trace_file=None,
            trace_file_bin=trace_file_bin,
            erase_trace_file_bin=None,
            calibration_exec_hash="ab" * 32,
            stop_reason="done",
            emulated_s=1.5,
            elapsed_s=55.0,
            pc="0x10000100",
            executed_instructions=123456,
            wall_time_breakdown={
                "run_for_s": 1.25,
                "run_for_calls": 8,
                "boot_setup_detail": {
                    "mode": "machine_snapshot_load",
                    "total_s": 0.2,
                },
            },
            setup_writes=10,
            total_i2c_transactions=2,
            total_otp_blows=0,
            barrier_audit={
                "total_phases": 2,
                "phases": [
                    {
                        "domain": "staging",
                        "start_write": 1,
                        "end_write": 4,
                        "write_count": 4,
                        "barrier_at_end": False,
                    },
                    {
                        "domain": "exec",
                        "start_write": 5,
                        "end_write": 8,
                        "write_count": 4,
                        "barrier_at_end": True,
                    },
                ],
                "total_barrier_events": 1,
                "missing_barriers": 1,
                "verdict": "missing_barriers",
            },
        )

    def test_save_and_load_match(self):
        cal = self._make_cal(total_writes=42)
        cache_key = "test_key_123"

        save_calibration(self.cache_path, cal, cache_key)
        self.assertTrue(os.path.exists(self.cache_path))

        loaded = load_calibration(
            self.cache_path, cache_key, self.work_dir, allow_unsigned=True
        )
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.total_writes, 42)
        self.assertEqual(loaded.total_erases, 5)
        self.assertEqual(loaded.calibration_exec_hash, "ab" * 32)
        self.assertEqual(loaded.stop_reason, "done")
        self.assertEqual(loaded.setup_writes, 10)
        self.assertEqual(loaded.total_i2c_transactions, 2)
        self.assertEqual(loaded.total_otp_blows, 0)
        self.assertEqual(loaded.barrier_audit, cal.barrier_audit)
        self.assertEqual(loaded.executed_instructions, 123456)
        self.assertEqual(loaded.wall_time_breakdown, cal.wall_time_breakdown)

    def test_cache_preserves_nonprogram_stores_without_inflating_totals(self):
        from test_runtime_fault_sweep_calibration import RuntimeFaultSweepCalibrationTests
        from profile_loader import load_profile
        from renode_runner import build_calibration_result
        raw, state = RuntimeFaultSweepCalibrationTests()._run_dispatch_calibration_update_sequence(
            on_run_phase=lambda *_: (1, 0), backend_kind='fast', max_writes_cap=4,
            trace_records=['store:0:0:4:268435475:4:0', '1:4:268435477:4:0x20000012'])
        trace_path = Path(self.td) / 'store_trace.csv'
        trace_path.write_text(state['write_trace_csv'])
        raw['trace_file'] = str(trace_path)
        profile = load_profile(SCRIPTS_DIR.parent / 'examples/recovery_vector_fault/profile.yaml')
        cal = build_calibration_result(profile, raw)
        save_calibration(self.cache_path, cal, 'persistent-store')
        loaded = load_calibration(self.cache_path, 'persistent-store', self.work_dir, allow_unsigned=True)
        self.assertEqual(loaded.total_writes, 1)
        self.assertEqual(Path(loaded.trace_file).read_text(), state['write_trace_csv'])
        self.assertIsNone(loaded.trace_file_bin)
        from record_recovery_trial import _load_operations_from_calibration_cache
        operations = _load_operations_from_calibration_cache(Path(self.cache_path), 'write')
        self.assertEqual(len(operations), 1)
        self.assertEqual(operations[0]['operation_index'], 0)
        self.assertEqual(operations[0]['offset'], 4)

    def test_cache_without_cap_evidence_requires_regeneration(self):
        save_calibration(self.cache_path, self._make_cal(), "old-schema")
        payload = json.loads(Path(self.cache_path).read_text())
        payload["version"] = 9
        payload.pop("calibration_capped", None)
        Path(self.cache_path).write_text(json.dumps(payload))
        with self.assertRaisesRegex(ValueError, r"unsupported calibration cache version 9.*regenerate"):
            load_calibration(self.cache_path, "old-schema", self.work_dir, allow_unsigned=True)

    def test_cache_preserves_completed_and_capped_calibrations(self):
        from profile_loader import load_profile
        from renode_runner import build_calibration_result
        from trigger_discovery import _calibration_from_raw_data
        from test_runtime_fault_sweep_calibration import RuntimeFaultSweepCalibrationTests

        profile = load_profile(SCRIPTS_DIR.parent / "examples/recovery_vector_fault/profile.yaml")
        for writes in (4, 8):
            with self.subTest(writes=writes):
                raw, _ = RuntimeFaultSweepCalibrationTests()._run_dispatch_calibration_update_sequence(
                    on_run_phase=lambda *_: (writes, 0), backend_kind="fast",
                    trace_write_indices=(), max_writes_cap=16,
                )
                profile.fault_sweep.max_writes = 4
                calibration = _calibration_from_raw_data(profile, raw)
                save_calibration(self.cache_path, calibration, "cap-distinction")
                loaded = load_calibration(
                    self.cache_path, "cap-distinction", self.work_dir, allow_unsigned=True
                )
                self.assertEqual(loaded.total_writes, 4)
                self.assertIs(loaded.calibration_capped, writes > 4)
                profile.fault_sweep.max_writes = "auto"
                from renode_runner import validate_calibration_bound
                if writes == 4:
                    validate_calibration_bound(profile, loaded.calibration_capped)
                    self.assertEqual(build_calibration_result(profile, raw).total_writes, 4)
                else:
                    with self.assertRaisesRegex(RuntimeError, r"max_writes_cap=4"):
                        validate_calibration_bound(profile, loaded.calibration_capped)

    def test_writeback_capacity_survives_cache_round_trip(self):
        cal = self._make_cal(total_writes=42)
        cal.writeback_capacity = 2
        save_calibration(self.cache_path, cal, "writeback-capacity")
        loaded = load_calibration(
            self.cache_path, "writeback-capacity", self.work_dir, allow_unsigned=True
        )
        self.assertEqual(getattr(loaded, "writeback_capacity", None), 2)

    def test_cache_written_before_runtime_telemetry_fields_still_loads(self):
        cal = self._make_cal(total_writes=42)
        save_calibration(self.cache_path, cal, "legacy-telemetry-key")
        payload = json.loads(Path(self.cache_path).read_text(encoding="utf-8"))
        payload.pop("executed_instructions", None)
        payload.pop("wall_time_breakdown", None)
        Path(self.cache_path).write_text(json.dumps(payload), encoding="utf-8")

        loaded = load_calibration(
            self.cache_path,
            "legacy-telemetry-key",
            self.work_dir,
            allow_unsigned=True,
        )

        self.assertIsNotNone(loaded)
        self.assertIsNone(loaded.executed_instructions)
        self.assertIsNone(loaded.wall_time_breakdown)

    def test_runfor_infrastructure_error_is_never_saved_or_restored(self):
        cal = self._make_cal(total_writes=42)
        cal.stop_reason = "runfor_infrastructure_error"
        with self.assertRaisesRegex(ValueError, "incomplete calibration"):
            save_calibration(self.cache_path, cal, "runfor-key")
        self.assertFalse(Path(self.cache_path).exists())

        cal.stop_reason = "vtor_captured"
        save_calibration(self.cache_path, cal, "runfor-key")
        payload = json.loads(Path(self.cache_path).read_text(encoding="utf-8"))
        payload["stop_reason"] = "runfor_infrastructure_error"
        Path(self.cache_path).write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "incomplete calibration"):
            load_calibration(
                self.cache_path,
                "runfor-key",
                self.work_dir,
                allow_unsigned=True,
            )

    def test_cache_miss_wrong_key(self):
        cal = self._make_cal()
        save_calibration(self.cache_path, cal, "key_a")

        loaded = load_calibration(
            self.cache_path, "key_b", self.work_dir, allow_unsigned=True
        )
        self.assertIsNone(loaded)

    def test_cache_miss_no_file(self):
        loaded = load_calibration("/nonexistent/path.json", "key", self.work_dir)
        self.assertIsNone(loaded)

    def test_trace_files_round_trip(self):
        trace_data = (
            b"write_index,flash_offset,value\n"
            b"1,0x1000,0xDEADBEEF\n"
            b"2,0x1004,0xCAFEBABE\n"
        )
        trace_bin_data = struct.pack(
            "<IIIIII",
            1,
            0x1000,
            0xDEADBEEF,
            2,
            0x1004,
            0xCAFEBABE,
        )
        cal = self._make_cal(
            total_writes=2,
            trace_data=trace_data,
            trace_bin_data=trace_bin_data,
        )
        cache_key = "trace_key"

        save_calibration(self.cache_path, cal, cache_key)
        loaded = load_calibration(
            self.cache_path, cache_key, self.work_dir, allow_unsigned=True
        )

        self.assertIsNotNone(loaded)
        self.assertIsNotNone(loaded.trace_file)
        self.assertTrue(os.path.exists(loaded.trace_file))
        with open(loaded.trace_file, "rb") as f:
            self.assertEqual(f.read(), trace_data)

        self.assertIsNotNone(loaded.trace_file_bin)
        self.assertTrue(os.path.exists(loaded.trace_file_bin))
        with open(loaded.trace_file_bin, "rb") as f:
            self.assertEqual(f.read(), trace_bin_data)

    def test_exact_program_trace_round_trip_and_digest_validation(self):
        program_data = (
            b"write_index,program_address,offset,width,intended_hex,"
            b"pre_program_hex,post_program_hex,faulted\n"
            b"1,0x10001000,4096,4,11223344,ffffffff,11223344,false\n"
        )
        program_trace = os.path.join(self.td, "program_trace.csv")
        Path(program_trace).write_bytes(program_data)
        tracking_base = Path(program_trace + ".tracking_base.bin")
        tracking_base.write_bytes(b"authenticated deferred tracking base")
        cal = self._make_cal(total_writes=1)
        cal.program_trace_file = program_trace

        save_calibration(self.cache_path, cal, "program-trace-key")
        loaded = load_calibration(
            self.cache_path,
            "program-trace-key",
            self.work_dir,
            allow_unsigned=True,
        )

        self.assertIsNotNone(loaded)
        self.assertIsNotNone(loaded.program_trace_file)
        self.assertEqual(Path(loaded.program_trace_file).read_bytes(), program_data)
        self.assertEqual(
            Path(loaded.program_trace_file + ".tracking_base.bin").read_bytes(),
            tracking_base.read_bytes(),
        )

        payload = json.loads(Path(self.cache_path).read_text(encoding="utf-8"))
        changed = program_data.replace(b"11223344", b"55667788", 1)
        payload["program_trace_file_b64"] = base64.b64encode(changed).decode(
            "ascii"
        )
        Path(self.cache_path).write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            load_calibration(
                self.cache_path,
                "program-trace-key",
                self.work_dir,
                allow_unsigned=True,
            )

    def test_width_bearing_trace_files_round_trip(self):
        trace_data = (
            b"write_index,flash_offset,value,width\n"
            b"1,0x1000,0xBEEF,4\n"
            b"2,0x1004,0xCAFEBABE,4\n"
        )
        trace_bin_data = struct.pack(
            "<IIIIII",
            1,
            0x1000,
            0xBEEF,
            2,
            0x1004,
            0xCAFEBABE,
        )
        cal = self._make_cal(
            total_writes=2,
            trace_data=trace_data,
            trace_bin_data=trace_bin_data,
        )

        save_calibration(self.cache_path, cal, "width_trace_key")
        loaded = load_calibration(
            self.cache_path,
            "width_trace_key",
            self.work_dir,
            allow_unsigned=True,
        )

        self.assertIsNotNone(loaded)
        with open(loaded.trace_file, "rb") as stream:
            self.assertEqual(stream.read(), trace_data)

    def test_all_runtime_write_headers_round_trip(self):
        binary = struct.pack("<IIIIII", 1, 0x1000, 7, 2, 0x1004, 8)
        for columns, first, second in (
            ("", "", ""),
            (",width", ",4", ",4"),
            (",pc", ",0xffffffff", ","),
            (",width,pc", ",4,0xffffffff", ",4,"),
        ):
            with self.subTest(columns=columns):
                trace = (
                    f"write_index,flash_offset,value{columns}\n"
                    f"1,4096,7{first}\n2,4100,8{second}\n"
                ).encode()
                cal = self._make_cal(
                    total_writes=2, trace_data=trace, trace_bin_data=binary
                )
                save_calibration(self.cache_path, cal, "runtime-write-trace")
                loaded = load_calibration(
                    self.cache_path,
                    "runtime-write-trace",
                    self.work_dir,
                    allow_unsigned=True,
                )
                self.assertIsNotNone(loaded)
                self.assertEqual(Path(loaded.trace_file).read_bytes(), trace)
                self.assertEqual(Path(loaded.trace_file_bin).read_bytes(), binary)

    def test_all_runtime_erase_headers_round_trip(self):
        binary = struct.pack("<IIIIII", 0, 0x1000, 4096, 2, 0x2000, 4096)
        for columns, first, second in (
            ("", "", ""),
            (",pc", ",0x08000100", ","),
        ):
            with self.subTest(columns=columns):
                erase_trace = (
                    f"erase_index,flash_offset,writes_at_this_point,erase_size{columns}\n"
                    f"1,0x1000,0,4096{first}\n2,0x2000,2,4096{second}\n"
                ).encode()
                erase_csv_path = os.path.join(self.td, "erase.csv")
                erase_bin_path = os.path.join(self.td, "erase.bin")
                Path(erase_csv_path).write_bytes(erase_trace)
                Path(erase_bin_path).write_bytes(binary)
                cal = self._make_cal(total_writes=2)
                cal.total_erases = 2
                cal.erase_trace_file = erase_csv_path
                cal.erase_trace_file_bin = erase_bin_path
                save_calibration(self.cache_path, cal, "runtime-erase-trace")
                loaded = load_calibration(
                    self.cache_path,
                    "runtime-erase-trace",
                    self.work_dir,
                    allow_unsigned=True,
                )
                self.assertIsNotNone(loaded)
                self.assertEqual(
                    Path(loaded.erase_trace_file).read_bytes(), erase_trace
                )
                self.assertEqual(
                    Path(loaded.erase_trace_file_bin).read_bytes(), binary
                )

    def test_all_runtime_exact_program_headers_round_trip_and_reject_extra_columns(self):
        for columns, first, second in (
            ("", "", ""),
            (",pc", ",0x10000100", ","),
        ):
            with self.subTest(columns=columns):
                program_data = (
                    "write_index,program_address,offset,width,intended_hex,"
                    f"pre_program_hex,post_program_hex,faulted{columns}\n"
                    f"1,0x10001000,4096,4,11223344,ffffffff,11223344,false{first}\n"
                    f"2,0x10001004,4100,4,55667788,ffffffff,55667788,false{second}\n"
                ).encode()
                program_trace = os.path.join(self.td, "program_trace.csv")
                Path(program_trace).write_bytes(program_data)
                cal = self._make_cal(total_writes=2)
                cal.program_trace_file = program_trace
                save_calibration(self.cache_path, cal, "runtime-program-trace")
                loaded = load_calibration(
                    self.cache_path,
                    "runtime-program-trace",
                    self.work_dir,
                    allow_unsigned=True,
                )
                self.assertIsNotNone(loaded)
                self.assertEqual(
                    Path(loaded.program_trace_file).read_bytes(), program_data
                )

        non_runtime = (
            b"write_index,program_address,offset,width,intended_hex,"
            b"pre_program_hex,post_program_hex,faulted,call_context\n"
            b"1,0x10001000,4096,4,11223344,ffffffff,11223344,false,main\n"
        )
        program_trace = os.path.join(self.td, "program_trace.csv")
        Path(program_trace).write_bytes(non_runtime)
        cal = self._make_cal(total_writes=1)
        cal.program_trace_file = program_trace
        with self.assertRaisesRegex(ValueError, "unexpected header"):
            save_calibration(self.cache_path, cal, "non-runtime-program-trace")

    def test_pc_bearing_traces_enforce_strict_validation_rules(self):
        # 1. Binary companion requires width == 4 even when pc column is present.
        bad_width_bin_csv = (
            b"write_index,flash_offset,value,width,pc\n"
            b"1,0x1000,0xBEEF,2,0x08000100\n"
        )
        bad_width_bin = struct.pack("<III", 1, 0x1000, 0xBEEF)
        cal = self._make_cal(
            total_writes=1,
            trace_data=bad_width_bin_csv,
            trace_bin_data=bad_width_bin,
        )
        with self.assertRaisesRegex(ValueError, "binary companion"):
            save_calibration(self.cache_path, cal, "pc-width-bin-reject")

        # 2. 8-byte CSV-only value round-trips with width,pc header, while value
        # exceeding width or uint32 (without width) is rejected.
        wide_pc_csv = (
            b"write_index,flash_offset,value,width,pc\n"
            b"1,0x1000,0x1000000000000001,8,0x08000100\n"
        )
        wide_file = os.path.join(self.td, "wide-pc.csv")
        Path(wide_file).write_bytes(wide_pc_csv)
        cal = CalibrationResult(
            total_writes=1,
            total_erases=0,
            trace_file=wide_file,
            erase_trace_file=None,
            trace_file_bin=None,
            erase_trace_file_bin=None,
        )
        save_calibration(self.cache_path, cal, "wide-pc-ok")
        loaded = load_calibration(
            self.cache_path, "wide-pc-ok", self.work_dir, allow_unsigned=True
        )
        self.assertEqual(Path(loaded.trace_file).read_bytes(), wide_pc_csv)

        overflow_width_pc_csv = (
            b"write_index,flash_offset,value,width,pc\n"
            b"1,0x1000,0x10000,2,0x08000100\n"
        )
        Path(wide_file).write_bytes(overflow_width_pc_csv)
        with self.assertRaisesRegex(ValueError, "value exceeds width"):
            save_calibration(self.cache_path, cal, "wide-pc-overflow")

        overflow_legacy_pc_csv = (
            b"write_index,flash_offset,value,pc\n"
            b"1,0x1000,0x100000000,0x08000100\n"
        )
        Path(wide_file).write_bytes(overflow_legacy_pc_csv)
        with self.assertRaisesRegex(ValueError, "uint32"):
            save_calibration(self.cache_path, cal, "legacy-pc-overflow")

        # 3. Invalid pc values (0, negative, > 0xFFFFFFFF, non-numeric) are rejected
        # across write, erase, and exact program traces.
        for bad_pc in ("0", "0x0", "-1", "0x100000000", "not_a_pc"):
            with self.subTest(kind="write", bad_pc=bad_pc):
                Path(wide_file).write_bytes(
                    f"write_index,flash_offset,value,pc\n1,0x1000,7,{bad_pc}\n".encode()
                )
                with self.assertRaises(ValueError):
                    save_calibration(self.cache_path, cal, "bad-write-pc")

            with self.subTest(kind="erase", bad_pc=bad_pc):
                erase_file = os.path.join(self.td, "bad-erase-pc.csv")
                Path(erase_file).write_bytes(
                    "erase_index,flash_offset,writes_at_this_point,erase_size,pc\n"
                    f"1,0x1000,0,4096,{bad_pc}\n".encode()
                )
                erase_cal = self._make_cal(total_writes=1)
                erase_cal.total_erases = 1
                erase_cal.erase_trace_file = erase_file
                with self.assertRaises(ValueError):
                    save_calibration(self.cache_path, erase_cal, "bad-erase-pc")

            with self.subTest(kind="program", bad_pc=bad_pc):
                prog_file = os.path.join(self.td, "bad-prog-pc.csv")
                Path(prog_file).write_bytes(
                    "write_index,program_address,offset,width,intended_hex,"
                    "pre_program_hex,post_program_hex,faulted,pc\n"
                    f"1,0x10001000,4096,4,11223344,ffffffff,11223344,false,{bad_pc}\n".encode()
                )
                prog_cal = self._make_cal(total_writes=1)
                prog_cal.program_trace_file = prog_file
                with self.assertRaises(ValueError):
                    save_calibration(self.cache_path, prog_cal, "bad-prog-pc")

        # 4. Coexisting write trace (with pc or width,pc) and exact program trace
        # validate width and pc agreement.
        write_pc_file = os.path.join(self.td, "coexist-write.csv")
        prog_pc_file = os.path.join(self.td, "coexist-prog.csv")
        Path(write_pc_file).write_bytes(
            b"write_index,flash_offset,value,pc\n1,4096,0x44332211,0x10000100\n"
        )
        Path(prog_pc_file).write_bytes(
            b"write_index,program_address,offset,width,intended_hex,"
            b"pre_program_hex,post_program_hex,faulted,pc\n"
            b"1,0x10001000,4096,16,"
            + b"11" * 16 + b"," + b"ff" * 16 + b"," + b"11" * 16
            + b",false,0x10000100\n"
        )
        coexist_cal = CalibrationResult(
            total_writes=1,
            total_erases=0,
            trace_file=write_pc_file,
            erase_trace_file=None,
            trace_file_bin=None,
            erase_trace_file_bin=None,
            program_trace_file=prog_pc_file,
        )
        save_calibration(self.cache_path, coexist_cal, "coexist-pc-ok")

        Path(write_pc_file).write_bytes(
            b"write_index,flash_offset,value,width,pc\n1,4096,0x44332211,4,0x10000100\n"
        )
        with self.assertRaisesRegex(ValueError, "contradicts exact MRAM program width"):
            save_calibration(self.cache_path, coexist_cal, "coexist-width-mismatch")

        Path(write_pc_file).write_bytes(
            b"write_index,flash_offset,value,pc\n1,4096,0x44332211,0x10000200\n"
        )
        with self.assertRaisesRegex(ValueError, "contradicts exact MRAM program pc"):
            save_calibration(self.cache_path, coexist_cal, "coexist-pc-mismatch")

    def test_writer_and_cache_share_single_trace_header_definition(self):
        import ast
        import calibration_cache
        import trace_utils
        import writeback_reconstruction

        self.assertIs(
            calibration_cache.WRITE_TRACE_CSV_HEADERS,
            writeback_reconstruction.WRITE_TRACE_CSV_HEADERS,
        )
        self.assertIs(
            calibration_cache.ERASE_TRACE_CSV_HEADERS,
            writeback_reconstruction.ERASE_TRACE_CSV_HEADERS,
        )
        self.assertIs(
            trace_utils.EXACT_PROGRAM_TRACE_CSV_HEADERS,
            writeback_reconstruction.EXACT_PROGRAM_TRACE_CSV_HEADERS,
        )
        self.assertEqual(
            writeback_reconstruction.WRITE_TRACE_CSV_HEADERS,
            tuple(
                tuple(
                    writeback_reconstruction.write_trace_csv_header(
                        has_width=has_width, has_pc=has_pc, has_stores=has_stores
                    ).split(",")
                )
                for has_width, has_pc, has_stores in (
                    (False, False, False),
                    (True, False, False),
                    (False, True, False),
                    (True, True, False),
                    (True, True, True),
                )
            ),
        )
        self.assertEqual(
            writeback_reconstruction.ERASE_TRACE_CSV_HEADERS,
            tuple(
                tuple(
                    writeback_reconstruction.erase_trace_csv_header(
                        has_pc=has_pc
                    ).split(",")
                )
                for has_pc in (False, True)
            ),
        )
        self.assertEqual(
            writeback_reconstruction.EXACT_PROGRAM_TRACE_CSV_HEADERS,
            tuple(
                tuple(
                    writeback_reconstruction.exact_program_trace_csv_header(
                        has_pc=has_pc
                    ).split(",")
                )
                for has_pc in (False, True)
            ),
        )

        runtime_path = SCRIPTS_DIR / "run_runtime_fault_sweep.py"
        runtime_source = runtime_path.read_text(encoding="utf-8")
        tree = ast.parse(runtime_source, filename=str(runtime_path))
        called_functions = {
            node.func.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        self.assertIn("write_trace_csv_header", writeback_reconstruction.export_write_trace.__code__.co_names)
        self.assertTrue(
            {
                "export_write_trace",
                "erase_trace_csv_header",
                "exact_program_trace_csv_header",
            }.issubset(called_functions)
        )
        for literal_header in (
            "write_index,flash_offset,value",
            "erase_index,flash_offset,writes_at_this_point,erase_size",
            "write_index,program_address,offset,width,intended_hex",
        ):
            self.assertNotIn(literal_header, runtime_source)

    def test_width_bearing_binary_rejects_non_four_byte_width(self):
        trace_data = (
            b"write_index,flash_offset,value,width\n"
            b"1,0x1000,0xBEEF,4\n"
            b"2,0x1004,0xCAFE,2\n"
        )
        trace_bin_data = struct.pack(
            "<IIIIII", 1, 0x1000, 0xBEEF, 2, 0x1004, 0xCAFE
        )
        cal = self._make_cal(
            total_writes=1,
            trace_data=trace_data,
            trace_bin_data=trace_bin_data,
        )
        with self.assertRaisesRegex(ValueError, "binary companion"):
            save_calibration(self.cache_path, cal, "width_binary_reject_key")

    def test_width_bearing_csv_only_trace_round_trip(self):
        trace_data = (
            b"write_index,flash_offset,value,width\n"
            b"1,0x1000,0xBEEF,2\n"
            b"2,0x1004,0xCAFEBABE,4\n"
        )
        trace_file = os.path.join(self.td, "width-only.csv")
        with open(trace_file, "wb") as stream:
            stream.write(trace_data)
        cal = CalibrationResult(
            total_writes=2,
            total_erases=0,
            trace_file=trace_file,
            erase_trace_file=None,
            trace_file_bin=None,
            erase_trace_file_bin=None,
        )

        save_calibration(self.cache_path, cal, "width_csv_only_key")
        loaded = load_calibration(
            self.cache_path,
            "width_csv_only_key",
            self.work_dir,
            allow_unsigned=True,
        )

        self.assertIsNotNone(loaded)
        self.assertIsNotNone(loaded.trace_file)
        self.assertIsNone(loaded.trace_file_bin)
        with open(loaded.trace_file, "rb") as stream:
            self.assertEqual(stream.read(), trace_data)

    def test_eight_byte_csv_only_value_round_trip(self):
        trace_data = (
            b"write_index,flash_offset,value,width\n"
            b"1,0x1000,0x1000000000000001,8\n"
        )
        trace_file = os.path.join(self.td, "width-eight-only.csv")
        with open(trace_file, "wb") as stream:
            stream.write(trace_data)
        cal = CalibrationResult(
            total_writes=1,
            total_erases=0,
            trace_file=trace_file,
            erase_trace_file=None,
            trace_file_bin=None,
            erase_trace_file_bin=None,
        )

        save_calibration(self.cache_path, cal, "width_eight_csv_only_key")
        loaded = load_calibration(
            self.cache_path,
            "width_eight_csv_only_key",
            self.work_dir,
            allow_unsigned=True,
        )

        self.assertIsNotNone(loaded)
        with open(loaded.trace_file, "rb") as stream:
            self.assertEqual(stream.read(), trace_data)

    def test_write_trace_may_be_a_subset_of_total_write_counter(self):
        trace_data = (
            b"write_index,flash_offset,value\n"
            b"1,0x1000,0xDEADBEEF\n"
            b"2,0x1004,0xCAFEBABE\n"
        )
        trace_bin_data = struct.pack(
            "<IIIIII",
            1,
            0x1000,
            0xDEADBEEF,
            2,
            0x1004,
            0xCAFEBABE,
        )
        cal = self._make_cal(
            total_writes=3,
            trace_data=trace_data,
            trace_bin_data=trace_bin_data,
        )

        save_calibration(self.cache_path, cal, "subset_key")
        loaded = load_calibration(
            self.cache_path,
            "subset_key",
            self.work_dir,
            allow_unsigned=True,
        )

        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.total_writes, 3)

    def test_no_trace_files_round_trip(self):
        cal = self._make_cal(trace_data=None)
        cache_key = "no_trace_key"

        save_calibration(self.cache_path, cal, cache_key)
        loaded = load_calibration(
            self.cache_path, cache_key, self.work_dir, allow_unsigned=True
        )

        self.assertIsNotNone(loaded)
        self.assertIsNone(loaded.trace_file)
        self.assertIsNone(loaded.trace_file_bin)

    def test_cache_file_is_valid_json(self):
        cal = self._make_cal()
        save_calibration(self.cache_path, cal, "k")

        with open(self.cache_path, "r") as f:
            payload = json.load(f)

        self.assertEqual(payload["cache_key"], "k")
        self.assertEqual(payload["version"], 10)
        self.assertEqual(payload["total_writes"], 100)

    def test_rejects_malformed_barrier_audit(self):
        cal = self._make_cal()
        cal.barrier_audit = {
            "total_phases": 1,
            "phases": [],
            "total_barrier_events": 0,
            "missing_barriers": 0,
            "verdict": "ok",
        }

        with self.assertRaisesRegex(ValueError, "total_phases"):
            save_calibration(self.cache_path, cal, "bad-barrier-audit")

    def test_rejects_tampered_counter_and_trace(self):
        trace_data = (
            b"write_index,flash_offset,value\n"
            b"1,4096,3735928559\n"
        )
        trace_bin_data = struct.pack("<III", 1, 4096, 3735928559)
        cal = self._make_cal(
            total_writes=1,
            trace_data=trace_data,
            trace_bin_data=trace_bin_data,
        )
        save_calibration(self.cache_path, cal, "key")
        payload = json.loads(Path(self.cache_path).read_text(encoding="utf-8"))

        payload["total_writes"] = -1
        Path(self.cache_path).write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "total_writes"):
            load_calibration(
                self.cache_path, "key", self.work_dir, allow_unsigned=True
            )

        payload["total_writes"] = 0
        Path(self.cache_path).write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "inconsistent with total_writes"):
            load_calibration(
                self.cache_path, "key", self.work_dir, allow_unsigned=True
            )

        save_calibration(self.cache_path, cal, "key")
        payload = json.loads(Path(self.cache_path).read_text(encoding="utf-8"))
        payload["trace_file_bin_b64"] = payload["trace_file_bin_b64"][:-1] + "A"
        Path(self.cache_path).write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "trace_file_bin_b64"):
            load_calibration(
                self.cache_path, "key", self.work_dir, allow_unsigned=True
            )

        save_calibration(self.cache_path, cal, "key")
        payload = json.loads(Path(self.cache_path).read_text(encoding="utf-8"))
        changed_binary = struct.pack("<III", 1, 8192, 3735928559)
        payload["trace_file_bin_b64"] = base64.b64encode(changed_binary).decode("ascii")
        payload["trace_file_bin_sha256"] = hashlib.sha256(changed_binary).hexdigest()
        Path(self.cache_path).write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "binary records do not match CSV"):
            load_calibration(
                self.cache_path, "key", self.work_dir, allow_unsigned=True
            )

    def test_optional_cache_digest_pins_provenance(self):
        cal = self._make_cal()
        save_calibration(self.cache_path, cal, "key")
        digest = hashlib.sha256(Path(self.cache_path).read_bytes()).hexdigest()
        self.assertIsNotNone(load_calibration(
            self.cache_path,
            "key",
            self.work_dir,
            expected_sha256=digest,
        ))
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            load_calibration(
                self.cache_path,
                "key",
                self.work_dir,
                expected_sha256="0" * 64,
            )

    def test_rejects_legacy_cache_version(self):
        cal = self._make_cal()
        save_calibration(self.cache_path, cal, "key")
        payload = json.loads(Path(self.cache_path).read_text(encoding="utf-8"))
        payload["version"] = 1
        Path(self.cache_path).write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unsupported calibration cache version"):
            load_calibration(
                self.cache_path, "key", self.work_dir, allow_unsigned=True
            )

    def test_rejects_unsigned_existing_cache_by_default(self):
        save_calibration(self.cache_path, self._make_cal(), "key")
        with self.assertRaisesRegex(ValueError, "refusing unsigned"):
            load_calibration(self.cache_path, "key", self.work_dir)

    def test_save_creates_parent_dirs(self):
        nested_path = os.path.join(self.td, "a", "b", "c", "cache.json")
        cal = self._make_cal()
        save_calibration(nested_path, cal, "k")
        self.assertTrue(os.path.exists(nested_path))

    def test_failed_atomic_replace_preserves_existing_cache(self):
        original = b'{"old": true}\n'
        Path(self.cache_path).write_bytes(original)
        cal = self._make_cal()

        with mock.patch("calibration_cache.os.replace", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(OSError, "disk full"):
                save_calibration(self.cache_path, cal, "new-key")

        self.assertEqual(Path(self.cache_path).read_bytes(), original)
        leftovers = list(Path(self.td).glob(".cal_cache.json-*.tmp"))
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()


def test_calibration_cache_round_trips_recorded_notices(tmp_path):
    from script_notices import NoticeRecorder

    recorder = NoticeRecorder(str(tmp_path))
    recorder.record('calibration input not verified')
    recorder.record('calibration input not verified')
    cal = CalibrationResult(0, 0, None, None, None, None)
    cal.notices = recorder.summary
    cache = str(tmp_path / 'calibration.json')
    save_calibration(cache, cal, 'notice-cache')
    loaded = load_calibration(cache, 'notice-cache', tmp_path / 'restored', allow_unsigned=True)
    assert loaded.notices == recorder.summary


def test_calibration_cache_refuses_version_without_notice_history(tmp_path):
    import pytest

    cal = CalibrationResult(0, 0, None, None, None, None)
    cache = tmp_path / 'calibration.json'
    save_calibration(str(cache), cal, 'notice-cache')
    data = json.loads(cache.read_text())
    data['version'] = 7
    data.pop('notices', None)
    cache.write_text(json.dumps(data))
    with pytest.raises(ValueError, match='unsupported calibration cache version 7.*regenerate'):
        load_calibration(str(cache), 'notice-cache', tmp_path / 'restored', allow_unsigned=True)

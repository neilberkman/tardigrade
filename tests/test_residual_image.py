#!/usr/bin/env python3
"""Unit tests for the residual_image profile config and max_reset_vector_offset
success criterion."""

from __future__ import annotations

import ast
import os
import re
import struct
import sys
import textwrap
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

from profile_loader import (  # noqa: E402
    InitialStateConfig,
    ProfileError,
    ResidualImageConfig,
    SuccessCriteria,
    _parse_residual_image,
    _parse_success_criteria,
    expand_initial_states,
    load_profile,
    SlotConfig,
)


# ---------------------------------------------------------------------------
# ResidualImageConfig unit tests
# ---------------------------------------------------------------------------


class TestResidualImageConfig(unittest.TestCase):
    """Test the ResidualImageConfig data model."""

    def test_basic_construction(self):
        cfg = ResidualImageConfig(slot="staging", prior_image="large.bin")
        self.assertEqual(cfg.slot, "staging")
        self.assertEqual(cfg.prior_image, "large.bin")
        self.assertIsNone(cfg.fill_pattern)

    def test_with_fill_pattern(self):
        cfg = ResidualImageConfig(
            slot="exec", prior_image="old.bin", fill_pattern=0xFF
        )
        self.assertEqual(cfg.fill_pattern, 0xFF)

    def test_fill_pattern_zero(self):
        cfg = ResidualImageConfig(
            slot="exec", prior_image="old.bin", fill_pattern=0x00
        )
        self.assertEqual(cfg.fill_pattern, 0x00)

    def test_fill_pattern_out_of_range_raises(self):
        with self.assertRaises(ProfileError):
            ResidualImageConfig(
                slot="exec", prior_image="old.bin", fill_pattern=0x100
            )

    def test_fill_pattern_negative_raises(self):
        with self.assertRaises(ProfileError):
            ResidualImageConfig(
                slot="exec", prior_image="old.bin", fill_pattern=-1
            )

    def test_fill_only_no_prior_image(self):
        cfg = ResidualImageConfig(slot="staging", fill_pattern=0xFF)
        self.assertEqual(cfg.slot, "staging")
        self.assertIsNone(cfg.prior_image)
        self.assertEqual(cfg.fill_pattern, 0xFF)


# ---------------------------------------------------------------------------
# _parse_residual_image tests
# ---------------------------------------------------------------------------


class TestParseResidualImage(unittest.TestCase):
    """Test YAML parsing of the residual_image section."""

    def _slots(self):
        return {
            "exec": SlotConfig(base=0x10000000, size=0x38000),
            "staging": SlotConfig(base=0x10038000, size=0x38000),
        }

    def test_none_returns_none(self):
        result = _parse_residual_image(None, self._slots())
        self.assertIsNone(result)

    def test_valid_minimal(self):
        raw = {"slot": "staging", "prior_image": "old_firmware.bin"}
        result = _parse_residual_image(raw, self._slots())
        self.assertIsNotNone(result)
        self.assertEqual(result.slot, "staging")
        self.assertEqual(result.prior_image, "old_firmware.bin")
        self.assertIsNone(result.fill_pattern)

    def test_valid_with_fill(self):
        raw = {
            "slot": "exec",
            "prior_image": "old.bin",
            "fill_pattern": "0xFF",
        }
        result = _parse_residual_image(raw, self._slots())
        self.assertEqual(result.fill_pattern, 0xFF)

    def test_missing_slot_raises(self):
        raw = {"prior_image": "old.bin"}
        with self.assertRaises(ProfileError):
            _parse_residual_image(raw, self._slots())

    def test_empty_slot_raises(self):
        raw = {"slot": "", "prior_image": "old.bin"}
        with self.assertRaises(ProfileError):
            _parse_residual_image(raw, self._slots())

    def test_unknown_slot_raises(self):
        raw = {"slot": "tertiary", "prior_image": "old.bin"}
        with self.assertRaises(ProfileError):
            _parse_residual_image(raw, self._slots())

    def test_missing_both_prior_and_fill_raises(self):
        raw = {"slot": "staging"}
        with self.assertRaises(ProfileError):
            _parse_residual_image(raw, self._slots())

    def test_fill_only_no_prior_image(self):
        raw = {"slot": "staging", "fill_pattern": "0xFF"}
        result = _parse_residual_image(raw, self._slots())
        self.assertIsNotNone(result)
        self.assertEqual(result.slot, "staging")
        self.assertIsNone(result.prior_image)
        self.assertEqual(result.fill_pattern, 0xFF)

    def test_slot_with_no_image_raises(self):
        """residual_image.slot must have an image configured in images section."""
        raw = {"slot": "staging", "prior_image": "old.bin"}
        images = {"exec": "firmware.bin"}  # staging has no image
        with self.assertRaises(ProfileError):
            _parse_residual_image(raw, self._slots(), images=images)

    def test_fill_only_slot_with_no_image_raises(self):
        raw = {"slot": "staging", "fill_pattern": "0xFF"}
        images = {"exec": "firmware.bin"}  # staging has no image
        with self.assertRaises(ProfileError):
            _parse_residual_image(raw, self._slots(), images=images)

    def test_slot_with_image_ok(self):
        raw = {"slot": "staging", "prior_image": "old.bin"}
        images = {"staging": "firmware.bin"}
        result = _parse_residual_image(raw, self._slots(), images=images)
        self.assertIsNotNone(result)

    def test_empty_image_path_raises(self):
        raw = {"slot": "staging", "prior_image": "old.bin"}
        images = {"staging": ""}
        with self.assertRaises(ProfileError):
            _parse_residual_image(raw, self._slots(), images=images)

    def test_no_images_dict_skips_validation(self):
        """When images dict is not provided, skip the slot-image validation."""
        raw = {"slot": "staging", "prior_image": "old.bin"}
        result = _parse_residual_image(raw, self._slots())
        self.assertIsNotNone(result)

    def test_non_mapping_raises(self):
        with self.assertRaises(ProfileError):
            _parse_residual_image("not_a_dict", self._slots())


# ---------------------------------------------------------------------------
# max_reset_vector_offset on SuccessCriteria
# ---------------------------------------------------------------------------


class TestMaxResetVectorOffset(unittest.TestCase):
    """Test the max_reset_vector_offset success criterion."""

    def test_default_is_none(self):
        sc = SuccessCriteria()
        self.assertIsNone(sc.max_reset_vector_offset)

    def test_set_value(self):
        sc = SuccessCriteria(max_reset_vector_offset=1024)
        self.assertEqual(sc.max_reset_vector_offset, 1024)

    def test_zero_is_valid(self):
        sc = SuccessCriteria(max_reset_vector_offset=0)
        self.assertEqual(sc.max_reset_vector_offset, 0)

    def test_negative_raises(self):
        with self.assertRaises(ProfileError):
            SuccessCriteria(max_reset_vector_offset=-1)

    def test_parsed_from_yaml(self):
        raw = {
            "vtor_in_slot": "exec",
            "max_reset_vector_offset": 0x1000,
        }
        sc = _parse_success_criteria(raw)
        self.assertEqual(sc.max_reset_vector_offset, 0x1000)

    def test_parsed_hex_string(self):
        raw = {
            "vtor_in_slot": "exec",
            "max_reset_vector_offset": "0x200",
        }
        sc = _parse_success_criteria(raw)
        self.assertEqual(sc.max_reset_vector_offset, 0x200)

    def test_not_present_parses_as_none(self):
        raw = {"vtor_in_slot": "exec"}
        sc = _parse_success_criteria(raw)
        self.assertIsNone(sc.max_reset_vector_offset)


# ---------------------------------------------------------------------------
# Profile loading integration
# ---------------------------------------------------------------------------


class TestResidualImageProfileLoading(unittest.TestCase):
    """Test that profiles with residual_image load correctly."""

    def test_load_naive_profile(self):
        profile_path = ROOT / "profiles" / "fault_residual_image_naive.yaml"
        if not profile_path.exists():
            self.skipTest("Profile not found")
        profile = load_profile(profile_path)
        self.assertIsNotNone(profile.residual_image)
        self.assertEqual(profile.residual_image.slot, "staging")
        self.assertIn("test_image.bin", profile.residual_image.prior_image)
        self.assertIsNone(profile.residual_image.fill_pattern)
        self.assertEqual(profile.success_criteria.max_reset_vector_offset, 248)

    def test_naive_profile_targets_retained_tail_and_is_judged_wrong_image(self):
        profile, run_state, bus = _residual_state_runner("fault_residual_image_naive.yaml")
        result = run_state(-1)
        new_size = Path(profile.resolve_path(ROOT, profile.images["staging"])).stat().st_size
        prior = Path(profile.resolve_path(ROOT, profile.residual_image.prior_image)).read_bytes()
        offset = result["signals"]["reset_vector_offset"] & ~1
        self.assertGreater(offset, new_size)
        self.assertEqual(
            bus.read(profile.memory.slots["exec"].base + offset, 4), prior[offset:offset + 4],
        )
        self.assertEqual(result["boot_outcome"], "wrong_image")
        self.assertFalse(result["signals"]["reset_vector_offset_ok"])
        self.assertEqual(profile.expect.control_outcome, "wrong_image")

    def test_load_erased_profile(self):
        profile_path = ROOT / "profiles" / "fault_residual_image_erased.yaml"
        if not profile_path.exists():
            self.skipTest("Profile not found")
        profile = load_profile(profile_path)
        self.assertIsNotNone(profile.residual_image)
        self.assertEqual(profile.residual_image.slot, "staging")
        self.assertEqual(profile.residual_image.fill_pattern, 0x00)
        self.assertEqual(profile.success_criteria.max_reset_vector_offset, 248)

    def test_load_pr2199_profile_uses_explicit_erased_staging_asset(self):
        profile_path = ROOT / "profiles" / "mcuboot_pr2199_move_broken.yaml"
        if not profile_path.exists():
            self.skipTest("Profile not found")
        profile = load_profile(profile_path)
        self.assertIsNone(profile.residual_image)
        self.assertTrue(profile.images["staging"].endswith("erased_slot_0x76000.bin"))


class _ImageBus:
    def __init__(self, base, size):
        self.base = base
        self.data = bytearray(b"\xff" * size)

    def read(self, address, size):
        offset = address - self.base
        return self.data[offset:offset + size]

    def load(self, address, data):
        offset = address - self.base
        self.data[offset:offset + len(data)] = data

    def ReadDoubleWord(self, address):
        return struct.unpack("<I", self.read(address, 4))[0]

    def ReadQuadWord(self, address):
        return struct.unpack("<Q", self.read(address, 8))[0]

    def WriteDoubleWord(self, address, value):
        self.load(address, struct.pack("<I", value))

    def WriteQuadWord(self, address, value):
        self.load(address, struct.pack("<Q", value))


def _residual_state_runner(name):
    from test_state_completion_marker import _state_runner

    profile = load_profile(ROOT / "profiles" / name, repo_root=ROOT)
    run_state, _ = _state_runner()
    namespace = run_state.__globals__
    slots = profile.memory.slots
    bus = _ImageBus(
        slots["exec"].base, slots["staging"].base + slots["staging"].size - slots["exec"].base,
    )
    paths = {name: profile.resolve_path(ROOT, path) for name, path in profile.images.items()}
    namespace.update(
        os=os, bus=bus, total_copy_writes=slots["exec"].size // profile.memory.write_granularity,
        slot_staging_base=slots["staging"].base, slot_exec_base=slots["exec"].base,
        slot_exec_size=slots["exec"].size, write_granularity=profile.memory.write_granularity,
        slot_ranges={name: (slot.base, slot.base + slot.size) for name, slot in slots.items()},
        success_marker_addr=0, max_reset_vector_offset=profile.success_criteria.max_reset_vector_offset,
        residual_image_enabled=True, residual_image_slot=profile.residual_image.slot,
        residual_image_prior=profile.resolve_path(ROOT, profile.residual_image.prior_image),
        residual_image_fill=profile.residual_image.fill_pattern,
        slot_load_addresses={name: slot.base for name, slot in slots.items()},
        image_exec_path=paths.get("exec", ""), image_staging_path=paths.get("staging", ""),
        image_tertiary_path="", image_recovery_path="", log=lambda _message: None,
        _bus_load_binary=lambda path, address, _slot: bus.load(address, Path(path).read_bytes()),
        _fill_slot_region=lambda address, size, fill: bus.load(address, bytes([fill]) * size),
    )
    tree = ast.parse((SCRIPTS / "run_runtime_fault_sweep.py").read_text())
    function = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_apply_residual_image"
    )
    exec(compile(ast.Module(body=[function], type_ignores=[]), "runtime", "exec"), namespace)
    namespace["_apply_residual_image"]()
    for write in profile.pre_boot_state:
        bus.WriteDoubleWord(write.address, write.u32)
    return profile, run_state, bus


class TestStateResetVectorBoundary(unittest.TestCase):
    def test_state_copy_enforces_reset_vector_bound(self):
        _profile, run_state, _bus = _residual_state_runner("fault_residual_image_erased.yaml")
        run_state.__globals__["max_reset_vector_offset"] = 0
        result = run_state(-1)
        self.assertEqual(result["boot_outcome"], "wrong_image")
        self.assertTrue(result["signals"]["reset_vector_offset_exceeded"])

    def test_state_copy_records_reset_vector_within_bound(self):
        _profile, run_state, _bus = _residual_state_runner("fault_residual_image_erased.yaml")
        result = run_state(-1)
        self.assertEqual(result["boot_outcome"], "success")
        self.assertTrue(result["signals"]["reset_vector_offset_ok"])


# ---------------------------------------------------------------------------
# robot_vars emission
# ---------------------------------------------------------------------------


class TestResidualImageRobotVars(unittest.TestCase):
    """Test that residual_image config produces correct robot variables."""

    def _robot_vars(self, profile):
        variables = profile.robot_vars(ROOT)
        for item in variables:
            name, _, value = item.partition(":")
            if name == "PRE_BOOT_STATE_BIN":
                self.addCleanup(Path(value).unlink, missing_ok=True)
        return variables

    def _check_robot_inputs(self, name):
        profile = load_profile(ROOT / "profiles" / name, repo_root=ROOT)
        emitted = {
            variable.partition(":")[0] for variable in self._robot_vars(profile)
            if variable.startswith("RESIDUAL_IMAGE_") or variable.startswith("MAX_RESET_VECTOR_OFFSET:")
        }
        self.assertIn("RESIDUAL_IMAGE_SLOT", emitted)
        self.assertIn("MAX_RESET_VECTOR_OFFSET", emitted)
        suite = (ROOT / "tests" / "ota_fault_point.robot").read_text()
        declarations = suite.split("*** Variables ***\n", 1)[1].split("***", 1)[0]
        keyword = re.search(r"(?m)^Run Runtime Fault Point\n((?:[ \t].*\n|\n)*)", suite)
        self.assertIsNotNone(keyword)
        commands = [re.split(r"\s{2,}|\t+", line.strip()) for line in keyword.group(1).splitlines()]
        runtime = ast.parse((SCRIPTS / "run_runtime_fault_sweep.py").read_text())
        monitor_inputs = {
            call.args[0].value for call in ast.walk(runtime)
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
            and call.func.id == "get_optional_var" and call.args
            and isinstance(call.args[0], ast.Constant)
        }
        for variable in sorted(emitted):
            self.assertRegex(declarations, r"(?m)^\$\{" + re.escape(variable) + r"\}(?:[ \t]{2,}|\t)\S")
            monitor_variable = variable.lower()
            self.assertIn(monitor_variable, monitor_inputs)
            self.assertIn(
                ["Execute Command", f'${monitor_variable}="${{{variable}}}"'], commands,
            )

    def test_robot_suite_delivers_residual_inputs_for_naive_profile(self):
        self._check_robot_inputs("fault_residual_image_naive.yaml")

    def test_robot_suite_delivers_residual_inputs_for_erased_profile(self):
        self._check_robot_inputs("fault_residual_image_erased.yaml")

    def test_residual_vars_emitted(self):
        profile_path = ROOT / "profiles" / "fault_residual_image_naive.yaml"
        if not profile_path.exists():
            self.skipTest("Profile not found")
        profile = load_profile(profile_path)
        vars_list = self._robot_vars(profile)
        var_dict = {}
        for v in vars_list:
            k, _, val = v.partition(":")
            var_dict[k] = val

        self.assertEqual(var_dict.get("RESIDUAL_IMAGE_SLOT"), "staging")
        self.assertIn("test_image.bin", var_dict.get("RESIDUAL_IMAGE_PRIOR", ""))
        self.assertNotIn("RESIDUAL_IMAGE_FILL", var_dict)

    def test_residual_vars_with_fill(self):
        profile_path = ROOT / "profiles" / "fault_residual_image_erased.yaml"
        if not profile_path.exists():
            self.skipTest("Profile not found")
        profile = load_profile(profile_path)
        vars_list = self._robot_vars(profile)
        var_dict = {}
        for v in vars_list:
            k, _, val = v.partition(":")
            var_dict[k] = val

        self.assertEqual(var_dict.get("RESIDUAL_IMAGE_SLOT"), "staging")
        self.assertEqual(var_dict.get("RESIDUAL_IMAGE_FILL"), "0x00")

    def test_max_reset_vector_offset_emitted(self):
        profile_path = ROOT / "profiles" / "fault_residual_image_naive.yaml"
        if not profile_path.exists():
            self.skipTest("Profile not found")
        profile = load_profile(profile_path)
        vars_list = self._robot_vars(profile)
        var_dict = {}
        for v in vars_list:
            k, _, val = v.partition(":")
            var_dict[k] = val

        self.assertEqual(var_dict.get("MAX_RESET_VECTOR_OFFSET"), "0x000000F8")

    def test_no_residual_no_vars(self):
        """A profile without residual_image should not emit RESIDUAL_IMAGE vars."""
        profile_path = ROOT / "profiles" / "naive_bare_copy.yaml"
        if not profile_path.exists():
            self.skipTest("Profile not found")
        profile = load_profile(profile_path)
        vars_list = self._robot_vars(profile)
        var_keys = [v.partition(":")[0] for v in vars_list]
        self.assertNotIn("RESIDUAL_IMAGE_SLOT", var_keys)
        self.assertNotIn("RESIDUAL_IMAGE_PRIOR", var_keys)
        self.assertNotIn("MAX_RESET_VECTOR_OFFSET", var_keys)


# ---------------------------------------------------------------------------
# Residual fill address translation
# ---------------------------------------------------------------------------


def test_mram_residual_fill_uses_the_storage_bus_origin():
    profile = load_profile(ROOT / "examples/phase2_mram_parity/profile_followup.yaml")
    origin = profile.memory.slots["exec"].base
    size = profile.memory.slots["exec"].size
    memory = bytearray(size)

    def write_bytes(offset, data, index, length):
        assert 0 <= offset <= len(memory) - length
        memory[offset:offset + length] = data[index:index + length]

    source = ROOT / "scripts/run_runtime_fault_sweep.py"
    tree = ast.parse(source.read_text())
    function = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "_fill_slot_region")
    namespace = {
        "backend": {"kind": "mram", "bus_base": origin, "data": SimpleNamespace(WriteBytes=write_bytes)},
        "nvm_base_address": profile.bootloader_entry,
    }
    exec(compile(ast.Module(body=[function], type_ignores=[]), str(source), "exec"), namespace)
    system = SimpleNamespace(Byte=int, Array=SimpleNamespace(CreateInstance=lambda _type, length: bytearray(length)))
    with patch.dict(sys.modules, System=system):
        namespace["_fill_slot_region"](origin + size - 4, 4, 0xA5)
    assert memory == bytearray(size - 4) + b"\xa5" * 4


# ---------------------------------------------------------------------------
# initial_states expansion preserves residual_image
# ---------------------------------------------------------------------------


class TestInitialStatesPreservesResidualImage(unittest.TestCase):
    """expand_initial_states must carry residual_image through."""

    def test_residual_image_survives_expansion(self):
        profile_path = ROOT / "profiles" / "fault_residual_image_naive.yaml"
        if not profile_path.exists():
            self.skipTest("Profile not found")
        profile = load_profile(profile_path)
        self.assertIsNotNone(profile.residual_image)

        # Simulate having an initial_state and expanding it.
        state = InitialStateConfig(name="test_state", description="test")
        resolved = profile.resolve_initial_state(state)
        self.assertIsNotNone(resolved.residual_image)
        self.assertEqual(resolved.residual_image.slot, profile.residual_image.slot)
        self.assertEqual(resolved.residual_image.prior_image, profile.residual_image.prior_image)
        self.assertEqual(resolved.residual_image.fill_pattern, profile.residual_image.fill_pattern)


if __name__ == "__main__":
    unittest.main()

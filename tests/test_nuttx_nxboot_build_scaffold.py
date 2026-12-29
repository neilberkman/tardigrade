#!/usr/bin/env python3
"""Unit tests for the public NuttX nxboot build scaffold."""

from __future__ import annotations

import argparse
import shutil
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(SCRIPTS))

from examples.nxboot_style.gen_nxboot_images import wrap_nxboot_image  # noqa: E402
from targets.nuttx_nxboot.build_public_target import (  # noqa: E402
    NXBOOT_SECTOR_SIZE,
    build_env,
    build_variant,
    clean_configured_tree,
    ensure_host_tools,
    normalize_generated_config,
    package_images,
    pinned_version_make_arg,
    _output_filename,
    verify_nxboot_support,
)
from targets.nuttx_nxboot.generate_runtime_profile import (  # noqa: E402
    CAMPAIGNS,
    render_runtime_profile,
)
from profile_loader import load_profile  # noqa: E402


class NuttxNxbootBuildScaffoldTest(unittest.TestCase):
    def test_generated_ram_regions_match_renode_platform(self) -> None:
        platform = (ROOT / "platforms" / "stm32h743_tardigrade.repl").read_text(
            encoding="utf-8"
        )
        expected_mappings = (
            ("axiSram", 0x24000000, 0x80000),
            ("dtcm", 0x20000000, 0x20000),
            ("sram1", 0x30000000, 0x20000),
            ("sram2", 0x30020000, 0x20000),
            ("sram3", 0x30040000, 0x8000),
            ("sram4", 0x38000000, 0x10000),
        )
        for name, base, size in expected_mappings:
            with self.subTest(name=name):
                declaration = (
                    f"{name}: Memory.MappedMemory @ sysbus 0x{base:08X}\n"
                    f"    size: 0x{size:X}"
                )
                self.assertIn(declaration, platform)

    def test_wrap_nxboot_image_preserves_payload(self) -> None:
        payload = bytes(range(64))
        image = wrap_nxboot_image(payload, (1, 2, 3), header_size=0x400, platform_id=0x42)
        self.assertEqual(image[0x400:], payload)
        self.assertEqual(len(image), 0x400 + len(payload))

    def test_package_images_writes_primary_and_update(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_pkg_"))
        try:
            app_bin = temp_dir / "app.bin"
            app_bin.write_bytes(b"\xAA" * 128)
            out = temp_dir / "out"
            written = package_images(app_bin, out, 0x400, 0x42)
            self.assertEqual(len(written), 2)
            for path in written:
                self.assertTrue(path.exists())
                self.assertGreater(path.stat().st_size, 0x400)
        finally:
            shutil.rmtree(temp_dir)

    def test_package_images_accepts_scored_asset_filenames(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_scored_pkg_"))
        try:
            app_bin = temp_dir / "app.bin"
            app_bin.write_bytes(b"\xAA" * 128)
            written = package_images(
                app_bin,
                temp_dir,
                0x400,
                0x42,
                primary_filename="nxboot_primary_v1.bin",
                update_filename="nxboot_update_v2.bin",
            )
            self.assertEqual(
                [path.name for path in written],
                ["nxboot_primary_v1.bin", "nxboot_update_v2.bin"],
            )
        finally:
            shutil.rmtree(temp_dir)

    def test_output_filename_rejects_directory_components(self) -> None:
        self.assertEqual(_output_filename("nxboot_broken.elf"), "nxboot_broken.elf")
        with self.assertRaisesRegex(argparse.ArgumentTypeError, "without directory components"):
            _output_filename("results/nxboot_broken.elf")

    def test_package_images_sector_boundary_layout_only_pads_update(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_sector_pkg_"))
        try:
            app_bin = temp_dir / "app.bin"
            app_bin.write_bytes(b"\xAA" * 128)
            out = temp_dir / "out"
            written = package_images(
                app_bin, out, 0x400, 0x42, image_layout="sector_boundary"
            )
            self.assertEqual([path.name for path in written], [
                "nxboot-primary-v1-h400-sector-boundary.img",
                "nxboot-update-v2-h400-sector-boundary.img",
            ])
            primary, update = written
            self.assertNotEqual(primary.stat().st_size, update.stat().st_size)
            self.assertEqual(update.stat().st_size % NXBOOT_SECTOR_SIZE, 0)
            self.assertEqual(primary.read_bytes()[0x400:], b"\xAA" * 128)
        finally:
            shutil.rmtree(temp_dir)

    def test_package_images_rejects_sector_layout_larger_than_slot(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_oversize_pkg_"))
        try:
            app_bin = temp_dir / "app.bin"
            app_bin.write_bytes(b"\xAA" * (0x80000 - 0x400))
            with self.assertRaisesRegex(ValueError, "exceed the nxboot slot"):
                package_images(
                    app_bin,
                    temp_dir / "out",
                    0x400,
                    0x42,
                    image_layout="sector_boundary",
                )
        finally:
            shutil.rmtree(temp_dir)

    def test_normalize_generated_config_persists_apps_dir_and_base_defconfig(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_cfg_"))
        try:
            config = temp_dir / ".config"
            config.write_text("CONFIG_FOO=y\n")
            changed = normalize_generated_config(config, "../../../nuttx-apps", "nucleo-h743zi:nxboot-loader")
            self.assertTrue(changed)
            text = config.read_text()
            self.assertIn('CONFIG_APPS_DIR="../../../nuttx-apps"\n', text)
            self.assertIn('CONFIG_BASE_DEFCONFIG="nucleo-h743zi:nxboot-loader"\n', text)

            changed_again = normalize_generated_config(
                config, "../../../nuttx-apps", "nucleo-h743zi:nxboot-loader"
            )
            self.assertFalse(changed_again)
        finally:
            shutil.rmtree(temp_dir)

    def test_build_env_prefixes_nuttx_tools(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_env_"))
        try:
            tools_dir = temp_dir / "tools"
            tools_dir.mkdir(parents=True)
            env = build_env(temp_dir)
            self.assertTrue(env["PATH"].split(":")[0].endswith("/tools"))
            self.assertEqual(Path(env["PATH"].split(":")[0]), tools_dir.resolve())
        finally:
            shutil.rmtree(temp_dir)

    def test_clean_configured_tree_only_distcleans_an_existing_configuration(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_clean_"))
        try:
            with mock.patch("targets.nuttx_nxboot.build_public_target._run") as run:
                clean_configured_tree(temp_dir)
                run.assert_not_called()
                (temp_dir / ".config").write_text("CONFIG_TEST=y\n")
                clean_configured_tree(temp_dir)
                run.assert_called_once_with(["make", "distclean"], cwd=temp_dir)
        finally:
            shutil.rmtree(temp_dir)

    def test_pinned_version_make_arg_uses_exact_build_length(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_version_"))
        try:
            with mock.patch(
                "targets.nuttx_nxboot.build_public_target.subprocess.run"
            ) as run:
                run.return_value.stdout = "1630b483d2d1f5b8916aa12ce75ea225e1d2f032\n"
                make_arg = pinned_version_make_arg(temp_dir, "0.0.0", 9)
                run.assert_called_once_with(
                    ["git", "rev-parse", "HEAD"],
                    cwd=temp_dir,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(make_arg, "VERSION_ARG=-v 0.0.0 -b 1630b483d")
        finally:
            shutil.rmtree(temp_dir)

    def test_build_variant_pins_version_after_olddefconfig(self) -> None:
        events: list[object] = []
        with (
            mock.patch(
                "targets.nuttx_nxboot.build_public_target.ensure_host_tools"
            ),
            mock.patch(
                "targets.nuttx_nxboot.build_public_target.build_env", return_value={}
            ),
            mock.patch(
                "targets.nuttx_nxboot.build_public_target.normalize_generated_config"
            ),
            mock.patch(
                "targets.nuttx_nxboot.build_public_target.pinned_version_make_arg",
                return_value="VERSION_ARG=-v 0.0.0 -b 1630b483d",
            ),
            mock.patch(
                "targets.nuttx_nxboot.build_public_target._run",
                side_effect=lambda command, **kwargs: events.append(command),
            ),
        ):
            build_variant(
                Path("/tmp/nuttx"),
                Path("/tmp/apps"),
                "nxboot-loader",
                12,
                "0.0.0",
                9,
            )
        version_arg = "VERSION_ARG=-v 0.0.0 -b 1630b483d"
        self.assertIn(["make", version_arg, "olddefconfig"], events)
        self.assertIn(["make", version_arg, "-j12"], events)

    def test_ensure_host_tools_requires_kconfig_tweak(self) -> None:
        with mock.patch("targets.nuttx_nxboot.build_public_target.shutil.which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "kconfig-tweak"):
                ensure_host_tools()

    def test_render_runtime_profile_builds_real_nuttx_shape(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_profile_"))
        try:
            build_dir = temp_dir / "build"
            images_dir = build_dir / "images"
            images_dir.mkdir(parents=True)
            (build_dir / "nxboot-loader.elf").write_bytes(b"ELF")
            (images_dir / "nxboot-primary-v1-h400.img").write_bytes(b"P")
            (images_dir / "nxboot-update-v2-h400.img").write_bytes(b"U")

            rendered = render_runtime_profile(
                build_dir,
                fault_max_writes=64,
                boot_cycles=3,
                run_duration="8.0",
            )
            profile_path = temp_dir / "profile.yaml"
            profile_path.write_text(rendered)
            profile = load_profile(profile_path)

            self.assertEqual(profile.platform, "platforms/nucleo_h753zi_tardigrade.repl")
            self.assertEqual(profile.flash_backend, "faultFlash")
            self.assertEqual(profile.bootloader_entry, 0x08000000)
            self.assertEqual(profile.memory.sram_start, 0x24000000)
            self.assertEqual(profile.memory.sram_end, 0x24080000)
            self.assertEqual(
                [
                    (region.name, region.base, region.size)
                    for region in profile.memory.volatile_regions
                ],
                [
                    ("dtcm", 0x20000000, 0x20000),
                    ("sram1", 0x30000000, 0x20000),
                    ("sram2", 0x30020000, 0x20000),
                    ("sram3", 0x30040000, 0x8000),
                    ("sram4", 0x38000000, 0x10000),
                ],
            )
            self.assertEqual(profile.success_criteria.vtor_in_slot, "exec")
            self.assertEqual(profile.success_criteria.vector_table_offset, 0x400)
            self.assertFalse(profile.success_criteria.image_hash)
            self.assertEqual(profile.fault_sweep.max_writes, 64)
            self.assertEqual(profile.fault_sweep.boot_cycles, 3)
            self.assertEqual(profile.fault_sweep.expected_rollback_at_cycle, 1)
            self.assertEqual(profile.fault_sweep.run_duration, "8.0")
            self.assertEqual(profile.fault_sweep.calibration_time_slice, "0.1")
            self.assertEqual(profile.fault_sweep.progress_stall_timeout_s, 4.0)
            self.assertEqual(profile.fault_sweep.max_step_limit, 1_000_000_000)
            self.assertEqual(profile.memory.page_size, 0x20000)
            self.assertEqual(
                [(region.base, region.size, region.sector_size) for region in profile.memory.erase_regions],
                [
                    (0x08000000, 0x100000, 0x20000),
                    (0x08100000, 0x100000, 0x20000),
                ],
            )
            self.assertEqual(
                profile.semantic_assertions["control"]["semantic_state.roles.next_boot"],
                "none",
            )
            robot_vars = profile.robot_vars(ROOT)
            self.assertIn(
                "PLATFORM_REPL:{}".format((ROOT / "platforms/nucleo_h753zi_tardigrade.repl").resolve()),
                robot_vars,
            )
            self.assertIn(
                "EXTRA_PERIPHERALS:{}".format((ROOT / "peripherals/STM32H7FlashController.cs").resolve()),
                robot_vars,
            )
            self.assertIn("EXPECTED_ROLLBACK_AT_CYCLE:1", robot_vars)
            self.assertIn("CALIBRATION_TIME_SLICE:0.1", robot_vars)
            self.assertIn("successful_rollback", profile.invariants)
        finally:
            shutil.rmtree(temp_dir)

    def test_render_baseline_uses_campaign_default_boot_cycles(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_baseline_default_"))
        try:
            build_dir = temp_dir / "build"
            images_dir = build_dir / "images"
            images_dir.mkdir(parents=True)
            (build_dir / "nxboot-loader.elf").write_bytes(b"ELF")
            (images_dir / "nxboot-primary-v1-h400.img").write_bytes(b"P")
            (images_dir / "nxboot-update-v2-h400.img").write_bytes(b"U")

            profile_path = temp_dir / "profile.yaml"
            profile_path.write_text(render_runtime_profile(build_dir))
            profile = load_profile(profile_path)

            self.assertEqual(profile.fault_sweep.boot_cycles, 2)
            self.assertEqual(profile.fault_sweep.expected_rollback_at_cycle, 1)
        finally:
            shutil.rmtree(temp_dir)

    def test_generated_automatic_profiles_cover_complete_updates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            build_dir = Path(td) / "build"
            images_dir = build_dir / "images"
            images_dir.mkdir(parents=True)
            (build_dir / "nxboot-loader.elf").write_bytes(b"ELF")
            for suffix in ("", "-sector-boundary"):
                for image in ("nxboot-primary-v1-h400", "nxboot-update-v2-h400"):
                    (images_dir / f"{image}{suffix}.img").write_bytes(b"I")
            for campaign in CAMPAIGNS:
                with self.subTest(campaign=campaign):
                    profile_path = Path(td) / "profile.yaml"
                    profile_path.write_text(render_runtime_profile(build_dir, campaign=campaign))
                    profile = load_profile(profile_path)
                    self.assertEqual(profile.fault_sweep.max_writes, "auto")
                    self.assertEqual(profile.fault_sweep.max_writes_cap, 1000000)

    def test_all_campaigns_allow_slow_recovery_without_extending_emulation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            build_dir = Path(td) / "build"
            images_dir = build_dir / "images"
            images_dir.mkdir(parents=True)
            (build_dir / "nxboot-loader.elf").write_bytes(b"ELF")
            for suffix in ("", "-sector-boundary"):
                for image in ("nxboot-primary-v1-h400", "nxboot-update-v2-h400"):
                    (images_dir / f"{image}{suffix}.img").write_bytes(b"I")
            for campaign in CAMPAIGNS:
                with self.subTest(campaign=campaign):
                    profile_path = Path(td) / "profile.yaml"
                    rendered = render_runtime_profile(build_dir, campaign=campaign)
                    self.assertIn("phase2_wall_timeout_s: 120.0\n", rendered)
                    self.assertIn("max_step_limit: 1000000000\n", rendered)
                    profile_path.write_text(rendered)
                    profile = load_profile(profile_path)
                    self.assertEqual(profile.fault_sweep.phase2_wall_timeout_s, 120.0)
                    self.assertIn("PHASE2_WALL_TIMEOUT_S:120.0", profile.robot_vars(ROOT))
                    self.assertIn("MAX_STEP_LIMIT:1000000000", profile.robot_vars(ROOT))
                    self.assertEqual(profile.fault_sweep.run_duration, "8.0")
                    self.assertEqual(profile.fault_sweep.progress_stall_timeout_s, 4.0)
                    self.assertEqual(profile.fault_sweep.max_step_limit, 1_000_000_000)

    def test_canary_fault_type_profiles_pin_recovery_budget_and_max_step_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            build_dir = Path(td) / "build"
            images_dir = build_dir / "images"
            images_dir.mkdir(parents=True)
            (build_dir / "nxboot-loader.elf").write_bytes(b"ELF")
            (images_dir / "nxboot-primary-v1-h400.img").write_bytes(b"P")
            (images_dir / "nxboot-update-v2-h400.img").write_bytes(b"U")
            for fault_type in ("", "power_loss", "bit_corruption", "instruction_skip"):
                with self.subTest(fault_type=fault_type or "revert_canary"):
                    rendered = render_runtime_profile(
                        build_dir,
                        fault_max_writes="auto",
                        boot_cycles=2,
                        fault_types=fault_type,
                        name=f"nuttx_nxboot_{fault_type or 'real_update'}",
                    )
                    self.assertIn("phase2_wall_timeout_s: 120.0\n", rendered)
                    self.assertIn("max_step_limit: 1000000000\n", rendered)
                    profile_path = Path(td) / f"profile_{fault_type or 'revert'}.yaml"
                    profile_path.write_text(rendered)
                    fake_symbols = [
                        ("validate_image", 0x08001000, 0x08001020),
                        ("copy_partition", 0x08001100, 0x08001120),
                        ("perform_update", 0x08001200, 0x08001220),
                        ("get_update_type", 0x08001300, 0x08001320),
                    ]
                    with mock.patch("profile_loader._load_elf_function_symbols", return_value=fake_symbols):
                        profile = load_profile(profile_path)
                    self.assertEqual(profile.fault_sweep.phase2_wall_timeout_s, 120.0)
                    self.assertEqual(profile.fault_sweep.max_step_limit, 1_000_000_000)
                    robot_vars = profile.robot_vars(ROOT)
                    self.assertIn("PHASE2_WALL_TIMEOUT_S:120.0", robot_vars)
                    self.assertIn("MAX_STEP_LIMIT:1000000000", robot_vars)

    def test_render_sector_boundary_resume_campaign_requires_distinct_images(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_campaign_"))
        try:
            build_dir = temp_dir / "build"
            images_dir = build_dir / "images"
            images_dir.mkdir(parents=True)
            (build_dir / "nxboot-loader.elf").write_bytes(b"ELF")
            (images_dir / "nxboot-primary-v1-h400-sector-boundary.img").write_bytes(b"P")
            (images_dir / "nxboot-update-v2-h400-sector-boundary.img").write_bytes(b"U")

            profile_path = temp_dir / "profile.yaml"
            profile_path.write_text(
                render_runtime_profile(
                    build_dir,
                    campaign="sector_boundary_resume",
                    name="nuttx_nxboot_sector_boundary_resume",
                )
            )
            profile = load_profile(profile_path)
            self.assertEqual(profile.fault_sweep.fault_types, ["swap_progress"])
            self.assertEqual(profile.fault_sweep.boot_cycles, 3)
            self.assertTrue(profile.fault_sweep.expected_rollback_at_cycle == 1)
            self.assertIn("sector-boundary", profile.images["staging"])
            self.assertIn("successful_rollback", profile.invariants)
        finally:
            shutil.rmtree(temp_dir)

    def test_render_profile_rejects_oversized_image(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_oversize_profile_"))
        try:
            build_dir = temp_dir / "build"
            images_dir = build_dir / "images"
            images_dir.mkdir(parents=True)
            (build_dir / "nxboot-loader.elf").write_bytes(b"ELF")
            (images_dir / "nxboot-primary-v1-h400.img").write_bytes(b"P")
            (images_dir / "nxboot-update-v2-h400.img").write_bytes(
                b"U" * (0x80000 + 1)
            )
            with self.assertRaisesRegex(
                ValueError, "larger than the declared nxboot slot"
            ):
                render_runtime_profile(build_dir)
        finally:
            shutil.rmtree(temp_dir)

    def test_render_profile_requires_terminal_stall_inside_run_budget(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_stall_budget_"))
        try:
            build_dir = temp_dir / "build"
            images_dir = build_dir / "images"
            images_dir.mkdir(parents=True)
            (build_dir / "nxboot-loader.elf").write_bytes(b"ELF")
            (images_dir / "nxboot-primary-v1-h400.img").write_bytes(b"P")
            (images_dir / "nxboot-update-v2-h400.img").write_bytes(b"U")

            with self.assertRaisesRegex(
                ValueError,
                "progress_stall_timeout_s must be positive and less than run_duration",
            ):
                render_runtime_profile(
                    build_dir,
                    run_duration="4.0",
                    progress_stall_timeout_s=4.0,
                )
        finally:
            shutil.rmtree(temp_dir)

    def test_render_profile_rejects_unsupported_campaign(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_bad_campaign_"))
        try:
            with self.assertRaisesRegex(
                ValueError, "unsupported NuttX nxboot campaign"
            ):
                render_runtime_profile(temp_dir / "build", campaign="not-a-campaign")
        finally:
            shutil.rmtree(temp_dir)

    def test_named_campaign_respects_explicit_single_boot(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_single_boot_"))
        try:
            build_dir = temp_dir / "build"
            images_dir = build_dir / "images"
            images_dir.mkdir(parents=True)
            (build_dir / "nxboot-loader.elf").write_bytes(b"ELF")
            (images_dir / "nxboot-primary-v1-h400-sector-boundary.img").write_bytes(b"P")
            (images_dir / "nxboot-update-v2-h400-sector-boundary.img").write_bytes(b"U")
            profile_path = temp_dir / "profile.yaml"
            profile_path.write_text(
                render_runtime_profile(
                    build_dir,
                    campaign="sector_boundary_resume",
                    boot_cycles=1,
                )
            )
            profile = load_profile(profile_path)
            self.assertEqual(profile.fault_sweep.boot_cycles, 1)
            self.assertIsNone(profile.fault_sweep.expected_rollback_at_cycle)
        finally:
            shutil.rmtree(temp_dir)

    def test_render_metadata_erase_resume_campaign_has_distinct_faults(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_metadata_campaign_"))
        try:
            build_dir = temp_dir / "build"
            images_dir = build_dir / "images"
            images_dir.mkdir(parents=True)
            (build_dir / "nxboot-loader.elf").write_bytes(b"ELF")
            (images_dir / "nxboot-primary-v1-h400.img").write_bytes(b"P")
            (images_dir / "nxboot-update-v2-h400.img").write_bytes(b"U")

            profile_path = temp_dir / "profile.yaml"
            profile_path.write_text(
                render_runtime_profile(
                    build_dir,
                    campaign="metadata_erase_resume",
                    name="nuttx_nxboot_metadata_erase_resume",
                )
            )
            profile = load_profile(profile_path)
            self.assertEqual(
                profile.fault_sweep.fault_types,
                ["swap_progress", "interrupted_erase"],
            )
            self.assertEqual(profile.fault_sweep.boot_cycles, 3)
            self.assertIn("nxboot_confirmed_has_recovery", profile.invariants)
        finally:
            shutil.rmtree(temp_dir)

    def test_render_sector_boundary_writeback_campaign(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_writeback_campaign_"))
        try:
            build_dir = temp_dir / "build"
            images_dir = build_dir / "images"
            images_dir.mkdir(parents=True)
            (build_dir / "nxboot-loader.elf").write_bytes(b"ELF")
            (images_dir / "nxboot-primary-v1-h400-sector-boundary.img").write_bytes(b"P")
            (images_dir / "nxboot-update-v2-h400-sector-boundary.img").write_bytes(b"U")

            profile_path = temp_dir / "profile.yaml"
            profile_path.write_text(
                render_runtime_profile(
                    build_dir,
                    campaign="sector_boundary_writeback",
                    name="nuttx_nxboot_sector_boundary_writeback",
                )
            )
            profile = load_profile(profile_path)
            self.assertEqual(profile.fault_sweep.fault_types, ["power_loss"])
            self.assertEqual(profile.fault_sweep.boot_cycles, 3)
            self.assertEqual(profile.fault_sweep.durability_model, "writeback")
            self.assertEqual(profile.fault_sweep.writeback.buffer_capacity, "auto")
            self.assertFalse(profile.fault_sweep.writeback.erase_flushes_domain)
            self.assertEqual(profile.fault_sweep.writeback.barriers, [])
            self.assertNotIn("barriers:", profile_path.read_text())
            self.assertIn("sector-boundary", profile.images["staging"])
        finally:
            shutil.rmtree(temp_dir)

    def test_render_state_search_campaigns(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_nxboot_state_search_"))
        try:
            build_dir = temp_dir / "build"
            images_dir = build_dir / "images"
            images_dir.mkdir(parents=True)
            (build_dir / "nxboot-loader.elf").write_bytes(b"ELF")
            for suffix in ("", "-sector-boundary"):
                for image in ("nxboot-primary-v1-h400", "nxboot-update-v2-h400"):
                    (images_dir / f"{image}{suffix}.img").write_bytes(b"I")

            for campaign, expect_sb in (
                ("state_search", False),
                ("state_search_sector_boundary", True),
            ):
                with self.subTest(campaign=campaign):
                    profile_path = temp_dir / f"{campaign}.yaml"
                    profile_path.write_text(
                        render_runtime_profile(
                            build_dir,
                            campaign=campaign,
                            name=f"nuttx_nxboot_{campaign}",
                            state_search_max_cuts=4,
                            state_search_max_new_states=512,
                            state_search_cross_check_every=8,
                        )
                    )
                    profile = load_profile(profile_path, strict=True)
                    self.assertTrue(profile.fault_sweep.include_erase_fault_points)
                    self.assertTrue(profile.fault_sweep.torn_word_explicit)
                    self.assertEqual(profile.fault_sweep.torn_word_seed, 20261127)
                    self.assertTrue(profile.fault_sweep.phase2_fault.enabled)
                    self.assertEqual(
                        profile.fault_sweep.phase2_fault.first_fault_types,
                        ["power_loss", "interrupted_erase"],
                    )
                    self.assertEqual(
                        profile.fault_sweep.phase2_fault.fault_types,
                        ["power_loss", "interrupted_erase"],
                    )
                    ss = profile.fault_sweep.phase2_fault.state_search
                    self.assertTrue(ss.enabled)
                    self.assertEqual(ss.max_cuts, 4)
                    self.assertEqual(ss.max_new_states, 512)
                    self.assertEqual(ss.cross_check_every, 8)
                    self.assertEqual(len(ss.address_ranges), 6)
                    self.assertFalse(profile.expect.should_find_issues)
                    self.assertEqual(
                        "sector-boundary" in profile.images["staging"],
                        expect_sb,
                    )
        finally:
            shutil.rmtree(temp_dir)

    def test_verify_nxboot_support_passes_on_upstream(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_upstream_"))
        try:
            kconfig = temp_dir / "arch" / "arm" / "src" / "stm32h7" / "Kconfig"
            kconfig.parent.mkdir(parents=True)
            kconfig.write_text('config STM32_APP_FORMAT_NXBOOT\n\tbool "NuttX nxboot"\n')
            # Should not raise.
            verify_nxboot_support(temp_dir)
        finally:
            shutil.rmtree(temp_dir)

    def test_verify_nxboot_support_fails_on_old_tree(self) -> None:
        temp_dir = Path(tempfile.mkdtemp(prefix="nuttx_old_"))
        try:
            kconfig = temp_dir / "arch" / "arm" / "src" / "stm32h7" / "Kconfig"
            kconfig.parent.mkdir(parents=True)
            kconfig.write_text('config STM32_APP_FORMAT_MCUBOOT\n\tbool "MCUboot"\n')
            with self.assertRaises(RuntimeError):
                verify_nxboot_support(temp_dir)
        finally:
            shutil.rmtree(temp_dir)


if __name__ == "__main__":
    unittest.main()

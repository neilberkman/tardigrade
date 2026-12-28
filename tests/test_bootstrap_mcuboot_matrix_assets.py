#!/usr/bin/env python3
"""Regression coverage for bootstrap_mcuboot_matrix_assets.sh."""

from __future__ import annotations

import fnmatch
import io
import os
import shutil
import struct
import subprocess
import sys
import unittest
import re
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
import yaml

try:
    import pytest
except ImportError:
    pytest = None
else:
    pytestmark = pytest.mark.requires_toolchain


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "bootstrap_mcuboot_matrix_assets.sh"
HEAD_MATRIX_SCRIPT = ROOT / "scripts" / "build_mcuboot_head_matrix.sh"
ASSETS = ROOT / "results" / "oss_validation" / "assets"

SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from profile_loader import load_profile  # noqa: E402


PR_DIFFERENTIAL_PROFILES = [
    "mcuboot_pr3011_move_broken.yaml",
    "mcuboot_pr3011_move_fixed.yaml",
    "mcuboot_pr3011_offset_broken.yaml",
    "mcuboot_pr3011_offset_fixed.yaml",
    "mcuboot_pr2206_scratch_geom_broken.yaml",
    "mcuboot_pr2206_scratch_geom_fixed.yaml",
    "mcuboot_pr2214_offset_broken.yaml",
    "mcuboot_pr2214_offset_fixed.yaml",
    "mcuboot_pr2214_offset_geom_broken.yaml",
    "mcuboot_pr2214_offset_geom_fixed.yaml",
]


class BootstrapMcubootMatrixAssetsScriptTests(unittest.TestCase):
    def assert_no_imgtool_pad_header(self, text: str) -> None:
        self.assertNotRegex(
            text,
            re.compile(r"imgtool\.py sign[\s\S]*--pad-header"),
        )

    def test_script_has_valid_bash_syntax(self) -> None:
        proc = subprocess.run(
            ["bash", "-n", str(SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_zephyr_init_resolves_ref_after_clone_and_verifies_checkout(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn('ZEPHYR_INIT_REF="v3.7.0"', text)
        self.assertIn('ZEPHYR_INIT_REF="${ZEPHYR_REF}"', text)
        self.assertIn('--mr "${ZEPHYR_INIT_REF}"', text)
        self.assertIn("checkout_zephyr_ref \"${ZEPHYR_WS}/zephyr\" \"${ZEPHYR_REF}\"", text)
        self.assertIn('git -C "${repo}" fetch --quiet origin -- "${ref}"', text)
        self.assertIn("'+refs/heads/*:refs/remotes/origin/*'", text)
        self.assertIn("Direct Zephyr SHA fetch failed", text)
        self.assertIn('git -C "${repo}" checkout --detach --quiet FETCH_HEAD', text)
        self.assertIn('git -C "${repo}" cat-file -e "${ref}^{commit}"', text)
        self.assertIn('[[ "${resolved,,}" != "${ref,,}" ]]', text)
        self.assertIn('verify_zephyr_checkout "${ZEPHYR_WS}/zephyr"', text)

    def test_script_builds_seccounter_assets(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("oss_mcuboot_head_move_nrf52_seccounter.elf", text)
        self.assertIn("zephyr_head_move_nrf52_seccounter_v1.bin", text)
        self.assertIn("zephyr_head_move_nrf52_seccounter_v2.bin", text)
        self.assertIn("CONFIG_MCUBOOT_DOWNGRADE_PREVENTION=y", text)
        self.assertIn("CONFIG_MCUBOOT_DOWNGRADE_PREVENTION_SECURITY_COUNTER=y", text)
        self.assertIn("--security-counter 1", text)
        self.assertIn("--security-counter 2", text)
        self.assertIn("results/oss_validation/build/bootstrap_mcuboot_matrix_assets", text)

    def test_script_builds_pr_differential_assets(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        for sha in (
            "36940db938a8f4a1e919496793ed439850a221c2",
            "25e2761c669035c991dff115f03e34f1505bd97a",
            "33094fc5a50096c8cbb3d2f443c4162a0ff08ea8",
            "66d41e73a2676beca20e26a957dbc07a9b907879",
            "d00b11dc234caee267eb12376e2279ed57c35d5d",
            "b893d34f564f454f454f3643b05b1e18fb457e5c",
            "429e2fea24518f178cd4d33928cb66fcb0205803",
            "90fd59d2f9e45c24d0833dd391dcdc932b3b1908",
        ):
            self.assertIn(sha, text)
        for asset in (
            "pr2199_move_broken",
            "pr2199_move_fixed",
            "pr2206_scratch_geom_broken",
            "pr2206_scratch_geom_fixed",
            "head_offset",
            "pr2214_offset_nrf52_broken",
            "pr2214_offset_nrf52_fixed",
            "pr2214_offset_geom_broken",
            "pr2214_offset_geom_fixed",
            "zephyr_head_scratch_stm32f4_pr2206_slot1.bin",
            "zephyr_slot1_scratch_geom_pr2206.bin",
            "zephyr_slot0_padded.bin",
            "zephyr_slot1_padded.bin",
            "zephyr_slot1_max.bin",
            "zephyr_slot1_pr2214_swap_0x74000_offsetslot.bin",
            "zephyr_slot1_offset_geom_full.bin",
        ):
            self.assertIn(asset, text)
        self.assertNotIn('build_pr_bootloader_variant "pr2214_offset_broken"', text)
        self.assertNotIn('build_pr_bootloader_variant "pr2214_offset_fixed"', text)
        self.assertIn("build_pr_differential_assets", text)
        self.assertIn("build_pr2206_scratch_geom_images", text)
        self.assertIn("build_pr2206_scratch_geom_elfs", text)
        self.assertIn("write_stm32f4_pr2206_geom_overlay", text)
        self.assertIn("stm32f4_pr2206_geom_scratch.dts", text)
        self.assertIn("build_pr2214_offset_staging_image", text)
        self.assertIn("build_pr2214_offset_geom_images", text)
        self.assertIn("build_pr2214_offset_nrf52_elfs", text)
        self.assertIn("build_swaptable_nrf52_elfs", text)
        self.assertIn("build_shared_nrf52_test_app", text)
        self.assertIn("build_shared_stm32f4_pr2206_test_app", text)
        self.assertIn("build_shared_stm32f4_pr2214_geom_test_app", text)
        self.assertIn("write_nrf52_pr2214_overlay", text)
        self.assertIn("nrf52_pr2214_offset.dts", text)
        self.assertIn("write-block-size = <8>;", text)
        self.assertIn("nucleo_f429zi", text)
        self.assertIn("nrf52840dk/nrf52840", text)
        self.assertIn("slot0_partition: partition@8000", text)
        self.assertIn("slot0_partition: partition@20000", text)
        self.assertIn("slot0_partition: partition@c000", text)
        self.assertIn("reg = <0x0c000 0x75000>;", text)
        self.assertIn("slot1_partition: partition@81000", text)
        self.assertIn("reg = <0x81000 0x76000>;", text)
        self.assertIn("storage_partition: partition@f7000", text)
        self.assertIn("reg = <0xf7000 0x09000>;", text)
        self.assertIn('PR2214_SWAP_0X74000_PAYLOAD_SIZE="0x73CB0"', text)
        self.assertIn('PR2214_PRIMARY_SLOT_SIZE="0x75000"', text)
        self.assertIn('PR2214_STAGING_SLOT_SIZE="0x76000"', text)
        self.assertIn('PR2214_SECTOR_SIZE="0x1000"', text)
        self.assertIn('"1.2.0+0"', text)
        self.assertIn('out_commit="${ASSETS_DIR}/oss_mcuboot_${name}_commit.txt"', text)
        self.assertIn('git -C "${src}" rev-parse --verify HEAD^{commit} > "${out_commit}"', text)
        self.assertIn("CONFIG_BOOT_SWAP_USING_OFFSET=y", text)
        self.assertIn("CONFIG_BOOT_PREFER_SWAP_OFFSET=y", text)
        self.assertIn("PR_DIFF_GEOM_ALIGN=\"32\"", text)
        self.assertIn("PR_DIFF_GEOM_TRAILER_RESERVE=\"0x30a0\"", text)
        self.assertIn("PR_DIFF_GEOM_SIGN_OVERHEAD=\"0x400\"", text)
        self.assertIn('PR_DIFF_STM32F4_OFFSET_GEOM_APP="${stm32f4_pr2214_geom_app_bin}"', text)
        self.assertIn("make_offset_slot_image", text)
        self.assertIn("PR_DIFF_BASE_IMAGE=\"${ASSETS_DIR}/zephyr_slot1_padded.bin\"", text)
        self.assertIn('ih_size = struct.unpack_from("<I", base, 0x0C)[0]', text)
        self.assertIn("payload = base[0x200:0x200 + ih_size]", text)
        self.assertIn('path.write_bytes((b"\\x00" * 0x200) + body)', text)
        self.assertNotIn('payload = app_bin.read_bytes()', text)
        self.assertIn("local align=\"${5:-${PR_DIFF_GEOM_ALIGN}}\"", text)
        self.assertIn("--align \"${align}\"", text)
        self.assert_no_imgtool_pad_header(text)
        self.assertNotIn("--confirm", text)
        self.assertIn("scratch_with_geom_partition.dts", text)
        self.assertIn("offset_with_geom_partition.dts", text)
        self.assertIn("slot0_partition: partition@8000", text)
        self.assertIn("slot1_partition: partition@108000", text)
        self.assertIn("slot1_partition: partition@78000", text)
        self.assertIn("reg = <0x108000 0x38000>;", text)
        self.assertIn("scratch_partition: partition@d0000", text)
        self.assertIn("storage_partition: partition@f8000", text)
        self.assertIn("scratch_partition: partition@120000", text)
        self.assertIn("storage_partition: partition@140000", text)
        self.assertIn("MCUBOOT_BOOT_MAX_ALIGN=${PR_DIFF_GEOM_ALIGN}", text)
        self.assertIn("\"${ASSETS_DIR}/zephyr_slot1_max.bin\" \"8\"", text)
        self.assertIn("return (slot_size - 0x200 - geom_trailer_reserve - geom_sign_overhead) & ~0x1F", text)
        self.assertIn("\"0x18000\"", text)
        self.assertIn("zephyr_head_scratch_stm32f4_pr2206_slot1.bin", text)
        self.assertIn("zephyr_slot1_offset_geom_full_offsetslot.bin", text)
        self.assertIn("CONFIG_MINIMAL_LIBC=y", text)
        self.assertIn("CONFIG_PICOLIBC=n", text)
        self.assertIn("\"${ASSETS_DIR}/zephyr_head_scratch_stm32f4_pr2206_slot0.bin\" \"\" \"32\"", text)
        self.assertIn("\"${ASSETS_DIR}/zephyr_head_scratch_stm32f4_pr2206_slot1.bin\" \"36864\" \"32\"", text)
        self.assertIn('restore_mcuboot_module_yml', text)
        self.assertIn('patch_mcuboot_module_yml', text)
        self.assertIn("west_projects=(zephyr mcuboot hal_nordic hal_stm32 cmsis)", text)
        self.assertIn('update --narrow -o=--depth=1 "${west_projects[@]}"', text)
        self.assertIn('fetch --quiet mcu-tools "+refs/pull/${pr}/head:refs/pull/${pr}"', text)

    def test_head_matrix_script_signs_pr2206_head_images_with_align_32(self) -> None:
        text = HEAD_MATRIX_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("f84b9d3fd019fb1945e532924bee7a9c03c77373", text)
        self.assertIn("git -C \"${MCUBOOT_REPO}\" restore --worktree", text)
        self.assertIn("-DCONFIG_BOOTLOADER_SRAM_SIZE=64", text)
        self.assertIn("-DCONFIG_WARN_DEPRECATED=n", text)
        self.assertIn("-DCONFIG_USE_SEGGER_RTT=n", text)
        self.assertIn("-DCONFIG_MINIMAL_LIBC=y", text)
        self.assertIn("-DCONFIG_PICOLIBC=n", text)
        self.assertIn('local align="${6:-8}"', text)
        self.assertIn('--align "${align}"', text)
        self.assertIn('slot1_partition: partition@80000', text)
        self.assertIn('reg = <0x20000 0x60000>;', text)
        self.assertIn('sign_image "offset_stm32f4" "0x60000" "1.0.0+0" "zephyr_head_offset_stm32f4_slot0.bin"', text)
        self.assertIn(
            'sign_image "offset_stm32f4" "0x60000" "1.1.0+0" "zephyr_head_offset_stm32f4_slot1.bin" "36864"',
            text,
        )
        self.assertIn("zephyr_head_offset_stm32f4_slot1_offsetslot.bin", text)
        self.assertIn(
            'sign_image "scratch_stm32f4_pr2206" "0x18000" "1.0.0+0" "zephyr_head_scratch_stm32f4_pr2206_slot0.bin" "" "32"',
            text,
        )
        self.assertIn(
            'sign_image "scratch_stm32f4_pr2206" "0x18000" "1.1.0+0" "zephyr_head_scratch_stm32f4_pr2206_slot1.bin" "36864" "32"',
            text,
        )

    def test_matrix_scripts_copy_the_shared_nrf52_scratch_overlay(self) -> None:
        import tempfile

        source = SCRIPTS / "mcuboot_nrf52_scratch.dts"
        bootstrap = SCRIPT.read_text(encoding="utf-8")
        head = HEAD_MATRIX_SCRIPT.read_text(encoding="utf-8")
        start = head.index("# --- DTS overlays ---")
        end = head.index("# nrf52840dk small-slot move overlay", start)
        steps = "\n".join((
            self._extract_bash_function(bootstrap, "write_nrf52_pr2214_overlay"),
            self._extract_bash_function(bootstrap, "write_nrf52_pr_differential_overlays"),
            "write_nrf52_pr_differential_overlays",
            head[start:end],
        ))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # An identical inline copy would also pass the first comparison.
            edited = root / source.name
            edited.write_bytes(source.read_bytes() + b"\n")
            for overlay in (source, edited):
                with self.subTest(source=overlay):
                    subprocess.run(
                        ["bash", "-euo", "pipefail", "-c", steps],
                        cwd=root,
                        env={
                            **os.environ,
                            "SCRIPT_DIR": str(overlay.parent),
                            "GENERATED_DIR": tmp,
                            "OVERLAY_DIR": tmp,
                        },
                        check=True,
                    )
                    for name in ("scratch_with_code_partition.dts", "nrf52_scratch.dts"):
                        self.assertEqual((root / name).read_bytes(), overlay.read_bytes(), name)

    def test_head_matrix_stm32f4_scratch_layout_is_mirrored_and_sector_aligned(self) -> None:
        text = HEAD_MATRIX_SCRIPT.read_text(encoding="utf-8")
        expected_dts = (
            'reg = <0x0 0x08000>;',
            'slot0_partition: partition@8000',
            'reg = <0x08000 0x38000>;',
            'slot1_partition: partition@108000',
            'reg = <0x108000 0x38000>;',
            'scratch_partition: partition@40000',
            'reg = <0x40000 0x20000>;',
            'storage_partition: partition@60000',
            'reg = <0x60000 0xA0000>;',
        )
        for snippet in expected_dts:
            with self.subTest(snippet=snippet):
                self.assertIn(snippet, text)
        self.assertIn(
            'sign_image "scratch_stm32f4" "0x38000" "1.0.0+0" "zephyr_head_scratch_stm32f4_mirrored_slot0.bin"',
            text,
        )
        self.assertIn(
            'sign_image "scratch_stm32f4" "0x38000" "1.1.0+0" "zephyr_head_scratch_stm32f4_mirrored_slot1.bin" "36864"',
            text,
        )
        self.assertNotIn('reg = <0x20000 0x58000>;', text)
        self.assertNotIn('reg = <0x78000 0x58000>;', text)

        for name in (
            "mcuboot_head_scratch_stm32f4_upgrade.yaml",
            "mcuboot_head_scratch_stm32f4_fast_upgrade.yaml",
        ):
            with self.subTest(profile=name):
                profile = yaml.safe_load((ROOT / "profiles" / name).read_text(encoding="utf-8"))
                self.assertEqual(
                    profile["memory"]["slots"],
                    {
                        "exec": {"base": 0x08008000, "size": 0x38000},
                        "staging": {"base": 0x08108000, "size": 0x38000},
                    },
                )
                self.assertEqual(
                    profile["memory"]["erase_regions"],
                    [
                        {"base": 0x08000000, "size": 0x10000, "sector_size": 0x4000},
                        {"base": 0x08010000, "size": 0x10000, "sector_size": 0x10000},
                        {"base": 0x08020000, "size": 0xE0000, "sector_size": 0x20000},
                        {"base": 0x08100000, "size": 0x10000, "sector_size": 0x4000},
                        {"base": 0x08110000, "size": 0x10000, "sector_size": 0x10000},
                        {"base": 0x08120000, "size": 0xE0000, "sector_size": 0x20000},
                    ],
                )
                self.assertEqual(
                    profile["memory"]["postmortem_partitions"],
                    [{"name": "scratch", "base": 0x08040000, "size": 0x20000}],
                )
                self.assertIn("Mirrored-bank non-uniform sectors", profile["description"])
                self.assertEqual(profile["success_criteria"]["marker_address"], 0x08008014)
                self.assertTrue(
                    profile["images"]["exec"].endswith(
                        "zephyr_head_scratch_stm32f4_mirrored_slot0.bin"
                    )
                )
                self.assertTrue(
                    profile["images"]["staging"].endswith(
                        "zephyr_head_scratch_stm32f4_mirrored_slot1.bin"
                    )
                )

    def test_head_matrix_signs_with_application_rom_start_offset(self) -> None:
        text = HEAD_MATRIX_SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("--header-size 0x200", text)
        self.assertIn("s/^CONFIG_ROM_START_OFFSET=//p", text)
        self.assertIn('local app_config="${BUILD_TMP}/hello_${name}/zephyr/.config"', text)
        self.assertIn('header_size="$(app_rom_start_offset "${app_config}")"', text)
        self.assertRegex(
            text,
            re.compile(
                r'"\$\{IMGTOOL_PY\}" sign[\s\S]*?--header-size "\$\{header_size\}"[\s\S]*?'
                r'check_mcuboot_image_vectors\.py" \\\n\s+--image "\$\{out\}" '
                r'--app-config "\$\{app_config\}"'
            ),
        )

    def test_zero_day_matrix_assets_are_rebuilt_and_uploaded(self) -> None:
        workflow = yaml.safe_load(
            (ROOT / ".github" / "workflows" / "mcuboot-head-zero-day.yml").read_text(
                encoding="utf-8"
            )
        )
        upload = next(
            step
            for step in workflow["jobs"]["build"]["steps"]
            if step.get("name") == "Upload current-head assets"
        )
        upload_globs = [
            line.strip() for line in upload["with"]["path"].splitlines() if line.strip()
        ]
        text = HEAD_MATRIX_SCRIPT.read_text(encoding="utf-8")
        produced = {
            "oss_mcuboot_head_{}.elf".format(name)
            for name in re.findall(r'^build_mcuboot "([a-z0-9_]+)"', text, re.M)
        }
        produced |= set(
            re.findall(r'^sign_image "[^"]+" "[^"]+" "[^"]+" "([^"]+\.bin)"', text, re.M)
        )
        produced |= set(
            re.findall(
                r'^make_offset_slot_image \\\n\s+"[^"]+" \\\n\s+"\$\{ASSETS_DIR\}/([^"]+)"',
                text,
                re.M,
            )
        )

        matrix = workflow["jobs"]["sweep"]["strategy"]["matrix"]["include"]
        self.assertTrue(matrix)
        for entry in matrix:
            profile = load_profile(ROOT / entry["profile"])
            for asset in (profile.bootloader_elf, *profile.images.values()):
                with self.subTest(profile=entry["profile"], asset=asset):
                    # A sweep asset that the build never rewrites would fall back
                    # to the stale tracked copy without any error.
                    self.assertIn(Path(asset).name, produced)
                    self.assertTrue(
                        any(fnmatch.fnmatch(asset, pattern) for pattern in upload_globs),
                        asset,
                    )

    def test_best_first_head_assets_retain_and_preflight_function_dwarf(self) -> None:
        head_matrix = HEAD_MATRIX_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("move_nrf52|scratch_nrf52|offset_nrf52", head_matrix)
        self.assertNotIn("CONFIG_DEBUG_INFO", head_matrix)
        self.assertIn(
            '"${IMGTOOL_PYTHON}" "${SCRIPT_DIR}/chain_corpus_symbols.py" '
            '"${out_elf}" </dev/null',
            head_matrix,
        )
        self.assertRegex(
            head_matrix,
            re.compile(
                r'if \[\[ "\$\{chain_corpus_asset\}" == "true" \]\]; then[\s\S]*?'
                r'chain_corpus_symbols\.py[\s\S]*?else[\s\S]*?'
                r'"\$\{STRIP_BIN\}" -g "\$\{out_elf\}"'
            ),
        )

        workflow = yaml.safe_load(
            (ROOT / ".github" / "workflows" / "mcuboot-head-zero-day.yml").read_text(
                encoding="utf-8"
            )
        )
        steps = workflow["jobs"]["build"]["steps"]
        preflight_index = next(
            index
            for index, step in enumerate(steps)
            if step.get("name") == "Preflight deep-search DWARF assets"
        )
        upload_index = next(
            index
            for index, step in enumerate(steps)
            if step.get("name") == "Upload current-head assets"
        )
        self.assertLess(preflight_index, upload_index)
        preflight = steps[preflight_index]["run"]
        for algorithm in ("move", "scratch", "offset"):
            self.assertIn(
                f"oss_mcuboot_head_{algorithm}_nrf52.elf",
                preflight,
            )
        self.assertIn("scripts/chain_corpus_symbols.py", preflight)
        self.assertIn("</dev/null", preflight)

    def test_upgrade_differential_profiles_hash_exec_slot(self) -> None:
        for relpath in PR_DIFFERENTIAL_PROFILES:
            with self.subTest(profile=relpath):
                profile = yaml.safe_load((ROOT / "profiles" / relpath).read_text(encoding="utf-8"))
                success = profile.get("success_criteria", {})
                if success.get("expected_image") == "staging":
                    self.assertEqual(success.get("image_hash_slot"), "exec")

    def test_pr_differential_profiles_load_and_reference_existing_assets(self) -> None:
        bootstrap_matrix = (ROOT / "scripts" / "bootstrap_mcuboot_matrix_assets.sh").read_text(encoding="utf-8")
        head_matrix = (ROOT / "scripts" / "build_mcuboot_head_matrix.sh").read_text(encoding="utf-8")
        generated_assets = {
            "results/oss_validation/assets/zephyr_head_scratch_stm32f4_pr2206_slot0.bin",
            "results/oss_validation/assets/zephyr_head_scratch_stm32f4_pr2206_slot1.bin",
        }
        for relpath in PR_DIFFERENTIAL_PROFILES:
            profile_path = ROOT / "profiles" / relpath
            with self.subTest(profile=relpath):
                profile = load_profile(profile_path)
                self.assertTrue((ROOT / profile.bootloader_elf).exists(), profile.bootloader_elf)
                for image_key in ("exec", "staging"):
                    image_path = profile.images[image_key]
                    asset_path = ROOT / image_path
                    if asset_path.exists():
                        continue
                    self.assertIn(image_path, generated_assets)
                    asset_name = Path(image_path).name
                    self.assertTrue(
                        asset_name in bootstrap_matrix or asset_name in head_matrix,
                        image_path,
                    )

    def test_head_matrix_uses_bootstrap_public_mcuboot_remote(self) -> None:
        bootstrap = (ROOT / "scripts" / "bootstrap_mcuboot_matrix_assets.sh").read_text(
            encoding="utf-8"
        )
        head_matrix = (ROOT / "scripts" / "build_mcuboot_head_matrix.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('MCUBOOT_REMOTE="${MCUBOOT_REMOTE:-upstream}"', head_matrix)
        self.assertIn("remote add upstream", bootstrap)
        self.assertIn("https://github.com/mcu-tools/mcuboot.git", bootstrap)
        self.assertIn('rev-parse FETCH_HEAD', head_matrix)
        self.assertIn('checkout --quiet --detach "${MCUBOOT_FETCHED_COMMIT}"', head_matrix)
        self.assertIn("ZEPHYR_MAJOR", head_matrix)
        self.assertIn("ZEPHYR_MAJOR < 4", head_matrix)

    def test_bootstrap_supports_current_head_without_historical_builds(self) -> None:
        bootstrap = (ROOT / "scripts" / "bootstrap_mcuboot_matrix_assets.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('BOOTSTRAP_SCOPE="${MCUBOOT_BOOTSTRAP_SCOPE:-full}"', bootstrap)
        self.assertIn('if [[ "${BOOTSTRAP_SCOPE}" == "head" ]]', bootstrap)
        self.assertIn('if [[ "${BOOTSTRAP_SCOPE}" == "full" ]]', bootstrap)
        self.assertIn('"${ASSETS_DIR}/zephyr_head_commit.txt"', bootstrap)
        self.assertIn("west_projects+=(cmsis_6)", bootstrap)

    def test_bootstrap_rejects_unknown_scope_before_mutating_workspace(self) -> None:
        proc = subprocess.run(
            [str(SCRIPT)],
            cwd=ROOT,
            env={**os.environ, "MCUBOOT_BOOTSTRAP_SCOPE": "unknown"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("must be 'full' or 'head'", proc.stderr)

    def test_script_builds_stm32f4_move_slot_images_from_rom_start_offset(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("app_rom_start_offset()", text)
        self.assertIn("CONFIG_ROM_START_OFFSET=", text)
        self.assertIn('header_size="$(app_rom_start_offset "${app_config}")"', text)
        self.assertIn('--header-size "${header_size}"', text)
        self.assertIn("write_stm32f4_move_overlays()", text)
        self.assertIn("build_shared_stm32f4_move_test_app()", text)
        self.assertIn("build_stm32f4_move_images()", text)
        self.assertIn("stm32f4_disco", text)
        self.assertIn('"${ASSETS_DIR}/zephyr_stm32f4_slot0.bin"', text)
        self.assertIn('"${ASSETS_DIR}/zephyr_stm32f4_slot1.bin"', text)
        for name, expected_ver in (
            ("zephyr_stm32f4_slot0.bin", (1, 0, 0, 0)),
            ("zephyr_stm32f4_slot1.bin", (2, 0, 0, 0)),
        ):
            data = (ASSETS / name).read_bytes()
            magic, _load, hdr_size, _prot, _img_size, _flags, maj, minor, rev, build = (
                struct.unpack_from("<IIHHIIBBHI", data, 0)
            )
            self.assertEqual(magic, 0x96F3B83D)
            self.assertEqual(hdr_size, 0x200)
            self.assertEqual((maj, minor, rev, build), expected_ver)
            sp, reset = struct.unpack_from("<II", data, hdr_size)
            self.assertTrue(0x20000000 < sp <= 0x20040000, f"{name}: sp=0x{sp:08x}")
            self.assertTrue(0x08020200 <= reset < 0x08080000, f"{name}: reset=0x{reset:08x}")
            self.assertEqual(reset & 1, 1)

    def test_pr_differential_assets_are_tracked(self) -> None:
        tracked = subprocess.check_output(
            ["git", "ls-files", "results/oss_validation/assets"],
            cwd=ROOT,
            text=True,
        ).splitlines()
        tracked_set = set(tracked)
        for relpath in (
            "results/oss_validation/assets/oss_mcuboot_pr3011_move_broken.elf",
            "results/oss_validation/assets/oss_mcuboot_pr3011_move_broken_commit.txt",
            "results/oss_validation/assets/oss_mcuboot_pr3011_move_fixed.elf",
            "results/oss_validation/assets/oss_mcuboot_pr3011_move_fixed_commit.txt",
            "results/oss_validation/assets/oss_mcuboot_pr3011_offset_broken.elf",
            "results/oss_validation/assets/oss_mcuboot_pr3011_offset_broken_commit.txt",
            "results/oss_validation/assets/oss_mcuboot_pr3011_offset_fixed.elf",
            "results/oss_validation/assets/oss_mcuboot_pr3011_offset_fixed_commit.txt",
            "results/oss_validation/assets/zephyr_pr3011_offset_6k_slot0.bin",
            "results/oss_validation/assets/zephyr_pr3011_offset_6k_slot1.bin",
            "results/oss_validation/assets/oss_mcuboot_pr2206_scratch_geom_broken.elf",
            "results/oss_validation/assets/oss_mcuboot_pr2206_scratch_geom_broken_commit.txt",
            "results/oss_validation/assets/oss_mcuboot_pr2206_scratch_geom_fixed.elf",
            "results/oss_validation/assets/oss_mcuboot_pr2206_scratch_geom_fixed_commit.txt",
            "results/oss_validation/assets/zephyr_slot1_scratch_geom_pr2206.bin",
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_geom_broken.elf",
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_geom_broken_commit.txt",
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_geom_fixed.elf",
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_geom_fixed_commit.txt",
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_nrf52_broken.elf",
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_nrf52_broken_commit.txt",
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_nrf52_fixed.elf",
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_nrf52_fixed_commit.txt",
            "results/oss_validation/assets/zephyr_slot1_pr2214_swap_0x74000_offsetslot.bin",
            "results/oss_validation/assets/zephyr_head_offset_stm32f4_slot0.bin",
            "results/oss_validation/assets/zephyr_head_offset_stm32f4_slot1.bin",
            "results/oss_validation/assets/zephyr_head_offset_stm32f4_slot1_offsetslot.bin",
            "results/oss_validation/assets/zephyr_slot0_padded.bin",
            "results/oss_validation/assets/zephyr_slot1_padded.bin",
            "results/oss_validation/assets/zephyr_slot1_max.bin",
            "results/oss_validation/assets/zephyr_slot1_offset_geom_full.bin",
            "results/oss_validation/assets/zephyr_slot1_offset_geom_full_offsetslot.bin",
        ):
            self.assertIn(relpath, tracked_set)
        for retired in (
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_broken.elf",
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_fixed.elf",
        ):
            self.assertNotIn(retired, tracked_set)
            self.assertFalse((ROOT / retired).exists())

    def test_scoped_stm32f4_differential_builds_write_the_shared_slot0(self) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        for function, next_function in (
            ("build_pr2214_offset_geom_images()", "build_pr2214_offset_geom_elfs()"),
            ("build_pr2206_scratch_geom_images()", "build_pr2206_scratch_geom_elfs()"),
        ):
            with self.subTest(function=function):
                body = text.split(function, 1)[1].split(next_function, 1)[0]
                self.assertIn(
                    '"${ASSETS_DIR}/zephyr_head_scratch_stm32f4_pr2206_slot0.bin"',
                    body,
                )

    def test_pr3011_move_profiles_cover_exact_fixup_revert_windows(self) -> None:
        broken = yaml.safe_load(
            (ROOT / "profiles" / "mcuboot_pr3011_move_broken.yaml").read_text(
                encoding="utf-8"
            )
        )
        fixed = yaml.safe_load(
            (ROOT / "profiles" / "mcuboot_pr3011_move_fixed.yaml").read_text(
                encoding="utf-8"
            )
        )

        self.assertEqual(
            broken["bootloader"]["elf"],
            "results/oss_validation/assets/oss_mcuboot_pr3011_move_broken.elf",
        )
        self.assertEqual(
            fixed["bootloader"]["elf"],
            "results/oss_validation/assets/oss_mcuboot_pr3011_move_fixed.elf",
        )
        self.assertEqual(
            broken["fault_sweep"]["phase2_fault"]["pairs"],
            [[2, p2] for p2 in range(6, 13)]
            + [[p1, p2] for p1 in range(3, 6) for p2 in range(7)],
        )
        self.assertEqual(
            fixed["fault_sweep"]["phase2_fault"]["pairs"],
            [[p1, p2] for p1 in range(2, 6) for p2 in range(6, 13)],
        )
        self.assertTrue(broken["expect"]["should_find_issues"])
        self.assertFalse(fixed["expect"]["should_find_issues"])
        self.assertTrue(broken["skip_self_test"])
        self.assertTrue(fixed["skip_self_test"])

        for name, commit in (
            ("broken", "cf36068c20053e9802df72096e3f1600ab9af5a0"),
            ("fixed", "e7114f7b6251830b3d39a1d6fae53b3cc9fa74b3"),
        ):
            commit_path = ASSETS / f"oss_mcuboot_pr3011_move_{name}_commit.txt"
            self.assertEqual(commit_path.read_text(encoding="utf-8").strip(), commit)

    def test_pr3011_move_state_search_profiles_preserve_recovery_erase_coverage(
        self,
    ) -> None:
        for name in ("broken", "fixed"):
            with self.subTest(profile=name):
                profile = load_profile(
                    ROOT
                    / "profiles"
                    / f"mcuboot_pr3011_move_{name}_state_search.yaml",
                    strict=True,
                )
                self.assertEqual(
                    profile.platform,
                    "platforms/cortex_m4_flash_fast.repl",
                )
                self.assertEqual(profile.flash_backend, "faultFlash")
                self.assertEqual(
                    profile.fault_sweep.phase2_fault.fault_types,
                    ["power_loss", "interrupted_erase"],
                )

    def test_pr3011_offset_profiles_cover_issue_3010_pair(self) -> None:
        profiles = {
            name: yaml.safe_load(
                (ROOT / "profiles" / f"mcuboot_pr3011_offset_{name}.yaml").read_text(
                    encoding="utf-8"
                )
            )
            for name in ("broken", "fixed")
        }

        for name, profile in profiles.items():
            with self.subTest(profile=name):
                self.assertEqual(
                    profile["bootloader"]["elf"],
                    f"results/oss_validation/assets/oss_mcuboot_pr3011_offset_{name}.elf",
                )
                self.assertEqual(
                    profile["fault_sweep"]["phase2_fault"],
                    {
                        "enabled": True,
                        "fault_types": ["interrupted_erase"],
                        "pairs": [[484, 3]],
                    },
                )
                self.assertEqual(profile["fault_sweep"]["phase2_time_slice"], "0.005")
                self.assertEqual(
                    profile["images"],
                    {
                        "exec": "results/oss_validation/assets/zephyr_pr3011_offset_6k_slot1.bin",
                        "staging": "results/oss_validation/assets/zephyr_pr3011_offset_6k_slot0.bin",
                    },
                )
                self.assertTrue(profile["skip_self_test"])

                elf = ELFFile(io.BytesIO((ROOT / profile["bootloader"]["elf"]).read_bytes()))
                symbol_names = {
                    symbol.name
                    for section in elf.iter_sections()
                    if isinstance(section, SymbolTableSection)
                    for symbol in section.iter_symbols()
                }
                self.assertIn("assert_post_action", symbol_names)

        self.assertTrue(profiles["broken"]["expect"]["should_find_issues"])
        self.assertFalse(profiles["fixed"]["expect"]["should_find_issues"])
        for name, commit in (
            ("broken", "725d63c9d5bc1bb572d802e7a768daf504186daf"),
            ("fixed", "e7114f7b6251830b3d39a1d6fae53b3cc9fa74b3"),
        ):
            commit_path = ASSETS / f"oss_mcuboot_pr3011_offset_{name}_commit.txt"
            self.assertEqual(commit_path.read_text(encoding="utf-8").strip(), commit)

    def test_pr2214_geom_profiles_use_geom_offset_elfs(self) -> None:
        broken = yaml.safe_load(
            (ROOT / "profiles" / "mcuboot_pr2214_offset_geom_broken.yaml").read_text(encoding="utf-8")
        )
        fixed = yaml.safe_load(
            (ROOT / "profiles" / "mcuboot_pr2214_offset_geom_fixed.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(
            broken["bootloader"]["elf"],
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_geom_broken.elf",
        )
        self.assertEqual(
            fixed["bootloader"]["elf"],
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_geom_fixed.elf",
        )
        self.assertEqual(broken["platform"], "platforms/stm32f4.repl")
        self.assertEqual(fixed["platform"], "platforms/stm32f4.repl")
        self.assertEqual(broken["bootloader"]["entry"], 0x08000000)
        self.assertEqual(fixed["bootloader"]["entry"], 0x08000000)
        self.assertEqual(broken["memory"]["slots"]["exec"], {"base": 0x08008000, "size": 0x18000})
        self.assertEqual(fixed["memory"]["slots"]["exec"], {"base": 0x08008000, "size": 0x18000})
        self.assertEqual(broken["memory"]["slots"]["staging"], {"base": 0x08108000, "size": 0x38000})
        self.assertEqual(fixed["memory"]["slots"]["staging"], {"base": 0x08108000, "size": 0x38000})
        self.assertEqual(
            broken["images"]["exec"], "results/oss_validation/assets/zephyr_head_scratch_stm32f4_pr2206_slot0.bin"
        )
        self.assertEqual(
            fixed["images"]["exec"], "results/oss_validation/assets/zephyr_head_scratch_stm32f4_pr2206_slot0.bin"
        )
        self.assertEqual(
            broken["images"]["staging"], "results/oss_validation/assets/zephyr_slot1_offset_geom_full_offsetslot.bin"
        )
        self.assertEqual(
            fixed["images"]["staging"], "results/oss_validation/assets/zephyr_slot1_offset_geom_full_offsetslot.bin"
        )
        full_bytes = (ASSETS / "zephyr_slot1_offset_geom_full.bin").read_bytes()
        offset_bytes = (ASSETS / "zephyr_slot1_offset_geom_full_offsetslot.bin").read_bytes()
        self.assertEqual(len(full_bytes), 0x8000)
        self.assertEqual(offset_bytes[:0x4000], b"\xff" * 0x4000)
        self.assertEqual(offset_bytes[0x4000:], full_bytes)
        sp, reset = struct.unpack_from("<II", full_bytes, 0x200)
        self.assertTrue(0x20000000 < sp <= 0x20040000, f"sp=0x{sp:08x}")
        self.assertTrue(0x08008200 <= reset < 0x08020000, f"reset=0x{reset:08x}")
        for profile in (broken, fixed):
            self.assertEqual(
                profile["update_trigger"],
                {"type": "mcuboot_trailer_magic", "slot": "staging", "max_align": 32},
            )
            self.assertNotIn("pre_boot_state", profile)
            self.assertEqual(
                profile["success_criteria"],
                {"vtor_in_slot": "exec", "marker_address": 0x08008014, "marker_value": 0x00000102},
            )
        self.assertEqual(broken["fault_sweep"]["max_writes"], 0)
        self.assertEqual(fixed["fault_sweep"]["max_writes"], "auto")
        self.assertNotIn("quick_use_heuristic", broken["fault_sweep"])
        self.assertNotIn("quick_use_heuristic", fixed["fault_sweep"])
        self.assertEqual(broken["expect"]["control_outcome"], "wrong_image")
        self.assertTrue(broken["expect"]["allow_control_only_issues"])
        self.assertNotIn("mode", broken["expect"])
        self.assertEqual(fixed["expect"]["control_outcome"], "success")
        self.assertNotIn("mode", fixed["expect"])
        self.assertFalse(broken.get("skip_self_test", False))
        self.assertFalse(fixed.get("skip_self_test", False))

    def test_pr2214_offset_profiles_use_nrf52_sector_plus_one_layout(self) -> None:
        broken = yaml.safe_load((ROOT / "profiles" / "mcuboot_pr2214_offset_broken.yaml").read_text(encoding="utf-8"))
        fixed = yaml.safe_load((ROOT / "profiles" / "mcuboot_pr2214_offset_fixed.yaml").read_text(encoding="utf-8"))
        self.assertEqual(
            broken["bootloader"]["elf"],
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_nrf52_broken.elf",
        )
        self.assertEqual(
            fixed["bootloader"]["elf"],
            "results/oss_validation/assets/oss_mcuboot_pr2214_offset_nrf52_fixed.elf",
        )
        for profile in (broken, fixed):
            self.assertEqual(profile["platform"], "platforms/cortex_m4_flash_fast.repl")
            self.assertEqual(profile["bootloader"]["entry"], 0x00000000)
            self.assertEqual(profile["memory"]["slots"]["exec"], {"base": 0x0000C000, "size": 0x75000})
            self.assertEqual(profile["memory"]["slots"]["staging"], {"base": 0x00081000, "size": 0x76000})
            self.assertEqual(
                profile["images"]["staging"],
                "results/oss_validation/assets/zephyr_slot1_pr2214_swap_0x74000_offsetslot.bin",
            )
            self.assertEqual(profile["update_trigger"], {"type": "mcuboot_trailer_magic", "slot": "staging"})
            self.assertNotIn("pre_boot_state", profile)
            self.assertEqual(
                profile["success_criteria"],
                {"vtor_in_slot": "exec", "marker_address": 0x0000C014, "marker_value": 0x00000201},
            )
        self.assertEqual(broken["expect"]["control_outcome"], "wrong_image")
        self.assertTrue(broken["expect"]["allow_control_only_issues"])
        self.assertEqual(fixed["expect"]["control_outcome"], "success")
        self.assertFalse(broken.get("skip_self_test", False))
        self.assertFalse(fixed.get("skip_self_test", False))
        # The broken revision never moves image data, so its campaign is the
        # control boot alone; the fixed revision sweeps the full swap.
        self.assertEqual(broken["fault_sweep"]["max_writes"], 0)
        self.assertEqual(fixed["fault_sweep"]["max_writes"], "auto")

    @staticmethod
    def _evaluate_pr2214_swap_offset_boundary(
        *,
        swap_size: int,
        prefix_bytes: int,
        sector0_size: int,
        primary_sector_sizes: tuple[int, ...],
        secondary_sector_sizes: tuple[int, ...],
        trailer_size: int,
    ) -> dict[str, int | bool]:
        """Model MCUboot PR #2214 find_last_idx + swap_run + validation limits.

        Mirrors ``boot/bootutil/src/swap_offset.c`` at ``429e2fea`` (broken) and
        ``90fd59d2`` (fixed) and ``bootutil_max_image_size`` in
        ``boot/bootutil/src/bootutil_misc.c``.
        """
        if swap_size <= 0:
            raise ValueError("swap_size must be positive")

        # find_last_idx steps by boot_img_sector_size(state, BOOT_PRIMARY_SLOT, 0).
        sectors_used = (swap_size + sector0_size - 1) // sector0_size
        broken_last_idx = sectors_used      # 429e2fea increments before break
        fixed_last_idx = sectors_used - 1   # 90fd59d2 increments after break

        # swap_run counts trailer sectors from primary_sectors - 1 using sector0_size.
        trailer_sectors = (trailer_size + sector0_size - 1) // sector0_size
        first_trailer_idx = len(primary_sector_sizes) - trailer_sectors

        def _max_image_size(sector_sizes: tuple[int, ...]) -> int:
            slot_size = sum(sector_sizes)
            status_off = slot_size - trailer_size
            off = 0
            for sz in sector_sizes:
                if off <= status_off < off + sz:
                    return off
                off += sz
            raise ValueError("boot_status_off fell outside slot geometry")

        pri_max_image_size = _max_image_size(primary_sector_sizes)
        sec_max_image_size = _max_image_size(secondary_sector_sizes)

        broken_aborts = broken_last_idx >= first_trailer_idx
        fixed_swaps = fixed_last_idx < first_trailer_idx
        sec_validation_ok = (prefix_bytes + swap_size) <= sec_max_image_size
        pri_validation_ok = swap_size <= pri_max_image_size
        return {
            "sectors_used": sectors_used,
            "broken_last_idx": broken_last_idx,
            "fixed_last_idx": fixed_last_idx,
            "first_trailer_idx": first_trailer_idx,
            "pri_max_image_size": pri_max_image_size,
            "sec_max_image_size": sec_max_image_size,
            "broken_aborts": broken_aborts,
            "fixed_swaps": fixed_swaps,
            "sec_validation_ok": sec_validation_ok,
            "pri_validation_ok": pri_validation_ok,
            "separates": (
                broken_aborts
                and fixed_swaps
                and sec_validation_ok
                and pri_validation_ok
            ),
        }

    def test_pr2214_offset_staging_image_hits_find_last_idx_boundary(self) -> None:
        # docs/mcuboot-pr2214-swap-offset.md derives these numbers.
        sector = 0x1000
        primary_sectors = 0x75000 // sector
        secondary_sectors = 0x76000 // sector
        # boot_trailer_sz(4) for MIN_SECTOR_COUNT=118, two status states per
        # sector and BOOT_MAX_ALIGN=8: 118 * 2 * 4 + 8 * 4 + 16 = 0x3E0.
        trailer_size = 118 * 2 * 4 + 8 * 4 + 16
        self.assertEqual(trailer_size, 0x3E0)

        data = (ASSETS / "zephyr_slot1_pr2214_swap_0x74000_offsetslot.bin").read_bytes()
        self.assertEqual(set(data[:sector]), {0xFF})
        magic, _load, hdr_size, protect_tlv_size, img_size = struct.unpack_from("<IIHHI", data, sector)
        self.assertEqual(magic, 0x96F3B83D)
        tlv_magic, tlv_tot = struct.unpack_from("<HH", data, sector + hdr_size + img_size + protect_tlv_size)
        self.assertEqual(tlv_magic, 0x6907)
        swap_size = hdr_size + img_size + protect_tlv_size + tlv_tot
        self.assertEqual(swap_size, 0x74000)
        self.assertEqual(len(data), sector + swap_size)
        # Version 1.2.0 is the success marker at exec base + 0x14.
        self.assertEqual(struct.unpack_from("<I", data, sector + 0x14)[0], 0x00000201)

        boundary = self._evaluate_pr2214_swap_offset_boundary(
            swap_size=swap_size,
            prefix_bytes=sector,
            sector0_size=sector,
            primary_sector_sizes=(sector,) * primary_sectors,
            secondary_sector_sizes=(sector,) * secondary_sectors,
            trailer_size=trailer_size,
        )
        self.assertEqual(boundary["first_trailer_idx"], 116)
        self.assertEqual(boundary["broken_last_idx"], 116)
        self.assertEqual(boundary["fixed_last_idx"], 115)
        self.assertTrue(boundary["broken_aborts"])  # 429e2fea aborts
        self.assertTrue(boundary["fixed_swaps"])  # 90fd59d2 swaps
        self.assertTrue(boundary["sec_validation_ok"])
        self.assertTrue(boundary["pri_validation_ok"])
        self.assertTrue(boundary["separates"])

    def test_pr2214_offset_geom_staging_image_hits_find_last_idx_boundary(self) -> None:
        # STM32F429 mirrored-bank geometry:
        #   primary (0x08008000, 0x18000): 16 KiB, 16 KiB, 64 KiB
        #   secondary (0x08108000, 0x38000): 16 KiB, 16 KiB, 64 KiB, 128 KiB
        # boot_trailer_sz(4) for BOOT_MAX_IMG_SECTORS=128, BOOT_MAX_ALIGN=32:
        #   128 * 2 * 4 + 32 * 4 + 32 = 1184 = 0x4A0.
        sector0 = 0x4000
        primary_sector_sizes = (0x4000, 0x4000, 0x10000)
        secondary_sector_sizes = (0x4000, 0x4000, 0x10000, 0x20000)
        trailer_size = 128 * 2 * 4 + 32 * 4 + 32
        self.assertEqual(trailer_size, 0x4A0)

        full_bytes = (ASSETS / "zephyr_slot1_offset_geom_full.bin").read_bytes()
        offset_bytes = (ASSETS / "zephyr_slot1_offset_geom_full_offsetslot.bin").read_bytes()
        self.assertEqual(set(offset_bytes[:sector0]), {0xFF})
        self.assertEqual(offset_bytes[sector0:], full_bytes)

        magic, _load, hdr_size, protect_tlv_size, img_size = struct.unpack_from("<IIHHI", offset_bytes, sector0)
        self.assertEqual(magic, 0x96F3B83D)
        tlv_magic, tlv_tot = struct.unpack_from(
            "<HH", offset_bytes, sector0 + hdr_size + img_size + protect_tlv_size
        )
        self.assertEqual(tlv_magic, 0x6907)
        swap_size = hdr_size + img_size + protect_tlv_size + tlv_tot
        self.assertEqual(swap_size, 0x8000)
        self.assertEqual(len(full_bytes), swap_size)
        self.assertEqual(len(offset_bytes), sector0 + swap_size)
        # Version 2.1.0 is the success marker at exec base + 0x14.
        self.assertEqual(struct.unpack_from("<I", offset_bytes, sector0 + 0x14)[0], 0x00000102)

        boundary = self._evaluate_pr2214_swap_offset_boundary(
            swap_size=swap_size,
            prefix_bytes=sector0,
            sector0_size=sector0,
            primary_sector_sizes=primary_sector_sizes,
            secondary_sector_sizes=secondary_sector_sizes,
            trailer_size=trailer_size,
        )
        self.assertEqual(boundary["first_trailer_idx"], 2)
        self.assertEqual(boundary["broken_last_idx"], 2)
        self.assertEqual(boundary["fixed_last_idx"], 1)
        self.assertEqual(boundary["pri_max_image_size"], 0x8000)
        self.assertEqual(boundary["sec_max_image_size"], 0x18000)
        self.assertTrue(boundary["broken_aborts"])  # 429e2fea aborts
        self.assertTrue(boundary["fixed_swaps"])  # 90fd59d2 swaps
        self.assertTrue(boundary["sec_validation_ok"])
        self.assertTrue(boundary["pri_validation_ok"])
        self.assertTrue(boundary["separates"])

    def test_pr2214_boundary_model_rejects_under_boundary_and_over_ceiling_drift(self) -> None:
        # nRF52840 sector+1 layout separates only for 0x73000 < swap_size <= 0x74000.
        nrf_kwargs = dict(
            prefix_bytes=0x1000,
            sector0_size=0x1000,
            primary_sector_sizes=(0x1000,) * 117,
            secondary_sector_sizes=(0x1000,) * 118,
            trailer_size=0x3E0,
        )
        under_nrf = self._evaluate_pr2214_swap_offset_boundary(swap_size=0x73000, **nrf_kwargs)
        self.assertFalse(under_nrf["broken_aborts"])
        self.assertFalse(under_nrf["separates"])

        just_in_nrf = self._evaluate_pr2214_swap_offset_boundary(swap_size=0x73001, **nrf_kwargs)
        self.assertTrue(just_in_nrf["separates"])

        over_nrf = self._evaluate_pr2214_swap_offset_boundary(swap_size=0x74001, **nrf_kwargs)
        self.assertFalse(over_nrf["fixed_swaps"])
        self.assertFalse(over_nrf["sec_validation_ok"])
        self.assertFalse(over_nrf["separates"])

        # Equal-slot nRF52840 (118 / 118 sectors) can never separate at any size.
        for candidate in (0x74000, 0x74350, 0x75150, 0x75350):
            equal = self._evaluate_pr2214_swap_offset_boundary(
                swap_size=candidate,
                prefix_bytes=0x1000,
                sector0_size=0x1000,
                primary_sector_sizes=(0x1000,) * 118,
                secondary_sector_sizes=(0x1000,) * 118,
                trailer_size=0x3E0,
            )
            self.assertFalse(equal["separates"], f"equal-slot unexpectedly separated at 0x{candidate:x}")

        # STM32F429 mirrored-bank layout separates only for 0x4000 < swap_size <= 0x8000.
        stm_kwargs = dict(
            prefix_bytes=0x4000,
            sector0_size=0x4000,
            primary_sector_sizes=(0x4000, 0x4000, 0x10000),
            secondary_sector_sizes=(0x4000, 0x4000, 0x10000, 0x20000),
            trailer_size=0x4A0,
        )
        under_stm = self._evaluate_pr2214_swap_offset_boundary(swap_size=0x4000, **stm_kwargs)
        self.assertFalse(under_stm["broken_aborts"])
        self.assertFalse(under_stm["separates"])

        over_stm = self._evaluate_pr2214_swap_offset_boundary(swap_size=0x8001, **stm_kwargs)
        self.assertFalse(over_stm["fixed_swaps"])
        self.assertFalse(over_stm["pri_validation_ok"])
        self.assertFalse(over_stm["separates"])

    def test_pr_differential_elfs_are_stripped(self) -> None:
        readelf = shutil.which("arm-none-eabi-readelf")
        if not readelf:
            self.skipTest("arm-none-eabi-readelf not installed")
        for name in (
            "oss_mcuboot_head_offset.elf",
            "oss_mcuboot_pr2199_move_broken.elf",
            "oss_mcuboot_pr2199_move_fixed.elf",
            "oss_mcuboot_pr2206_scratch_geom_broken.elf",
            "oss_mcuboot_pr2206_scratch_geom_fixed.elf",
            "oss_mcuboot_pr2214_offset_geom_broken.elf",
            "oss_mcuboot_pr2214_offset_geom_fixed.elf",
            "oss_mcuboot_pr2214_offset_nrf52_broken.elf",
            "oss_mcuboot_pr2214_offset_nrf52_fixed.elf",
        ):
            with self.subTest(elf=name):
                proc = subprocess.run(
                    [readelf, "-S", str(ASSETS / name)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotIn(".debug_", proc.stdout)
                self.assertNotIn(".zdebug_", proc.stdout)
                self.assertIn(".symtab", proc.stdout)

    def test_pr2214_profile_elfs_match_upstream_boot_swap_tables(self) -> None:
        upstream_table = (
            b"\x04\x01\x04\x03\x04\x02"  # ANY, GOOD, ANY, UNSET, ANY -> TEST
            b"\x04\x01\x04\x01\x04\x03"  # ANY, GOOD, ANY, SET, ANY -> PERM
            b"\x01\x03\x03\x04\x01\x04"  # GOOD, UNSET, UNSET, ANY, SET -> REVERT
        )
        expected_table_by_commit = {
            "429e2fea24518f178cd4d33928cb66fcb0205803": upstream_table,
            "90fd59d2f9e45c24d0833dd391dcdc932b3b1908": upstream_table,
        }
        tracked = set(
            subprocess.check_output(
                ["git", "ls-files", "results/oss_validation/assets"],
                cwd=ROOT,
                text=True,
            ).splitlines()
        )
        profile_paths = sorted((ROOT / "profiles").glob("mcuboot_pr2214_*.yaml"))
        self.assertEqual(len(profile_paths), 4)

        for profile_path in profile_paths:
            with self.subTest(profile=profile_path.name):
                raw_profile = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
                elf_rel = raw_profile["bootloader"]["elf"]
                elf_path = ROOT / elf_rel
                commit_rel = str(Path(elf_rel).with_name(f"{Path(elf_rel).stem}_commit.txt"))
                commit_path = ROOT / commit_rel

                self.assertIn(elf_rel, tracked)
                self.assertIn(commit_rel, tracked)
                self.assertTrue(elf_path.is_file(), f"missing ELF {elf_rel}")
                self.assertTrue(commit_path.is_file(), f"missing commit file {commit_rel}")

                commit_sha = commit_path.read_text(encoding="utf-8").strip()
                self.assertIn(commit_sha, expected_table_by_commit)

                elf_bytes = elf_path.read_bytes()
                self.assertIn(commit_sha[:12].encode("ascii"), elf_bytes)

                elf = ELFFile(io.BytesIO(elf_bytes))
                swap_table_bytes = None
                for section in elf.iter_sections():
                    if not isinstance(section, SymbolTableSection):
                        continue
                    symbols = section.get_symbol_by_name("boot_swap_tables")
                    if not symbols:
                        continue
                    sym = symbols[0]
                    target_sec = elf.get_section(sym["st_shndx"])
                    offset = sym["st_value"] - target_sec["sh_addr"]
                    swap_table_bytes = target_sec.data()[offset : offset + sym["st_size"]]
                    break

                self.assertIsNotNone(swap_table_bytes, f"boot_swap_tables symbol missing in {elf_rel}")
                self.assertEqual(
                    swap_table_bytes,
                    expected_table_by_commit[commit_sha],
                    f"boot_swap_tables mismatch in {elf_rel} for commit {commit_sha}",
                )

    def test_pr2206_scratch_geom_profiles_and_geometry(self) -> None:
        broken = yaml.safe_load(
            (ROOT / "profiles" / "mcuboot_pr2206_scratch_geom_broken.yaml").read_text(encoding="utf-8")
        )
        fixed = yaml.safe_load(
            (ROOT / "profiles" / "mcuboot_pr2206_scratch_geom_fixed.yaml").read_text(encoding="utf-8")
        )
        self.assertEqual(
            broken["bootloader"]["elf"],
            "results/oss_validation/assets/oss_mcuboot_pr2206_scratch_geom_broken.elf",
        )
        self.assertEqual(
            fixed["bootloader"]["elf"],
            "results/oss_validation/assets/oss_mcuboot_pr2206_scratch_geom_fixed.elf",
        )
        for profile in (broken, fixed):
            self.assertEqual(profile["platform"], "platforms/stm32f4.repl")
            self.assertEqual(profile["flash_backend"], "faultFlash")
            self.assertEqual(profile["bootloader"]["entry"], 0x08000000)
            self.assertEqual(profile["memory"]["write_granularity"], 4)
            self.assertEqual(profile["memory"]["slots"]["exec"], {"base": 0x08008000, "size": 0x18000})
            self.assertEqual(profile["memory"]["slots"]["staging"], {"base": 0x08108000, "size": 0x18000})
            self.assertEqual(
                profile["memory"]["postmortem_partitions"],
                [{"name": "scratch", "base": 0x08120000, "size": 0x20000}],
            )
            self.assertEqual(
                profile["images"]["exec"],
                "results/oss_validation/assets/zephyr_slot1_scratch_geom_pr2206.bin",
            )
            self.assertEqual(
                profile["images"]["staging"],
                "results/oss_validation/assets/zephyr_head_scratch_stm32f4_pr2206_slot0.bin",
            )
            self.assertEqual(
                profile["pre_boot_state"],
                [
                    {"address": 0x0801FFF0, "u32": 0xE12D0020},
                    {"address": 0x0801FFF4, "u32": 0x0B41295D},
                    {"address": 0x0801FFF8, "u32": 0x9C67778D},
                    {"address": 0x0801FFFC, "u32": 0x8A1F0F11},
                    {"address": 0x0801FFA0, "u32": 0xFFFFFF01},
                ],
            )
            self.assertEqual(
                profile["success_criteria"],
                {
                    "vtor_in_slot": "exec",
                    "marker_address": 0x08008014,
                    "marker_value": 0x00000001,
                    "image_hash": True,
                    "image_hash_slot": "exec",
                    "expected_image": "staging",
                },
            )
            self.assertEqual(profile["fault_sweep"]["fault_types"], ["power_loss", "swap_progress"])
            self.assertFalse(profile.get("skip_self_test", False))

        # Verify PR #2206 multi-sector align-32 trailer spill geometry:
        # write_sz=4, BOOT_MAX_ALIGN=32, BOOT_MAX_IMG_SECTORS=5450:
        # boot_trailer_sz(4) = 5450 * 3 * 4 + 32 * 4 + 32 = 0x10018, spilling
        # 0x18 bytes into sector 1 (0x4000..0x8000) above 64 KiB sector 2.
        slot_size = 0x18000
        trailer_sz = 5450 * 3 * 4 + 32 * 4 + 32
        self.assertEqual(trailer_sz, 0x10018)
        slot_trailer_off = slot_size - trailer_sz
        self.assertEqual(slot_trailer_off, 0x7FE8)
        scratch_trailer_sz = 3 * 4 + 32 * 4 + 32
        self.assertEqual(scratch_trailer_sz, 0xAC)
        trailer_padding = scratch_trailer_sz - (0x8000 - slot_trailer_off)
        max_image_size_fixed = slot_trailer_off - trailer_padding
        self.assertEqual(max_image_size_fixed, 0x7F54)

        img_bytes = (ASSETS / "zephyr_slot1_scratch_geom_pr2206.bin").read_bytes()
        magic, _load, hdr_size, prot_size, img_size, _flags, maj, minor, rev, build = (
            struct.unpack_from("<IIHHIIBBHI", img_bytes, 0)
        )
        self.assertEqual(magic, 0x96F3B83D)
        self.assertEqual(hdr_size, 0x200)
        self.assertEqual(prot_size, 0)
        self.assertEqual(img_size, 0x7A00)
        self.assertEqual((maj, minor, rev, build), (2, 0, 0, 0))
        # Must extend into sector 1 (> 0x4000) while fitting under d00b11dc's
        # bootutil_max_image_size (0x7F54) so both revisions accept and revert it.
        self.assertGreater(len(img_bytes), 0x4000)
        self.assertLessEqual(len(img_bytes), max_image_size_fixed)
        sp, reset = struct.unpack_from("<II", img_bytes, hdr_size)
        self.assertTrue(0x20000000 < sp <= 0x20040000, f"sp=0x{sp:08x}")
        self.assertTrue(0x08008200 <= reset < 0x08020000, f"reset=0x{reset:08x}")
        self.assertEqual(reset & 1, 1)

        gen2_table = (
            b"\x04\x01\x04\x03\x04\x02"
            b"\x04\x01\x04\x01\x04\x03"
            b"\x01\x04\x03\x04\x01\x04"
        )
        for name, expected_sha in (
            ("oss_mcuboot_pr2206_scratch_geom_broken.elf", "66d41e73a2676beca20e26a957dbc07a9b907879"),
            ("oss_mcuboot_pr2206_scratch_geom_fixed.elf", "d00b11dc234caee267eb12376e2279ed57c35d5d"),
        ):
            with self.subTest(elf=name):
                commit_path = ASSETS / f"{Path(name).stem}_commit.txt"
                self.assertEqual(commit_path.read_text(encoding="utf-8").strip(), expected_sha)
                elf_bytes = (ASSETS / name).read_bytes()
                elf = ELFFile(io.BytesIO(elf_bytes))
                swap_table_bytes = None
                for section in elf.iter_sections():
                    if not isinstance(section, SymbolTableSection):
                        continue
                    symbols = section.get_symbol_by_name("boot_swap_tables")
                    if not symbols:
                        continue
                    sym = symbols[0]
                    target_sec = elf.get_section(sym["st_shndx"])
                    offset = sym["st_value"] - target_sec["sh_addr"]
                    swap_table_bytes = target_sec.data()[offset : offset + sym["st_size"]]
                    break
                self.assertEqual(swap_table_bytes, gen2_table)

    def test_all_tracked_mcuboot_elfs_match_upstream_swap_tables(self) -> None:
        import check_mcuboot_swap_tables as swap_check

        results = swap_check.check_assets(repo_root=ROOT)
        self.assertGreaterEqual(len(results), 25)
        for res in results:
            with self.subTest(elf=res.elf_path.name):
                self.assertTrue(res.ok, res.message)
                self.assertEqual(res.location, ".symtab", res.message)

    @staticmethod
    def _extract_bash_function(script_text: str, func_name: str) -> str:
        lines = script_text.splitlines()
        prefix = f"{func_name}() {{"
        for idx, line in enumerate(lines):
            if line.startswith(prefix):
                if line.rstrip().endswith("}"):
                    return line
                for end_idx in range(idx + 1, len(lines)):
                    if lines[end_idx] == "}":
                        return "\n".join(lines[idx : end_idx + 1])
                raise AssertionError(f"unterminated bash function {func_name}")
        raise AssertionError(f"bash function {func_name} not found")

    def test_head_matrix_refuses_truncation_and_pads_small_slot1_images(self) -> None:
        import tempfile
        import uuid

        proc = subprocess.run(
            ["bash", "-n", str(HEAD_MATRIX_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

        text = HEAD_MATRIX_SCRIPT.read_text(encoding="utf-8")
        extracted_funcs = "\n\n".join(
            self._extract_bash_function(text, fn)
            for fn in ("msg", "require_file", "app_rom_start_offset", "sign_image")
        )

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            build_tmp = tmp / "build"
            assets_dir = tmp / "assets"
            mcuboot_repo = tmp / "mcuboot"
            scripts_dir = tmp / "scripts"
            for d in (build_tmp, assets_dir, mcuboot_repo, scripts_dir):
                d.mkdir(parents=True, exist_ok=True)
            (mcuboot_repo / "root-rsa-2048.pem").write_text("dummy-key\n", encoding="utf-8")

            fake_imgtool = tmp / "fake_imgtool.py"
            fake_imgtool.write_text(
                "import pathlib, sys\n"
                "assert sys.argv[1] == 'sign', sys.argv\n"
                "src, dst = pathlib.Path(sys.argv[-2]), pathlib.Path(sys.argv[-1])\n"
                "dst.write_bytes(src.read_bytes())\n",
                encoding="utf-8",
            )
            fake_vec_check = scripts_dir / "check_mcuboot_image_vectors.py"
            fake_vec_check.write_text(
                "import pathlib, sys\n"
                "img = pathlib.Path(sys.argv[sys.argv.index('--image') + 1])\n"
                "assert img.is_file(), img\n",
                encoding="utf-8",
            )

            def run_sign_image(case: str, payload: bytes, payload_size: str) -> tuple[subprocess.CompletedProcess, Path]:
                unique_name = f"sign_{os.getpid()}_{uuid.uuid4().hex[:8]}_{case}"
                version = "1.1.0+0"
                zephyr_dir = build_tmp / f"hello_{unique_name}" / "zephyr"
                zephyr_dir.mkdir(parents=True, exist_ok=True)
                (zephyr_dir / "zephyr.bin").write_bytes(payload)
                (zephyr_dir / ".config").write_text(
                    "CONFIG_ROM_START_OFFSET=0x200\n",
                    encoding="utf-8",
                )
                out_name = f"{unique_name}.bin"
                out_path = assets_dir / out_name
                scratch_tmp = Path(f"/tmp/zephyr_head_{unique_name}_{version}.bin")
                harness = (
                    "set -euo pipefail\n"
                    f'BUILD_TMP="{build_tmp}"\n'
                    f'ASSETS_DIR="{assets_dir}"\n'
                    f'MCUBOOT_REPO="{mcuboot_repo}"\n'
                    f'IMGTOOL_PYTHON="{sys.executable}"\n'
                    f'IMGTOOL_PY="{fake_imgtool}"\n'
                    f'SCRIPT_DIR="{scripts_dir}"\n'
                    f"{extracted_funcs}\n"
                    f'sign_image "{unique_name}" "0x20000" "{version}" "{out_name}" "{payload_size}"\n'
                )
                try:
                    result = subprocess.run(
                        ["bash", "-c", harness],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                finally:
                    scratch_tmp.unlink(missing_ok=True)
                return result, out_path

            # 1. Smaller input is zero-padded to the requested payload_size.
            with self.subTest(case="pad_small_input"):
                small_payload = b"\xA5\x5A\x3C" * 80 + b"\x11\x22"  # 242 bytes
                pad_proc, pad_out = run_sign_image("pad", small_payload, "512")
                self.assertEqual(pad_proc.returncode, 0, pad_proc.stderr)
                self.assertTrue(pad_out.is_file())
                padded_bytes = pad_out.read_bytes()
                self.assertEqual(len(padded_bytes), 512)
                self.assertEqual(
                    padded_bytes,
                    small_payload + b"\x00" * (512 - len(small_payload)),
                )

            # 2. Exact-size input passes through unchanged.
            with self.subTest(case="exact_size_input"):
                exact_payload = b"\x33" * 512
                exact_proc, exact_out = run_sign_image("exact", exact_payload, "512")
                self.assertEqual(exact_proc.returncode, 0, exact_proc.stderr)
                self.assertEqual(exact_out.read_bytes(), exact_payload)

            # 3. Oversized input exits non-zero and never invokes imgtool.
            with self.subTest(case="refuse_oversized_input"):
                oversized_payload = b"\x7E" * 600
                trunc_proc, trunc_out = run_sign_image("trunc", oversized_payload, "512")
                self.assertNotEqual(
                    trunc_proc.returncode,
                    0,
                    "sign_image accepted payload_size smaller than zephyr.bin",
                )
                self.assertIn("refusing to truncate executable image", trunc_proc.stderr)
                self.assertFalse(trunc_out.exists(), "imgtool ran despite oversized input")

            # 4. Realistic small-slot binary size (20,372 bytes) is refused at 16,384.
            with self.subTest(case="refuse_legacy_16384_limit"):
                real_size_payload = b"\xCC" * 20372
                old_limit_proc, old_limit_out = run_sign_image("old16k", real_size_payload, "16384")
                self.assertNotEqual(old_limit_proc.returncode, 0)
                self.assertFalse(old_limit_out.exists())

        with self.subTest(case="small_slot1_callsites"):
            self.assertNotIn('"16384"', text)
            for name in ("move_small", "scratch_small", "offset_small"):
                self.assertIn(
                    f'sign_image "{name}" "0x20000" "1.1.0+0" "zephyr_head_{name}_slot1.bin" "36864"',
                    text,
                )


if __name__ == "__main__":
    unittest.main()


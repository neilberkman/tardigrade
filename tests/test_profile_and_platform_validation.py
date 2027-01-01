#!/usr/bin/env python3
"""Acceptance tests for Round 65 items 243, 244, and 256.

- Item 243: unknown profile keys rejected by default with closest-key
  suggestions and tracked-profile validation.
- Item 244: pre-Renode validation of input paths (with candidates checked),
  .repl flash_backend existence and type, slots inside platform memory regions,
  and success_criteria slot names, all exiting 2 before Renode starts.
- Item 256: fault-type vs platform peripheral compatibility (refuse at load
  when every configured fault type lacks its peripheral; warn and surface
  dropped types in verdict when some types still run).
"""

from __future__ import annotations

import sys
import textwrap
import warnings
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import audit_bootloader
from audit_report import compute_verdict
from platform_repl import parse_platform_repl
from profile_loader import (
    ExpectConfig,
    ProfileError,
    load_profile,
    validate_profile_runtime_inputs,
)


def _write_minimal_working_profile(
    tmp_path: Path,
    *,
    platform: str = "platforms/cortex_m0_mapped_faultctrl.repl",
    flash_backend: str = "faultFlash",
    elf: str = "examples/vulnerable_ota/firmware.elf",
    staging_img: str = "examples/vulnerable_ota/firmware.bin",
    exec_slot: str = "{ base: 0x10000000, size: 0x10000 }",
    staging_slot: str = "{ base: 0x10010000, size: 0x10000 }",
    vtor_in_slot: str = "exec",
    extra_top: str = "",
    extra_criteria: str = "",
    extra_fault_sweep: str = "",
) -> Path:
    profile_path = tmp_path / "profile.yaml"
    body = textwrap.dedent(
        f"""\
        schema_version: 1
        name: validation_test
        platform: {platform}
        flash_backend: {flash_backend}
        bootloader:
          elf: {elf}
          entry: 0x10000000
        memory:
          sram: {{ start: 0x20000000, end: 0x20020000 }}
          write_granularity: 4
          slots:
            exec: {exec_slot}
            staging: {staging_slot}
        images:
          staging: {staging_img}
        success_criteria:
          vtor_in_slot: {vtor_in_slot}
        """
    )
    if extra_criteria:
        body += extra_criteria.rstrip() + "\n"
    body += textwrap.dedent(
        """\
        fault_sweep:
          mode: runtime
          evaluation_mode: execute
          max_writes: 10
        """
    )
    if extra_fault_sweep:
        body += extra_fault_sweep.rstrip() + "\n"
    if extra_top:
        body += extra_top.rstrip() + "\n"
    profile_path.write_text(body, encoding="utf-8")
    return profile_path




def foreign_geometry_profile(tmp_path):
    import yaml
    from test_calibration_coverage import per_address_profile
    original = per_address_profile(tmp_path)
    root = tmp_path / "repository"
    root.mkdir()
    (root / "model.repl").write_text((ROOT / "platforms/stm32f4.repl").read_text())
    raw = yaml.safe_load(original.profile_path.read_text())
    raw["platform"] = "model.repl"
    raw["bootloader"]["elf"] = str(ROOT / raw["bootloader"]["elf"])
    raw["images"] = {k: str(ROOT / v) for k, v in raw["images"].items()}
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(raw))
    return load_profile(path, repo_root=root), root


def exercise_stored_geometry(profile, tmp_path, count):
    import json
    from types import SimpleNamespace
    from trace_utils import summarize_calibration_coverage
    from audit_report import categorize_failure
    from fault_plan import _build_swap_progress_erase_map
    from export_repro import _resolve_erase_size
    path = tmp_path / "writes.csv"
    path.write_text("write_index,flash_offset,value\n1,32768,1\n2,65536,1\n")
    regions, fallback = profile._slot_erase_geometry(ROOT)
    coverage = summarize_calibration_coverage(str(path), None, 0x08000000,
        profile.memory.slots, profile.memory.page_size, erase_regions=regions)
    assert coverage["status"] == "slot_activity"
    assert coverage["slot_data_writes"] == coverage["slot_trailer_writes"] == 1
    row = json.loads((ROOT / "tests/fixtures/report_formats_mram.json").read_text())["runtime_sweep_results"][1]
    row["fault_address"] = "0x08008004"
    for _ in range(count):
        assert categorize_failure(row, 2, profile)["region"] == "exec_data"
        assert _resolve_erase_size({}, rel_offset=0x8000, base_addr=0x08000000,
            target=SimpleNamespace(profile=profile)) == 0x4000
    entries = [{"flash_offset": 0x8000, "erase_size": 0} for _ in range(count)]
    assert _build_swap_progress_erase_map(profile, entries) == [(0x8000, 0xc000)]


def test_stored_geometry_honors_loaded_repository_root(tmp_path):
    profile, _root = foreign_geometry_profile(tmp_path)
    exercise_stored_geometry(profile, tmp_path, 1)


def test_stored_geometry_component_keeps_resolved_regions(tmp_path):
    import yaml
    profile, root = foreign_geometry_profile(tmp_path)
    raw = yaml.safe_load(profile.profile_path.read_text())
    component = yaml.safe_load((ROOT / "profiles/examples/multi_component_dual_mcu.yaml").read_text())["multi_component"]["components"][0]
    component.update({key: raw[key] for key in component if key in raw})
    component["name"] = "application"
    raw["multi_component"] = {"components": [component, dict(component, name="auxiliary")]}
    profile.profile_path.write_text(yaml.safe_dump(raw))
    loaded = load_profile(profile.profile_path, repo_root=root)
    (root / "model.repl").unlink()
    component = loaded.component_profiles()[0]
    exercise_stored_geometry(component, tmp_path, 1)


def test_stored_geometry_saved_profile_keeps_its_loaded_root(tmp_path):
    from profile_loader import storage_geometry_profile
    profile, root = foreign_geometry_profile(tmp_path)
    saved = storage_geometry_profile(profile.profile_path, root)
    (root / "model.repl").unlink()
    exercise_stored_geometry(saved, tmp_path, 1)


def test_stored_geometry_does_not_reparse_for_failures_or_erases(tmp_path):
    import profile_loader
    with mock.patch.object(profile_loader, "parse_platform_repl", wraps=profile_loader.parse_platform_repl) as parser:
        from test_calibration_coverage import per_address_profile
        profile = per_address_profile(tmp_path)
        at_load = parser.call_count
        assert at_load == 1
        exercise_stored_geometry(profile, tmp_path, 100)
        assert parser.call_count == at_load


def test_per_address_declared_regions_leave_modeled_units_outside_them(tmp_path):
    import yaml
    from test_calibration_coverage import per_address_profile
    from erase_geometry import erase_geometry_at
    from profile_loader import load_profile
    profile = per_address_profile(tmp_path)
    raw = yaml.safe_load(profile.profile_path.read_text())
    raw["persistent_state_layout"] = {"fields": [], "erase_regions": [
        {"start": 0x08008000, "end": 0x0800a000, "erase_size": 0x2000}]}
    profile.profile_path.write_text(yaml.safe_dump(raw))
    profile = load_profile(profile.profile_path, repo_root=ROOT)
    regions, page = profile._slot_erase_geometry(ROOT)
    assert erase_geometry_at(0x08008000, regions, page)[0] == 0x2000
    assert erase_geometry_at(0x0800a000, regions, page) == (0x4000, 0x08008000)
    assert erase_geometry_at(0x0800c000, regions, page)[0] == 0x4000
    assert erase_geometry_at(0x09000000, regions, page)[0] == 0x20000

@pytest.mark.parametrize("platform, backend, expected", [
    ("platforms/stm32f103.repl", "faultFlash", 0x400),
    ("platforms/stm32l476.repl", "faultFlash", 0x800),
    ("platforms/stm32h743_tardigrade.repl", "faultFlash", 0x20000),
    ("platforms/stm32f4_fast.repl", "faultFlash", 0x20000),
    ("platforms/nrf52840_external_nvm.repl", "i2cEeprom", 64),
])
def test_run_page_defaults_to_selected_model_unit(tmp_path, platform, backend, expected):
    path = _write_minimal_working_profile(tmp_path, platform=platform, flash_backend=backend)
    profile = load_profile(path)
    assert profile.memory.page_size == expected
    assert profile._platform_erase_geometry(ROOT)[1] == expected


@pytest.mark.parametrize("platform, backend, model_size", [
    ("platforms/cortex_m4_flash_fast.repl", "faultFlash", 4096),
    ("platforms/stm32f103.repl", "faultFlash", 1024),
    ("platforms/stm32l476.repl", "faultFlash", 2048),
    ("platforms/stm32h753_tardigrade.repl", "faultFlash", 131072),
    ("platforms/stm32f4_fast.repl", "faultFlash", 131072),
    ("platforms/nrf52840_external_nvm.repl", "spiNor", 4096),
    ("platforms/nrf52840_external_nvm.repl", "i2cEeprom", 64),
    ("platforms/cortex_m0_hybrid_nvm.repl", "nvm_ctrl", 4096),
    ("platforms/cortex_m0_nvm_generic_ctrl.repl", "nvm_ctrl", 4096),
])
def test_declared_page_refuses_model_contradiction_at_load(tmp_path, platform, backend, model_size):
    import yaml
    path = _write_minimal_working_profile(tmp_path, platform=platform, flash_backend=backend)
    data = yaml.safe_load(path.read_text())
    data['memory']['page_size'] = 8192
    if platform == 'platforms/cortex_m0_nvm_generic_ctrl.repl':
        data['fault_sweep']['evaluation_mode'] = 'state'
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(ProfileError, match=rf"memory.page_size=8192.*{backend}.*PageSize={model_size}"):
        load_profile(path)


def test_declared_page_refuses_enabled_tracker_erase_unit_contradiction(tmp_path):
    import yaml
    data = yaml.safe_load((ROOT / 'examples/per_image_success/profile.yaml').read_text())
    data['memory']['page_size'] = 4096
    data['platform'] = str(ROOT / data['platform'])
    path = tmp_path / 'profile.yaml'
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(ProfileError, match='memory.page_size=4096.*PageSize=256'):
        load_profile(path, repo_root=ROOT)


def test_declared_page_refusal_runs_through_cli_check(tmp_path):
    import subprocess
    import yaml
    path = _write_minimal_working_profile(tmp_path)
    data = yaml.safe_load(path.read_text())
    data['memory']['page_size'] = 8192
    path.write_text(yaml.safe_dump(data))
    result = subprocess.run([sys.executable, str(ROOT / 'scripts/audit_bootloader.py'),
        '--repo-root', str(ROOT), '--profile', str(path), '--check-only'], capture_output=True, text=True)
    assert result.returncode == 2, result.stdout + result.stderr
    assert "memory.page_size=8192" in result.stderr
    assert "flash_backend 'faultFlash' model PageSize=4096" in result.stderr


@pytest.mark.parametrize('platform, backend', [
    ('platforms/cortex_m0_mapped_faultctrl.repl', 'faultFlash'),
    ('platforms/cortex_m0_hybrid_nvm.repl', 'nvm_ctrl'),
])
def test_run_page_honors_selected_model_property_overrides(tmp_path, platform, backend):
    import yaml
    path = _write_minimal_working_profile(tmp_path, platform=platform, flash_backend=backend)
    data = yaml.safe_load(path.read_text())
    data['machine_properties'] = {'sysbus.' + backend: {'PageSize': 8192}}
    path.write_text(yaml.safe_dump(data))
    profile = load_profile(path)
    assert profile.memory.page_size == 8192
    data['memory']['page_size'] = 4096
    path.write_text(yaml.safe_dump(data))
    with pytest.raises(ProfileError, match='memory.page_size=4096.*PageSize=8192'):
        load_profile(path)


def test_declared_regions_leave_model_page_as_fallback_outside_the_region(tmp_path):
    import yaml
    from profile_loader import last_erase_sector_reserve
    path = _write_minimal_working_profile(tmp_path)
    data = yaml.safe_load(path.read_text())
    data['persistent_state_layout'] = {
        'erase_regions': [{'start': 0x10000000, 'end': 0x10001000, 'erase_size': 0x400}],
        'fields': []}
    path.write_text(yaml.safe_dump(data))
    profile = load_profile(path)
    regions, fallback = profile._slot_erase_geometry(ROOT)
    assert fallback == 4096
    assert last_erase_sector_reserve(0x10010000, 0x10000,
        erase_regions=regions, declared_sector_size=fallback) == 4096
    assert last_erase_sector_reserve(0x10000000, 0x1000,
        erase_regions=regions, declared_sector_size=fallback) == 0x400


def test_controller_default_page_is_shared_with_slot_geometry(tmp_path):
    path = _write_minimal_working_profile(tmp_path,
        platform='platforms/cortex_m0_hybrid_nvm.repl', flash_backend='nvm_ctrl')
    profile = load_profile(path)
    assert profile._slot_erase_geometry(ROOT)[1] == profile.memory.page_size == 4096


def test_declared_page_preserves_modeled_regions_in_host_evaluators(tmp_path):
    import yaml
    from sweep import _build_mcuboot_state_slot_config
    path = _write_minimal_working_profile(tmp_path, platform='platforms/stm32f4_fast.repl',
        exec_slot='{ base: 0x08000000, size: 0x8000 }',
        staging_slot='{ base: 0x08008000, size: 0x8000 }')
    data = yaml.safe_load(path.read_text())
    data['memory']['page_size'] = 0x20000
    path.write_text(yaml.safe_dump(data))
    profile = load_profile(path)
    regions, fallback = profile._slot_erase_geometry(ROOT)
    assert regions and regions[0]['sector_size'] == 0x4000
    assert fallback == 0x20000
    state_config = _build_mcuboot_state_slot_config(profile, ROOT)
    assert state_config['erase_regions'] == regions
    assert state_config['declared_sector_size'] == fallback


# ---------------------------------------------------------------------------
# Item 243: Unknown keys rejected by default with closest-key suggestions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("rate_source", ["machine_properties", "platform"])
def test_instruction_skip_check_refuses_instruction_ceiling_before_stall(tmp_path, rate_source):
    import subprocess
    import yaml

    data = yaml.safe_load((ROOT / "profiles/mcuboot_head_move_nrf52_verify_instruction_skip.yaml").read_text())
    data["fault_sweep"]["progress_stall_timeout_s"] = 20.0
    if rate_source == "machine_properties":
        data["machine_properties"] = {"sysbus.cpu": {"PerformanceInMips": 100}}
    else:
        repl = tmp_path / "platform.repl"
        repl.write_text((ROOT / data["platform"]).read_text().replace(
            'cpuType: "cortex-m4"', 'cpuType: "cortex-m4"\n    PerformanceInMips: 100'
        ))
        data["platform"] = str(repl)
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(data))
    command = [sys.executable, str(ROOT / "scripts/audit_bootloader.py"),
               "--repo-root", str(ROOT), "--profile", str(path), "--check-only"]
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode == 2, result.stdout + result.stderr
    assert "max_step_limit=200000000" in result.stderr
    assert "progress_stall_timeout_s=20.0" in result.stderr
    data["fault_sweep"]["progress_stall_timeout_s"] = 1.0
    path.write_text(yaml.safe_dump(data))
    assert subprocess.run(command, capture_output=True).returncode == 0
    result = subprocess.run(command + ["--progress-stall-timeout-s", "20"], capture_output=True, text=True)
    assert result.returncode == 2
    assert "progress_stall_timeout_s=20.0" in result.stderr
    data["fault_sweep"]["progress_stall_timeout_s"] = 0
    path.write_text(yaml.safe_dump(data))
    assert subprocess.run(command, capture_output=True).returncode == 0


def test_instruction_skip_check_refuses_default_instruction_ceiling(tmp_path):
    import subprocess
    import yaml
    data = yaml.safe_load((ROOT / 'profiles/mcuboot_head_move_nrf52_verify_instruction_skip.yaml').read_text())
    data['fault_sweep'].pop('max_step_limit')
    data['fault_sweep'].pop('progress_stall_timeout_s')
    data['fault_sweep']['run_duration'] = '0.5'
    data['machine_properties'] = {'sysbus.cpu': {'PerformanceInMips': 100}}
    path = tmp_path / 'profile.yaml'
    path.write_text(yaml.safe_dump(data))
    command = [sys.executable, str(ROOT / 'scripts/audit_bootloader.py'), '--repo-root', str(ROOT),
               '--profile', str(path), '--check-only']
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode == 2, result.stdout + result.stderr
    assert 'max_step_limit=800000000' in result.stderr
    assert 'progress_stall_timeout_s=20.0' in result.stderr
    data['fault_sweep']['progress_stall_timeout_s'] = 1.0
    path.write_text(yaml.safe_dump(data))
    assert subprocess.run(command, capture_output=True).returncode == 0


def test_unknown_top_level_key_rejected_with_suggestion(tmp_path: Path) -> None:
    path = tmp_path / "typo_top.yaml"
    path.write_text(
        textwrap.dedent(
            """\
            schema_version: 1
            name: typo_top
            platform: platforms/cortex_m0_mapped_faultctrl.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x10000 }
                staging: { base: 0x10010000, size: 0x10000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            sucess_criteria:
              vtor_in_slot: exec
            """
        ),
        encoding="utf-8",
    )
    with pytest.raises(ProfileError) as excinfo:
        load_profile(path, repo_root=ROOT)
    msg = str(excinfo.value)
    assert "profile" in msg
    assert "sucess_criteria" in msg
    assert "did you mean 'success_criteria'?" in msg


def test_unknown_nested_key_rejected_with_suggestion(tmp_path: Path) -> None:
    path = _write_minimal_working_profile(
        tmp_path,
        extra_fault_sweep="  max_write: 5",
    )
    with pytest.raises(ProfileError) as excinfo:
        load_profile(path, repo_root=ROOT)
    msg = str(excinfo.value)
    assert "fault_sweep" in msg
    assert "max_write" in msg
    assert "did you mean 'max_writes'?" in msg


def test_unknown_list_item_key_rejected_with_suggestion(tmp_path: Path) -> None:
    path = _write_minimal_working_profile(
        tmp_path,
        extra_fault_sweep=(
            "  verification_probes:\n"
            "    - symbl: main\n"
            "      label: probe0"
        ),
    )
    with pytest.raises(ProfileError) as excinfo:
        load_profile(path, repo_root=ROOT)
    msg = str(excinfo.value)
    assert "fault_sweep.verification_probes[0]" in msg
    assert "symbl" in msg
    assert "did you mean 'symbol'?" in msg


def test_unknown_keys_are_refused_with_a_suggestion_in_each_mode(tmp_path: Path) -> None:
    path = _write_minimal_working_profile(tmp_path, extra_fault_sweep="  max_write: 5")
    for strict in (False, True):
        with pytest.raises(ProfileError, match="max_write.*max_writes"):
            load_profile(path, repo_root=ROOT, strict=strict)
    path.write_text(path.read_text().replace("  max_write: 5\n", ""))
    assert load_profile(path, repo_root=ROOT)


def test_cli_refuses_the_removed_unknown_key_option(tmp_path: Path) -> None:
    import subprocess
    path = _write_minimal_working_profile(tmp_path)
    for entry in ([sys.executable, str(ROOT / "scripts/audit_bootloader.py"), "--check-only"],
                  [sys.executable, "-m", "tardigrade.cli", "check"]):
        command = entry + ["--profile", str(path), "--repo-root", str(ROOT)]
        refused = subprocess.run(command + ["--allow-unknown-keys"], capture_output=True, text=True)
        assert refused.returncode == 2 and "--allow-unknown-keys" in refused.stderr
        assert subprocess.run(command, capture_output=True).returncode == 0


def test_every_tracked_profile_loads_with_default_unknown_key_rejection() -> None:
    profile_files = sorted((ROOT / "profiles").glob("*.yaml"))
    assert profile_files
    for profile_path in profile_files:
        if profile_path.name == "zephyr_settings_fcb_spi_nor_head_write_site_hunt.yaml":
            with pytest.raises(ProfileError, match="DWARF function information"):
                load_profile(profile_path, repo_root=ROOT)
            continue
        profile = load_profile(profile_path, repo_root=ROOT)
        assert profile.name, f"{profile_path} produced empty name"


# ---------------------------------------------------------------------------
# Item 244: Pre-Renode path, backend, slot-in-memory, and slot-name checks
# ---------------------------------------------------------------------------


def _run_audit_expect_preflight_exit2(
    tmp_path: Path,
    profile_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> str:
    """Invoke audit_bootloader._main_single asserting exit 2 BEFORE ensure_tool runs."""
    out_path = tmp_path / "out.json"
    ensure_called = []

    def _fail_if_called(tool: str) -> str:
        ensure_called.append(tool)
        raise AssertionError("ensure_tool/Renode must not be called before preflight validation")

    monkeypatch.setattr(audit_bootloader, "ensure_tool", _fail_if_called)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--repo-root",
            str(ROOT),
            "--output",
            str(out_path),
            "--quick",
        ],
    )
    rc = audit_bootloader._main_single()
    captured = capsys.readouterr()
    assert rc == audit_bootloader.EXIT_USAGE_OR_PROFILE_ERROR
    assert not ensure_called, "Preflight failed to stop before ensure_tool/Renode"
    return captured.err


def test_missing_staging_image_refused_before_renode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = _write_minimal_working_profile(tmp_path, staging_img="does/not/exist_staging.bin")
    err = _run_audit_expect_preflight_exit2(tmp_path, path, monkeypatch, capsys)
    assert "images.staging" in err
    assert "does/not/exist_staging.bin" in err
    assert "tried" in err


def test_missing_bootloader_elf_refused_before_renode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = _write_minimal_working_profile(tmp_path, elf="does/not/exist_boot.elf")
    err = _run_audit_expect_preflight_exit2(tmp_path, path, monkeypatch, capsys)
    assert "bootloader.elf" in err
    assert "does/not/exist_boot.elf" in err
    assert "tried" in err


def test_missing_platform_repl_refused_before_renode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = _write_minimal_working_profile(tmp_path, platform="platforms/no_such_board.repl")
    err = _run_audit_expect_preflight_exit2(tmp_path, path, monkeypatch, capsys)
    assert "platform" in err
    assert "platforms/no_such_board.repl" in err
    assert "cannot resolve platform description" in err


def test_typo_flash_backend_refused_before_renode_with_suggestion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = _write_minimal_working_profile(
        tmp_path,
        platform="platforms/cortex_m0_nvm.repl",
        flash_backend="nvm_ctr",
        extra_fault_sweep="",
    )
    # Switch to state mode for cortex_m0_nvm.repl
    text = path.read_text(encoding="utf-8").replace("evaluation_mode: execute", "evaluation_mode: state")
    path.write_text(text, encoding="utf-8")
    err = _run_audit_expect_preflight_exit2(tmp_path, path, monkeypatch, capsys)
    assert "flash_backend" in err
    assert "nvm_ctr" in err
    assert "nvm_ctrl" in err


def test_plain_mapped_memory_flash_backend_refused_before_renode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = _write_minimal_working_profile(
        tmp_path,
        platform="platforms/cortex_m0_mapped_faultctrl.repl",
        flash_backend="flash",
    )
    err = _run_audit_expect_preflight_exit2(tmp_path, path, monkeypatch, capsys)
    assert "flash_backend" in err
    assert "'flash'" in err
    assert "MappedMemory" in err
    assert "not a supported fault-injection backend" in err


def test_slot_outside_platform_memory_refused_before_renode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = _write_minimal_working_profile(
        tmp_path,
        staging_slot="{ base: 0x30000000, size: 0x10000 }",
    )
    err = _run_audit_expect_preflight_exit2(tmp_path, path, monkeypatch, capsys)
    assert "memory.slots.staging" in err
    assert "0x30000000" in err
    assert "outside every memory region" in err


def _storage_model_platform(tmp_path: Path, declaration: str) -> Path:
    """Write the tracked MRAM platform with its storage declared as *declaration*.

    The storage keeps its bus address; only the model type and properties
    change, the way a platform built around a model from ``extra_peripherals``
    differs from a tracked one.
    """
    tracked = (ROOT / "platforms" / "cortex_m0_mram.repl").read_text(encoding="utf-8")
    head, storage_and_rest = tracked.split("mram: Memory.NVMemory @ sysbus 0x10100000\n", 1)
    rest = storage_and_rest.split("\n\n", 1)[1]
    platform = tmp_path / "platform.repl"
    platform.write_text(
        head + textwrap.dedent(declaration).strip("\n") + "\n\n" + rest,
        encoding="utf-8",
    )
    return platform


def _write_storage_model_profile(tmp_path: Path, platform: Path, *, exec_base: int) -> Path:
    (tmp_path / "ExternalStorage.cs").write_text(
        "namespace Antmicro.Renode.Peripherals.Memory\n"
        "{\n"
        "    public class ExternalStorage : ITardigradeFaultInjectable\n"
        "    {\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    return _write_minimal_working_profile(
        tmp_path,
        platform=str(platform),
        flash_backend="mram",
        elf=str(ROOT / "examples/heuristic_mram_trace/firmware.elf"),
        staging_img=str(ROOT / "examples/heuristic_mram_trace/firmware.bin"),
        exec_slot="{{ base: 0x{:X}, size: 0x2000 }}".format(exec_base),
        staging_slot="{{ base: 0x{:X}, size: 0x2000 }}".format(exec_base + 0x2000),
        extra_top="extra_peripherals: [ExternalStorage.cs]",
        extra_fault_sweep="  fault_types: []",
    )


def test_slots_in_a_sized_storage_model_from_extra_peripherals_pass_preflight(
    tmp_path: Path,
) -> None:
    platform = _storage_model_platform(
        tmp_path,
        """
        mram: Memory.ExternalStorage @ sysbus 0x10100000
            Size: 0x4000
            WordSize: 8
        """,
    )
    parsed = parse_platform_repl(platform, ROOT)
    assert (0x10100000, 0x10104000) in parsed.memory_regions
    assert parsed.covers_range(0x10100000, 0x4000)
    assert not parsed.covers_range(0x10100000, 0x4001)

    profile = _write_storage_model_profile(tmp_path, platform, exec_base=0x10100000)
    loaded = audit_bootloader.check_profile(profile, repo_root=tmp_path)
    assert loaded.memory.slots["exec"].base == 0x10100000


def test_slots_past_a_sized_storage_model_are_still_refused(tmp_path: Path) -> None:
    platform = _storage_model_platform(
        tmp_path,
        """
        mram: Memory.ExternalStorage @ sysbus 0x10100000
            Size: 0x2000
        """,
    )
    profile = _write_storage_model_profile(tmp_path, platform, exec_base=0x10100000)
    with pytest.raises(ProfileError, match="memory.slots.staging.*outside every memory region"):
        audit_bootloader.check_profile(profile, repo_root=tmp_path)


def test_slots_at_a_storage_model_with_no_readable_size_pass_preflight(
    tmp_path: Path,
) -> None:
    platform = _storage_model_platform(
        tmp_path,
        """
        mram: Memory.ExternalStorage @ sysbus 0x10100000
            WordSize: 8
        """,
    )
    parsed = parse_platform_repl(platform, ROOT)
    assert 0x10100000 in parsed.unsized_registration_bases
    assert all(start != 0x10100000 for start, _end in parsed.memory_regions)

    profile = _write_storage_model_profile(tmp_path, platform, exec_base=0x10100000)
    audit_bootloader.check_profile(profile, repo_root=tmp_path)

    # The SRAM at 0x20000000 is a sized region between that model and these
    # slots, so the model cannot contain them.
    beyond = _write_storage_model_profile(tmp_path, platform, exec_base=0x30000000)
    with pytest.raises(ProfileError, match="memory.slots.exec.*outside every memory region"):
        audit_bootloader.check_profile(beyond, repo_root=tmp_path)


def test_unknown_success_criteria_slot_name_refused_at_load_and_before_renode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = _write_minimal_working_profile(tmp_path, vtor_in_slot="exce")
    with pytest.raises(ProfileError) as excinfo:
        load_profile(path, repo_root=ROOT)
    msg = str(excinfo.value)
    assert "success_criteria.vtor_in_slot" in msg
    assert "exce" in msg
    assert "did you mean 'exec'?" in msg

    err = _run_audit_expect_preflight_exit2(tmp_path, path, monkeypatch, capsys)
    assert "success_criteria.vtor_in_slot" in err
    assert "exce" in err


# ---------------------------------------------------------------------------
# Item 256: Fault-type vs platform peripheral compatibility
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "platform,flash_backend,fault_type,expected_peripheral",
    [
        ("platforms/cortex_m4_flash_fast.repl", "faultFlash", "otp_blow_nop", "OTPMemory"),
        ("platforms/cortex_m4_flash_fast.repl", "faultFlash", "i2c_nack", "I2CFaultProxy"),
        ("platforms/cortex_m4_flash_fast.repl", "faultFlash", "command_drop", "GenericNvmController"),
        ("platforms/cortex_m0_mram.repl", "mram", "interrupted_erase", "erase-capable"),
    ],
)
def test_unsupported_only_fault_type_refused_at_load(
    tmp_path: Path,
    platform: str,
    flash_backend: str,
    fault_type: str,
    expected_peripheral: str,
) -> None:
    exec_slot = "{ base: 0x0000C000, size: 0x1000 }"
    staging_slot = "{ base: 0x0000D000, size: 0x1000 }"
    if "mram" in platform:
        exec_slot = "{ base: 0x10100000, size: 0x1000 }"
        staging_slot = "{ base: 0x10101000, size: 0x1000 }"
    path = _write_minimal_working_profile(
        tmp_path,
        platform=platform,
        flash_backend=flash_backend,
        exec_slot=exec_slot,
        staging_slot=staging_slot,
        extra_fault_sweep=f"  fault_types: [{fault_type}]",
    )
    with pytest.raises(ProfileError) as excinfo:
        load_profile(path, repo_root=ROOT)
    msg = str(excinfo.value)
    assert fault_type in msg
    assert expected_peripheral in msg


def test_mixed_unsupported_fault_types_are_refused(tmp_path: Path) -> None:
    path = _write_minimal_working_profile(
        tmp_path, extra_fault_sweep="  fault_types: [power_loss, i2c_nack]",
    )
    with pytest.raises(ProfileError, match="fault_sweep.fault_types.*i2c_nack.*I2CFaultProxy.*flash_backend"):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace(", i2c_nack", ""))
    assert load_profile(path, repo_root=ROOT).dropped_fault_types == []


def _profile_supplied_storage(tmp_path: Path, fault: str = "power_loss") -> Path:
    platform = (ROOT / "platforms/cortex_m0_mram.repl").read_text()
    (tmp_path / "platform.repl").write_text(
        platform.replace("Memory.NVMemory", "Memory.ProfileStorage")
    )
    # Profile loading checks the declaration and source path without compiling.
    (tmp_path / "ProfileStorage.cs").write_text(textwrap.dedent("""\
        namespace Antmicro.Renode.Peripherals.Memory
        {
            public class ProfileStorage
            {
                public long Size { get; set; }
                public long WordSize { get; set; }
                public bool EnforceWordWriteSemantics { get; set; }
                public int WriteLatencyMicros { get; set; }
                public ulong FaultAtWordWrite { get; set; }
                public int WriteFaultMode { get; set; }
                public bool FaultEverFired { get; set; }
                public ulong FaultAtPageErase { get; set; }
                public int EraseFaultMode { get; set; }
                public object AliasTarget { get; set; }
            }
        }
        """))
    return _write_minimal_working_profile(
        tmp_path, platform="platform.repl", flash_backend="mram",
        elf=str(ROOT / "examples/heuristic_mram_trace/firmware.elf"),
        staging_img=str(ROOT / "examples/heuristic_mram_trace/firmware.bin"),
        exec_slot="{ base: 0x10100000, size: 0x2000 }",
        staging_slot="{ base: 0x10102000, size: 0x2000 }",
        extra_top="extra_peripherals: [ProfileStorage.cs]",
        extra_fault_sweep="  fault_types: [{}]".format(fault),
    )


@pytest.mark.parametrize("fault", ["power_loss", "swap_progress", "security_state_erase", "interrupted_erase"])
def test_profile_supplied_storage_keeps_mode_zero_faults(tmp_path: Path, fault: str) -> None:
    path = _profile_supplied_storage(tmp_path, fault)
    assert load_profile(path, repo_root=tmp_path)
    repl = tmp_path / "platform.repl"
    repl.write_text(repl.read_text() + "mram:\n    AliasTarget: mram\n")
    assert load_profile(path, repo_root=tmp_path)


@pytest.mark.parametrize("fault", ["bit_corruption", "silent_write_failure", "read_bit_flip", "multi_sector_atomicity", "timed_bit_corruption", "write_rejection", "rc_injection", "write_disturb", "wear_leveling_corruption", "driver_error"])
def test_profile_supplied_storage_refuses_unestablished_effects(tmp_path: Path, fault: str) -> None:
    path = _profile_supplied_storage(tmp_path, fault)
    with pytest.raises(ProfileError) as exc:
        load_profile(path, repo_root=tmp_path)
    assert all(value in str(exc.value) for value in (fault, "mram", "ProfileStorage", "not a bundled storage model", "cannot establish"))


def test_unresolved_emulator_include_keeps_declared_custom_storage(tmp_path: Path) -> None:
    path = _profile_supplied_storage(tmp_path)
    repl = tmp_path / "platform.repl"
    repl.write_text('using "platforms/cpus/nrf52840.repl"\n' + repl.read_text())
    assert load_profile(path, repo_root=tmp_path, validate_runtime=True)
    path.write_text(path.read_text().replace("flash_backend: mram", "flash_backend: missing"))
    with pytest.raises(ProfileError, match="flash_backend.*missing"):
        load_profile(path, repo_root=tmp_path)


@pytest.mark.parametrize("key", ["nvm_controller", "otp_peripheral"])
def test_unresolved_include_requires_every_selected_peripheral(tmp_path: Path, key: str) -> None:
    path = _profile_supplied_storage(tmp_path)
    repl = tmp_path / "platform.repl"
    repl.write_text('using "platforms/cpus/nrf52840.repl"\n' + repl.read_text())
    path.write_text(path.read_text() + key + ": missing\n")
    with pytest.raises(ProfileError, match=key + ".*missing.*resolved part"):
        load_profile(path, repo_root=tmp_path)


@pytest.mark.parametrize("variable", ["SWEEP_DIFF_LOOKAHEAD:1", "NO_BOOT_MIN_EMULATED_S:0.1", "NO_BOOT_ZERO_WRITE_SLICES:2", "BACKEND_BUS_BASE:0", "BACKEND_BUS_SIZE:4096"])
def test_cli_keeps_runtime_budget_and_bus_geometry_overrides(tmp_path: Path, variable: str) -> None:
    import subprocess
    path = _write_minimal_working_profile(tmp_path)
    command = [sys.executable, str(ROOT / "scripts/audit_bootloader.py"), "--profile", str(path),
               "--repo-root", str(ROOT), "--check-only", "--robot-var", variable]
    result = subprocess.run(command, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


# These are the transformations in the model sources, including the separate
# direct-write entry point used by STM32F4FlashInterceptor.
_MODEL_WRITE_MODES = {
    "NVMemory": ("NVMemoryController.cs", {0, 1, 6}),
    "MappedMRAMTracker": ("MappedMRAMTracker.cs", {0, 1, 3, 6}),
    "CustomMemoryFaultTracker": ("CustomMemoryFaultTracker.cs", {0, 1, 3, 6}),
    "CFIFlash": ("CFIFlash.cs", {0}),
    "STM32F4FlashController": ("STM32F4FlashController.cs", {0, 1, 2, 3, 4, 6}),
    "STM32F4FlashInterceptor": ("STM32F4FlashController.cs", {0, 1, 3, 6}),
    **{name: (name + ".cs", set(range(7))) for name in (
        "An521NvmInterceptor", "NRF52NVMC", "SPINORFlash", "I2CEEPROM",
        "STM32F1FlashController", "STM32F4FastFlash", "STM32H7FastFlash",
        "STM32H7FlashController", "STM32L4FlashController",
    )},
}


@pytest.mark.parametrize("model", _MODEL_WRITE_MODES)
def test_storage_write_effect_table_matches_source(model: str) -> None:
    import re
    from platform_repl import WRITE_FAULT_MODES_BY_MODEL, READ_FAULT_MODELS, ERASE_FAULT_MODES_BY_MODEL

    filename, expected = _MODEL_WRITE_MODES[model]
    source = (ROOT / "peripherals" / filename).read_text()
    if model in {"SPINORFlash", "I2CEEPROM"}:
        namespace = "SPI" if model == "SPINORFlash" else "I2C"
        assert "public class {} : {}.{}".format(model, namespace, model) in source
    assert bool(re.search(r"if\(!ReadFaultEnabled", source)) == (model in READ_FAULT_MODELS)
    assert bool(re.search(r"EraseFaultMode == 1", source)) == (1 in ERASE_FAULT_MODES_BY_MODEL[model])
    if model == "STM32F4FlashInterceptor":
        source = source[source.index("public bool OnDirectFlashWrite"):source.index("// --- Erase trace ---")]
    modes = {0}
    modes.update(int(x) for x in re.findall(r"WriteFaultMode\s*==\s*([0-6])", source))
    for switch in re.finditer(r"switch\((?:tracker\.)?WriteFaultMode\)\s*\{", source):
        start = switch.end()
        depth, end = 1, start
        while depth:
            depth += (source[end] == "{") - (source[end] == "}")
            end += 1
        modes.update(int(x) for x in re.findall(r"case ([0-6]):", source[start:end]))
    # The direct path rejects an unsupported mode by suppressing the write;
    # mode 3 has the requested rejection effect without a separate branch.
    if model == "STM32F4FlashInterceptor":
        assert "return false;" in source
        modes.add(3)
    assert modes == expected == set(WRITE_FAULT_MODES_BY_MODEL[model])


def _model_profile(tmp_path: Path, model: str, sweep: str = "") -> Path:
    platform = tmp_path / "storage.repl"
    # CPU, executable boot storage and SRAM come from a real platform; the
    # selected data peripheral uses the same declarations as platform files.
    import re
    filename = _MODEL_WRITE_MODES[model][0]
    source = (ROOT / "peripherals" / filename).read_text()
    namespace = re.search(r"namespace (Antmicro.Renode.Peripherals.[\w.]+)", source).group(1)
    declaration = 'selected: {}.{} @ sysbus 0x10200000\n    Size: 0x4000\n'.format(namespace, model)
    if model == "STM32F4FlashInterceptor":
        declaration = (
            'selected: Miscellaneous.STM32F4FlashController @ sysbus 0x40001000\n'
            'view: Miscellaneous.STM32F4FlashInterceptor @ sysbus 0x10200000\n'
            '    Controller: selected\n'
        )
    platform.write_text('using "platforms/cortex_m0_mram.repl"\n' + declaration)
    return _write_minimal_working_profile(
        tmp_path, platform=str(platform), flash_backend="selected",
        exec_slot="{ base: 0x10100000, size: 0x1000 }",
        staging_slot="{ base: 0x10101000, size: 0x1000 }",
        extra_fault_sweep=sweep,
    )


@pytest.mark.parametrize("model,fault", [
    (model, "silent_write_failure" if model in {
        "NVMemory", "MappedMRAMTracker", "CustomMemoryFaultTracker", "CFIFlash",
        "STM32F4FlashInterceptor",
    } else "wear_leveling_corruption" if model == "STM32F4FlashController"
     else "command_drop") for model in _MODEL_WRITE_MODES
])
def test_unsupported_effect_is_refused_for_each_storage_model(tmp_path: Path, model: str, fault: str) -> None:
    path = _model_profile(tmp_path, model, "  fault_types: [power_loss, {}]".format(fault))
    with pytest.raises(ProfileError) as exc:
        load_profile(path, repo_root=ROOT)
    message = str(exc.value)
    expected_model = "STM32F4FlashController" if model == "STM32F4FlashInterceptor" else model
    assert all(part in message for part in (expected_model, fault, "flash_backend", "fault_sweep.fault_types", "platform"))
    path.write_text(path.read_text().replace(", " + fault, ""))
    assert load_profile(path, repo_root=ROOT).flash_backend == "selected"
    if model == "STM32F4FlashInterceptor":
        import yaml
        raw = yaml.safe_load(path.read_text())
        raw["fault_sweep"]["fault_types"] = ["power_loss", "silent_write_failure", "write_disturb"]
        raw["memory"]["flash_timing"] = "typical"
        path.write_text(yaml.safe_dump(raw))
        assert load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("sweep,key", [
    ("  fault_types: [power_loss, silent_write_failure]", "fault_sweep.fault_types"),
    ("  phase2_fault: {enabled: true, fault_types: [silent_write_failure]}", "phase2_fault.fault_types"),
    ("  phase2_fault: {enabled: true, pairs: [[0, [1, silent_write_failure]]]}", "phase2_fault.pairs"),
    ("  phase2_fault: {enabled: true, chains: [[[0, power_loss], [1, interrupted_erase]]]}", "phase2_fault.chains"),
    ("  points: [[0, silent_write_failure]]", "fault_sweep.points"),
    ("  multi_fault: {enabled: true, strategy: explicit, sequences: [[[0, power_loss], [1, silent_write_failure]]]}", "multi_fault.sequences"),
])
def test_nested_fault_selections_refuse_unsupported_effect(tmp_path: Path, sweep: str, key: str) -> None:
    model = "CFIFlash" if "bit_corruption" in sweep else "NVMemory"
    path = _model_profile(tmp_path, model, sweep)
    with pytest.raises(ProfileError) as exc:
        load_profile(path, repo_root=ROOT)
    assert key in str(exc.value)
    assert model in str(exc.value)
    path.write_text(path.read_text().replace("silent_write_failure", "power_loss").replace("bit_corruption", "power_loss").replace("interrupted_erase", "power_loss").replace("[power_loss, power_loss]", "[power_loss]"))
    assert load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("fault", ["read_bit_flip", "timed_bit_corruption", "multi_sector_atomicity"])
def test_model_properties_without_an_effect_do_not_enable_faults(tmp_path: Path, fault: str) -> None:
    model = "NVMemory" if fault == "multi_sector_atomicity" else "MappedMRAMTracker"
    path = _model_profile(tmp_path, model, "  fault_types: [power_loss, {}]".format(fault))
    with pytest.raises(ProfileError, match=fault + ".*" + model):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace(", " + fault, ""))
    assert load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("model,view,reason", [
    ("STM32F4FlashInterceptor", "view", "STM32F4FlashInterceptor.*fault-arming interface"),
    ("STM32H7FlashController", "dual", "known storage model capabilities.*DualBankFlashView"),
])
def test_storage_views_require_their_injection_controller(tmp_path: Path, model: str, view: str, reason: str) -> None:
    path = _model_profile(tmp_path, model)
    platform = tmp_path / "storage.repl"
    if view == "dual":
        platform.write_text(platform.read_text() +
                            "dual: Miscellaneous.STM32H7FlashController.DualBankFlashView @ sysbus 0x10400000\n")
    source_path = ROOT / "peripherals" / ("STM32F4FlashInterceptor.cs" if view == "view" else "STM32H7FlashController.cs")
    source = source_path.read_text()
    if view == "dual":
        source = source[source.index("public class DualBankFlashView"):]
    assert "WriteFaultMode" not in source
    path.write_text(path.read_text().replace("flash_backend: selected", "flash_backend: " + view))
    with pytest.raises(ProfileError, match=reason):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace("flash_backend: " + view, "flash_backend: selected"))
    assert load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("declaration", [
    "using \"missing.repl\"\n",
    "selected: Memory.NVMemory @ sysbus 0x10200000\n    AliasTarget: missing\n",
    "selected: Memory.NVMemory @ sysbus 0x10200000\n    AliasTarget: selected\n",
    "selected: Memory.NVMemoryController @ sysbus 0x40001000\n    Nvm: missing\n",
])
def test_unresolved_storage_selection_is_refused(tmp_path: Path, declaration: str) -> None:
    path = _model_profile(tmp_path, "NVMemory")
    platform = tmp_path / "storage.repl"
    platform.write_text('using "platforms/cortex_m0_mram.repl"\n' + declaration)
    with pytest.raises(ProfileError, match="(resolve|resolvable).*flash_backend|flash_backend.*(resolve|resolvable|not found)"):
        load_profile(path, repo_root=ROOT)
    platform.write_text('using "platforms/cortex_m0_mram.repl"\nselected: Memory.NVMemory @ sysbus 0x10200000\n    Size: 0x4000\n')
    assert load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("sweep,criteria,reason", [
    ("  fault_types: [instruction_skip]", "", "instruction_skip.*instruction_skip_config"),
    ("  verification_probes: [{symbol: '0x10000000'}]", "", "verification_probes.*instruction_skip"),
    ("  boot_cycle_hook: examples/phase2_mram_parity/hook.py", "", "boot_cycle_hook.*boot_cycles"),
    ("", "  image_hash: true", "image_hash.*evaluation_mode"),
])
def test_options_without_an_effect_are_refused(tmp_path: Path, sweep: str, criteria: str, reason: str) -> None:
    path = _write_minimal_working_profile(tmp_path, extra_fault_sweep=sweep, extra_criteria=criteria)
    if criteria:
        path.write_text(path.read_text().replace("evaluation_mode: execute", "evaluation_mode: state"))
    with pytest.raises(ProfileError, match=reason):
        load_profile(path, repo_root=ROOT)
    if "instruction_skip]" in sweep:
        path.write_text(path.read_text() + "  instruction_skip_config: {target_addresses: [{start: 0x1000, end: 0x1002}]}\n")
    elif "verification_probes" in sweep:
        path.write_text(path.read_text().replace(sweep + "\n", ""))
    elif "boot_cycle_hook" in sweep:
        path.write_text(path.read_text() + "  boot_cycles: 2\n")
    else:
        path.write_text(path.read_text().replace("evaluation_mode: state", "evaluation_mode: execute"))
    assert load_profile(path, repo_root=ROOT)


def test_inherited_fault_and_alias_controller_use_the_effective_model(tmp_path: Path) -> None:
    import yaml

    path = _model_profile(tmp_path, "NVMemory", "  fault_types: [power_loss, silent_write_failure]")
    inherited = tmp_path / "base.yaml"
    path.rename(inherited)
    path.write_text(yaml.safe_dump({"base_profile": "base.yaml", "flash_backend": "selected"}))
    platform = tmp_path / "storage.repl"
    platform.write_text(platform.read_text() +
                        "alias: Memory.NVMemory @ sysbus 0x10300000\n    AliasTarget: selected\n"
                        "controller: Miscellaneous.NVMemoryController @ sysbus 0x40001000\n    Nvm: alias\n")
    for backend in ("selected", "alias", "controller"):
        path.write_text(yaml.safe_dump({"base_profile": "base.yaml", "flash_backend": backend}))
        reason = "silent_write_failure.*NVMemory" if backend == "selected" else "power_loss.*AliasTarget"
        with pytest.raises(ProfileError, match=reason):
            load_profile(path, repo_root=ROOT)
        path.write_text(yaml.safe_dump({"base_profile": "base.yaml", "flash_backend": backend,
                                       "fault_sweep": {"fault_types": ["interrupted_erase"]}}))
        assert load_profile(path, repo_root=ROOT)


def test_cli_evaluation_override_refuses_an_ineffective_image_hash(tmp_path: Path) -> None:
    import subprocess

    path = _write_minimal_working_profile(tmp_path, extra_criteria="  image_hash: true")
    command = [sys.executable, str(ROOT / "scripts/audit_bootloader.py"), "--profile", str(path),
               "--repo-root", str(ROOT), "--check-only", "--evaluation-mode"]
    refused = subprocess.run(command + ["state"], capture_output=True, text=True)
    assert refused.returncode == 2, refused.stdout + refused.stderr
    assert "image_hash" in refused.stderr and "evaluation_mode" in refused.stderr
    path.write_text(path.read_text().replace("evaluation_mode: execute", "evaluation_mode: state"))
    supported = subprocess.run(command + ["execute"], capture_output=True, text=True)
    assert supported.returncode == 0, supported.stdout + supported.stderr


@pytest.mark.parametrize("variable", ["FAULT_TYPE_CSV:s", "flash backend:selected", "PLATFORM_REPL:missing.repl",
                                         "NVM_CONTROLLER:missing", "OTP_PERIPHERAL:missing", "I2C_FAULT_PERIPHERAL:missing",
                                         "EVALUATION_MODE:state", "FLASH_TIMING:off", "MACHINE_PROPERTIES_B64:e30=",
                                         "BOOT_CYCLES:1", "BOOT_CYCLE_HOOK:ignored.py"])
def test_cli_storage_variables_cannot_bypass_model_validation(tmp_path: Path, variable: str) -> None:
    import subprocess

    path = _write_minimal_working_profile(tmp_path)
    command = [sys.executable, str(ROOT / "scripts/audit_bootloader.py"), "--profile", str(path),
               "--repo-root", str(ROOT), "--check-only"]
    refused = subprocess.run(command + ["--robot-var", variable], capture_output=True, text=True)
    assert refused.returncode == 2, refused.stdout + refused.stderr
    assert variable.split(":", 1)[0] in refused.stderr
    assert "flash_backend" in refused.stderr and "fault_types" in refused.stderr
    assert subprocess.run(command, capture_output=True).returncode == 0


@pytest.mark.parametrize("controller", ["NVMemoryController", "GenericNvmController"])
def test_separate_controller_forwards_only_implemented_storage_effects(tmp_path: Path, controller: str) -> None:
    source = (ROOT / "peripherals" / ("NVMemoryController.cs" if controller == "NVMemoryController" else "GenericNvmController.cs")).read_text()
    assert "Nvm.WriteFaultMode = value" in source
    path = _model_profile(tmp_path, "NVMemory", "  fault_types: [power_loss, silent_write_failure]")
    platform = tmp_path / "storage.repl"
    platform.write_text(platform.read_text().replace("selected:", "data:") +
                        "selected: Miscellaneous.{} @ sysbus 0x40001000\n    Nvm: data\n".format(controller))
    with pytest.raises(ProfileError, match="silent_write_failure.*NVMemory"):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace("silent_write_failure", "bit_corruption"))
    assert load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("fault", ["otp_partial_program", "otp_stuck_bit", "otp_read_disturb", "otp_overblow", "otp_blow_nop"])
def test_otp_fault_uses_the_selected_peripheral(tmp_path: Path, fault: str) -> None:
    import re
    source = (ROOT / "peripherals/OTPMemory.cs").read_text()
    switch = source[source.index("switch(BlowFaultMode)"):]
    assert set(re.findall(r"case ([0-4]):", switch)) == set("01234")
    path = _model_profile(tmp_path, "NVMemory", "  fault_types: [power_loss, {}]".format(fault))
    platform = tmp_path / "storage.repl"
    platform.write_text(platform.read_text() + "otp: Memory.OTPMemory @ sysbus 0x10400000\n    size: 0x1000\n")
    path.write_text(path.read_text() + "otp_peripheral: missing\n")
    with pytest.raises(ProfileError, match=fault + ".*otp_peripheral.*OTPMemory"):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace("otp_peripheral: missing", "otp_peripheral: otp"))
    assert load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace("flash_backend: selected", "flash_backend: otp"))
    with pytest.raises(ProfileError, match="power_loss.*OTPMemory.*flash_backend"):
        load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("fault", ["i2c_nack", "i2c_timeout", "i2c_bit_flip", "i2c_truncated", "i2c_wrong_address"])
def test_i2c_fault_uses_the_selected_proxy(tmp_path: Path, fault: str) -> None:
    import re
    source = (ROOT / "peripherals/I2CFaultProxy.cs").read_text()
    assert set(re.findall(r"case ([1-5]):", source)) == set("12345")
    path = _model_profile(tmp_path, "NVMemory", "  fault_types: [power_loss, {}]\n  i2c_fault_config: {{peripheral_name: missing}}".format(fault))
    platform = tmp_path / "storage.repl"
    platform.write_text(platform.read_text() + "proxy: I2C.I2CFaultProxy @ sysbus 0x40003000\n")
    with pytest.raises(ProfileError, match=fault + ".*i2c_fault_config.peripheral_name.*I2CFaultProxy"):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace("peripheral_name: missing", "peripheral_name: proxy"))
    assert load_profile(path, repo_root=ROOT)


def test_metadata_command_drop_is_refused_even_with_command_controller(tmp_path: Path) -> None:
    path = _model_profile(tmp_path, "NVMemory", "  metadata_fault: {enabled: true, fault_types: [command_drop]}")
    platform = tmp_path / "storage.repl"
    platform.write_text(platform.read_text() + "dropper: Miscellaneous.GenericNvmController @ sysbus 0x40001000\n    Nvm: selected\n")
    path.write_text(path.read_text() + "nvm_controller: dropper\n")
    with pytest.raises(ProfileError, match="metadata_fault.fault_types.*command_drop.*NVMemory"):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace("fault_types: [command_drop]", "fault_types: [power_loss]"))
    assert load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("campaign", ["hook_fault", "confirm_cycle"])
def test_bus_fault_campaign_refuses_separate_controller_path(tmp_path: Path, campaign: str) -> None:
    spec = "enabled: true, fault_types: [bit_corruption]"
    if campaign == "confirm_cycle":
        spec += ", confirm_function: '0x10000000'"
    path = _model_profile(tmp_path, "NVMemory", "  boot_cycles: 2\n  boot_cycle_hook: examples/phase2_mram_parity/hook.py\n  " + campaign + ": {" + spec + "}")
    platform = tmp_path / "storage.repl"
    platform.write_text(platform.read_text() + "nvm_ctrl: Miscellaneous.NVMemoryController @ sysbus 0x40001000\n    Nvm: selected\n")
    path.write_text(path.read_text().replace("flash_backend: selected", "flash_backend: nvm_ctrl"))
    with pytest.raises(ProfileError, match=campaign + ".*NVMemory"):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace("flash_backend: nvm_ctrl", "flash_backend: selected"))
    assert load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("campaign", ["hook_fault", "confirm_cycle"])
def test_faulted_bus_writes_require_a_python_hook(tmp_path: Path, campaign: str) -> None:
    spec = "enabled: true, fault_types: [command_drop]"
    if campaign == "confirm_cycle":
        spec += ", confirm_function: '0x10000000'"
    path = _model_profile(tmp_path, "NVMemory", "  boot_cycles: 2\n  boot_cycle_hook: scripts/run_runtime_fault_sweep.resc\n  " + campaign + ": {" + spec + "}")
    with pytest.raises(ProfileError, match=campaign + ".*boot_cycle_hook"):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace("scripts/run_runtime_fault_sweep.resc", "examples/phase2_mram_parity/hook.py"))
    assert load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("fault", ["instruction_skip", "timed_bit_corruption", "nvs_corruption"])
def test_explicit_operation_index_cannot_encode_an_address_or_variant_fault(tmp_path: Path, fault: str) -> None:
    path = _model_profile(tmp_path, "NVMemory", "  points: [[0, {}]]".format(fault))
    with pytest.raises(ProfileError, match="fault_sweep.points.*" + fault + ".*NVMemory"):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace(fault, "power_loss"))
    assert load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("fault", ["reset_at_time", "command_drop"])
def test_multi_fault_sequence_refuses_types_its_stage_runner_cannot_arm(tmp_path: Path, fault: str) -> None:
    path = _model_profile(tmp_path, "NVMemory", "  multi_fault: {enabled: true, strategy: explicit, sequences: [[[0, power_loss], [1, " + fault + "]]]}")
    platform = tmp_path / "storage.repl"
    platform.write_text(platform.read_text() + "dropper: Miscellaneous.GenericNvmController @ sysbus 0x40001000\n    Nvm: selected\n")
    path.write_text(path.read_text() + "nvm_controller: dropper\n")
    with pytest.raises(ProfileError, match="multi_fault.sequences.*" + fault + ".*NVMemory"):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace(fault, "power_loss"))
    assert load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("types", ["[i2c_timeout]", "[]"])
def test_i2c_config_type_list_cannot_disagree_with_the_scheduled_faults(tmp_path: Path, types: str) -> None:
    path = _model_profile(tmp_path, "NVMemory", "  fault_types: [i2c_nack]\n  i2c_fault_config: {peripheral_name: proxy, fault_types: " + types + "}")
    platform = tmp_path / "storage.repl"
    platform.write_text(platform.read_text() + "proxy: I2C.I2CFaultProxy @ sysbus 0x40003000\n")
    with pytest.raises(ProfileError, match="i2c_fault_config.fault_types.*fault_sweep.fault_types"):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace("fault_types: " + types, "fault_types: [i2c_nack]"))
    assert load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("fault", ["power_loss", "bit_corruption", "driver_error"])
@pytest.mark.parametrize("backend", ["alias", "controller"])
def test_write_fault_arming_cannot_use_unforwarded_alias_properties(tmp_path: Path, fault: str, backend: str) -> None:
    path = _model_profile(tmp_path, "NVMemory", "  fault_types: [{}]".format(fault))
    platform = tmp_path / "storage.repl"
    platform.write_text(platform.read_text() +
                        "alias: Memory.NVMemory @ sysbus 0x10300000\n    AliasTarget: selected\n"
                        "controller: Miscellaneous.NVMemoryController @ sysbus 0x40001000\n    Nvm: alias\n")
    path.write_text(path.read_text().replace("flash_backend: selected", "flash_backend: " + backend))
    with pytest.raises(ProfileError, match=fault + ".*AliasTarget.*flash_backend"):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace("flash_backend: " + backend, "flash_backend: selected"))
    assert load_profile(path, repo_root=ROOT)


@pytest.mark.parametrize("backend", ["alias", "controller"])
def test_read_fault_arming_cannot_use_unforwarded_alias_properties(tmp_path: Path, backend: str) -> None:
    path = _model_profile(tmp_path, "NVMemory", "  fault_types: [read_bit_flip]\n  read_fault_config: {target_regions: [{start: 0x10200000, end: 0x10200004}]}")
    platform = tmp_path / "storage.repl"
    platform.write_text(platform.read_text() +
                        "alias: Memory.NVMemory @ sysbus 0x10300000\n    AliasTarget: selected\n"
                        "controller: Miscellaneous.NVMemoryController @ sysbus 0x40001000\n    Nvm: alias\n")
    path.write_text(path.read_text().replace("flash_backend: selected", "flash_backend: " + backend))
    with pytest.raises(ProfileError, match="read_bit_flip.*AliasTarget.*NVMemory"):
        load_profile(path, repo_root=ROOT)
    path.write_text(path.read_text().replace("flash_backend: " + backend, "flash_backend: selected"))
    assert load_profile(path, repo_root=ROOT)


def test_supported_fault_type_families_load_without_refusal(tmp_path: Path) -> None:
    # 1. OTP on cortex_m0_otp.repl (state mode)
    (tmp_path / "otp").mkdir(exist_ok=True)
    otp_prof = _write_minimal_working_profile(
        tmp_path / "otp",
        platform="platforms/cortex_m0_otp.repl",
        flash_backend="nvm_ctrl",
        extra_top="otp_peripheral: otp",
        extra_fault_sweep="  fault_types: [otp_blow_nop]",
    )
    otp_prof.write_text(
        otp_prof.read_text(encoding="utf-8").replace("evaluation_mode: execute", "evaluation_mode: state"),
        encoding="utf-8",
    )
    assert load_profile(otp_prof, repo_root=ROOT).dropped_fault_types == []

    # 2. command_drop on cortex_m0_nvm_generic_ctrl.repl (state mode)
    (tmp_path / "gfc").mkdir(exist_ok=True)
    gfc_prof = _write_minimal_working_profile(
        tmp_path / "gfc",
        platform="platforms/cortex_m0_nvm_generic_ctrl.repl",
        flash_backend="nvm_ctrl",
        extra_fault_sweep="  fault_types: [command_drop]",
        extra_top="nvm_controller: nvm_ctrl",
    )
    gfc_prof.write_text(
        gfc_prof.read_text(encoding="utf-8").replace("evaluation_mode: execute", "evaluation_mode: state"),
        encoding="utf-8",
    )
    assert load_profile(gfc_prof, repo_root=ROOT).dropped_fault_types == []

    # 3. interrupted_erase on MappedMRAMTracker with EraseAddressRegisterOffset
    (tmp_path / "erase_mram").mkdir(exist_ok=True)
    erase_prof = _write_minimal_working_profile(
        tmp_path / "erase_mram",
        platform="examples/per_image_success/platform.repl",
        flash_backend="tracker",
        exec_slot="{ base: 0x10100000, size: 0x1000 }",
        staging_slot="{ base: 0x10101000, size: 0x1000 }",
        extra_fault_sweep="  fault_types: [interrupted_erase]",
    )
    prof = load_profile(erase_prof, repo_root=ROOT)
    assert prof.dropped_fault_types == []


@pytest.mark.parametrize(
    "profile_rel",
    [
        "profiles/naive_partial_staging.yaml",
        "profiles/nxboot_style_partial_staging.yaml",
        "profiles/mcuboot_partial_staging.yaml",
    ],
)
def test_validate_profile_runtime_inputs_partial_staging_profiles(profile_rel: str) -> None:
    prof = load_profile(ROOT / profile_rel, repo_root=ROOT)
    validate_profile_runtime_inputs(prof, ROOT)
    validate_profile_runtime_inputs(prof, ROOT)

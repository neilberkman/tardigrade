#!/usr/bin/env python3
"""Acceptance tests for Round 65 items 243, 244, and 256.

- Item 243: unknown profile keys rejected by default with closest-key
  suggestions, opt-out via --allow-unknown-keys, all tracked profiles load.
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


# ---------------------------------------------------------------------------
# Item 243: Unknown keys rejected by default with closest-key suggestions
# ---------------------------------------------------------------------------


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


def test_allow_unknown_keys_opt_out_and_strict_precedence(tmp_path: Path) -> None:
    path = _write_minimal_working_profile(
        tmp_path,
        extra_fault_sweep="  max_write: 5",
    )
    profile = load_profile(path, repo_root=ROOT, allow_unknown_keys=True)
    assert profile.name == "validation_test"

    # --strict-profile always rejects unknown keys even if allow_unknown_keys=True.
    with pytest.raises(ProfileError, match="max_write"):
        load_profile(path, repo_root=ROOT, strict=True, allow_unknown_keys=True)


def test_cli_allow_unknown_keys_flag_present(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        ["audit_bootloader.py", "--profile", "p.yaml", "--output", "out.json", "--allow-unknown-keys"],
    )
    args = audit_bootloader.parse_args()
    assert args.allow_unknown_keys is True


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
    assert "tried" in err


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
    assert "faultFlash" in err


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


def test_partial_unsupported_fault_types_warn_and_surface_in_verdict(tmp_path: Path) -> None:
    path = _write_minimal_working_profile(
        tmp_path,
        platform="platforms/cortex_m4_flash_fast.repl",
        flash_backend="faultFlash",
        exec_slot="{ base: 0x0000C000, size: 0x1000 }",
        staging_slot="{ base: 0x0000D000, size: 0x1000 }",
        extra_fault_sweep="  fault_types: [power_loss, i2c_nack]",
    )
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        profile = load_profile(path, repo_root=ROOT)
    assert any("i2c_nack" in str(w.message) and "I2CFaultProxy" in str(w.message) for w in caught)
    assert len(profile.dropped_fault_types) == 1
    assert profile.dropped_fault_types[0]["fault_type"] == "i2c_nack"

    verdict = compute_verdict(
        {
            "total_fault_points": 3,
            "issue_points": 0,
            "bricks": 0,
            "dropped_fault_types": profile.dropped_fault_types,
        },
        ExpectConfig(should_find_issues=False),
    )
    assert verdict.startswith("PASS")
    assert "i2c_nack" in verdict
    assert "I2CFaultProxy" in verdict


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

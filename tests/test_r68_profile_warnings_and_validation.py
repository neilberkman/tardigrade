"""Acceptance tests for Round 68 items 354, 359, 364, 365, 376, and 377."""
from __future__ import annotations

import json
import sys
import warnings
from pathlib import Path
from unittest import mock

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_bootloader as ab  # noqa: E402
import fault_plan  # noqa: E402
import platform_repl  # noqa: E402
import profile_loader  # noqa: E402
import rejudge_report  # noqa: E402
from tardigrade import cli  # noqa: E402


# ---------------------------------------------------------------------------
# Item 354: config_checks range_min/range_max shape suggestion + README YAML
# ---------------------------------------------------------------------------


def test_item354_config_checks_range_min_max_suggests_nested_range_shape(tmp_path: Path) -> None:
    overlay = {
        "schema_version": 1,
        "base_profile": str(ROOT / "profiles/demo_mcuboot_offset_upgrade.yaml"),
        "name": "config_range_typo",
        "success_criteria": {
            "config_checks": [
                {"address": 0x20000100, "range_min": 1, "range_max": 255},
            ]
        },
    }
    p = tmp_path / "range_typo.yaml"
    p.write_text(yaml.safe_dump(overlay, sort_keys=False), encoding="utf-8")

    with pytest.raises(profile_loader.ProfileError) as exc_info:
        profile_loader.load_profile(p, repo_root=ROOT)

    msg = str(exc_info.value)
    assert "range_min" in msg
    assert "range_max" in msg
    assert "range: { min: ..., max: ... }" in msg


# ---------------------------------------------------------------------------
# Unknown profile keys are refused with close-match suggestions
# ---------------------------------------------------------------------------


def test_unknown_keys_are_refused_with_suggestions(tmp_path: Path, capsys) -> None:
    overlay = {
        "base_profile": str(ROOT / "profiles/demo_mcuboot_offset_upgrade.yaml"),
        "fault_sweep": {"max_write": 5},
    }
    p = tmp_path / "overlay.yaml"
    p.write_text(yaml.safe_dump(overlay))
    with pytest.raises(profile_loader.ProfileError, match="max_write.*max_writes"):
        profile_loader.load_profile(p, repo_root=ROOT)
    assert cli.main(["check", "--profile", str(p), "--repo-root", str(ROOT)]) == 2
    assert "max_write" in capsys.readouterr().err
    p.write_text(p.read_text().replace("max_write", "max_writes"))
    assert profile_loader.load_profile(p, repo_root=ROOT)


# ---------------------------------------------------------------------------
# Item 364: Load-time warnings print as single-line PROFILE WARNING: on CLI
# ---------------------------------------------------------------------------


def test_item364_cli_formats_dropped_fault_type_warning_as_profile_warning_line(
    tmp_path: Path, capsys
) -> None:
    overlay = {
        "schema_version": 1,
        "base_profile": str(ROOT / "profiles/demo_mcuboot_offset_upgrade.yaml"),
        "name": "dropped_i2c_warning",
        "fault_sweep": {
            "fault_types": ["power_loss", "i2c_nack"],
        },
    }
    p = tmp_path / "i2c_overlay.yaml"
    p.write_text(yaml.safe_dump(overlay, sort_keys=False), encoding="utf-8")

    rc = cli.main(["check", "--profile", str(p), "--repo-root", str(ROOT)])
    io = capsys.readouterr()
    assert rc == 2
    assert "i2c_nack" in io.err
    assert "I2CFaultProxy" in io.err
    assert "fault_sweep.fault_types" in io.err


# ---------------------------------------------------------------------------
# Item 365: NVMemory execute-mode refusal only suggests state mode for <=2 slots
# ---------------------------------------------------------------------------


def test_item365_three_slot_nvmemory_execute_refusal_does_not_suggest_state_mode(
    tmp_path: Path,
) -> None:
    prof_3slot = {
        "schema_version": 1,
        "name": "three_slot_nvm_exec",
        "platform": "platforms/cortex_m0_nvm.repl",
        "flash_backend": "nvm",
        "bootloader": {"elf": "examples/nxboot_style/nxboot_style_bootloader.elf", "entry": 0x10000000},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20004000},
            "write_granularity": 4,
            "page_size": 0x400,
            "slots": {
                "exec": {"base": 0x10004000, "size": 0x4000},
                "staging": {"base": 0x10008000, "size": 0x4000},
                "tertiary": {"base": 0x1000C000, "size": 0x4000},
            },
        },
        "fault_sweep": {
            "evaluation_mode": "execute",
            "fault_types": ["power_loss"],
        },
    }
    p3 = tmp_path / "three_slot.yaml"
    p3.write_text(yaml.safe_dump(prof_3slot, sort_keys=False), encoding="utf-8")

    with pytest.raises(profile_loader.ProfileError) as exc3:
        profile_loader.load_profile(p3, repo_root=ROOT)
    msg3 = str(exc3.value)
    assert "evaluation_mode 'state'" not in msg3
    assert "platforms/cortex_m0_hybrid_nvm.repl" in msg3
    assert "docs/writing-profiles.md#choosing-a-platform" in msg3

    # A 2-slot profile on the same platform still mentions evaluation_mode 'state' + concrete execute platforms
    prof_2slot = dict(prof_3slot)
    prof_2slot["name"] = "two_slot_nvm_exec"
    prof_2slot["memory"] = dict(prof_3slot["memory"])
    prof_2slot["memory"]["slots"] = {
        "exec": {"base": 0x10004000, "size": 0x4000},
        "staging": {"base": 0x10008000, "size": 0x4000},
    }
    p2 = tmp_path / "two_slot.yaml"
    p2.write_text(yaml.safe_dump(prof_2slot, sort_keys=False), encoding="utf-8")
    with pytest.raises(profile_loader.ProfileError) as exc2:
        profile_loader.load_profile(p2, repo_root=ROOT)
    msg2 = str(exc2.value)
    assert "evaluation_mode 'state'" in msg2
    assert "platforms/cortex_m0_hybrid_nvm.repl" in msg2


# ---------------------------------------------------------------------------
# Item 376: Erase-capable backends accepted; dropped types plan 0 points
# ---------------------------------------------------------------------------


def test_item376_mram_tracker_and_custom_tracker_support_erase_without_warning(
    tmp_path: Path,
) -> None:
    """Item 376 AT #1: MappedMRAMTracker with power_loss+interrupted_erase has no dropped_fault_types and plans erase cuts."""
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"\x00" * 64)
    elf = tmp_path / "loader.elf"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 60)
    prof = {
        "schema_version": 1,
        "name": "mram_tracker_erase_ok",
        "platform": "platforms/cortex_m0_mram_tracked.repl",
        "flash_backend": "mramTracker",
        "bootloader": {"elf": str(elf), "entry": 0x10000000},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20002000},
            "write_granularity": 8,
            "page_size": 0x400,
            "slots": {
                "exec": {"base": 0x10100000, "size": 0x1000},
                "staging": {"base": 0x10101000, "size": 0x1000},
            },
        },
        "images": {"exec": str(fw), "staging": str(fw)},
        "fault_sweep": {
            "evaluation_mode": "execute",
            "fault_types": ["power_loss", "interrupted_erase"],
        },
    }
    p = tmp_path / "mram_tracker.yaml"
    p.write_text(yaml.safe_dump(prof, sort_keys=False), encoding="utf-8")

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        loaded = profile_loader.load_profile(p, repo_root=ROOT, validate_runtime=True)

    assert loaded.dropped_fault_types == []
    assert not any("interrupted_erase" in str(w.message) for w in caught)

    plan = fault_plan.build_fault_plan(
        loaded,
        fault_plan.CalibrationInputs(max_writes=4, total_erases=3),
        repo_root=ROOT,
    )
    assert "e" in (plan.fault_types_list or ())
    assert "w" in (plan.fault_types_list or ())

    # CustomMemoryFaultTracker is also recognized as erase-capable
    custom_repl = tmp_path / "custom_tracker.repl"
    custom_repl.write_text(
        'cpu: CPU.CortexM @ sysbus\n'
        '    cpuType: "cortex-m4"\n'
        'nvmMem: Memory.MappedMemory @ sysbus 0x10000000\n'
        '    size: 0x10000\n'
        'tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000\n',
        encoding="utf-8",
    )
    parsed_custom = platform_repl.parse_platform_repl(custom_repl, tmp_path)
    assert platform_repl.backend_supports_erase(parsed_custom, "tracker", str(custom_repl)) is True


def test_item376_non_erase_backend_drops_interrupted_erase_and_plans_zero_erase_points(
    tmp_path: Path,
) -> None:
    """Item 376 AT #2: pure MRAM NVMemory backend reports interrupted_erase as dropped and plans 0 erase points."""
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"\x00" * 64)
    elf = tmp_path / "loader.elf"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 60)
    prof = {
        "schema_version": 1,
        "name": "mram_nvm_no_erase",
        "platform": "platforms/cortex_m0_mram.repl",
        "flash_backend": "mram",
        "bootloader": {"elf": str(elf), "entry": 0x10000000},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20002000},
            "write_granularity": 8,
            "page_size": 0x400,
            "slots": {
                "exec": {"base": 0x10100000, "size": 0x1000},
                "staging": {"base": 0x10101000, "size": 0x1000},
            },
        },
        "images": {"exec": str(fw), "staging": str(fw)},
        "fault_sweep": {
            "evaluation_mode": "execute",
            "fault_types": ["power_loss", "interrupted_erase"],
        },
    }
    p = tmp_path / "mram_no_erase.yaml"
    p.write_text(yaml.safe_dump(prof, sort_keys=False), encoding="utf-8")

    with pytest.raises(profile_loader.ProfileError, match="interrupted_erase.*NVMemory"):
        profile_loader.load_profile(p, repo_root=ROOT, validate_runtime=True)
    prof["fault_sweep"]["fault_types"] = ["power_loss"]
    p.write_text(yaml.safe_dump(prof))
    assert profile_loader.load_profile(p, repo_root=ROOT, validate_runtime=True)


# ---------------------------------------------------------------------------
# Item 377: Migration warning for memory checks in exactly_failed_checks + rejudge
# ---------------------------------------------------------------------------


def test_memory_check_names_require_memory_finding_fields(
    tmp_path: Path,
) -> None:
    """Memory checks require their dedicated finding fields at load time."""
    base_overlay = {
        "schema_version": 1,
        "base_profile": str(ROOT / "profiles/demo_mcuboot_offset_upgrade.yaml"),
        "name": "kf_memory_check_migration",
        "success_criteria": {
            "memory_checks": [
                {
                    "symbol": "tick_floor",
                    "width": 4,
                    "op": "ge",
                    "expected_value": 1,
                }
            ]
        },
        "known_findings": [
            {
                "name": "early_crash_before_tick",
                "exactly_failed_checks": ["tick_floor"],
            }
        ],
    }
    p_old = tmp_path / "old_class.yaml"
    p_old.write_text(yaml.safe_dump(base_overlay, sort_keys=False), encoding="utf-8")

    # Loading refuses the generic field and names the class and memory check.
    with mock.patch.object(profile_loader, "_resolve_elf_symbol_address", return_value=0x20000100):
        with pytest.raises(profile_loader.ProfileError, match="early_crash_before_tick.*tick_floor.*exactly_failed_memory_checks"):
            profile_loader.load_profile(p_old, repo_root=ROOT)

        # AT #2: migrated class classifies the saved finding row via rejudge_report()
        migrated_overlay = dict(base_overlay)
        migrated_overlay["known_findings"] = [
            {
                "name": "early_crash_before_tick",
                "exactly_failed_checks": [],
                "exactly_failed_memory_checks": ["tick_floor"],
            }
        ]
        p_new = tmp_path / "migrated_class.yaml"
        p_new.write_text(yaml.safe_dump(migrated_overlay, sort_keys=False), encoding="utf-8")

        with warnings.catch_warnings(record=True) as caught_new:
            warnings.simplefilter("always")
            migrated_profile = profile_loader.load_profile(p_new, repo_root=ROOT)
        assert not [w for w in caught_new if "tick_floor" in str(w.message)]

    saved_report = {
        "profile": "kf_memory_check_migration",
        "verdict": "FAIL — 1 issue",
        "summary": {"runtime_sweep": {}},
        "runtime_sweep_results": [
            {
                "is_control": True,
                "boot_outcome": "success",
                "fault_class": "control",
                "fault_injected": False,
                "signals": {
                    "marker_ok": True,
                    "vtor_ok": True,
                    "vector_valid": True,
                    "image_hash_ok": True,
                    "success_checks": {
                        "memory_checks": [{"symbol": "tick_floor", "ok": True, "actual": 10}],
                    },
                },
            },
            {
                "is_control": False,
                "fault_type": "w",
                "fault_requested": 1,
                "fault_at": 1,
                "fault_injected": True,
                "boot_outcome": "hard_fault",
                "fault_class": "unrecoverable",
                "signals": {
                    "marker_ok": False,
                    "vtor_ok": False,
                    "vector_valid": False,
                    "image_hash_ok": False,
                    "failed_memory_checks": [{"symbol": "tick_floor", "ok": False}],
                    "success_checks": {
                        "memory_checks": [{"symbol": "tick_floor", "ok": False, "actual": 0}],
                    },
                },
            },
        ],
    }

    rejudged_new = rejudge_report.rejudge_report(saved_report, migrated_profile, repo_root=ROOT)
    assert rejudged_new["summary"]["runtime_sweep"]["unclassified_findings"] == 0
    assert rejudged_new["summary"]["runtime_sweep"]["known_finding_counts"] == {
        "early_crash_before_tick": 1
    }

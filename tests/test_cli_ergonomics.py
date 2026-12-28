"""Tests for Item 141: --workers=profile, allow_abbrev=False, and CLI campaign overrides."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_bootloader
from profile_loader import ProfileError, load_profile


def _write_state_search_profile(tmp_path: Path, *, mram: bool = True, ss_workers: int = 2) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    repl = tmp_path / ("board_mram.repl" if mram else "board_flash.repl")
    repl.write_text(
        'using "platforms/cortex_m0_mram_tracked.repl"\n' if mram
        else 'using "platforms/cortex_m4_flash_fast.repl"\nfaultFlash: Miscellaneous.NRF52NVMC @ sysbus 0x4001E000\n',
        encoding="utf-8",
    )
    elf = tmp_path / "boot.elf"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 60)
    img_exec = tmp_path / "exec.bin"
    img_exec.write_bytes(b"\x00\x00\x02\x20\x01\x01\x00\x10" + b"\x11" * 248)
    img_staging = tmp_path / "staging.bin"
    img_staging.write_bytes(b"\x00\x00\x02\x20\x01\x01\x00\x10" + b"\x22" * 248)
    fs: dict = {
        "mode": "runtime",
        "evaluation_mode": "execute",
        "phase2_fault": {
            "enabled": True,
            "state_search": {
                "enabled": True,
                "workers": ss_workers,
                "shard_count": 2,
                "shard_index": 0,
            },
        },
    }
    if mram:
        fs["mram_torn_word"] = ["untouched", "corrupted"]
    else:
        fs["torn_word"] = ["fixed", "untouched"]

    data = {
        "schema_version": 1,
        "name": "cli_ergonomics_test",
        "platform": repl.name,
        "flash_backend": "mramTracker" if mram else "faultFlash",
        "bootloader": {"elf": "boot.elf", "entry": "0x10000000"},
        "memory": {
            "sram": {"start": "0x20000000", "end": "0x20020000"},
            "slots": {
                "exec": {"base": "0x10000000", "size": "0x10000"},
                "staging": {"base": "0x10010000", "size": "0x10000"},
            },
            "write_granularity": 4,
        },
        "images": {"exec": "exec.bin", "staging": "staging.bin"},
        "success_criteria": {"vtor_in_slot": "exec"},
        "fault_sweep": fs,
    }
    prof_path = tmp_path / "profile.yaml"
    prof_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return prof_path


def test_workers_profile_and_auto_defer_to_state_search_workers(tmp_path: Path):
    prof = load_profile(_write_state_search_profile(tmp_path, ss_workers=2))

    # Omitted --workers defers to state_search.workers == 2.
    args_default = audit_bootloader.parse_args(
        ["--profile", str(prof.profile_path), "--output", str(tmp_path / "out.json")]
    )
    assert audit_bootloader._resolve_effective_workers(args_default, prof) == 2

    # --workers profile explicitly defers to state_search.workers == 2.
    args_profile = audit_bootloader.parse_args(
        [
            "--profile", str(prof.profile_path),
            "--output", str(tmp_path / "out.json"),
            "--workers", "profile",
        ]
    )
    assert getattr(args_profile, "_workers_explicit", False) is False
    assert audit_bootloader._resolve_effective_workers(args_profile, prof) == 2

    # --workers=auto also defers to state_search.workers == 2.
    args_auto = audit_bootloader.parse_args(
        [
            "--profile", str(prof.profile_path),
            "--output", str(tmp_path / "out.json"),
            "--workers=auto",
        ]
    )
    assert audit_bootloader._resolve_effective_workers(args_auto, prof) == 2

    # Explicit --workers 1 overrides state_search.workers to 1.
    args_one = audit_bootloader.parse_args(
        [
            "--profile", str(prof.profile_path),
            "--output", str(tmp_path / "out.json"),
            "--workers", "1",
        ]
    )
    assert getattr(args_one, "_workers_explicit", False) is True
    assert audit_bootloader._resolve_effective_workers(args_one, prof) == 1

    # Invalid --workers rejected with exit 2.
    with pytest.raises(SystemExit) as exc_info:
        audit_bootloader.parse_args(
            [
                "--profile", str(prof.profile_path),
                "--output", str(tmp_path / "out.json"),
                "--workers", "banana",
            ]
        )
    assert exc_info.value.code == 2


def test_allow_abbrev_false_rejects_flag_prefixes(tmp_path: Path):
    from tardigrade import cli

    with pytest.raises(SystemExit) as exc_info:
        audit_bootloader.parse_args(["--prof", "foo.yaml", "--ou", "out.json"])
    assert exc_info.value.code == 2

    with pytest.raises(SystemExit) as exc_info2:
        audit_bootloader.parse_args(
            ["--profile", "foo.yaml", "--output", "out.json", "--co", "chains.yaml"]
        )
    assert exc_info2.value.code == 2

    with pytest.raises(SystemExit) as exc_cli:
        cli.main(["audit", "--prof", "foo.yaml", "--ou", "out.json"])
    assert exc_cli.value.code == 2


def test_cli_torn_word_shard_replay_and_plan_overrides(tmp_path: Path):
    prof_path = _write_state_search_profile(tmp_path, mram=True, ss_workers=2)
    prof = load_profile(prof_path)
    args = audit_bootloader.parse_args(
        [
            "--profile", str(prof_path),
            "--output", str(tmp_path / "out.json"),
            "--torn-word-mode", "untouched",
            "--shard-count", "4",
            "--shard-index", "2",
            "--replay-only",
        ]
    )
    audit_bootloader._apply_cli_profile_overrides(prof, args, tmp_path)

    assert prof.fault_sweep.mram_torn_word == "untouched"
    assert prof.fault_sweep.mram_torn_word_choices == ()
    assert prof.fault_sweep.phase2_fault.state_search.shard_count == 4
    assert prof.fault_sweep.phase2_fault.state_search.shard_index == 2
    assert prof.fault_sweep.phase2_fault.state_search.replay_only is True
    assert prof.fault_sweep.phase2_fault.state_search.plan_only is False

    # Verify emitted Robot vars reflect overrides without rewriting YAML.
    rv = dict(item.split(":", 1) for item in prof.robot_vars(tmp_path))
    assert rv["MRAM_TORN_WORD"] == "untouched"
    assert "MRAM_TORN_WORD_CHOICES" not in rv
    ss_runtime = json.loads(base64.b64decode(rv["PHASE2_STATE_SEARCH_B64"]).decode("utf-8"))
    assert ss_runtime["shard_count"] == 4
    assert ss_runtime["shard_index"] == 2
    assert ss_runtime["replay_only"] is True

    # --plan-only works independently and rejects combination with --replay-only.
    prof_plan = load_profile(prof_path)
    args_plan = audit_bootloader.parse_args(
        [
            "--profile", str(prof_path),
            "--output", str(tmp_path / "out.json"),
            "--plan-only",
        ]
    )
    audit_bootloader._apply_cli_profile_overrides(prof_plan, args_plan, tmp_path)
    assert prof_plan.fault_sweep.phase2_fault.state_search.plan_only is True
    assert prof_plan.fault_sweep.phase2_fault.state_search.replay_only is False

    args_both = audit_bootloader.parse_args(
        [
            "--profile", str(prof_path),
            "--output", str(tmp_path / "out.json"),
            "--replay-only",
            "--plan-only",
        ]
    )
    with pytest.raises(ProfileError, match="cannot both be enabled"):
        audit_bootloader._apply_cli_profile_overrides(load_profile(prof_path), args_both, tmp_path)

    # Multi-mode comma-separated and repeatable forms also work.
    prof2 = load_profile(prof_path)
    args2 = audit_bootloader.parse_args(
        [
            "--profile", str(prof_path),
            "--output", str(tmp_path / "out.json"),
            "--torn-word-mode", "untouched,programmed",
            "--torn-word-mode", "corrupted",
        ]
    )
    audit_bootloader._apply_cli_profile_overrides(prof2, args2, tmp_path)
    assert [m for m, _w in prof2.fault_sweep.mram_torn_word_choices] == [
        "untouched",
        "programmed",
        "corrupted",
    ]

    # Invalid shard_index >= shard_count fails loudly.
    prof3 = load_profile(prof_path)
    args3 = audit_bootloader.parse_args(
        [
            "--profile", str(prof_path),
            "--output", str(tmp_path / "out.json"),
            "--shard-index", "5",
        ]
    )
    with pytest.raises(ProfileError, match="effective shard_index"):
        audit_bootloader._apply_cli_profile_overrides(prof3, args3, tmp_path)

    # Non-MRAM profile overrides torn_word cleanly.
    flash_prof = load_profile(_write_state_search_profile(tmp_path / "flash", mram=False))
    args_flash = audit_bootloader.parse_args(
        [
            "--profile", str(flash_prof.profile_path),
            "--output", str(tmp_path / "out.json"),
            "--torn-word-mode", "untouched",
        ]
    )
    audit_bootloader._apply_cli_profile_overrides(flash_prof, args_flash, tmp_path / "flash")
    assert flash_prof.fault_sweep.torn_word == "untouched"
    assert flash_prof.fault_sweep.torn_word_choices == ()

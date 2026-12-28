# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 68 items 351 and 353 (external profile paths, project_root, erase_fill, trigger errors, Robot failure ordering)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from unittest import mock

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import audit_bootloader  # noqa: E402
import debug_point  # noqa: E402
import export_repro  # noqa: E402
import merge_state_search  # noqa: E402
import platform_repl  # noqa: E402
import process_cleanup  # noqa: E402
import profile_loader  # noqa: E402
import rejudge_report  # noqa: E402
import renode_runner  # noqa: E402
import trigger_discovery  # noqa: E402
from tardigrade import cli  # noqa: E402


def _make_fake_checkout_and_campaign(tmp_path: Path):
    """Create a realistic checkout with a base profile and an external campaign overlay."""
    checkout = tmp_path / "tardigrade_checkout"
    (checkout / ".git").mkdir(parents=True)
    (checkout / "platforms").mkdir(parents=True)
    (checkout / "scripts").mkdir(parents=True)
    (checkout / "scripts" / "audit_bootloader.py").write_text("# stub\n", encoding="utf-8")
    (checkout / "examples" / "log_kv_recovery").mkdir(parents=True)

    repl_path = checkout / "platforms" / "mram_board.repl"
    repl_path.write_text(
        "cpu: CPU.CortexM @ sysbus\n"
        "    cpuType: \"cortex-m0\"\n"
        "sram: Memory.MappedMemory @ sysbus 0x20000000\n"
        "    size: 0x20000\n"
        "mram: Memory.NVMemory @ sysbus 0x10000000\n"
        "    size: 0x80000\n"
        "    EraseFill: 0x00\n",
        encoding="utf-8",
    )
    elf_path = checkout / "examples" / "log_kv_recovery" / "firmware.elf"
    elf_path.write_bytes((ROOT / "examples/phase2_mram_parity/firmware.elf").read_bytes())
    exec_bin = checkout / "examples" / "log_kv_recovery" / "exec.bin"
    exec_bin.write_bytes(b"\x00\x00\x02\x20\x01\x01\x00\x10" + b"\xAA" * 120)
    staging_bin = checkout / "examples" / "log_kv_recovery" / "staging.bin"
    staging_bin.write_bytes(b"\x00\x00\x02\x20\x01\x01\x00\x10" + b"\xBB" * 120)

    base_profile = checkout / "examples" / "log_kv_recovery" / "profile.yaml"
    base_profile.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "name": "log_kv_base",
                "platform": "platforms/mram_board.repl",
                "flash_backend": "sysbus.mram",
                "bootloader": {
                    "elf": "examples/log_kv_recovery/firmware.elf",
                    "entry": "0x10000000",
                },
                "memory": {
                    "sram": {"start": "0x20000000", "end": "0x20020000"},
                    "slots": {
                        "exec": {"base": "0x10000000", "size": "0x10000"},
                        "staging": {"base": "0x10010000", "size": "0x10000"},
                    },
                    "write_granularity": 4,
                    "erase_fill": 0x00,
                },
                "images": {
                    "exec": "examples/log_kv_recovery/exec.bin",
                    "staging": "examples/log_kv_recovery/staging.bin",
                },
                "success_criteria": {"vtor_in_slot": "exec"},
                "fault_sweep": {
                    "mode": "runtime",
                    "evaluation_mode": "execute",
                    "fault_types": ["power_loss"],
                    "phase2_fault": {
                        "enabled": True,
                        "state_search": {
                            "enabled": True,
                            "corpus": {"path": "chains/base.yaml"},
                        },
                    },
                },
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    campaign = tmp_path / "campaign"
    campaign.mkdir()
    rel_base = os.path.relpath(base_profile, campaign)
    child_profile = campaign / "kv.yaml"
    child_profile.write_text(
        yaml.safe_dump(
            {
                "base_profile": rel_base,
                "name": "kv_campaign",
                "fault_sweep": {
                    "phase2_fault": {
                        "state_search": {
                            "corpus": {"path": "chains/kv.yaml"},
                        },
                    },
                },
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    return checkout, campaign, child_profile, elf_path, repl_path


def test_item351_external_child_profile_resolves_identically_from_campaign_checkout_and_root(
    tmp_path: Path, monkeypatch
) -> None:
    """Item 351: auditing an external child profile from its own dir, checkout, or / resolves identical inputs and corpus."""
    checkout, campaign, child_profile, elf_path, repl_path = (
        _make_fake_checkout_and_campaign(tmp_path)
    )

    # Simulate an installed wheel in site-packages.
    fake_pkg = tmp_path / "venv" / "lib" / "python3.12" / "site-packages" / "tardigrade"
    fake_runtime = fake_pkg / "runtime"
    (fake_runtime / "scripts").mkdir(parents=True)
    (fake_runtime / "scripts" / "audit_bootloader.py").write_text("", encoding="utf-8")
    monkeypatch.setattr(cli, "PACKAGE", fake_pkg)
    monkeypatch.setattr(cli, "RUNTIME", fake_runtime)

    observed = {}
    for label, work_cwd in (
        ("campaign", campaign),
        ("checkout", checkout),
        ("root", Path("/")),
    ):
        monkeypatch.chdir(work_cwd)
        inferred_root = cli._project_root(child_profile, repo_root=None)
        loaded = profile_loader.load_profile(
            child_profile,
            repo_root=inferred_root,
            validate_runtime=True,
        )
        resolved_elf = Path(loaded.resolve_path(inferred_root, loaded.bootloader_elf)).resolve()
        resolved_platform = Path(loaded.resolve_path(inferred_root, loaded.platform)).resolve()
        resolved_corpus = Path(
            loaded.resolve_path(
                inferred_root,
                loaded.fault_sweep.phase2_fault.state_search.corpus.path,
            )
        ).resolve()
        observed[label] = {
            "project_root": inferred_root,
            "elf": resolved_elf,
            "platform": resolved_platform,
            "corpus": resolved_corpus,
        }
        assert str(fake_runtime) not in str(inferred_root)
        assert str(fake_runtime) not in str(resolved_corpus)

    expected = {
        "project_root": campaign.resolve(),
        "elf": elf_path.resolve(),
        "platform": repl_path.resolve(),
        "corpus": (campaign / "chains" / "kv.yaml").resolve(),
    }
    assert observed["campaign"] == expected
    assert observed["checkout"] == expected
    assert observed["root"] == expected


def test_item351_export_repro_debug_and_rejudge_use_recorded_project_root_and_profile_from_other_dir(
    tmp_path: Path, monkeypatch
) -> None:
    """Item 351: export-repro, debug, and report --rejudge use recorded project_root and profile_path without --repo-root."""
    checkout, campaign, child_profile, elf_path, _ = (
        _make_fake_checkout_and_campaign(tmp_path)
    )
    other_dir = tmp_path / "elsewhere"
    other_dir.mkdir()

    # Create a realistic saved audit report recording project_root and profile_path.
    report_path = campaign / "run1.json"
    control_row = {
        "fault_at": -1,
        "fault_type": "control",
        "is_control": True,
        "boot_outcome": "success",
        "signals": {"vtor_ok": True, "recovery_execution": {}},
    }
    failing_row = {
        "fault_at": 1,
        "fault_type": "power_loss",
        "is_control": False,
        "fault_injected": True,
        "boot_outcome": "hard_fault",
        "recovery_state_search": {
            "state_identity": "0123456789abcdef",
            "cuts": [{"operation_index": 1, "fault_type": "power_loss"}],
        },
        "signals": {"vtor_ok": False, "recovery_execution": {}},
    }
    report_payload = {
        "engine": "renode-test",
        "report_schema_version": 1,
        "schema_version": 1,
        "profile": "kv_campaign",
        "profile_path": str(child_profile),
        "project_root": str(campaign.resolve()),
        "verdict": "FAIL — 1 issue",
        "expect": {"should_find_issues": False, "mode": "regression"},
        "calibrated_writes": 2,
        "calibrated_erases": 0,
        "fault_points_tested": 1,
        "runtime_sweep_results": [control_row, failing_row],
        "summary": {
            "runtime_sweep": {
                "total_points": 1,
                "issue_points": 1,
                "control_outcome": "success",
            }
        },
    }
    report_path.write_text(json.dumps(report_payload), encoding="utf-8")

    monkeypatch.chdir(other_dir)

    # 1. debug_point resolves target and ELF from another dir without --repo-root or --profile.
    target = debug_point.resolve_debug_target(
        report=report_path,
        state="0123456789abcdef",
    )
    assert target.elf_path == elf_path.resolve()
    assert target.profile_path == child_profile.resolve()

    # 2. export_repro resolves target and writes a bundle from another dir via CLI without --repo-root.
    out_bundle = other_dir / "repro_bundle"
    written_bundle_calls = []

    def _fake_export_resolved(**kwargs):
        out = Path(kwargs["output"])
        out.mkdir(parents=True, exist_ok=True)
        (out / "README.txt").write_text("repro\n", encoding="utf-8")
        written_bundle_calls.append(kwargs)
        return out

    monkeypatch.setattr(export_repro, "_export_resolved_reproducer", _fake_export_resolved)
    rc_export = cli.main(
        [
            "export-repro",
            "--report",
            str(report_path),
            "--state",
            "0123456789abcdef",
            "--output",
            str(out_bundle),
        ]
    )
    assert rc_export == 0
    assert (out_bundle / "README.txt").is_file()
    assert written_bundle_calls[0]["repo_root"] == campaign.resolve()
    assert written_bundle_calls[0]["target"].elf_path == elf_path.resolve()

    # 3. report --rejudge works from another dir without --repo-root or --profile.
    rejudged_out = other_dir / "rejudged.json"
    rc_rejudge = cli.main(
        [
            "report",
            "--rejudge",
            str(report_path),
            "--output",
            str(rejudged_out),
        ]
    )
    assert rc_rejudge in (0, 1)
    rejudged = json.loads(rejudged_out.read_text(encoding="utf-8"))
    assert rejudged["project_root"] == str(campaign.resolve())
    assert rejudged["profile_path"] == str(child_profile.resolve())


def test_item351_unresolved_input_errors_suggest_repo_root(tmp_path: Path) -> None:
    """Item 351: unresolved profile inputs and missing ELF errors include the --repo-root hint."""
    with pytest.raises(profile_loader.ProfileError) as exc_info:
        profile_loader._resolve_existing_profile_path(
            "examples/missing/firmware.elf",
            repo_root=tmp_path,
            profile_path=tmp_path / "p.yaml",
            ctx="bootloader.elf",
        )
    assert "pass --repo-root <checkout> if these paths are relative to a checkout" in str(
        exc_info.value
    )

    p = tmp_path / "missing_elf.yaml"
    p.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "name": "missing_elf",
                "platform": "platforms/cortex_m4_flash_fast.repl",
                "flash_backend": "faultFlash",
                "bootloader": {"elf": "nonexistent/boot.elf", "entry": "0x08000000"},
                "memory": {
                    "sram": {"start": "0x20000000", "end": "0x20020000"},
                    "slots": {
                        "exec": {"base": "0x08020000", "size": "0x20000"},
                        "staging": {"base": "0x08040000", "size": "0x20000"},
                    },
                },
                "success_criteria": {"vtor_in_slot": "exec"},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    with pytest.raises(debug_point.DebugError) as dbg_exc:
        debug_point._load_profile_and_elf(
            p,
            explicit_elf=None,
            component=None,
            repo_root=tmp_path,
        )
    assert "pass --repo-root <checkout> if these paths are relative to a checkout" in str(
        dbg_exc.value
    )


def test_item353_pre_renode_erase_fill_mismatch_refused_before_renode(
    tmp_path: Path,
) -> None:
    """Item 353: memory.erase_fill disagreeing with platform backend EraseFill is rejected at load."""
    base = ROOT / "profiles" / "demo_mcuboot_offset_upgrade.yaml"
    overlay = tmp_path / "fill_mismatch.yaml"
    overlay.write_text(
        f"base_profile: {base}\n"
        "name: fill_mismatch\n"
        "memory:\n"
        "  erase_fill: 0x00\n",
        encoding="utf-8",
    )
    with pytest.raises(profile_loader.ProfileError) as exc_info:
        profile_loader.load_profile(overlay, repo_root=ROOT, validate_runtime=True)
    msg = str(exc_info.value)
    assert "memory.erase_fill" in msg
    assert "0x00" in msg
    assert "0xFF" in msg

    matching = tmp_path / "fill_match.yaml"
    matching.write_text(
        f"base_profile: {base}\n"
        "name: fill_match\n"
        "memory:\n"
        "  erase_fill: 0xFF\n",
        encoding="utf-8",
    )
    loaded = profile_loader.load_profile(matching, repo_root=ROOT, validate_runtime=True)
    assert loaded.memory.erase_fill == 0xFF


def test_item353_trigger_discovery_uniform_infra_error_reports_error_once(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    """Item 353: when every trigger-discovery attempt fails with one infra error, print once and report ERROR."""
    profile_path = ROOT / "profiles" / "demo_mcuboot_offset_upgrade.yaml"
    output_path = tmp_path / "fm.json"
    shared_cause = (
        "memory.erase_fill (0x00) disagrees with runtime backend sysbus.faultFlash EraseFill (0xFF)"
    )

    attempts = [
        trigger_discovery.TriggerDiscoveryAttempt(
            name="strategy_a",
            update_trigger=None,
            image_load_addresses={},
            image_overrides={},
            calibration={},
            coverage={"status": "unavailable", "reason": "calibration attempt failed"},
            error=(
                "renode-test failed for calibration fault_at=0\n"
                "Robot failure:\n"
                f"  {shared_cause}\n"
                "STDOUT:\n\nSTDERR:\n"
            ),
        ),
        trigger_discovery.TriggerDiscoveryAttempt(
            name="strategy_b",
            update_trigger=None,
            image_load_addresses={},
            image_overrides={},
            calibration={},
            coverage={"status": "unavailable", "reason": "calibration attempt failed"},
            error=(
                "renode-test failed for calibration fault_at=0\n"
                "Robot failure:\n"
                f"  {shared_cause}\n"
                "STDOUT:\n\nSTDERR:\n"
            ),
        ),
    ]
    fake_discovery = trigger_discovery.TriggerDiscoveryResult(
        selected_profile=None,
        selected_robot_vars=None,
        selected_calibration=None,
        selected_strategy=None,
        attempts=attempts,
        failure_reason=shared_cause,
    )

    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda tool: tool)
    monkeypatch.setattr(
        audit_bootloader,
        "should_auto_discover_trigger",
        lambda profile, eval_mode: True,
    )
    monkeypatch.setattr(
        audit_bootloader,
        "discover_update_trigger",
        lambda *args, **kwargs: fake_discovery,
    )

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--output",
            str(output_path),
            "--repo-root",
            str(ROOT),
            "--quick",
        ],
    )
    rc = audit_bootloader.main()
    captured = capsys.readouterr()
    assert rc == audit_bootloader.EXIT_INFRA_FAILURE
    assert captured.err.count(shared_cause) == 1
    assert "could not trigger firmware update" not in captured.out
    assert "could not trigger firmware update" not in captured.err

    report = json.loads(output_path.read_text(encoding="utf-8"))
    assert report["verdict"] == f"ERROR \u2014 {shared_cause}"
    assert report["summary"]["verdict_status"] == "error"
    assert report["error"]["message"] == shared_cause
    assert report["project_root"] == str(ROOT.resolve())


def test_item353_robot_failure_puts_raising_line_first_and_hides_resc_unless_debug(
    tmp_path: Path,
) -> None:
    """Item 353: Robot failure puts the raising line first and moves [resc] lines behind debug."""
    xml_path = tmp_path / "robot_output.xml"
    raising = "RuntimeError: memory.erase_fill (0x00) disagrees with runtime backend sysbus.faultFlash EraseFill (0xFF)"
    xml_path.write_text(
        "<robot><suite><test name='T'><kw name='Run'>"
        "<msg level='FAIL'>"
        "There was an error executing command 'include \"scripts/run_runtime_fault_sweep.py\"':\n"
        "[resc] elf_symbols: could not launch arm-none-eabi-nm: No such file or directory\n"
        "There was an error executing command 'sysbus FindSymbolAt \"flash_area_write\"': Parameters did not match the signature\n"
        "[resc] elf_symbols: GetSymbolAddress(flash_area_write) failed: 'SystemBus' object has no attribute 'GetSymbolAddress'\n"
        "Traceback (most recent call last):\n"
        "  File \"scripts/run_runtime_fault_sweep.py\", line 4200, in validate_image_pad_byte\n"
        f"{raising}\n"
        "</msg>"
        "</kw></test></suite></robot>",
        encoding="utf-8",
    )

    summary = process_cleanup.format_robot_failure_summary(tmp_path)
    lines = summary.splitlines()
    assert lines[0] == "Robot failure:"
    assert lines[1].strip() == raising
    assert "[resc]" not in summary
    assert "FindSymbolAt" not in summary
    assert "GetSymbolAddress" not in summary

    debug_summary = process_cleanup.format_robot_failure_summary(tmp_path, include_resc=True)
    debug_lines = debug_summary.splitlines()
    assert debug_lines[0] == "Robot failure:"
    assert debug_lines[1].strip() == raising
    assert "[resc]" in debug_summary

    # Verify runner failure stream helper hides [resc] by default and shows under debug.
    sample_stderr = "[resc] boot diag\nactual stderr error\n[resc] more diag"
    prev = renode_runner.set_debug_diagnostics(False)
    try:
        assert "[resc]" not in renode_runner._format_failure_stream(sample_stderr)
        assert "actual stderr error" in renode_runner._format_failure_stream(sample_stderr)
        renode_runner.set_debug_diagnostics(True)
        assert "[resc] boot diag" in renode_runner._format_failure_stream(sample_stderr)
    finally:
        renode_runner.set_debug_diagnostics(prev)

# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for tardigrade export-repro / scripts/export_repro.py."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tarfile
import types
import zlib

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import export_repro  # noqa: E402
from export_repro import (  # noqa: E402
    ExportReproError,
    classify_target_license,
    export_reproducer,
    resolve_export_target,
    resolve_platform_and_peripherals,
    verify_exported_state_against_emulator,
)
from recovery_checkpoint import SnapshotWriter  # noqa: E402
from recovery_state import PersistentState  # noqa: E402


PR3011_PROFILE = ROOT / "profiles/mcuboot_pr3011_move_broken.yaml"
MRAM_STATE_SEARCH_PROFILE = (
    ROOT / "examples/phase2_mram_parity/profile_deferred_state_search_16_uncorrectable.yaml"
)
ZEPHYR_NVS_PROFILE = ROOT / "profiles/zephyr_spi_nor_nvs_broken.yaml"
WOLFBOOT_PROFILE = ROOT / "profiles/wolfboot_stm32f4_power_loss_erase.yaml"
ERASE_BEFORE_PROGRAM_PROFILE = ROOT / "examples/erase_before_program/profile.yaml"


def test_per_address_reproducer_uses_last_modeled_sector(tmp_path):
    import ast
    from test_calibration_coverage import per_address_profile
    profile = per_address_profile(tmp_path)
    from debug_point import DebugTarget
    target = DebugTarget(profile, profile.profile_path, Path(profile.resolve_path(ROOT, profile.bootloader_elf)),
        None, "write:0", "write", 0, "w", (), False, None, False, False, row={})
    state = export_repro.ReconstructedState(b"\xff" * 0x18000, 0x08008000, 0x18000,
        "", "", "fast", "faultFlash", (), (), "none", "none", {})
    config, _, _ = export_repro._build_recovery_config_dict(target, state,
        export_repro.LicenseDecision(True, "MIT", "fixture"), ROOT)
    regions, fallback = config["erase_regions"], config["page_size"]
    assert regions
    tree = ast.parse(export_repro._render_reproduce_recovery_py())
    names = {"EraseRegions", "prepare_erase_regions", "erase_geometry_at", "_resolve_slot_hash_extent"}
    ns = {"bisect_right": __import__("bisect").bisect_right, "_read_nvm_bytes": lambda *args: b"\xff" * args[-1], "struct": __import__("struct")}
    exec(compile(ast.Module([node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))
        and node.name in names], type_ignores=[]), "<reproducer>", "exec"), ns)
    assert ns["_resolve_slot_hash_extent"](None, None, "fast", 0x08000000,
        0x08008000, 0x18000, regions, fallback) == (0x8000, "last_erase_sector")


def _make_pr3011_report_with_explanation(
    tmp_path: Path,
    *,
    renode_version: str = "1.17.1",
) -> Path:
    report = {
        "profile": "mcuboot_pr3011_move_broken",
        "profile_path": str(PR3011_PROFILE),
        "verdict": "FAIL",
        "renode_version": f"Renode v{renode_version}",
        "target_source": {
            "name": "MCUboot swap-move status recovery without trailer swap_size",
            "repository": "https://github.com/mcu-tools/mcuboot",
            "revision": "238fb14f6fffa1ab8e8cf0fb1e9be69ff3ee5513",
        },
        "control_result": {
            "is_control": True,
            "fault_at": -1,
            "fault_requested": -1,
            "fault_type": "control",
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recoverable",
            "actual_writes": 389,
            "signals": {"total_ms": 100},
        },
        "runtime_sweep_results": [
            {
                "fault_at": 3,
                "fault_requested": 3,
                "fault_type": "p2",
                "fault_injected": True,
                "fault_address": "0x00033FF0",
                "boot_outcome": "wrong_image",
                "boot_slot": "exec",
                "fault_class": "wrong_image",
                "actual_writes": 389,
                "signals": {
                    "vtor": "0x0000C200",
                    "marker_ok": True,
                    "matched_image": "exec",
                    "image_hash_match": "exec_image",
                },
                "phase2_fault": {
                    "p1_fault_at": 3,
                    "p2_fault_at": 0,
                    "p1_fault_type": "w",
                    "p2_fault_type": "w",
                    "p1_injected": True,
                    "p2_injected": True,
                    "p1_fault_address": "0x00033FE8",
                    "p2_fault_address": "0x00033FF0",
                },
                "failure_explanation": {
                    "point": "power_loss[3] -> power_loss[0]",
                    "fault_class": "wrong_image",
                    "boot_outcome": "wrong_image",
                    "boot_slot": "exec",
                    "message": (
                        "power_loss[3] -> power_loss[0] yielded wrong_image (boot_slot=exec); "
                        "clean control reached success (boot_slot=exec)."
                    ),
                    "cuts": [
                        {
                            "cut": 1,
                            "operation": "write",
                            "operation_index": 3,
                            "fault_type": "power_loss",
                            "address": "0x00033FE8",
                        },
                        {
                            "cut": 2,
                            "operation": "write",
                            "operation_index": 0,
                            "fault_type": "power_loss",
                            "address": "0x00033FF0",
                        },
                    ],
                },
            },
            {
                "fault_at": 99,
                "fault_requested": 99,
                "fault_type": "p2",
                "fault_injected": False,
                "skip_reason": "phase2_no_write_at_index",
                "boot_outcome": "skipped",
                "boot_slot": None,
                "fault_class": "skipped",
                "actual_writes": 4,
                "signals": {},
                "phase2_fault": {
                    "p1_fault_at": 99,
                    "p2_fault_at": 50,
                    "p1_fault_type": "w",
                    "p2_fault_type": "w",
                    "p1_injected": True,
                    "p2_injected": False,
                },
            },
            {
                "fault_at": 7,
                "fault_requested": 7,
                "fault_type": "w",
                "fault_injected": False,
                "infrastructure_error": True,
                "error_kind": "runfor_watchdog",
                "error": "RunFor watchdog expired",
                "boot_outcome": "infra_error",
                "boot_slot": None,
                "fault_class": "infrastructure_error",
                "actual_writes": 0,
                "signals": {},
            },
            {
                "fault_at": 8,
                "fault_requested": 8,
                "fault_type": "w",
                "fault_injected": True,
                "boot_outcome": "timeout",
                "boot_slot": None,
                "fault_class": "incomplete",
                "actual_writes": 8,
                "signals": {"phase2_stop_reason": "wall_timeout(60s)"},
            },
        ],
    }
    path = tmp_path / "pr3011_report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def _make_mram_report_with_snapshot(tmp_path: Path) -> tuple[Path, str, bytes]:
    mram_bytes = bytearray(0x4000)
    mram_bytes[0x0100:0x0108] = b"1LAVTGRT"
    mram_bytes[0x0108:0x0110] = b"DLO1TGRT"
    mram_bytes[0x0110:0x0118] = b"\x00" * 8
    mram_bytes[0x0118:0x0120] = b"ENODGORP"
    state_obj = PersistentState.from_bytes(
        mram_bytes,
        name="nvm",
        base_address=0x10100000,
        uncorrectable_words=(("nvm", 0x0108), ("nvm", 0x0110)),
    )
    state_id = state_obj.identity_hex().lower()
    compressed_b64 = base64.b64encode(zlib.compress(bytes(mram_bytes), level=1)).decode("ascii")
    report = {
        "profile": "phase2_mram_deferred_state_search_16_uncorrectable",
        "profile_path": str(MRAM_STATE_SEARCH_PROFILE),
        "verdict": "FAIL",
        "renode_version": "Renode v1.17.1.40905",
        "control_result": {
            "is_control": True,
            "fault_at": -1,
            "fault_requested": -1,
            "fault_type": "control",
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recoverable",
            "actual_writes": 8,
            "signals": {"total_ms": 25},
        },
        "runtime_sweep_results": [
            {
                "fault_at": 2,
                "fault_requested": 2,
                "fault_type": "rs",
                "fault_injected": True,
                "fault_address": "0x10100100",
                "boot_outcome": "no_boot",
                "boot_slot": None,
                "fault_class": "unrecoverable",
                "actual_writes": 1,
                "mram_torn_word": "uncorrectable_read",
                "signals": {"total_ms": 40},
                "_pre_recovery_state": {
                    "base_address": "0x10100000",
                    "size": len(mram_bytes),
                    "zlib_b64": compressed_b64,
                    "uncorrectable_words": ["0x10100108", "0x10100110"],
                },
                "recovery_state_search": {
                    "generation": 2,
                    "state_identity": state_id,
                    "reused": False,
                    "cut_count": 2,
                    "cuts": [
                        {
                            "cut": 1,
                            "operation": "write",
                            "operation_index": 2,
                            "fault_type": "power_loss",
                            "address": "0x10100110",
                            "offset": 0x0110,
                            "size": 16,
                        },
                        {
                            "cut": 2,
                            "operation": "write",
                            "operation_index": 0,
                            "fault_type": "power_loss",
                            "address": "0x10100100",
                            "offset": 0x0100,
                            "size": 16,
                        },
                    ],
                    "chain": {
                        "cut_count": 2,
                        "text": "write[2]@0x10100110 -> write[0]@0x10100100",
                    },
                },
                "failure_explanation": {
                    "point": "write[2]@0x10100110 -> write[0]@0x10100100",
                    "fault_class": "unrecoverable",
                    "boot_outcome": "no_boot",
                    "boot_slot": None,
                    "state_identity": state_id,
                    "message": (
                        "write[2]@0x10100110 -> write[0]@0x10100100 yielded no_boot; "
                        "clean control reached success (boot_slot=exec)."
                    ),
                    "cuts": [
                        {
                            "cut": 1,
                            "operation": "write",
                            "operation_index": 2,
                            "fault_type": "power_loss",
                            "address": "0x10100110",
                        },
                        {
                            "cut": 2,
                            "operation": "write",
                            "operation_index": 0,
                            "fault_type": "power_loss",
                            "address": "0x10100100",
                        },
                    ],
                    "state_comparison": {
                        "status": "compared",
                        "ranges": [
                            {
                                "address": "0x10100100",
                                "size": 16,
                                "failing_hex": bytes(mram_bytes[0x0100:0x0110]).hex(),
                                "passing_hex": "11" * 16,
                            }
                        ],
                        "uncorrectable_only_in_failing": ["0x10100108", "0x10100110"],
                    },
                },
            }
        ],
    }
    path = tmp_path / "mram_report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return path, state_id, bytes(mram_bytes)


def test_export_reads_report_once(tmp_path, monkeypatch):
    report, state_id, _ = _make_mram_report_with_snapshot(tmp_path)
    original_open = Path.open
    reads = []

    def track_report_open(path, *args, **kwargs):
        if path == report:
            reads.append(path)
        return original_open(path, *args, **kwargs)

    class ReachedLicenseCheck(Exception):
        pass

    def check_license(target, report_data, raw_profile, repo_root):
        assert target.state_identity == state_id
        assert report_data["profile"] == target.profile.name
        raise ReachedLicenseCheck

    monkeypatch.setattr(Path, "open", track_report_open)
    monkeypatch.setattr(export_repro, "classify_target_license", check_license)
    with pytest.raises(ReachedLicenseCheck):
        export_reproducer(report=report, state=state_id, repo_root=ROOT)
    assert reads == [report]


def test_cli_reads_relocated_corpus_report_once_per_command(tmp_path, monkeypatch):
    import debug_point
    from tardigrade.cli import main

    repo_root = tmp_path / "target"
    profile_path = repo_root / "profiles" / "relocated.yaml"
    profile_path.parent.mkdir(parents=True)
    profile = yaml.safe_load(PR3011_PROFILE.read_text(encoding="utf-8"))
    profile["name"] = "relocated_corpus_profile"
    profile_path.write_text(yaml.safe_dump(profile), encoding="utf-8")
    for name in (profile["bootloader"]["elf"], *profile["images"].values(), profile["platform"]):
        destination = repo_root / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, destination)
    shutil.copytree(ROOT / "peripherals", repo_root / "peripherals")

    report_path = _make_pr3011_report_with_explanation(tmp_path)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["profile"] = profile["name"]
    report["profile_path"] = str(profile_path.relative_to(repo_root))
    row = report["runtime_sweep_results"][0]
    row.pop("failure_explanation")
    entry_id = "chain-0123456789abcdef01234567"
    evidence = {
        "enabled": True,
        "operations": [{"operation_selector": "w[3]", "decayed_at": {"trigger": "next_reset", "boot": 1}}],
    }
    contents = b"\xff" * 0xF4000
    state_id = PersistentState.from_bytes(contents, name="nvm", base_address=0xC000).identity_hex()
    row.update(
        boot_outcome="previous_image",
        fault_class="previous_image",
        finding_stage="validated",
        signals={"previous_image_evidence": "matched"},
        corpus_replay={"entry_id": entry_id},
        recovery_state_search={"state_identity": state_id},
        marginal_operations=evidence,
        _pre_recovery_state={
            "base_address": "0x0000C000",
            "zlib_b64": base64.b64encode(zlib.compress(contents)).decode("ascii"),
        },
    )
    report_path.write_text(json.dumps(report), encoding="utf-8")

    def check_debug_target(target, **options):
        assert options["repo_root"] == repo_root
        assert target.profile_path == profile_path
        assert target.elf_path == repo_root / profile["bootloader"]["elf"]
        assert target.state_identity == state_id
        assert target.cuts == ((3, "w"), (0, "w"))
        assert target.expected_outcome == target.expected_fault_class == "previous_image"
        assert target.row["finding_stage"] == "validated"
        assert target.row["marginal_operations"] == evidence
        assert "booted intact" in target.row["failure_explanation"]["message"]

    original_open = Path.open
    reads = []

    def track_report_open(path, *args, **kwargs):
        if path == report_path:
            reads.append(path)
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(debug_point, "run_debug", check_debug_target)
    monkeypatch.setattr(Path, "open", track_report_open)
    common_args = ["--report", str(report_path), "--repo-root", str(repo_root)]
    assert main(["debug", *common_args, "--state", entry_id[:16]]) == 0
    output = tmp_path / "bundle"
    assert main(["export-repro", *common_args, "--point", entry_id, "--output", str(output)]) == 0
    state = json.loads((output / "state" / "persistent_state.json").read_text(encoding="utf-8"))
    assert (output / "state" / "persistent_state.bin").read_bytes() == contents
    assert state["profile"] == profile["name"]
    assert state["persistent_state"]["state_identity"] == state_id
    assert state["report_outcome"] == state["report_fault_class"] == "previous_image"
    assert state["marginal_operations"] == evidence
    assert "booted intact" in state["failure_explanation"]["message"]
    assert reads == [report_path, report_path]


def test_resolve_platform_and_peripherals_bundles_only_needed_sources(tmp_path):
    # 1. MCUboot PR 3011 fast internal flash platform -> only NRF52NVMC/UARTE/TraceReplayEngine + base files
    pr3011_report = _make_pr3011_report_with_explanation(tmp_path)
    t_pr3011 = resolve_export_target(report=pr3011_report, point="3,0", repo_root=ROOT)
    repls, periphs = resolve_platform_and_peripherals(t_pr3011, ROOT)
    assert [p.name for p in repls] == ["cortex_m4_flash_fast.repl"]
    assert [p.name for p in periphs] == [
        "ITardigradeFaultInjectable.cs",
        "FaultTracker.cs",
        "FlashTiming.cs",
        "NRF52UARTE.cs",
        "NVMemoryController.cs",
        "NRF52NVMC.cs",
        "TraceReplayEngine.cs",
    ]

    # 2. MRAM 16b tracked platform -> only MappedMRAMTracker.cs + its base files
    mram_report, state_id, _ = _make_mram_report_with_snapshot(tmp_path)
    t_mram = resolve_export_target(report=mram_report, state=state_id[:12], repo_root=ROOT)
    repls_mram, periphs_mram = resolve_platform_and_peripherals(t_mram, ROOT)
    assert [p.name for p in repls_mram] == ["cortex_m0_mram_tracked_16.repl"]
    assert [p.name for p in periphs_mram] == [
        "ITardigradeFaultInjectable.cs",
        "FaultTracker.cs",
        "MappedMRAMTracker.cs",
    ]

    # 3. Zephyr SPI NOR external NVM platform -> SPINORFlash.cs + dependencies
    t_spinor = resolve_export_target(
        reproduction=json.dumps({"FAULT_POINTS_CSV": "11", "FAULT_TYPE_CSV": "w"}),
        profile=ZEPHYR_NVS_PROFILE,
        repo_root=ROOT,
    )
    repls_spinor, periphs_spinor = resolve_platform_and_peripherals(t_spinor, ROOT)
    assert [p.name for p in repls_spinor] == ["nrf52840_external_nvm.repl"]
    assert "SPINORFlash.cs" in [p.name for p in periphs_spinor]
    assert "STM32F4FlashController.cs" not in [p.name for p in periphs_spinor]


def test_export_directory_and_archive_layout_for_mram_state_search(tmp_path):
    report_path, state_id, mram_bytes = _make_mram_report_with_snapshot(tmp_path)
    out_dir = tmp_path / "mram_bundle"

    exported_path = export_reproducer(
        report=report_path,
        state=state_id[:12],
        output=out_dir,
        repo_root=ROOT,
    )
    assert exported_path == out_dir.resolve()

    # Verify required bundle layout
    assert (out_dir / "README.md").is_file()
    assert (out_dir / "run.sh").is_file()
    assert (out_dir / "Dockerfile").is_file()
    assert (out_dir / "reproduce.resc").is_file()
    assert (out_dir / "reproduce_recovery.py").is_file()
    assert (out_dir / "platforms/cortex_m0_mram_tracked_16.repl").is_file()
    assert [p.name for p in sorted((out_dir / "peripherals").iterdir())] == [
        "FaultTracker.cs",
        "ITardigradeFaultInjectable.cs",
        "MappedMRAMTracker.cs",
    ]
    assert (out_dir / "firmware/firmware_deferred.elf").is_file()
    assert (out_dir / "state/persistent_state.bin").is_file()
    assert (out_dir / "state/persistent_state.json").is_file()

    # Check reconstructed persistent state binary and marks
    assert (out_dir / "state/persistent_state.bin").read_bytes() == mram_bytes
    state_meta = json.loads((out_dir / "state/persistent_state.json").read_text(encoding="utf-8"))
    assert state_meta["report_outcome"] == "no_boot"
    assert state_meta["expected_outcome"] == "success"
    assert state_meta["renode_version"] == "1.17.1"
    ps = state_meta["persistent_state"]
    assert ps["backend_kind"] == "mram"
    assert ps["state_identity"] == state_id
    assert ps["uncorrectable_offsets"] == [0x0108, 0x0110]
    assert ps["uncorrectable_words"] == ["0x10100108", "0x10100110"]

    # Check README contents: explanation, cut chain, commit, and exact Renode version
    readme_text = (out_dir / "README.md").read_text(encoding="utf-8")
    assert "write[2]@0x10100110 -> write[0]@0x10100100" in readme_text
    assert "`no_boot`" in readme_text
    assert "`success`" in readme_text
    assert "`1.17.1`" in readme_text
    assert state_id in readme_text
    assert "yielded no_boot; clean control reached success" in readme_text

    # Also test exporting directly as a .tar.gz archive
    archive_out = tmp_path / "mram_repro.tar.gz"
    arc_path = export_reproducer(
        report=report_path,
        point=state_id[:12],
        output=archive_out,
        repo_root=ROOT,
    )
    assert arc_path == archive_out.resolve()
    assert archive_out.is_file()
    with tarfile.open(archive_out, "r:gz") as tf:
        members = set(tf.getnames())
    assert "mram_repro/README.md" in members
    assert "mram_repro/run.sh" in members
    assert "mram_repro/reproduce.resc" in members
    assert "mram_repro/reproduce_recovery.py" in members
    assert "mram_repro/state/persistent_state.bin" in members
    assert "mram_repro/state/persistent_state.json" in members
    assert "mram_repro/platforms/cortex_m0_mram_tracked_16.repl" in members
    assert "mram_repro/peripherals/MappedMRAMTracker.cs" in members


def test_export_refuses_older_renode_report_before_reconstruction(tmp_path, monkeypatch):
    report = _make_pr3011_report_with_explanation(tmp_path, renode_version="1.16.1")

    def reconstruct(*args, **kwargs):
        pytest.fail("reconstruction started for an unsupported Renode report")

    monkeypatch.setattr(export_repro, "reconstruct_persistent_state", reconstruct)
    output = tmp_path / "repro"
    with pytest.raises(ExportReproError, match=r"Renode 1\.16\.1.*Renode 1\.17\.1"):
        export_reproducer(report=report, point="3,0", output=output, repo_root=ROOT)
    assert not output.exists()


def test_export_reconstructs_state_via_renode_and_verifies_explanation(tmp_path):
    report_path = _make_pr3011_report_with_explanation(tmp_path, renode_version="1.17.1")
    fake_runner = tmp_path / "fake-renode-test"
    fake_runner.write_text(
        f"#!{sys.executable}\n"
        "import json, pathlib, sys\n"
        "vars_map = {}\n"
        "args = sys.argv[1:]\n"
        "for i, arg in enumerate(args):\n"
        "    if arg == '--variable' and i + 1 < len(args) and ':' in args[i + 1]:\n"
        "        k, v = args[i + 1].split(':', 1)\n"
        "        vars_map[k] = v\n"
        "expected = json.loads(pathlib.Path(vars_map['DEBUG_EXPECTED_STATE_FILE']).read_text())\n"
        "export_path = pathlib.Path(expected['export_state_file'])\n"
        "flash_bytes = bytearray(b'\\xff' * 0x100000)\n"
        "flash_bytes[0x33FE8:0x33FF0] = b'SWAPSTAT'\n"
        "flash_bytes[0x33FF0:0x33FF8] = b'\\xff' * 8\n"
        "bin_path = pathlib.Path(str(export_path) + '.bin')\n"
        "bin_path.write_bytes(bytes(flash_bytes))\n"
        "export_path.write_text(json.dumps({\n"
        "    'backend_kind': 'fast',\n"
        "    'flash_backend': 'faultFlash',\n"
        "    'base_address': '0x00000000',\n"
        "    'size': len(flash_bytes),\n"
        "    'binary_file': str(bin_path),\n"
        "    'uncorrectable_offsets': [],\n"
        "    'uncorrectable_words': [],\n"
        "    'persistent_values': {},\n"
        "}))\n"
        "pathlib.Path(vars_map['RESULT_FILE']).write_text(json.dumps({\n"
        "    'fault_at': 3,\n"
        "    'fault_requested': 3,\n"
        "    'fault_type': 'p2',\n"
        "    'fault_injected': True,\n"
        "    'boot_outcome': 'wrong_image',\n"
        "    'boot_slot': 'exec',\n"
        "    'fault_class': 'wrong_image',\n"
        "    'phase2_fault': {'p1_injected': True, 'p2_injected': True},\n"
        "    'debug_session': {'stop_at': 'recovery-reset', 'verified_checks': ['cut_replay']},\n"
        "}))\n",
        encoding="utf-8",
    )
    fake_runner.chmod(0o755)

    out_dir = tmp_path / "pr3011_bundle"
    export_reproducer(
        report=report_path,
        point="3,0",
        output=out_dir,
        renode_test=str(fake_runner),
        repo_root=ROOT,
    )
    state_meta = json.loads((out_dir / "state/persistent_state.json").read_text(encoding="utf-8"))
    assert state_meta["report_outcome"] == "wrong_image"
    assert state_meta["expected_outcome"] == "success"
    assert state_meta["renode_version"] == "1.17.1"
    assert state_meta["upstream_commit"] == "238fb14f6fffa1ab8e8cf0fb1e9be69ff3ee5513"
    assert (out_dir / "platforms/cortex_m4_flash_fast.repl").is_file()
    assert [p.name for p in sorted((out_dir / "peripherals").iterdir())] == [
        "FaultTracker.cs",
        "FlashTiming.cs",
        "ITardigradeFaultInjectable.cs",
        "NRF52NVMC.cs",
        "NRF52UARTE.cs",
        "NVMemoryController.cs",
        "TraceReplayEngine.cs",
    ]
    assert (out_dir / "firmware/oss_mcuboot_pr3011_move_broken.elf").is_file()
    assert (out_dir / "state/persistent_state.bin").read_bytes()[0x33FE8:0x33FF0] == b"SWAPSTAT"
    readme = (out_dir / "README.md").read_text(encoding="utf-8")
    assert "238fb14f6fffa1ab8e8cf0fb1e9be69ff3ee5513" in readme
    assert "1.17.1" in readme
    assert "power_loss[3] -> power_loss[0]" in readme


def test_export_recovers_state_from_checkpoint_file(tmp_path):
    mram_bytes = bytearray([0xA5]) * 0x4000
    state_obj = PersistentState.from_bytes(
        mram_bytes,
        name="nvm",
        base_address=0x10100000,
        uncorrectable_words=(("nvm", 0x0100),),
    )
    state_id = state_obj.identity_hex().lower()
    writer = SnapshotWriter()
    writer.reference(state_obj)
    ckpt_path = tmp_path / "mram_ckpt.checkpoint.json"
    ckpt_payload = {
        "version": 1,
        "final": False,
        "profile": "phase2_mram_deferred_state_search_16_uncorrectable",
        "profile_path": str(MRAM_STATE_SEARCH_PROFILE),
        "chunks": writer.chunks,
        "snapshots": writer.states,
        "runtime_sweep_results": [
            {
                "fault_at": 0,
                "fault_requested": 0,
                "fault_type": "rs",
                "fault_injected": True,
                "fault_address": "0x10100100",
                "boot_outcome": "no_boot",
                "boot_slot": None,
                "fault_class": "unrecoverable",
                "recovery_state_search": {
                    "generation": 1,
                    "state_identity": state_id,
                    "cut_count": 1,
                    "cuts": [
                        {
                            "cut": 1,
                            "operation": "write",
                            "operation_index": 0,
                            "fault_type": "power_loss",
                            "address": "0x10100100",
                        }
                    ],
                    "chain": {"cut_count": 1, "text": "write[0]@0x10100100"},
                },
            }
        ],
    }
    ckpt_path.write_text(json.dumps(ckpt_payload), encoding="utf-8")

    out_dir = tmp_path / "ckpt_bundle"
    export_reproducer(
        report=ckpt_path,
        state=state_id[:12],
        output=out_dir,
        repo_root=ROOT,
    )
    state_meta = json.loads((out_dir / "state/persistent_state.json").read_text(encoding="utf-8"))
    assert state_meta["persistent_state"]["state_identity"] == state_id
    assert (out_dir / "state/persistent_state.bin").read_bytes() == bytes(mram_bytes)


def test_license_filtering_omits_gpl_binaries_and_generates_fetch_script(tmp_path):
    # Build a synthetic wolfBoot report with an embedded flash state containing non-0xFF code bytes
    flash_bytes = bytearray(b"\xff" * 0x100000)
    # Put non-0xFF bytes in bootloader sector 0 (0x0..0x4000) and app slots (0x20000..0x9F000)
    flash_bytes[0x0000:0x0100] = b"GPL_BOOTLOADER_BYTES" * 12 + b"1234567890123456"
    flash_bytes[0x20100:0x20120] = b"GPL_APP_IMAGE_BYTES_HERE_1234567"
    # The last page of the 0x20000..0x80000 exec slot holds image bytes too.
    flash_bytes[0x7FFF0:0x80000] = b"GPL_APP_LAST_PAG"
    # wolfBoot keeps its partition trailers outside the slots (sector 1 here).
    flash_bytes[0x7FF0:0x8000] = b"TRAILER_METADATA"
    compressed_b64 = base64.b64encode(zlib.compress(bytes(flash_bytes), level=1)).decode("ascii")

    wolf_report = {
        "profile": "wolfboot_stm32f4_power_loss_erase",
        "profile_path": str(WOLFBOOT_PROFILE),
        "verdict": "FAIL",
        "target_source": {
            "name": "wolfboot",
            "repository": "https://github.com/wolfSSL/wolfBoot.git",
            "revision": "ad8dc62131fc0067a3ab25edc1b7e731397712d4",
        },
        "runtime_sweep_results": [
            {
                "fault_at": 1,
                "fault_requested": 1,
                "fault_type": "e",
                "fault_injected": True,
                "fault_address": "0x0807FFF0",
                "boot_outcome": "no_boot",
                "boot_slot": None,
                "fault_class": "unrecoverable",
                "_pre_recovery_state": {
                    "base_address": "0x08000000",
                    "size": len(flash_bytes),
                    "zlib_b64": compressed_b64,
                    "uncorrectable_words": [],
                },
            }
        ],
    }
    report_path = tmp_path / "wolfboot_report.json"
    report_path.write_text(json.dumps(wolf_report), encoding="utf-8")

    target = resolve_export_target(report=report_path, point="e[1]", repo_root=ROOT)
    decision = classify_target_license(target, wolf_report, {}, ROOT)
    assert decision.redistributable is False
    assert "GPL" in decision.license_spdx
    assert decision.fetch_and_build_script is not None

    out_dir = tmp_path / "wolfboot_bundle"
    export_reproducer(
        report=report_path,
        point="e[1]",
        output=out_dir,
        repo_root=ROOT,
    )

    # Ensure NO .elf or .bin files were written to firmware/
    fw_files = list((out_dir / "firmware").iterdir())
    assert all(f.suffix not in {".elf", ".bin"} for f in fw_files), fw_files
    assert (out_dir / "fetch_and_build.sh").is_file()
    fetch_text = (out_dir / "fetch_and_build.sh").read_text(encoding="utf-8")
    assert "https://github.com/wolfSSL/wolfBoot.git" in fetch_text
    assert "ad8dc62131fc0067a3ab25edc1b7e731397712d4" in fetch_text

    # Verify code bytes in persistent_state.bin were scrubbed to 0xFF while trailer metadata remained
    exported_state = (out_dir / "state/persistent_state.bin").read_bytes()
    assert exported_state[0x0000:0x0100] == b"\xff" * 0x100
    assert exported_state[0x20100:0x20120] == b"\xff" * 0x20
    # The profile's images are not present, so nothing says where an image
    # ends: each slot is scrubbed to its last byte.
    assert exported_state[0x20000:0x80000] == b"\xff" * 0x60000
    assert exported_state[0x80000:0xE0000] == b"\xff" * 0x60000
    assert exported_state[0x7FF0:0x8000] == b"TRAILER_METADATA"
    meta = json.loads((out_dir / "state/persistent_state.json").read_text(encoding="utf-8"))
    assert meta["license"]["redistributable"] is False
    assert len(meta["persistent_state"]["scrubbed_code_regions"]) >= 2


def _export_wolfboot_state_with_images(tmp_path, exec_image: bytes, staging_image: bytes, flash_bytes: bytes):
    """Export a non-redistributable bundle from a profile whose images exist."""
    (tmp_path / "exec.bin").write_bytes(exec_image)
    (tmp_path / "staging.bin").write_bytes(staging_image)
    profile_text = WOLFBOOT_PROFILE.read_text(encoding="utf-8")
    for slot_name in ("exec", "staging"):
        line = next(
            ln for ln in profile_text.splitlines()
            if ln.startswith(f"  {slot_name}: build/wolfboot/assets/")
        )
        profile_text = profile_text.replace(line, f"  {slot_name}: {tmp_path / (slot_name + '.bin')}")
    profile_path = tmp_path / "wolfboot_with_images.yaml"
    profile_path.write_text(profile_text, encoding="utf-8")
    report = {
        "profile": "wolfboot_stm32f4_power_loss_erase",
        "profile_path": str(profile_path),
        "verdict": "FAIL",
        "runtime_sweep_results": [
            {
                "fault_at": 1,
                "fault_requested": 1,
                "fault_type": "e",
                "fault_injected": True,
                "fault_address": "0x0807FFF0",
                "boot_outcome": "no_boot",
                "boot_slot": None,
                "fault_class": "unrecoverable",
                "_pre_recovery_state": {
                    "base_address": "0x08000000",
                    "size": len(flash_bytes),
                    "zlib_b64": base64.b64encode(zlib.compress(flash_bytes, level=1)).decode("ascii"),
                    "uncorrectable_words": [],
                },
            }
        ],
    }
    report_path = tmp_path / "wolfboot_images_report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    out_dir = tmp_path / "wolfboot_images_bundle"
    export_reproducer(report=report_path, point="e[1]", output=out_dir, repo_root=ROOT)
    state = (out_dir / "state/persistent_state.bin").read_bytes()
    meta = json.loads((out_dir / "state/persistent_state.json").read_text(encoding="utf-8"))
    regions = {r["name"]: r for r in meta["persistent_state"]["scrubbed_code_regions"]}
    return state, regions, out_dir


def test_license_scrub_covers_the_last_page_of_a_slot_filling_image(tmp_path):
    slot_size = 0x60000
    image = bytes((i * 7 + 3) % 251 for i in range(slot_size))
    assert 0xFF not in image
    flash = bytearray(b"\xff" * 0x100000)
    flash[0x20000:0x80000] = image
    flash[0x80000:0xE0000] = image[::-1]
    flash[0x7FF0:0x8000] = b"TRAILER_METADATA"

    state, regions, out_dir = _export_wolfboot_state_with_images(
        tmp_path, image, image[::-1], bytes(flash)
    )

    # Not one image byte is left, the last 4096-byte page of each slot included.
    assert state[0x20000:0x80000] == b"\xff" * slot_size
    assert state[0x80000:0xE0000] == b"\xff" * slot_size
    assert state[0x7F000:0x80000] == b"\xff" * 0x1000
    assert regions["slot_exec"]["size"] == slot_size
    assert regions["slot_exec"]["extent_source"] == "slot"
    assert regions["slot_staging"]["size"] == slot_size
    # Bytes outside the slots are state, not image, and stay.
    assert state[0x7FF0:0x8000] == b"TRAILER_METADATA"
    for bundled in out_dir.rglob("*"):
        if bundled.is_file():
            assert image[-0x1000:] not in bundled.read_bytes(), bundled


def test_license_scrub_stops_at_the_longest_image_and_keeps_a_slot_trailer(tmp_path):
    exec_image = b"\x11" * 0x1000
    staging_image = b"\x22" * 0x2345
    flash = bytearray(b"\xff" * 0x100000)
    flash[0x20000:0x21000] = exec_image
    flash[0x80000:0x82345] = staging_image
    # An interrupted swap left staging's bytes in exec past exec's own length.
    flash[0x21000:0x22345] = staging_image[0x1000:]
    flash[0x7FFF0:0x80000] = b"TRAILER_METADATA"

    state, regions, _ = _export_wolfboot_state_with_images(
        tmp_path, exec_image, staging_image, bytes(flash)
    )

    # Either image can be in either slot, so the longer one sets both extents.
    assert state[0x20000:0x22345] == b"\xff" * 0x2345
    assert state[0x80000:0x82345] == b"\xff" * 0x2345
    assert regions["slot_exec"]["size"] == 0x2345
    assert regions["slot_exec"]["extent_source"] == "image_extent"
    assert regions["slot_staging"]["size"] == 0x2345
    assert state[0x7FFF0:0x80000] == b"TRAILER_METADATA"


def test_license_filtering_refuses_prohibited_license_without_pinned_upstream(tmp_path):
    base_profile = yaml.safe_load(ERASE_BEFORE_PROGRAM_PROFILE.read_text(encoding="utf-8"))
    base_profile["license"] = "GPL-3.0-only"
    base_profile["platform"] = str((ROOT / base_profile["platform"]).resolve())
    base_profile["bootloader"]["elf"] = str((ROOT / base_profile["bootloader"]["elf"]).resolve())
    for k, rel in list((base_profile.get("images") or {}).items()):
        base_profile["images"][k] = str((ROOT / rel).resolve())
    gpl_profile_path = tmp_path / "unpinned_gpl_profile.yaml"
    gpl_profile_path.write_text(yaml.safe_dump(base_profile), encoding="utf-8")

    report = {
        "profile": "unpinned_gpl",
        "profile_path": str(gpl_profile_path),
        "verdict": "FAIL",
        "runtime_sweep_results": [
            {
                "fault_at": 0,
                "fault_requested": 0,
                "fault_type": "w",
                "fault_injected": True,
                "fault_address": "0x10008000",
                "boot_outcome": "no_boot",
                "boot_slot": None,
                "fault_class": "unrecoverable",
            }
        ],
    }
    report_path = tmp_path / "unpinned_gpl_report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ExportReproError, match="forbids redistribution and no pinned upstream source"):
        export_reproducer(
            report=report_path,
            point="0",
            output=tmp_path / "should_fail",
            repo_root=ROOT,
        )


def test_export_refuses_a_row_recorded_with_word_wear(tmp_path):
    report_path = _make_pr3011_report_with_explanation(tmp_path)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    row = next(r for r in report["runtime_sweep_results"] if r.get("fault_at") == 3)
    row["word_wear"] = {
        "correctable_after": 2,
        "uncorrectable_after": 3,
        "corrected_reads": 0,
        "worn_units": [],
    }
    report_path.write_text(json.dumps(report), encoding="utf-8")

    with pytest.raises(ExportReproError, match="recorded with memory.word_wear"):
        export_reproducer(
            report=report_path,
            point="3,0",
            output=tmp_path / "out_wear",
            repo_root=ROOT,
        )
    # The row's own reproduction block, with the same report, is that row.
    import report_points

    block = json.dumps(report_points.reproduction(row))
    with pytest.raises(ExportReproError, match="recorded with memory.word_wear"):
        resolve_export_target(report=report_path, reproduction=block, repo_root=ROOT)


def test_export_of_a_word_wear_profile_is_refused_without_its_report_row(tmp_path):
    data = yaml.safe_load(
        (ROOT / "examples/mram_ecc_record_recovery/profile_handled.yaml").read_text(encoding="utf-8")
    )
    data["platform"] = str((ROOT / data["platform"]).resolve())
    data["bootloader"]["elf"] = str((ROOT / data["bootloader"]["elf"]).resolve())
    for image, rel in list((data.get("images") or {}).items()):
        data["images"][image] = str((ROOT / rel).resolve())
    block = json.dumps({"FAULT_POINTS_CSV": "1", "FAULT_TYPE_CSV": "w"})

    plain = tmp_path / "plain.yaml"
    plain.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert resolve_export_target(reproduction=block, profile=plain, repo_root=ROOT).row is None

    # A unit may already hold a completed program at this cut, and a bundle
    # cannot carry the counts whether or not a row is at hand.
    data["memory"]["word_wear"] = {"correctable_after": 1, "uncorrectable_after": 1}
    worn = tmp_path / "worn.yaml"
    worn.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ExportReproError, match="memory.word_wear"):
        resolve_export_target(reproduction=block, profile=worn, repo_root=ROOT)


def test_refusals_for_unreconstructible_points(tmp_path):
    report_path = _make_pr3011_report_with_explanation(tmp_path)

    # 1. Clean control point
    with pytest.raises(ExportReproError, match="cannot export clean control point"):
        export_reproducer(
            report=report_path,
            point="control",
            output=tmp_path / "out_ctrl",
            repo_root=ROOT,
        )

    # 2. Skipped point
    with pytest.raises(ExportReproError, match="skipped in report"):
        export_reproducer(
            report=report_path,
            point="99,50",
            output=tmp_path / "out_skip",
            repo_root=ROOT,
        )

    # 3. Infrastructure error point
    with pytest.raises(ExportReproError, match="infrastructure error"):
        export_reproducer(
            report=report_path,
            point="7",
            output=tmp_path / "out_infra",
            repo_root=ROOT,
        )

    # 4. Initial boot timeout point
    with pytest.raises(ExportReproError, match="initial boot timed out"):
        export_reproducer(
            report=report_path,
            point="8",
            output=tmp_path / "out_timeout",
            repo_root=ROOT,
        )

    # 5. Unknown point selector
    with pytest.raises(ExportReproError, match="did not match any point"):
        export_reproducer(
            report=report_path,
            point="999,999",
            output=tmp_path / "out_unknown",
            repo_root=ROOT,
        )

    # 6. Single-boot non-reset fault (e.g. brownout 'b') has no recovery reset state
    with pytest.raises(ExportReproError, match="continues in the initial boot without a recovery reset"):
        export_reproducer(
            reproduction=json.dumps({"FAULT_POINTS_CSV": "2", "FAULT_TYPE_CSV": "b"}),
            profile=ERASE_BEFORE_PROGRAM_PROFILE,
            output=tmp_path / "out_brownout",
            repo_root=ROOT,
        )

    # 7. State-mode evaluation profile
    state_mode_profile = yaml.safe_load(ERASE_BEFORE_PROGRAM_PROFILE.read_text(encoding="utf-8"))
    state_mode_profile["platform"] = str((ROOT / state_mode_profile["platform"]).resolve())
    state_mode_profile["bootloader"]["elf"] = str((ROOT / state_mode_profile["bootloader"]["elf"]).resolve())
    for k, rel in list((state_mode_profile.get("images") or {}).items()):
        state_mode_profile["images"][k] = str((ROOT / rel).resolve())
    state_mode_profile.setdefault("fault_sweep", {})["evaluation_mode"] = "state"
    sm_profile_path = tmp_path / "state_mode.yaml"
    sm_profile_path.write_text(yaml.safe_dump(state_mode_profile), encoding="utf-8")
    sm_report = {
        "profile": "state_mode",
        "profile_path": str(sm_profile_path),
        "verdict": "FAIL",
        "runtime_sweep_results": [
            {
                "fault_at": 0,
                "fault_requested": 0,
                "fault_type": "w",
                "fault_injected": True,
                "boot_outcome": "no_boot",
            }
        ],
    }
    sm_report_path = tmp_path / "sm_report.json"
    sm_report_path.write_text(json.dumps(sm_report), encoding="utf-8")
    with pytest.raises(ExportReproError, match="evaluation_mode 'state'"):
        export_reproducer(
            report=sm_report_path,
            point="0",
            output=tmp_path / "out_sm",
            repo_root=ROOT,
        )

    # 8. State mismatch refusal when embedded state disagrees with failure_explanation
    bad_mram_report_path, state_id, _ = _make_mram_report_with_snapshot(tmp_path)
    bad_data = json.loads(bad_mram_report_path.read_text(encoding="utf-8"))
    bad_data["runtime_sweep_results"][0]["failure_explanation"]["state_comparison"]["ranges"][0][
        "failing_hex"
    ] = "deadbeef" * 4
    bad_mram_report_path.write_text(json.dumps(bad_data), encoding="utf-8")
    with pytest.raises(ExportReproError, match="rebuilt bytes at 0x10100100"):
        export_reproducer(
            report=bad_mram_report_path,
            state=state_id[:12],
            output=tmp_path / "out_bad_mram",
            repo_root=ROOT,
        )

    # 9. Final checkpoint without snapshot
    final_ckpt = tmp_path / "final.checkpoint.json"
    final_ckpt.write_text(json.dumps({"version": 1, "final": True}), encoding="utf-8")
    with pytest.raises(ExportReproError, match="checkpoint .* is final"):
        export_reproducer(
            report=final_ckpt,
            state="601330377439",
            output=tmp_path / "out_final",
            repo_root=ROOT,
        )

    # 10. Auxiliary non-runtime campaigns
    aux_report = {
        "profile": "erase_before_program",
        "profile_path": str(ERASE_BEFORE_PROGRAM_PROFILE),
        "verdict": "FAIL",
        "runtime_sweep_results": [],
        "partial_staging_results": [
            {
                "classification": "wrong_image",
                "truncation_point": {"offset": 256},
                "boot_outcome": "wrong_image",
            }
        ],
        "state_fuzz_results": [
            {
                "finding": True,
                "issue_reasons": ["no_boot"],
                "scenario_index": 0,
                "mode": "corrupt",
                "crc_mode": "valid",
                "field_values": {"magic": 0},
                "blob_sha256": "abc123",
            }
        ],
        "fuzz_crash_results": [
            {
                "security_finding": True,
                "crash_file": "crash.bin",
                "sha256": "def456",
                "generated_profile": "gen.yaml",
                "verdict": "FAIL",
            }
        ],
        "authorization_review_analysis": {
            "findings": [
                {
                    "id": "auth_1",
                    "severity": "high",
                    "sequence": "stage -> install",
                    "message": "missing check",
                    "evidence": {"field": "sig", "model_digest": "789abc"},
                }
            ]
        },
    }
    aux_report_path = tmp_path / "aux_report.json"
    aux_report_path.write_text(json.dumps(aux_report), encoding="utf-8")
    for aux_selector, expected_msg in (
        ("staging prefix 256", "cannot export partial-staging truncation finding"),
        ("state fuzz scenario 0", "cannot export state-fuzz scenario finding"),
        ("gen.yaml", "cannot export fuzz-crash regression finding"),
        ("stage -> install", "cannot export static authorization-review finding"),
    ):
        with pytest.raises(ExportReproError, match=expected_msg):
            export_reproducer(
                report=aux_report_path,
                point=aux_selector,
                profile=ERASE_BEFORE_PROGRAM_PROFILE,
                output=tmp_path / "out_aux",
                repo_root=ROOT,
            )


def test_export_zephyr_spi_nor_nvs_broken_and_cli_main(tmp_path, capsys):
    nvs_report = {
        "profile": "zephyr_spi_nor_nvs_broken",
        "profile_path": str(ZEPHYR_NVS_PROFILE),
        "verdict": "FAIL",
        "renode_version": "Renode v1.17.1",
        "control_result": {
            "is_control": True,
            "fault_at": -1,
            "fault_requested": -1,
            "fault_type": "control",
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recoverable",
            "actual_writes": 38,
            "signals": {"total_ms": 20},
        },
        "runtime_sweep_results": [
            {
                "fault_at": 11,
                "fault_requested": 11,
                "fault_type": "w",
                "fault_injected": True,
                "fault_address": "0x60000FD8",
                "boot_outcome": "wrong_image",
                "boot_slot": "exec",
                "fault_class": "wrong_image",
                "actual_writes": 12,
                "signals": {"vtor": "0x00000000", "marker_ok": False},
                "failure_explanation": {
                    "point": "power_loss[11]",
                    "fault_class": "wrong_image",
                    "boot_outcome": "wrong_image",
                    "boot_slot": "exec",
                    "message": (
                        "power_loss[11] yielded wrong_image (boot_slot=exec); "
                        "clean control reached success (boot_slot=exec)."
                    ),
                    "cuts": [
                        {
                            "cut": 1,
                            "operation": "write",
                            "operation_index": 11,
                            "fault_type": "power_loss",
                            "address": "0x60000FD8",
                        }
                    ],
                },
            }
        ],
    }
    report_path = tmp_path / "zephyr_nvs_report.json"
    report_path.write_text(json.dumps(nvs_report), encoding="utf-8")

    out_dir = tmp_path / "nvs_bundle"
    rc = export_repro.main(
        [str(report_path), "w[11]", str(out_dir)],
        prog="tardigrade export-repro",
    )
    assert rc == 0
    assert str(out_dir.resolve()) in capsys.readouterr().out
    assert (out_dir / "firmware/zephyr_spi_nor_nvs_broken.elf").is_file()
    assert (out_dir / "fetch_and_build.sh").is_file()
    assert (out_dir / "platforms/nrf52840_external_nvm.repl").is_file()
    assert (out_dir / "peripherals/SPINORFlash.cs").is_file()
    readme = (out_dir / "README.md").read_text(encoding="utf-8")
    assert "1c128d59b5e1561dafdc1c7b246b8eb1d9857a97" in readme
    assert "power_loss[11]" in readme
    assert "wrong_image" in readme


def test_export_state_matches_emulator_in_all_specified_bytes_and_rejects_diff(tmp_path):
    # 1. MRAM state-search export without embedded _pre_recovery_state:
    # The entire second slot retains the zero MRAM erase fill.
    emu_mram = bytearray(0x4000)
    slot_bin = (ROOT / "examples/phase2_mram_parity/slot.bin").read_bytes()
    emu_mram[0 : len(slot_bin)] = slot_bin
    emu_mram[0x0100:0x0110] = bytes.fromhex("314c415654475254314c415654475254")
    emu_mram[0x0118:0x0120] = bytes.fromhex("4f4c443154415445")
    emu_mram[0x0138:0x0140] = bytes.fromhex("3145544147455250")
    emu_mram_bytes = bytes(emu_mram)
    emu_mram_sha = hashlib.sha256(emu_mram_bytes).hexdigest().lower()
    assert emu_mram_sha == "d7e4044dbf6ec8926722fa07b105f30f7a8561bee2930ed560eab146e9624600"
    emu_mram_id = (
        PersistentState.from_bytes(
            emu_mram_bytes,
            name="nvm",
            base_address=0x10100000,
            uncorrectable_words=(("nvm", 0x0100), ("nvm", 0x0110)),
        )
        .identity_hex()
        .lower()
    )
    assert emu_mram_id == "de0fc87b6d109586e8124f97b47bb2ca5a3ba0e0bf04a630a94b1167722e484a"

    mram_offline_report = {
        "profile": "phase2_mram_deferred_state_search_16_uncorrectable",
        "profile_path": str(MRAM_STATE_SEARCH_PROFILE),
        "verdict": "FAIL",
        "renode_version": "Renode v1.17.1",
        "runtime_sweep_results": [
            {
                "fault_at": 2,
                "fault_requested": 2,
                "fault_type": "rs",
                "fault_injected": True,
                "fault_address": "0x10100100",
                "boot_outcome": "no_boot",
                "boot_slot": None,
                "fault_class": "unrecoverable",
                "fault_snapshot": {
                    "sha256": emu_mram_sha,
                    "size": 0x4000,
                    "uncorrectable_words": ["0x10100100", "0x10100110"],
                    "identity_slot": "exec",
                    "identity_slot_base": "0x10100000",
                    "identity_slot_extent": 4096,
                    "closest_declared_image": {
                        "name": "exec",
                        "exact": False,
                        "ranges_truncated": False,
                        "differing_ranges": [
                            {
                                "address": "0x10100100",
                                "offset": 256,
                                "size": 16,
                                "actual_hex": "314c415654475254314c415654475254",
                            },
                            {
                                "address": "0x10100118",
                                "offset": 280,
                                "size": 8,
                                "actual_hex": "4f4c443154415445",
                            },
                            {
                                "address": "0x10100138",
                                "offset": 312,
                                "size": 8,
                                "actual_hex": "3145544147455250",
                            },
                        ],
                    },
                },
                "recovery_state_search": {
                    "generation": 2,
                    "state_identity": emu_mram_id,
                    "cut_count": 2,
                    "cuts": [
                        {"cut": 1, "operation": "write", "operation_index": 2, "fault_type": "power_loss", "address": "0x10100110"},
                        {"cut": 2, "operation": "write", "operation_index": 0, "fault_type": "power_loss", "address": "0x10100100"},
                    ],
                    "chain": {"cut_count": 2, "text": "write[2]@0x10100110 -> write[0]@0x10100100"},
                },
                "failure_explanation": {
                    "state_comparison": {
                        "status": "compared_persistent_state",
                        "ranges": [
                            {"address": "0x10100108", "failing_hex": "31", "passing_hex": "4f"},
                            {"address": "0x1010010A", "failing_hex": "4156", "passing_hex": "4431"},
                            {"address": "0x10100118", "failing_hex": "4f4c4431", "passing_hex": "454e4f44"},
                        ],
                        "uncorrectable_only_in_failing": ["0x10100100"],
                        "uncorrectable_only_in_passing": [],
                    }
                },
            }
        ],
    }
    mram_rep_path = tmp_path / "mram_offline_report.json"
    mram_rep_path.write_text(json.dumps(mram_offline_report), encoding="utf-8")
    mram_out = tmp_path / "mram_offline_bundle"
    export_reproducer(
        report=mram_rep_path,
        state=emu_mram_id[:12],
        output=mram_out,
        renode_test="",
        repo_root=ROOT,
    )
    mram_check = verify_exported_state_against_emulator(
        mram_out,
        emu_mram_bytes,
        emulator_uncorrectable_words=("0x10100100", "0x10100110"),
    )
    assert mram_check == {
        "total_bytes": 16384,
        "verified_bytes": 16384,
        "unspecified_bytes": 0,
        "fully_specified": True,
        "byte_identical": True,
    }
    assert "Specification Status**: `fully_specified`" in (mram_out / "README.md").read_text(encoding="utf-8")

    # Mutating any specified byte (e.g. staging slot 0x10102002 or uncorrectable word 0x10100100) must fail
    for bad_off, expected_addr in ((0x2002, "0x10102002"), (0x0100, "0x10100100")):
        corrupted = bytearray(emu_mram_bytes)
        corrupted[bad_off] ^= 0xFF
        with pytest.raises(ExportReproError, match=expected_addr):
            verify_exported_state_against_emulator(mram_out, bytes(corrupted))

    with pytest.raises(ExportReproError, match="uncorrectable words"):
        verify_exported_state_against_emulator(
            mram_out,
            emu_mram_bytes,
            emulator_uncorrectable_words=("0x10100100",),
        )

    # 2. MCUboot PR 3011 flash pair (3,0) offline reconstruction vs emulator state
    pr3011_trace_report = {
        "profile": "mcuboot_pr3011_move_broken",
        "profile_path": str(PR3011_PROFILE),
        "verdict": "FAIL",
        "renode_version": "Renode v1.17.1",
        "runtime_sweep_results": [
            {
                "fault_at": 2,
                "fault_requested": 2,
                "fault_type": "p2:2:6:w:w",
                "fault_injected": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_window": {
                    "before": {"kind": "write", "sequence": 6, "write_index": 2, "flash_offset": 0x0EBFD0, "address": "0x000EBFD0", "value": "0x00009150", "width": 4},
                    "at": {"kind": "write", "sequence": 7, "write_index": 3, "flash_offset": 0x0EBFF0, "address": "0x000EBFF0", "value": "0xF395C277", "width": 4},
                    "after": {"kind": "write", "sequence": 8, "write_index": 4, "flash_offset": 0x0EBFF4, "address": "0x000EBFF4", "value": "0x7FEFD260", "width": 4},
                },
                "phase2_fault": {
                    "p1_fault_at": 2,
                    "p2_fault_at": 6,
                    "p1_fault_type": "w",
                    "p2_fault_type": "w",
                    "p1_injected": True,
                    "p2_injected": True,
                    "p2_write_trace": [
                        {"write_index": 1, "flash_offset": 0x0EBFE8, "address": "0x000F7FE8", "value": "0xFFFFFF01", "width": 4},
                        {"write_index": 2, "flash_offset": 0x0EBFD0, "address": "0x000F7FD0", "value": "0x00009150", "width": 4},
                        {"write_index": 3, "flash_offset": 0x0EBFF0, "address": "0x000F7FF0", "value": "0xF395C277", "width": 4},
                    ],
                },
            },
            {
                "fault_at": 3,
                "fault_requested": 3,
                "fault_type": "p2:3:0:w:w",
                "fault_injected": True,
                "boot_outcome": "wrong_image",
                "boot_slot": "exec",
                "fault_class": "wrong_image",
                "fault_window": {
                    "before": {"kind": "write", "sequence": 7, "write_index": 3, "flash_offset": 0x0EBFF0, "address": "0x000EBFF0", "value": "0xF395C277", "width": 4},
                    "at": {"kind": "write", "sequence": 8, "write_index": 4, "flash_offset": 0x0EBFF4, "address": "0x000EBFF4", "value": "0x7FEFD260", "width": 4},
                    "after": {"kind": "write", "sequence": 9, "write_index": 5, "flash_offset": 0x0EBFF8, "address": "0x000EBFF8", "value": "0x0F505235", "width": 4},
                },
                "phase2_fault": {
                    "p1_fault_at": 3,
                    "p2_fault_at": 0,
                    "p1_fault_type": "w",
                    "p2_fault_type": "w",
                    "p1_injected": True,
                    "p2_injected": True,
                    "p2_erase_trace": [
                        {"erase_index": 1, "address": "0x00081000", "flash_offset": 0x075000, "erase_size": 4096, "writes_at_this_point": 0},
                        {"erase_index": 2, "address": "0x00080000", "flash_offset": 0x074000, "erase_size": 4096, "writes_at_this_point": 0},
                        {"erase_index": 3, "address": "0x0007F000", "flash_offset": 0x073000, "erase_size": 4096, "writes_at_this_point": 0},
                        {"erase_index": 4, "address": "0x0007E000", "flash_offset": 0x072000, "erase_size": 4096, "writes_at_this_point": 0},
                    ],
                    "p2_write_trace": [
                        {"write_index": 1, "address": "0x00081FD8", "flash_offset": 0x075FD8, "value": "0xFFFFFF04", "width": 4},
                    ],
                },
                "failure_explanation": {
                    "state_comparison": {
                        "status": "compared_persistent_state",
                        "ranges": [
                            {"address": "0x000F7FF4", "failing_hex": "ffffffffffffffffffffffff", "passing_hex": "60d2ef7f3552500f2cb67980"}
                        ],
                    }
                },
            },
        ],
    }
    pr3011_rep_path = tmp_path / "pr3011_trace_report.json"
    pr3011_rep_path.write_text(json.dumps(pr3011_trace_report), encoding="utf-8")
    pr3011_out = tmp_path / "pr3011_trace_bundle"
    export_reproducer(
        report=pr3011_rep_path,
        point="3,0",
        output=pr3011_out,
        renode_test="",
        repo_root=ROOT,
    )
    pr3011_bytes = (pr3011_out / "state/persistent_state.bin").read_bytes()
    pr3011_meta = json.loads((pr3011_out / "state/persistent_state.json").read_text(encoding="utf-8"))
    assert pr3011_meta["persistent_state"]["sha256"] == "eabbd83c1f83b3de1c2bc90c00f6a2be970d2278734ce21955b642b1eb377963"
    assert pr3011_meta["persistent_state"]["state_identity"] == "326eb2db288a994384a9e941349658266463ef0075511e43589ba46f4dac0edb"
    assert pr3011_meta["persistent_state"]["fully_specified"] is True
    assert pr3011_bytes[0x075FE0:0x075FE4] == b"\xff\xff\xff\xff"
    assert pr3011_bytes[0x075FF0:0x076000] == b"\xff" * 16
    assert pr3011_bytes[0x0EBFD0:0x0EBFD4] == bytes.fromhex("50910000")
    assert pr3011_bytes[0x0EBFE8:0x0EBFEC] == bytes.fromhex("01ffffff")
    assert pr3011_bytes[0x0EBFF0:0x0EBFF4] == bytes.fromhex("77c295f3")

    bad_pr3011 = bytearray(pr3011_bytes)
    bad_pr3011[0x0EBFD0:0x0EBFD4] = b"\xff\xff\xff\xff"
    with pytest.raises(ExportReproError, match="0x000F7FD0"):
        verify_exported_state_against_emulator(pr3011_out, bytes(bad_pr3011))

    # 3. Zephyr SPI NOR NVS (w[11]) offline reconstruction with full pre-cut trace vs emulator state
    nvs_writes = [
        (1, 0x0F98, "0x00000001"),
        (2, 0x0FC8, "0x0F980010"),
        (3, 0x0FCC, "0xA1FF0004"),
        (4, 0x0F9C, "0x00000002"),
        (5, 0x0FC0, "0x0F9C0010"),
        (6, 0x0FC4, "0x2EFF0004"),
        (7, 0x0FA0, "0x00000003"),
        (8, 0x0FB8, "0x0FA00010"),
        (9, 0x0FBC, "0xEEFF0004"),
        (10, 0x0FA4, "0x00000004"),
        (11, 0x0FB0, "0x0FA40010"),
        (12, 0x0FB4, "0x61FF0004"),
    ]
    nvs_rows = []
    for wi, f_off, val_hex in nvs_writes:
        op_dict = {
            "kind": "write",
            "sequence": wi,
            "write_index": wi,
            "flash_offset": f_off,
            "address": f"0x{0x60000000 + f_off:08X}",
            "value": val_hex,
            "width": 4,
        }
        row_entry = {
            "fault_at": wi - 1,
            "fault_requested": wi - 1,
            "fault_type": "w",
            "fault_injected": True,
            "fault_address": op_dict["address"],
            "boot_outcome": "wrong_image" if wi == 12 else "success",
            "boot_slot": "exec",
            "fault_class": "wrong_image" if wi == 12 else "recoverable",
            "fault_window": {"at": op_dict},
        }
        if wi == 12:
            row_entry["fault_snapshot"] = {
                "sha256": "3d373f57177338269caead18875df67b17169641bf61721b0f11f86206686dc7",
                "size": 0x200000,
            }
            row_entry["failure_explanation"] = {
                "state_comparison": {
                    "status": "compared_persistent_state",
                    "ranges": [{"address": "0x60000FB0", "failing_hex": "1000a40f", "passing_hex": "ffffffff"}],
                }
            }
        nvs_rows.append(row_entry)

    nvs_full_report = {
        "profile": "zephyr_spi_nor_nvs_broken",
        "profile_path": str(ZEPHYR_NVS_PROFILE),
        "verdict": "FAIL",
        "renode_version": "Renode v1.17.1",
        "runtime_sweep_results": nvs_rows,
    }
    nvs_full_path = tmp_path / "nvs_full_report.json"
    nvs_full_path.write_text(json.dumps(nvs_full_report), encoding="utf-8")
    nvs_full_out = tmp_path / "nvs_full_bundle"
    export_reproducer(
        report=nvs_full_path,
        point="w[11]",
        output=nvs_full_out,
        renode_test="",
        repo_root=ROOT,
    )
    nvs_bytes = (nvs_full_out / "state/persistent_state.bin").read_bytes()
    nvs_meta = json.loads((nvs_full_out / "state/persistent_state.json").read_text(encoding="utf-8"))
    assert nvs_meta["persistent_state"]["sha256"] == "3d373f57177338269caead18875df67b17169641bf61721b0f11f86206686dc7"
    assert nvs_meta["persistent_state"]["state_identity"] == "5f961248207f8b9a1c800b3788212a5c32c7abf6909d877e698068a2505e8b01"
    assert nvs_meta["persistent_state"]["fully_specified"] is True

    bad_nvs = bytearray(nvs_bytes)
    bad_nvs[0x0F98] ^= 0xFF
    with pytest.raises(ExportReproError, match="0x60000F98"):
        verify_exported_state_against_emulator(nvs_full_out, bytes(bad_nvs))

    # 4. Partially specified bundle (e.g. non-redistributable GPL scrubbed code regions):
    # verification ignores differences in unspecified regions and fails on any difference in specified regions.
    emu_wolf = bytearray(b"\xff" * 0x100000)
    emu_wolf[0x0000:0x0020] = b"LIVE_WOLFBOOT_CODE_IN_EMULATOR!!"
    emu_wolf[0x7FF0:0x8000] = b"TRAILER_METADATA"
    wolf_compressed = base64.b64encode(zlib.compress(bytes(emu_wolf), level=1)).decode("ascii")
    wolf_rep = {
        "profile": "wolfboot_stm32f4_power_loss_erase",
        "profile_path": str(WOLFBOOT_PROFILE),
        "verdict": "FAIL",
        "target_source": {
            "name": "wolfboot",
            "repository": "https://github.com/wolfSSL/wolfBoot.git",
            "revision": "ad8dc62131fc0067a3ab25edc1b7e731397712d4",
        },
        "runtime_sweep_results": [
            {
                "fault_at": 1,
                "fault_requested": 1,
                "fault_type": "e",
                "fault_injected": True,
                "fault_address": "0x0807FFF0",
                "boot_outcome": "no_boot",
                "_pre_recovery_state": {
                    "base_address": "0x08000000",
                    "size": len(emu_wolf),
                    "zlib_b64": wolf_compressed,
                    "uncorrectable_words": [],
                },
            }
        ],
    }
    wolf_rep_path = tmp_path / "wolf_spec.json"
    wolf_rep_path.write_text(json.dumps(wolf_rep), encoding="utf-8")
    wolf_out = tmp_path / "wolf_spec_bundle"
    export_reproducer(report=wolf_rep_path, point="e[1]", output=wolf_out, repo_root=ROOT)
    wolf_readme = (wolf_out / "README.md").read_text(encoding="utf-8")
    assert "partially_specified" in wolf_readme
    assert "Unspecified region" in wolf_readme
    wolf_check = verify_exported_state_against_emulator(wolf_out, bytes(emu_wolf))
    assert wolf_check["fully_specified"] is False
    assert wolf_check["unspecified_bytes"] > 0
    assert wolf_check["verified_bytes"] + wolf_check["unspecified_bytes"] == len(emu_wolf)

    bad_wolf = bytearray(emu_wolf)
    bad_wolf[0x7FF0] ^= 0xFF
    with pytest.raises(ExportReproError, match="0x08007FF0"):
        verify_exported_state_against_emulator(wolf_out, bytes(bad_wolf))


def test_standalone_reproducer_distinguishes_intact_previous_image(tmp_path, monkeypatch):
    import ast

    source = export_repro._render_reproduce_recovery_py()
    tree = ast.parse(source)
    body = [
        node for node in tree.body
        if (not isinstance(node, ast.ImportFrom) or node.module in ("bisect", "functools"))
        and not (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Call)
            and getattr(node.value.func, "id", None) == "run_standalone_reproducer"
        )
    ]

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    exec_bytes = b"\x11" * 2048
    staging_bytes = b"\x22" * 2048
    mixed_bytes = b"\x11" * 1024 + b"\x22" * 1024
    exec_sha = hashlib.sha256(exec_bytes).hexdigest()
    staging_sha = hashlib.sha256(staging_bytes).hexdigest()

    def run_case(slot_bytes: bytes, *, image_hash: bool = True, marker_addr: int = 0) -> dict:
        nvm = bytearray(slot_bytes) + bytearray(b"\xff" * 2048)
        (state_dir / "persistent_state.bin").write_bytes(nvm)
        meta = {
            "profile": "test_repro",
            "point_name": "w[0]",
            "expected_outcome": "success",
            "persistent_state": {
                "binary_file": "state/persistent_state.bin",
                "base_address": "0x08000000",
                "size": len(nvm),
                "sha256": hashlib.sha256(nvm).hexdigest(),
                "state_identity": "aa" * 32,
                "backend_kind": "fast",
                "flash_backend": "faultFlash",
            },
            "recovery_config": {
                "bootloader_entry": "0x08000000",
                "page_size": 2048,
                "slots": {
                    "exec": {"base": "0x08000000", "size": 4096},
                    "staging": {"base": "0x08001000", "size": 4096},
                },
                "success_criteria": {
                    "vtor_in_slot": "exec",
                    "image_hash": image_hash,
                    "image_hash_slot": "exec",
                    "image_digests": {"exec": exec_sha, "staging": staging_sha},
                    "previous_image": "exec",
                    "expected_exec_sha256": staging_sha,
                    "marker_address": hex(marker_addr),
                    "marker_value": "0x00000002",
                },
            },
        }
        (state_dir / "persistent_state.json").write_text(json.dumps(meta), encoding="utf-8")

        class FakeBus:
            def WriteBytes(self, data, addr):
                pass

            def WriteDoubleWord(self, addr, val):
                pass

            def ReadBytes(self, addr, count):
                off = int(addr) - 0x08000000
                return nvm[off : off + int(count)]

            def ReadDoubleWord(self, addr):
                if int(addr) == 0xE000ED08:
                    return 0x08000000
                return 1

        class FakeCpu:
            IsHalted = False
            PC = 0
            ExecutedInstructions = 100

            def SetRegisterUnsafe(self, reg, val):
                pass

            def GetRegisterUnsafe(self, reg):
                return 0x08000101

        class FakeMachine:
            SystemBus = FakeBus()

            def __getitem__(self, key):
                if key == "sysbus.cpu":
                    return FakeCpu()
                return None

        class FakeMonitor:
            Machine = FakeMachine()

            def Parse(self, cmd):
                pass

        monkeypatch.setenv("REPRO_BUNDLE_DIR", str(tmp_path))
        namespace = {
            "RegisterValue": type("RV", (), {"Create": staticmethod(lambda v, w: v)}),
            "Array": type("Arr", (), {"CreateInstance": staticmethod(lambda t, n: bytearray(n))}),
            "Byte": int,
            "Convert": type("Conv", (), {}),
            "NetFile": type("NF", (), {"ReadAllBytes": staticmethod(lambda p: Path(p).read_bytes())}),
            "monitor": FakeMonitor(),
        }
        exec(compile(ast.Module(body=body, type_ignores=[]), "reproduce_recovery.py", "exec"), namespace)
        namespace["run_standalone_reproducer"]()
        return json.loads((tmp_path / "result.json").read_text(encoding="utf-8"))

    intact = run_case(exec_bytes)
    assert intact["observed_outcome"] == "previous_image"
    assert intact["previous_image_evidence"] == "matched"
    assert "intact" in intact["failure_reason"]
    assert "success_criteria.allowed_images" in intact["failure_reason"]

    mixed = run_case(mixed_bytes)
    assert mixed["observed_outcome"] == "wrong_image"
    assert mixed["previous_image_evidence"] == "different"

    marker_only = run_case(exec_bytes, image_hash=False, marker_addr=0x08000014)
    assert marker_only["observed_outcome"] == "wrong_image"
    assert marker_only["previous_image_evidence"] == "unavailable"


def test_standalone_probe_context_reads_raw_state_and_marked_words() -> None:
    import ast

    source = export_repro._render_reproduce_recovery_py()
    tree = ast.parse(source)
    wanted = {
        "_as_int",
        "_fmt_u32",
        "_read_nvm_bytes",
        "_live_marked_offsets",
        "ProbeMemory",
        "_probe_memory_context",
    }
    body = [
        node for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in wanted
    ]
    namespace: dict[str, object] = {}
    exec(compile(ast.Module(body=body, type_ignores=[]), "reproducer", "exec"), namespace)

    class Backend:
        WordSize = 16

        def ReadBytes(self, offset, count):
            return bytes(range(int(offset), int(offset) + int(count)))

        def UncorrectableWordsToString(self):
            return "0x10:0x08000010"

        def TornWordsToString(self):
            return "0x20:0x08000020"

    context = namespace["_probe_memory_context"](
        object(), Backend(), "mram", 0x08000000, 0x100, {}
    )

    assert context["probe_memory"].read_range(0x08000004, 4) == b"\x04\x05\x06\x07"
    assert context["raw_read_range"](0x08000004, 4) == b"\x04\x05\x06\x07"
    assert context["uncorrectable_words"](0x08000000, 0x30) == ["0x08000010"]
    assert context["torn_words"](0x08000000, 0x30) == [
        "0x08000010", "0x08000020"
    ]

    class RepairedBackend(Backend):
        def UncorrectableWordsToString(self):
            return ""

        def TornWordsToString(self):
            return ""

    repaired = namespace["_probe_memory_context"](
        object(),
        RepairedBackend(),
        "mram",
        0x08000000,
        0x100,
        {"uncorrectable_offsets": [0x10], "torn_word_offsets": [0x20]},
    )
    assert repaired["uncorrectable_words"](0x08000000, 0x30) == []
    assert repaired["torn_words"](0x08000000, 0x30) == []
    assert namespace["_live_marked_offsets"](
        RepairedBackend(), "UncorrectableWordsToString", [0x10]
    ) == []


def test_bundle_auto_volatile_discovery_excludes_persistent_aliases(
    monkeypatch,
) -> None:
    import ast

    tree = ast.parse(export_repro._render_reproduce_recovery_py())
    wanted = {"_subtract_bundle_ranges", "_discover_bundle_volatile_regions"}
    body = [
        node for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in wanted
    ]
    namespace: dict[str, object] = {}
    exec(compile(ast.Module(body=body, type_ignores=[]), "reproducer", "exec"), namespace)

    class MappedMemory:
        pass

    clr = types.ModuleType("clr")
    clr.GetClrType = lambda value: value
    memory_module = types.ModuleType("Antmicro.Renode.Peripherals.Memory")
    memory_module.MappedMemory = MappedMemory
    monkeypatch.setitem(sys.modules, "clr", clr)
    monkeypatch.setitem(sys.modules, "Antmicro", types.ModuleType("Antmicro"))
    monkeypatch.setitem(
        sys.modules, "Antmicro.Renode", types.ModuleType("Antmicro.Renode")
    )
    monkeypatch.setitem(
        sys.modules,
        "Antmicro.Renode.Peripherals",
        types.ModuleType("Antmicro.Renode.Peripherals"),
    )
    monkeypatch.setitem(
        sys.modules, "Antmicro.Renode.Peripherals.Memory", memory_module
    )

    persistent = MappedMemory()
    controller = types.SimpleNamespace(Nvm=persistent)

    class AddressRange:
        def __init__(self, start, end):
            self.StartAddress = start
            self.EndAddress = end

    registrations = [
        types.SimpleNamespace(Range=AddressRange(0x08000000, 0x08000FFF)),
        types.SimpleNamespace(Range=AddressRange(0x20000000, 0x20000FFF)),
    ]
    machine = types.SimpleNamespace(
        GetPeripheralsOfType=lambda _kind: [persistent],
        GetLocalName=lambda _peripheral: "persistent_alias",
        SystemBus=types.SimpleNamespace(
            GetRegistrationPoints=lambda _peripheral: registrations
        ),
    )

    discovered = namespace["_discover_bundle_volatile_regions"](
        machine,
        {"volatile_regions_auto": True},
        controller,
        0x08000000,
        0x1000,
    )

    assert discovered == []


def test_bundle_resets_volatile_region_to_its_fill_and_image() -> None:
    import ast

    tree = ast.parse(export_repro._render_reproduce_recovery_py())
    body = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_reset_bundle_volatile_region"
    ]
    writes: list[tuple[int, bytes]] = []
    namespace: dict[str, object] = {
        "Array": types.SimpleNamespace(
            CreateInstance=lambda _kind, size: bytearray(size)
        ),
        "Byte": object(),
    }
    exec(compile(ast.Module(body=body, type_ignores=[]), "reproducer", "exec"), namespace)
    bus = types.SimpleNamespace(
        WriteBytes=lambda data, address: writes.append((address, bytes(data)))
    )
    reset = namespace["_reset_bundle_volatile_region"]

    reset(bus, {"base": "0x21000000", "size": 6, "fill": 0xEE, "fill_data": "0102"})
    reset(bus, {"base": "0x22000000", "size": 4})

    assert writes == [
        (0x21000000, bytes([0x01, 0x02, 0xEE, 0xEE, 0xEE, 0xEE])),
        (0x22000000, bytes(4)),
    ]


def test_bundle_reads_the_busy_state_of_a_separate_controller() -> None:
    import ast

    tree = ast.parse(export_repro._render_reproduce_recovery_py())
    body = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_bundle_operation_in_progress"
    ]
    namespace: dict[str, object] = {}
    exec(compile(ast.Module(body=body, type_ignores=[]), "reproducer", "exec"), namespace)
    busy = namespace["_bundle_operation_in_progress"]

    data_idle = types.SimpleNamespace(WriteInProgress=False)
    assert busy(data_idle) is False
    assert busy(data_idle, types.SimpleNamespace(EraseInProgress=True)) is True
    assert busy(types.SimpleNamespace(), types.SimpleNamespace()) is None

    script = export_repro._render_reproduce_recovery_py()
    assert "_resolve_peripheral(m_ref, rcfg.get('nvm_controller'))" in script


def _busy_released_stimulus_api():
    """A stimulus API that released one frame on the memory busy state."""
    from stimulus import StimulusAPI

    hooks: dict[str, object] = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: (lambda _frame: None),
        hook_installer=lambda symbol, callback: hooks.setdefault(symbol, callback) and symbol,
        hook_remover=lambda token: hooks.pop(token, None),
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        operation_busy_provider=lambda: True,
    )
    api.queue_frame("uart", b"x", idle_symbol="idle", delivery="during_operation")
    hooks["idle"]()
    return api


def test_export_refuses_a_frame_released_by_busy_state_under_flash_timing(tmp_path):
    from profile_loader import load_profile

    api = _busy_released_stimulus_api()
    assert api.report()[0]["operation"] == {"source": "busy"}
    # A single-boot row keeps the status and drops the events.
    status = api.status()
    assert status["delivery_modes"]["during_operation"] == 1
    assert status["operation_sources"] == {"busy": 1}
    assert export_repro._row_has_busy_released_frame({"stimulus_status": status}) is True
    assert export_repro._row_has_busy_released_frame(
        {"stimulus_status": dict(status, operation_sources={"symbol": 1})}
    ) is False

    def report_for(profile_path):
        report_path = _make_pr3011_report_with_explanation(tmp_path)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        report["profile_path"] = str(profile_path)
        row = next(r for r in report["runtime_sweep_results"] if r.get("fault_at") == 3)
        row["stimulus_status"] = status
        report_path.write_text(json.dumps(report), encoding="utf-8")
        return report_path

    # Without memory.flash_timing a bundle runs the platform's own timing.
    export_reproducer(
        report=report_for(PR3011_PROFILE), point="3,0",
        output=tmp_path / "out_platform_timing", repo_root=ROOT,
    )

    # The same profile with operation timing set where a profile sets it.
    timed = yaml.safe_load(PR3011_PROFILE.read_text(encoding="utf-8"))
    timed["memory"]["flash_timing"] = {"program_us": 6, "erase_us": 850}
    timed["platform"] = str((ROOT / timed["platform"]).resolve())
    timed["bootloader"]["elf"] = str((ROOT / timed["bootloader"]["elf"]).resolve())
    for name, rel in list((timed.get("images") or {}).items()):
        timed["images"][name] = str((ROOT / rel).resolve())
    timed_path = tmp_path / "timed.yaml"
    timed_path.write_text(yaml.safe_dump(timed), encoding="utf-8")
    assert load_profile(timed_path, repo_root=ROOT).memory.flash_timing
    with pytest.raises(ExportReproError, match="released by the memory busy state"):
        export_reproducer(
            report=report_for(timed_path), point="3,0",
            output=tmp_path / "out_busy", repo_root=ROOT,
        )


def _idle_released_stimulus_api():
    """A stimulus API that sent one frame from the idle hook."""
    from stimulus import StimulusAPI

    hooks: dict[str, object] = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: (lambda _frame: None),
        hook_installer=lambda symbol, callback: hooks.setdefault(symbol, callback) and symbol,
        hook_remover=lambda token: hooks.pop(token, None),
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api.queue_frame("uart", b"x", idle_symbol="idle")
    hooks["idle"]()
    return api


def _pr3011_profile_variant(
    tmp_path, name, *, timing=True, stimulus_frames=None, boot_cycle_hook=None, phase_hook=None,
):
    data = yaml.safe_load(PR3011_PROFILE.read_text(encoding="utf-8"))
    if timing:
        data["memory"]["flash_timing"] = {"program_us": 6, "erase_us": 850}
    if stimulus_frames is not None:
        data["stimulus_frames"] = stimulus_frames
    if boot_cycle_hook is not None:
        data["fault_sweep"]["boot_cycles"] = 2
        data["fault_sweep"]["boot_cycle_hook"] = str(boot_cycle_hook)
    if phase_hook is not None:
        data["update_sequence"] = [
            {"name": "install", "fault_injection": True, "boot_cycles": 2,
             "boot_cycle_hook": str(phase_hook)},
        ]
    data["platform"] = str((ROOT / data["platform"]).resolve())
    data["bootloader"]["elf"] = str((ROOT / data["bootloader"]["elf"]).resolve())
    for image, rel in list((data.get("images") or {}).items()):
        data["images"][image] = str((ROOT / rel).resolve())
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _pr3011_report_for(
    tmp_path, name, profile_path, statuses=None, single_cut_rows=(), boot_cycles=None,
):
    """The explained report on ``profile_path``.

    ``statuses`` maps fault_at to a stimulus status and ``boot_cycles`` maps it
    to the boot-cycle records of its row.
    """
    folder = tmp_path / name
    folder.mkdir()
    report_path = _make_pr3011_report_with_explanation(folder)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report["profile_path"] = str(profile_path)
    for fault_at in single_cut_rows:
        report["runtime_sweep_results"].append({
            "fault_at": fault_at,
            "fault_requested": fault_at,
            "fault_type": "w",
            "fault_injected": True,
            "fault_address": "0x00033FE8",
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recoverable",
            "actual_writes": 389,
            "signals": {"marker_ok": True},
        })
    for row in report["runtime_sweep_results"]:
        status = (statuses or {}).get(row.get("fault_at"))
        if status is not None and row.get("fault_type") in ("w", "p2"):
            row["stimulus_status"] = status
        cycles = (boot_cycles or {}).get(row.get("fault_at"))
        if cycles is not None and row.get("fault_type") == "w":
            row["boot_cycles"] = cycles
    report_path.write_text(json.dumps(report), encoding="utf-8")
    return report_path, report


def test_export_by_reproduction_block_reads_the_busy_evidence_of_the_report_row(tmp_path):
    import report_points

    busy = _busy_released_stimulus_api().status()
    idle = _idle_released_stimulus_api().status()
    assert "operation_sources" not in idle
    timed = _pr3011_profile_variant(tmp_path, "timed.yaml")

    # Row 205 is a single cut released on the busy state, row 206 one sent
    # from the idle hook; the two-cut row at 3 is busy as well.
    report_path, report = _pr3011_report_for(
        tmp_path, "report", timed, statuses={3: busy, 205: busy, 206: idle},
        single_cut_rows=(205, 206),
    )
    rows = {row["fault_at"]: row for row in report["runtime_sweep_results"]}
    blocks = {at: json.dumps(report_points.reproduction(rows[at])) for at in (3, 205, 206)}
    assert json.loads(blocks[205]) == {"FAULT_POINTS_CSV": "205", "FAULT_TYPE_CSV": "w"}

    # The same report, the same rows: the point selector and the row's own
    # reproduction block are refused alike.
    for selector in (
        {"point": "3,0"}, {"reproduction": blocks[3]},
        {"point": "w[205]"}, {"reproduction": blocks[205]},
    ):
        with pytest.raises(ExportReproError, match="released by the memory busy state"):
            resolve_export_target(report=report_path, repo_root=ROOT, **selector)

    # A SARIF document made from the report, passed as the reproduction with
    # the report, names the same row.
    from debug_point import saved_run
    from report_sarif import sarif_report

    run = saved_run(report, report_path, ROOT, profile_path=None, elf=None, explain=False)
    sarif_path = tmp_path / "report.sarif"
    sarif_path.write_text(json.dumps(sarif_report([run], ROOT)), encoding="utf-8")
    for selector in ({}, {"point": "3,0"}):
        with pytest.raises(ExportReproError, match="released by the memory busy state"):
            resolve_export_target(
                report=report_path, reproduction=sarif_path, repo_root=ROOT, **selector
            )

    # The idle-only row exports by either selector, with its row attached.
    by_point = resolve_export_target(report=report_path, point="w[206]", repo_root=ROOT)
    by_block = resolve_export_target(
        report=report_path, reproduction=blocks[206], repo_root=ROOT
    )
    assert by_point.row["fault_at"] == 206
    assert by_block.row == by_point.row
    assert (by_block.fault_at, by_block.cuts) == (by_point.fault_at, by_point.cuts)


def test_export_without_the_report_row_is_refused_when_a_frame_could_be_released_on_busy(
    tmp_path,
):
    frame = {
        "peripheral": "uart", "frames": [[120]], "boot_index": 0,
        "delivery": "during_operation", "idle_symbol": "idle",
    }
    block = json.dumps({"FAULT_POINTS_CSV": "205", "FAULT_TYPE_CSV": "w"})
    timed_busy = _pr3011_profile_variant(tmp_path, "timed_busy.yaml", stimulus_frames=[frame])

    # No report at all: nothing records how the frame was released.
    with pytest.raises(ExportReproError, match="without its report row"):
        resolve_export_target(reproduction=block, profile=timed_busy, repo_root=ROOT)
    # A report that holds no row for the block.
    no_row, _ = _pr3011_report_for(tmp_path, "no_row", timed_busy)
    with pytest.raises(ExportReproError, match="without its report row"):
        resolve_export_target(report=no_row, reproduction=block, repo_root=ROOT)
    # A report in which two rows carry the block.
    two_rows, _ = _pr3011_report_for(tmp_path, "two_rows", timed_busy, single_cut_rows=(205, 205))
    with pytest.raises(ExportReproError, match="without its report row"):
        resolve_export_target(report=two_rows, reproduction=block, repo_root=ROOT)

    # Without operation timing, or with idle delivery only, there is no
    # busy release to miss and the block resolves as it did.
    untimed = _pr3011_profile_variant(
        tmp_path, "untimed.yaml", timing=False, stimulus_frames=[frame]
    )
    idle_only = _pr3011_profile_variant(
        tmp_path, "timed_idle.yaml",
        stimulus_frames=[{k: v for k, v in frame.items() if k != "delivery"}],
    )
    for profile_path in (untimed, idle_only):
        target = resolve_export_target(reproduction=block, profile=profile_path, repo_root=ROOT)
        assert target.row is None and target.fault_at == 205


def _boot_cycle_hook_release(tmp_path, name, *, delivery=None, busy=False):
    """A boot-cycle hook that queues one frame, run as the runtime runs it.

    Returns the hook path, the frames the peripheral received, and the
    stimulus status and boot-cycle record the runtime builds for that boot.
    """
    import ast

    from stimulus import StimulusAPI

    hook = tmp_path / (name + "_hook.py")
    hook.write_text(
        "stimulus.queue_frame('uart', b'x', boot_index=boot_index, idle_symbol='idle'{})\n".format(
            ", delivery={!r}".format(delivery) if delivery else ""
        ),
        encoding="utf-8",
    )
    sent: list[bytes] = []
    hooks: dict[str, object] = {}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: sent.append,
        hook_installer=lambda symbol, callback: hooks.setdefault(symbol, callback) and symbol,
        hook_remover=lambda token: hooks.pop(token, None),
        boot_index_provider=lambda: 1,
        reset_kind_provider=lambda: "warm",
        operation_busy_provider=lambda: busy,
    )
    runtime = SCRIPTS_DIR / "run_runtime_fault_sweep.py"
    wanted = {
        "run_boot_cycle_hook", "_set_monitor_hook_var", "_probe_memory_context",
        "ProbeMemory", "build_cycle_record", "collect_semantic_state", "load_state_probe",
    }
    nodes = [
        node for node in ast.parse(runtime.read_text(encoding="utf-8")).body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in wanted
    ]
    assert {node.name for node in nodes} == wanted
    namespace: dict[str, object] = {
        "json": json,
        "boot_cycle_hook": str(hook),
        "monitor": types.SimpleNamespace(Parse=lambda _command: None, Machine=object()),
        "bus": object(),
        "backend": {'data': object()},
        "success_vtor_slot": "exec",
        "resolve_symbol": lambda _name: 0,
        "resolve_symbols": lambda _names: {},
        "stimulus": api,
        "state_probe": "",
        "_state_probe_collect": None,
        "log": lambda _message: None,
    }
    from test_runtime_fault_sweep_loader import with_provisioning
    exec(compile(ast.Module(body=with_provisioning(nodes), type_ignores=[]), str(runtime), "exec"), namespace)
    namespace["run_boot_cycle_hook"](1, [])
    hooks["idle"]()
    record = namespace["build_cycle_record"](1, "success", "exec", {"marker_ok": True})
    return hook, sent, api.status("all"), record


def test_export_without_the_report_row_is_refused_when_a_boot_cycle_hook_could_release_on_busy(
    tmp_path,
):
    block = json.dumps({"FAULT_POINTS_CSV": "205", "FAULT_TYPE_CSV": "w"})
    hook, sent, status, record = _boot_cycle_hook_release(
        tmp_path, "busy", delivery="during_operation", busy=True
    )
    # The hook's frame went out on the memory busy state, and the runtime's
    # own record of that boot says so.
    assert sent == [b"x"]
    assert status["operation_sources"] == {"busy": 1}
    assert record["stimulus_status"]["operation_sources"] == {"busy": 1}
    timed = _pr3011_profile_variant(tmp_path, "timed_hook.yaml", boot_cycle_hook=hook)

    def report(name, rows):
        return _pr3011_report_for(
            tmp_path, name, timed, statuses={205: status},
            single_cut_rows=rows, boot_cycles={205: [record]},
        )[0]

    # One row behind the block: its recorded release refuses the export.
    one_row = report("one_row", (205,))
    for selector in ({"point": "w[205]"}, {"reproduction": block}):
        with pytest.raises(ExportReproError, match="released by the memory busy state"):
            resolve_export_target(report=one_row, repo_root=ROOT, **selector)
    # No report, a report without the row, and a report with the row twice
    # leave the release unknown; the hook could have queued the frame.
    with pytest.raises(ExportReproError, match="without its report row"):
        resolve_export_target(reproduction=block, profile=timed, repo_root=ROOT)
    for name, rows in (("no_row", ()), ("two_rows", (205, 205))):
        with pytest.raises(ExportReproError, match="without its report row"):
            resolve_export_target(report=report(name, rows), reproduction=block, repo_root=ROOT)
    # The hook of the faulted update phase is handed the same API.
    phased = _pr3011_profile_variant(tmp_path, "timed_phase_hook.yaml", phase_hook=hook)
    with pytest.raises(ExportReproError, match="without its report row"):
        resolve_export_target(reproduction=block, profile=phased, repo_root=ROOT)

    # A hook that queues an idle frame: the row that records the idle release
    # exports by its block, and without operation timing no row is needed.
    idle_hook, idle_sent, idle_status, idle_record = _boot_cycle_hook_release(tmp_path, "idle")
    assert idle_sent == [b"x"] and "operation_sources" not in idle_status
    timed_idle = _pr3011_profile_variant(tmp_path, "timed_idle_hook.yaml", boot_cycle_hook=idle_hook)
    idle_report, _ = _pr3011_report_for(
        tmp_path, "idle_row", timed_idle, statuses={205: idle_status},
        single_cut_rows=(205,), boot_cycles={205: [idle_record]},
    )
    target = resolve_export_target(report=idle_report, reproduction=block, repo_root=ROOT)
    assert target.row["boot_cycles"] == [idle_record]
    untimed = _pr3011_profile_variant(
        tmp_path, "untimed_hook.yaml", timing=False, boot_cycle_hook=hook
    )
    target = resolve_export_target(reproduction=block, profile=untimed, repo_root=ROOT)
    assert target.row is None and target.fault_at == 205


def test_bundle_keeps_or_refills_retained_bytes_inside_a_filled_region() -> None:
    import ast

    tree = ast.parse(export_repro._render_reproduce_recovery_py())
    wanted = {"_reset_bundle_volatile_region", "_reset_bundle_volatile_memory"}
    body = [
        node for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in wanted
    ]
    assert {node.name for node in body} == wanted
    namespace: dict[str, object] = {
        "Array": types.SimpleNamespace(
            CreateInstance=lambda _kind, size: bytearray(size)
        ),
        "Byte": object(),
    }
    exec(compile(ast.Module(body=body, type_ignores=[]), "reproducer", "exec"), namespace)
    reset = namespace["_reset_bundle_volatile_memory"]
    volatile = [{"base": "0x21000000", "size": 8, "fill": 0xEE}]
    retained = [{"base": "0x21000002", "size": 2, "fill": 0x44}]

    def run(reset_kind: str) -> bytes:
        memory = {0x21000000 + i: 0x77 for i in range(8)}
        bus = types.SimpleNamespace(
            WriteBytes=lambda data, address: memory.update(
                (address + i, value) for i, value in enumerate(bytes(data))
            ),
            ReadBytes=lambda address, size: bytes(memory[address + i] for i in range(size)),
        )
        reset(bus, volatile, retained, reset_kind)
        return bytes(memory[0x21000000 + i] for i in range(8))

    assert run("warm") == bytes([0xEE, 0xEE, 0x77, 0x77, 0xEE, 0xEE, 0xEE, 0xEE])
    assert run("power_loss") == bytes([0xEE, 0xEE, 0x44, 0x44, 0xEE, 0xEE, 0xEE, 0xEE])
    assert run("power_on") == bytes([0xEE, 0xEE, 0x00, 0x00, 0xEE, 0xEE, 0xEE, 0xEE])

    script = export_repro._render_reproduce_recovery_py()
    # One recorded kind resets the RAM and is what setup and stimulus see.
    assert "initial_reset_kind = str(rcfg.get('initial_reset_kind') or 'power_loss')" in script
    assert "_reset_bundle_volatile_memory(bus, volatile_regions, retained_regions, initial_reset_kind)" in script
    assert "'reset_kind': initial_reset_kind," in script
    assert "'boot_previous_reset_kind': initial_reset_kind," in script
    assert "'reset_kind': 'power_on'" not in script
    assert "_reset_bundle_volatile_memory(bus, volatile_regions, retained_regions, 'warm')" in script


def test_bundle_lists_marks_the_cut_did_not_make() -> None:
    import ast

    tree = ast.parse(export_repro._render_reproduce_recovery_py())
    wanted = {
        "_parse_uncorrectable_words_table",
        "_parse_uncorrectable_reads_table",
        "_snapshot_uncorrectable_addresses",
        "_collect_uncorrectable_read_observation",
        "_attach_uncorrectable_read_signals",
    }
    body = [
        node for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in wanted
    ]
    wanted.add("uncorrectable_mark_entries")
    body = [
        node for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in wanted
    ]
    assert {node.name for node in body} == wanted
    namespace: dict[str, object] = {
        "_fmt_u32": lambda value: "0x{:08X}".format(value),
    }
    exec(compile(ast.Module(body=body, type_ignores=[]), "reproducer", "exec"), namespace)
    target = types.SimpleNamespace(
        UncorrectableWordsToString=lambda: "512:0x10100200\n",
        UncorrectableReadsToString=lambda: "",
        UncorrectableReadCount=0,
    )
    attach = namespace["_attach_uncorrectable_read_signals"]

    # Without the profile option the bundle lists nothing the cut did not mark.
    unlisted: dict[str, object] = {}
    attach(unlisted, target, 0x10100000, "success", "vtor_captured", [])
    assert unlisted == {}

    # recovery_config.uncorrectable_mark_regions, as the exporter writes it.
    namespace["uncorrectable_mark_regions"] = [[0x10100000, 0x10102000, "slot:exec"]]
    inherited: dict[str, object] = {}
    attach(inherited, target, 0x10100000, "success", "vtor_captured", [])
    assert inherited == {
        "uncorrectable_words_remaining": ["0x10100200"],
        "uncorrectable_marks": [
            {"address": "0x10100200", "region": "slot:exec", "regions": ["slot:exec"]},
        ],
    }

    marked: dict[str, object] = {}
    attach(
        marked, target, 0x10100000, "success", "vtor_captured", ["0x10100200"],
        torn_word_mode="uncorrectable",
    )
    assert marked["uncorrectable_words_at_fault"] == ["0x10100200"]
    assert marked["uncorrectable_words_remaining"] == ["0x10100200"]
    assert marked["mram_torn_word_mode"] == "uncorrectable"


def test_reproduce_recovery_honors_phase2_time_slice_without_image_hash(
    tmp_path: Path, monkeypatch
) -> None:
    """Acceptance Tests 1 & 3 (Item 73): honor phase2_time_slice_s without 0.05s clamp."""
    import ast
    import re

    source = export_repro._render_reproduce_recovery_py()
    tree = ast.parse(source)
    body = [
        node for node in tree.body
        if (not isinstance(node, ast.ImportFrom) or node.module in ("bisect", "functools"))
        and not (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Call)
            and getattr(node.value.func, "id", None) == "run_standalone_reproducer"
        )
    ]

    def run_bundle(
        *,
        phase2_time_slice_s: float | None,
        boot_cycles: int,
        image_hash: bool = False,
        tick_addr: int = 0x20000010,
    ) -> tuple[dict, list[list[str]]]:
        bundle_dir = tmp_path / "case_{}_{}_{}".format(
            phase2_time_slice_s, boot_cycles, image_hash
        )
        state_dir = bundle_dir / "state"
        state_dir.mkdir(parents=True)
        nvm = bytearray(b"\x11" * 4096)
        (state_dir / "persistent_state.bin").write_bytes(nvm)
        exec_sha = hashlib.sha256(bytes(nvm)).hexdigest()

        rcfg: dict = {
            "bootloader_entry": "0x08000000",
            "page_size": 2048,
            "boot_cycles": boot_cycles,
            "sram_start": "0x20000000",
            "sram_end": "0x20002000",
            "slots": {
                "app": {"base": "0x08000000", "size": 4096},
            },
            "success_criteria": {
                "pc_in_slot": "app",
                "image_hash": image_hash,
                **(
                    {
                        "image_hash_slot": "app",
                        "expected_exec_sha256": exec_sha,
                    }
                    if image_hash
                    else {}
                ),
                "memory_checks": [
                    {
                        "address": hex(tick_addr),
                        "expected_value": 20,
                        "op": "ge",
                        "symbol": "tick_counter",
                    }
                ],
            },
        }
        if phase2_time_slice_s is not None:
            rcfg["phase2_time_slice_s"] = phase2_time_slice_s

        meta = {
            "profile": "test_time_slice",
            "point_name": "w[0]",
            "expected_outcome": "success",
            "persistent_state": {
                "binary_file": "state/persistent_state.bin",
                "base_address": "0x08000000",
                "size": len(nvm),
                "sha256": exec_sha,
                "state_identity": "bb" * 32,
                "backend_kind": "fast",
                "flash_backend": "faultFlash",
            },
            "recovery_config": rcfg,
        }
        (state_dir / "persistent_state.json").write_text(
            json.dumps(meta), encoding="utf-8"
        )

        cycle_slices: list[list[str]] = [[]]
        cycle_virt_s = [0.0]

        class FakeBus:
            def WriteBytes(self, data, addr):
                pass

            def WriteDoubleWord(self, addr, val):
                pass

            def ReadBytes(self, addr, count):
                off = int(addr) - 0x08000000
                return nvm[off : off + int(count)]

            def ReadDoubleWord(self, addr):
                a = int(addr)
                if a == 0xE000ED08:
                    return 0x08000000
                if a == tick_addr:
                    # tick_counter reaches 20 at 0.25s (80 ticks/s)
                    return int(cycle_virt_s[0] * 80.0)
                return 0

        class FakeCpu:
            IsHalted = False
            PC = 0x08000101
            ExecutedInstructions = 100

            def SetRegisterUnsafe(self, reg, val):
                pass

            def GetRegisterUnsafe(self, reg):
                return 0x08000101

        class FakeElapsed:
            @property
            def TotalSeconds(self):
                return cycle_virt_s[0]

        class FakeTimeSource:
            @property
            def ElapsedVirtualTime(self):
                return FakeElapsed()

        class FakeMachine:
            SystemBus = FakeBus()
            LocalTimeSource = FakeTimeSource()

            def __getitem__(self, key):
                if key == "sysbus.cpu":
                    return FakeCpu()
                return None

        class FakeMonitor:
            Machine = FakeMachine()

            def Parse(self, cmd):
                text = str(cmd)
                m = re.match(r'^emulation RunFor "([^"]+)"$', text)
                if m:
                    dur = m.group(1)
                    cycle_slices[-1].append(dur)
                    cycle_virt_s[0] += float(dur)
                elif text == "machine Reset":
                    if cycle_slices[-1]:
                        cycle_slices.append([])
                    cycle_virt_s[0] = 0.0

        monkeypatch.setenv("REPRO_BUNDLE_DIR", str(bundle_dir))
        namespace = {
            "RegisterValue": type("RV", (), {"Create": staticmethod(lambda v, w: v)}),
            "Array": type("Arr", (), {"CreateInstance": staticmethod(lambda t, n: bytearray(n))}),
            "Byte": int,
            "Convert": type("Conv", (), {}),
            "NetFile": type("NF", (), {"ReadAllBytes": staticmethod(lambda p: Path(p).read_bytes())}),
            "monitor": FakeMonitor(),
        }
        exec(
            compile(ast.Module(body=body, type_ignores=[]), "reproduce_recovery.py", "exec"),
            namespace,
        )
        namespace["run_standalone_reproducer"]()
        res = json.loads((bundle_dir / "result.json").read_text(encoding="utf-8"))
        return res, [c for c in cycle_slices if c]

    # Acceptance Test 1: phase2_time_slice = 3.5, boot_cycles = 2, no image_hash
    res_large, slices_large = run_bundle(
        phase2_time_slice_s=3.5, boot_cycles=2, image_hash=False
    )
    assert res_large["observed_outcome"] == "success"
    assert res_large["stop_reason"] == "success_checks_held"
    assert len(slices_large) == 2
    assert slices_large[0] == ["3.500"]
    assert slices_large[1] == ["3.500"]

    # Acceptance Test 3: default omitted phase2_time_slice stays 0.020s (and 0.050s when set)
    res_default, slices_default = run_bundle(
        phase2_time_slice_s=None, boot_cycles=1, image_hash=False
    )
    assert res_default["observed_outcome"] == "success"
    assert res_default["stop_reason"] == "success_checks_held"
    assert all(s == "0.020" for s in slices_default[0])
    assert len(slices_default[0]) == 13  # 13 * 0.02s = 0.26s >= 0.25s

    res_small, slices_small = run_bundle(
        phase2_time_slice_s=0.05, boot_cycles=1, image_hash=False
    )
    assert res_small["observed_outcome"] == "success"
    assert res_small["stop_reason"] == "success_checks_held"
    assert all(s == "0.050" for s in slices_small[0])
    assert len(slices_small[0]) == 5  # 5 * 0.05s = 0.25s


def test_standalone_run_sh_completes_queued_multiframe_stimulus_across_cycles(
    tmp_path: Path,
) -> None:
    """Acceptance Test 2 (Item 73): 12 queued frames (2.0s) finish in 3.5s slice across 2 cycles."""
    import os
    import stat
    import subprocess

    # Build a self-contained profile with phase2_time_slice: "3.5", boot_cycles: 2,
    # memory_checks on tick_counter >= 20, a state probe reading host_exchange + bad_state,
    # and two state_relations: one asserting host_exchange == "complete" and one recording
    # a known state failure (bad_state == 0xAA).
    work = tmp_path / "workspace"
    work.mkdir()
    platform_path = work / "plat.repl"
    platform_path.write_text('using "platforms/cortex_m4_flash_fast.repl"\n', encoding="utf-8")
    elf_path = work / "fw.elf"
    elf_path.write_bytes(b"\x7fELF" + b"\x00" * 60)
    app_bin = work / "app.bin"
    app_bin.write_bytes(b"\x11" * 4096)

    probe_path = work / "probe.py"
    probe_path.write_text(
        """
def collect_state(bus=None, monitor=None, context=None):
    frames_done = int(bus.ReadDoubleWord(0x20000014))
    bad_state = int(bus.ReadDoubleWord(0x20000018))
    status = "complete" if frames_done >= 12 else "pending: {} of 12".format(frames_done)
    return {
        "host_exchange": status,
        "frames_done": frames_done,
        "bad_state": bad_state,
    }
""",
        encoding="utf-8",
    )

    profile_path = work / "profile.yaml"
    profile_path.write_text(
        f"""schema_version: 1
name: repro_multiframe_stimulus
platform: {platform_path}
flash_backend: faultFlash
bootloader:
  elf: {elf_path}
  entry: 0x08000000
memory:
  sram: {{start: 0x20000000, end: 0x20002000}}
  slots:
    app: {{base: 0x08000000, size: 0x1000}}
images:
  app: {app_bin}
success_criteria:
  pc_in_slot: app
  memory_checks:
    - address: 0x20000010
      expected_value: 20
      op: ge
state_probe:
  script: {probe_path}
semantic_assertions:
  always:
    semantic_state.host_exchange: complete
invariants: [state_relations]
invariant_config:
  state_relations:
    - name: host_exchange_completed
      compare:
        left: {{source: post, path: host_exchange}}
        op: eq
        right: {{value: complete}}
    - name: expected_clean_state
      compare:
        left: {{source: post, path: bad_state}}
        op: eq
        right: {{value: 0}}
fault_sweep:
  evaluation_mode: execute
  run_duration: 2.0
  phase2_time_slice: "3.5"
  boot_cycles: 2
""",
        encoding="utf-8",
    )

    # Verify _build_recovery_config_dict records phase2_time_slice_s = 3.5
    nvm_bytes = b"\x11" * 4096
    nvm_sha = hashlib.sha256(nvm_bytes).hexdigest()
    snap_path = tmp_path / "fault_snap.bin"
    snap_path.write_bytes(nvm_bytes)

    # Recorded audit row: both cycles completed all 12 frames (host_exchange == "complete")
    # while expected_clean_state failed because bad_state == 0xAA.
    from profile_loader import load_profile as _load_profile
    from result_checks import annotate_result_checks as _annotate_result_checks

    loaded_profile = _load_profile(profile_path)
    report_row = {
        "fault_at": 0,
        "fault_requested": 0,
        "fault_type": "w",
        "fault_injected": True,
        "fault_address": "0x08000000",
        "boot_outcome": "success",
        "boot_slot": "app",
        "fault_class": "semantic_issue",
        "fault_snapshot_file": str(snap_path),
        "fault_snapshot_sha256": nvm_sha,
        "fault_semantic_state": {"host_exchange": "pending: 0 of 12", "frames_done": 0, "bad_state": 0xAA},
        "semantic_state": {"host_exchange": "complete", "frames_done": 12, "bad_state": 0xAA},
        "boot_cycles": [
            {
                "cycle": 0,
                "boot_outcome": "success",
                "boot_slot": "app",
                "semantic_state": {"host_exchange": "complete", "frames_done": 12, "bad_state": 0xAA},
            },
            {
                "cycle": 1,
                "boot_outcome": "success",
                "boot_slot": "app",
                "semantic_state": {"host_exchange": "complete", "frames_done": 12, "bad_state": 0xAA},
            },
        ],
        "signals": {},
    }
    _annotate_result_checks([report_row], loaded_profile)
    assert len(report_row["invariant_violations"]) == 1
    report = {
        "schema_version": 2,
        "profile": "repro_multiframe_stimulus",
        "profile_path": str(profile_path),
        "runtime_sweep_results": [report_row],
        "summary": {"runtime_sweep": {}},
        "verdict": "FAIL",
    }
    report_path = tmp_path / "audit_report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")

    bundle_dir = tmp_path / "bundle"
    export_repro.export_reproducer(
        report=report_path,
        point="w[0]",
        profile=profile_path,
        output=bundle_dir,
        repo_root=ROOT,
    )

    state_meta = json.loads(
        (bundle_dir / "state" / "persistent_state.json").read_text(encoding="utf-8")
    )
    assert state_meta["recovery_config"]["phase2_time_slice_s"] == pytest.approx(3.5)

    # Create a lightweight fake `renode` executable that runs the bundle's
    # exported `reproduce_recovery.py` against a 2-cycle mock where:
    # - tick_counter reaches 20 at 0.25s (80 ticks/s)
    # - 12 queued host stimulus frames advance at 6 frames/s, finishing at 2.0s
    # - bad_state is 0xAA (the known failing invariant)
    fake_renode = tmp_path / "fake_renode"
    fake_renode.write_text(
        f"""#!{sys.executable}
import ast, os, re, sys
from pathlib import Path

if "--version" in sys.argv:
    print("Renode, version 1.17.1")
    sys.exit(0)

bundle = Path(os.environ["REPRO_BUNDLE_DIR"])
source = (bundle / "reproduce_recovery.py").read_text(encoding="utf-8")
tree = ast.parse(source)
body = [
    node for node in tree.body
    if (not isinstance(node, ast.ImportFrom) or node.module in ("bisect", "functools"))
    and not (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Call)
        and getattr(node.value.func, "id", None) == "run_standalone_reproducer"
    )
]
nvm = bytearray((bundle / "state" / "persistent_state.bin").read_bytes())
cycle_virt_s = [0.0]

class FakeBus:
    def WriteBytes(self, data, addr):
        pass
    def WriteDoubleWord(self, addr, val):
        pass
    def ReadBytes(self, addr, count):
        off = int(addr) - 0x08000000
        return nvm[off : off + int(count)]
    def ReadDoubleWord(self, addr):
        a = int(addr)
        if a == 0xE000ED08:
            return 0x08000000
        if a == 0x20000010:
            return int(cycle_virt_s[0] * 80.0)  # >= 20 at 0.25s
        if a == 0x20000014:
            return min(12, int(cycle_virt_s[0] * 6.0))  # 12 frames at 2.0s
        if a == 0x20000018:
            return 0xAA
        return 0

class FakeCpu:
    IsHalted = False
    PC = 0x08000101
    ExecutedInstructions = 100
    def SetRegisterUnsafe(self, reg, val):
        pass
    def GetRegisterUnsafe(self, reg):
        return 0x08000101

class FakeElapsed:
    @property
    def TotalSeconds(self):
        return cycle_virt_s[0]

class FakeTimeSource:
    @property
    def ElapsedVirtualTime(self):
        return FakeElapsed()

class FakeMachine:
    SystemBus = FakeBus()
    LocalTimeSource = FakeTimeSource()
    def __getitem__(self, key):
        return FakeCpu() if key == "sysbus.cpu" else None

class FakeMonitor:
    Machine = FakeMachine()
    def Parse(self, cmd):
        text = str(cmd)
        m = re.match(r'^emulation RunFor "([^"]+)"$', text)
        if m:
            cycle_virt_s[0] += float(m.group(1))
        elif text == "machine Reset":
            cycle_virt_s[0] = 0.0

namespace = {{
    "RegisterValue": type("RV", (), {{"Create": staticmethod(lambda v, w: v)}}),
    "Array": type("Arr", (), {{"CreateInstance": staticmethod(lambda t, n: bytearray(n))}}),
    "Byte": int,
    "Convert": type("Conv", (), {{}}),
    "NetFile": type("NF", (), {{"ReadAllBytes": staticmethod(lambda p: Path(p).read_bytes())}}),
    "monitor": FakeMonitor(),
}}
exec(compile(ast.Module(body=body, type_ignores=[]), "reproduce_recovery.py", "exec"), namespace)
namespace["run_standalone_reproducer"]()
""",
        encoding="utf-8",
    )
    fake_renode.chmod(fake_renode.stat().st_mode | stat.S_IXUSR)

    env = dict(os.environ)
    env["RENODE"] = str(fake_renode)
    env["PYTHON"] = sys.executable
    proc = subprocess.run(
        ["bash", str(bundle_dir / "run.sh")],
        cwd=str(bundle_dir),
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, "run.sh failed:\nSTDOUT:\n{}\nSTDERR:\n{}".format(
        proc.stdout, proc.stderr
    )
    result = json.loads((bundle_dir / "result.json").read_text(encoding="utf-8"))
    assert result["observed_outcome"] == "success"
    assert len(result["boot_cycles"]) == 2
    for cyc in result["boot_cycles"]:
        assert cyc["semantic_state"]["frames_done"] == 12
        assert cyc["semantic_state"]["host_exchange"] == "complete"
    assert result["semantic_state"]["host_exchange"] == "complete"
    assert result["matches_report"] is True
    assert result["unrecorded_failures"] == []
    assert result["missing_failures"] == []
    assert len(result["recurred_failures"]) == 1
    assert result["recurred_failures"][0]["relation"] == "expected_clean_state"


def test_export_repro_external_repo_root_includes_builtin_peripherals(tmp_path):
    """Item 152 acceptance tests 1 & 2: external --repo-root resolves Tardigrade built-in peripherals."""
    from profile_loader import load_profile
    from repro_bundle_export import _platform_supports_uncorrectable_read_log

    ext_root = tmp_path / "external_consumer"
    (ext_root / "platforms").mkdir(parents=True)
    (ext_root / "models").mkdir(parents=True)
    (ext_root / "firmware").mkdir(parents=True)
    # Deliberately NO peripherals/ directory inside ext_root.
    assert not (ext_root / "peripherals").exists()

    shutil.copy2(
        ROOT / "tests/fixtures/custom_memory_tracker/MinimalCustomMemory.cs",
        ext_root / "models/MinimalCustomMemory.cs",
    )
    shutil.copy2(
        ROOT / "examples/phase2_mram_parity/firmware.elf",
        ext_root / "firmware/boot.elf",
    )
    slot_bytes = bytes([0xFF] * 0x2000)
    (ext_root / "firmware/slot.bin").write_bytes(slot_bytes)

    (ext_root / "platforms/board.repl").write_text(
        """
cpu: CPU.CortexM @ sysbus
    cpuType: "cortex-m0+"
    nvic: nvic

nvic: IRQControllers.NVIC @ sysbus 0xE000E000
    -> cpu@0

ram: Memory.MappedMemory @ sysbus 0x20000000
    size: 0x2000

customMem: Memory.MinimalCustomMemory @ sysbus 0x10100000
    size: 0x2000
    eraseFill: 0xFF

tracker: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000
    TargetPeripheral: customMem
    FlashBaseAddress: 0x10100000
    FlashSize: 0x2000
    ProgramUnitSize: 16
    EraseFill: 0xFF
""".strip()
        + "\n",
        encoding="utf-8",
    )

    profile_path = ext_root / "profile.yaml"
    profile_path.write_text(
        """
schema_version: 1
name: external_custom_tracker
platform: platforms/board.repl
flash_backend: tracker
extra_peripherals:
  - models/MinimalCustomMemory.cs
bootloader:
  elf: firmware/boot.elf
  entry: 0x10000000
memory:
  sram: { start: 0x20000000, end: 0x20002000 }
  write_granularity: 16
  page_size: 0x1000
  slots:
    exec: { base: 0x10100000, size: 0x1000 }
    staging: { base: 0x10101000, size: 0x1000 }
images:
  exec: firmware/slot.bin
success_criteria:
  vtor_in_slot: exec
fault_sweep:
  mode: runtime
  evaluation_mode: execute
  fault_types: [power_loss]
  mram_torn_word: uncorrectable
  max_writes: 1
expect:
  should_find_issues: false
""".strip()
        + "\n",
        encoding="utf-8",
    )

    # repro_bundle_export also finds CustomMemoryFaultTracker from Tardigrade built-ins.
    loaded_profile = load_profile(profile_path, repo_root=ext_root)
    assert _platform_supports_uncorrectable_read_log(loaded_profile, ext_root) is True

    snap_file = ext_root / "fault_0.bin"
    snap_file.write_bytes(slot_bytes)
    snap_sha = hashlib.sha256(slot_bytes).hexdigest()
    report_path = ext_root / "report.json"
    report_path.write_text(
        json.dumps({
            "profile": "external_custom_tracker",
            "profile_path": str(profile_path),
            "verdict": "FAIL",
            "renode_version": "Renode v1.17.1",
            "runtime_sweep_results": [
                {
                    "fault_at": 0,
                    "fault_type": "w",
                    "fault_injected": True,
                    "fault_address": "0x10100000",
                    "boot_outcome": "no_boot",
                    "boot_slot": None,
                    "fault_class": "unrecoverable",
                    "fault_snapshot_file": str(snap_file),
                    "fault_snapshot": {
                        "sha256": snap_sha,
                        "size": len(slot_bytes),
                        "uncorrectable_words": ["0x10100000"],
                    },
                }
            ],
        }),
        encoding="utf-8",
    )

    bundle_dir = tmp_path / "bundle_out"
    rc = export_repro.main([
        str(report_path),
        "w[0]",
        str(bundle_dir),
        "--repo-root",
        str(ext_root),
    ])
    assert rc == 0

    bundled_peripherals = {
        p.name for p in (bundle_dir / "peripherals").glob("*.cs")
    }
    for required in (
        "ITardigradeFaultInjectable.cs",
        "FaultTracker.cs",
        "CustomMemoryFaultTracker.cs",
        "MinimalCustomMemory.cs",
    ):
        assert required in bundled_peripherals, f"missing {required} in {bundled_peripherals}"

    resc_text = (bundle_dir / "reproduce.resc").read_text(encoding="utf-8")
    load_pos = resc_text.index("machine LoadPlatformDescription")
    inc_iface = resc_text.index("include @peripherals/ITardigradeFaultInjectable.cs")
    inc_ft = resc_text.index("include @peripherals/FaultTracker.cs")
    inc_cmft = resc_text.index("include @peripherals/CustomMemoryFaultTracker.cs")
    inc_min = resc_text.index("include @peripherals/MinimalCustomMemory.cs")
    assert inc_iface < inc_ft < inc_cmft < load_pos
    assert inc_min < load_pos




@pytest.mark.parametrize('suffix', ['.py', '.resc'])
def test_exported_runner_records_notices_with_shared_validation(tmp_path, monkeypatch, capsys, suffix):
    import ast
    from script_notices import validate_notice_text

    report_path, identity, _ = _make_mram_report_with_snapshot(tmp_path)
    setup = tmp_path / ('setup' + suffix)
    setup.write_text("record_notice('input not verified')\n" if suffix == '.py'
                     else 'python "record_notice(\'input not verified\')"\n')
    from profile_loader import load_profile_raw
    raw = load_profile_raw(MRAM_STATE_SEARCH_PROFILE)
    raw['setup_script'] = {'path': str(setup), 'on_recovery': True}
    profile = tmp_path / 'profile.yaml'
    profile.write_text(yaml.safe_dump(raw))
    saved = json.loads(report_path.read_text())
    saved['profile_path'] = str(profile)
    report_path.write_text(json.dumps(saved))
    bundle = tmp_path / 'bundle'
    export_reproducer(report=report_path, state=identity[:12], output=bundle, repo_root=ROOT)
    tree = ast.parse((bundle / 'reproduce_recovery.py').read_text())
    body = [node for node in tree.body if (not isinstance(node, ast.ImportFrom) or node.module in ("bisect", "functools")) and not (
        isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
        and getattr(node.value.func, 'id', None) == 'run_standalone_reproducer')]
    namespace = {}
    exec(compile(ast.Module(body=body, type_ignores=[]), 'reproduce_recovery.py', 'exec'), namespace)
    record = namespace['record_notice']
    monkeypatch.setenv('REPRO_BUNDLE_DIR', str(bundle))
    for invalid in [None, 7, '', '  ', 'x' * 513, b'bytes']:
        with pytest.raises((TypeError, ValueError)) as expected:
            validate_notice_text(invalid)
        with pytest.raises(type(expected.value), match=str(expected.value)):
            record(invalid)
    record('input\nnot verified')
    record('input\nnot verified')
    assert capsys.readouterr().out.splitlines() == ['NOTICE: "input\\nnot verified"']
    assert (bundle / 'notices.log').read_text().splitlines() == ['NOTICE: "input\\nnot verified"']


def test_live_exported_reproducer_prints_setup_notice_once(tmp_path):
    import os
    import subprocess

    renode_test = os.environ.get('RENODE_TEST') or shutil.which('renode-test')
    if not renode_test:
        pytest.skip('requires Renode')
    for suffix in ['.py', '.resc']:
        directory = tmp_path / suffix[1:]
        directory.mkdir()
        source = "record_notice('reproducer input not verified')\n" * 2
        setup = directory / ('setup' + suffix)
        setup.write_text(source if suffix == '.py' else 'python """\n' + source + '"""\n')
        data = yaml.safe_load((ROOT / 'examples/phase2_mram_parity/profile_trace_replay_16_half.yaml').read_text())
        data['setup_script'] = {'path': str(setup), 'on_recovery': True}
        profile = directory / 'profile.yaml'
        profile.write_text(yaml.safe_dump(data))
        report = directory / 'audit.json'
        audit = subprocess.run([
            sys.executable, str(ROOT / 'scripts/audit_bootloader.py'), '--profile', str(profile),
            '--repo-root', str(ROOT), '--renode-test', renode_test, '--workers', '1',
            '--output', str(report),
        ], cwd=ROOT, capture_output=True, text=True, timeout=900)
        (directory / 'audit.stderr.log').write_text(audit.stderr)
        assert audit.returncode == 0, audit.stderr
        bundle = directory / 'bundle'
        exported = subprocess.run([
            sys.executable, str(ROOT / 'scripts/export_repro.py'), '--report', str(report),
            '--point', 'w[0]', '--profile', str(profile), '--repo-root', str(ROOT),
            '--renode-version', '1.17.1', '--output', str(bundle),
            '--renode-test', '' if suffix == '.py' else renode_test,
        ], cwd=ROOT, capture_output=True, text=True, timeout=900)
        (directory / 'export.stderr.log').write_text(exported.stderr)
        assert exported.returncode == 0, exported.stderr
        if renode_test.startswith('docker://'):
            runner_args = ['--docker', '--docker-image', renode_test[len('docker://'):]]
        else:
            executable = Path(shutil.which(renode_test) or renode_test).resolve().with_name('renode')
            runner_args = ['--native', '--renode', str(executable)]
        reproduced = subprocess.run([
            'bash', str(bundle / 'run.sh'), *runner_args,
        ], cwd=bundle, capture_output=True, text=True, timeout=900)
        (directory / 'reproduce.stdout.log').write_text(reproduced.stdout)
        (directory / 'reproduce.stderr.log').write_text(reproduced.stderr)
        assert reproduced.returncode == 0, reproduced.stdout + reproduced.stderr
        assert json.loads((bundle / 'result.json').read_text())['observed_outcome'] == 'success'
        assert reproduced.stdout.count('NOTICE: "reproducer input not verified"') == 1

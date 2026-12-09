# Copyright (c) 2026
# SPDX-License-Identifier: Apache-2.0
"""Tests for the power-loss bug benchmark manifests, loader, scorer, and CLI."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
from typing import Any, Dict

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import powerloss_benchmark as pb  # noqa: E402
import run_powerloss_benchmark as rpb  # noqa: E402


EXPECTED_ENTRY_IDS = (
    "mcuboot-pr1597",
    "mcuboot-pr2100",
    "mcuboot-pr2109",
    "mcuboot-pr2199",
    "mcuboot-pr2205",
    "mcuboot-pr2206",
    "mcuboot-pr2214",
    "mcuboot-pr3011-move",
    "mcuboot-pr3011-offset",
    "nuttx-nxboot",
)
EXPECTED_REPRODUCIBLE_IDS = (
    "mcuboot-pr2199",
    "mcuboot-pr2206",
    "mcuboot-pr2214",
    "nuttx-nxboot",
)
EXPECTED_UNREPRODUCIBLE_IDS = (
    "mcuboot-pr1597",
    "mcuboot-pr2100",
    "mcuboot-pr2109",
    "mcuboot-pr2205",
    "mcuboot-pr3011-move",
    "mcuboot-pr3011-offset",
)


def _valid_manifest_dict(entry_id: str = "sample-bug") -> Dict[str, Any]:
    return {
        "schema_version": 1,
        "id": entry_id,
        "project": {
            "name": "MCUboot",
            "repository": "https://github.com/mcu-tools/mcuboot",
            "component": "boot/bootutil (swap_move)",
            "target_board": "nrf52840dk/nrf52840",
        },
        "bug": {
            "title": "Sample power-loss bug",
            "summary": "Broken build fails after power loss during trailer write.",
            "references": [
                {
                    "kind": "issue",
                    "id": "Issue #3009",
                    "url": "https://github.com/mcu-tools/mcuboot/issues/3009",
                }
            ],
        },
        "commits": {
            "broken": "cf36068c20053e9802df72096e3f1600ab9af5a0",
            "fixed": "e7114f7b6251830b3d39a1d6fae53b3cc9fa74b3",
            "environment": [
                {
                    "name": "zephyr",
                    "repository": "https://github.com/zephyrproject-rtos/zephyr",
                    "commit": "36940db938a8f4a1e919496793ed439850a221c2",
                }
            ],
        },
        "build": {
            "reproducible": True,
            "script": "scripts/build_mcuboot_head_matrix.sh",
            "command": "bash scripts/build_mcuboot_head_matrix.sh",
            "broken_assets": [
                "results/oss_validation/assets/oss_mcuboot_pr3011_move_broken.elf",
            ],
            "fixed_assets": [
                "results/oss_validation/assets/oss_mcuboot_head_move_nrf52.elf",
            ],
        },
        "profiles": {
            "default": {
                "broken": "benchmark/mcuboot-pr3011-move/default_broken.yaml",
                "fixed": "benchmark/mcuboot-pr3011-move/default_fixed.yaml",
            },
            "recovery_state_search": {
                "broken": "benchmark/mcuboot-pr3011-move/state_search_broken.yaml",
                "fixed": "benchmark/mcuboot-pr3011-move/state_search_fixed.yaml",
            },
            "coverage_guided": {
                "broken": "benchmark/mcuboot-pr3011-move/coverage_guided_broken.yaml",
                "fixed": "benchmark/mcuboot-pr3011-move/coverage_guided_fixed.yaml",
            },
            "best_first": {
                "broken": "benchmark/mcuboot-pr3011-move/best_first_broken.yaml",
                "fixed": "benchmark/mcuboot-pr3011-move/best_first_fixed.yaml",
            },
        },
        "oracle": {
            "expected_failure_class": "wrong_image",
            "expected_boot_outcomes": ["wrong_image"],
            "expected_issue_reasons": ["boot_outcome"],
            "match_on": ["cut_chain", "cut_index"],
            "description": "Broken fails with wrong_image while fixed passes.",
        },
    }


def _write_entry(tmp_path: Path, data: Dict[str, Any], dir_name: str = "sample-bug") -> Path:
    entry_dir = tmp_path / dir_name
    entry_dir.mkdir(parents=True, exist_ok=True)
    manifest = entry_dir / "entry.yaml"
    manifest.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return manifest


def test_discover_all_repo_benchmark_entries():
    entries = pb.discover_benchmark_entries(
        ROOT / "benchmark",
        repo_root=ROOT,
        validate_profiles=True,
    )
    assert tuple(e.id for e in entries) == EXPECTED_ENTRY_IDS
    repro = tuple(e.id for e in entries if e.reproducible)
    unrepro = tuple(e.id for e in entries if not e.reproducible)
    assert repro == EXPECTED_REPRODUCIBLE_IDS
    assert unrepro == EXPECTED_UNREPRODUCIBLE_IDS
    for entry in entries:
        if entry.reproducible:
            assert set(entry.profiles.keys()) == {
                "default",
                "recovery_state_search",
                "coverage_guided",
                "best_first",
            }
            assert entry.profiles["default"].quick is False
            assert entry.profiles["recovery_state_search"].quick is False
            assert entry.profiles["coverage_guided"].quick is False
            assert entry.unreproducible_reason is None
        else:
            assert entry.unreproducible_reason
            assert len(entry.unreproducible_reason) > 20


def _shell_commands(command: str) -> list[list[str]]:
    normalized = command.replace("\\\n", " ").replace("\n", " ; ")
    lexer = shlex.shlex(normalized, posix=True, punctuation_chars=";&|")
    lexer.whitespace_split = True
    commands: list[list[str]] = []
    current: list[str] = []
    for token in lexer:
        if token in {";", "&&", "||", "|"}:
            if current:
                commands.append(current)
                current = []
        else:
            current.append(token)
    if current:
        commands.append(current)
    return commands


def test_manifest_build_commands_only_use_options_accepted_by_their_script():
    for manifest in sorted((ROOT / "benchmark").glob("*/entry.yaml")):
        data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        build = data["build"]
        script = build["script"]
        invocations = [
            command[command.index(script) + 1 :]
            for command in _shell_commands(build["command"])
            if script in command
        ]
        assert invocations, f"{manifest}: build command does not invoke {script}"

        used_options = {
            token.split("=", 1)[0]
            for invocation in invocations
            for token in invocation
            if token.startswith("--")
        }
        if script.endswith(".py"):
            help_result = subprocess.run(
                [sys.executable, str(ROOT / script), "--help"],
                check=True,
                capture_output=True,
                text=True,
            )
            accepted_options = set(re.findall(r"(?<![\w-])--[a-z0-9][a-z0-9-]*", help_result.stdout))
            assert used_options <= accepted_options, (
                f"{manifest}: unsupported options for {script}: "
                f"{sorted(used_options - accepted_options)}"
            )
        else:
            assert not used_options, (
                f"{manifest}: shell build script options need an explicit accepted-option check: "
                f"{sorted(used_options)}"
            )


def test_manifest_validation_rejects_unknown_keys_and_bad_commits(tmp_path: Path):
    bad_top = _valid_manifest_dict()
    bad_top["unexpected_field"] = 123
    p1 = _write_entry(tmp_path / "c1", bad_top)
    with pytest.raises(pb.BenchmarkError, match="unknown field.*unexpected_field"):
        pb.load_benchmark_entry(p1, repo_root=ROOT, validate_profiles=False)

    bad_sha = _valid_manifest_dict()
    bad_sha["commits"]["broken"] = "not-a-40-char-sha"
    p2 = _write_entry(tmp_path / "c2", bad_sha)
    with pytest.raises(pb.BenchmarkError, match="40-character lowercase hexadecimal"):
        pb.load_benchmark_entry(p2, repo_root=ROOT, validate_profiles=False)

    same_sha = _valid_manifest_dict()
    same_sha["commits"]["fixed"] = same_sha["commits"]["broken"]
    p3 = _write_entry(tmp_path / "c3", same_sha)
    with pytest.raises(pb.BenchmarkError, match="broken and fixed commits must differ"):
        pb.load_benchmark_entry(p3, repo_root=ROOT, validate_profiles=False)

    dir_mismatch = _valid_manifest_dict("other-id")
    p4 = _write_entry(tmp_path / "c4", dir_mismatch, dir_name="sample-bug")
    with pytest.raises(pb.BenchmarkError, match="must match directory name"):
        pb.load_benchmark_entry(p4, repo_root=ROOT, validate_profiles=False)


def test_manifest_validation_rejects_unreproducible_without_reason_and_mode_mismatches(
    tmp_path: Path,
):
    unrepro_no_reason = _valid_manifest_dict()
    unrepro_no_reason["build"]["reproducible"] = False
    unrepro_no_reason["build"]["broken_assets"] = []
    unrepro_no_reason["build"]["fixed_assets"] = []
    unrepro_no_reason["profiles"] = {}
    p1 = _write_entry(tmp_path / "u1", unrepro_no_reason)
    with pytest.raises(pb.BenchmarkError, match="unreproducible_reason"):
        pb.load_benchmark_entry(p1, repo_root=ROOT, validate_profiles=False)

    repro_with_reason = _valid_manifest_dict()
    repro_with_reason["build"]["unreproducible_reason"] = "Should not be present"
    p2 = _write_entry(tmp_path / "u2", repro_with_reason)
    with pytest.raises(
        pb.BenchmarkError,
        match="unreproducible_reason must not be set when build.reproducible is true",
    ):
        pb.load_benchmark_entry(p2, repo_root=ROOT, validate_profiles=False)

    # Putting a state_search profile under "default" must be rejected
    swapped_modes = _valid_manifest_dict()
    swapped_modes["profiles"]["default"]["broken"] = (
        "benchmark/mcuboot-pr3011-move/state_search_broken.yaml"
    )
    p3 = _write_entry(tmp_path / "u3", swapped_modes)
    with pytest.raises(
        pb.BenchmarkError,
        match="default search profile .* must not enable phase2_fault.state_search",
    ):
        pb.load_benchmark_entry(p3, repo_root=ROOT, validate_profiles=True)

    # Putting an explicit-pairs profile under "default" must be rejected
    pairs_in_default = _valid_manifest_dict()
    pairs_in_default["profiles"]["default"]["broken"] = (
        "profiles/mcuboot_pr3011_move_broken.yaml"
    )
    p4 = _write_entry(tmp_path / "u4", pairs_in_default)
    with pytest.raises(
        pb.BenchmarkError,
        match="benchmark profile .* must not declare explicit phase2_fault.pairs",
    ):
        pb.load_benchmark_entry(p4, repo_root=ROOT, validate_profiles=True)

    # Putting a single-cut profile under "recovery_state_search" must be rejected
    single_in_rs = _valid_manifest_dict()
    single_in_rs["profiles"]["recovery_state_search"]["broken"] = (
        "benchmark/mcuboot-pr3011-move/default_broken.yaml"
    )
    p5 = _write_entry(tmp_path / "u5", single_in_rs)
    with pytest.raises(
        pb.BenchmarkError,
        match="recovery_state_search profile .* must enable fault_sweep.phase2_fault.state_search.enabled",
    ):
        pb.load_benchmark_entry(p5, repo_root=ROOT, validate_profiles=True)

    # Putting a breadth_first state_search profile under "coverage_guided" must be rejected
    bfs_in_cg = _valid_manifest_dict()
    bfs_in_cg["profiles"]["coverage_guided"]["broken"] = (
        "benchmark/mcuboot-pr3011-move/state_search_broken.yaml"
    )
    p6 = _write_entry(tmp_path / "u6", bfs_in_cg)
    with pytest.raises(
        pb.BenchmarkError,
        match="coverage_guided profile .* must set phase2_fault.state_search.order to 'coverage_guided'",
    ):
        pb.load_benchmark_entry(p6, repo_root=ROOT, validate_profiles=True)

    # Putting a coverage_guided profile under "recovery_state_search" must be rejected
    cg_in_bfs = _valid_manifest_dict()
    cg_in_bfs["profiles"]["recovery_state_search"]["broken"] = (
        "benchmark/mcuboot-pr3011-move/coverage_guided_broken.yaml"
    )
    p7 = _write_entry(tmp_path / "u7", cg_in_bfs)
    with pytest.raises(
        pb.BenchmarkError,
        match="recovery_state_search profile .* must set phase2_fault.state_search.order to 'breadth_first'",
    ):
        pb.load_benchmark_entry(p7, repo_root=ROOT, validate_profiles=True)


def test_manifest_and_profile_validation_refuses_per_entry_windows_and_nonuniform_limits(
    tmp_path: Path,
):
    # 1. fault_start / fault_end in entry.yaml must be refused
    with_fault_end = _valid_manifest_dict()
    with_fault_end["profiles"]["default"]["fault_end"] = 10
    p1 = _write_entry(tmp_path / "w1", with_fault_end)
    with pytest.raises(
        pb.BenchmarkError,
        match="per-entry fault_start/fault_end windows are not allowed",
    ):
        pb.load_benchmark_entry(p1, repo_root=ROOT, validate_profiles=False)

    # 2. quick: true in entry.yaml must be refused
    with_quick = _valid_manifest_dict()
    with_quick["profiles"]["default"]["quick"] = True
    p2 = _write_entry(tmp_path / "w2", with_quick)
    with pytest.raises(
        pb.BenchmarkError,
        match="quick subset sampling is not allowed",
    ):
        pb.load_benchmark_entry(p2, repo_root=ROOT, validate_profiles=False)

    # 3. explicit_pairs in entry.yaml must be refused
    with_pairs_mode = _valid_manifest_dict()
    with_pairs_mode["profiles"]["explicit_pairs"] = {
        "broken": "profiles/mcuboot_pr3011_move_broken.yaml",
        "fixed": "profiles/mcuboot_pr3011_move_fixed.yaml",
    }
    p3 = _write_entry(tmp_path / "w3", with_pairs_mode)
    with pytest.raises(
        pb.BenchmarkError,
        match="hand-picked pair profiles are not allowed",
    ):
        pb.load_benchmark_entry(p3, repo_root=ROOT, validate_profiles=False)

    # 4. Profile with max_writes != 'auto' (e.g. profiles/mcuboot_pr2214_offset_geom_broken.yaml has max_writes: 0)
    with_zero_writes = _valid_manifest_dict()
    with_zero_writes["profiles"]["default"]["broken"] = (
        "profiles/mcuboot_pr2214_offset_geom_broken.yaml"
    )
    p4 = _write_entry(tmp_path / "w4", with_zero_writes)
    with pytest.raises(
        pb.BenchmarkError,
        match="must set fault_sweep.max_writes to 'auto'",
    ):
        pb.load_benchmark_entry(p4, repo_root=ROOT, validate_profiles=True)

    # 5. recovery_state_search profile with first_cuts.mode=ranges or address_ranges or non-uniform max_new_states
    # profiles/mcuboot_pr3011_move_broken_state_search.yaml has first_cuts.mode=ranges and address_ranges
    with_windowed_rs = _valid_manifest_dict()
    with_windowed_rs["profiles"]["recovery_state_search"]["broken"] = (
        "profiles/mcuboot_pr3011_move_broken_state_search.yaml"
    )
    p5 = _write_entry(tmp_path / "w5", with_windowed_rs)
    with pytest.raises(
        pb.BenchmarkError,
        match="must set phase2_fault.state_search.first_cuts.mode to 'all'",
    ):
        pb.load_benchmark_entry(p5, repo_root=ROOT, validate_profiles=True)


def test_score_pair_reports_single_cut_two_cut_and_limit_hit():
    entries = {
        e.id: e
        for e in pb.discover_benchmark_entries(
            ROOT / "benchmark", repo_root=ROOT, validate_profiles=False
        )
    }

    # 1. Single-cut PR 2100: w=0..2 pass on broken, w=3 fails with wrong_image on broken and passes on fixed
    pr2100 = entries["mcuboot-pr2100"]
    broken_2100 = {
        "verdict": "PASS",
        "calibration": {"performed": True, "elapsed_s": 1.2},
        "runtime_sweep_results": [
            {
                "is_control": True,
                "boot_outcome": "success",
                "fault_class": "recoverable",
                "signals": {"total_ms": 200},
            },
            *[
                {
                    "fault_at": i,
                    "fault_type": "w",
                    "operation_kind": "program",
                    "fault_injected": True,
                    "fault_address": f"0x{0x000F7FE8 + i * 4:08X}",
                    "boot_outcome": "wrong_image" if i == 3 else "success",
                    "fault_class": "wrong_image" if i == 3 else "recoverable",
                    "issue_reasons": ["boot_outcome"] if i == 3 else [],
                    "is_issue": i == 3,
                    "signals": {"total_ms": 150},
                }
                for i in range(6)
            ],
        ],
    }
    fixed_2100 = copy.deepcopy(broken_2100)
    for item in fixed_2100["runtime_sweep_results"]:
        item["boot_outcome"] = "success"
        item["fault_class"] = "recoverable"
        item["issue_reasons"] = []
        item["is_issue"] = False

    score_2100 = pb.score_pair_reports(
        pr2100, "default", broken_2100, fixed_2100
    )
    assert score_2100["found"] is True
    assert score_2100["boots_to_first_failure"] == 4
    assert score_2100["campaign_boots_to_first_failure"] == 6
    assert score_2100["total_search_boots"] == 6
    assert score_2100["limit_hit"] is False
    assert score_2100["limit_reason"] is None
    assert score_2100["first_failing_point"] == "write[3]@0x000F7FF4"
    assert score_2100["observed_failure_class"] == "wrong_image"
    assert score_2100["wall_time_s"] == pytest.approx(4.6)

    # If fixed also fails at w=3, it must NOT count as found!
    both_broken = copy.deepcopy(broken_2100)
    score_not_fixed = pb.score_pair_reports(
        pr2100, "default", broken_2100, both_broken
    )
    assert score_not_fixed["found"] is False
    assert score_not_fixed["boots_to_first_failure"] is None

    # 2. Recovery-state search where uniform limit (max_new_states) stops the run
    pr3011_move = entries["mcuboot-pr3011-move"]
    chain_ok = {
        "cuts": [
            {
                "operation": "write",
                "operation_index": 0,
                "address": "0x000F7FE8",
                "fault_type": "power_loss",
            }
        ],
        "cut_count": 1,
        "text": "write[0]@0x000F7FE8",
    }
    broken_3011_limited = {
        "verdict": "PASS",
        "calibration": {"performed": True, "elapsed_s": 2.0},
        "runtime_sweep_results": [
            {
                "is_control": True,
                "boot_outcome": "success",
                "fault_class": "recoverable",
                "signals": {"total_ms": 300},
            },
            {
                "fault_at": 0,
                "fault_type": "rs",
                "fault_injected": True,
                "fault_address": "0x000F7FE8",
                "boot_outcome": "success",
                "fault_class": "recoverable",
                "recovery_state_search": {"generation": 1, "chain": chain_ok},
                "recovery_state_search_summary": {
                    "elapsed_s": 5.5,
                    "complete": False,
                    "stopped_reason": "max_new_states",
                },
            },
        ],
    }
    fixed_3011_limited = copy.deepcopy(broken_3011_limited)
    score_3011_limited = pb.score_pair_reports(
        pr3011_move,
        "recovery_state_search",
        broken_3011_limited,
        fixed_3011_limited,
    )
    assert score_3011_limited["found"] is False
    assert score_3011_limited["limit_hit"] is True
    assert score_3011_limited["limit_reason"] == "max_new_states"
    assert score_3011_limited["broken_limit_hit"] is True
    assert score_3011_limited["fixed_limit_hit"] is True


def test_score_pair_reports_address_matching_semantic_and_control_differentials():
    entries = {
        e.id: e
        for e in pb.discover_benchmark_entries(
            ROOT / "benchmark", repo_root=ROOT, validate_profiles=False
        )
    }

    # PR 2206: broken fails at write[16291]@0x0801FFC0, fixed passes at write[16296]@0x0801FFC0
    pr2206 = entries["mcuboot-pr2206"]
    broken_2206 = {
        "verdict": "PASS",
        "calibration": {"performed": True, "elapsed_s": 1.0},
        "runtime_sweep_results": [
            {"is_control": True, "boot_outcome": "success", "fault_class": "recoverable"},
            {
                "fault_at": 0,
                "fault_type": "w",
                "operation_kind": "program",
                "fault_injected": True,
                "fault_address": "0x08040000",
                "boot_outcome": "success",
                "fault_class": "recoverable",
            },
            {
                "fault_at": 16291,
                "fault_type": "w",
                "operation_kind": "program",
                "fault_injected": True,
                "fault_address": "0x0801FFC0",
                "boot_outcome": "wrong_image",
                "fault_class": "wrong_image",
                "issue_reasons": ["boot_outcome"],
                "is_issue": True,
            },
        ],
    }
    fixed_2206 = {
        "verdict": "PASS",
        "calibration": {"performed": True, "elapsed_s": 1.0},
        "runtime_sweep_results": [
            {"is_control": True, "boot_outcome": "success", "fault_class": "recoverable"},
            {
                "fault_at": 0,
                "fault_type": "w",
                "operation_kind": "program",
                "fault_injected": True,
                "fault_address": "0x08040000",
                "boot_outcome": "success",
                "fault_class": "recoverable",
            },
            {
                "fault_at": 16296,
                "fault_type": "w",
                "operation_kind": "program",
                "fault_injected": True,
                "fault_address": "0x0801FFC0",
                "boot_outcome": "success",
                "fault_class": "recoverable",
            },
        ],
    }
    score_2206 = pb.score_pair_reports(
        pr2206, "default", broken_2206, fixed_2206
    )
    assert score_2206["found"] is True
    assert score_2206["boots_to_first_failure"] == 2
    assert score_2206["first_failing_point"] == "write[16291]@0x0801FFC0"
    assert score_2206["matched_fixed_point"] == "write[16296]@0x0801FFC0"

    # PR 2199: semantic_assertion failure on broken at erase[0]@0x000F7000
    pr2199 = entries["mcuboot-pr2199"]
    broken_2199 = {
        "verdict": "PASS",
        "calibration": {"performed": True, "elapsed_s": 2.0},
        "runtime_sweep_results": [
            {"is_control": True, "boot_outcome": "success", "fault_class": "recoverable"},
            {
                "fault_at": 0,
                "fault_type": "e",
                "operation_kind": "erase",
                "fault_injected": True,
                "fault_address": "0x000F7000",
                "boot_outcome": "success",
                "fault_class": "recoverable",
                "semantic_assertion_failures": [
                    {
                        "scope": "faulted",
                        "path": "semantic_state.slots.exec.magic_state",
                        "expected": "unset",
                        "actual": "good",
                    }
                ],
                "issue_reasons": ["semantic_assertion"],
                "is_issue": True,
                "boot_cycles": [{"cycle": 0}, {"cycle": 1}],
            },
        ],
    }
    fixed_2199 = {
        "verdict": "PASS",
        "calibration": {"performed": True, "elapsed_s": 2.0},
        "runtime_sweep_results": [
            {"is_control": True, "boot_outcome": "success", "fault_class": "recoverable"},
            {
                "fault_at": 0,
                "fault_type": "e",
                "operation_kind": "erase",
                "fault_injected": True,
                "fault_address": "0x000F7000",
                "boot_outcome": "success",
                "fault_class": "recoverable",
                "semantic_assertion_failures": [],
                "issue_reasons": [],
                "is_issue": False,
                "boot_cycles": [{"cycle": 0}, {"cycle": 1}],
            },
        ],
    }
    score_2199 = pb.score_pair_reports(
        pr2199, "default", broken_2199, fixed_2199
    )
    assert score_2199["found"] is True
    assert score_2199["boots_to_first_failure"] == 1
    assert score_2199["first_failing_point"] == "erase[0]@0x000F7000"
    assert score_2199["observed_failure_class"] == "semantic_assertion"

    # PR 2214: write[0] or control differential
    pr2214 = entries["mcuboot-pr2214"]
    broken_2214 = {
        "verdict": "PASS",
        "calibration": {"performed": False, "elapsed_s": 0.0},
        "runtime_sweep_results": [
            {
                "is_control": True,
                "boot_outcome": "wrong_image",
                "fault_class": "wrong_image",
                "issue_reasons": ["boot_outcome"],
                "is_issue": True,
            }
        ],
    }
    fixed_2214 = {
        "verdict": "PASS",
        "calibration": {"performed": True, "elapsed_s": 2.5},
        "runtime_sweep_results": [
            {
                "is_control": True,
                "boot_outcome": "success",
                "fault_class": "recoverable",
                "issue_reasons": [],
                "is_issue": False,
            }
        ],
    }
    score_2214 = pb.score_pair_reports(
        pr2214, "default", broken_2214, fixed_2214
    )
    assert score_2214["found"] is True
    assert score_2214["boots_to_first_failure"] == 1
    assert score_2214["first_failing_point"] == "control"


def test_score_pair_reports_fails_closed_on_infrastructure_or_timeout():
    entry = pb.load_benchmark_entry(
        ROOT / "benchmark" / "mcuboot-pr2199" / "entry.yaml",
        repo_root=ROOT,
        validate_profiles=False,
    )
    infra_report = {
        "verdict": "INCONCLUSIVE -- RunFor aborted",
        "runtime_sweep_results": [
            {"is_control": True, "boot_outcome": "infra_error", "infrastructure_error": True}
        ],
    }
    clean_report = {
        "verdict": "PASS",
        "runtime_sweep_results": [
            {"is_control": True, "boot_outcome": "success", "fault_class": "recoverable"}
        ],
    }
    scored = pb.score_pair_reports(entry, "default", infra_report, clean_report)
    assert scored["status"] == "infrastructure_error"
    assert scored["found"] is False


def test_cli_validate_and_score_only_renders_markdown_including_unreproducible(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    assert rpb.main(["--validate-only"]) == 0
    validated = json.loads(capsys.readouterr().out)
    assert validated["validated"] is True
    assert validated["entry_count"] == 10
    assert validated["reproducible_count"] == 4
    assert validated["unreproducible_count"] == 6
    assert (
        validated["uniform_limits"]["recovery_state_search"]["max_new_states_per_shard"]
        == pb.UNIFORM_STATE_SEARCH_MAX_NEW_STATES
    )
    assert (
        validated["uniform_limits"]["recovery_state_search"]["max_new_states_per_build"]
        == 256
    )
    assert (
        validated["uniform_limits"]["coverage_guided"]["max_wall_time_s_per_shard"]
        == pb.UNIFORM_STATE_SEARCH_MAX_WALL_TIME_S
    )
    assert (
        validated["uniform_limits"]["coverage_guided"]["max_wall_time_s_per_build"]
        == 1800.0
    )

    # Test score-only on a single reproducible entry + an unreproducible entry
    results_dir = tmp_path / "results"
    entry_dir = results_dir / "mcuboot-pr2214"
    entry_dir.mkdir(parents=True)
    for mode in pb.STANDARD_SEARCH_MODES:
        (entry_dir / f"{mode}_broken.json").write_text(
            json.dumps(
                {
                    "verdict": "PASS",
                    "benchmark_execution": {"wall_time_s": 5.25},
                    "runtime_sweep_results": [
                        {
                            "is_control": True,
                            "boot_outcome": "wrong_image",
                            "fault_class": "wrong_image",
                            "issue_reasons": ["boot_outcome"],
                            "is_issue": True,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        (entry_dir / f"{mode}_fixed.json").write_text(
            json.dumps(
                {
                    "verdict": "PASS",
                    "benchmark_execution": {"wall_time_s": 8.75},
                    "runtime_sweep_results": [
                        {
                            "is_control": True,
                            "boot_outcome": "success",
                            "fault_class": "recoverable",
                            "issue_reasons": [],
                            "is_issue": False,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

    out_json = tmp_path / "summary.json"
    out_md = tmp_path / "RESULTS.md"
    rc = rpb.main(
        [
            "--entry",
            "mcuboot-pr2214",
            "--entry",
            "mcuboot-pr1597",
            "--entry",
            "mcuboot-pr2205",
            "--score-only",
            "--results-dir",
            str(results_dir),
            "--renode-version",
            "1.17.0",
            "--output",
            str(out_json),
            "--markdown-output",
            str(out_md),
        ]
    )
    assert rc == 0
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["renode_version"] == "1.17.0"
    assert payload["summary"]["total_entries"] == 3
    assert payload["summary"]["reproducible_entries"] == 1
    assert payload["summary"]["unreproducible_entries"] == 2
    assert payload["summary"]["found_by_mode"]["default"] == 1
    assert payload["summary"]["found_by_mode"]["recovery_state_search"] == 1
    assert payload["summary"]["found_by_mode"]["coverage_guided"] == 1
    assert payload["summary"]["found_by_mode"]["best_first"] == 1
    md_text = out_md.read_text(encoding="utf-8")
    assert "`mcuboot-pr2214`" in md_text
    assert "`mcuboot-pr1597`" in md_text
    assert "`mcuboot-pr2205`" in md_text
    assert "| Stopped by (broken / fixed) |" in md_text
    for label in pb.MODE_TABLE_LABELS.values():
        assert "| `mcuboot-pr2214` | `wrong_image` | {} | yes | 1 |".format(label) in md_text
    assert "| complete / complete |" in md_text
    assert "| `mcuboot-pr1597` | `unrecoverable` | all | not reproducible |" in md_text
    assert "not reproducible" in md_text
    assert "#### Unreproducible Entries" in md_text


def test_runtime_fault_sweep_supports_erase_only_state_search_calibration():
    source = (ROOT / "scripts" / "run_runtime_fault_sweep.py").read_text(
        encoding="utf-8"
    )
    assert "erase_only_first_cuts = (" in source
    assert "'interrupted_erase' in tuple(first_fault_types)" in source


def _copy_profile_with_state_search(tmp_path: Path, name: str, **overrides: Any) -> str:
    """Write a variant of a repo benchmark profile under tmp_path inside ROOT."""
    source = ROOT / "benchmark" / "mcuboot-pr3011-move" / name
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    search = data["fault_sweep"]["phase2_fault"]["state_search"]
    for key, value in overrides.items():
        if value is None:
            search.pop(key, None)
        else:
            search[key] = value
    target = tmp_path / name
    target.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return str(target)


@pytest.fixture
def repo_tmp_dir():
    """A scratch directory inside the repository (profiles must stay in it)."""
    import shutil
    import tempfile

    path = Path(tempfile.mkdtemp(prefix=".pb-test-", dir=ROOT / "results"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_best_first_is_a_scored_mode_with_its_own_order():
    assert pb.STANDARD_SEARCH_MODES == (
        "default",
        "recovery_state_search",
        "coverage_guided",
        "best_first",
    )
    assert pb.STATE_SEARCH_MODE_ORDERS == {
        "recovery_state_search": "breadth_first",
        "coverage_guided": "coverage_guided",
        "best_first": "best_first",
    }
    limits = pb.uniform_limits_dict()
    assert limits["best_first"]["order"] == "best_first"
    for mode in pb.STATE_SEARCH_MODE_ORDERS:
        assert limits[mode]["max_wall_time_s_per_shard"] == 1800.0
        assert limits[mode]["max_wall_time_s_per_build"] == 1800.0
        assert limits[mode]["shard_count"] == 4
        assert limits[mode]["max_parallel_shards"] == 4
        assert limits[mode]["max_new_states_per_shard"] == 64
        assert limits[mode]["max_new_states_per_build"] == 256
    assert 1800.0 <= pb.UNIFORM_STATE_SEARCH_MAX_WALL_TIME_S <= 3600.0

    for entry_id in EXPECTED_REPRODUCIBLE_IDS:
        for role in ("broken", "fixed"):
            for stem, order in (
                ("state_search", "breadth_first"),
                ("coverage_guided", "coverage_guided"),
                ("best_first", "best_first"),
            ):
                data = yaml.safe_load(
                    (ROOT / "benchmark" / entry_id / f"{stem}_{role}.yaml").read_text(
                        encoding="utf-8"
                    )
                )
                search = data["fault_sweep"]["phase2_fault"]["state_search"]
                assert search["order"] == order
                assert search["max_wall_time_s"] == 1800
                assert search["max_new_states"] == 64
                assert search["shard_count"] == 4
                assert "shard_index" not in search


def test_fault_plan_suppresses_inherited_standalone_erases_during_state_search():
    from fault_plan import CalibrationInputs, build_fault_plan
    from profile_loader import load_profile

    profile = load_profile(
        ROOT / "profiles" / "wolfboot_stm32f4_state_search.yaml",
        strict=False,
        repo_root=ROOT,
    )
    plan = build_fault_plan(
        profile,
        CalibrationInputs(
            max_writes=100,
            total_erases=10,
            total_i2c_transactions=0,
            total_otp_blows=0,
        ),
        quick=False,
    )

    assert list(plan.fault_points) == [0]
    assert list(plan.fault_types_list or ()) == ["rs"]


def test_profile_validation_refuses_nonuniform_shards_budget_and_best_first_hints(
    repo_tmp_dir: Path,
):
    def load_with(mode: str, role_profile: str) -> None:
        manifest = _valid_manifest_dict()
        manifest["profiles"][mode]["broken"] = str(
            Path(role_profile).relative_to(ROOT)
        )
        path = _write_entry(repo_tmp_dir / "m", manifest)
        pb.load_benchmark_entry(path, repo_root=ROOT, validate_profiles=True)

    # A breadth_first profile under best_first is refused.
    with pytest.raises(
        pb.BenchmarkError,
        match="best_first profile .* must set phase2_fault.state_search.order to 'best_first'",
    ):
        load_with(
            "best_first",
            str(ROOT / "benchmark" / "mcuboot-pr3011-move" / "state_search_broken.yaml"),
        )

    for mode, name in (
        ("recovery_state_search", "state_search_broken.yaml"),
        ("coverage_guided", "coverage_guided_broken.yaml"),
        ("best_first", "best_first_broken.yaml"),
    ):
        # Unsharded, differently sharded, and pre-assigned shard indexes.
        for overrides in (
            {"shard_count": None},
            {"shard_count": 8},
            {"shard_count": 4, "shard_index": 1},
        ):
            profile = _copy_profile_with_state_search(repo_tmp_dir, name, **overrides)
            with pytest.raises(
                pb.BenchmarkError, match="must set uniform phase2_fault.state_search.shard_count=4"
            ):
                load_with(mode, profile)
        # The previous round's budget and any other wall or state budget.
        for overrides in (
            {"max_wall_time_s": 300},
            {"max_wall_time_s": 3600},
            {"max_new_states": 20000},
            {"max_cuts": 3},
        ):
            profile = _copy_profile_with_state_search(repo_tmp_dir, name, **overrides)
            with pytest.raises(
                pb.BenchmarkError,
                match="must use uniform limits max_cuts=2, max_new_states=64, max_wall_time_s=1800",
            ):
                load_with(mode, profile)

    # coverage_guided needs the one-sample parity preflight; the others none.
    for mode, name, value in (
        ("coverage_guided", "coverage_guided_broken.yaml", None),
        ("coverage_guided", "coverage_guided_broken.yaml", 2),
        ("recovery_state_search", "state_search_broken.yaml", 1),
        ("best_first", "best_first_broken.yaml", 1),
    ):
        profile = _copy_profile_with_state_search(
            repo_tmp_dir, name, determinism_preflight=value
        )
        with pytest.raises(
            pb.BenchmarkError,
            match="must set phase2_fault.state_search.determinism_preflight to",
        ):
            load_with(mode, profile)

    # best_first with per-entry region hints or recovery coverage is refused.
    source = ROOT / "benchmark" / "mcuboot-pr3011-move" / "best_first_broken.yaml"
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    hinted = copy.deepcopy(data)
    hinted["fault_sweep"]["heuristic"] = {
        "critical_regions": [{"start": 0x000F6000, "end": 0x000F7FFF}]
    }
    hinted_path = repo_tmp_dir / "hinted.yaml"
    hinted_path.write_text(yaml.safe_dump(hinted, sort_keys=False), encoding="utf-8")
    with pytest.raises(pb.BenchmarkError, match="must not add per-entry region hints"):
        load_with("best_first", str(hinted_path))

    covered = copy.deepcopy(data)
    covered["fault_sweep"]["recovery_coverage"] = {
        "enabled": True,
        "mechanism": "oneshot_address_hooks",
        "functions": ["boot_*"],
    }
    covered_path = repo_tmp_dir / "covered.yaml"
    covered_path.write_text(yaml.safe_dump(covered, sort_keys=False), encoding="utf-8")
    with pytest.raises(
        pb.BenchmarkError, match="must not enable fault_sweep.recovery_coverage"
    ):
        load_with("best_first", str(covered_path))


def _state_row(index: int, outcome: str = "success") -> Dict[str, Any]:
    address = f"0x{0x000F7FE8 + index * 4:08X}"
    return {
        "fault_at": index,
        "fault_type": "rs",
        "fault_injected": True,
        "fault_address": address,
        "boot_outcome": outcome,
        "fault_class": "recoverable" if outcome == "success" else outcome,
        "issue_reasons": [] if outcome == "success" else ["boot_outcome"],
        "is_issue": outcome != "success",
        "recovery_state_search": {
            "generation": 1,
            "chain": {
                "cuts": [
                    {
                        "operation": "write",
                        "operation_index": index,
                        "address": address,
                        "fault_type": "power_loss",
                    }
                ],
                "cut_count": 1,
                "text": f"write[{index}]@{address}",
            },
        },
    }


def _erase_row(index: int, outcome: str = "success") -> Dict[str, Any]:
    return {
        "fault_at": index,
        "fault_type": "e",
        "operation_kind": "erase",
        "fault_injected": True,
        "fault_address": "0x000F7000",
        "boot_outcome": outcome,
        "fault_class": "recoverable" if outcome == "success" else outcome,
        "issue_reasons": [] if outcome == "success" else ["boot_outcome"],
        "is_issue": outcome != "success",
    }


def test_state_search_modes_score_search_states_and_merged_limit_stops():
    entry = pb.load_benchmark_entry(
        ROOT / "benchmark" / "mcuboot-pr2100" / "entry.yaml",
        repo_root=ROOT,
        validate_profiles=False,
    )
    control = {"is_control": True, "boot_outcome": "success", "fault_class": "recoverable"}
    summary = {"elapsed_s": 1800.2, "complete": False, "stopped_reason": "max_wall_time_s"}

    def report(rows, verdict):
        rows = copy.deepcopy(rows)
        rows[0]["recovery_state_search_summary"] = dict(summary)
        return {
            "verdict": verdict,
            "benchmark_execution": {"wall_time_s": 1900.0, "shard_count": 4},
            "state_search_merge": {"shard_count": 4, "stopped_shards": {"0": "max_wall_time_s"}},
            "runtime_sweep_results": rows + [copy.deepcopy(control)],
        }

    merged_verdict = "INCONCLUSIVE \u2014 state search stopped on max_wall_time_s"
    for mode in pb.STATE_SEARCH_MODE_ORDERS:
        # Merged shard reports put search states first and the standalone
        # erase points an audit runs beside the search after them.
        broken = report(
            [_state_row(0), _state_row(1), _state_row(2, "wrong_image"), _erase_row(0), _erase_row(1)],
            merged_verdict,
        )
        fixed = report(
            [_state_row(0), _state_row(1), _state_row(2), _erase_row(0), _erase_row(1)],
            merged_verdict,
        )
        scored = pb.score_pair_reports(entry, mode, broken, fixed)
        assert scored["status"] == "scored"
        assert scored["found"] is True
        assert scored["boots_to_first_failure"] == 3
        assert scored["total_search_boots"] == 3
        assert scored["broken_search_boots"] == 3
        assert scored["fixed_search_boots"] == 3
        assert scored["standalone_points"] == 2
        assert scored["limit_hit"] is True
        assert scored["broken_stopped_reason"] == "max_wall_time_s"
        assert scored["fixed_stopped_reason"] == "max_wall_time_s"
        assert scored["wall_time_s"] == pytest.approx(3800.0)

        # A failure seen only at a standalone erase point is not a state-search find.
        broken_erase_only = report(
            [_state_row(0), _state_row(1), _erase_row(0, "wrong_image")], merged_verdict
        )
        fixed_clean = report([_state_row(0), _state_row(1), _erase_row(0)], merged_verdict)
        missed = pb.score_pair_reports(entry, mode, broken_erase_only, fixed_clean)
        assert missed["found"] is False
        assert missed["total_search_boots"] == 2
        assert missed["standalone_points"] == 1

        # An infrastructure error at a standalone point still refuses the pair.
        infra = report([_state_row(0), _erase_row(0)], merged_verdict)
        infra["runtime_sweep_results"][1].update(
            {"boot_outcome": "infra_error", "infrastructure_error": True}
        )
        refused = pb.score_pair_reports(entry, mode, infra, fixed_clean)
        assert refused["status"] == "infrastructure_error"

        # Any other inconclusive verdict is refused in state-search modes too.
        other = report([_state_row(0)], "INCONCLUSIVE -- RunFor aborted")
        assert (
            pb.score_pair_reports(entry, mode, other, fixed_clean)["status"]
            == "infrastructure_error"
        )

    # The search-limit verdict is not accepted from a default-mode report.
    default_report = report([_state_row(0)], merged_verdict)
    assert (
        pb.score_pair_reports(entry, "default", default_report, default_report)["status"]
        == "infrastructure_error"
    )


def test_isolated_shard_repo_excludes_generated_artifacts_with_nested_output(
    tmp_path: Path,
):
    source = tmp_path / "source"
    source.mkdir()
    (source / "tracked.txt").write_text("tracked", encoding="utf-8")
    assets = source / "results" / "oss_validation"
    assets.mkdir(parents=True)
    (assets / "firmware.bin").write_bytes(b"firmware")
    for generated in (
        source / ".venv",
        source / ".pytest_cache",
        source / "logs",
        source / "results" / "audit_runs",
        source / "third_party",
    ):
        generated.mkdir(parents=True)
        (generated / "generated.txt").write_text("generated", encoding="utf-8")

    output = source / "results" / "powerloss_benchmark"
    output.mkdir(parents=True)
    isolated = pb._create_isolated_shard_repo(source, output, 0)

    assert not isolated.resolve().is_relative_to(source.resolve())
    assert (isolated / "tracked.txt").read_text(encoding="utf-8") == "tracked"
    assert (isolated / "results" / "oss_validation" / "firmware.bin").read_bytes() == b"firmware"
    assert not (isolated / ".venv").exists()
    assert not (isolated / ".pytest_cache").exists()
    assert not (isolated / "logs").exists()
    assert not (isolated / "results" / "audit_runs").exists()
    assert not (isolated / "third_party").exists()


def test_sharded_state_search_runs_every_shard_and_merges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import merge_state_search

    calls = []
    audit_roots = []
    audit_calibration_caches = []
    calibration_cache_seen = []
    executor_workers = []
    real_executor = pb.concurrent.futures.ThreadPoolExecutor

    def recording_executor(*args, **kwargs):
        executor_workers.append(kwargs.get("max_workers", args[0] if args else None))
        return real_executor(*args, **kwargs)

    def fake_audit(
        profile_rel,
        output_path,
        *,
        repo_root,
        renode_test,
        workers,
        timeout_s,
        cal_cache_path=None,
    ):
        audit_roots.append(repo_root)
        audit_calibration_caches.append(cal_cache_path)
        overlay = yaml.safe_load(Path(profile_rel).read_text(encoding="utf-8"))
        base = (Path(profile_rel).parent / overlay["base_profile"]).resolve()
        search = overlay["fault_sweep"]["phase2_fault"]["state_search"]
        calibration_cache_seen.append(
            (search["shard_index"], cal_cache_path.is_file())
        )
        if search["shard_index"] == 0:
            cal_cache_path.write_text("{}", encoding="utf-8")
        calls.append((base, search["shard_count"], search["shard_index"], output_path.name))
        performed = search["shard_index"] == 0
        report = {
            "shard": search["shard_index"],
            "calibration": {"performed": performed},
        }
        output_path.write_text(json.dumps(report), encoding="utf-8")
        return report, 10.0 + search["shard_index"]

    merged_inputs = []
    isolated_roots = []

    def fake_isolation(repo_root, output_dir, shard_index):
        root = output_dir / f"isolation-{shard_index}" / "repo"
        root.mkdir(parents=True)
        isolated_roots.append(root)
        return root

    def fake_merge(paths, output):
        merged_inputs.extend(paths)
        output.write_text(
            json.dumps({"verdict": "PASS", "runtime_sweep_results": [{"is_control": True}]}),
            encoding="utf-8",
        )

    monkeypatch.setattr(pb, "run_single_audit", fake_audit)
    monkeypatch.setattr(pb, "_create_isolated_shard_repo", fake_isolation)
    monkeypatch.setattr(pb.concurrent.futures, "ThreadPoolExecutor", recording_executor)
    monkeypatch.setattr(merge_state_search, "merge_files", fake_merge)

    profile_rel = "benchmark/mcuboot-pr3011-move/best_first_broken.yaml"
    out = tmp_path / "r" / "mcuboot-pr3011-move" / "best_first_broken.json"
    payload, wall = pb.run_sharded_state_search(
        profile_rel,
        out,
        repo_root=ROOT,
        renode_test="renode-test",
        workers=1,
        timeout_s=10,
    )
    assert sorted(calls) == [
        ((ROOT / profile_rel).resolve(), 4, index, f"best_first_broken.shard-{index}.json")
        for index in range(4)
    ]
    assert [p.name for p in merged_inputs] == [
        f"best_first_broken.shard-{index}.json" for index in range(4)
    ]
    assert payload["benchmark_execution"]["shard_count"] == 4
    assert payload["benchmark_execution"]["shard_wall_times_s"] == [10.0, 11.0, 12.0, 13.0]
    assert payload["benchmark_execution"]["calibration_runs"] == 1
    assert payload["benchmark_execution"]["calibration_producer_shard"] == 0
    assert payload["benchmark_execution"]["shared_calibration_cache"] is True
    assert len({str(path) for path in audit_calibration_caches}) == 1
    assert all(path is not None for path in audit_calibration_caches)
    assert sorted(calibration_cache_seen) == [
        (0, False),
        (1, True),
        (2, True),
        (3, True),
    ]
    assert executor_workers == [4]
    assert payload["benchmark_execution"]["wall_time_s"] == wall
    assert json.loads(out.read_text(encoding="utf-8")) == payload
    assert not list(out.parent.glob("*.yaml"))
    assert len(set(isolated_roots)) == 4
    assert set(audit_roots) == set(isolated_roots)
    assert all(root != ROOT for root in isolated_roots)
    assert all(not root.exists() for root in isolated_roots)

    # A failed shard refuses the build instead of merging a partial search.
    def failing_audit(profile_rel, output_path, **kwargs):
        raise pb.BenchmarkError("audit_bootloader.py did not produce a report")

    monkeypatch.setattr(pb, "run_single_audit", failing_audit)
    with pytest.raises(pb.BenchmarkError, match="sharded state search .* failed: shard 0"):
        pb.run_sharded_state_search(
            profile_rel, out, repo_root=ROOT, renode_test="renode-test", workers=1, timeout_s=10
        )


def test_sharded_state_search_falls_back_when_calibration_cannot_be_cached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    import merge_state_search

    attempts = []

    def fake_audit(
        profile_rel,
        output_path,
        *,
        repo_root,
        renode_test,
        workers,
        timeout_s,
        cal_cache_path=None,
    ):
        overlay = yaml.safe_load(Path(profile_rel).read_text(encoding="utf-8"))
        index = overlay["fault_sweep"]["phase2_fault"]["state_search"][
            "shard_index"
        ]
        attempts.append((index, cal_cache_path is not None))
        if index == 0 and cal_cache_path is not None:
            raise pb.BenchmarkError("calibration cache exceeds size limit")
        report = {"shard": index, "calibration": {"performed": True}}
        output_path.write_text(json.dumps(report), encoding="utf-8")
        return report, 10.0 + index

    def fake_isolation(repo_root, output_dir, shard_index):
        root = output_dir / f"isolation-{shard_index}" / "repo"
        root.mkdir(parents=True)
        return root

    def fake_merge(paths, output):
        assert len(paths) == 4
        output.write_text(
            json.dumps({"verdict": "PASS", "runtime_sweep_results": []}),
            encoding="utf-8",
        )

    monkeypatch.setattr(pb, "run_single_audit", fake_audit)
    monkeypatch.setattr(pb, "_create_isolated_shard_repo", fake_isolation)
    monkeypatch.setattr(merge_state_search, "merge_files", fake_merge)

    profile_rel = "benchmark/mcuboot-pr3011-move/best_first_broken.yaml"
    out = tmp_path / "results" / "best_first_broken.json"
    payload, _ = pb.run_sharded_state_search(
        profile_rel,
        out,
        repo_root=ROOT,
        renode_test="renode-test",
        workers=1,
        timeout_s=10,
    )

    assert sorted(attempts) == [
        (0, False),
        (0, True),
        (1, False),
        (2, False),
        (3, False),
    ]
    execution = payload["benchmark_execution"]
    assert execution["calibration_runs"] == 4
    assert execution["calibration_producer_shard"] is None
    assert execution["shared_calibration_cache"] is False


def test_resume_reuses_finished_build_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    entry = pb.load_benchmark_entry(
        ROOT / "benchmark" / "mcuboot-pr2199" / "entry.yaml",
        repo_root=ROOT,
        validate_profiles=False,
    )
    results_dir = tmp_path / "r"
    finished = {
        "verdict": "PASS",
        "benchmark_execution": {"wall_time_s": 7.0},
        "runtime_sweep_results": [
            {"is_control": True, "boot_outcome": "success", "fault_class": "recoverable"}
        ],
    }
    broken_path = results_dir / entry.id / "default_broken.json"
    broken_path.parent.mkdir(parents=True)
    broken_path.write_text(json.dumps(finished), encoding="utf-8")
    # A report without benchmark_execution was cut off before the run finished.
    (results_dir / entry.id / "default_fixed.json").write_text(
        json.dumps({"verdict": "PASS", "runtime_sweep_results": []}), encoding="utf-8"
    )
    ran = []

    def fake_audit(profile_rel, output_path, **kwargs):
        ran.append(output_path.name)
        return dict(finished), 9.0

    monkeypatch.setattr(pb, "run_single_audit", fake_audit)
    evaluated = pb.evaluate_entry(
        entry, modes=["default"], results_dir=results_dir, repo_root=ROOT, resume=True
    )
    assert ran == ["default_fixed.json"]
    score = evaluated["modes"]["default"]
    assert score["broken_wall_time_s"] == 7.0
    assert score["fixed_wall_time_s"] == 9.0

#!/usr/bin/env python3
"""Tests for deterministic CI pytest sharding and parallel workflow coverage."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest
import yaml


ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import pytest_shards  # noqa: E402


def test_discover_test_files_finds_nested_modules_and_ignores_excluded_dirs(
    tmp_path: Path,
) -> None:
    tests_dir = tmp_path / "tests"
    (tests_dir / "nested").mkdir(parents=True)
    (tests_dir / "results").mkdir(parents=True)
    (tests_dir / "third_party").mkdir(parents=True)
    (tests_dir / "__pycache__").mkdir(parents=True)
    (tests_dir / ".hidden").mkdir(parents=True)

    (tests_dir / "test_alpha.py").write_text("", encoding="utf-8")
    (tests_dir / "helper.py").write_text("", encoding="utf-8")
    (tests_dir / "nested" / "test_beta.py").write_text("", encoding="utf-8")
    (tests_dir / "results" / "test_ignored.py").write_text("", encoding="utf-8")
    (tests_dir / "third_party" / "test_ignored.py").write_text("", encoding="utf-8")
    (tests_dir / "__pycache__" / "test_ignored.py").write_text("", encoding="utf-8")
    (tests_dir / ".hidden" / "test_ignored.py").write_text("", encoding="utf-8")

    assert pytest_shards.discover_test_files(tmp_path) == [
        "tests/nested/test_beta.py",
        "tests/test_alpha.py",
    ]


def test_parse_shard_spec_validates_bounds_and_format() -> None:
    assert pytest_shards.parse_shard_spec("1/4") == (1, 4)
    assert pytest_shards.parse_shard_spec(" 4 / 4 ") == (4, 4)

    for bad in ("0/4", "5/4", "1/0", "-1/4", "1", "1/2/3", "a/4", ""):
        with pytest.raises(ValueError):
            pytest_shards.parse_shard_spec(bad)


def test_load_runtime_manifest_rejects_malformed_inputs(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        pytest_shards.load_runtime_manifest(tmp_path, "missing.json")

    bad_payloads = [
        [],
        {"default_cost_s": 0, "files": {}},
        {"default_cost_s": True, "files": {}},
        {"default_cost_s": 1.0, "files": []},
        {"default_cost_s": 1.0, "files": {"": 1.0}},
        {"default_cost_s": 1.0, "files": {"tests/test_a.py": 0}},
        {"default_cost_s": 1.0, "files": {"tests/test_a.py": False}},
        {"default_cost_s": 1.0, "files": {"tests/test_a.py": "1.0"}},
    ]
    for index, payload in enumerate(bad_payloads):
        manifest = tmp_path / f"bad_{index}.json"
        manifest.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ValueError):
            pytest_shards.load_runtime_manifest(tmp_path, str(manifest))


def test_partition_test_files_balances_costs_and_includes_unlisted_files() -> None:
    files = [
        "tests/test_a.py",
        "tests/test_b.py",
        "tests/test_c.py",
        "tests/test_d.py",
        "tests/test_e.py",
        "tests/test_new_unlisted.py",
    ]
    costs = {
        "tests/test_a.py": 20.0,
        "tests/test_b.py": 18.0,
        "tests/test_c.py": 10.0,
        "tests/test_d.py": 8.0,
        "tests/test_e.py": 4.0,
    }
    shards = pytest_shards.partition_test_files(
        files, 2, file_costs=costs, default_cost_s=1.0
    )
    flattened = [path for shard in shards for path in shard]
    assert sorted(flattened) == sorted(files)
    assert len(flattened) == len(files)
    assert "tests/test_new_unlisted.py" in flattened
    totals = pytest_shards.shard_costs_s(shards, file_costs=costs, default_cost_s=1.0)
    assert totals == [32.0, 29.0]
    # Deterministic on repeated calls.
    assert shards == pytest_shards.partition_test_files(
        list(reversed(files)), 2, file_costs=costs, default_cost_s=1.0
    )


def test_checked_in_pytest_manifest_covers_repository_and_balances_four_shards() -> None:
    discovered = pytest_shards.discover_test_files(ROOT)
    default_cost_s, file_costs = pytest_shards.load_runtime_manifest(ROOT)

    assert discovered
    stale = sorted(set(file_costs) - set(discovered))
    assert not stale, f"stale entries in pytest_runtime_manifest.json: {stale}"

    shards = pytest_shards.partition_test_files(
        discovered, 4, file_costs=file_costs, default_cost_s=default_cost_s
    )
    assert all(shards)
    flattened = [path for shard in shards for path in shard]
    assert len(flattened) == len(discovered)
    assert set(flattened) == set(discovered)

    totals = pytest_shards.shard_costs_s(
        shards, file_costs=file_costs, default_cost_s=default_cost_s
    )
    assert max(totals) > 0
    # Heaviest single file plus small rounding slack bounds the shard spread.
    heaviest_file = max(file_costs.get(path, default_cost_s) for path in discovered)
    assert (max(totals) - min(totals)) <= max(heaviest_file, max(totals) * 0.15)


def test_cli_list_covers_every_discovered_test_file_once(capsys) -> None:
    discovered = pytest_shards.discover_test_files(ROOT)
    listed: list[str] = []
    for shard_index in range(1, 5):
        assert pytest_shards.main(["--shard", f"{shard_index}/4", "--list"]) == 0
        out = capsys.readouterr().out
        listed.extend(line.strip() for line in out.splitlines() if line.strip())

    assert len(listed) == len(discovered)
    assert sorted(listed) == sorted(discovered)


def test_ci_workflow_sharded_jobs_cover_all_suites_with_unique_artifacts() -> None:
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    )
    jobs = workflow["jobs"]

    pytest_job = jobs["pytest"]
    pytest_shards_matrix = pytest_job["strategy"]["matrix"]["shard"]
    assert pytest_shards_matrix == [1, 2, 3, 4]
    pytest_runs = "\n".join(
        step.get("run", "") for step in pytest_job["steps"] if isinstance(step, dict)
    )
    assert "scripts/pytest_shards.py" in pytest_runs
    assert "${{ matrix.shard }}/4" in pytest_runs

    renode_job = jobs["renode-tests"]
    renode_entries = renode_job["strategy"]["matrix"]["include"]
    renode_shard_names = [entry["shard"] for entry in renode_entries]
    assert len(renode_shard_names) == len(set(renode_shard_names)) >= 2
    configured_suites = [
        suite for entry in renode_entries for suite in entry["suites"].split()
    ]
    expected_suites = [
        "tests/nvm_peripheral.robot",
        "tests/generic_nvm_controller.robot",
        "tests/flash_timing.robot",
        "tests/cmsdk_apb_watchdog.robot",
        "tests/write_trace_widths.robot",
        "tests/stm32f1_l4_flash.robot",
        "tests/external_nvm_peripherals.robot",
        "tests/export_repro_bundle.robot",
    ]
    assert sorted(configured_suites) == sorted(expected_suites)
    assert len(configured_suites) == len(expected_suites)
    renode_artifact_steps = [
        step
        for step in renode_job["steps"]
        if isinstance(step, dict)
        and str(step.get("uses", "")).startswith("actions/upload-artifact")
    ]
    assert renode_artifact_steps
    for step in renode_artifact_steps:
        assert "${{ matrix.shard }}" in step["with"]["name"]

    e2e_job = jobs["runtime-self-update-e2e"]
    e2e_entries = e2e_job["strategy"]["matrix"]["include"]
    e2e_shard_names = [entry["shard"] for entry in e2e_entries]
    assert len(e2e_shard_names) == len(set(e2e_shard_names)) >= 2
    e2e_text = "\n".join(
        step.get("run", "") for step in e2e_job["steps"] if isinstance(step, dict)
    )
    for required in (
        "tests/stm32h7_platforms.robot",
        "examples/runtime_self_update/profile.yaml",
        "tests/run_mram_tracker_plain_name.py",
        "tests/run_debug_reset_entry.py",
    ):
        assert required in e2e_text
    e2e_artifact_steps = [
        step
        for step in e2e_job["steps"]
        if isinstance(step, dict)
        and str(step.get("uses", "")).startswith("actions/upload-artifact")
    ]
    assert e2e_artifact_steps
    for step in e2e_artifact_steps:
        assert "${{ matrix.shard }}" in step["with"]["name"]

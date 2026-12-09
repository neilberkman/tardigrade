# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for CI shard balancing, Examples sharding, and deduplication."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import check_ci_shard_balance  # noqa: E402
import check_examples_to_study  # noqa: E402
import pytest_shards  # noqa: E402


EXPECTED_TOOLCHAIN_MODULES = {
    "tests/test_allowed_images_and_calibration_stop.py",
    "tests/test_bootstrap_mcuboot_matrix_assets.py",
    "tests/test_deliberate_fault_after_success.py",
    "tests/test_erase_fault_points.py",
    "tests/test_post_reset_success_window.py",
    "tests/test_recovery_coverage.py",
    "tests/test_runtime_self_update_example.py",
    "tests/test_terminal_error_escape.py",
    "tests/test_two_cycle_recovery_reporting.py",
    "tests/test_vulnerable_ota_build.py",
}


def test_examples_select_shard_partitions_non_skipped_entries_and_honors_ci_skip() -> None:
    """Items 390 & 395: Examples sharding skips ci_skip_examples and covers all others once."""
    entries = check_examples_to_study.parse_examples_to_study()
    skipped = set(check_examples_to_study.load_ci_skip_examples())
    assert "profiles/mcuboot_pr2100_broken_discovery.yaml" in skipped

    seen: list[str] = []
    for shard_idx in range(1, 6):
        selected = check_examples_to_study.select_shard(entries, f"{shard_idx}/5")
        names = [name for name, _ in selected]
        assert not (set(names) & skipped)
        seen.extend(names)

    expected = [name for name, _ in entries if name not in skipped]
    assert sorted(seen) == sorted(expected)


def test_examples_select_shard_fallback_lpt_when_no_explicit_partition(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "example_costs_s": {"a.yaml": 50.0, "b.yaml": 40.0, "c.yaml": 30.0},
                "ci_skip_examples": ["skip.yaml"],
            }
        ),
        encoding="utf-8",
    )
    entries = [
        ("a.yaml", ["--quick"]),
        ("b.yaml", ["--quick"]),
        ("c.yaml", ["--quick"]),
        ("skip.yaml", ["--quick"]),
    ]
    s1 = [n for n, _ in check_examples_to_study.select_shard(entries, "1/2", manifest_path=manifest)]
    s2 = [n for n, _ in check_examples_to_study.select_shard(entries, "2/2", manifest_path=manifest)]
    assert "skip.yaml" not in s1 + s2
    assert sorted(s1 + s2) == ["a.yaml", "b.yaml", "c.yaml"]
    assert s1 == ["a.yaml"]
    assert sorted(s2) == ["b.yaml", "c.yaml"]


def test_requires_toolchain_modules_are_pinned_to_pytest_shard_1() -> None:
    """Item 395: every requires_toolchain test module lands in shard 1."""
    discovered = pytest_shards.discover_test_files(ROOT)
    pinned = pytest_shards.discover_pinned_shard_files(discovered, ROOT)
    assert EXPECTED_TOOLCHAIN_MODULES.issubset(set(pinned.keys()))
    assert all(shard_idx == 0 for shard_idx in pinned.values())

    default_cost, costs = pytest_shards.load_runtime_manifest(ROOT)
    shards = pytest_shards.partition_test_files(
        discovered, 4, file_costs=costs, default_cost_s=default_cost, pinned_files=pinned
    )
    shard1 = set(shards[0])
    for mod in EXPECTED_TOOLCHAIN_MODULES:
        assert mod in shard1
    for other_shard in shards[1:]:
        assert not (set(other_shard) & EXPECTED_TOOLCHAIN_MODULES)


def test_terminal_error_escape_skips_cleanly_without_cross_toolchain() -> None:
    """Item 395: terminal-error escape tests skip instead of raising FileNotFoundError without arm-none-eabi-*."""
    env = dict(os.environ)
    env["PATH"] = "/usr/bin:/bin"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "tests/test_terminal_error_escape.py"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "skipped" in proc.stdout


def test_check_ci_shard_balance_passes_on_repository_tree() -> None:
    """Item 392: both pytest and self-test runtime manifests are complete and balanced."""
    assert check_ci_shard_balance.check_pytest(4, 1.15) == []
    assert check_ci_shard_balance.check_self_test(5, 2, 1.15) == []


def test_check_ci_shard_balance_fails_on_uncosted_module_and_refresh_updates_manifest(
    tmp_path: Path,
) -> None:
    """Item 392: check flags uncosted modules by name and refresh-pytest imports JUnit XML times."""
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_alpha.py").write_text("def test_a(): pass\n", encoding="utf-8")
    (tests_dir / "test_beta.py").write_text("def test_b(): pass\n", encoding="utf-8")
    scripts_dir = tmp_path / "scripts"
    scripts_dir.mkdir()
    manifest = scripts_dir / "pytest_runtime_manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "version": 1,
                "default_cost_s": 0.1,
                "files": {"tests/test_alpha.py": 1.0},
            }
        ),
        encoding="utf-8",
    )

    errors = check_ci_shard_balance.check_pytest(
        2, 1.15, repo_root=tmp_path, manifest_path=str(manifest)
    )
    assert any("tests/test_beta.py" in err for err in errors)

    junit = tmp_path / "junit.xml"
    junit.write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        "<testsuite>"
        '<testcase classname="tests.test_alpha" name="test_a" time="2.0" />'
        '<testcase classname="tests.test_beta" name="test_b" time="2.0" />'
        "</testsuite>\n",
        encoding="utf-8",
    )
    assert check_ci_shard_balance.refresh_pytest([junit], manifest, repo_root=tmp_path) == 0
    errors_after = check_ci_shard_balance.check_pytest(
        2, 1.15, repo_root=tmp_path, manifest_path=str(manifest)
    )
    assert errors_after == []
    written = json.loads(manifest.read_text(encoding="utf-8"))
    assert written["files"]["tests/test_alpha.py"] == 2.0
    assert written["files"]["tests/test_beta.py"] == 2.0

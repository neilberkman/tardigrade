# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Exercise the legacy MRAM backend through the real audit entry point."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "legacy_mram_deferred"


def test_live_sweep_calibrates_and_dispatches_on_legacy_mram(tmp_path):
    renode_test = os.environ.get("RENODE_TEST")
    if not renode_test:
        pytest.skip("set RENODE_TEST to run the legacy MRAM integration test")
    fixture = tmp_path / "fixture"
    prepared = os.environ.get("TARDIGRADE_LEGACY_MRAM_FIXTURE")
    if prepared:
        fixture = Path(prepared).resolve()
    else:
        subprocess.run(
            [sys.executable, str(FIXTURE / "prepare.py"), str(fixture)],
            check=True, timeout=20,
        )
    report = tmp_path / "report.json"
    # The fixture's synthetic handoff hard-faults in the clean control.
    # Omit the control so this test can verify live dispatch after calibration.
    run = subprocess.run(
        [
            sys.executable, str(ROOT / "scripts" / "audit_bootloader.py"),
            "--profile", str(fixture / "profile.yaml"),
            "--repo-root", str(fixture),
            "--robot-suite", str(ROOT / "tests" / "ota_fault_point.robot"),
            "--renode-test", renode_test,
            "--evaluation-mode", "execute", "--quick", "--workers", "1",
            "--strict-profile", "--no-trace-replay", "--no-hash-bypass",
            "--no-control", "--no-assert-verdict", "--output", str(report),
        ],
        capture_output=True, text=True, timeout=180,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert payload["calibrated_writes"] == 64
    rows = payload["runtime_sweep_results"]
    assert len(rows) == payload["fault_points_tested"] > 0
    assert all(row["fault_injected"] for row in rows)
    assert all(row["signals"]["trace_replay_mode"] == "execute" for row in rows)

# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Tests for Item 170 Part 2: memory-aware workers: auto and explicit-count overrun warnings."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest import mock

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_bootloader  # noqa: E402
import memory_telemetry  # noqa: E402
from profile_loader import (  # noqa: E402
    FaultSweepConfig,
    ProfileError,
    RecoveryStateSearchConfig,
    _parse_recovery_state_search,
    load_profile,
)
from renode_runner import CalibrationResult  # noqa: E402

GIB = 1024 ** 3


def _write_profile(tmp_path: Path, *, ss_workers="auto", fs_workers=None) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    base = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    raw = yaml.safe_load(base.read_text(encoding="utf-8"))
    raw["name"] = "mem_aware_workers_fixture"
    # Resolve relative asset paths so the temp YAML loads cleanly from tmp_path.
    raw["platform"] = str(ROOT / raw["platform"])
    raw["bootloader"]["elf"] = str(ROOT / raw["bootloader"]["elf"])
    raw["images"]["exec"] = str(ROOT / raw["images"]["exec"])
    if ss_workers is not None:
        raw["fault_sweep"]["phase2_fault"]["state_search"]["workers"] = ss_workers
    else:
        raw["fault_sweep"]["phase2_fault"]["state_search"].pop("workers", None)
    if fs_workers is not None:
        raw["fault_sweep"]["workers"] = fs_workers
    prof_path = tmp_path / "profile.yaml"
    prof_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    return prof_path


def test_profile_loader_accepts_workers_auto_and_rejects_invalid() -> None:
    cfg = _parse_recovery_state_search({"enabled": True, "workers": "auto"})
    assert cfg.workers == "auto"
    assert cfg.to_runtime_dict()["workers"] == "auto"

    cfg_upper = _parse_recovery_state_search({"enabled": True, "workers": "AUTO"})
    assert cfg_upper.workers == "auto"

    with pytest.raises(ProfileError, match="requires state_search.enabled"):
        RecoveryStateSearchConfig(enabled=False, workers="auto")
    with pytest.raises(ProfileError, match="auto"):
        _parse_recovery_state_search({"enabled": True, "workers": "fast"})

    fs_auto = FaultSweepConfig(workers="auto")
    assert fs_auto.workers == "auto"
    with pytest.raises(ProfileError, match="auto"):
        FaultSweepConfig(workers="many")


def test_auto_cap_from_cgroup_memory_max_and_unbounded_host_fallback(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Acceptance Test 1 (unit): 4 GiB cgroup limit + 1.9 GiB peak -> 1 worker; memory.max=max + 16 GiB -> CPU count."""
    fake_cg = tmp_path / "cgroup"
    fake_cg.mkdir()
    (fake_cg / "memory.max").write_text(f"{4 * GIB}\n", encoding="utf-8")
    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(fake_cg))

    per_worker_peak = int(1.9 * GIB)
    prof = load_profile(_write_profile(tmp_path, ss_workers="auto"))
    args = audit_bootloader.parse_args(
        ["--profile", str(prof.profile_path), "--output", str(tmp_path / "out.json")]
    )

    decision_capped = audit_bootloader._resolve_effective_workers_decision(
        args,
        prof,
        per_worker_peak_bytes=per_worker_peak,
        cpu_count=4,
    )
    assert decision_capped.mode == "auto"
    assert decision_capped.base_workers == 4
    assert decision_capped.effective_workers == 1
    assert decision_capped.memory_cap_workers == 1
    assert decision_capped.capped_by_memory is True
    assert decision_capped.memory_limit_bytes == 4 * GIB
    assert decision_capped.memory_limit_source == "cgroup_memory_max"
    assert decision_capped.warning is not None
    assert "from 4 to 1" in decision_capped.warning
    assert "4.00 GiB" in decision_capped.warning
    assert "1.90 GiB" in decision_capped.warning

    # Never fewer than 1 even when memory.max is smaller than one worker.
    (fake_cg / "memory.max").write_text(f"{1 * GIB}\n", encoding="utf-8")
    decision_floor = audit_bootloader._resolve_effective_workers_decision(
        args,
        prof,
        per_worker_peak_bytes=per_worker_peak,
        cpu_count=4,
    )
    assert decision_floor.effective_workers == 1
    assert decision_floor.capped_by_memory is True

    # With memory.max set to 'max' and 16 GiB available, resolves to CPU-based count.
    (fake_cg / "memory.max").write_text("max\n", encoding="utf-8")
    decision_unbounded = audit_bootloader._resolve_effective_workers_decision(
        args,
        prof,
        per_worker_peak_bytes=per_worker_peak,
        cpu_count=4,
        available_memory_bytes=16 * GIB,
    )
    assert decision_unbounded.memory_limit_source == "host_available"
    assert decision_unbounded.memory_limit_bytes == 16 * GIB
    assert decision_unbounded.memory_cap_workers == 7  # floor(16 * 0.85 / 1.9) == 7
    assert decision_unbounded.effective_workers == 4
    assert decision_unbounded.capped_by_memory is False
    assert decision_unbounded.warning is None

    # When host CPU count exceeds memory cap even on 16 GiB, still caps safely.
    decision_many_cpus = audit_bootloader._resolve_effective_workers_decision(
        args,
        prof,
        per_worker_peak_bytes=per_worker_peak,
        cpu_count=12,
        available_memory_bytes=16 * GIB,
    )
    assert decision_many_cpus.effective_workers == 7
    assert decision_many_cpus.capped_by_memory is True
    assert decision_many_cpus.warning is not None
    assert "from 12 to 7" in decision_many_cpus.warning


def test_explicit_worker_count_is_kept_and_warns_on_projected_overrun(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Acceptance Test 2 (unit): explicit workers=3 under 4 GiB limit stays 3 and warns with projection."""
    fake_cg = tmp_path / "cgroup"
    fake_cg.mkdir()
    (fake_cg / "memory.max").write_text(f"{4 * GIB}\n", encoding="utf-8")
    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(fake_cg))

    per_worker_peak = int(1.9 * GIB)
    prof = load_profile(_write_profile(tmp_path, ss_workers=3))
    args = audit_bootloader.parse_args(
        ["--profile", str(prof.profile_path), "--output", str(tmp_path / "out.json")]
    )

    decision = audit_bootloader._resolve_effective_workers_decision(
        args,
        prof,
        per_worker_peak_bytes=per_worker_peak,
        cpu_count=4,
    )
    assert decision.mode == "explicit"
    assert decision.effective_workers == 3
    assert decision.capped_by_memory is False
    assert decision.projected_overrun is True
    assert decision.projected_peak_bytes == 3 * per_worker_peak
    assert decision.warning is not None
    assert "workers=3" in decision.warning
    assert "5.70 GiB" in decision.warning
    assert "4.00 GiB" in decision.warning

    # Explicit workers=1 fits well under 4 GiB -> no warning.
    args_one = audit_bootloader.parse_args([
        "--profile", str(prof.profile_path),
        "--output", str(tmp_path / "out.json"),
        "--workers", "1",
    ])
    decision_one = audit_bootloader._resolve_effective_workers_decision(
        args_one,
        prof,
        per_worker_peak_bytes=per_worker_peak,
        cpu_count=4,
    )
    assert decision_one.effective_workers == 1
    assert decision_one.projected_overrun is False
    assert decision_one.warning is None


def test_cli_workers_auto_caps_profile_count_under_memory_limit(
    tmp_path: Path,
    monkeypatch,
) -> None:
    fake_cg = tmp_path / "cgroup"
    fake_cg.mkdir()
    (fake_cg / "memory.max").write_text(f"{4 * GIB}\n", encoding="utf-8")
    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(fake_cg))

    prof = load_profile(_write_profile(tmp_path, ss_workers=2))
    args_auto = audit_bootloader.parse_args([
        "--profile", str(prof.profile_path),
        "--output", str(tmp_path / "out.json"),
        "--workers=auto",
    ])
    # Without a calibration peak yet, preserves profile requested count (2).
    assert audit_bootloader._resolve_effective_workers(args_auto, prof, cpu_count=4) == 2

    # With calibration peak 1.9 GiB under 4 GiB limit, --workers=auto caps 2 -> 1.
    decision = audit_bootloader._resolve_effective_workers_decision(
        args_auto,
        prof,
        per_worker_peak_bytes=int(1.9 * GIB),
        cpu_count=4,
    )
    assert decision.mode == "auto"
    assert decision.base_workers == 2
    assert decision.effective_workers == 1
    assert decision.capped_by_memory is True
    assert decision.warning is not None
    assert "from 2 to 1" in decision.warning


def test_effective_cpu_count_respects_cgroup_cpu_max(tmp_path: Path) -> None:
    fake_cg = tmp_path / "cgroup"
    fake_cg.mkdir()
    (fake_cg / "cpu.max").write_text("200000 100000\n", encoding="utf-8")
    assert memory_telemetry.effective_cpu_count(cgroup_dir=fake_cg) <= 2

    (fake_cg / "cpu.max").write_text("50000 100000\n", encoding="utf-8")
    assert memory_telemetry.effective_cpu_count(cgroup_dir=fake_cg) == 1


def _run_end_to_end_audit(
    tmp_path: Path,
    monkeypatch,
    *,
    profile_path: Path,
    cli_extra: list[str],
    cal_peak_bytes: int,
    cgroup_memory_max: str,
    host_avail_bytes: int,
    fake_cpu_count: int,
    capsys,
):
    fake_cg = tmp_path / "cgroup"
    fake_cg.mkdir(parents=True, exist_ok=True)
    (fake_cg / "memory.max").write_text(f"{cgroup_memory_max}\n", encoding="utf-8")
    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(fake_cg))
    monkeypatch.setattr(
        memory_telemetry,
        "read_host_available_memory_bytes",
        lambda: host_avail_bytes,
    )
    monkeypatch.setattr(
        memory_telemetry,
        "effective_cpu_count",
        lambda cgroup_dir=None, max_workers=64: fake_cpu_count,
    )

    trace_csv = tmp_path / "write_trace.csv"
    trace_csv.write_text(
        "write_index,flash_offset,value,width,pc\n"
        "0,0x00000100,0x11223344,4,0x10000100\n"
        "1,0x00000108,0x55667788,4,0x10000108\n"
        "2,0x00000110,0x99AABBCC,4,0x10000110\n",
        encoding="utf-8",
    )
    seen_num_workers: list[int] = []

    def fake_run_calibration(**kwargs):
        return CalibrationResult(
            total_writes=3,
            total_erases=0,
            trace_file=str(trace_csv),
            erase_trace_file=None,
            trace_file_bin=None,
            erase_trace_file_bin=None,
            stop_reason="vtor_captured",
            elapsed_s=0.1,
            emulated_s=0.05,
            peak_rss_bytes=cal_peak_bytes,
        )

    def fake_run_runtime_sweep(**kwargs):
        seen_num_workers.append(int(kwargs["num_workers"]))
        return [
            {
                "fault_at": 0,
                "fault_requested": 0,
                "fault_type": "rs",
                "fault_injected": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "vtor": "0x10100000",
                "is_control": False,
                "signals": {"marker_ok": True, "marker_actual": "0x50325041"},
                "recovery_state_search_summary": {
                    "complete": True,
                    "workers": int(kwargs["num_workers"]),
                    "states_booted": 1,
                },
            },
            {
                "fault_at": 1000000,
                "fault_requested": 1000000,
                "fault_type": "control",
                "fault_injected": False,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "vtor": "0x10100000",
                "is_control": True,
                "signals": {"marker_ok": True, "marker_actual": "0x50325041"},
            },
        ]

    report_path = tmp_path / "report.json"
    with (
        mock.patch.object(audit_bootloader, "ensure_tool", return_value="fake-renode-test"),
        mock.patch.object(audit_bootloader, "run_calibration", side_effect=fake_run_calibration),
        mock.patch.object(audit_bootloader, "run_runtime_sweep", side_effect=fake_run_runtime_sweep),
    ):
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "audit_bootloader.py",
                "--profile", str(profile_path),
                "--output", str(report_path),
                "--no-assert-verdict",
                *cli_extra,
            ],
        )
        rc = audit_bootloader.main()

    captured = capsys.readouterr()
    assert rc == 0, captured.err
    report = json.loads(report_path.read_text(encoding="utf-8"))
    return report, seen_num_workers, captured.err


def test_audit_bootloader_end_to_end_auto_cap_and_unbounded_host_fallback(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    """Acceptance Test 1 (end-to-end): audit_bootloader caps workers: auto from cgroup memory.max, or uses CPU count when max."""
    prof_path = _write_profile(tmp_path, ss_workers="auto")
    cal_peak = int(1.9 * GIB)

    # 1) 4 GiB cgroup limit -> caps 4 CPUs down to 1 worker and logs warning.
    report_capped, workers_capped, stderr_capped = _run_end_to_end_audit(
        tmp_path / "run_capped",
        monkeypatch,
        profile_path=prof_path,
        cli_extra=[],
        cal_peak_bytes=cal_peak,
        cgroup_memory_max=str(4 * GIB),
        host_avail_bytes=16 * GIB,
        fake_cpu_count=4,
        capsys=capsys,
    )
    assert workers_capped == [1]
    assert report_capped["execution"]["workers"] == 1
    assert report_capped["execution"]["worker_sizing"]["capped_by_memory"] is True
    assert report_capped["execution"]["worker_sizing"]["memory_limit_bytes"] == 4 * GIB
    assert report_capped["memory"]["memory_limit_bytes"] == 4 * GIB
    assert report_capped["memory"]["memory_limit_source"] == "cgroup_memory_max"
    assert "capping workers from 4 to 1" in stderr_capped
    assert "4.00 GiB" in stderr_capped
    assert "1.90 GiB" in stderr_capped

    # 2) memory.max == "max" and 16 GiB available -> resolves to CPU count (4).
    report_unbounded, workers_unbounded, stderr_unbounded = _run_end_to_end_audit(
        tmp_path / "run_unbounded",
        monkeypatch,
        profile_path=prof_path,
        cli_extra=[],
        cal_peak_bytes=cal_peak,
        cgroup_memory_max="max",
        host_avail_bytes=16 * GIB,
        fake_cpu_count=4,
        capsys=capsys,
    )
    assert workers_unbounded == [4]
    assert report_unbounded["execution"]["workers"] == 4
    assert report_unbounded["execution"]["worker_sizing"]["capped_by_memory"] is False
    assert report_unbounded["execution"]["worker_sizing"]["memory_limit_source"] == "host_available"
    assert "capping workers" not in stderr_unbounded

    # 3) CLI --workers auto on a profile without workers also caps under 4 GiB.
    prof_default = _write_profile(tmp_path / "cli_auto_prof", ss_workers=None)
    report_cli_auto, workers_cli_auto, stderr_cli_auto = _run_end_to_end_audit(
        tmp_path / "run_cli_auto",
        monkeypatch,
        profile_path=prof_default,
        cli_extra=["--workers", "auto"],
        cal_peak_bytes=cal_peak,
        cgroup_memory_max=str(4 * GIB),
        host_avail_bytes=16 * GIB,
        fake_cpu_count=4,
        capsys=capsys,
    )
    assert workers_cli_auto == [1]
    assert report_cli_auto["execution"]["workers"] == 1
    assert report_cli_auto["execution"]["worker_sizing"]["capped_by_memory"] is True
    assert "capping workers from 4 to 1" in stderr_cli_auto


def test_audit_bootloader_end_to_end_explicit_workers_3_kept_with_overrun_warning(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    """Acceptance Test 2 (end-to-end): workers: 3 under 4 GiB runs 3 workers and logs projected overrun."""
    prof_path = _write_profile(tmp_path, ss_workers=3)
    cal_peak = int(1.9 * GIB)

    report, workers_used, stderr_text = _run_end_to_end_audit(
        tmp_path / "run_explicit_3",
        monkeypatch,
        profile_path=prof_path,
        cli_extra=[],
        cal_peak_bytes=cal_peak,
        cgroup_memory_max=str(4 * GIB),
        host_avail_bytes=16 * GIB,
        fake_cpu_count=4,
        capsys=capsys,
    )
    assert workers_used == [3]
    assert report["execution"]["workers"] == 3
    sizing = report["execution"]["worker_sizing"]
    assert sizing["mode"] == "explicit"
    assert sizing["effective_workers"] == 3
    assert sizing["projected_overrun"] is True
    assert sizing["projected_peak_bytes"] == 3 * cal_peak
    assert "keeping explicit workers=3" in stderr_text
    assert "5.70 GiB" in stderr_text
    assert "4.00 GiB" in stderr_text

    # CLI --workers 3 overrides profile workers: auto, keeps 3, and logs projected overrun.
    prof_auto = _write_profile(tmp_path / "cli_explicit_prof", ss_workers="auto")
    report_cli, workers_cli, stderr_cli = _run_end_to_end_audit(
        tmp_path / "run_cli_explicit_3",
        monkeypatch,
        profile_path=prof_auto,
        cli_extra=["--workers", "3"],
        cal_peak_bytes=cal_peak,
        cgroup_memory_max=str(4 * GIB),
        host_avail_bytes=16 * GIB,
        fake_cpu_count=4,
        capsys=capsys,
    )
    assert workers_cli == [3]
    assert report_cli["execution"]["workers"] == 3
    assert report_cli["execution"]["worker_sizing"]["projected_overrun"] is True
    assert "keeping explicit workers=3" in stderr_cli

# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Item 220: host_available worker sizing with reused worker 0."""

from __future__ import annotations

from fractions import Fraction
import json
from pathlib import Path
import sys
from unittest import mock

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_bootloader  # noqa: E402
import audit_session as audit_session_mod  # noqa: E402
import concurrent_state_search  # noqa: E402
import memory_telemetry  # noqa: E402
from profile_loader import load_profile  # noqa: E402
from renode_runner import CalibrationResult  # noqa: E402


GIB = 1024 * 1024 * 1024
MIB = 1024 * 1024
SAMPLE_PROFILE = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
NON_RS_PROFILE = ROOT / "profiles/mcuboot_stm32f4_upgrade.yaml"


def _write_state_search_profile(
    tmp_path: Path,
    *,
    workers="auto",
    max_workers=4,
    growth_factor=1.5,
    headroom=0.85,
) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    raw = yaml.safe_load(SAMPLE_PROFILE.read_text(encoding="utf-8"))
    raw["name"] = "reused_worker_sizing_fixture"
    raw["platform"] = str(ROOT / raw["platform"])
    raw["bootloader"]["elf"] = str(ROOT / raw["bootloader"]["elf"])
    raw["images"]["exec"] = str(ROOT / raw["images"]["exec"])
    ss = raw["fault_sweep"]["phase2_fault"]["state_search"]
    ss["enabled"] = True
    ss["workers"] = workers
    if max_workers is not None:
        ss["max_workers"] = max_workers
    else:
        ss.pop("max_workers", None)
    ss["worker_memory_growth_factor"] = growth_factor
    ss["worker_memory_headroom"] = headroom
    prof_path = tmp_path / "profile.yaml"
    prof_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    return prof_path


def _exact_worker_threshold(
    *,
    target_workers: int,
    per_worker_peak_bytes: int,
    growth_factor: float,
    headroom: float,
) -> int:
    gf = Fraction(str(float(growth_factor)))
    hf = Fraction(str(float(headroom)))
    adjusted_peak = (
        per_worker_peak_bytes * gf.numerator + gf.denominator - 1
    ) // gf.denominator
    # Smallest integer L such that floor(L * headroom / adjusted_peak) >= target_workers
    return (
        target_workers * adjusted_peak * hf.denominator + hf.numerator - 1
    ) // hf.numerator


def _make_fake_session_class(
    *,
    trace_csv: Path,
    cal_peak_bytes: int,
    resident_bytes: int,
    created_instances: list,
):
    class FakePersistentAuditSession:
        def __init__(self, **kwargs) -> None:
            self.kwargs = kwargs
            self.is_alive = False
            self.closed = False
            self.peak_rss_bytes = cal_peak_bytes
            self.current_rss_calls = 0
            created_instances.append(self)

        def start(self) -> None:
            self.is_alive = True

        def current_rss_bytes(self) -> int:
            self.current_rss_calls += 1
            return resident_bytes if self.is_alive else 0

        def run_calibration(self, **kwargs) -> CalibrationResult:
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

        def run_control(self, **kwargs) -> dict:
            return {
                "fault_at": 1000000,
                "fault_requested": 1000000,
                "fault_type": "control",
                "fault_injected": False,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "vtor": "0x10100000",
                "is_control": True,
                "signals": {"marker_ok": True, "marker_actual": "0x50325041"},
            }

        def enter_rs_worker(self, **kwargs) -> dict:
            return {"ok": True}

        def finish_rs_worker(self) -> None:
            return None

        def run_batch(self, **kwargs) -> list[dict]:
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
                        "workers": 1,
                        "states_booted": 1,
                    },
                }
            ]

        def close(self) -> None:
            self.is_alive = False
            self.closed = True

    return FakePersistentAuditSession


def _run_e2e_state_search_audit(
    tmp_path: Path,
    monkeypatch,
    capsys,
    *,
    profile_path: Path,
    cgroup_memory_max: str,
    host_avail_bytes: int,
    cal_peak_bytes: int,
    session_resident_bytes: int,
    fake_cpu_count: int = 12,
    disable_session_reuse: bool = False,
    cli_extra: list[str] | None = None,
):
    run_dir = tmp_path
    run_dir.mkdir(parents=True, exist_ok=True)
    fake_cg = run_dir / "cgroup"
    fake_cg.mkdir(parents=True, exist_ok=True)
    (fake_cg / "memory.max").write_text(f"{cgroup_memory_max}\n", encoding="utf-8")
    monkeypatch.setenv(memory_telemetry.CGROUP_DIR_ENV, str(fake_cg))
    if disable_session_reuse:
        monkeypatch.setenv("TARDIGRADE_DISABLE_SESSION_REUSE", "1")
    else:
        monkeypatch.delenv("TARDIGRADE_DISABLE_SESSION_REUSE", raising=False)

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

    trace_csv = run_dir / "write_trace.csv"
    trace_csv.write_text(
        "write_index,flash_offset,value,width,pc\n"
        "0,0x00000100,0x11223344,4,0x10000100\n"
        "1,0x00000108,0x55667788,4,0x10000108\n"
        "2,0x00000110,0x99AABBCC,4,0x10000110\n",
        encoding="utf-8",
    )

    created_sessions: list = []
    fake_session_cls = _make_fake_session_class(
        trace_csv=trace_csv,
        cal_peak_bytes=cal_peak_bytes,
        resident_bytes=session_resident_bytes,
        created_instances=created_sessions,
    )
    observed_concurrent_calls: list[dict] = []

    def fake_run_concurrent_state_search(**kwargs):
        observed_concurrent_calls.append(
            {
                "num_workers": int(kwargs["num_workers"]),
                "audit_session": kwargs.get("audit_session"),
            }
        )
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
                    "session_reuse": {
                        "enabled": kwargs.get("audit_session") is not None,
                        "reused_worker_id": (
                            0 if kwargs.get("audit_session") is not None else None
                        ),
                    },
                },
            }
        ]

    def fake_standalone_calibration(**kwargs):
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

    def fake_standalone_control(**kwargs):
        return {
            "fault_at": 1000000,
            "fault_requested": 1000000,
            "fault_type": "control",
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "vtor": "0x10100000",
            "is_control": True,
            "signals": {"marker_ok": True, "marker_actual": "0x50325041"},
        }

    report_path = run_dir / "report.json"
    patches = [
        mock.patch.object(
            audit_bootloader, "ensure_tool", return_value="fake-renode-test"
        ),
        mock.patch.object(
            audit_bootloader, "PersistentAuditSession", fake_session_cls
        ),
        mock.patch.object(
            concurrent_state_search,
            "run_concurrent_state_search",
            side_effect=fake_run_concurrent_state_search,
        ),
    ]
    if disable_session_reuse:
        patches.extend(
            [
                mock.patch.object(
                    audit_bootloader,
                    "run_calibration",
                    side_effect=fake_standalone_calibration,
                ),
                mock.patch.object(
                    audit_bootloader._sweep_mod,
                    "run_single_point",
                    side_effect=fake_standalone_control,
                ),
            ]
        )

    with patches[0], patches[1], patches[2]:
        if disable_session_reuse:
            with patches[3], patches[4]:
                monkeypatch.setattr(
                    sys,
                    "argv",
                    [
                        "audit_bootloader.py",
                        "--profile",
                        str(profile_path),
                        "--output",
                        str(report_path),
                        "--no-assert-verdict",
                        *(cli_extra or []),
                    ],
                )
                rc = audit_bootloader.main()
        else:
            monkeypatch.setattr(
                sys,
                "argv",
                [
                    "audit_bootloader.py",
                    "--profile",
                    str(profile_path),
                    "--output",
                    str(report_path),
                    "--no-assert-verdict",
                    *(cli_extra or []),
                ],
            )
            rc = audit_bootloader.main()

    captured = capsys.readouterr()
    assert rc == 0, captured.err
    report = json.loads(report_path.read_text(encoding="utf-8"))
    return report, observed_concurrent_calls, created_sessions, captured.err


def test_host_fallback_counts_reused_worker_once_and_names_it_in_warning(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    """Item 220 AT1: host_available adds reused worker 0 RSS once, records it, and names it in capping warning."""
    prof_path = _write_state_search_profile(
        tmp_path / "prof",
        workers="auto",
        max_workers=4,
        growth_factor=1.5,
        headroom=0.85,
    )
    avail = int(20.8 * GIB)
    resident = int(3.2 * GIB)
    cal_peak = int(3.0 * GIB)

    # Full end-to-end audit_bootloader run with unbounded memory.max and reused calibration session.
    report, concurrent_calls, sessions, stderr = _run_e2e_state_search_audit(
        tmp_path / "at1_fits4",
        monkeypatch,
        capsys,
        profile_path=prof_path,
        cgroup_memory_max="max",
        host_avail_bytes=avail,
        cal_peak_bytes=cal_peak,
        session_resident_bytes=resident,
        fake_cpu_count=12,
    )
    assert len(sessions) == 1
    assert len(concurrent_calls) == 1
    assert concurrent_calls[0]["num_workers"] == 4
    assert concurrent_calls[0]["audit_session"] is sessions[0]
    assert report["execution"]["workers"] == 4
    sizing = report["execution"]["worker_sizing"]
    assert sizing["effective_workers"] == 4
    assert sizing["memory_limit_source"] == "host_available"
    assert sizing["memory_limit_bytes"] == avail + resident
    assert sizing["reused_worker_resident_bytes"] == resident
    assert sizing["capped_by_memory"] is False
    assert sizing["warning"] is None
    assert report["memory"]["memory_limit_bytes"] == avail + resident
    assert report["memory"]["memory_limit_source"] == "host_available"
    assert "capping workers" not in stderr

    # When host_available + reused worker 0 still caps workers (17.0 + 3.2 = 20.2 GiB -> 3 workers),
    # the capping warning explicitly names the added reused worker 0 resident memory.
    avail_capped = int(17.0 * GIB)
    report_cap, calls_cap, _, stderr_cap = _run_e2e_state_search_audit(
        tmp_path / "at1_capped3",
        monkeypatch,
        capsys,
        profile_path=prof_path,
        cgroup_memory_max="max",
        host_avail_bytes=avail_capped,
        cal_peak_bytes=cal_peak,
        session_resident_bytes=resident,
        fake_cpu_count=12,
    )
    assert calls_cap[0]["num_workers"] == 3
    sizing_cap = report_cap["execution"]["worker_sizing"]
    assert sizing_cap["effective_workers"] == 3
    assert sizing_cap["capped_by_memory"] is True
    assert sizing_cap["memory_limit_source"] == "host_available"
    assert sizing_cap["memory_limit_bytes"] == avail_capped + resident
    assert sizing_cap["reused_worker_resident_bytes"] == resident
    assert sizing_cap["warning"] is not None
    assert "host_available" in sizing_cap["warning"]
    assert "3.20 GiB" in sizing_cap["warning"]
    assert "reused worker 0" in sizing_cap["warning"]
    assert "reused worker 0" in stderr_cap


def test_host_fallback_matches_bounded_cgroup_memory_max_across_grid(
    tmp_path: Path,
    monkeypatch,
) -> None:
    """Item 220 AT2: host fallback + reused resident equals bounded memory.max of (available + resident)."""
    cg_unbounded = tmp_path / "cg_unbounded"
    cg_unbounded.mkdir()
    (cg_unbounded / "memory.max").write_text("max\n", encoding="utf-8")

    cg_bounded = tmp_path / "cg_bounded"
    cg_bounded.mkdir()

    cal_peak = int(3.0 * GIB)
    available_grid = [
        int(2.0 * GIB),
        int(5.5 * GIB),
        int(10.0 * GIB),
        int(14.5 * GIB),
        int(18.0 * GIB),
        int(20.8 * GIB),
        int(25.0 * GIB),
        int(19.5 * GIB) + 12345,
    ]
    resident_grid = [
        int(1.0 * GIB),
        int(2.5 * GIB),
        int(3.2 * GIB),
        int(4.0 * GIB),
        int(2.75 * GIB) + 6789,
    ]

    for avail in available_grid:
        for resident in resident_grid:
            total = avail + resident
            (cg_bounded / "memory.max").write_text(f"{total}\n", encoding="utf-8")

            for mode, req, prof_max in (
                ("auto", None, 4),
                ("explicit", 4, None),
            ):
                host_dec = memory_telemetry.resolve_worker_count(
                    mode=mode,
                    requested_workers=req,
                    profile_max_workers=prof_max,
                    per_worker_peak_bytes=cal_peak,
                    headroom=0.85,
                    growth_factor=1.5,
                    cgroup_dir=cg_unbounded,
                    cpu_count=12,
                    available_memory_bytes=avail,
                    reused_worker_resident_bytes=resident,
                )
                cg_dec = memory_telemetry.resolve_worker_count(
                    mode=mode,
                    requested_workers=req,
                    profile_max_workers=prof_max,
                    per_worker_peak_bytes=cal_peak,
                    headroom=0.85,
                    growth_factor=1.5,
                    cgroup_dir=cg_bounded,
                    cpu_count=12,
                    available_memory_bytes=avail,
                    reused_worker_resident_bytes=resident,
                )

                assert host_dec.effective_workers == cg_dec.effective_workers
                assert host_dec.memory_cap_workers == cg_dec.memory_cap_workers
                assert host_dec.capped_by_memory == cg_dec.capped_by_memory
                assert host_dec.memory_limit_bytes == cg_dec.memory_limit_bytes == total
                assert host_dec.projected_peak_bytes == cg_dec.projected_peak_bytes
                assert host_dec.projected_overrun == cg_dec.projected_overrun
                assert host_dec.base_workers == cg_dec.base_workers
                assert (
                    host_dec.adjusted_per_worker_peak_bytes
                    == cg_dec.adjusted_per_worker_peak_bytes
                )
                assert host_dec.memory_limit_source == "host_available"
                assert host_dec.reused_worker_resident_bytes == resident
                assert cg_dec.memory_limit_source == "cgroup_memory_max"
                assert cg_dec.reused_worker_resident_bytes is None


def test_one_byte_threshold_boundary_after_adding_reused_resident(
    tmp_path: Path,
) -> None:
    """Item 220 AT3: 1 byte below the 4-worker threshold gives 3 workers; exactly at it gives 4."""
    cg_unbounded = tmp_path / "cg_edge"
    cg_unbounded.mkdir()
    (cg_unbounded / "memory.max").write_text("max\n", encoding="utf-8")

    cases = [
        (int(3.0 * GIB), 1.5, 0.85, int(3.2 * GIB)),
        (17 * 100 * MIB, 1.5, 0.85, int(2.1 * GIB)),
        (int(3.0 * GIB), 1.5, 0.80, int(3.2 * GIB)),
    ]
    for cal_peak, growth, headroom, resident in cases:
        threshold = _exact_worker_threshold(
            target_workers=4,
            per_worker_peak_bytes=cal_peak,
            growth_factor=growth,
            headroom=headroom,
        )
        avail_under = threshold - resident - 1
        avail_exact = threshold - resident

        dec_under = memory_telemetry.resolve_worker_count(
            mode="auto",
            profile_max_workers=4,
            per_worker_peak_bytes=cal_peak,
            headroom=headroom,
            growth_factor=growth,
            cgroup_dir=cg_unbounded,
            cpu_count=12,
            available_memory_bytes=avail_under,
            reused_worker_resident_bytes=resident,
        )
        assert dec_under.memory_limit_bytes == threshold - 1
        assert dec_under.memory_cap_workers == 3
        assert dec_under.effective_workers == 3
        assert dec_under.capped_by_memory is True
        assert dec_under.reused_worker_resident_bytes == resident
        assert dec_under.warning is not None
        assert "reused worker 0" in dec_under.warning

        dec_exact = memory_telemetry.resolve_worker_count(
            mode="auto",
            profile_max_workers=4,
            per_worker_peak_bytes=cal_peak,
            headroom=headroom,
            growth_factor=growth,
            cgroup_dir=cg_unbounded,
            cpu_count=12,
            available_memory_bytes=avail_exact,
            reused_worker_resident_bytes=resident,
        )
        assert dec_exact.memory_limit_bytes == threshold
        assert dec_exact.memory_cap_workers == 4
        assert dec_exact.effective_workers == 4
        assert dec_exact.capped_by_memory is False
        assert dec_exact.reused_worker_resident_bytes == resident
        assert dec_exact.warning is None


def test_no_reused_session_leaves_decision_and_report_unchanged(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    """Item 220 AT4: when calibration session is not reused, decision and report fields are unchanged."""
    prof_path = _write_state_search_profile(
        tmp_path / "prof",
        workers="auto",
        max_workers=4,
        growth_factor=1.5,
        headroom=0.85,
    )
    avail = int(20.8 * GIB)
    resident = int(3.2 * GIB)
    cal_peak = int(3.0 * GIB)

    # 1) Session reuse explicitly disabled: calibration does not keep a session open.
    report_disabled, calls_disabled, sessions_disabled, stderr_disabled = (
        _run_e2e_state_search_audit(
            tmp_path / "disabled",
            monkeypatch,
            capsys,
            profile_path=prof_path,
            cgroup_memory_max="max",
            host_avail_bytes=avail,
            cal_peak_bytes=cal_peak,
            session_resident_bytes=resident,
            fake_cpu_count=12,
            disable_session_reuse=True,
        )
    )
    assert sessions_disabled == []
    assert calls_disabled[0]["num_workers"] == 3
    assert calls_disabled[0]["audit_session"] is None
    sizing = report_disabled["execution"]["worker_sizing"]
    assert sizing["effective_workers"] == 3
    assert sizing["memory_limit_source"] == "host_available"
    assert sizing["memory_limit_bytes"] == avail
    assert sizing["capped_by_memory"] is True
    assert "reused_worker_resident_bytes" not in sizing
    assert sizing["warning"] is not None
    assert "reused worker 0" not in sizing["warning"]
    assert "reused worker 0" not in stderr_disabled
    assert report_disabled["memory"]["memory_limit_bytes"] == avail

    # 2) Calibration cache hit (--reuse-calibration): no session is open during sizing.
    cache_path = tmp_path / "cal_cache.json"
    cal_cached = CalibrationResult(
        total_writes=3,
        total_erases=0,
        trace_file=str(tmp_path / "disabled" / "write_trace.csv"),
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        stop_reason="vtor_captured",
        elapsed_s=0.1,
        emulated_s=0.05,
        peak_rss_bytes=cal_peak,
    )
    with mock.patch.object(
        audit_bootloader,
        "_load_calibration_cache",
        return_value=("fake-key", cal_cached),
    ):
        report_cached, calls_cached, _, _ = _run_e2e_state_search_audit(
            tmp_path / "cached_cal",
            monkeypatch,
            capsys,
            profile_path=prof_path,
            cgroup_memory_max="max",
            host_avail_bytes=avail,
            cal_peak_bytes=cal_peak,
            session_resident_bytes=resident,
            fake_cpu_count=12,
            disable_session_reuse=False,
            cli_extra=["--reuse-calibration", str(cache_path)],
        )
    assert calls_cached[0]["num_workers"] == 3
    assert report_cached["execution"]["worker_sizing"] == sizing

    # 3) Non-state-search profile, plan_only, replay_only, or dead session do not count as reused worker 0.
    non_rs_prof = load_profile(NON_RS_PROFILE)
    live_stub = mock.Mock()
    live_stub.is_alive = True
    live_stub.current_rss_bytes.return_value = resident
    live_stub.enter_rs_worker = lambda **kw: None
    live_stub.finish_rs_worker = lambda: None

    assert (
        audit_bootloader._reused_worker_session_resident_bytes(
            audit_session=live_stub,
            use_persistent_session=True,
            zero_point_execute_request=False,
            search_config=non_rs_prof.fault_sweep.phase2_fault.state_search,
            fault_types_list=["program"],
        )
        is None
    )
    rs_prof = load_profile(prof_path)
    rs_cfg = rs_prof.fault_sweep.phase2_fault.state_search
    assert (
        audit_bootloader._reused_worker_session_resident_bytes(
            audit_session=live_stub,
            use_persistent_session=True,
            zero_point_execute_request=False,
            search_config=rs_cfg,
            fault_types_list=["rs"],
        )
        == resident
    )
    assert (
        audit_bootloader._reused_worker_session_resident_bytes(
            audit_session=live_stub,
            use_persistent_session=True,
            zero_point_execute_request=False,
            search_config=mock.Mock(enabled=True, plan_only=True, replay_only=False),
            fault_types_list=["rs"],
        )
        is None
    )
    assert (
        audit_bootloader._reused_worker_session_resident_bytes(
            audit_session=live_stub,
            use_persistent_session=True,
            zero_point_execute_request=False,
            search_config=mock.Mock(enabled=True, plan_only=False, replay_only=True),
            fault_types_list=["rs"],
        )
        is None
    )
    live_stub.is_alive = False
    assert (
        audit_bootloader._reused_worker_session_resident_bytes(
            audit_session=live_stub,
            use_persistent_session=True,
            zero_point_execute_request=False,
            search_config=rs_cfg,
            fault_types_list=["rs"],
        )
        is None
    )


def test_bounded_cgroup_path_unchanged_even_with_reused_session(
    tmp_path: Path,
    monkeypatch,
    capsys,
) -> None:
    """Item 220 AT5: bounded memory.max does not add resident memory and keeps decision/report unchanged."""
    prof_path = _write_state_search_profile(
        tmp_path / "prof",
        workers="auto",
        max_workers=4,
        growth_factor=1.5,
        headroom=0.85,
    )
    cg_limit = int(20.8 * GIB)
    resident = int(3.2 * GIB)
    cal_peak = int(3.0 * GIB)

    # With reused session open and memory.max = 20.8 GiB, adding 3.2 GiB would wrongly jump to 4 workers;
    # keeping cgroup path unchanged stays at 3 workers with identical report fields.
    report_reused, calls_reused, sessions_reused, stderr_reused = (
        _run_e2e_state_search_audit(
            tmp_path / "cg_reused",
            monkeypatch,
            capsys,
            profile_path=prof_path,
            cgroup_memory_max=str(cg_limit),
            host_avail_bytes=int(10.0 * GIB),
            cal_peak_bytes=cal_peak,
            session_resident_bytes=resident,
            fake_cpu_count=12,
            disable_session_reuse=False,
        )
    )
    report_no_reuse, calls_no_reuse, sessions_no_reuse, stderr_no_reuse = (
        _run_e2e_state_search_audit(
            tmp_path / "cg_no_reuse",
            monkeypatch,
            capsys,
            profile_path=prof_path,
            cgroup_memory_max=str(cg_limit),
            host_avail_bytes=int(10.0 * GIB),
            cal_peak_bytes=cal_peak,
            session_resident_bytes=resident,
            fake_cpu_count=12,
            disable_session_reuse=True,
        )
    )

    assert len(sessions_reused) == 1
    assert sessions_no_reuse == []
    assert calls_reused[0]["num_workers"] == 3
    assert calls_reused[0]["audit_session"] is sessions_reused[0]
    assert calls_no_reuse[0]["num_workers"] == 3

    sizing_reused = report_reused["execution"]["worker_sizing"]
    sizing_no_reuse = report_no_reuse["execution"]["worker_sizing"]
    assert sizing_reused == sizing_no_reuse
    assert sizing_reused["effective_workers"] == 3
    assert sizing_reused["memory_limit_source"] == "cgroup_memory_max"
    assert sizing_reused["memory_limit_bytes"] == cg_limit
    assert "reused_worker_resident_bytes" not in sizing_reused
    assert sizing_reused["warning"] is not None
    assert "reused worker 0" not in sizing_reused["warning"]
    assert "reused worker 0" not in stderr_reused
    assert report_reused["memory"]["memory_limit_bytes"] == cg_limit
    assert report_reused["memory"]["memory_limit_source"] == "cgroup_memory_max"
    warning_lines_reused = [l for l in stderr_reused.splitlines() if "WARNING:" in l]
    warning_lines_no_reuse = [l for l in stderr_no_reuse.splitlines() if "WARNING:" in l]
    assert warning_lines_reused == warning_lines_no_reuse == [sizing_reused["warning"]]


def test_persistent_audit_session_current_rss_bytes_reads_live_tree(monkeypatch) -> None:
    """PersistentAuditSession.current_rss_bytes() queries tree_rss_bytes for a live process and returns 0 when stopped."""
    sess = object.__new__(audit_session_mod.PersistentAuditSession)
    sess._closed = False
    proc = mock.Mock()
    proc.pid = 42424
    proc.poll.return_value = None
    sess._proc = proc

    seen_pids: list[int] = []
    monkeypatch.setattr(
        audit_session_mod,
        "tree_rss_bytes",
        lambda pid: (seen_pids.append(pid), int(3.2 * GIB))[1],
    )
    assert sess.current_rss_bytes() == int(3.2 * GIB)
    assert seen_pids == [42424]

    proc.poll.return_value = 0
    assert sess.current_rss_bytes() == 0

    proc.poll.return_value = None
    sess._closed = True
    assert sess.current_rss_bytes() == 0

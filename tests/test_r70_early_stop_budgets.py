# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for round 70 items 447, 448, and 449."""

from __future__ import annotations

import ast
import json
import os
import re
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_session  # noqa: E402
import concurrent_state_search  # noqa: E402
import performance_budget  # noqa: E402
import profile_loader  # noqa: E402
import profile_schema  # noqa: E402
import recovery_search  # noqa: E402
import renode_runner  # noqa: E402
from recovery_state import PersistentState  # noqa: E402
from snapshot_boot_start import SnapshotBootManager  # noqa: E402
from tests.test_point_budget_enforcement import _write_minimal_profile  # noqa: E402


def _extract_runtime_funcs(names: set[str], extra_globals: dict | None = None) -> dict:
    runtime_path = SCRIPTS / "run_runtime_fault_sweep.py"
    source = runtime_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(runtime_path))
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in names
    ]
    assert {n.name for n in selected} == names
    ns: dict = {"_time": time}
    if extra_globals:
        ns.update(extra_globals)
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(runtime_path), "exec"), ns, ns)
    return ns


# ---------------------------------------------------------------------------
# Item 447: early-stop docs, schema modes, skip predicate, progress-stall rule
# ---------------------------------------------------------------------------


def test_item_447_fault_handler_early_stop_modes_match_loader_and_docs() -> None:
    accepted = ("off", "self_branch", "any")
    for mode in accepted:
        parsed = profile_loader._parse_fault_handler_early_stop({"mode": mode})
        assert parsed["mode"] == mode
    assert profile_loader._parse_fault_handler_early_stop(True)["mode"] == "self_branch"
    for rejected in ("symbols", "addresses", "bogus"):
        with pytest.raises(profile_loader.ProfileError):
            profile_loader._parse_fault_handler_early_stop({"mode": rejected})

    section = next(
        s for s in profile_schema.PROFILE_SECTIONS if s.section_id == "fault_sweep.fault_handler_early_stop"
    )
    mode_field = next(f for f in section.fields if f.name == "mode")
    for mode in accepted:
        assert f"`{mode}`" in mode_field.description
    assert "`symbols`" not in mode_field.description
    assert "`addresses`" not in mode_field.description

    perf_doc = (ROOT / "docs" / "performance-tuning.md").read_text(encoding="utf-8")
    assert "Exact or self-verified knobs" in perf_doc
    assert "Knobs that trade fidelity or coverage for speed" in perf_doc
    assert "`true`" in perf_doc and "parses to `self_branch`" in perf_doc
    assert "mode: any" in perf_doc or "`mode: any`" in perf_doc

    how_doc = (ROOT / "docs" / "how-it-works.md").read_text(encoding="utf-8")
    assert (
        "Set `progress_stall_timeout_s` above the longest silent computation of a correct recovery, such as image verification."
        in how_doc
    )


def test_item_447_skip_followup_predicate_matches_docs() -> None:
    ns = _extract_runtime_funcs(
        {"_is_unrecoverable_terminal_fault_for_followup_skip"},
        extra_globals={"boot_cycle_hook": "", "boot_cycle_hook_skip_on_terminal_fault": False},
    )
    pred = ns["_is_unrecoverable_terminal_fault_for_followup_skip"]

    # Plain hard_fault, bus_fault, timeout, no_boot do NOT skip follow-ups.
    for outcome in ("hard_fault", "bus_fault", "timeout", "no_boot"):
        assert pred(outcome, outcome, {}, {"reason": "budget", "erases": 0}, 0) is False

    # Any cycle-0 write or erase disables follow-up skipping even on lockup.
    assert pred("lockup", "lockup", {"cpu_lockup": True}, {"reason": "cpu_lockup", "erases": 0}, 1) is False
    assert pred("lockup", "lockup", {"cpu_lockup": True}, {"reason": "cpu_lockup", "erases": 1}, 0) is False

    # Qualifying zero-write, zero-erase terminal conditions DO skip follow-ups.
    assert pred("lockup", "lockup", {}, {"reason": "cpu_lockup", "erases": 0}, 0) is True
    assert pred("lockup", "lockup", {}, {"reason": "lockup_erased_vector", "erases": 0}, 0) is True
    assert pred("hard_fault", "hard_fault", {}, {"reason": "unmapped_fetch", "erases": 0}, 0) is True
    assert pred("hard_fault", "hard_fault", {}, {"reason": "fault_handler_early_stop:self_branch", "erases": 0}, 0) is True
    assert pred("hard_fault", "hard_fault", {}, {"reason": "budget", "erases": 0, "terminal_self_branch_observation": {"pc": "0x100"}}, 0) is True

    perf_doc = (ROOT / "docs" / "performance-tuning.md").read_text(encoding="utf-8")
    assert "Plain `hard_fault`, `bus_fault`, `timeout`, and `no_boot`" in perf_doc
    assert "wrote and erased nothing" in perf_doc


# ---------------------------------------------------------------------------
# Item 448: --point-budget-s bounds state-search boots cleanly and soundly
# ---------------------------------------------------------------------------


def test_item_448_point_budget_forwarded_to_single_and_multi_worker_state_search(
    tmp_path: Path,
) -> None:
    profile = profile_loader.load_profile(_write_minimal_profile(tmp_path))

    # 1. renode_runner.run_batch with fault_types=["rs"] forwards POINT_BUDGET_S.
    recorded_cmds: list[list[str]] = []

    def fake_run(cmd, *, cwd, env, timeout_s, **_kwargs):
        recorded_cmds.append(list(cmd))
        rf_results = Path(cmd[cmd.index("--results-dir") + 1])
        rf_results.mkdir(parents=True, exist_ok=True)
        res_var = next(
            cmd[i + 1]
            for i, tok in enumerate(cmd[:-1])
            if tok == "--variable" and cmd[i + 1].startswith("RESULT_FILE:")
        )
        Path(res_var.split(":", 1)[1]).write_text("[]", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with (
        mock.patch.dict(os.environ, {"OTA_RENODE_POINT_TIMEOUT_S": "0.05"}, clear=False),
        mock.patch("renode_runner.run_renode_subprocess", side_effect=fake_run),
    ):
        renode_runner.run_batch(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            fault_points=[0],
            fault_types_list=["rs"],
            robot_vars=[],
            work_dir=tmp_path / "rs_batch",
            renode_remote_server_dir="",
        )
    assert "POINT_BUDGET_S:0.05" in recorded_cmds[0]

    # 2. PersistentAuditSession.run_batch(["rs"]) and enter_rs_worker forward point_budget_s.
    with mock.patch.dict(os.environ, {"OTA_RENODE_POINT_TIMEOUT_S": "0.05"}, clear=False):
        session = audit_session.PersistentAuditSession(
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            robot_vars=[],
            work_dir=tmp_path / "session_work",
            renode_remote_server_dir="",
        )
    sent_payloads: list[dict] = []
    try:
        def fake_send(payload, *, timeout_s, progress_file=None):
            sent_payloads.append(dict(payload))
            Path(payload["result_file"]).write_text("[]", encoding="utf-8")
            return {"ok": True}

        with mock.patch.object(session, "_send_and_wait", side_effect=fake_send):
            session.run_batch(fault_points=[0], fault_types=["rs"], robot_vars=[])
        assert sent_payloads[0]["var_overrides"]["point_budget_s"] == "0.05"

        # enter_rs_worker writes req_N.json with point_budget_s in var_overrides.
        session._proc = SimpleNamespace(poll=lambda: None)
        session._closed = False
        seq = session.enter_rs_worker(worker_dir=tmp_path / "w0", robot_vars=[])
        req_payload = json.loads((session.session_dir / f"req_{seq}.json").read_text(encoding="utf-8"))
        assert req_payload["var_overrides"]["point_budget_s"] == "0.05"
    finally:
        session._proc = None
        session.close()

    # 3. Spawned RenodeStateSearchWorker includes POINT_BUDGET_S in its launch command.
    with mock.patch.dict(os.environ, {"OTA_RENODE_POINT_TIMEOUT_S": "0.05"}, clear=False):
        worker = concurrent_state_search.RenodeStateSearchWorker(
            worker_id=1,
            repo_root=ROOT,
            renode_test="renode-test",
            robot_suite="tests/ota_fault_point.robot",
            profile=profile,
            robot_vars=[],
            work_dir=tmp_path / "peer_work",
            renode_remote_server_dir="",
        )
    assert "POINT_BUDGET_S:0.05" in worker._cmd


def test_item_448_snapshot_verify_skips_cold_mismatch_on_point_budget_timeout() -> None:
    ns = _extract_runtime_funcs(
        {"_run_verified_snapshot_boot"},
        extra_globals={
            "_machine_loaded_from_snapshot": False,
            "enable_machine_snapshots": True,
            "log": lambda *_a, **_k: None,
        },
    )
    calls: list[tuple[bool, bool]] = []
    state = PersistentState.from_bytes(bytearray(b"\xff" * 16), name="nvm", base_address=0x08000000)

    def fake_boot(st, chain, gen, **kwargs):
        calls.append((kwargs.get("snapshot_record") is not None, bool(kwargs.get("enforce_point_budget"))))
        return (
            {
                "boot_outcome": "timeout",
                "final_boot_outcome": "timeout",
                "point_budget_exceeded": True,
                "signals": {
                    "phase2_stop_reason": "wall_timeout(0.1s;point_budget)",
                    "point_budget_exceeded": True,
                },
            },
            (),
            st,
        )

    ns["_state_search_boot_state"] = fake_boot
    ns["_recreate_clean_cold_machine"] = lambda **_k: None
    mgr = SnapshotBootManager(enabled=True, verify_every=1)
    mgr.capture_or_get(
        ("v1",),
        lambda _vk: {
            "ok": True,
            "mode": "auto",
            "path": "/tmp/snap.save",
            "pc": "0x08000100",
            "virtual_us": 1.0,
            "instructions": 10,
            "capture_wall_s": 0.01,
        },
    )
    snap_rec = mgr.get_snapshot(("v1",))

    res, _, _ = ns["_run_verified_snapshot_boot"](
        mgr,
        snap_rec,
        None,
        state,
        (),
        1,
        enforce_point_budget=True,
    )
    assert res["boot_outcome"] == "timeout"
    assert res["point_budget_exceeded"] is True
    # Only the budgeted boot ran; no cold-vs-snapshot parity mismatch was triggered.
    assert calls == [(False, True)]
    assert mgr.summary()["verifications_run"] == 0
    assert mgr.summary()["fallback_to_cold"] is False


def test_item_448_explorer_guards_read_set_reuse_and_expansion_on_point_budget_timeout() -> None:
    initial = PersistentState.from_bytes(bytearray(b"\xff" * 64), name="nvm", base_address=0x08000000)
    cal_ops = [
        {"kind": "write", "index": 1, "offset": 0, "width": 4, "value": 0x11223344, "pc": "0x100"},
    ]
    child_ops = [
        {"kind": "write", "index": 1, "offset": 4, "width": 4, "value": 0x55667788, "pc": "0x200"},
    ]
    booted_generations: list[int] = []

    def fake_boot(state, chain, generation):
        booted_generations.append(generation)
        return (
            {
                "fault_at": 0,
                "fault_requested": 0,
                "fault_type": "rs",
                "fault_injected": True,
                "boot_outcome": "timeout",
                "final_boot_outcome": "timeout",
                "fault_class": "timeout",
                "point_budget_exceeded": True,
                "signals": {
                    "phase2_stop_reason": "wall_timeout(0.1s;point_budget)",
                    "point_budget_exceeded": True,
                },
                "_read_set_observation": {
                    "complete": True,
                    "spans_by_region": {"nvm": [(0, 4)]},
                    "written_spans_by_region": {"nvm": []},
                    "has_recovery_trace": True,
                    "final_state": state,
                },
            },
            child_ops,
            state,
        )

    explorer = recovery_search.RecoveryStateExplorer(
        initial,
        cal_ops,
        first_cuts=[("write", 0)],
        max_cuts=2,
        max_new_states=10,
        max_wall_time_s=60.0,
        boot_state=fake_boot,
        clock=time.monotonic,
        flash_base=0x08000000,
        read_set_reuse=True,
        determinism_verified=True,
    )
    results, summary = explorer.run()
    # Timed-out gen-1 state must not expand gen-2 children or be recorded as a read-set donor.
    assert booted_generations == [1]
    assert len(results) == 1
    assert results[0]["boot_outcome"] == "timeout"
    assert summary["complete"] is False
    assert summary["stopped_reason"] == "point_budget_exceeded"
    assert summary["read_set_reuse"]["entries_recorded"] == 0


# ---------------------------------------------------------------------------
# Item 449: empty performance budget refused (exit 2) and example fails on timeout
# ---------------------------------------------------------------------------


def _sample_audit_report(*, timed_out: bool) -> dict:
    rows = [
        {
            "fault_at": -1,
            "fault_requested": -1,
            "fault_type": "control",
            "is_control": True,
            "fault_injected": False,
            "boot_outcome": "success",
            "final_boot_outcome": "success",
            "boot_slot": "exec",
        }
    ]
    for idx in range(8):
        if timed_out:
            rows.append(
                {
                    "fault_at": idx,
                    "fault_requested": idx,
                    "fault_type": "w",
                    "fault_injected": True,
                    "boot_outcome": "timeout",
                    "final_boot_outcome": "timeout",
                    "status": "timeout",
                    "error_kind": "point_budget_timeout",
                    "fault_class": "timeout",
                    "point_budget_exceeded": True,
                    "signals": {"phase2_stop_reason": "wall_timeout(0.1s;point_budget)"},
                }
            )
        else:
            rows.append(
                {
                    "fault_at": idx,
                    "fault_requested": idx,
                    "fault_type": "w",
                    "fault_injected": True,
                    "boot_outcome": "success",
                    "final_boot_outcome": "success",
                    "boot_slot": "exec",
                }
            )
    return {
        "verdict": "FAIL — 8 timeout points" if timed_out else "PASS",
        "control": {
            "boot_outcome": "success",
            "final_boot_outcome": "success",
            "boot_slot": "exec",
        },
        "calibration": {"total_writes": 16, "total_erases": 0},
        "runtime_sweep_results": rows,
        "summary": {
            "runtime_sweep": {
                "total_points": 8,
                "fault_points": 8,
                "timeout_points": 8 if timed_out else 0,
                "infrastructure_error_points": 0,
            }
        },
    }


def test_item_449_empty_budget_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_sample_audit_report(timed_out=False)), encoding="utf-8")

    for empty_budget in (
        {"schema_version": 1},
        {"schema_version": 1, "equals": {}, "min": {}, "max": {}},
    ):
        budget_path = tmp_path / "empty_budget.json"
        budget_path.write_text(json.dumps(empty_budget), encoding="utf-8")
        rc = performance_budget.main(
            ["check", "--audit-report", str(report_path), "--budget", str(budget_path)]
        )
        assert rc == 2
        captured = capsys.readouterr()
        assert "at least one check" in captured.err


def test_item_449_doc_example_budget_rejects_budget_stopped_report() -> None:
    doc = (ROOT / "docs" / "performance-budgets.md").read_text(encoding="utf-8")
    match = re.search(r"```json\s*(\{.*?\})\s*```", doc, flags=re.DOTALL)
    assert match is not None
    example_budget = json.loads(match.group(1))
    assert example_budget["equals"]["audit.points.timeout"] == 0
    assert example_budget["equals"]["audit.points.infrastructure_error"] == 0
    assert "include points stopped by `--point-budget-s`" in doc

    # Build a minimal budget modeled on the doc's example (same equals keys for ordinary sweep).
    budget = {
        "schema_version": 1,
        "equals": {
            "audit.points.fault": 8,
            "audit.points.timeout": example_budget["equals"]["audit.points.timeout"],
            "audit.points.infrastructure_error": example_budget["equals"][
                "audit.points.infrastructure_error"
            ],
        },
        "min": {"audit.boots.total_observed": 9},
    }
    clean_meas = performance_budget._measurement(
        None, performance_budget.analyze_audit_report(_sample_audit_report(timed_out=False))
    )
    timeout_meas = performance_budget._measurement(
        None, performance_budget.analyze_audit_report(_sample_audit_report(timed_out=True))
    )
    assert performance_budget.check_budget(clean_meas, budget)["passed"] is True
    timeout_res = performance_budget.check_budget(timeout_meas, budget)
    assert timeout_res["passed"] is False
    failed_metrics = [v["metric"] for v in timeout_res["violations"]]
    assert "audit.points.timeout" in failed_metrics

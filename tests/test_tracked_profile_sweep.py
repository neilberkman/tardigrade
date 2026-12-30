# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""The tracked-profile sweep: discovery, expectations, comparison and its manifest."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT / "scripts", ROOT / "tests"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import audit_bootloader  # noqa: E402
import report_enums  # noqa: E402
import run_tracked_profiles as tracked  # noqa: E402
from profile_loader import ExpectConfig  # noqa: E402
from sweep import _validate_runtime_control_result  # noqa: E402
from test_report_rejudge import (  # noqa: E402,F401
    _live_profile_dict,
    _live_rows,
    run_stubbed_audit,
)
from test_verdict_causes import (  # noqa: E402
    _assemble,
    _control,
    _point,
    _state_search_rows,
)

MANIFEST_PATH = ROOT / tracked.DEFAULT_MANIFEST
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "tracked-profiles-sweep.yml"

FINDINGS = tracked.Outcome(1, "fail", ("sweep_findings",))
MISSING_FINDINGS = tracked.Outcome(1, "fail", ("expected_findings_missing",))
STOPPED_SEARCH = tracked.Outcome(3, "fail", ("coverage_incomplete:stopped:max_new_states",))


# ---------------------------------------------------------------------------
# Audits whose reports are written by the audit's own code
# ---------------------------------------------------------------------------


def _passes():
    return _live_profile_dict(), _live_rows()


def _unexpected_findings():
    return _live_profile_dict(), _live_rows(("no_boot", "success"))


def _missing_findings():
    return _live_profile_dict({"should_find_issues": True}), _live_rows()


def _expected_findings():
    return (
        _live_profile_dict({"should_find_issues": True}),
        _live_rows(("no_boot", "success")),
    )


def _stopped_state_search():
    return _live_profile_dict(), _live_rows(())[:1] + _state_search_rows(1)


def _fault_did_not_fire():
    rows = _live_rows()
    rows[1]["fault_injected"] = False
    return _live_profile_dict(), rows


TIME_LIMIT = "time limit"
NO_REPORT = "no report"


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def sweep_runner(run_stubbed_audit, tmp_path):
    """Run ``run_sweep`` over named scenarios through the stubbed audit path.

    A scenario is a function returning ``(profile, rows)``, a mapping from
    mode to such a function, ``TIME_LIMIT`` or ``NO_REPORT``.  Each run takes
    ``seconds[profile]`` on the sweep's clock (10 unless given).
    """
    requests = []

    def _run(scenarios, manifest=tracked.EMPTY_MANIFEST, *, seconds=None, name="run", **kwargs):
        clock = _Clock()

        def _audit(request):
            requests.append(request)
            clock.now += (seconds or {}).get(request.profile, 10.0)
            scenario = scenarios[request.profile]
            if isinstance(scenario, dict):
                scenario = scenario[request.mode]
            if scenario == TIME_LIMIT:
                return None
            if scenario == NO_REPORT:
                return 2
            profile_dict, rows = scenario()
            exit_status, _profile_path, report_path = run_stubbed_audit(
                profile_dict, rows, *(("--quick",) if request.mode == "quick" else ())
            )
            shutil.copyfile(report_path, request.report_path)
            return exit_status

        lines = []
        summary = tracked.run_sweep(
            repo_root=ROOT,
            profiles=sorted(scenarios),
            manifest=manifest,
            results_dir=tmp_path / name,
            audit=_audit,
            clock=clock,
            emit=lines.append,
            **kwargs,
        )
        summary["lines"] = lines
        return summary

    _run.requests = requests
    return _run


def _manifest(entries=None, seconds=None) -> tracked.Manifest:
    return tracked.parse_manifest(
        {
            "version": 1,
            "profiles": dict(sorted((entries or {}).items())),
            "seconds": dict(sorted((seconds or {}).items())),
        }
    )


def _entry(outcome: tracked.Outcome, mode: str = "quick", observed: str = "listed", *others):
    entry = {"mode": mode, **outcome.to_json(), "observed": observed}
    if others:
        entry["unstable_outcomes"] = [other.to_json() for other in others]
    return entry


def _row(summary, profile):
    return next(row for row in summary["profiles"] if row["profile"] == profile)


# ---------------------------------------------------------------------------
# Cause identifiers
# ---------------------------------------------------------------------------


def test_cause_identifier_of_a_stopped_state_search_names_kind_and_stopped_reason() -> None:
    _verdict, causes = _assemble(
        [_control()] + _state_search_rows(max_new_states=1),
        expected_fault_points=1,
        planned_fault_types=["rs"],
    )
    assert [cause["id"] for cause in causes] == ["coverage_incomplete"]
    assert tracked.render_cause_identifiers(causes) == [
        "coverage_incomplete:stopped:max_new_states"
    ]


@pytest.mark.parametrize(
    ("rows", "kwargs", "identifiers"),
    [
        ([_control(), _point(0), _point(1)], {}, []),
        ([_control(), _point(0, "no_boot"), _point(1)], {}, ["sweep_findings"]),
        (
            [_control(), _point(0), _point(1)],
            {"expect": ExpectConfig(should_find_issues=True)},
            ["expected_findings_missing"],
        ),
        (
            [_control(), _point(0, fault_injected=False), _point(1)],
            {},
            ["coverage_incomplete:not_injected"],
        ),
        ([_control()], {}, ["no_points_executed:none_requested"]),
        (
            [_control(), _point(0, "no_boot"), _point(1)],
            {"require_complete_state_search": True},
            ["complete_state_search_policy", "sweep_findings"],
        ),
    ],
)
def test_cause_identifiers_are_the_sorted_ids_with_the_kind_a_cause_carries(
    rows, kwargs, identifiers
) -> None:
    _verdict, causes = _assemble(rows, **kwargs)
    assert tracked.render_cause_identifiers(causes) == identifiers
    for identifier in identifiers:
        assert identifier.split(":")[0] in report_enums.VERDICT_CAUSES


def test_a_report_without_a_cause_list_has_no_identifiers() -> None:
    assert tracked.render_cause_identifiers(None) == []
    assert tracked.outcome_of_run(1, {"verdict": "INCONCLUSIVE", "summary": {}}) == (
        tracked.Outcome(1, None, ())
    )


# ---------------------------------------------------------------------------
# Comparison, on reports the audit writes
# ---------------------------------------------------------------------------


def test_unlisted_profile_that_passes_matches_and_runs_with_quick(sweep_runner) -> None:
    summary = sweep_runner({"profiles/a.yaml": _passes})
    row = _row(summary, "profiles/a.yaml")
    assert summary["mismatches"] == 0
    assert row["matched"] is True and row["why"] == ""
    assert (row["mode"], row["exit_status"], row["verdict_status"]) == ("quick", 0, "pass")
    assert row["verdict_causes"] == []
    assert row["verdict"].startswith("PASS")
    assert row["seconds"] == 10.0
    assert row["listed"] is False
    (request,) = sweep_runner.requests
    assert request.mode == "quick"
    assert json.loads(request.report_path.read_text(encoding="utf-8"))["quick"] is True
    assert summary["lines"][-1] == "All 1 profile(s) match their expectation."


def test_unlisted_profile_that_fails_is_a_mismatch(sweep_runner) -> None:
    summary = sweep_runner(
        {"profiles/a.yaml": _passes, "profiles/b.yaml": _unexpected_findings}
    )
    row = _row(summary, "profiles/b.yaml")
    assert summary["mismatches"] == 1
    assert row["matched"] is False
    assert (row["exit_status"], row["verdict_status"]) == (1, "fail")
    assert row["verdict_causes"] == ["sweep_findings"]
    assert "has no manifest entry" in row["why"]
    assert "sweep_findings" in row["why"]
    assert _row(summary, "profiles/a.yaml")["matched"] is True
    table = "\n".join(summary["lines"])
    assert "1 of 2 profile(s) differ from their expectation:" in table
    assert "[2/2] MISMATCH quick 10s profiles/b.yaml" in table


def test_listed_profile_that_does_what_its_entry_records_matches(sweep_runner) -> None:
    manifest = _manifest(
        {
            "profiles/a.yaml": _entry(STOPPED_SEARCH),
            "profiles/b.yaml": _entry(MISSING_FINDINGS),
        }
    )
    summary = sweep_runner(
        {"profiles/a.yaml": _stopped_state_search, "profiles/b.yaml": _missing_findings},
        manifest,
    )
    assert summary["mismatches"] == 0
    row = _row(summary, "profiles/a.yaml")
    assert row["listed"] is True
    assert row["exit_status"] == 3
    assert row["verdict_causes"] == ["coverage_incomplete:stopped:max_new_states"]
    assert row["observed"] == "state search stops at its configured max_new_states bound"
    assert _row(summary, "profiles/b.yaml")["observed"] == (
        "no findings where the profile expects some"
    )


def test_listed_profile_that_now_passes_asks_for_its_entry_to_be_removed(sweep_runner) -> None:
    manifest = _manifest({"profiles/a.yaml": _entry(MISSING_FINDINGS)})
    summary = sweep_runner({"profiles/a.yaml": _passes}, manifest)
    row = _row(summary, "profiles/a.yaml")
    assert summary["mismatches"] == 1
    assert row["matched"] is False
    assert row["why"] == "passes with --quick: remove its manifest entry"


@pytest.mark.parametrize(
    ("listed", "scenario", "differing"),
    [
        # Other causes with the same exit status and verdict status.
        (MISSING_FINDINGS, _unexpected_findings, "causes sweep_findings"),
        # Another exit status with the same verdict status.
        (
            tracked.Outcome(1, "fail", ("coverage_incomplete:not_injected",)),
            _fault_did_not_fire,
            "exit status 3",
        ),
        # Another verdict status with the same exit status and causes.
        (tracked.Outcome(1, "error", ("sweep_findings",)), _unexpected_findings, "verdict status fail"),
        # Another stopped reason within the same cause id and kind.
        (
            tracked.Outcome(3, "fail", ("coverage_incomplete:stopped:max_wall_time_s",)),
            _stopped_state_search,
            "coverage_incomplete:stopped:max_new_states",
        ),
    ],
)
def test_listed_profile_that_fails_differently_is_a_mismatch(
    sweep_runner, listed, scenario, differing
) -> None:
    manifest = _manifest({"profiles/a.yaml": _entry(listed)})
    summary = sweep_runner({"profiles/a.yaml": scenario}, manifest)
    row = _row(summary, "profiles/a.yaml")
    assert summary["mismatches"] == 1
    assert row["why"].startswith("differs from its manifest entry: ")
    assert differing in row["why"].split("; expected ")[0]
    assert listed.describe() in row["why"].split("; expected ")[1]


def test_full_mode_entry_runs_without_quick_and_expects_a_pass(sweep_runner) -> None:
    manifest = _manifest(
        {
            "profiles/a.yaml": _entry(tracked.PASS_OUTCOME, "full"),
            "profiles/b.yaml": _entry(tracked.PASS_OUTCOME, "full"),
        }
    )
    summary = sweep_runner(
        {
            "profiles/a.yaml": {"quick": _missing_findings, "full": _expected_findings},
            "profiles/b.yaml": {"quick": _missing_findings, "full": _missing_findings},
        },
        manifest,
    )
    assert [request.mode for request in sweep_runner.requests] == ["full", "full"]
    for request in sweep_runner.requests:
        assert "--quick" not in tracked.audit_command(request)
        assert json.loads(request.report_path.read_text(encoding="utf-8"))["quick"] is False
    assert _row(summary, "profiles/a.yaml")["matched"] is True
    failed = _row(summary, "profiles/b.yaml")
    assert failed["matched"] is False
    assert failed["why"].startswith("differs from its manifest entry: ")
    assert summary["mismatches"] == 1


def test_failed_clean_control_is_described_by_its_observed_and_expected_outcome(
    monkeypatch, run_stubbed_audit
) -> None:
    control = dict(_live_rows(())[0], boot_outcome="no_boot", boot_slot=None)
    real_main = audit_bootloader.main

    def _main_with_a_sweep_that_refuses_its_control():
        # The sweep validates its clean control before any fault is dispatched.
        monkeypatch.setattr(
            audit_bootloader,
            "run_runtime_sweep",
            lambda **kwargs: _validate_runtime_control_result(kwargs["profile"], control),
        )
        return real_main()

    monkeypatch.setattr(audit_bootloader, "main", _main_with_a_sweep_that_refuses_its_control)
    exit_status, _profile_path, report_path = run_stubbed_audit(
        _live_profile_dict(), [control]
    )
    report = tracked.read_report(report_path)
    outcome = tracked.outcome_of_run(exit_status, report)
    assert outcome == tracked.Outcome(3, "error", ("clean_control",))
    assert tracked.describe_run(outcome, report) == (
        "clean control ends in no_boot where success is expected"
    )


def test_cause_without_a_phrase_is_described_by_the_reason_its_report_gives(
    run_stubbed_audit,
) -> None:
    profile_dict, rows = _passes()
    exit_status, _profile_path, report_path = run_stubbed_audit(
        profile_dict, rows, "--require-complete-state-search"
    )
    report = tracked.read_report(report_path)
    outcome = tracked.outcome_of_run(exit_status, report)
    assert outcome == tracked.Outcome(1, "fail", ("complete_state_search_policy",))
    (cause,) = report["summary"]["verdict_causes"]
    assert tracked.describe_run(outcome, report) == cause["reason"]


def test_time_limit_expiry_is_a_mismatch_unless_the_entry_records_it(sweep_runner) -> None:
    scenarios = {"profiles/a.yaml": TIME_LIMIT, "profiles/b.yaml": TIME_LIMIT}
    manifest = _manifest(
        {
            "profiles/a.yaml": _entry(tracked.TIME_LIMIT_OUTCOME),
            "profiles/b.yaml": _entry(FINDINGS),
        }
    )
    summary = sweep_runner(scenarios, manifest)
    expected = _row(summary, "profiles/a.yaml")
    assert expected["matched"] is True
    assert expected["time_limit_expired"] is True
    assert expected["exit_status"] is None and expected["verdict_status"] is None
    assert expected["observed"] == "does not finish within the time limit"
    unexpected = _row(summary, "profiles/b.yaml")
    assert unexpected["matched"] is False
    assert "time limit expired" in unexpected["why"]

    unlisted = sweep_runner({"profiles/c.yaml": TIME_LIMIT}, name="unlisted")
    assert _row(unlisted, "profiles/c.yaml")["why"] == (
        "does not finish with --quick within the time limit"
    )


def test_report_left_by_an_earlier_run_is_not_read_for_a_run_that_writes_none(
    sweep_runner, tmp_path
) -> None:
    first = sweep_runner({"profiles/a.yaml": _passes}, name="same")
    assert _row(first, "profiles/a.yaml")["matched"] is True
    second = sweep_runner({"profiles/a.yaml": NO_REPORT}, name="same")
    row = _row(second, "profiles/a.yaml")
    assert (row["exit_status"], row["verdict_status"], row["verdict"]) == (2, None, None)
    assert row["matched"] is False
    assert row["observed"] == "exits 2 without a readable report"


def test_unstable_entry_accepts_each_recorded_outcome_and_no_other(sweep_runner) -> None:
    manifest = _manifest(
        {
            name: _entry(STOPPED_SEARCH, "quick", "listed", tracked.PASS_OUTCOME)
            for name in ("profiles/a.yaml", "profiles/b.yaml", "profiles/c.yaml")
        }
    )
    summary = sweep_runner(
        {
            "profiles/a.yaml": _stopped_state_search,
            "profiles/b.yaml": _passes,
            "profiles/c.yaml": _unexpected_findings,
        },
        manifest,
    )
    assert _row(summary, "profiles/a.yaml")["matched"] is True
    assert _row(summary, "profiles/b.yaml")["matched"] is True
    other = _row(summary, "profiles/c.yaml")
    assert other["matched"] is False
    assert other["why"].endswith(
        "expected {} or {}".format(STOPPED_SEARCH.describe(), tracked.PASS_OUTCOME.describe())
    )
    assert len(other["expected"]) == 2


def test_forced_mode_compares_a_profile_listed_in_the_other_mode_with_a_pass(
    sweep_runner,
) -> None:
    manifest = _manifest({"profiles/a.yaml": _entry(tracked.PASS_OUTCOME, "full")})
    summary = sweep_runner(
        {"profiles/a.yaml": {"quick": _missing_findings, "full": _expected_findings}},
        manifest,
        force_mode="quick",
    )
    row = _row(summary, "profiles/a.yaml")
    assert row["mode"] == "quick" and row["listed"] is False
    assert row["matched"] is False
    assert "has no manifest entry for that mode" in row["why"]


def test_manifest_entry_without_a_profile_counts_as_a_mismatch(sweep_runner) -> None:
    summary = sweep_runner(
        {"profiles/a.yaml": _passes}, stale_entries=["profiles/removed.yaml"]
    )
    assert _row(summary, "profiles/a.yaml")["matched"] is True
    assert summary["stale_manifest_entries"] == ["profiles/removed.yaml"]
    assert summary["mismatches"] == 1
    assert (
        "  profiles/removed.yaml: manifest entry names no tracked runnable profile: remove it"
        in summary["lines"]
    )


# ---------------------------------------------------------------------------
# The command: exit status, summary file, audit subprocess
# ---------------------------------------------------------------------------


def _stub_run_audit(monkeypatch, run_stubbed_audit, scenario_of):
    def _audit(request):
        profile_dict, rows = scenario_of(request)()
        exit_status, _profile_path, report_path = run_stubbed_audit(
            profile_dict, rows, *(("--quick",) if request.mode == "quick" else ())
        )
        shutil.copyfile(report_path, request.report_path)
        return exit_status

    monkeypatch.setattr(tracked, "run_audit", _audit)


def test_command_exits_1_on_a_mismatch_and_0_without_and_writes_the_shard_summary(
    monkeypatch, run_stubbed_audit, tmp_path, capsys
) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps({"version": 1, "profiles": {}, "seconds": {}}), encoding="utf-8"
    )
    argv = [
        "--manifest",
        str(manifest_path),
        "--results-dir",
        str(tmp_path / "results"),
        "--shard",
        "1/4",
        "--max-profiles",
        "1",
    ]
    (profile,) = tracked.select_profiles(
        tracked.discover_runnable_profiles(ROOT),
        tracked.EMPTY_MANIFEST,
        shard=(1, 4),
        max_profiles=1,
    )

    _stub_run_audit(monkeypatch, run_stubbed_audit, lambda request: _unexpected_findings)
    assert tracked.main(argv) == 1
    summary_path = tmp_path / "results" / "summary-shard-1-of-4.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["shard"] == "1/4"
    assert summary["mismatches"] == 1
    assert [row["profile"] for row in summary["profiles"]] == [profile]
    assert set(summary["profiles"][0]) >= {
        "profile",
        "mode",
        "seconds",
        "exit_status",
        "verdict",
        "verdict_status",
        "verdict_causes",
        "matched",
        "why",
    }
    assert "1 of 1 profile(s) differ from their expectation:" in capsys.readouterr().out

    _stub_run_audit(monkeypatch, run_stubbed_audit, lambda request: _passes)
    assert tracked.main(argv) == 0
    assert json.loads(summary_path.read_text(encoding="utf-8"))["mismatches"] == 0


def test_summary_file_holds_each_finished_profile_while_the_next_one_runs(
    run_stubbed_audit, tmp_path
) -> None:
    summary_path = tmp_path / "summary.json"
    seen_while_running = {}

    def _audit(request):
        if summary_path.exists():
            seen_while_running[request.profile] = json.loads(
                summary_path.read_text(encoding="utf-8")
            )
        profile_dict, rows = _unexpected_findings()
        exit_status, _profile_path, report_path = run_stubbed_audit(profile_dict, rows)
        shutil.copyfile(report_path, request.report_path)
        return exit_status

    summary = tracked.run_sweep(
        repo_root=ROOT,
        profiles=["profiles/a.yaml", "profiles/b.yaml"],
        manifest=tracked.EMPTY_MANIFEST,
        results_dir=tmp_path / "results",
        summary_path=summary_path,
        provenance={"shard": "2/4", "commit": "0123abcd"},
        audit=_audit,
        emit=lambda line: None,
    )
    partial = seen_while_running["profiles/b.yaml"]
    assert [row["profile"] for row in partial["profiles"]] == ["profiles/a.yaml"]
    assert (partial["selected"], partial["mismatches"]) == (2, 1)
    assert json.loads(summary_path.read_text(encoding="utf-8")) == summary
    assert (summary["shard"], summary["commit"], summary["mismatches"]) == ("2/4", "0123abcd", 2)


def test_command_refuses_a_profile_that_is_not_a_tracked_runnable_profile(capsys) -> None:
    assert tracked.main(["--profile", "profiles/no_such_profile.yaml", "--list"]) == 2
    assert "not a tracked runnable profile: profiles/no_such_profile.yaml" in (
        capsys.readouterr().err
    )


def _fake_repo(tmp_path: Path, audit_source: str) -> Path:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "scripts" / "audit_bootloader.py").write_text(audit_source, encoding="utf-8")
    return repo


def _request(repo: Path, mode: str, time_limit_s: float) -> tracked.AuditRequest:
    return tracked.AuditRequest(
        repo_root=repo,
        profile="profiles/a.yaml",
        mode=mode,
        report_path=repo / "report.json",
        renode_test="/opt/renode/renode-test",
        workers=2,
        time_limit_s=time_limit_s,
    )


@pytest.mark.parametrize(("mode", "quick"), [("quick", True), ("full", False)])
def test_audit_subprocess_gets_the_profile_its_report_path_and_quick_only_in_quick_mode(
    tmp_path, mode, quick
) -> None:
    repo = _fake_repo(
        tmp_path,
        "import json, os, sys\n"
        "argv = sys.argv[1:]\n"
        "report = argv[argv.index('--output') + 1]\n"
        "json.dump({'argv': argv, 'cwd': os.getcwd()}, open(report, 'w'))\n"
        "raise SystemExit(3)\n",
    )
    request = _request(repo, mode, time_limit_s=600.0)
    assert tracked.run_audit(request) == 3
    seen = json.loads(request.report_path.read_text(encoding="utf-8"))
    assert Path(seen["cwd"]).resolve() == repo.resolve()
    assert seen["argv"][:6] == [
        "--profile",
        "profiles/a.yaml",
        "--output",
        str(request.report_path),
        "--workers",
        "2",
    ]
    assert seen["argv"][6:8] == ["--renode-test", "/opt/renode/renode-test"]
    assert ("--quick" in seen["argv"]) is quick


def test_command_supplies_manifest_traces_to_the_audit_subprocess(tmp_path, monkeypatch):
    repo = _fake_repo(
        tmp_path,
        "import json, sys\n"
        "from pathlib import Path\n"
        "Path('argv.json').write_text(json.dumps(sys.argv[1:]))\n"
        "raise SystemExit(2)\n",
    )
    (repo / "profiles").mkdir()
    shutil.copyfile(ROOT / "profiles/authorization_review_fixed.yaml", repo / "profiles/a.yaml")
    metadata = tmp_path / "metadata"
    subprocess.run([
        "git", "clone", "--quiet", "--shared", "--no-checkout", str(ROOT), str(metadata),
    ], check=True)
    shutil.move(str(metadata / ".git"), repo / ".git")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    traces = ["observations/normal.json", "observations/alternate.json"]
    manifest_path = repo / "manifest.json"
    manifest_path.write_text(json.dumps({
        "version": 1, "traces": {"profiles/a.yaml": traces},
    }))
    monkeypatch.setattr(tracked, "REPO_ROOT", repo)

    assert tracked.main([
        "--manifest", str(manifest_path), "--results-dir", str(repo / "results"),
    ]) == 1  # The audit subprocess deliberately leaves no report.
    argv = json.loads((repo / "argv.json").read_text())
    assert [argv[i + 1] for i, arg in enumerate(argv) if arg == "--trace"] == [
        str(repo / path) for path in traces
    ]


@pytest.mark.parametrize("paths", [[], "trace.json", [None], [""], ["/trace.json"], ["../trace.json"]])
def test_command_refuses_invalid_manifest_trace_paths(tmp_path, capsys, paths):
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps({
        "version": 1, "traces": {"profiles/a.yaml": paths},
    }))
    assert tracked.main(["--manifest", str(manifest_path), "--list"]) == 2
    assert "manifest traces for profiles/a.yaml" in capsys.readouterr().err


@pytest.mark.parametrize("requires_build", [False, True])
def test_command_refuses_trace_inputs_for_profiles_outside_the_runnable_set(
    tmp_path, capsys, requires_build
):
    profile = (
        next(path for path, raw in tracked.tracked_profile_documents(ROOT) if raw.get("requires_build"))
        if requires_build else "profiles/missing_profile.yaml"
    )
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps({
        "version": 1,
        "traces": {profile: ["examples/authorization_review/fixed_trace.json"]},
    }))
    assert tracked.main(["--manifest", str(manifest_path), "--list"]) == 2
    error = capsys.readouterr().err
    assert "manifest traces" in error and profile in error
    assert "tracked runnable profile" in error


def test_audit_that_outlives_its_time_limit_is_stopped_and_reported_as_expired(
    tmp_path,
) -> None:
    # The audit never exits on its own, so the limit always expires.
    repo = _fake_repo(
        tmp_path,
        "import signal\n"
        "while True:\n"
        "    signal.pause()\n",
    )
    assert tracked.run_audit(_request(repo, "quick", time_limit_s=0.05)) is None
    assert tracked.outcome_of_run(None, None) == tracked.TIME_LIMIT_OUTCOME


# ---------------------------------------------------------------------------
# Discovery and shards
# ---------------------------------------------------------------------------


def test_discovery_returns_tracked_profiles_and_skips_requires_build_and_other_yaml(
    tmp_path,
) -> None:
    files = {
        "profiles/b_platform.yaml": {"platform": "platforms/x.repl"},
        "profiles/a_based.yaml": {"base_profile": "b_platform.yaml"},
        "profiles/nested/deep.yaml": {"platform": "platforms/x.repl"},
        "profiles/needs_build.yaml": {
            "platform": "platforms/x.repl",
            "requires_build": "make -C examples/x",
        },
        "examples/x/profile.yaml": {"multi_component": {"components": []}},
        "examples/x/address_map.yaml": {"symbols": {"copy": 4096}},
        "examples/top.yaml": {"platform": "platforms/x.repl"},
        "examples/list.yaml": ["not", "a", "mapping"],
        "profiles/untracked.yaml": {"platform": "platforms/x.repl"},
        "profiles/notes.yml": {"platform": "platforms/x.repl"},
        "scenarios/elsewhere.yaml": {"platform": "platforms/x.repl"},
    }
    for rel, document in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(document), encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    added = [rel for rel in files if rel != "profiles/untracked.yaml"]
    subprocess.run(["git", "add", "--", *added], cwd=tmp_path, check=True)

    assert tracked.discover_runnable_profiles(tmp_path) == [
        "examples/top.yaml",
        "examples/x/profile.yaml",
        "profiles/a_based.yaml",
        "profiles/b_platform.yaml",
        "profiles/nested/deep.yaml",
    ]
    assert [rel for rel, _raw in tracked.tracked_profile_documents(tmp_path)] == [
        "examples/top.yaml",
        "examples/x/profile.yaml",
        "profiles/a_based.yaml",
        "profiles/b_platform.yaml",
        "profiles/needs_build.yaml",
        "profiles/nested/deep.yaml",
    ]


def test_shards_cover_every_profile_once_and_are_balanced_by_recorded_seconds() -> None:
    profiles = ["profiles/p{}.yaml".format(index) for index in range(8)]
    manifest = _manifest(
        seconds={"profiles/p0.yaml": 300, "profiles/p1.yaml": 200, "profiles/p2.yaml": 100}
    )
    shards = [
        tracked.select_profiles(profiles, manifest, shard=(index, 3)) for index in (1, 2, 3)
    ]
    assert sorted(profile for shard in shards for profile in shard) == profiles
    # The three measured profiles go to three shards, and the unmeasured ones
    # fill the lighter two: no shard outweighs the slowest profile.
    assert shards[0] == ["profiles/p0.yaml"]
    assert "profiles/p1.yaml" in shards[1] and "profiles/p2.yaml" in shards[2]
    costs = [
        sum(manifest.seconds.get(profile, manifest.default_seconds) for profile in shard)
        for shard in shards
    ]
    assert max(costs) == 300
    assert tracked.select_profiles(profiles, manifest, shard=(2, 3), max_profiles=1) == (
        shards[1][:1]
    )
    assert tracked.select_profiles(profiles, manifest, only=["profiles/p3.yaml"]) == [
        "profiles/p3.yaml"
    ]


# ---------------------------------------------------------------------------
# Writing the manifest from summaries
# ---------------------------------------------------------------------------


def test_manifest_written_from_a_run_lists_what_did_not_pass_and_the_next_run_matches(
    sweep_runner,
) -> None:
    scenarios = {
        "profiles/fails.yaml": _stopped_state_search,
        "profiles/no_report.yaml": NO_REPORT,
        "profiles/passes.yaml": _passes,
        "profiles/slow.yaml": TIME_LIMIT,
    }
    measured = sweep_runner(scenarios, seconds={"profiles/passes.yaml": 41.4})
    assert measured["mismatches"] == 3
    document = tracked.build_manifest(
        measured["profiles"], tracked.EMPTY_MANIFEST, sorted(scenarios)
    )
    assert document["profiles"] == {
        "profiles/fails.yaml": {
            "mode": "quick",
            "exit_status": 3,
            "verdict_status": "fail",
            "verdict_causes": ["coverage_incomplete:stopped:max_new_states"],
            "observed": "state search stops at its configured max_new_states bound",
        },
        "profiles/no_report.yaml": {
            "mode": "quick",
            "exit_status": 2,
            "verdict_status": None,
            "verdict_causes": [],
            "observed": "exits 2 without a readable report",
        },
        "profiles/slow.yaml": {
            "mode": "quick",
            "exit_status": None,
            "verdict_status": None,
            "verdict_causes": [],
            "time_limit_expired": True,
            "observed": "does not finish within the time limit",
        },
    }
    assert document["seconds"] == {
        "profiles/fails.yaml": 10,
        "profiles/no_report.yaml": 10,
        "profiles/passes.yaml": 41,
        "profiles/slow.yaml": 10,
    }
    again = sweep_runner(scenarios, tracked.parse_manifest(document), name="again")
    assert again["mismatches"] == 0


def test_profile_that_passes_only_without_quick_is_written_with_mode_full(
    sweep_runner,
) -> None:
    scenarios = {
        "profiles/full_range.yaml": {"quick": _missing_findings, "full": _expected_findings},
        "profiles/never.yaml": {"quick": _missing_findings, "full": _missing_findings},
        "profiles/passes.yaml": _passes,
    }
    quick = sweep_runner(scenarios, name="quick")
    full = sweep_runner(scenarios, name="full", force_mode="full", seconds={
        "profiles/full_range.yaml": 77.0,
    })
    document = tracked.build_manifest(
        quick["profiles"] + full["profiles"], tracked.EMPTY_MANIFEST, sorted(scenarios)
    )
    assert document["profiles"] == {
        "profiles/full_range.yaml": {
            "mode": "full",
            "exit_status": 0,
            "verdict_status": "pass",
            "verdict_causes": [],
            "observed": "passes only without --quick",
        },
        "profiles/never.yaml": {
            "mode": "quick",
            "exit_status": 1,
            "verdict_status": "fail",
            "verdict_causes": ["expected_findings_missing"],
            "observed": "no findings where the profile expects some",
        },
    }
    # Runtimes are those of the mode each profile will run in.
    assert document["seconds"]["profiles/full_range.yaml"] == 77
    assert document["seconds"]["profiles/never.yaml"] == 10
    manifest = tracked.parse_manifest(document)
    assert sweep_runner(scenarios, manifest, name="again")["mismatches"] == 0
    assert tracked.sweep_counts(sorted(scenarios), manifest) == {
        "run": 3,
        "quick_pass": 1,
        "full_pass": 1,
        "other": 1,
    }


def test_runs_that_disagree_are_written_as_an_unstable_entry_accepting_each(
    sweep_runner,
) -> None:
    first = sweep_runner({"profiles/a.yaml": _stopped_state_search}, name="first")
    second = sweep_runner({"profiles/a.yaml": _fault_did_not_fire}, name="second")
    third = sweep_runner({"profiles/a.yaml": _passes}, name="third")
    rows = first["profiles"] + second["profiles"] + third["profiles"]
    document = tracked.build_manifest(rows, tracked.EMPTY_MANIFEST, ["profiles/a.yaml"])
    entry = document["profiles"]["profiles/a.yaml"]
    assert entry == {
        "mode": "quick",
        "exit_status": 3,
        "verdict_status": "fail",
        "verdict_causes": ["coverage_incomplete:not_injected"],
        "unstable_outcomes": [
            STOPPED_SEARCH.to_json(),
            tracked.PASS_OUTCOME.to_json(),
        ],
        "observed": (
            "some requested faults do not fire or state search stops at its "
            "configured max_new_states bound or passes"
        ),
    }
    # The same runs in another order write the same entry.
    assert tracked.build_manifest(rows[::-1], tracked.EMPTY_MANIFEST, ["profiles/a.yaml"]) == (
        document
    )
    manifest = tracked.parse_manifest(document)
    for name, scenario in (
        ("x", _stopped_state_search),
        ("y", _fault_did_not_fire),
        ("z", _passes),
    ):
        assert sweep_runner({"profiles/a.yaml": scenario}, manifest, name=name)["mismatches"] == 0
    assert (
        sweep_runner({"profiles/a.yaml": _unexpected_findings}, manifest, name="w")["mismatches"]
        == 1
    )


def test_rewritten_manifest_keeps_uncovered_entries_and_drops_passing_and_removed_ones(
    sweep_runner,
) -> None:
    existing = _manifest(
        {
            "profiles/kept.yaml": _entry(FINDINGS, "quick", "kept as recorded"),
            "profiles/now_passes.yaml": _entry(MISSING_FINDINGS),
            "profiles/removed.yaml": _entry(FINDINGS),
        },
        seconds={"profiles/kept.yaml": 55, "profiles/now_passes.yaml": 12},
    )
    measured = sweep_runner({"profiles/now_passes.yaml": _passes}, existing)
    assert measured["mismatches"] == 1
    document = tracked.build_manifest(
        measured["profiles"], existing, ["profiles/kept.yaml", "profiles/now_passes.yaml"]
    )
    assert document["profiles"] == {
        "profiles/kept.yaml": {
            "mode": "quick",
            **FINDINGS.to_json(),
            "observed": "kept as recorded",
        }
    }
    # 10 measured seconds confirm the 12 recorded; an unmeasured runtime stays.
    assert document["seconds"] == {"profiles/kept.yaml": 55, "profiles/now_passes.yaml": 12}


def test_manifest_rewrite_keeps_traces_for_passing_profiles(sweep_runner, tmp_path):
    profile = "profiles/authorization_review_fixed.yaml"
    payload = {
        "version": 1,
        "traces": {profile: ["observations/normal.json"], "profiles/removed.yaml": ["old.json"]},
    }
    manifest = tracked.parse_manifest(payload)
    measured = sweep_runner({profile: _passes}, manifest)
    manifest_path, summary_path = tmp_path / "manifest.json", tmp_path / "summary.json"
    tracked.write_manifest(manifest_path, payload)
    tracked.write_summary(summary_path, measured)
    assert tracked.main([
        "--manifest", str(manifest_path), "--write-manifest", str(summary_path),
    ]) == 0
    document = json.loads(manifest_path.read_text())
    assert document["profiles"] == {}
    assert document["traces"] == {profile: ["observations/normal.json"]}
    assert tracked.parse_manifest(document).traces[profile] == ("observations/normal.json",)


def test_full_mode_entry_that_stops_passing_needs_a_quick_run_to_be_rewritten(
    sweep_runner,
) -> None:
    existing = _manifest({"profiles/a.yaml": _entry(tracked.PASS_OUTCOME, "full")})
    scenarios = {"profiles/a.yaml": {"quick": _missing_findings, "full": _missing_findings}}
    full = sweep_runner(scenarios, existing, name="full")
    assert full["mismatches"] == 1
    with pytest.raises(tracked.ManifestError, match="run it with --force-mode quick"):
        tracked.build_manifest(full["profiles"], existing, ["profiles/a.yaml"])
    quick = sweep_runner(scenarios, existing, name="quick", force_mode="quick")
    document = tracked.build_manifest(
        full["profiles"] + quick["profiles"], existing, ["profiles/a.yaml"]
    )
    assert document["profiles"]["profiles/a.yaml"]["mode"] == "quick"
    assert document["profiles"]["profiles/a.yaml"]["verdict_causes"] == [
        "expected_findings_missing"
    ]


def test_write_manifest_command_writes_the_manifest_from_summary_files(
    monkeypatch, run_stubbed_audit, tmp_path, capsys
) -> None:
    manifest_path = tmp_path / "manifest.json"
    profiles = tracked.discover_runnable_profiles(ROOT)[:2]
    scenarios = dict(zip(profiles, (_unexpected_findings, _passes)))
    _stub_run_audit(
        monkeypatch, run_stubbed_audit, lambda request: scenarios[request.profile]
    )
    argv = ["--manifest", str(manifest_path), "--results-dir", str(tmp_path / "results")]
    for profile in profiles:
        argv += ["--profile", profile]
    assert tracked.main(argv) == 1
    capsys.readouterr()

    summary_path = tmp_path / "results" / "summary.json"
    assert tracked.main(["--manifest", str(manifest_path), "--write-manifest", str(summary_path)]) == 0
    assert "listed with another outcome" in capsys.readouterr().out
    written = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert list(written["profiles"]) == [profiles[0]]
    assert written["profiles"][profiles[0]]["verdict_causes"] == ["sweep_findings"]
    assert written["profiles"][profiles[0]]["observed"] == (
        "findings where the profile expects none"
    )
    assert sorted(written["seconds"]) == sorted(profiles)
    assert tracked.main(argv) == 0


# ---------------------------------------------------------------------------
# The repository's manifest, README and workflow
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("profile", [
    "esp_idf_fault_crc_covers_state_crc_schema_guard",
    "esp_idf_fault_no_crc_crc_guard",
    "esp_idf_fault_single_sector_ss_guard",
    "esp_idf_fault_no_fallback_fallback_guard",
    "fault_residual_image_naive",
])
def test_defect_guard_manifest_records_firmware_findings(profile) -> None:
    manifest = tracked.load_manifest(MANIFEST_PATH)
    expected = tracked.expectation_for(manifest, "profiles/" + profile + ".yaml")
    assert expected.mode == "quick"
    assert expected.outcomes == (tracked.Outcome(1, "fail", ("control_checks",)),)


@pytest.mark.parametrize("profile", [
    "security_toctou_no_protection",
    "security_toctou_with_protection",
])
def test_toctou_manifest_expects_a_completed_passing_campaign(profile) -> None:
    manifest = tracked.load_manifest(MANIFEST_PATH)
    expected = tracked.expectation_for(manifest, "profiles/" + profile + ".yaml")
    assert expected.mode == "quick"
    assert not expected.listed
    assert expected.outcomes == (tracked.PASS_OUTCOME,)


@pytest.mark.parametrize("profile", ['esp_idf_ota_rollback_phase2fault', 'mcuboot_head_move_nrf52_revert_phase2fault', 'mcuboot_head_move_nrf52_upgrade_phase2fault', 'mcuboot_head_move_nrf52_upgrade_seccounter_phase2fault', 'mcuboot_head_offset_nrf52_revert_phase2fault', 'mcuboot_head_offset_nrf52_upgrade_phase2fault', 'mcuboot_head_scratch_nrf52_revert_phase2fault', 'mcuboot_head_scratch_nrf52_upgrade_phase2fault'])
def test_phase2_manifest_expects_a_complete_quick_campaign(profile):
    manifest = tracked.load_manifest(MANIFEST_PATH)
    expectation = tracked.expectation_for(manifest, "profiles/" + profile + ".yaml")
    assert expectation.mode == "quick"
    assert not expectation.listed
    assert expectation.outcomes == (tracked.PASS_OUTCOME,)


@pytest.mark.parametrize("profile", ['esp_idf_ota_upgrade_hook_fault'])
def test_hook_manifest_expects_a_complete_quick_campaign(profile):
    manifest = tracked.load_manifest(MANIFEST_PATH)
    expectation = tracked.expectation_for(manifest, "profiles/" + profile + ".yaml")
    assert expectation.mode == "quick"
    assert not expectation.listed
    assert expectation.outcomes == (tracked.PASS_OUTCOME,)


@pytest.mark.parametrize("profile", ['esp_idf_ota_upgrade_confirm_cycle'])
def test_confirmation_manifest_expects_a_complete_quick_campaign(profile):
    manifest = tracked.load_manifest(MANIFEST_PATH)
    expectation = tracked.expectation_for(manifest, "profiles/" + profile + ".yaml")
    assert expectation.mode == "quick"
    assert not expectation.listed
    assert expectation.outcomes == (tracked.PASS_OUTCOME,)


@pytest.mark.parametrize("profile", ['esp_idf_ota_upgrade_multifault', 'nxboot_style_update_multifault'])
def test_multi_fault_manifest_expects_a_complete_quick_campaign(profile):
    manifest = tracked.load_manifest(MANIFEST_PATH)
    expectation = tracked.expectation_for(manifest, "profiles/" + profile + ".yaml")
    assert expectation.mode == "quick"
    assert not expectation.listed
    assert expectation.outcomes == (tracked.PASS_OUTCOME,)


def test_revert_instruction_skip_requires_complete_sampling_for_findings():
    from profile_loader import load_profile
    profile = load_profile(ROOT / 'profiles/mcuboot_head_move_nrf52_revert_instruction_skip.yaml')
    assert profile.expect.should_find_issues is True
    manifest = tracked.load_manifest(MANIFEST_PATH)
    expectation = tracked.expectation_for(manifest, 'profiles/mcuboot_head_move_nrf52_revert_instruction_skip.yaml')
    assert expectation.mode == 'full'
    assert expectation.outcomes == (tracked.PASS_OUTCOME,)


def test_repository_manifest_is_valid_and_names_only_profiles_the_sweep_runs() -> None:
    raw = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    manifest = tracked.load_manifest(MANIFEST_PATH)
    discovered = tracked.discover_runnable_profiles(ROOT)
    assert discovered
    assert list(raw["profiles"]) == sorted(raw["profiles"])
    assert sorted(set(raw["profiles"]) - set(discovered)) == []
    for profile, entry in raw["profiles"].items():
        outcomes = [entry] + entry.get("unstable_outcomes", [])
        assert entry["mode"] in tracked.MODES, profile
        assert entry["observed"].strip() and "\n" not in entry["observed"], profile
        assert not (
            entry["mode"] == "quick"
            and entry["exit_status"] == 0
            and entry["verdict_status"] == "pass"
        ), profile
        for outcome in outcomes:
            assert outcome["verdict_status"] in (None, *report_enums.VERDICT_STATUSES), profile
            assert outcome["verdict_causes"] == sorted(outcome["verdict_causes"]), profile
            for cause in outcome["verdict_causes"]:
                assert cause.split(":")[0] in report_enums.VERDICT_CAUSES, (profile, cause)
        assert manifest.entries[profile].listed is True


@pytest.mark.parametrize(("name", "verdict"), [("fixed", "PASS"), ("vulnerable", "FAIL")])
def test_repository_authorization_profiles_supply_matching_trace_evidence(name, verdict):
    from authorization_review_analyzer import analyze_authorization_review, load_trace
    from profile_loader import load_profile

    profile_path = "profiles/authorization_review_{}.yaml".format(name)
    manifest = tracked.load_manifest(MANIFEST_PATH)
    profile = load_profile(ROOT / profile_path)
    traces = [load_trace(ROOT / path) for path in manifest.traces[profile_path]]
    report = analyze_authorization_review(profile.authorization_review, traces)
    assert report["verdict"] == verdict
    assert not any(finding["id"] == "AUTHORIZATION_REVIEW_INFRASTRUCTURE_ERROR"
                   for finding in report["findings"])


@pytest.mark.parametrize(
    ("profiles", "message"),
    [
        (
            {"profiles/b.yaml": _entry(FINDINGS), "profiles/a.yaml": _entry(FINDINGS)},
            "must be sorted by profile path",
        ),
        ({"profiles/a.yaml": _entry(FINDINGS, "fast")}, "mode must be one of quick, full"),
        (
            {"profiles/a.yaml": _entry(tracked.Outcome(1, "failed", ("sweep_findings",)))},
            "verdict_status must be null or one of pass, fail, error",
        ),
        (
            {"profiles/a.yaml": _entry(tracked.PASS_OUTCOME)},
            "a profile that passes with --quick has no manifest entry",
        ),
        (
            {"profiles/a.yaml": _entry(tracked.Outcome(1, "fail", ("no_such_cause:kind",)))},
            "does not start with a verdict cause id",
        ),
        (
            {"profiles/a.yaml": _entry(tracked.Outcome(1, "fail", ("sweep_findings", "clean_control")))},
            "verdict_causes must be sorted",
        ),
        ({"profiles/a.yaml": _entry(FINDINGS, "quick", " ")}, "observed must be one non-empty line"),
        (
            {"profiles/a.yaml": {**_entry(FINDINGS), "note": "x"}},
            "unknown key(s) note",
        ),
        (
            {"profiles/a.yaml": _entry(FINDINGS, "quick", "listed", FINDINGS)},
            "repeats an outcome",
        ),
        (
            {"profiles/a.yaml": {**_entry(FINDINGS), "exit_status": "1"}},
            "exit_status must be an integer",
        ),
    ],
)
def test_manifest_with_an_invalid_entry_is_refused(profiles, message) -> None:
    with pytest.raises(tracked.ManifestError) as refused:
        tracked.parse_manifest({"version": 1, "profiles": profiles, "seconds": {}})
    assert message in str(refused.value)


def test_readme_states_the_sweep_counts_of_the_manifest() -> None:
    counts = tracked.sweep_counts(
        tracked.discover_runnable_profiles(ROOT), tracked.load_manifest(MANIFEST_PATH)
    )
    assert counts["run"] == counts["quick_pass"] + counts["full_pass"] + counts["other"]
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    stated = {}
    for key, pattern in (
        ("run", r"runs the (\d+) tracked profiles"),
        ("quick_pass", r"(\d+) pass as shipped with `--quick`"),
        ("full_pass", r"(\d+) pass only without `--quick`"),
        ("other", r"the other (\d+) are listed in `scripts/tracked_profile_sweep_manifest.json`"),
    ):
        match = re.search(pattern, readme)
        assert match, "README.md no longer states the sweep's {} count".format(key)
        stated[key] = int(match.group(1))
    assert stated == counts, (
        "README.md states {} but discovery and {} give {}".format(
            stated, tracked.DEFAULT_MANIFEST, counts
        )
    )


def test_sweep_workflow_runs_the_script_in_four_shards_and_always_uploads_summaries() -> None:
    workflow = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    job = workflow["jobs"]["sweep"]
    assert job["strategy"]["matrix"]["shard"] == [1, 2, 3, 4]
    assert job["strategy"]["fail-fast"] is False
    assert 0 < job["timeout-minutes"] <= 240
    steps = job["steps"]
    (run_step,) = [
        step for step in steps if "scripts/run_tracked_profiles.py" in step.get("run", "")
    ]
    assert run_step["env"]["SHARD"] == "${{ matrix.shard }}/4"
    for option in ("--shard", "--renode-test", "--results-dir results/tracked_sweep"):
        assert option in run_step["run"]
    # No step repeats discovery or comparison inline, and none tolerates a mismatch.
    assert all("git ls-files" not in step.get("run", "") for step in steps)
    assert "continue-on-error" not in run_step and "|| true" not in run_step["run"]
    (upload,) = [step for step in steps if "upload-artifact" in step.get("uses", "")]
    assert upload["if"] == "always()"
    assert upload["with"]["path"] == "results/tracked_sweep/summary-*.json"
    assert steps.index(upload) > steps.index(run_step)
    # The summary a shard writes is the file the upload step collects.
    assert Path("results/tracked_sweep/summary-shard-1-of-4.json").match(
        upload["with"]["path"]
    )

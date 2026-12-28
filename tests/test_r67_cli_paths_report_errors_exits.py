"""Acceptance tests for Round 67 items 302, 304, 331, 332, 333, 336, and 337."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tardigrade import cli as tardigrade_cli  # noqa: E402
import audit_bootloader  # noqa: E402
import check_repro_bundle  # noqa: E402
import debug_point  # noqa: E402
import export_repro  # noqa: E402
import run_scenario  # noqa: E402
import self_test  # noqa: E402


EXAMPLE_REPORT = ROOT / "tests/fixtures/report_formats_mram.json"
EXAMPLE_PROFILE = ROOT / "profiles/naive_bare_copy.yaml"
# Guard against a hung command. Only the CLI's --timeout tests a deadline.
HANG_GUARD_S = 10 * 60


def _run_cli(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    run_env["PYTHONPATH"] = str(ROOT) + (
        os.pathsep + run_env["PYTHONPATH"] if run_env.get("PYTHONPATH") else ""
    )
    return subprocess.run(
        [sys.executable, "-m", "tardigrade.cli", *args],
        cwd=str(cwd or ROOT),
        env=run_env,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_S,
    )


def _write_minimal_audit_report(path: Path, *, verdict: str = "PASS") -> Path:
    payload = {
        "engine": "renode-test",
        "profile": "sample_profile",
        "profile_path": str(EXAMPLE_PROFILE),
        "schema_version": 1,
        "verdict": verdict,
        "expect": {"should_find_issues": False, "control_outcome": "success"},
        "summary": {
            "verdict_status": "pass" if verdict.startswith("PASS") else "fail",
            "has_warnings": False,
            "runtime_sweep": {
                "total_fault_points": 1,
                "injected_fault_points": 1,
                "issue_points": 0,
                "bricks": 0,
                "brick_rate": 0.0,
                "campaign_complete": True,
                "infrastructure_error_points": 0,
                "missing_result_points": 0,
                "point_counts": {
                    "schema_version": 2,
                    "totals": {
                        "requested": 1,
                        "run": 1,
                        "reused": 0,
                        "skipped": 0,
                        "missing": 0,
                        "issues": 0,
                    },
                    "kinds": {},
                },
            },
        },
        "runtime_sweep_results": [
            {
                "is_control": True,
                "fault_at": -1,
                "fault_type": "control",
                "operation_kind": "control",
                "boot_outcome": "success",
                "effective_outcome": "success",
                "fault_class": "recoverable",
                "status": "cut_and_judged",
                "signals": {},
            },
            {
                "is_control": False,
                "fault_at": 1,
                "fault_requested": 1,
                "fault_type": "w",
                "operation_kind": "program",
                "fault_injected": True,
                "boot_outcome": "success",
                "effective_outcome": "success",
                "fault_class": "recoverable",
                "status": "cut_and_judged",
                "signals": {},
            },
        ],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _write_custom_clause_map(path: Path) -> Path:
    import yaml
    import clause_mapping

    raw = yaml.safe_load(Path(clause_mapping.DEFAULT_MAP).read_text(encoding="utf-8"))
    raw["clauses"][0]["paraphrase"] = "Custom mapped power-loss clause"
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    return path


def _write_fake_state_mode_runner(
    path: Path,
    *,
    mode: str = "pass",
) -> Path:
    """Fake renode-test for profiles/naive_bare_copy.yaml (state mode)."""
    script = textwrap.dedent(
        f"""\
        #!{sys.executable}
        import json, pathlib, sys
        vars_map = {{}}
        argv = sys.argv[1:]
        i = 0
        while i < len(argv):
            if argv[i] in ("-v", "--variable") and i + 1 < len(argv):
                k, _, v = argv[i + 1].partition(":")
                vars_map[k] = v
                i += 2
            else:
                i += 1
        mode = {mode!r}
        result_file = vars_map.get("RESULT_FILE")
        is_cal = vars_map.get("CALIBRATE_ONLY") == "1"
        fault_at = vars_map.get("FAULT_AT")
        fault_csv = vars_map.get("FAULT_POINTS_CSV")
        if mode == "fail_first":
            sys.stderr.write("stub runner crashed on first call\\n")
            raise SystemExit(3)
        if is_cal:
            cal = {{
                "total_writes": 4,
                "total_erases": 0,
                "write_trace": [
                    {{"index": idx, "address": 0x08020000 + idx * 4, "value": idx, "pc": 0x08000100}}
                    for idx in range(4)
                ],
                "erase_trace": [],
            }}
            pathlib.Path(result_file).write_text(json.dumps(cal), encoding="utf-8")
            raise SystemExit(0)
        is_control = fault_csv is None and (
            fault_at == "-1" or (fault_at is not None and int(fault_at) >= 100000)
        )
        if is_control:
            if mode == "clean_control_fail":
                row = {{
                    "fault_at": int(fault_at),
                    "fault_requested": int(fault_at),
                    "fault_type": "control",
                    "operation_kind": "control",
                    "is_control": True,
                    "fault_injected": False,
                    "boot_outcome": "hard_fault",
                    "fault_class": "unrecoverable",
                    "signals": {{"vector_valid": False}},
                }}
            else:
                row = {{
                    "fault_at": int(fault_at),
                    "fault_requested": int(fault_at),
                    "fault_type": "control",
                    "operation_kind": "control",
                    "is_control": True,
                    "fault_injected": False,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "fault_class": "recoverable",
                    "signals": {{
                        "vtor": "0x08020000",
                        "vtor_ok": True,
                        "vector_valid": True,
                        "vector_base": 0x08020000,
                        "vector_reset": 0x08020101,
                    }},
                }}
            pathlib.Path(result_file).write_text(json.dumps(row), encoding="utf-8")
            raise SystemExit(0)
        if mode == "fail_after_control":
            sys.stderr.write("stub runner failed on fault batch\\n")
            raise SystemExit(3)
        points = [int(x) for x in (fault_csv or str(fault_at or "0")).split(",") if x]
        rows = []
        for p in points:
            if mode == "pass":
                outcome, fclass, slot = "hard_fault", "unrecoverable", None
            else:
                outcome, fclass, slot = "success", "recoverable", "exec"
            rows.append({{
                "fault_at": p,
                "fault_requested": p,
                "fault_type": "w",
                "operation_kind": "program",
                "fault_injected": True,
                "boot_outcome": outcome,
                "boot_slot": slot,
                "fault_class": fclass,
                "signals": {{"vector_valid": outcome == "success", "vtor_ok": outcome == "success"}},
            }})
        payload = rows[0] if fault_csv is None and len(rows) == 1 else rows
        pathlib.Path(result_file).write_text(json.dumps(payload), encoding="utf-8")
        raise SystemExit(0)
        """
    )
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)
    return path


# ---------------------------------------------------------------------------
# Item 331: Forwarded audit path options resolve against caller CWD
# ---------------------------------------------------------------------------


def test_item331_forwarded_path_options_resolve_against_caller_cwd(
    tmp_path: Path, monkeypatch
) -> None:
    caller_dir = tmp_path / "caller"
    caller_dir.mkdir()
    clause_map = _write_custom_clause_map(caller_dir / "rel_clause.yaml")
    monkeypatch.chdir(caller_dir)

    captured: dict[str, object] = {}

    class FakeProc:
        pid = 99999

        def __init__(self, command, *, cwd, env, start_new_session):
            captured["command"] = list(command)
            captured["cwd"] = cwd

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(tardigrade_cli.subprocess, "Popen", FakeProc)
    rc = tardigrade_cli.main(
        [
            "audit",
            "--profile",
            str(EXAMPLE_PROFILE),
            "--output",
            "rel_out.json",
            "--junit",
            "rel_out.xml",
            "--sarif=rel_out.sarif",
            "--html",
            "rel_out.html",
            "--robot-suite",
            "rel_suite.robot",
            "--renode-remote-server-dir",
            "rel_srv",
            "--fuzz-crash-dir",
            "rel_crashes",
            "--authorization-review-trace",
            "rel_trace1.json",
            "--trace=rel_trace2.json",
            "--reuse-calibration",
            "rel_cal.json",
            "--clause-map",
            clause_map.name,
            "--resume-state-search",
            "rel_ckpt.json",
            "--corpus",
            "rel_corpus.yaml",
            "--corpus-output",
            "rel_corpus_out.yaml",
            "--results-dir",
            "rel_results",
            "--initial-state",
            "nominal_state_name",
        ]
    )
    assert rc == 0
    assert captured["cwd"] == str(ROOT)
    cmd = captured["command"]
    assert isinstance(cmd, list)

    def _opt_vals(flag: str) -> list[str]:
        vals: list[str] = []
        for idx, tok in enumerate(cmd):
            if tok == flag and idx + 1 < len(cmd):
                vals.append(cmd[idx + 1])
            elif tok.startswith(flag + "="):
                vals.append(tok.split("=", 1)[1])
        return vals

    expected_under_caller = {
        "--output": "rel_out.json",
        "--junit": "rel_out.xml",
        "--sarif": "rel_out.sarif",
        "--html": "rel_out.html",
        "--robot-suite": "rel_suite.robot",
        "--renode-remote-server-dir": "rel_srv",
        "--fuzz-crash-dir": "rel_crashes",
        "--authorization-review-trace": "rel_trace1.json",
        "--trace": "rel_trace2.json",
        "--reuse-calibration": "rel_cal.json",
        "--clause-map": clause_map.name,
        "--resume-state-search": "rel_ckpt.json",
        "--corpus": "rel_corpus.yaml",
        "--corpus-output": "rel_corpus_out.yaml",
        "--results-dir": "rel_results",
    }
    for flag, rel_name in expected_under_caller.items():
        vals = _opt_vals(flag)
        assert vals, f"Expected forwarded {flag} in {cmd}"
        resolved = Path(vals[0])
        assert resolved.is_absolute(), f"{flag} not absolute: {vals[0]}"
        assert resolved == (caller_dir / rel_name).resolve(), (
            f"{flag} resolved to {resolved}, expected {(caller_dir / rel_name).resolve()}"
        )

    # --initial-state is a state identifier name, NOT a filesystem path.
    assert _opt_vals("--initial-state") == ["nominal_state_name"]


def test_item331_junit_written_beside_output_from_external_caller_dir(
    tmp_path: Path,
) -> None:
    caller_dir = tmp_path / "caller_run"
    caller_dir.mkdir()
    runner = _write_fake_state_mode_runner(tmp_path / "fake_renode.py", mode="pass")
    proc = _run_cli(
        [
            "audit",
            "--profile",
            str(EXAMPLE_PROFILE),
            "--renode-test",
            str(runner),
            "--quick",
            "--output",
            "rel.json",
            "--junit",
            "rel.xml",
            "--html",
            "rel.html",
        ],
        cwd=caller_dir,
    )
    assert proc.returncode == 0, proc.stderr
    assert (caller_dir / "rel.json").is_file()
    assert (caller_dir / "rel.xml").is_file()
    assert (caller_dir / "rel.html").is_file()
    assert not (ROOT / "rel.xml").exists()
    assert not (ROOT / "rel.html").exists()


def test_item331_duplicate_output_and_junit_refused_through_tardigrade_audit(
    tmp_path: Path,
) -> None:
    caller_dir = tmp_path / "dup_caller"
    caller_dir.mkdir()
    proc = _run_cli(
        [
            "audit",
            "--profile",
            str(EXAMPLE_PROFILE),
            "--output",
            "same.json",
            "--junit",
            "same.json",
        ],
        cwd=caller_dir,
    )
    assert proc.returncode == 2
    assert "--junit must have a distinct output path" in proc.stderr
    assert "tardigrade audit: error:" in proc.stderr


# ---------------------------------------------------------------------------
# Items 302 & 332: tardigrade report suffix refusal, mode matrix, clause-map
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("suffix", [".xml", ".sarif", ".json"])
def test_item302_report_output_refuses_non_html_suffixes(
    tmp_path: Path, suffix: str
) -> None:
    report_json = _write_minimal_audit_report(tmp_path / "audit.json")
    bad_out = tmp_path / f"out{suffix}"
    proc = _run_cli(["report", "--input", str(report_json), "--output", str(bad_out)])
    assert proc.returncode == 2
    assert not bad_out.exists()
    assert "--junit" in proc.stderr and "--sarif" in proc.stderr and "--html" in proc.stderr
    assert "tardigrade report: error:" in proc.stderr


def test_item302_report_format_flags_write_expected_formats(tmp_path: Path) -> None:
    junit_path = tmp_path / "out.xml"
    sarif_path = tmp_path / "out.sarif"
    html_path = tmp_path / "out.html"
    proc = _run_cli(
        [
            "report",
            str(EXAMPLE_REPORT),
            "--junit",
            str(junit_path),
            "--sarif",
            str(sarif_path),
            "--html",
            str(html_path),
        ]
    )
    assert proc.returncode == 0, proc.stderr
    assert junit_path.read_text(encoding="utf-8").lstrip().startswith("<testsuites")
    sarif_obj = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif_obj["version"] == "2.1.0"
    assert html_path.read_text(encoding="utf-8").lstrip().lower().startswith("<!doctype html>")


@pytest.mark.parametrize(
    ("mode_name", "extra_args"),
    [
        ("output_html", ["--output", "{out}.html"]),
        ("junit_sarif_html", ["--html", "{out}.html"]),
        ("markdown_summary", ["--markdown-summary"]),
        ("rejudge", ["--rejudge", "--profile", str(EXAMPLE_PROFILE), "--output", "{out}.json"]),
    ],
)
def test_item302_and_304_report_missing_input_exits_2_without_traceback(
    tmp_path: Path, mode_name: str, extra_args: list[str]
) -> None:
    missing = tmp_path / "does_not_exist.json"
    formatted = [arg.format(out=str(tmp_path / f"res_{mode_name}")) for arg in extra_args]
    proc = _run_cli(["report", str(missing), *formatted])
    assert proc.returncode == 2
    assert "Traceback" not in proc.stderr
    assert "tardigrade report:" in proc.stderr


@pytest.mark.parametrize(
    ("mode_args", "ignored_args", "expected_opt"),
    [
        # --rejudge ignores --elf, --clause-map, --fail-on-error
        (["--rejudge", "--profile", "{profile}", "--output", "{out}.json"], ["--elf", "{elf}"], "--elf"),
        (["--rejudge", "--profile", "{profile}", "--output", "{out}.json"], ["--clause-map", "{cmap}"], "--clause-map"),
        (["--rejudge", "--profile", "{profile}", "--output", "{out}.json"], ["--fail-on-error"], "--fail-on-error"),
        # --markdown-summary ignores --profile, --repo-root, --elf, --clause-map, rejudge policy flags
        (["--markdown-summary"], ["--profile", "{profile}"], "--profile"),
        (["--markdown-summary"], ["--repo-root", "{root}"], "--repo-root"),
        (["--markdown-summary"], ["--elf", "{elf}"], "--elf"),
        (["--markdown-summary"], ["--clause-map", "{cmap}"], "--clause-map"),
        (["--markdown-summary"], ["--fail-on-unclassified-findings"], "--fail-on-unclassified-findings"),
        (["--markdown-summary"], ["--require-complete-state-search"], "--require-complete-state-search"),
        (["--markdown-summary"], ["--allow-empty-corpus"], "--allow-empty-corpus"),
        (["--markdown-summary"], ["--require-expected-points"], "--require-expected-points"),
        # --junit/--sarif/--html ignores --fail-on-error and rejudge policy flags
        (["--html", "{out}.html"], ["--fail-on-error"], "--fail-on-error"),
        (["--html", "{out}.html"], ["--fail-on-unclassified-findings"], "--fail-on-unclassified-findings"),
        (["--html", "{out}.html"], ["--require-complete-state-search"], "--require-complete-state-search"),
        (["--html", "{out}.html"], ["--allow-empty-corpus"], "--allow-empty-corpus"),
        (["--html", "{out}.html"], ["--require-expected-points"], "--require-expected-points"),
        # default --output HTML ignores --profile, --repo-root, --elf, --fail-on-error, rejudge policy flags
        (["--output", "{out}.html"], ["--profile", "{profile}"], "--profile"),
        (["--output", "{out}.html"], ["--repo-root", "{root}"], "--repo-root"),
        (["--output", "{out}.html"], ["--elf", "{elf}"], "--elf"),
        (["--output", "{out}.html"], ["--fail-on-error"], "--fail-on-error"),
        (["--output", "{out}.html"], ["--fail-on-unclassified-findings"], "--fail-on-unclassified-findings"),
        (["--output", "{out}.html"], ["--require-complete-state-search"], "--require-complete-state-search"),
        (["--output", "{out}.html"], ["--allow-empty-corpus"], "--allow-empty-corpus"),
        (["--output", "{out}.html"], ["--require-expected-points"], "--require-expected-points"),
    ],
)
def test_item332_report_refuses_ignored_options_for_each_mode(
    tmp_path: Path,
    mode_args: list[str],
    ignored_args: list[str],
    expected_opt: str,
) -> None:
    report_json = _write_minimal_audit_report(tmp_path / "r.json")
    cmap = _write_custom_clause_map(tmp_path / "map.yaml")
    subs = {
        "profile": str(EXAMPLE_PROFILE),
        "out": str(tmp_path / "out"),
        "elf": str(tmp_path / "fake.elf"),
        "cmap": str(cmap),
        "root": str(ROOT),
    }
    argv = [
        "report",
        str(report_json),
        *(a.format(**subs) for a in mode_args),
        *(a.format(**subs) for a in ignored_args),
    ]
    proc = _run_cli(argv)
    assert proc.returncode == 2
    assert expected_opt in proc.stderr
    assert "tardigrade report: error:" in proc.stderr


def test_item332_report_html_and_output_with_clause_map_match_identically_and_accept_positionals(
    tmp_path: Path,
) -> None:
    report_json = _write_minimal_audit_report(tmp_path / "audit.json")
    cmap = _write_custom_clause_map(tmp_path / "custom_map.yaml")
    via_html = tmp_path / "via_html.html"
    via_output = tmp_path / "via_output.html"

    p1 = _run_cli(
        ["report", str(report_json), "--html", str(via_html), "--clause-map", str(cmap)]
    )
    p2 = _run_cli(
        ["report", str(report_json), "--output", str(via_output), "--clause-map", str(cmap)]
    )
    assert p1.returncode == 0, p1.stderr
    assert p2.returncode == 0, p2.stderr
    html1 = via_html.read_text(encoding="utf-8")
    html2 = via_output.read_text(encoding="utf-8")
    assert "Custom mapped power-loss clause" in html1
    assert html1 == html2


# ---------------------------------------------------------------------------
# Item 333: Usage errors name owning subcommand, suggest close audit flags,
#           and reject abbreviated flags
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("subcmd_args", "expected_prog"),
    [
        (["doctor", "--bogus"], "tardigrade doctor"),
        (["check", "--profile", str(EXAMPLE_PROFILE), "--bogus"], "tardigrade check"),
        (
            [
                "init",
                "--bootloader",
                "a.elf",
                "--primary",
                "p.bin",
                "--update",
                "u.bin",
                "--output",
                "o.yaml",
                "--bogus",
            ],
            "tardigrade init",
        ),
        (["audit", "--profile", str(EXAMPLE_PROFILE), "--output", "o.json", "--bogus"], "tardigrade audit"),
        (["demo", "--bogus"], "tardigrade demo"),
        (
            [
                "bisect",
                "--repo",
                ".",
                "--good",
                "a",
                "--bad",
                "b",
                "--build",
                "true",
                "--profile",
                "p.yaml",
                "--point",
                "w0",
                "--state-dir",
                "s",
                "--bogus",
            ],
            "tardigrade bisect",
        ),
        (["report", "--bogus"], "tardigrade report"),
        (["merge-state-search", "a.json", "--output", "m.json", "--bogus"], "tardigrade merge-state-search"),
        (["corpus", "ids", "--bogus"], "tardigrade corpus ids"),
        (["corpus", "merge", "d.yaml", "--bogus"], "tardigrade corpus merge"),
        (["corpus", "publish-shard", "d.yaml", "--bogus"], "tardigrade corpus publish-shard"),
        (
            [
                "corpus",
                "supersede",
                "--working",
                "w.yaml",
                "--entry",
                "e1",
                "--by-keys",
                "[]",
                "--reason",
                "r",
                "--bogus",
            ],
            "tardigrade corpus supersede",
        ),
        (["debug", "--bogus"], "tardigrade debug"),
        (["export-repro", "--bogus"], "tardigrade export-repro"),
        (["perf", "analyze", "--audit-report", "r.json", "--bogus"], "tardigrade perf analyze"),
        (["perf", "check", "--audit-report", "r.json", "--budget", "b.json", "--bogus"], "tardigrade perf check"),
    ],
)
def test_item333_unknown_flag_names_owning_subcommand(
    subcmd_args: list[str], expected_prog: str
) -> None:
    proc = _run_cli(subcmd_args)
    assert proc.returncode == 2
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert lines[0].startswith(f"usage: {expected_prog}"), proc.stderr
    assert lines[-1].startswith(f"{expected_prog}: error: unrecognized arguments: --bogus"), proc.stderr


def test_item333_audit_typo_suggests_close_match_and_bad_values_name_subcommand(
    tmp_path: Path,
) -> None:
    proc = _run_cli(
        ["audit", "--profile", str(EXAMPLE_PROFILE), "--output", str(tmp_path / "o.json"), "--quik"]
    )
    assert proc.returncode == 2
    assert "tardigrade audit: error:" in proc.stderr
    assert "did you mean --quick?" in proc.stderr

    proc_workers = _run_cli(
        ["audit", "--profile", str(EXAMPLE_PROFILE), "--output", str(tmp_path / "o.json"), "--workers", "0"]
    )
    assert proc_workers.returncode == 2
    assert "tardigrade audit: error:" in proc_workers.stderr
    assert "audit_bootloader.py" not in proc_workers.stderr

    proc_demo = _run_cli(["demo", "--workers", "3"])
    assert proc_demo.returncode == 2
    assert "tardigrade demo: error: --workers must be 1 or 2" in proc_demo.stderr

    proc_report = _run_cli(["report"])
    assert proc_report.returncode == 2
    assert "tardigrade report: error:" in proc_report.stderr

    proc_corpus = _run_cli(["corpus", "merge", str(tmp_path / "d.delta.yaml")])
    assert proc_corpus.returncode == 2
    assert "tardigrade corpus merge:" in proc_corpus.stderr

    proc_perf = _run_cli(["perf", "check", "--budget", str(tmp_path / "b.json")])
    assert proc_perf.returncode == 2
    assert "usage: tardigrade perf check" in proc_perf.stderr
    assert "tardigrade perf check: error:" in proc_perf.stderr

    # Abbreviated flags are refused on perf, debug_point, and export_repro.
    proc_abbrev = _run_cli(["perf", "analyze", "--audit", str(tmp_path / "r.json")])
    assert proc_abbrev.returncode == 2
    assert "tardigrade perf analyze: error:" in proc_abbrev.stderr
    assert "--audit-report" in proc_abbrev.stderr
    proc_abbrev_opt = _run_cli(
        ["perf", "analyze", "--audit-report", str(tmp_path / "r.json"), "--out", str(tmp_path / "o.json")]
    )
    assert proc_abbrev_opt.returncode == 2
    assert "unrecognized arguments: --out" in proc_abbrev_opt.stderr

    assert debug_point.build_arg_parser().allow_abbrev is False
    assert export_repro.build_arg_parser().allow_abbrev is False

    # bisect names only the non-positive option.
    bisect_base = [
        "bisect",
        "--repo",
        str(ROOT),
        "--good",
        "HEAD",
        "--bad",
        "HEAD",
        "--build",
        "true",
        "--profile",
        str(EXAMPLE_PROFILE),
        "--point",
        "w0",
        "--state-dir",
        str(tmp_path / "bs"),
    ]
    p_rep = _run_cli([*bisect_base, "--repeat", "0"])
    assert p_rep.returncode == 2
    assert "--repeat must be positive" in p_rep.stderr
    assert "--timeout" not in p_rep.stderr

    p_to = _run_cli([*bisect_base, "--timeout", "0"])
    assert p_to.returncode == 2
    assert "--timeout must be positive" in p_to.stderr
    assert "--repeat" not in p_to.stderr


# ---------------------------------------------------------------------------
# Item 336: Deprecated aliases warn, float --timeout, unified --workers
# ---------------------------------------------------------------------------


def test_item336_deprecated_aliases_still_work_and_emit_warnings(
    tmp_path: Path, capsys
) -> None:
    # corpus --report deprecated alias -> --summary
    delta_missing = tmp_path / "missing.delta.yaml"
    summary_path = tmp_path / "sum.json"
    p_corpus = _run_cli(
        [
            "corpus",
            "merge",
            str(delta_missing),
            "--output",
            str(tmp_path / "out.yaml"),
            "--report",
            str(summary_path),
        ]
    )
    assert p_corpus.returncode == 1
    assert "--report is deprecated" in p_corpus.stderr
    assert "--summary" in p_corpus.stderr
    assert summary_path.is_file()

    # debug_point --sarif and --input deprecated aliases -> --report
    dbg_parser = debug_point.build_arg_parser(prog="tardigrade debug")
    ns_sarif = dbg_parser.parse_args(["--sarif", str(EXAMPLE_REPORT)])
    assert ns_sarif.report == EXAMPLE_REPORT
    err = capsys.readouterr().err
    assert "--sarif is deprecated" in err and "--report" in err

    ns_input = dbg_parser.parse_args(["--input", str(EXAMPLE_REPORT)])
    assert ns_input.report == EXAMPLE_REPORT
    err = capsys.readouterr().err
    assert "--input is deprecated" in err and "--report" in err

    # export_repro --sarif deprecated alias -> --report
    exp_parser = export_repro.build_arg_parser(prog="tardigrade export-repro")
    ns_exp = exp_parser.parse_args(["--sarif", str(EXAMPLE_REPORT)])
    assert ns_exp.report == EXAMPLE_REPORT
    err = capsys.readouterr().err
    assert "--sarif is deprecated" in err and "--report" in err

    # check_repro_bundle compile --json-output canonical and --json deprecated alias
    crb_parser = check_repro_bundle.build_arg_parser()
    ns_canon = crb_parser.parse_args(["compile", "--json-output", "res.json"])
    assert ns_canon.json_output == "res.json"
    assert capsys.readouterr().err == ""

    ns_dep = crb_parser.parse_args(["compile", "--json", "res2.json"])
    assert ns_dep.json_output == "res2.json"
    err = capsys.readouterr().err
    assert "--json is deprecated" in err and "--json-output" in err


def test_item336_float_timeout_and_unified_workers_parsing(
    tmp_path: Path, monkeypatch
) -> None:
    # Float --timeout accepted by tardigrade audit (forwarded without crashing)
    captured = {}

    class FakeProc:
        pid = 123

        def __init__(self, command, *, cwd, env, start_new_session):
            captured["command"] = list(command)

        def wait(self, timeout=None):
            captured["timeout"] = timeout
            return 0

    monkeypatch.setattr(tardigrade_cli.subprocess, "Popen", FakeProc)
    rc = tardigrade_cli.main(
        [
            "audit",
            "--profile",
            str(EXAMPLE_PROFILE),
            "--output",
            str(tmp_path / "a.json"),
            "--timeout",
            "1.5",
        ]
    )
    assert rc == 0
    assert captured["timeout"] == pytest.approx(1.5)
    assert "--sweep-deadline-s" in captured["command"]
    assert "1.5" in captured["command"]

    # Float --timeout accepted by debug_point and export_repro parsers
    assert debug_point.build_arg_parser().parse_args(["--timeout", "2.5"]).timeout == pytest.approx(2.5)
    assert export_repro.build_arg_parser().parse_args(["--timeout", "2.5"]).timeout == pytest.approx(2.5)

    # self_test.py and run_scenario.py accept N|auto|profile (and 0 -> profile in run_scenario)
    for val, expected in [("1", "1"), ("4", "4"), ("auto", "auto"), ("profile", "profile")]:
        assert self_test._parse_workers_option(val) == expected
    assert run_scenario._parse_workers_option("0") == "profile"
    assert run_scenario._parse_workers_option("profile") == "profile"
    assert run_scenario._parse_workers_option("auto") == "auto"
    assert run_scenario._parse_workers_option("3") == "3"
    args_scen = run_scenario.parse_args(
        ["--scenario", "s.yaml", "--output", "o.json", "--workers", "auto"]
    )
    assert args_scen.workers == "auto"


# ---------------------------------------------------------------------------
# Items 304 & 337: Separated exit codes (0/1/2/3/124) and --timeout behavior
# ---------------------------------------------------------------------------


def test_item304_exit_code_matrix_and_stdout_modes(tmp_path: Path) -> None:
    # 1. Missing profile file -> exit 2, PROFILE ERROR, NO --keep-run-artifacts advice
    out_missing = tmp_path / "missing_out.json"
    p_missing = _run_cli(
        ["audit", "--profile", str(tmp_path / "no_such_profile.yaml"), "--output", str(out_missing)]
    )
    assert p_missing.returncode == 2
    assert "PROFILE ERROR:" in p_missing.stderr
    assert "INFRASTRUCTURE FAILURE" not in p_missing.stderr
    assert "--keep-run-artifacts" not in p_missing.stderr
    assert not out_missing.exists()

    # 2. PASS audit -> exit 0, stdout prints Verdict: and Report:
    pass_runner = _write_fake_state_mode_runner(tmp_path / "pass_runner.py", mode="pass")
    out_pass = tmp_path / "pass.json"
    p_pass = _run_cli(
        [
            "audit",
            "--profile",
            str(EXAMPLE_PROFILE),
            "--renode-test",
            str(pass_runner),
            "--quick",
            "--output",
            str(out_pass),
        ]
    )
    assert p_pass.returncode == 0, p_pass.stderr
    assert "Verdict: PASS" in p_pass.stdout
    assert f"Report: {out_pass.resolve()}" in p_pass.stdout

    # --summary-json prints JSON block to stdout
    out_sjson = tmp_path / "pass_sjson.json"
    p_sjson = _run_cli(
        [
            "audit",
            "--profile",
            str(EXAMPLE_PROFILE),
            "--renode-test",
            str(pass_runner),
            "--quick",
            "--summary-json",
            "--output",
            str(out_sjson),
        ]
    )
    assert p_sjson.returncode == 0, p_sjson.stderr
    parsed_stdout = json.loads(p_sjson.stdout)
    assert parsed_stdout["verdict"].startswith("PASS")

    # 3. Clean expectation FAIL -> exit 1; with --no-assert-verdict -> exit 0
    fail_runner = _write_fake_state_mode_runner(tmp_path / "fail_runner.py", mode="fail_expect")
    out_fail = tmp_path / "fail.json"
    p_fail = _run_cli(
        [
            "audit",
            "--profile",
            str(EXAMPLE_PROFILE),
            "--renode-test",
            str(fail_runner),
            "--quick",
            "--output",
            str(out_fail),
        ]
    )
    assert p_fail.returncode == 1, p_fail.stderr
    assert out_fail.is_file()

    out_fail_noassert = tmp_path / "fail_noassert.json"
    p_fail_noassert = _run_cli(
        [
            "audit",
            "--profile",
            str(EXAMPLE_PROFILE),
            "--renode-test",
            str(fail_runner),
            "--quick",
            "--no-assert-verdict",
            "--output",
            str(out_fail_noassert),
        ]
    )
    assert p_fail_noassert.returncode == 0, p_fail_noassert.stderr

    # 4. Runner failure on first call -> exit 3, INFRASTRUCTURE FAILURE:
    crash_runner = _write_fake_state_mode_runner(tmp_path / "crash_runner.py", mode="fail_first")
    out_crash = tmp_path / "crash.json"
    p_crash = _run_cli(
        [
            "audit",
            "--profile",
            str(EXAMPLE_PROFILE),
            "--renode-test",
            str(crash_runner),
            "--quick",
            "--output",
            str(out_crash),
        ]
    )
    assert p_crash.returncode == 3, p_crash.stderr
    assert "INFRASTRUCTURE FAILURE:" in p_crash.stderr

    # 5. Clean control outcome differs -> exit 3, CLEAN CONTROL FAILED: (not INFRASTRUCTURE FAILURE)
    ctrl_fail_runner = _write_fake_state_mode_runner(
        tmp_path / "ctrl_fail_runner.py", mode="clean_control_fail"
    )
    out_ctrl_fail = tmp_path / "ctrl_fail.json"
    p_ctrl_fail = _run_cli(
        [
            "audit",
            "--profile",
            str(EXAMPLE_PROFILE),
            "--renode-test",
            str(ctrl_fail_runner),
            "--quick",
            "--output",
            str(out_ctrl_fail),
        ]
    )
    assert p_ctrl_fail.returncode == 3, p_ctrl_fail.stderr
    assert "CLEAN CONTROL FAILED:" in p_ctrl_fail.stderr
    assert "INFRASTRUCTURE FAILURE:" not in p_ctrl_fail.stderr
    assert out_ctrl_fail.is_file()

    # 6. Runner errors after clean control -> exit 3 (incomplete evidence), report written
    post_ctrl_runner = _write_fake_state_mode_runner(
        tmp_path / "post_ctrl_runner.py", mode="fail_after_control"
    )
    out_post_ctrl = tmp_path / "post_ctrl.json"
    p_post_ctrl = _run_cli(
        [
            "audit",
            "--profile",
            str(EXAMPLE_PROFILE),
            "--renode-test",
            str(post_ctrl_runner),
            "--quick",
            "--output",
            str(out_post_ctrl),
        ]
    )
    assert p_post_ctrl.returncode == 3, p_post_ctrl.stderr
    assert out_post_ctrl.is_file()
    rep = json.loads(out_post_ctrl.read_text(encoding="utf-8"))
    assert rep["summary"]["verdict_status"] == "error"


def test_item337_timeout_forwards_sweep_deadline_and_hard_kills_with_124(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    # Case A: child honors --sweep-deadline-s, writes report, exits with audit status (3).
    out_graceful = tmp_path / "graceful.json"
    seen_cmd: list[str] = []

    class GracefulChild:
        pid = 22222

        def __init__(self, command, *, cwd, env, start_new_session):
            seen_cmd.extend(command)
            out_graceful.write_text('{"verdict": "FAIL — campaign incomplete"}', encoding="utf-8")

        def wait(self, timeout=None):
            return 3

    monkeypatch.setattr(tardigrade_cli.subprocess, "Popen", GracefulChild)
    rc_graceful = tardigrade_cli.run_audit(
        EXAMPLE_PROFILE,
        out_graceful,
        "renode-test",
        timeout=20.0,
    )
    assert rc_graceful == 3
    assert out_graceful.is_file()
    assert "--sweep-deadline-s" in seen_cmd
    assert seen_cmd[seen_cmd.index("--sweep-deadline-s") + 1] == "20"
    assert "--sweep-deadline-reserve-s" in seen_cmd
    assert seen_cmd[seen_cmd.index("--sweep-deadline-reserve-s") + 1] == "5"

    # Case B: child ignores --sweep-deadline-s -> parent hard-kills, exits 124,
    # prints 'audit exceeded ...; no report written' and never prints 'interrupted;'.
    out_killed = tmp_path / "killed.json"
    monkeypatch.undo()
    sleeper = tmp_path / "slow_renode.py"
    sleeper.write_text(
        f"#!{sys.executable}\nimport threading\nthreading.Event().wait(120)\n",
        encoding="utf-8",
    )
    sleeper.chmod(0o755)
    proc = _run_cli(
        [
            "audit",
            "--profile",
            str(EXAMPLE_PROFILE),
            "--renode-test",
            str(sleeper),
            "--quick",
            "--timeout",
            "2",
            "--output",
            str(out_killed),
        ],
    )
    assert proc.returncode == 124
    assert "audit exceeded 2s; no report written" in proc.stderr
    assert "interrupted;" not in proc.stderr
    assert not out_killed.exists()


def test_item337_corpus_missing_input_statuses(tmp_path: Path) -> None:
    missing = tmp_path / "missing.yaml"
    summary = tmp_path / "merge_summary.json"
    p_merge = _run_cli(
        [
            "corpus",
            "merge",
            str(missing),
            "--output",
            str(tmp_path / "merged.yaml"),
            "--summary",
            str(summary),
        ]
    )
    assert p_merge.returncode == 1
    assert summary.is_file()
    assert json.loads(summary.read_text(encoding="utf-8"))["refused"][0]["rule"] == "invalid_delta"

    p_ids = _run_cli(["corpus", "ids", "--corpus", str(missing)])
    assert p_ids.returncode == 2
    assert "tardigrade corpus ids:" in p_ids.stderr

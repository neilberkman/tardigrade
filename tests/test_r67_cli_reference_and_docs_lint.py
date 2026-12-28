"""Acceptance tests for Round 67 item 330 (CLI reference, help invariants, docs lint) and item 336 (option-role check)."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_bootloader  # noqa: E402
import check_repro_bundle  # noqa: E402
import cli_option_specs  # noqa: E402
import debug_point  # noqa: E402
import env_options  # noqa: E402
import export_repro  # noqa: E402
import fault_plan  # noqa: E402
import generate_cli_reference  # noqa: E402
import markdown_summary  # noqa: E402
import performance_budget  # noqa: E402
import profile_loader  # noqa: E402
import render_results_html  # noqa: E402
import report_formats  # noqa: E402
import run_demo  # noqa: E402
from tardigrade import cli as tardigrade_cli  # noqa: E402


def _run_cli(args: list[str], *, env_override: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    if env_override:
        env.update(env_override)
    return subprocess.run(
        [sys.executable, "-m", "tardigrade.cli", *args],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_generated_cli_reference_is_up_to_date_and_env_independent() -> None:
    ok, messages = generate_cli_reference.check_or_write(write=False)
    assert ok, "\n".join(messages)

    # CLI check succeeds even when RENODE_TEST is customized in the environment.
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    env["RENODE_TEST"] = "/custom/path/to/renode-test"
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS / "generate_cli_reference.py"), "--check"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout

    ref_text = (ROOT / "docs" / "cli-reference.md").read_text(encoding="utf-8")
    # All 12 subcommands present
    for subcmd in (
        "doctor",
        "check",
        "init",
        "audit",
        "demo",
        "bisect",
        "report",
        "merge-state-search",
        "corpus",
        "debug",
        "export-repro",
        "perf",
    ):
        assert f"`tardigrade {subcmd}`" in ref_text

    # All 13 previously undocumented audit_bootloader.py options are in the reference
    for flag in (
        "--clause-map",
        "--control-budget-s",
        "--debug",
        "--evaluation-mode",
        "--full-first-cut-states",
        "--keep-run-artifacts",
        "--max-batch-points",
        "--results-dir",
        "--robot-var",
        "--summary-json",
        "--sweep-deadline-reserve-s",
        "--sweep-deadline-s",
        "--target-revision",
    ):
        assert f"`{flag}`" in ref_text

    # Every declared environment variable in env_options.py appears in the generated reference
    for opt in env_options.ENV_OPTIONS:
        assert f"`{opt.name}`" in ref_text

    # README, docs/installed-command.md, and docs/index.md link docs/cli-reference.md
    readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "docs/cli-reference.md" in readme_text
    for subcmd in (
        "doctor",
        "check",
        "init",
        "audit",
        "report",
        "merge-state-search",
        "corpus",
        "demo",
        "bisect",
        "debug",
        "export-repro",
        "perf",
    ):
        assert f"`{subcmd}`" in readme_text
    assert "cli-reference.md" in (ROOT / "docs" / "installed-command.md").read_text(encoding="utf-8")
    assert "cli-reference.md" in (ROOT / "docs" / "index.md").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("guide", "command"),
    [
        ("installed-command.md", "check"),
        ("installed-command.md", "audit"),
        ("installed-command.md", "report"),
        ("installed-command.md", "debug"),
        ("installed-command.md", "corpus publish-shard"),
        ("report-formats.md", "report"),
        ("writing-profiles.md", "audit"),
    ],
)
def test_guides_link_to_generated_command_options(guide: str, command: str) -> None:
    text = (ROOT / "docs" / guide).read_text(encoding="utf-8")
    anchor = generate_cli_reference._anchor(f"tardigrade {command}")
    assert f"](cli-reference.md#{anchor})" in text
    assert f"## `tardigrade {command}`" in generate_cli_reference.render_cli_reference()


def test_every_tardigrade_parser_has_help_no_abbrev_and_tardigrade_prog() -> None:
    parsers = generate_cli_reference.collect_tardigrade_parsers()
    assert len(parsers) >= 20
    for label, parser in parsers:
        assert parser.allow_abbrev is False, f"{label}: allow_abbrev must be False"
        assert str(parser.prog).startswith("tardigrade"), f"{label}: unexpected prog {parser.prog!r}"
        for action in parser._actions:
            if isinstance(action, (argparse._HelpAction, argparse._SubParsersAction)):
                continue
            if action.help is argparse.SUPPRESS:
                continue
            names = ", ".join(action.option_strings) if action.option_strings else action.dest
            assert action.help and str(action.help).strip(), f"{label}: missing help on {names}"

    # All shadowed options between `tardigrade audit` and `audit_bootloader.py` must match verbatim.
    top = tardigrade_cli.build_arg_parser(runner="renode-test")
    audit_sub = top._subparsers_map["audit"]  # type: ignore[attr-defined]
    ab_parser = audit_bootloader.build_arg_parser(prog="tardigrade audit")
    cli_opts = {
        opt: action.help
        for action in audit_sub._actions
        for opt in action.option_strings
        if opt not in ("-h", "--help") and action.help is not argparse.SUPPRESS
    }
    ab_opts = {
        opt: action.help
        for action in ab_parser._actions
        for opt in action.option_strings
        if opt not in ("-h", "--help") and action.help is not argparse.SUPPRESS
    }
    shared = sorted(set(cli_opts) & set(ab_opts))
    assert shared == sorted(cli_option_specs.SHARED_AUDIT_OPTION_HELP)
    for opt in shared:
        assert cli_opts[opt] == ab_opts[opt], f"Shadowed option {opt} help drifted"


def test_audit_and_subcommand_help_accuracy_and_epilogs() -> None:
    # `tardigrade audit --help` must carry shared details, corrected help strings,
    # exit statuses, env vars, and must not break under bad env values.
    p = _run_cli(["audit", "--help"], env_override={"OTA_MAX_BATCH_POINTS": "not-an-int"})
    assert p.returncode == 0, p.stderr
    out = p.stdout
    out_norm = re.sub(r"\s+", " ", out)
    assert "docker://IMAGE" in out_norm
    assert "OTA_RENODE_CONTROL_TIMEOUT_S" in out_norm
    assert "overrides the profile's corpus.path" in out_norm
    assert "first and last cut of every selected operation kind" in out_norm
    assert "Stop before this fault point (exclusive; default: max_writes)." in out_norm
    assert "Last fault point to test" not in out_norm
    assert "Overrides profile fault_sweep.evaluation_mode" in out_norm
    assert "Overrides profile fault_sweep.progress_stall_timeout_s" in out_norm
    assert "<--results-dir, else <repo-root>/results>/audit_runs/" in out_norm
    assert "Exit statuses:" in out
    assert "Environment variables:" in out
    assert "run scripts/audit_bootloader.py --help" not in out

    # `tardigrade perf --help` and `tardigrade perf check --help` show `tardigrade perf` prog + exit statuses.
    p_perf = _run_cli(["perf", "--help"])
    assert p_perf.returncode == 0
    assert p_perf.stdout.startswith("usage: tardigrade perf")
    assert "Exit statuses:" in p_perf.stdout

    p_perf_check = _run_cli(["perf", "check", "--help"])
    assert p_perf_check.returncode == 0
    assert p_perf_check.stdout.startswith("usage: tardigrade perf check")
    assert "Exit statuses:" in p_perf_check.stdout

    # `./demo --help` includes environment variables and exit statuses.
    p_demo = subprocess.run(
        [str(ROOT / "demo"), "--help"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_demo.returncode == 0
    assert "Exit statuses:" in p_demo.stdout
    assert "TARDIGRADE_DEMO_IMAGE" in p_demo.stdout


def test_option_role_consistency_passes_and_rejects_input_output_conflict() -> None:
    live_parsers = generate_cli_reference.collect_all_role_checked_parsers()
    assert cli_option_specs.check_option_role_consistency(live_parsers) == []

    # Synthetic parser that declares `--report` as an output_path must fail against live parsers
    # where `--report` is an input_path.
    conflict_parser = argparse.ArgumentParser(prog="tardigrade synthetic", allow_abbrev=False)
    bad_report = conflict_parser.add_argument("--report", type=Path, help="Synthetic output report.")
    bad_report._tardigrade_role = "output_path"  # type: ignore[attr-defined]
    errs = cli_option_specs.check_option_role_consistency([*live_parsers, ("synthetic", conflict_parser)])
    assert any("--report" in err and "input_path" in err and "output_path" in err for err in errs), errs

    # Synthetic parser that declares `--json` as taking a value must fail against `flag` role.
    conflict_json = argparse.ArgumentParser(prog="tardigrade synthetic-json", allow_abbrev=False)
    bad_json = conflict_json.add_argument("--json", type=Path, help="Synthetic output path.")
    bad_json._tardigrade_role = "output_path"  # type: ignore[attr-defined]
    errs_json = cli_option_specs.check_option_role_consistency([*live_parsers, ("synthetic-json", conflict_json)])
    assert any("--json" in err and "flag" in err and "output_path" in err for err in errs_json), errs_json


def test_docs_cli_lint_subcommands_flags_and_fenced_commands() -> None:
    top = tardigrade_cli.build_arg_parser(runner="renode-test")
    perf = performance_budget._parser(prog="tardigrade perf")
    ab_parser = audit_bootloader.build_arg_parser(prog="tardigrade audit")

    subparsers_action = next(a for a in top._actions if isinstance(a, argparse._SubParsersAction))
    valid_top_subcmds = set(subparsers_action.choices.keys())

    # Build per-command valid option sets (including deprecated aliases that docs still mention).
    def _all_opts(parser: argparse.ArgumentParser) -> set[str]:
        opts: set[str] = set()
        for action in parser._actions:
            opts.update(action.option_strings)
        return opts

    cmd_valid_opts: dict[tuple[str, ...], set[str]] = {}
    for name, sub in subparsers_action.choices.items():
        if name == "perf":
            perf_sub = next(a for a in perf._actions if isinstance(a, argparse._SubParsersAction))
            perf_opts = _all_opts(perf)
            for pname, psub in perf_sub.choices.items():
                cmd_valid_opts[("perf", pname)] = _all_opts(psub)
                perf_opts |= _all_opts(psub)
            cmd_valid_opts[("perf",)] = perf_opts
        else:
            nested = next((a for a in sub._actions if isinstance(a, argparse._SubParsersAction)), None)
            if nested is not None:
                parent_opts = _all_opts(sub)
                for cname, csub in nested.choices.items():
                    cmd_valid_opts[(name, cname)] = _all_opts(csub)
                    parent_opts |= _all_opts(csub)
                cmd_valid_opts[(name,)] = parent_opts
            else:
                opts = _all_opts(sub)
                if name == "audit":
                    opts |= _all_opts(ab_parser)
                cmd_valid_opts[(name,)] = opts

    script_parsers: dict[str, argparse.ArgumentParser] = {
        "scripts/audit_bootloader.py": ab_parser,
        "scripts/debug_point.py": debug_point.build_arg_parser(),
        "scripts/export_repro.py": export_repro.build_arg_parser(),
        "scripts/run_demo.py": run_demo.build_arg_parser(),
        "scripts/report_formats.py": report_formats.build_arg_parser(),
        "scripts/render_results_html.py": render_results_html.build_arg_parser(),
        "scripts/markdown_summary.py": markdown_summary.build_arg_parser(),
        "scripts/performance_budget.py": perf,
        "scripts/check_repro_bundle.py": check_repro_bundle.build_arg_parser(),
    }

    def _parse_tardigrade(tokens: list[str]) -> str | None:
        if tokens[0] == "perf":
            _, unknown = perf.parse_known_args(tokens[1:])
            if unknown:
                return f"unrecognized perf args: {unknown}"
            return None
        args, unknown = top.parse_known_args(tokens)
        if args.command == "audit":
            if unknown:
                ab_parser.parse_args(["--profile", str(args.profile), "--output", str(args.output), *unknown])
        elif unknown:
            return f"unrecognized {args.command} args: {unknown}"
        return None

    docs = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
    # 1. Every backticked `tardigrade <word>` or shell line starting with `tardigrade <word>`
    #    must name a valid subcommand (and any inline `--flag` inside the same backtick command
    #    must exist on that command's parser).
    backtick_cmd_re = re.compile(r"`(tardigrade\s+[^`\n]+)`")
    same_line_cmd_re = re.compile(r"`tardigrade\s+([a-z][a-z0-9-]*)(?:\s+([a-z][a-z0-9-]*))?")
    same_line_flag_re = re.compile(r"`(--[a-z][a-z0-9-]*)`")
    flag_token_re = re.compile(r"(?<![\w-])(--[a-z][a-z0-9-]*)")
    invalid_subcmds: list[str] = []
    invalid_inline_flags: list[str] = []
    fenced_failures: list[str] = []
    fenced_checked = 0

    for doc_path in docs:
        rel = doc_path.relative_to(ROOT).as_posix()
        lines = doc_path.read_text(encoding="utf-8").splitlines()
        in_fence = False
        fence_lang = ""
        fence_buf: list[str] = []
        fence_start = 0

        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not in_fence:
                m_fence = re.match(r"^```([a-zA-Z0-9_-]*)\s*$", stripped)
                if m_fence:
                    in_fence = True
                    fence_lang = m_fence.group(1).lower()
                    fence_buf = []
                    fence_start = lineno + 1
                    continue

                # Check inline backticked `tardigrade ...` spans
                for m in backtick_cmd_re.finditer(line):
                    snippet = m.group(1).strip()
                    parts = snippet.split()
                    if len(parts) < 2:
                        continue
                    sub = parts[1].rstrip(":")
                    if sub.startswith(("<", "[", "-")) or sub in ("...",):
                        continue
                    if sub not in valid_top_subcmds:
                        invalid_subcmds.append(f"{rel}:{lineno}: `{snippet}` (unknown subcommand {sub!r})")
                        continue
                    # Determine valid option set for this command (including 2-level subcommand if present)
                    if len(parts) >= 3 and (sub, parts[2]) in cmd_valid_opts:
                        valid_flags = cmd_valid_opts[(sub, parts[2])]
                    else:
                        valid_flags = cmd_valid_opts[(sub,)]
                    for fm in flag_token_re.finditer(snippet):
                        flag = fm.group(1)
                        # Skip synthetic negative-example flags like --bogus / --quik if ever written
                        if flag in ("--help", "--version"):
                            continue
                        if flag not in valid_flags:
                            invalid_inline_flags.append(
                                f"{rel}:{lineno}: `{snippet}` uses unknown flag {flag!r} for `tardigrade {sub}`"
                            )

                # Check same-line backticked `--flag` mentions written after a `tardigrade <subcommand>`
                line_cmds = list(same_line_cmd_re.finditer(line))
                if line_cmds:
                    for fm in same_line_flag_re.finditer(line):
                        flag = fm.group(1)
                        if flag in ("--help", "--version"):
                            continue
                        preceding = [c for c in line_cmds if c.start() < fm.start()]
                        if not preceding:
                            continue
                        cmd_m = preceding[-1]
                        sub1, sub2 = cmd_m.group(1), cmd_m.group(2)
                        if (sub1,) not in cmd_valid_opts:
                            continue
                        cmd_key = (sub1, sub2) if (sub2 and (sub1, sub2) in cmd_valid_opts) else (sub1,)
                        if flag not in cmd_valid_opts[cmd_key]:
                            invalid_inline_flags.append(
                                f"{rel}:{lineno}: flag {flag!r} after `tardigrade {' '.join(cmd_key)}` is not in that command's parser"
                            )
            else:
                if stripped.startswith("```"):
                    in_fence = False
                    if fence_lang in ("bash", "sh", "shell", "console"):
                        joined: list[str] = []
                        cur = ""
                        for raw_l in fence_buf:
                            s = raw_l.strip()
                            if not s or s.startswith("#"):
                                if cur:
                                    joined.append(cur)
                                    cur = ""
                                continue
                            if s.endswith("\\"):
                                cur = f"{cur} {s[:-1].strip()}".strip()
                            else:
                                cur = f"{cur} {s}".strip() if cur else s
                                joined.append(cur)
                                cur = ""
                        if cur:
                            joined.append(cur)
                        for cmd in joined:
                            clean = re.sub(r"^\$\s*", "", cmd)
                            for seg in re.split(r"\s*(?:&&|;|\|)\s*", clean):
                                seg = seg.strip()
                                try:
                                    toks = shlex.split(seg, comments=True)
                                except ValueError:
                                    continue
                                while toks and re.match(r"^[A-Z_][A-Z0-9_]*=", toks[0]):
                                    toks = toks[1:]
                                if not toks or "..." in toks:
                                    continue
                                if toks[0] == "docker" and "run" in toks:
                                    for i, tok in enumerate(toks):
                                        if tok in ("tardigrade", "python3", "python"):
                                            toks = toks[i:]
                                            break
                                if toks[0] == "tardigrade":
                                    if len(toks) < 2 or toks[1].startswith("<") or "--help" in toks or "-h" in toks:
                                        continue
                                    fenced_checked += 1
                                    try:
                                        err = _parse_tardigrade(toks[1:])
                                        if err:
                                            fenced_failures.append(f"{rel}:{fence_start}: {seg} -> {err}")
                                    except SystemExit as exc:
                                        fenced_failures.append(
                                            f"{rel}:{fence_start}: {seg} -> argparse exit {exc.code}"
                                        )
                                elif toks[0] in ("python", "python3") and len(toks) >= 2 and toks[1] in script_parsers:
                                    if "--help" in toks or "-h" in toks:
                                        continue
                                    fenced_checked += 1
                                    try:
                                        script_parsers[toks[1]].parse_args(toks[2:])
                                    except SystemExit as exc:
                                        fenced_failures.append(
                                            f"{rel}:{fence_start}: {seg} -> argparse exit {exc.code}"
                                        )
                else:
                    fence_buf.append(line)

    assert not invalid_subcmds, "Invalid tardigrade subcommands in docs:\n" + "\n".join(invalid_subcmds)
    assert not invalid_inline_flags, "Invalid flags in inline docs commands:\n" + "\n".join(invalid_inline_flags)
    assert not fenced_failures, "Fenced CLI commands failed to parse:\n" + "\n".join(fenced_failures)
    assert fenced_checked >= 70, f"Expected >=70 fenced CLI commands parsed, got {fenced_checked}"

    # Verify specific item 330 doc fixes remain intact
    assert "tardigrade merge-shards" not in (ROOT / "docs" / "writing-profiles.md").read_text(encoding="utf-8")
    gs_text = (ROOT / "docs" / "getting-started.md").read_text(encoding="utf-8")
    assert "19 power-loss points" in gs_text
    assert "tests 20 power-loss points" not in gs_text
    pt_text = (ROOT / "docs" / "performance-tuning.md").read_text(encoding="utf-8")
    assert "tardigrade-runner:1.17.1" in pt_text
    assert "\n  tardigrade audit --profile" not in pt_text


def test_fault_plan_start_1_end_20_plans_19_points() -> None:
    profile = profile_loader.load_profile(ROOT / "profiles" / "naive_bare_copy.yaml", repo_root=ROOT)
    cal = fault_plan.CalibrationInputs(max_writes=100, total_erases=0, trace_file=None)
    plan = fault_plan.build_fault_plan(
        profile,
        cal,
        quick=False,
        fault_step=1,
        fault_start=1,
        fault_end=20,
        repo_root=ROOT,
    )
    assert plan.fault_points == list(range(1, 20))
    assert len(plan.fault_points) == 19

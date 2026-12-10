# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 65 items 242, 250, and 252."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
for _p in (ROOT, SCRIPTS):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import audit_bootloader  # noqa: E402
import check_changelog_cli  # noqa: E402
import debug_point  # noqa: E402
import export_repro  # noqa: E402
import profile_loader  # noqa: E402
import report_formats  # noqa: E402
import run_scenario  # noqa: E402
import run_tracked_profiles  # noqa: E402
import sweep  # noqa: E402
import tardigrade.cli as tardigrade_cli  # noqa: E402


def _extract_fenced_blocks(doc_path: Path) -> list[tuple[int, str, str]]:
    text = doc_path.read_text(encoding="utf-8")
    blocks: list[tuple[int, str, str]] = []
    in_fence = False
    lang = ""
    start_line = 0
    buf: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        match = re.match(r"^```(\S*)", line.strip())
        if match:
            if not in_fence:
                in_fence = True
                lang = match.group(1).lower()
                start_line = lineno
                buf = []
            else:
                blocks.append((start_line, lang, "\n".join(buf)))
                in_fence = False
        elif in_fence:
            buf.append(line)
    return blocks


def _join_shell_continuations(block: str) -> list[str]:
    commands: list[str] = []
    current = ""
    for raw in block.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            if current:
                commands.append(current)
                current = ""
            continue
        if line.endswith("\\"):
            current += line[:-1].rstrip() + " "
        else:
            current += line
            commands.append(current)
            current = ""
    if current:
        commands.append(current)
    return commands


# ---------------------------------------------------------------------------
# Item 250: action.yml quick default & docs agreement
# ---------------------------------------------------------------------------


def test_action_yml_quick_defaults_to_false_and_docs_agree() -> None:
    """Item 250: action.yml defaults quick to 'false' and README + github-action.md agree."""
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    quick_input = action["inputs"]["quick"]
    assert quick_input["default"] == "false"

    readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
    gh_doc_text = (ROOT / "docs/github-action.md").read_text(encoding="utf-8")

    # README CI snippet uses the action without needing a quick: false override,
    # and docs/github-action.md explicitly documents quick defaulting to false.
    assert "uses: neilberkman/tardigrade@" in readme_text
    assert "quick: true" not in readme_text.split("```yaml", 1)[1].split("```", 1)[0]
    assert "By default, `quick` is `false`" in gh_doc_text
    assert "quick: true" in gh_doc_text


# ---------------------------------------------------------------------------
# Item 252: human-readable duration estimates, >1h warning, getting-started sweep
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [
        (0, "0s"),
        (42, "42s"),
        (60, "1m"),
        (185, "3m 5s"),
        (3600, "1h"),
        (3661, "1h 1m"),
        (44 * 3600 + 12 * 60, "1.8d (44h)"),
        (4989673, "57.8d (1386h)"),
    ],
)
def test_format_duration_estimate_units(seconds: float, expected: str) -> None:
    """Item 252: format_duration_estimate renders s, m, h, and d cleanly."""
    assert sweep.format_duration_estimate(seconds) == expected


def test_long_sweep_estimate_warns_only_above_one_hour(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Item 252: estimates > 1h emit a human-readable warning on stderr; <= 1h stay quiet."""
    sweep._warn_if_long_sweep_estimate(1800.0)
    assert capsys.readouterr().err == ""

    sweep._warn_if_long_sweep_estimate(10000.0)
    err = capsys.readouterr().err
    assert "2h 47m" in err
    assert "WARNING:" in err
    assert "--workers" in err and "--fault-start/--fault-end" in err


def test_getting_started_full_sweep_command_is_bounded_and_accurate() -> None:
    """Item 252: getting-started sweep example is bounded, parses cleanly, and drops state-mode heuristic claim."""
    gs_text = (ROOT / "docs/getting-started.md").read_text(encoding="utf-8")
    assert "Drop `--quick` to run the default heuristic sweep" not in gs_text

    # Extract the bounded naive_bare_copy sweep command from getting-started.md.
    audit_parser = check_changelog_cli._capture_parser(lambda: audit_bootloader.parse_args())
    cli_parser = check_changelog_cli._capture_parser(lambda: tardigrade_cli.main([]))

    bounded_cmds: list[list[str]] = []
    for _, lang, body in _extract_fenced_blocks(ROOT / "docs/getting-started.md"):
        if lang not in ("bash", "sh", "shell", ""):
            continue
        for cmd in _join_shell_continuations(body):
            toks = shlex.split(cmd, comments=True)
            if "profiles/naive_bare_copy.yaml" in toks and "--quick" not in toks:
                bounded_cmds.append(toks)

    assert bounded_cmds, "Expected a non---quick naive_bare_copy sweep command in docs/getting-started.md"
    for toks in bounded_cmds:
        if toks[0] == "tardigrade":
            ns, extra = cli_parser.parse_known_args(toks[1:])
            assert ns.command == "audit"
            # Forwarded args plus profile/output must parse cleanly with audit_bootloader
            parsed = audit_parser.parse_args(
                ["--profile", ns.profile, "--output", ns.output, *extra]
            )
        else:
            parsed = audit_parser.parse_args(toks[2:])
        assert parsed.fault_end is not None and parsed.fault_end <= 100, (
            f"Getting-started non-quick sweep should be bounded to finish in minutes: {toks}"
        )


# ---------------------------------------------------------------------------
# Item 242: documented commands, YAML blocks, and tardigrade report formats
# ---------------------------------------------------------------------------


def test_tardigrade_report_supports_junit_sarif_and_html(tmp_path: Path) -> None:
    """Item 242: tardigrade report accepts --junit, --sarif, --html, and --elf."""
    report_json = tmp_path / "r.json"
    report_json.write_text(
        json.dumps(
            {
                "profile": "demo_profile",
                "verdict": "PASS",
                "summary": {
                    "verdict_status": "pass",
                    "runtime_sweep": {
                        "total_fault_points": 2,
                        "issue_points": 0,
                        "bricks": 0,
                    },
                },
                "runtime_sweep_results": [
                    {
                        "is_control": True,
                        "boot_outcome": "success",
                        "boot_slot": "exec",
                    },
                    {
                        "fault_at": 0,
                        "fault_type": "power_loss",
                        "fault_injected": True,
                        "boot_outcome": "success",
                        "boot_slot": "exec",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    junit_out = tmp_path / "r.xml"
    sarif_out = tmp_path / "r.sarif"
    html_out = tmp_path / "r.html"

    rc = tardigrade_cli.main(
        [
            "report",
            "--input",
            str(report_json),
            "--profile",
            str(ROOT / "profiles/fault_no_crc.yaml"),
            "--junit",
            str(junit_out),
            "--sarif",
            str(sarif_out),
            "--html",
            str(html_out),
        ]
    )
    assert rc == 0
    assert junit_out.is_file()
    ET.fromstring(junit_out.read_text(encoding="utf-8"))

    # Also verify --junit alone works without --profile (item 242 repro command).
    junit_only = tmp_path / "r_only.xml"
    rc_only = tardigrade_cli.main(
        ["report", "--input", str(report_json), "--junit", str(junit_only)]
    )
    assert rc_only == 0
    assert junit_only.is_file()

    assert sarif_out.is_file()
    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_data.get("version") == "2.1.0"

    assert html_out.is_file()
    assert "<html" in html_out.read_text(encoding="utf-8").lower()


def test_all_documented_cli_and_script_commands_parse() -> None:
    """Item 242: every fenced python3 scripts/*.py and tardigrade command across docs parses cleanly."""
    script_parsers = {
        "scripts/audit_bootloader.py": check_changelog_cli._capture_parser(
            lambda: audit_bootloader.parse_args()
        ),
        "scripts/run_scenario.py": check_changelog_cli._capture_parser(
            lambda: run_scenario.main()
        ),
        "scripts/report_formats.py": check_changelog_cli._capture_parser(
            lambda: report_formats.main()
        ),
        "scripts/export_repro.py": export_repro.build_arg_parser(),
        "scripts/debug_point.py": debug_point.build_arg_parser(),
        "scripts/run_tracked_profiles.py": run_tracked_profiles.build_arg_parser(),
    }
    cli_parser = check_changelog_cli._capture_parser(lambda: tardigrade_cli.main([]))

    docs = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
    checked = 0
    failures: list[str] = []

    for doc in docs:
        rel = doc.relative_to(ROOT)
        for start_line, lang, body in _extract_fenced_blocks(doc):
            if lang not in ("bash", "sh", "shell", "console", ""):
                continue
            for cmd in _join_shell_continuations(body):
                cleaned = cmd[2:].strip() if cmd.startswith("$ ") else cmd
                try:
                    toks = shlex.split(cleaned, comments=True)
                except ValueError:
                    continue
                while toks and "=" in toks[0] and not toks[0].startswith("-"):
                    toks.pop(0)
                for sep in ("|", "&&", "||", ";", ">", "2>", "2>&1"):
                    if sep in toks:
                        toks = toks[: toks.index(sep)]
                if not toks:
                    continue

                if (
                    toks[0] in ("python3", "python")
                    and len(toks) >= 2
                    and toks[1] in script_parsers
                ):
                    args = toks[2:]
                    if any(a == "..." or a.startswith("[") for a in args):
                        continue
                    checked += 1
                    try:
                        script_parsers[toks[1]].parse_args(args)
                    except SystemExit as exc:
                        if exc.code != 0:
                            failures.append(f"{rel}:{start_line}: {cleaned}")
                elif toks[0] == "tardigrade" and len(toks) >= 2:
                    args = toks[1:]
                    if any(a == "..." or a.startswith("[") for a in args):
                        continue
                    checked += 1
                    try:
                        ns, extra = cli_parser.parse_known_args(args)
                        if ns.command == "report" and extra:
                            failures.append(
                                f"{rel}:{start_line}: unrecognized tardigrade report args {extra}: {cleaned}"
                            )
                    except SystemExit as exc:
                        if exc.code != 0:
                            failures.append(f"{rel}:{start_line}: {cleaned}")

    assert checked >= 50, f"Expected to parse >=50 documented commands, only parsed {checked}"
    assert failures == [], "Documented commands failed argparse:\n" + "\n".join(failures)


def test_documented_scenario_yaml_and_heuristic_key_and_docker_example(tmp_path: Path) -> None:
    """Item 242: scenario YAML loads under run_scenario, no heuristic_config remains, Docker example is valid."""
    wp_path = ROOT / "docs/writing-profiles.md"
    wp_text = wp_path.read_text(encoding="utf-8")
    pb_text = (ROOT / "docs/powerloss-benchmark.md").read_text(encoding="utf-8")

    # No heuristic_config typo anywhere in docs YAML blocks.
    assert "heuristic_config:" not in wp_text
    assert "heuristic_config:" not in pb_text
    assert "tardigrade:latest" not in wp_text

    # Scenario YAML example in docs/writing-profiles.md loads cleanly via run_scenario.load_scenario.
    scenario_blocks = [
        (lineno, body)
        for lineno, lang, body in _extract_fenced_blocks(wp_path)
        if lang == "yaml" and "steps:" in body and "base_profile:" in body
    ]
    assert scenario_blocks, "Expected a scenario YAML example in docs/writing-profiles.md"
    for lineno, body in scenario_blocks:
        sc_file = tmp_path / f"scenario_{lineno}.yaml"
        sc_file.write_text(body, encoding="utf-8")
        loaded = run_scenario.load_scenario(sc_file)
        assert loaded["steps"], f"Scenario at docs/writing-profiles.md:{lineno} has no steps"

    # Verify the fenced heuristic shard YAML block in docs/writing-profiles.md parses cleanly
    # under strict profile validation when merged into a minimal valid profile.
    heuristic_blocks = [
        body
        for _, lang, body in _extract_fenced_blocks(wp_path)
        if lang == "yaml" and "shard_count:" in body and "heuristic:" in body
    ]
    assert heuristic_blocks, "Expected a fault_sweep.heuristic shard YAML snippet in docs/writing-profiles.md"
    stub_elf = tmp_path / "boot.elf"
    stub_bin = tmp_path / "slot.bin"
    stub_repl = tmp_path / "platform.repl"
    stub_elf.write_bytes(b"\x7fELF" + b"\x00" * 60)
    stub_bin.write_bytes(b"\x00" * 64)
    stub_repl.write_text(
        (ROOT / "platforms/cortex_m4_flash_fast.repl").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    snippet = yaml.safe_load(heuristic_blocks[0])
    profile_dict = {
        "schema_version": 1,
        "name": "doc_heuristic_snippet_check",
        "platform": "platform.repl",
        "flash_backend": "faultFlash",
        "bootloader": {"elf": "boot.elf", "entry": 0x0},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20040000},
            "slots": {
                "exec": {"base": 0x0000C000, "size": 0x10000},
                "staging": {"base": 0x00020000, "size": 0x10000},
            },
        },
        "images": {"exec": "slot.bin", "staging": "slot.bin"},
        "success_criteria": {"vtor_in_slot": "exec"},
        "fault_sweep": {
            "mode": "runtime",
            "evaluation_mode": "execute",
            "max_writes": 10,
            **snippet["fault_sweep"],
        },
    }
    prof_path = tmp_path / "doc_heuristic_check.yaml"
    prof_path.write_text(yaml.safe_dump(profile_dict, sort_keys=False), encoding="utf-8")
    loaded_prof = profile_loader.load_profile(prof_path, strict=True)
    assert loaded_prof.fault_sweep.heuristic_config is not None
    assert loaded_prof.fault_sweep.heuristic_config.shard_count == 4
    assert loaded_prof.fault_sweep.heuristic_config.shard_index == 0

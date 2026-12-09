# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Item 230: CHANGELOG.md completeness and CLI changelog CI check."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import check_changelog_cli  # noqa: E402


def _parse_unreleased_sections(changelog_path: Path) -> dict[str, list[str]]:
    text = changelog_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    in_unreleased = False
    current_heading: str | None = None
    sections: dict[str, list[str]] = {}
    heading_counts: dict[str, int] = {}

    for line in lines:
        if line.startswith("## "):
            if line.strip() == "## [Unreleased]":
                in_unreleased = True
                continue
            if in_unreleased:
                break
        if not in_unreleased:
            continue
        if line.startswith("### "):
            current_heading = line[4:].strip()
            heading_counts[current_heading] = heading_counts.get(current_heading, 0) + 1
            sections.setdefault(current_heading, [])
            continue
        if current_heading is not None:
            sections[current_heading].append(line)

    assert in_unreleased, "CHANGELOG.md is missing ## [Unreleased]"
    for heading, count in heading_counts.items():
        assert count == 1, f"Duplicate ### {heading} section under ## [Unreleased]"
    return sections


def _section_bullets(lines: list[str]) -> list[str]:
    bullets: list[str] = []
    current: list[str] = []
    for line in lines:
        if line.startswith("- "):
            if current:
                bullets.append(" ".join(current))
            current = [line[2:].strip()]
        elif current and line.strip():
            current.append(line.strip())
    if current:
        bullets.append(" ".join(current))
    return bullets


def test_unreleased_changelog_documents_all_named_features_and_changes() -> None:
    """Item 230 AT1: every named command, option, behavior change, hook, and report field appears under [Unreleased]."""
    sections = _parse_unreleased_sections(ROOT / "CHANGELOG.md")
    all_bullets = [
        bullet
        for key in ("Added", "Changed", "Fixed")
        for bullet in _section_bullets(sections.get(key, []))
    ]
    assert all_bullets, "Expected bullets under ## [Unreleased]"

    required_names = [
        "tardigrade corpus ids",
        "tardigrade report --rejudge",
        "publish-shard",
        "--siblings",
        "--control-budget-s",
        "--recalibrate-on-unauthenticated-cache",
        "--point-budget-s",
        "--sweep-deadline-reserve-s",
        "--sweep-deadline-s",
        "on_reset",
        "on_boot",
        "resolve_symbol",
        "resolve_symbols",
        "recovery_skipped_reason",
        "reused_worker_resident_bytes",
        "failed_checks_detail",
        "resolved_base_profiles",
    ]
    for name in required_names:
        matching = [b for b in all_bullets if name in b]
        assert matching, f"{name!r} missing from CHANGELOG.md ## [Unreleased]"
        # Ensure it appears in a descriptive sentence rather than a bare identifier.
        assert any(len(b) > len(name) + 30 for b in matching), (
            f"{name!r} entry under ## [Unreleased] lacks a descriptive sentence"
        )


def test_unreleased_changed_lists_every_new_refusal_with_condition() -> None:
    """Item 230 AT2: every new refusal since f6138303 appears under Changed with its triggering condition."""
    sections = _parse_unreleased_sections(ROOT / "CHANGELOG.md")
    changed_bullets = _section_bullets(sections.get("Changed", []))
    assert changed_bullets, "Expected bullets under ### Changed"

    # Each tuple lists terms that must co-occur in the same ### Changed bullet:
    # the refusal subject and its triggering condition.
    required_refusals = [
        ("allow_abbrev=False", "abbreviated"),
        ("--point-budget-s", "non-finite"),
        ("--sweep-deadline-reserve-s", "--sweep-deadline-s"),
        ("--require-complete-state-search", "zero active entries"),
        ("missing_replay_record", "entry_cut_counts"),
        ("error_on_deferred", "replay_only"),
        ("--reuse-calibration", "HMAC"),
        ("determinism_preflight: 0", "read_set_reuse"),
        ("followup_timeout", "boot_cycles"),
        ("trace_replay_cross_check_missing", "interrupted_operation_diverged"),
        ("load_partial_batch_checkpoint()", "rs"),
        ("semantic_assertions.all_cycles", "boot_cycles"),
        ("stimulus_completion", "missing_stimulus_status"),
        ("skip_followup_on_terminal_fault", "recovery_writes"),
        ("max_workers", "ProfileError"),
        ("worker_oom_kill", "oom_kill"),
    ]
    for subject, condition in required_refusals:
        assert any(
            subject in bullet and condition in bullet for bullet in changed_bullets
        ), (
            f"Missing ### Changed refusal bullet naming both {subject!r} and condition {condition!r}"
        )


def _git(repo: Path, *args: str) -> None:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"git {' '.join(args)} failed:\n{res.stdout}\n{res.stderr}"


def _init_sample_cli_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")

    (repo / "tardigrade").mkdir()
    (repo / "tardigrade" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "tardigrade" / "cli.py").write_text(
        "import argparse\n"
        "def main(argv=None):\n"
        "    parser = argparse.ArgumentParser(prog='tardigrade', allow_abbrev=False)\n"
        "    cmds = parser.add_subparsers(dest='command', required=True)\n"
        "    audit = cmds.add_parser('audit', allow_abbrev=False)\n"
        "    audit.add_argument('--profile', required=True)\n"
        "    audit.add_argument('--mode', choices=('state', 'execute'), default='state')\n"
        "    parser.parse_known_args(argv)\n"
        "    return 0\n",
        encoding="utf-8",
    )
    (repo / "scripts").mkdir()
    (repo / "scripts" / "audit_bootloader.py").write_text(
        "import argparse\n"
        "def parse_args(argv=None):\n"
        "    parser = argparse.ArgumentParser(allow_abbrev=False)\n"
        "    parser.add_argument('--profile', required=True)\n"
        "    parser.add_argument('--workers', default='1')\n"
        "    return parser.parse_args(argv)\n",
        encoding="utf-8",
    )
    (repo / "CHANGELOG.md").write_text(
        "# Changelog\n\n## [Unreleased]\n\n### Added\n\n- Initial entry.\n",
        encoding="utf-8",
    )

    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Initial base commit")
    sha = subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True
    ).strip()
    return sha


def _run_checker(
    repo: Path,
    base_sha: str,
    *,
    extra_args: list[str] | None = None,
    env_extra: dict[str, str] | None = None,
) -> tuple[int, dict]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("PR_LABELS_JSON", "PR_BODY")
    }
    if env_extra:
        env.update(env_extra)
    cmd = [
        sys.executable,
        str(SCRIPTS / "check_changelog_cli.py"),
        "--repo-root",
        str(repo),
        "--base",
        base_sha,
        "--head",
        "HEAD",
        "--json",
        *(extra_args or []),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    assert proc.stdout.strip(), f"Expected JSON output; stderr={proc.stderr!r}"
    return proc.returncode, json.loads(proc.stdout)


def test_cli_changelog_check_fails_on_unlogged_cli_change_and_supports_opt_out(
    tmp_path: Path,
) -> None:
    """Item 230 AT3: CI check fails unlogged CLI option changes, passes with CHANGELOG or opt-out."""
    # 1) Adding a CLI option in tardigrade/cli.py without updating CHANGELOG.md fails.
    repo_tardigrade = tmp_path / "repo_cli"
    base_cli = _init_sample_cli_repo(repo_tardigrade)
    cli_py = repo_tardigrade / "tardigrade" / "cli.py"
    cli_py.write_text(
        cli_py.read_text(encoding="utf-8").replace(
            "    parser.parse_known_args(argv)\n",
            "    audit.add_argument('--new-flag', action='store_true')\n"
            "    parser.parse_known_args(argv)\n",
        ),
        encoding="utf-8",
    )
    _git(repo_tardigrade, "commit", "-am", "Add --new-flag without changelog")

    rc, res = _run_checker(repo_tardigrade, base_cli)
    assert rc == 1
    assert res["ok"] is False
    assert res["status"] == "missing_changelog"
    assert "+ option 'tardigrade audit' --new-flag" in res["cli_changes"]
    assert "no-changelog" in res["message"]
    assert "Changelog: none" in res["message"]

    # 2) Same PR marked exempt via PR label (PR_LABELS_JSON) passes.
    rc_lbl, res_lbl = _run_checker(
        repo_tardigrade,
        base_cli,
        env_extra={"PR_LABELS_JSON": json.dumps(["bug", "no-changelog"])},
    )
    assert rc_lbl == 0
    assert res_lbl["ok"] is True
    assert res_lbl["status"] == "exempt"

    # 3) Same PR marked exempt via PR description (PR_BODY) passes.
    rc_body, res_body = _run_checker(
        repo_tardigrade,
        base_cli,
        env_extra={"PR_BODY": "Internal cleanup.\n\nChangelog: none (internal test)\n"},
    )
    assert rc_body == 0
    assert res_body["ok"] is True
    assert res_body["status"] == "exempt"

    # 4) Updating CHANGELOG.md makes the check pass.
    changelog = repo_tardigrade / "CHANGELOG.md"
    changelog.write_text(
        changelog.read_text(encoding="utf-8") + "- Added `--new-flag` to `tardigrade audit`.\n",
        encoding="utf-8",
    )
    _git(repo_tardigrade, "commit", "-am", "Document --new-flag in CHANGELOG.md")
    rc_ok, res_ok = _run_checker(repo_tardigrade, base_cli)
    assert rc_ok == 0
    assert res_ok["ok"] is True
    assert res_ok["status"] == "changelog_updated"

    # 5) Changing scripts/audit_bootloader.py option set without CHANGELOG fails; commit trailer opts out.
    repo_audit = tmp_path / "repo_audit"
    base_audit = _init_sample_cli_repo(repo_audit)
    audit_py = repo_audit / "scripts" / "audit_bootloader.py"
    audit_py.write_text(
        audit_py.read_text(encoding="utf-8").replace(
            "    return parser.parse_args(argv)\n",
            "    parser.add_argument('--extra-budget-s', type=float)\n"
            "    return parser.parse_args(argv)\n",
        ),
        encoding="utf-8",
    )
    _git(repo_audit, "commit", "-am", "Add --extra-budget-s")
    rc_a, res_a = _run_checker(repo_audit, base_audit)
    assert rc_a == 1
    assert "+ option 'audit_bootloader' --extra-budget-s" in res_a["cli_changes"]

    _git(
        repo_audit,
        "commit",
        "--amend",
        "-m",
        "Add --extra-budget-s\n\nChangelog: none",
    )
    rc_trailer, res_trailer = _run_checker(repo_audit, base_audit)
    assert rc_trailer == 0
    assert res_trailer["status"] == "exempt"

    # 6) Removing an option, adding a subcommand, or changing choices also fails without CHANGELOG.
    repo_mut = tmp_path / "repo_mutations"
    base_mut = _init_sample_cli_repo(repo_mut)
    cli_mut = repo_mut / "tardigrade" / "cli.py"
    cli_mut.write_text(
        "import argparse\n"
        "def main(argv=None):\n"
        "    parser = argparse.ArgumentParser(prog='tardigrade', allow_abbrev=False)\n"
        "    cmds = parser.add_subparsers(dest='command', required=True)\n"
        "    audit = cmds.add_parser('audit', allow_abbrev=False)\n"
        "    audit.add_argument('--mode', choices=('state', 'execute', 'hybrid'), default='state')\n"
        "    cmds.add_parser('inspect', allow_abbrev=False)\n"
        "    parser.parse_known_args(argv)\n"
        "    return 0\n",
        encoding="utf-8",
    )
    _git(repo_mut, "commit", "-am", "Mutate CLI subcommand, option, and choices")
    rc_m, res_m = _run_checker(repo_mut, base_mut)
    assert rc_m == 1
    assert "- option 'tardigrade audit' --profile" in res_m["cli_changes"]
    assert "+ subcommand 'tardigrade inspect'" in res_m["cli_changes"]
    assert any(
        c.startswith("~ option 'tardigrade audit' --mode:") for c in res_m["cli_changes"]
    )

    # 7) Non-CLI change without touching CHANGELOG.md passes.
    repo_non_cli = tmp_path / "repo_non_cli"
    base_non_cli = _init_sample_cli_repo(repo_non_cli)
    (repo_non_cli / "notes.txt").write_text("internal note\n", encoding="utf-8")
    _git(repo_non_cli, "add", "notes.txt")
    _git(repo_non_cli, "commit", "-m", "Add internal note")
    rc_nc, res_nc = _run_checker(repo_non_cli, base_non_cli)
    assert rc_nc == 0
    assert res_nc["status"] == "no_cli_change"


def test_real_repo_cli_spec_extraction_and_ci_workflow_wiring() -> None:
    """Verify real repository CLI extraction covers current options and ci.yml runs changelog-check."""
    spec = check_changelog_cli.extract_cli_spec(ROOT)
    assert "--siblings" in spec["tardigrade corpus publish-shard"]["options"]
    assert "--keys" in spec["tardigrade corpus ids"]["options"]
    assert "--rejudge" in spec["tardigrade report"]["options"]
    assert "--control-budget-s" in spec["tardigrade audit"]["options"]
    assert "--control-budget-s" in spec["audit_bootloader"]["options"]
    assert "--recalibrate-on-unauthenticated-cache" in spec["audit_bootloader"]["options"]
    assert "--sweep-deadline-s" in spec["audit_bootloader"]["options"]
    assert "--sweep-deadline-reserve-s" in spec["audit_bootloader"]["options"]

    ci_doc = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    jobs = ci_doc.get("jobs") or {}
    assert "changelog-check" in jobs
    job = jobs["changelog-check"]
    assert "pull_request" in str(job.get("if", ""))
    steps = job.get("steps") or []
    check_steps = [
        step
        for step in steps
        if "check_changelog_cli.py" in str(step.get("run", ""))
    ]
    assert len(check_steps) == 1
    env = check_steps[0].get("env") or {}
    assert "BASE_SHA" in env
    assert "PR_LABELS_JSON" in env
    assert "PR_BODY" in env
    assert "--check-integrity" in str(check_steps[0].get("run", ""))


def test_changelog_paths_and_subcommands_integrity_real_repo() -> None:
    """Item 268: every backticked repo path in CHANGELOG.md exists and every tardigrade subcommand appears."""
    changelog_text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    missing_paths = check_changelog_cli.find_missing_changelog_paths(ROOT, changelog_text)
    assert missing_paths == [], f"CHANGELOG.md references missing repo paths: {missing_paths}"

    spec = check_changelog_cli.extract_cli_spec(ROOT)
    undocumented = check_changelog_cli.find_undocumented_tardigrade_subcommands(spec, changelog_text)
    assert undocumented == [], f"CHANGELOG.md omits tardigrade subcommands: {undocumented}"

    for expected in (
        "tardigrade merge-state-search",
        "tardigrade bisect",
        "tardigrade init",
        "tardigrade demo",
        "tardigrade corpus supersede",
        "tardigrade perf record",
        "--results-dir",
        "--target-revision",
    ):
        assert expected in changelog_text, f"{expected!r} missing from CHANGELOG.md"
    assert "profiles/mcuboot_head_nrf52_driver_faults.yaml" not in changelog_text


def test_changelog_integrity_catches_missing_path_and_undocumented_subcommand(
    tmp_path: Path,
) -> None:
    """Item 268: --check-integrity catches missing backticked paths and undocumented subcommands."""
    repo = tmp_path / "repo_integrity"
    base_sha = _init_sample_cli_repo(repo)
    changelog = repo / "CHANGELOG.md"
    changelog.write_text(
        "# Changelog\n\n## [Unreleased]\n\n### Added\n\n"
        "- Documented `tardigrade audit` and `profiles/does_not_exist.yaml`.\n",
        encoding="utf-8",
    )
    _git(repo, "commit", "-am", "Reference missing profile path")

    rc, res = _run_checker(repo, base_sha, extra_args=["--check-integrity"])
    assert rc == 1
    assert res["ok"] is False
    assert res["status"] == "integrity_error"
    assert any("profiles/does_not_exist.yaml" in p for p in res["missing_paths"])
    assert res["undocumented_subcommands"] == []

    # Fix path, omit subcommand -> fails on undocumented subcommand.
    changelog.write_text(
        "# Changelog\n\n## [Unreleased]\n\n### Added\n\n"
        "- Updated `scripts/audit_bootloader.py` without naming the CLI subcommand.\n",
        encoding="utf-8",
    )
    _git(repo, "commit", "-am", "Omit tardigrade subcommand")
    rc2, res2 = _run_checker(repo, base_sha, extra_args=["--check-integrity"])
    assert rc2 == 1
    assert res2["status"] == "integrity_error"
    assert res2["missing_paths"] == []
    assert "tardigrade audit" in res2["undocumented_subcommands"]

    # Document both validly -> passes.
    changelog.write_text(
        "# Changelog\n\n## [Unreleased]\n\n### Added\n\n"
        "- Documented `tardigrade audit` and `scripts/audit_bootloader.py`.\n",
        encoding="utf-8",
    )
    _git(repo, "commit", "-am", "Document path and subcommand")
    rc3, res3 = _run_checker(repo, base_sha, extra_args=["--check-integrity"])
    assert rc3 == 0
    assert res3["ok"] is True
    assert res3["missing_paths"] == []
    assert res3["undocumented_subcommands"] == []

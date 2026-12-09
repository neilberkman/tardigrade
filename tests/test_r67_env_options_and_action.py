#!/usr/bin/env python3
"""Acceptance tests for Round 67 items 334 and 335."""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, List

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import action_helpers  # noqa: E402
import audit_bootloader  # noqa: E402
import env_options  # noqa: E402


# ---------------------------------------------------------------------------
# Item 334: single-source environment variable declarations & validation
# ---------------------------------------------------------------------------


def test_item334_all_codebase_env_reads_declared_in_env_options() -> None:
    declared = set(env_options.DECLARED_ENV_VAR_NAMES) | set(env_options.STANDARD_SYSTEM_ENV_VARS)
    undeclared: List[str] = []
    for base in (ROOT / "scripts", ROOT / "tardigrade"):
        for path in sorted(base.rglob("*.py")):
            if path.name == "env_options.py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                name = None
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if (
                        node.func.attr == "getenv"
                        and node.args
                        and isinstance(node.args[0], ast.Constant)
                        and isinstance(node.args[0].value, str)
                    ):
                        name = node.args[0].value
                    elif (
                        node.func.attr == "get"
                        and node.args
                        and isinstance(node.args[0], ast.Constant)
                        and isinstance(node.args[0].value, str)
                    ):
                        target = node.func.value
                        if (isinstance(target, ast.Attribute) and target.attr == "environ") or (
                            isinstance(target, ast.Name) and target.id in ("env", "environ")
                        ):
                            name = node.args[0].value
                elif isinstance(node, ast.Subscript):
                    if isinstance(node.value, ast.Attribute) and node.value.attr == "environ":
                        if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
                            name = node.slice.value
                if name and name.isupper() and ("_" in name or name in ("RENODE", "PATH", "TMPDIR", "TMP", "TEMP", "HOME", "USER")):
                    if name not in declared:
                        undeclared.append(f"{path.relative_to(ROOT)}:{node.lineno}: {name}")
    assert undeclared == [], "Undeclared environment variable reads:\n" + "\n".join(undeclared)


@pytest.mark.parametrize(
    "opt",
    [
        opt
        for opt in env_options.ENV_OPTIONS
        if "audit" in opt.commands and opt.value_type in ("bool", "int", "float") and not opt.internal
    ],
    ids=lambda o: o.name,
)
def test_item334_bad_audit_env_exits_2_cleanly_and_help_exits_0(
    opt: env_options.EnvOption, tmp_path: Path
) -> None:
    env = dict(os.environ)
    # Clear other audit env vars so only the variable under test is malformed.
    for other in env_options.ENV_OPTIONS:
        env.pop(other.name, None)
    env[opt.name] = "not_valid_value"
    env["PYTHONPATH"] = f"{ROOT}:{SCRIPTS}"

    # 1) --help MUST exit 0 even when the env var is invalid.
    help_proc = subprocess.run(
        [sys.executable, str(SCRIPTS / "audit_bootloader.py"), "--help"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert help_proc.returncode == 0, f"--help failed under {opt.name}=not_valid_value:\n{help_proc.stderr}"
    assert opt.name in help_proc.stdout

    # 2) Normal invocation exits 2 with a clean error naming the variable (no Python traceback).
    run_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "audit_bootloader.py"),
            "--profile",
            str(ROOT / "profiles" / "naive_copy_small_image.yaml"),
            "--output",
            str(tmp_path / "out.json"),
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    assert run_proc.returncode == 2
    assert opt.name in run_proc.stderr
    assert "Traceback (most recent call last)" not in run_proc.stderr


def test_item334_strict_boolean_parser_and_renode_remote_server_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for truthy in ("1", "true", "TRUE", "yes", "on"):
        assert env_options.parse_env_bool("TARDIGRADE_DISABLE_SESSION_REUSE", env={"TARDIGRADE_DISABLE_SESSION_REUSE": truthy}) is True
    for falsy in ("0", "false", "FALSE", "no", "off"):
        assert env_options.parse_env_bool("TARDIGRADE_DISABLE_SESSION_REUSE", env={"TARDIGRADE_DISABLE_SESSION_REUSE": falsy}) is False
    with pytest.raises(env_options.EnvOptionError, match="TARDIGRADE_DISABLE_SESSION_REUSE"):
        env_options.parse_env_bool("TARDIGRADE_DISABLE_SESSION_REUSE", env={"TARDIGRADE_DISABLE_SESSION_REUSE": "maybe"})

    # RENODE_REMOTE_SERVER_DIR populates --renode-remote-server-dir when flag is absent.
    monkeypatch.setenv("RENODE_REMOTE_SERVER_DIR", "/opt/renode-remote")
    parsed = audit_bootloader.parse_args(
        ["--profile", "p.yaml", "--output", str(tmp_path / "o.json")]
    )
    assert parsed.renode_remote_server_dir == "/opt/renode-remote"


# ---------------------------------------------------------------------------
# Item 335: GitHub Action workers handling, build-audit-args, and docs sync
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "workers_input,expected_flag",
    [
        ("", None),
        ("profile", None),
        ("1", ["--workers", "1"]),
        ("2", ["--workers", "2"]),
        ("auto", ["--workers", "auto"]),
    ],
)
def test_item335_build_audit_args_workers_handling(
    workers_input: str, expected_flag: List[str] | None, tmp_path: Path
) -> None:
    argv = action_helpers.build_audit_args(
        profile="profiles/test.yaml",
        output=str(tmp_path / "out.json"),
        renode_test="/opt/renode/renode-test",
        repo_root="/workspace",
        robot_suite="/action/tests/ota_fault_point.robot",
        strict_profile=True,
        quick="false",
        workers=workers_input,
        junit="true",
        sarif="true",
        html="true",
        formats_dir=str(tmp_path / "formats"),
    )
    assert "--strict-profile" in argv
    assert "--quick" not in argv
    assert "--junit" in argv and "--sarif" in argv and "--html" in argv
    if expected_flag is None:
        assert "--workers" not in argv
    else:
        idx = argv.index("--workers")
        assert argv[idx : idx + 2] == expected_flag


@pytest.mark.parametrize("bad_workers", ["0", "65", "-1", "2; id", "bogus"])
def test_item335_build_audit_args_rejects_invalid_workers(bad_workers: str) -> None:
    with pytest.raises(ValueError, match="workers"):
        action_helpers.normalize_workers_input(bad_workers)


def test_item335_action_yml_defaults_and_github_action_doc_reference_in_sync() -> None:
    action_path = ROOT / "action.yml"
    action_data = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    assert action_data["inputs"]["workers"]["default"] == ""
    assert action_data["inputs"]["quick"]["default"] == "false"

    doc_text = (ROOT / "docs" / "github-action.md").read_text(encoding="utf-8")
    expected_table = action_helpers.render_action_reference_markdown(action_path)
    marker_start = "<!-- BEGIN GENERATED ACTION REFERENCE -->"
    marker_end = "<!-- END GENERATED ACTION REFERENCE -->"
    assert marker_start in doc_text and marker_end in doc_text
    inner = doc_text.split(marker_start, 1)[1].split(marker_end, 1)[0].lstrip("\n")
    assert inner == expected_table

    for input_name in action_data["inputs"]:
        assert f"`{input_name}`" in doc_text
    for output_name in action_data["outputs"]:
        assert f"`{output_name}`" in doc_text


def test_item335_build_audit_args_cli_nul_delimited_subprocess(tmp_path: Path) -> None:
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "action_helpers.py"),
            "build-audit-args",
            "--profile",
            "profiles/test.yaml",
            "--output",
            str(tmp_path / "out.json"),
            "--renode-test",
            "/opt/renode/renode-test",
            "--repo-root",
            "/workspace",
            "--robot-suite",
            "/action/tests/ota_fault_point.robot",
            "--strict-profile",
            "--quick",
            "true",
            "--workers",
            "1",
            "--junit",
            "false",
            "--sarif",
            "false",
            "--html",
            "false",
            "--formats-dir",
            str(tmp_path / "formats"),
        ],
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    tokens = [tok for tok in proc.stdout.decode("utf-8").split("\0") if tok]
    assert "--quick" in tokens
    idx = tokens.index("--workers")
    assert tokens[idx : idx + 2] == ["--workers", "1"]

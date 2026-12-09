# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 65 items 248 and 260 (installed paths, notices, audit help, timeout)."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tomllib

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import audit_bootloader  # noqa: E402
import profile_loader  # noqa: E402
from tardigrade import cli  # noqa: E402


def test_installed_wheel_never_resolves_user_paths_under_site_packages(
    tmp_path: Path, monkeypatch
) -> None:
    """Item 248: all subcommands resolve user paths against --repo-root / inferred project root / cwd, never site-packages."""
    fake_pkg = tmp_path / "venv" / "lib" / "python3.12" / "site-packages" / "tardigrade"
    fake_runtime = fake_pkg / "runtime"
    (fake_runtime / "scripts").mkdir(parents=True)
    (fake_runtime / "profiles").mkdir(parents=True)
    (fake_runtime / "scripts" / "audit_bootloader.py").write_text("", encoding="utf-8")

    monkeypatch.setattr(cli, "PACKAGE", fake_pkg)
    monkeypatch.setattr(cli, "RUNTIME", fake_runtime)

    user_dir = tmp_path / "user_workspace"
    user_dir.mkdir()
    monkeypatch.chdir(user_dir)

    # Standalone profile outside any checkout -> resolves to its own directory (independent of cwd), never fake_runtime.
    user_profile = tmp_path / "elsewhere" / "kv.yaml"
    user_profile.parent.mkdir()
    user_profile.write_text("schema_version: 1\n", encoding="utf-8")
    assert cli._project_root(user_profile, None) == user_profile.parent.resolve()
    assert str(fake_runtime) not in str(cli._project_root(user_profile, None))

    # Profile inside packaged site-packages/tardigrade/runtime/profiles -> still resolves to user cwd!
    bundled_profile = fake_runtime / "profiles" / "demo.yaml"
    bundled_profile.write_text("schema_version: 1\n", encoding="utf-8")
    assert cli._project_root(bundled_profile, None) == user_dir.resolve()

    # Profile inside a real user project checkout -> infers user project checkout.
    user_repo = tmp_path / "my_firmware"
    (user_repo / ".git").mkdir(parents=True)
    (user_repo / "profiles").mkdir(parents=True)
    proj_profile = user_repo / "profiles" / "audit.yaml"
    proj_profile.write_text("schema_version: 1\n", encoding="utf-8")
    assert cli._project_root(proj_profile, None) == user_repo.resolve()

    # Non-existent relative corpus path resolves under user_dir, never under site-packages/runtime.
    resolved_new = profile_loader._resolve_profile_input_path(
        "chains/kv-chains.yaml",
        repo_root=user_dir,
        profile_path=user_profile,
    )
    assert resolved_new == user_dir / "chains/kv-chains.yaml"
    assert str(fake_runtime) not in str(resolved_new)

    # Existing built-in read-only platform falls back to tardigrade runtime cleanly.
    resolved_builtin = profile_loader._resolve_profile_input_path(
        "platforms/cortex_m4_flash_fast.repl",
        repo_root=user_dir,
        profile_path=user_profile,
    )
    assert resolved_builtin.is_file()
    assert resolved_builtin.name == "cortex_m4_flash_fast.repl"


def test_working_base_refusal_prints_once_and_names_both_paths(
    tmp_path: Path, capsys
) -> None:
    """Item 248: working_base refusal prints once and names both working corpus and delta paths."""
    report = {
        "refused": [
            {
                "rule": "working_base",
                "delta": 0,
                "reason": "delta base does not match the complete working corpus",
                "working_path": str(tmp_path / "chains/kv-chains.yaml"),
                "delta_path": str(tmp_path / "chains/kv-chains.shard-0.delta.yaml"),
            },
            {
                "rule": "working_base",
                "delta": 1,
                "reason": "delta base does not match the complete working corpus",
                "working_path": str(tmp_path / "chains/kv-chains.yaml"),
                "delta_path": str(tmp_path / "chains/kv-chains.shard-1.delta.yaml"),
            },
        ]
    }
    cli._print_corpus_refusal(report)
    lines = [line for line in capsys.readouterr().err.splitlines() if line.strip()]
    assert len(lines) == 1
    assert "refused working_base:" in lines[0]
    assert str(tmp_path / "chains/kv-chains.yaml") in lines[0]
    assert "kv-chains.shard-0.delta.yaml" in lines[0]
    assert "kv-chains.shard-1.delta.yaml" in lines[0]


def test_pyproject_bundles_license_and_third_party_notices_in_runtime() -> None:
    """Item 248: LICENSE and THIRD_PARTY_NOTICES.md are included in tardigrade.runtime package data."""
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    pkg_data = cfg["tool"]["setuptools"]["package-data"]["tardigrade.runtime"]
    assert "LICENSE" in pkg_data
    assert "THIRD_PARTY_NOTICES.md" in pkg_data


def test_tardigrade_audit_help_lists_forwarded_options_and_fixes_workers_help(
    capsys,
) -> None:
    """Item 260: tardigrade audit --help lists forwarded audit_bootloader options and accurate --workers default."""
    with pytest.raises(SystemExit) as exc:
        cli.main(["audit", "--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out

    for expected_flag in (
        "--quick",
        "--workers",
        "--html",
        "--junit",
        "--sarif",
        "--strict-profile",
        "--plan-only",
        "--keep-run-artifacts",
        "--fault-start",
        "--fault-end",
        "--no-assert-verdict",
        "--sweep-deadline-s",
        "--recalibrate-on-unauthenticated-cache",
    ):
        assert expected_flag in help_text, f"{expected_flag} missing from tardigrade audit --help"

    assert "default: the profile's workers, else 1" in help_text
    assert "Retain per-run Renode logs" in help_text

    # Also verify audit_bootloader.py's own --help has accurate --workers and --keep-run-artifacts help.
    ab_help = " ".join(audit_bootloader.build_arg_parser().format_help().split())
    assert "default: the profile's workers, else 1" in ab_help
    assert "Retain per-run Renode logs" in ab_help


def test_tardigrade_audit_timeout_does_not_overwrite_per_point_timeout_env(
    tmp_path: Path, monkeypatch
) -> None:
    """Item 260: --timeout only bounds overall audit wall time, leaving OTA_RENODE_POINT_TIMEOUT_S untouched."""
    monkeypatch.delenv("OTA_RENODE_POINT_TIMEOUT_S", raising=False)
    captured_env: dict[str, str] = {}

    class FakeProc:
        pid = 12345

        def wait(self, timeout=None):
            return 0

    def fake_popen(command, cwd, env, start_new_session):
        captured_env.update(env)
        return FakeProc()

    monkeypatch.setattr(cli.subprocess, "Popen", fake_popen)
    profile = ROOT / "profiles/naive_bare_copy.yaml"
    rc = cli.run_audit(profile, tmp_path / "out.json", "my-renode", timeout=7200)
    assert rc == 0
    assert "OTA_RENODE_POINT_TIMEOUT_S" not in captured_env

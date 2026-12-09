# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 65 items 240, 249, 263, and 264 (Docker runner & demo)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import audit_bootloader  # noqa: E402
import export_repro  # noqa: E402
import renode_runner  # noqa: E402
import run_demo  # noqa: E402


def test_dockerfiles_are_legacy_builder_compatible_and_runner_has_no_demo_entrypoint() -> None:
    """Items 240 & 264: Dockerfiles avoid BuildKit-only directives and runner.Dockerfile is reusable."""
    runner_text = (ROOT / "docker/runner.Dockerfile").read_text(encoding="utf-8")
    demo_text = (ROOT / "docker/demo.Dockerfile").read_text(encoding="utf-8")
    oss_text = (ROOT / "docker/oss-validation.Dockerfile").read_text(encoding="utf-8")

    for name, text in (
        ("runner.Dockerfile", runner_text),
        ("demo.Dockerfile", demo_text),
        ("oss-validation.Dockerfile", oss_text),
    ):
        assert "ARG TARGETARCH" not in text, f"{name} must not depend on BuildKit TARGETARCH"
        assert "COPY --chmod=" not in text, f"{name} must not use BuildKit-only COPY --chmod="
        assert "dpkg --print-architecture" in text, f"{name} must check architecture inside image"
        assert "renode-test.release" in text, f"{name} must wrap stock renode-test with renode_test.py"
        assert "COPY scripts/renode_test.py /opt/renode/renode-test" in text
        assert "chmod 755 /opt/renode/renode-test" in text

    # Shared runner image must not lock ENTRYPOINT to run_demo.py so docker:// and repro bundles reuse it.
    assert "ENTRYPOINT" not in runner_text
    assert 'CMD ["/bin/bash"]' in runner_text

    # ./demo builds docker/runner.Dockerfile as tardigrade-runner:1.17.1 and sets TARDIGRADE_DEMO_IN_DOCKER=1.
    demo_script = (ROOT / "demo").read_text(encoding="utf-8")
    assert "docker/runner.Dockerfile" in demo_script
    assert "tardigrade-runner:1.17.1" in demo_script
    assert "TARDIGRADE_DEMO_IN_DOCKER=1" in demo_script


def test_docker_renode_command_runs_as_invoking_user_with_writable_home(tmp_path: Path) -> None:
    """Item 249: docker:// runner passes --user uid:gid and -e HOME=/tmp."""
    raw_cmd = [
        "docker://tardigrade-runner:1.17.1",
        "tests/ota_fault_point.robot",
        "--results-dir",
        str(tmp_path / "results"),
    ]
    cmd = renode_runner.prepare_renode_command(
        "docker://tardigrade-runner:1.17.1", raw_cmd, ROOT, {}
    )
    assert cmd[:4] == ["docker", "run", "--rm", "--platform"]
    assert "--user" in cmd
    user_idx = cmd.index("--user")
    assert cmd[user_idx + 1] == f"{os.getuid()}:{os.getgid()}"
    assert "-e" in cmd
    home_pairs = [cmd[i + 1] for i in range(len(cmd) - 1) if cmd[i] == "-e"]
    assert "HOME=/tmp" in home_pairs


def test_temp_dir_cleanup_permission_error_warns_without_changing_exit_code(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """Item 249: OSError during temporary directory cleanup prints a warning and preserves exit 0."""
    out_json = tmp_path / "report.json"

    class FailingCleanupTempDir:
        def __init__(self, prefix: str = "") -> None:
            self._dir = tmp_path / "ota_audit_fake"
            self._dir.mkdir(parents=True, exist_ok=True)
            self.name = str(self._dir)

        def cleanup(self) -> None:
            raise PermissionError(1, "Operation not permitted", self.name)

    def fake_sweep(**kwargs):
        rows = [
            {
                "fault_at": 1000000,
                "fault_requested": 1000000,
                "fault_type": "control",
                "fault_injected": False,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "vtor": "0x10000000",
                "is_control": True,
                "signals": {"vector_valid": True},
            }
        ]
        for pt in kwargs.get("fault_points") or ():
            rows.append(
                {
                    "fault_at": int(pt),
                    "fault_requested": int(pt),
                    "fault_type": "power_loss",
                    "fault_injected": True,
                    "boot_outcome": "hard_fault",
                    "boot_slot": "exec",
                    "vtor": "0x10000000",
                    "is_control": False,
                    "signals": {"vector_valid": False},
                }
            )
        return rows

    monkeypatch.setattr(
        audit_bootloader.tempfile, "TemporaryDirectory", FailingCleanupTempDir
    )
    with (
        mock.patch.object(audit_bootloader, "ensure_tool", return_value="fake-renode-test"),
        mock.patch.object(audit_bootloader, "run_runtime_sweep", side_effect=fake_sweep),
    ):
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "audit_bootloader.py",
                "--profile",
                str(ROOT / "profiles/naive_bare_copy.yaml"),
                "--output",
                str(out_json),
                "--quick",
            ],
        )
        rc = audit_bootloader.main()

    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert "WARNING: could not remove temporary directory" in captured.err
    assert "ota_audit_fake" in captured.err


def test_run_demo_passes_html_flag_and_renders_paths_in_summary(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """Item 263: run_demo renders both HTML reports and lists them in the summary."""
    seen_commands: list[list[str]] = []

    def fake_run_profile(
        *,
        profile: Path,
        report_path: Path,
        html_path: Path | None = None,
        log_path: Path,
        renode_test: str,
        workers: int,
        timeout: int,
    ):
        seen_commands.append([str(profile), str(report_path), str(html_path)])
        is_broken = "naive_bare_copy" in str(profile)
        payload = {
            "profile": "naive_bare_copy" if is_broken else "demo_mcuboot_offset_upgrade",
            "summary": {
                "runtime_sweep": {
                    "returned_fault_points": 3,
                    "issue_points": 1 if is_broken else 0,
                    "failures": (
                        [{"fault_at": 0, "fault_address": "0x10000000", "outcome": "no_boot"}]
                        if is_broken
                        else []
                    ),
                }
            },
            "runtime_sweep_results": [],
        }
        report_path.write_text(json.dumps(payload), encoding="utf-8")
        assert html_path is not None
        html_path.write_text("<html><body>demo report</body></html>", encoding="utf-8")
        return 0, None

    monkeypatch.setattr(run_demo, "_resolve_renode_test", lambda _v: "/fake/renode-test")
    monkeypatch.setattr(run_demo, "_run_profile", fake_run_profile)
    monkeypatch.setenv("TARDIGRADE_DEMO_IN_DOCKER", "1")

    rc = run_demo.main(["--output-dir", str(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert len(seen_commands) == 2
    assert (tmp_path / "naive_bare_copy.html").is_file()
    assert (tmp_path / "demo_mcuboot_offset_upgrade.html").is_file()
    assert "HTML reports:" in captured.out
    assert "naive_bare_copy.html" in captured.out
    assert "demo_mcuboot_offset_upgrade.html" in captured.out
    assert "scripts/render_results_html.py" not in captured.out


def test_export_repro_run_sh_reuses_shared_runner_image_and_runs_as_non_root() -> None:
    """Item 264: exported reproducer prefers tardigrade-runner:<ver> and uses non-root docker run."""
    dockerfile = export_repro._render_dockerfile()
    assert "dpkg --print-architecture" in dockerfile
    assert "ARG TARGETARCH" not in dockerfile
    assert "ENTRYPOINT" not in dockerfile

    run_sh = export_repro._render_run_sh(
        renode_version="1.17.1",
        has_fetch_script=False,
        redistributable=True,
        elf_rel_path="firmware.elf",
        needs_checker=True,
    )
    assert 'RUNNER_DOCKER_IMAGE="tardigrade-runner:${RECORDED_RENODE_VERSION}"' in run_sh
    assert 'docker image inspect "${RUNNER_DOCKER_IMAGE}"' in run_sh
    assert '--user "$(id -u):$(id -g)" -e HOME=/tmp' in run_sh
    assert "--platform linux/amd64" in run_sh
    assert "--entrypoint /opt/renode/renode" in run_sh
    assert "--entrypoint python3" in run_sh



def test_demo_script_reuses_loaded_runner_image_as_cache_source() -> None:
    demo_script = (ROOT / "demo").read_text(encoding="utf-8")
    assert 'if docker image inspect "$image" >/dev/null 2>&1; then' in demo_script
    assert 'cache_from=(--cache-from "$image")' in demo_script
    assert '${cache_from[@]+"${cache_from[@]}"}' in demo_script

    ci_yml = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "runner-image-${{ runner.os }}-${{ steps.week.outputs.stamp }}-" in ci_yml
    assert "--cache-from tardigrade-runner:1.17.1" in ci_yml
    assert 'DOCKER_BUILDKIT: "0"' in ci_yml

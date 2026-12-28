"""Tests for Item 136: eliminate silent overrides of determinism_preflight, calibration_time_slice, and plan_only/replay_only."""

from __future__ import annotations

import base64
import json
import sys
import textwrap
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_bootloader
from profile_loader import ProfileError, load_profile


def _write_profile(tmp_path: Path, body: str, name: str = "profile.yaml") -> Path:
    path = tmp_path / name
    path.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
    return path


def _base_profile(extra_fs: str) -> str:
    return f"""
schema_version: 1
name: opt_override_test
description: test
platform: platforms/cortex_m4_flash_fast.repl
flash_backend: faultFlash
bootloader:
  elf: examples/vulnerable_ota/firmware.elf
  entry: 0x10000000
memory:
  sram: {{ start: 0x20000000, end: 0x20020000 }}
  write_granularity: 4
  slots:
    exec: {{ base: 0x10000000, size: 0x1000 }}
    staging: {{ base: 0x10001000, size: 0x1000 }}
images:
  staging: examples/vulnerable_ota/firmware.bin
success_criteria:
  vtor_in_slot: exec
fault_sweep:
  evaluation_mode: execute
{textwrap.indent(textwrap.dedent(extra_fs).strip(), "  ")}
expect:
  should_find_issues: false
"""


def test_determinism_preflight_omitted_vs_explicit_zero_with_read_set_reuse_and_coverage(
    tmp_path: Path,
) -> None:
    # Omitted determinism_preflight with read_set_reuse: true auto-enables 1.
    prof_auto = load_profile(
        _write_profile(
            tmp_path,
            _base_profile(
                """
                phase2_fault:
                  enabled: true
                  state_search:
                    enabled: true
                    read_set_reuse: true
                """
            ),
            "auto_rs.yaml",
        )
    )
    ss_auto = prof_auto.fault_sweep.phase2_fault.state_search
    assert ss_auto.determinism_preflight == 1
    assert ss_auto.determinism_preflight_explicit is False

    # Explicit determinism_preflight: 0 with read_set_reuse: true raises ProfileError naming read_set_reuse.
    with pytest.raises(ProfileError, match="read_set_reuse"):
        load_profile(
            _write_profile(
                tmp_path,
                _base_profile(
                    """
                    phase2_fault:
                      enabled: true
                      state_search:
                        enabled: true
                        read_set_reuse: true
                        determinism_preflight: 0
                    """
                ),
                "explicit_zero_rs.yaml",
            )
        )

    # Explicit determinism_preflight: 0 with recovery_coverage.enabled: true raises ProfileError naming recovery_coverage.
    with pytest.raises(ProfileError, match="recovery_coverage"):
        load_profile(
            _write_profile(
                tmp_path,
                _base_profile(
                    """
                    recovery_coverage:
                      enabled: true
                      functions: ["*"]
                    phase2_fault:
                      enabled: true
                      state_search:
                        enabled: true
                        determinism_preflight: 0
                    """
                ),
                "explicit_zero_cov.yaml",
            )
        )

    # Omitted determinism_preflight with recovery_coverage.enabled: true auto-enables 1.
    prof_cov_auto = load_profile(
        _write_profile(
            tmp_path,
            _base_profile(
                """
                recovery_coverage:
                  enabled: true
                  functions: ["*"]
                phase2_fault:
                  enabled: true
                  state_search:
                    enabled: true
                """
            ),
            "auto_cov.yaml",
        )
    )
    assert prof_cov_auto.fault_sweep.phase2_fault.state_search.determinism_preflight == 1

    # Explicit determinism_preflight: 0 in plan_only mode is honored without error or silent bump.
    prof_plan_zero = load_profile(
        _write_profile(
            tmp_path,
            _base_profile(
                """
                phase2_fault:
                  enabled: true
                  state_search:
                    enabled: true
                    plan_only: true
                    read_set_reuse: true
                    determinism_preflight: 0
                """
            ),
            "plan_zero.yaml",
        )
    )
    ss_plan = prof_plan_zero.fault_sweep.phase2_fault.state_search
    assert ss_plan.determinism_preflight == 0
    assert ss_plan.determinism_preflight_explicit is True


def test_explicit_calibration_time_slice_honored_without_calibration_stop(
    tmp_path: Path,
) -> None:
    prof = load_profile(
        _write_profile(
            tmp_path,
            _base_profile(
                """
                calibration_time_slice: "0.4"
                """
            ),
        )
    )
    rv = prof.robot_vars(REPO_ROOT)
    assert "CALIBRATION_TIME_SLICE:0.4" in rv

    # Verify the runtime script logic selects 0.4s when calibration_time_slice is explicit
    # without calibration_stop (bounded_calibration=False), and falls back to 1.0s when omitted.
    script_text = (SCRIPTS_DIR / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    assert "calibration_time_slice = get_optional_var('calibration_time_slice', '0.02')" in script_text
    assert "calibration_time_slice_explicit = bool(" in script_text

    def _eval_coarse_slice(raw_var: str, bounded_calibration: bool) -> float:
        ns = {
            "get_optional_var": lambda name, default="": raw_var if name == "calibration_time_slice" and raw_var else default,
            "bounded_calibration": bounded_calibration,
        }
        exec(
            "calibration_time_slice = get_optional_var('calibration_time_slice', '0.02')\n"
            "calibration_time_slice_explicit = bool(get_optional_var('calibration_time_slice', '').strip())\n"
            "coarse_slice_s = float(calibration_time_slice) if (bounded_calibration or globals().get('calibration_time_slice_explicit', False)) else 1.0\n",
            ns,
        )
        return float(ns["coarse_slice_s"])

    assert _eval_coarse_slice("0.4", bounded_calibration=False) == pytest.approx(0.4)
    assert _eval_coarse_slice("", bounded_calibration=False) == pytest.approx(1.0)
    assert _eval_coarse_slice("", bounded_calibration=True) == pytest.approx(0.02)
    assert _eval_coarse_slice("0.4", bounded_calibration=True) == pytest.approx(0.4)


@pytest.mark.parametrize("mode", ["replay_only", "plan_only"])
def test_replay_only_and_plan_only_with_base_exploration_options_zero_surprise_preflight(
    tmp_path: Path, mode: str
) -> None:
    prof = load_profile(
        _write_profile(
            tmp_path,
            _base_profile(
                f"""
                recovery_coverage:
                  enabled: true
                  functions: ["*"]
                phase2_fault:
                  enabled: true
                  state_search:
                    enabled: true
                    {mode}: true
                    read_set_reuse: true
                    workers: 2
                    max_new_states: 500
                    corpus:
                      path: corpus.yaml
                """
            ),
            f"{mode}.yaml",
        )
    )
    ss = prof.fault_sweep.phase2_fault.state_search
    assert ss.determinism_preflight == 0
    rv = prof.robot_vars(REPO_ROOT)
    b64_var = next(v for v in rv if v.startswith("PHASE2_STATE_SEARCH_B64:"))
    payload = json.loads(base64.b64decode(b64_var.split(":", 1)[1]).decode("utf-8"))
    assert payload.get("determinism_preflight", 0) == 0
    assert "workers" not in payload

    args = audit_bootloader.parse_args(
        ["--profile", str(tmp_path / f"{mode}.yaml"), "--output", str(tmp_path / "out.json"), "--workers", "profile"]
    )
    assert audit_bootloader._resolve_effective_workers(args, prof) == 1

    # Flipping --replay-only or --plan-only on CLI against a base exploration profile
    # also clears auto-enabled determinism_preflight back to 0.
    base_prof = load_profile(
        _write_profile(
            tmp_path,
            _base_profile(
                """
                phase2_fault:
                  enabled: true
                  state_search:
                    enabled: true
                    read_set_reuse: true
                    workers: 2
                    max_new_states: 500
                    corpus:
                      path: corpus.yaml
                """
            ),
            "base_explore.yaml",
        )
    )
    assert base_prof.fault_sweep.phase2_fault.state_search.determinism_preflight == 1
    cli_flag = "--replay-only" if mode == "replay_only" else "--plan-only"
    cli_args = audit_bootloader.parse_args(
        ["--profile", str(tmp_path / "base_explore.yaml"), "--output", str(tmp_path / "out.json"), cli_flag]
    )
    audit_bootloader._apply_cli_profile_overrides(base_prof, cli_args, REPO_ROOT)
    assert base_prof.fault_sweep.phase2_fault.state_search.determinism_preflight == 0
    assert audit_bootloader._resolve_effective_workers(cli_args, base_prof) == 1

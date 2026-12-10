#!/usr/bin/env python3
"""Acceptance tests for Round 65 items 246, 247, 262, and 266.

- Item 246: evaluation_mode banner, smart default (execute on executable
  platforms, state on pure-NVMemory/OTP platforms), multi-slot refusal in state
  mode, and getting-started docs alignment.
- Item 247: 'Examples to study' table in docs/writing-profiles.md excludes
  failing state-mode profiles and every listed profile loads cleanly in strict
  mode with committed assets.
- Item 262: platform tables in docs/writing-profiles.md and
  docs/getting-started.md document execute mode and flash_backend, exclude
  test-only fixtures, and match loader behavior for every row.
- Item 266: every tracked profile loads with zero warnings (warnings as errors).
"""

from __future__ import annotations

import re
import sys
import textwrap
import warnings
from pathlib import Path
from typing import List, Tuple

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import audit_bootloader
from check_examples_to_study import parse_examples_to_study
from fault_plan import CalibrationInputs, build_fault_plan
from peripheral_sources import platform_description_files, strip_repl_comments
from profile_loader import ProfileError, load_profile
from renode_runner import CalibrationResult
from trace_utils import flash_base_for_profile
from writeback_reconstruction import write_trace_csv_header


# ---------------------------------------------------------------------------
# Item 246: Evaluation mode banner, default, multi-slot refusal, guide match
# ---------------------------------------------------------------------------


def test_evaluation_mode_default_and_multislot_state_refusal(tmp_path: Path) -> None:
    def _write(name: str, platform: str, flash_backend: str, slots_yaml: str, eval_line: str = "") -> Path:
        p = tmp_path / f"{name}.yaml"
        lines = [
            "schema_version: 1",
            f"name: {name}",
            f"platform: {platform}",
            f"flash_backend: {flash_backend}",
            "bootloader:",
            "  elf: examples/vulnerable_ota/firmware.elf",
            "  entry: 0x00000000",
            "memory:",
            "  sram: { start: 0x20000000, end: 0x20020000 }",
            "  write_granularity: 4",
            "  slots:",
            slots_yaml,
            "images:",
            "  staging: examples/vulnerable_ota/firmware.bin",
            "success_criteria:",
            "  vtor_in_slot: exec",
            "fault_sweep:",
            "  mode: runtime",
        ]
        if eval_line:
            lines.append(eval_line)
        lines.append("  max_writes: 10")
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return p

    two_slots = (
        "    exec: { base: 0x0000C000, size: 0x1000 }\n"
        "    staging: { base: 0x00010000, size: 0x1000 }"
    )
    three_slots = (
        "    exec: { base: 0x10002000, size: 0x1000 }\n"
        "    staging: { base: 0x10003000, size: 0x1000 }\n"
        "    recovery: { base: 0x10004000, size: 0x1000 }"
    )

    # Executable platform with omitted evaluation_mode defaults to execute.
    p_exec = _write("def_exec", "platforms/cortex_m4_flash_fast.repl", "faultFlash", two_slots)
    assert load_profile(p_exec, repo_root=ROOT).fault_sweep.evaluation_mode == "execute"

    # Pure-NVMemory and OTP platforms with omitted evaluation_mode default to state.
    p_nvm = _write("def_nvm", "platforms/cortex_m0_nvm.repl", "nvm_ctrl", two_slots)
    assert load_profile(p_nvm, repo_root=ROOT).fault_sweep.evaluation_mode == "state"

    p_otp = _write("def_otp", "platforms/cortex_m0_otp.repl", "nvm_ctrl", two_slots)
    assert load_profile(p_otp, repo_root=ROOT).fault_sweep.evaluation_mode == "state"

    # Explicit execute on OTP platform is refused.
    p_otp_exec = _write(
        "otp_exec",
        "platforms/cortex_m0_otp.repl",
        "nvm_ctrl",
        two_slots,
        eval_line="  evaluation_mode: execute",
    )
    with pytest.raises(ProfileError, match="incompatible with NVMemory platform"):
        load_profile(p_otp_exec, repo_root=ROOT)

    # Multi-slot (>2 slots) layout in state mode is refused.
    p_multi_state = _write(
        "multi_state",
        "platforms/cortex_m0_nvm.repl",
        "nvm_ctrl",
        three_slots,
        eval_line="  evaluation_mode: state",
    )
    with pytest.raises(ProfileError, match="multi-slot"):
        load_profile(p_multi_state, repo_root=ROOT)


def test_audit_banner_prints_evaluation_mode_and_meaning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out_json = tmp_path / "out.json"
    fake_rows = [
        {
            "fault_at": 1000000,
            "fault_requested": -1,
            "fault_type": "control",
            "fault_injected": False,
            "is_control": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_class": "recovered",
            "signals": {},
        },
        {
            "fault_at": 1,
            "fault_requested": 1,
            "fault_type": "w",
            "fault_injected": True,
            "is_control": False,
            "boot_outcome": "hard_fault",
            "boot_slot": None,
            "fault_class": "unrecoverable",
            "signals": {},
        },
    ]
    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda _t: "renode-test")
    monkeypatch.setattr(audit_bootloader, "run_runtime_sweep", lambda **_kw: list(fake_rows))
    monkeypatch.setattr(
        audit_bootloader,
        "_should_reuse_single_worker_audit_session",
        lambda *_a, **_kw: False,
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(ROOT / "profiles/naive_bare_copy.yaml"),
            "--repo-root",
            str(ROOT),
            "--output",
            str(out_json),
            "--quick",
            "--no-assert-verdict",
        ],
    )
    rc = audit_bootloader.main()
    assert rc == 0
    err = capsys.readouterr().err
    assert "Evaluation mode: state" in err
    assert "not run after the cut" in err


def test_getting_started_profile_mode_matches_guide_text() -> None:
    guide = (ROOT / "docs/getting-started.md").read_text(encoding="utf-8")
    assert "profiles/naive_bare_copy.yaml" in guide
    assert "`state` mode" in guide
    prof = load_profile(ROOT / "profiles/naive_bare_copy.yaml", repo_root=ROOT)
    assert prof.fault_sweep.evaluation_mode == "state"

    writing = (ROOT / "docs/writing-profiles.md").read_text(encoding="utf-8")
    assert "slot geometry" in writing


# ---------------------------------------------------------------------------
# Item 247: 'Examples to study' table hygiene
# ---------------------------------------------------------------------------


def test_examples_to_study_table_loads_strict_without_warnings_and_excludes_broken_nxboot() -> None:
    entries = parse_examples_to_study()
    assert len(entries) >= 8
    rel_paths = [rel for rel, _flags in entries]
    assert "profiles/nxboot_style_update.yaml" not in rel_paths
    for rel, flags in entries:
        assert flags, f"{rel} has empty smoke flags"
        p = ROOT / rel
        assert p.is_file(), f"Missing profile in Examples to study: {rel}"
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            prof = load_profile(p, strict=True, strict_root=ROOT, repo_root=ROOT)
        assert Path(prof.resolve_path(ROOT, prof.platform)).is_file()
        assert Path(prof.resolve_path(ROOT, prof.bootloader_elf)).is_file()
        for slot, img in prof.images.items():
            assert Path(prof.resolve_path(ROOT, img)).is_file(), f"{rel} missing images.{slot}={img}"


# ---------------------------------------------------------------------------
# Item 262: Platform tables in getting-started.md and writing-profiles.md
# ---------------------------------------------------------------------------


def _parse_platform_table(doc_path: Path, heading: str) -> List[Tuple[str, bool, str]]:
    """Return [(platform_rel, supports_execute, flash_backend), ...] from markdown table."""
    lines = doc_path.read_text(encoding="utf-8").splitlines()
    in_section = False
    rows: List[Tuple[str, bool, str]] = []
    for line in lines:
        if line.strip() == heading:
            in_section = True
            continue
        if in_section and line.startswith("#") and line.strip() != heading:
            break
        if not in_section or not line.strip().startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or cells[0].startswith("-") or cells[0].lower().startswith("platform"):
            continue
        m_plat = re.search(r"`(platforms/[^`]+\.repl)`", cells[0])
        m_fb = re.search(r"`([^`]+)`", cells[2])
        assert m_plat, f"Expected platform path in {doc_path}: {line}"
        assert m_fb, f"Expected flash_backend in {doc_path}: {line}"
        exec_text = cells[1].lower()
        assert exec_text.startswith("yes") or exec_text.startswith("no"), (
            f"Expected Yes/No execute-mode cell in {doc_path}: {line}"
        )
        rows.append((m_plat.group(1), exec_text.startswith("yes"), m_fb.group(1)))
    return rows


def test_platform_tables_match_repls_and_loader_execute_mode_support(tmp_path: Path) -> None:
    test_only = {
        "platforms/cortex_m0_hybrid.repl",
        "platforms/cortex_m0_mapped.repl",
        "platforms/nrf52840_nvmc_psel.repl",
    }
    tables = [
        (ROOT / "docs/writing-profiles.md", "## Choosing a platform"),
        (ROOT / "docs/getting-started.md", "### Choosing a platform"),
    ]
    for doc_path, heading in tables:
        rows = _parse_platform_table(doc_path, heading)
        assert rows, f"No platform rows parsed from {doc_path} under {heading}"
        for idx, (platform_rel, supports_execute, flash_backend) in enumerate(rows):
            assert platform_rel not in test_only, (
                f"Test-only fixture {platform_rel} should not appear in {doc_path} table"
            )
            repl_path = ROOT / platform_rel
            assert repl_path.is_file(), f"Missing .repl listed in {doc_path}: {platform_rel}"

            # Verify documented flash_backend peripheral is declared in the .repl (or its using chain).
            repl_texts = [
                strip_repl_comments(f.read_text(encoding="utf-8", errors="ignore"))
                for f in platform_description_files(repl_path, ROOT)
            ]
            combined = "\n".join(repl_texts)
            assert re.search(rf"^{re.escape(flash_backend)}\s*:", combined, re.MULTILINE), (
                f"{platform_rel} does not declare documented flash_backend {flash_backend!r}"
            )

            # Build minimal profile and verify loader accepts execute iff marked Yes.
            def _make(mode: str) -> Path:
                p = tmp_path / f"{doc_path.stem}_{idx}_{mode}.yaml"
                p.write_text(
                    textwrap.dedent(
                        f"""\
                        schema_version: 1
                        name: plat_check_{idx}_{mode}
                        platform: {platform_rel}
                        flash_backend: {flash_backend}
                        bootloader:
                          elf: examples/vulnerable_ota/firmware.elf
                          entry: 0x00000000
                        memory:
                          sram: {{ start: 0x20000000, end: 0x20010000 }}
                          write_granularity: 4
                          slots:
                            exec: {{ base: 0x10000000, size: 0x1000 }}
                            staging: {{ base: 0x10001000, size: 0x1000 }}
                        images:
                          staging: examples/vulnerable_ota/firmware.bin
                        success_criteria:
                          vtor_in_slot: exec
                        fault_sweep:
                          mode: runtime
                          evaluation_mode: {mode}
                          max_writes: 10
                        """
                    ),
                    encoding="utf-8",
                )
                return p

            if supports_execute:
                prof = load_profile(_make("execute"), repo_root=ROOT)
                assert prof.fault_sweep.evaluation_mode == "execute"
            else:
                prof = load_profile(_make("state"), repo_root=ROOT)
                assert prof.fault_sweep.evaluation_mode == "state"
                with pytest.raises(ProfileError, match="incompatible with NVMemory platform"):
                    load_profile(_make("execute"), repo_root=ROOT)


# ---------------------------------------------------------------------------
# Item 266: Every tracked profile loads with warnings as errors
# ---------------------------------------------------------------------------


def test_every_tracked_profile_loads_without_warnings() -> None:
    candidates = sorted(
        list((ROOT / "profiles").glob("*.yaml"))
        + list((ROOT / "examples").rglob("*profile*.yaml"))
    )
    loaded = 0
    for path in candidates:
        # Skip non-audit-profile YAML files (e.g. freshness_oracle/profile.yaml).
        text = path.read_text(encoding="utf-8")
        if "platform:" not in text and "base_profile:" not in text:
            continue
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            prof = load_profile(path, repo_root=ROOT)
        assert prof.name
        loaded += 1
    assert loaded >= 250


@pytest.mark.parametrize(
    "profile_path",
    [
        "examples/recovery_vector_fault/profile.yaml",
        "examples/volatile_marker_recovery/profile.yaml",
        "examples/volatile_marker_recovery/profile_marker_only.yaml",
    ],
)
def test_vector_recovery_examples_request_the_single_live_write_cut(profile_path: str) -> None:
    profile = load_profile(ROOT / profile_path, strict=True)
    calibration = CalibrationInputs(max_writes=0, backend_name=profile.flash_backend)

    for quick in (False, True):
        plan = build_fault_plan(profile, calibration, quick=quick)
        assert plan.fault_points == [0]
        assert plan.fault_types_list == ["w"]

    assert profile.fault_sweep.torn_word == "untouched"


def test_nxboot_erase_profile_cuts_the_firmware_word_erase(tmp_path: Path) -> None:
    profile = load_profile(ROOT / "profiles/nxboot_style_update_erase_fault.yaml", repo_root=ROOT)
    assert profile.fault_sweep.evaluation_mode == "execute"
    assert profile.flash_backend == "mramTracker"
    assert set(profile.memory.slots) == {"exec", "staging", "tertiary"}
    assert profile.fault_sweep.max_writes == "auto"
    assert profile.fault_sweep.fault_types == ["power_loss"]
    assert profile.fault_sweep.quick_use_heuristic is True
    staging = profile.memory.slots["staging"].base
    assert profile.fault_sweep.heuristic_config.critical_regions == [(staging, staging + 16)]
    assert profile.expect.should_find_issues is False

    flash_base = flash_base_for_profile(profile, ROOT)
    rows = [write_trace_csv_header(has_width=True)]
    header_cuts = set()
    for name in ("tertiary", "exec", "staging"):
        base = profile.memory.slots[name].base
        for offset in range(0, 32, 4):
            if name == "staging" and offset < 16:
                header_cuts.add(len(rows) - 1)
            rows.append(f"{len(rows)},{base + offset - flash_base},0xffffffff,4")
    trace = tmp_path / "program.csv"
    trace.write_text("\n".join(rows) + "\n", encoding="utf-8")
    calibration = CalibrationInputs(max_writes=len(rows) - 1, trace_file=str(trace))

    plan = build_fault_plan(profile, calibration, quick=True)
    assert header_cuts <= set(plan.fault_points)
    assert len(plan.fault_points) <= profile.fault_sweep.heuristic_config.target_points
    assert set(plan.fault_types_list or ["w"]) == {"w"}


def test_nxboot_phase2_profile_plans_two_cuts_for_executed_recovery() -> None:
    profile = load_profile(ROOT / "profiles/nxboot_style_update_phase2fault.yaml", repo_root=ROOT)
    assert profile.fault_sweep.evaluation_mode == "execute"
    assert profile.flash_backend == "mramTracker"
    assert set(profile.memory.slots) == {"exec", "staging", "tertiary"}
    assert profile.fault_sweep.max_writes == "auto"
    assert profile.expect.should_find_issues is False
    plan = build_fault_plan(profile, CalibrationInputs(max_writes=30), quick=True)
    assert "p2:0:0:w:w" in plan.fault_types_list

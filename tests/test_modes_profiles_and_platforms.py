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
from audit_report import compute_verdict, summarize_runtime_sweep
from authorization_review_analyzer import analyze_authorization_review, load_trace
from boot_outcomes import PREVIOUS_IMAGE_EXPLANATION
from check_examples_to_study import parse_examples_to_study
from fault_classification import (
    classify_instruction_skip_severity,
    classify_issue_category,
    result_issue_reasons,
)
from fault_plan import CalibrationInputs, build_fault_plan
from fault_types import FAULT_TYPE_NAME_TO_CODE
from peripheral_sources import platform_description_files, strip_repl_comments
from profile_loader import ProfileError, load_profile
from renode_runner import CalibrationResult
from sweep import CleanControlFailedError, _validate_runtime_control_result
from test_post_reset_success_window import _build_integrated_harness, _load_runtime_functions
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
        if path == ROOT / "profiles/zephyr_settings_fcb_spi_nor_head_write_site_hunt.yaml":
            with pytest.raises(ProfileError, match="DWARF function information"):
                load_profile(path, repo_root=ROOT)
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


@pytest.mark.parametrize(
    ("defect", "guard"),
    [
        ("crc_covers_state", "crc_schema_guard"),
        ("no_crc", "crc_guard"),
        ("single_sector", "ss_guard"),
    ],
)
def test_esp_idf_defect_guards_expect_wrong_image_with_baseline_checks(defect, guard):
    profiles = ROOT / "profiles"
    baseline = load_profile(profiles / f"esp_idf_ota_{guard}.yaml", repo_root=ROOT)
    faulty = load_profile(profiles / f"esp_idf_fault_{defect}_{guard}.yaml", repo_root=ROOT)
    assert baseline.expect.control_outcome == "success"
    assert faulty.expect.control_outcome == "wrong_image"
    assert faulty.expect.should_find_issues
    assert faulty.success_criteria.vtor_in_slot == baseline.success_criteria.vtor_in_slot
    assert faulty.success_criteria.otadata_expect == baseline.success_criteria.otadata_expect
    assert faulty.success_criteria.otadata_expect_scope == baseline.success_criteria.otadata_expect_scope
    assert faulty.fault_sweep.fault_types == baseline.fault_sweep.fault_types


def test_esp_idf_no_fallback_calibration_observes_settled_no_boot() -> None:
    from test_approved_image_running import _build_runtime_harness

    profile = load_profile(
        ROOT / "profiles/esp_idf_fault_no_fallback_fallback_guard.yaml", repo_root=ROOT,
    )

    def metadata_then_idle(state, *_args):
        state["writes"] = 3
        state["erases"] = 1

    runtime, _state, _machine, cpu, *_ = _build_runtime_harness(
        step_fn=metadata_then_idle, initial_vtor=0, initial_pc=0x540,
    )
    runtime.update(
        calibration_mode=True,
        expect_control_outcome=profile.expect.control_outcome,
        no_boot_zero_write_slices=10,
        no_boot_min_emulated_s=0.1,
    )
    # Calibration uses one-second slices unless the profile supplies an interval.
    interval = float(profile.fault_sweep.calibration_time_slice or 1.0)
    budget = float(profile.fault_sweep.run_duration)
    status = runtime["run_until_done"](
        cpu, label="calibration_p1", time_slice=str(interval),
        max_iters=max(3, int(budget / interval) + 1),
    )
    assert status["reason"] == "no_boot_settled_writes"
    assert profile.expect.should_find_issues is True
    assert profile.fault_sweep.fault_types == ["power_loss", "interrupted_erase"]


@pytest.fixture
def copy_guard_boot():
    profile = load_profile(
        ROOT / "profiles/esp_idf_ota_upgrade_copy_guard.yaml", repo_root=ROOT,
    )
    criteria = profile._success_criteria_runtime_dict(
        ROOT, profile.success_criteria, profile.images,
    )
    slots = profile.memory.slots
    pad = bytes([profile.image_pad_byte(ROOT)])
    images = {
        name: Path(profile.resolve_path(ROOT, path)).read_bytes().ljust(slots[name].size, pad)
        for name, path in profile.images.items()
    }
    corrupted = bytearray(images["staging"])
    corrupted[0x100] ^= 0xFF
    images["corrupted_staging"] = bytes(corrupted)
    flash = {slot.base: images[name] for name, slot in slots.items()}
    runtime, *_ = _build_integrated_harness(
        memory_specs=[], mem_values={}, image_hash_ref={}, step_fn=lambda *_: None,
    )
    runtime.update(
        success_vtor_slot=criteria["vtor_in_slot"],
        success_pc_slot=criteria["pc_in_slot"],
        success_image_hash=criteria["image_hash"],
        success_image_hash_slot=criteria["image_hash_slot"],
        success_terminal_after_reset=False,
        expected_image_name=criteria["expected_image"],
        expected_exec_sha256=criteria["expected_exec_sha256"],
        image_exec_sha256=criteria["image_exec_sha256"],
        image_staging_sha256=criteria["image_staging_sha256"],
        previous_image_sha256=criteria["previous_image_sha256"],
        PREVIOUS_IMAGE_EXPLANATION=PREVIOUS_IMAGE_EXPLANATION,
        allowed_image_hashes=criteria["allowed_image_hashes"],
        slot_ranges={name: (slot.base, slot.base + slot.size) for name, slot in slots.items()},
        image_hash_extents=profile.image_hash_extents(ROOT),
        read_flash_bytes=lambda address, size: flash[address][:size],
        approved_image_running_config=None,
        success_allow_fault_after_success=False,
        _success_criteria_overrides=profile.success_criteria_overrides,
        _FAULT_CODE_TO_NAME={code: name for name, code in FAULT_TYPE_NAME_TO_CODE.items()},
        boot_cycles=profile.fault_sweep.boot_cycles,
        merge_verification_probe_signals=lambda _signals: None,
        run_followup_boot_cycles=lambda *args, **kwargs: (None, None, 0),
        set_multiboot_cycles_run=lambda _signals, _cycles: None,
        collect_semantic_state=lambda _context: None,
        _apply_rc_injection_result_contract=lambda *args: None,
        writeback_active=lambda: False,
        durability_model="direct",
    )
    runtime = _load_runtime_functions(
        "get_effective_criteria", "_build_fault_result", "evaluate_boot_outcome",
        "classify_fault_result",
        "compute_slot_hash", "resolve_slot_hash_extent", "slot_hash_extent_evidence",
        "_match_configured_image_hash", extra_namespace=runtime,
    )

    def point(slot, fault_type, image):
        vtor = slots[slot].base
        flash[vtor] = images[image]
        runtime.pop("last_slot_hash_evidence", None)
        injected = fault_type != "control"
        effective = runtime["get_effective_criteria"](fault_type) if injected else None
        outcome, boot_slot, signals = runtime["evaluate_boot_outcome"](
            vtor, slots["staging"].base + 0x54,
            fault_injected=injected, effective_criteria=effective,
        )
        row = runtime["_build_fault_result"](
            0 if injected else -1, fault_type, injected, slots["exec"].base, 0, signals,
            boot_outcome=outcome, boot_slot=boot_slot, eff_criteria=effective,
        )
        row["is_control"] = not injected
        return row

    return profile, runtime, point


def _summarize_single_point(profile, control, row):
    summary = summarize_runtime_sweep(
        [dict(control), dict(row)],
        total_writes=1,
        profile=profile,
        expected_fault_points=1,
    )
    return summary, compute_verdict(summary, profile.expect)


@pytest.mark.parametrize("fault_type", ["w", "e", "b"])
@pytest.mark.parametrize("slot", ["exec", "staging"])
def test_esp_idf_copy_guard_verifies_the_booted_image(copy_guard_boot, fault_type, slot):
    profile, runtime, point = copy_guard_boot
    assert profile.expect.should_find_issues is False
    control = point("exec", "control", "staging")

    accepted = point(slot, fault_type, "staging")
    assert runtime["last_slot_hash_evidence"]["slot"] == slot
    assert accepted["signals"]["image_hash_actual"] == runtime["image_staging_sha256"]
    assert accepted["signals"]["image_hash_match"] == "staging_image"
    assert result_issue_reasons(accepted, "success") == []
    summary, verdict = _summarize_single_point(profile, control, accepted)
    assert summary["issue_points"] == 0
    assert verdict == "PASS"

    rejected_old = point(slot, fault_type, "exec")
    assert runtime["last_slot_hash_evidence"]["slot"] == slot
    assert rejected_old["signals"]["image_hash_actual"] == runtime["image_exec_sha256"]
    assert "content_criteria" in result_issue_reasons(rejected_old, "success")
    summary, verdict = _summarize_single_point(profile, control, rejected_old)
    assert summary["issue_points"] == 1
    assert verdict.startswith("FAIL")

    rejected_corrupt = point(slot, fault_type, "corrupted_staging")
    assert runtime["last_slot_hash_evidence"]["slot"] == slot
    assert rejected_corrupt["signals"]["image_hash_match"] == "unknown"
    assert rejected_corrupt["fault_class"] == "silent_corruption"
    assert "content_criteria" in result_issue_reasons(rejected_corrupt, "success")
    summary, verdict = _summarize_single_point(profile, control, rejected_corrupt)
    assert summary["issue_points"] == 1
    assert verdict.startswith("FAIL")


def test_esp_idf_copy_guard_clean_control_requires_the_installed_image(copy_guard_boot):
    profile, _, point = copy_guard_boot
    clean = point("exec", "control", "staging")
    assert clean["boot_outcome"] == "success"
    _validate_runtime_control_result(profile, clean)

    stale = point("exec", "control", "exec")
    assert stale["boot_outcome"] == "wrong_image"
    with pytest.raises(CleanControlFailedError):
        _validate_runtime_control_result(profile, stale)

    fallback = point("staging", "control", "staging")
    assert fallback["boot_outcome"] == "wrong_image"
    assert fallback["signals"]["vtor_ok"] is False
    with pytest.raises(CleanControlFailedError):
        _validate_runtime_control_result(profile, fallback)


@pytest.mark.parametrize("vtor_slot", ["any", "staging"])
@pytest.mark.parametrize("fault_type", ["w", "e", "b"])
def test_off_slot_boot_keeps_the_named_hash_slot_mismatch(copy_guard_boot, vtor_slot, fault_type):
    profile, runtime, point = copy_guard_boot
    control = point("exec", "control", "staging")
    runtime.update(
        success_vtor_slot=vtor_slot, success_image_hash_slot="exec",
        _success_criteria_overrides={},
    )
    row = point("staging", fault_type, "staging")
    assert row["boot_outcome"] == "success"
    assert row["signals"]["vtor_ok"] is True
    assert row["signals"]["image_hash_match"] == "skipped"
    assert "last_slot_hash_evidence" not in runtime
    assert result_issue_reasons(row, "success") == ["boot_outcome"]
    assert classify_issue_category(row) == "boot_mismatch"
    summary, verdict = _summarize_single_point(profile, control, row)
    assert summary["issue_points"] == 1
    assert verdict == "FAIL — found 1 issue points (1 boot mismatches, 0 semantic, 0 invariant)"


def test_off_slot_boot_cannot_pass_with_an_unchecked_allowlist(copy_guard_boot):
    profile, runtime, point = copy_guard_boot
    control = point("exec", "control", "staging")
    runtime.update(
        success_vtor_slot="any", success_image_hash_slot="exec",
        expected_exec_sha256="", expected_image_name="",
        allowed_image_hashes=[{"name": "exec", "sha256": runtime["image_exec_sha256"]}],
        _success_criteria_overrides={},
    )
    row = point("staging", "i", "staging")
    assert row["signals"]["vtor_ok"] is True
    assert row["signals"]["image_hash_match"] == "skipped"
    assert "last_slot_hash_evidence" not in runtime
    assert classify_instruction_skip_severity(row)["severity"] == "security_bypass"
    assert result_issue_reasons(row, "success") == ["content_criteria"]
    summary, verdict = _summarize_single_point(profile, control, row)
    assert summary["issue_points"] == 1
    assert verdict.startswith("FAIL")

    # With image_hash_slot: any, an allowed image in the booted staging slot is
    # hashed and passes, while an unapproved or corrupted digest fails.
    runtime.update(
        success_image_hash_slot="any",
        allowed_image_hashes=[{"name": "staging", "sha256": runtime["image_staging_sha256"]}],
    )
    allowed_row = point("staging", "i", "staging")
    assert runtime["last_slot_hash_evidence"]["slot"] == "staging"
    assert allowed_row["signals"]["image_hash_match"] == "staging_image"
    assert result_issue_reasons(allowed_row, "success") == []

    corrupt_row = point("staging", "i", "corrupted_staging")
    assert runtime["last_slot_hash_evidence"]["slot"] == "staging"
    assert corrupt_row["signals"]["image_hash_match"] == "unknown"
    assert classify_instruction_skip_severity(corrupt_row)["severity"] == "security_bypass"
    assert "content_criteria" in result_issue_reasons(corrupt_row, "success")


def test_esp_idf_no_crc_copy_guard_keeps_both_reported_findings():
    # Rows copied from the esp_idf_fault_no_crc_copy_guard quick report (control,
    # b:0 staging fallback with skipped exec hash, and b:1026 corrupted exec boot).
    profile = load_profile(
        ROOT / "profiles/esp_idf_fault_no_crc_copy_guard.yaml", repo_root=ROOT,
    )
    criteria = {
        "allow_fault_after_success": False,
        "allowed_images": [],
        "approved_image_running": None,
        "expected_image": "staging",
        "image_hash": True,
        "image_hash_slot": "exec",
        "vtor_slot": "any",
    }
    control = {
        "fault_at": -1,
        "fault_requested": -1,
        "fault_type": "control",
        "fault_injected": False,
        "is_control": True,
        "status": "not_cut",
        "boot_slot": "exec",
        "boot_outcome": "success",
        "effective_outcome": "success",
        "fault_class": "recoverable",
        "fault_address": "0x00080054",
        "operation_kind": "control",
        "actual_writes": 2057,
        "reset_kind": "power_on",
        "boot_reset_kinds": ["power_on"],
        "signals": {
            "vtor": "0x0000C000",
            "vtor_final": "0x0000C000",
            "vtor_sticky": True,
            "vtor_aligned": True,
            "vtor_ok": True,
            "pc": "0x00080054",
            "pc_sticky": True,
            "pc_sticky_value": "0x00080054",
            "pc_sticky_slot": "staging",
            "pc_ok": True,
            "execution_observed": True,
            "liveness_established": True,
            "content_criteria_ok": True,
            "content_mismatch": False,
            "expectations_met": True,
            "marker_ok": True,
            "marker_actual": "0x00000000",
            "image_hash_slot": "exec",
            "image_hash_match": "staging_image",
            "image_hash_actual": "86e5d66c3731c115eef49b1463f8b1d108cbc75aa3040ef059a3d949810c6b80",
            "image_hash_extent": 471040,
            "image_hash_extent_source": "last_erase_sector",
            "matched_image": "staging",
            "reset_vector_offset_ok": True,
            "trace_replay_mode": "execute",
        },
    }
    rows = [
        {
            "fault_at": 0,
            "fault_requested": 0,
            "fault_type": "b",
            "fault_requested_type": "b",
            "fault_injected": True,
            "is_control": False,
            "status": "cut_and_judged",
            "boot_slot": "staging",
            "boot_outcome": "success",
            "effective_outcome": "success",
            "fault_class": "recoverable",
            "closest_declared_image": "staging",
            "differing_bytes": 8169,
            "fault_address": "0x0000C000",
            "fault_pc": "0x0000028C",
            "fault_region": "data",
            "operation_kind": "program",
            "actual_writes": 0,
            "reset_kind": "power_on",
            "boot_reset_kinds": ["power_on"],
            "effective_success_criteria": criteria,
            "signals": {
                "vtor": "0x00080000",
                "vtor_final": "0x00080000",
                "vtor_sticky": True,
                "vtor_aligned": True,
                "vtor_ok": True,
                "pc": "0x00080054",
                "pc_sticky": True,
                "pc_sticky_value": "0x00080054",
                "pc_sticky_slot": "staging",
                "pc_ok": True,
                "execution_observed": True,
                "liveness_established": True,
                "content_criteria_ok": True,
                "content_mismatch": False,
                "expectations_met": True,
                "marker_ok": True,
                "marker_actual": "0x00000000",
                "image_hash_slot": "exec",
                "image_hash_match": "skipped",
                "reset_vector_offset_ok": True,
                "trace_replay_mode": "execute",
            },
        },
        {
            "fault_at": 1026,
            "fault_requested": 1026,
            "fault_type": "b",
            "fault_requested_type": "b",
            "fault_injected": True,
            "is_control": False,
            "status": "cut_and_judged",
            "boot_slot": "exec",
            "boot_outcome": "wrong_image",
            "effective_outcome": "wrong_image",
            "fault_class": "silent_corruption",
            "closest_declared_image": "staging",
            "differing_bytes": 4076,
            "fault_address": "0x0000D008",
            "fault_pc": "0x0000028C",
            "fault_region": "data",
            "operation_kind": "program",
            "actual_writes": 1026,
            "reset_kind": "power_on",
            "boot_reset_kinds": ["power_on"],
            "effective_success_criteria": criteria,
            "signals": {
                "vtor": "0x0000C000",
                "vtor_final": "0x0000C000",
                "vtor_sticky": True,
                "vtor_aligned": True,
                "vtor_ok": True,
                "pc": "0x00080054",
                "pc_sticky": True,
                "pc_sticky_value": "0x00080054",
                "pc_sticky_slot": "staging",
                "pc_ok": True,
                "execution_observed": True,
                "liveness_established": True,
                "content_criteria_ok": False,
                "content_mismatch": True,
                "expectations_met": False,
                "marker_ok": False,
                "marker_actual": "0x00000000",
                "image_hash_slot": "exec",
                "image_hash_match": "unknown",
                "image_hash_actual": "dc702afd45ee8ea01d82282d60d2d8736cd648363db604435a58527dc1a42746",
                "image_hash_extent": 471040,
                "image_hash_extent_source": "last_erase_sector",
                "previous_image_evidence": "different",
                "reset_vector_offset_ok": True,
                "trace_replay_mode": "execute",
            },
        },
    ]
    assert [classify_issue_category(row) for row in rows] == ["boot_mismatch", "boot_mismatch"]
    assert result_issue_reasons(rows[0], "success") == ["boot_outcome"]
    assert result_issue_reasons(rows[1], "success") == ["boot_outcome", "content_criteria"]
    summary = summarize_runtime_sweep(
        [control, *rows], total_writes=2052, profile=profile, expected_fault_points=2,
    )
    assert summary["issue_points"] == 2
    assert compute_verdict(summary, profile.expect) == "PASS — found 2 issue points (expected)"


@pytest.mark.parametrize(
    ("fixture", "verdict", "finding_ids"),
    [
        ("fixed", "PASS", set()),
        ("vulnerable", "FAIL", {"REVIEWED_VALUE_DIFFERS_FROM_SIGNED_VALUE"}),
    ],
)
def test_authorization_review_profiles_use_only_a_boot_control(
    fixture: str, verdict: str, finding_ids: set[str],
) -> None:
    profile = load_profile(ROOT / f"profiles/authorization_review_{fixture}.yaml", repo_root=ROOT)
    assert profile.fault_sweep.evaluation_mode == "execute"
    assert profile.fault_sweep.max_writes == 0
    assert profile.expect.should_find_issues is False
    assert analyze_authorization_review(profile.authorization_review)["verdict"] == "INCONCLUSIVE"
    trace = load_trace(ROOT / f"examples/authorization_review/{fixture}_trace.json")
    report = analyze_authorization_review(profile.authorization_review, [trace])
    assert report["verdict"] == verdict
    assert {item["id"] for item in report["findings"]} == finding_ids

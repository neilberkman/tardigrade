# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for failure explanations, calibration cache runtime helpers,
unified fault exception numbers, require_on_faulted schema default,
computed_vs_live classification, parallel sweep perf accounting, and corpus docs.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_bootloader  # noqa: E402
import boot_outcomes  # noqa: E402
import export_repro  # noqa: E402
import performance_budget  # noqa: E402
from invariants import FaultResult, InvariantViolation, check_stimulus_completion  # noqa: E402
from stimulus import StimulusAPI  # noqa: E402
from profile_loader import load_profile  # noqa: E402
from profile_schema import PROFILE_SECTIONS  # noqa: E402
from recovery_explanation import _endpoint, explain_recovery_failures  # noqa: E402
from source_locations import SourceLocations  # noqa: E402


# ---------------------------------------------------------------------------
# Item 460: preserve real fault types in explanations + document unexplained cases
# ---------------------------------------------------------------------------


def _make_row(
    fault_at: int,
    fault_type: str,
    *,
    outcome: str = "success",
    operation_kind: str = "program",
    ipsr: int = 0,
    extra: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    row: Dict[str, Any] = {
        "fault_at": fault_at,
        "fault_requested": fault_at,
        "fault_type": fault_type,
        "operation_kind": operation_kind,
        "fault_injected": True,
        "boot_outcome": outcome,
        "boot_slot": "primary" if outcome == "success" else None,
        "signals": {
            "pc": "0x08001000",
            "recovery_execution": {
                "ipsr": ipsr,
                "stop_reason": "success" if outcome == "success" else "fault_handler",
            },
        },
    }
    if extra:
        row.update(extra)
    return row


def test_mixed_power_loss_and_bit_corruption_explanations_preserve_fault_type_and_sibling(
    tmp_path: Path,
):
    elf = tmp_path / "dummy.elf"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 60)

    passing_pl_near = _make_row(4, "w", outcome="success")
    failing_bc = _make_row(5, "b", outcome="hard_fault", ipsr=3)
    passing_bc_far = _make_row(8, "b", outcome="success")
    failing_msa = _make_row(
        2, "a", outcome="no_boot", operation_kind="erase"
    )
    passing_msa = _make_row(
        3, "a", outcome="success", operation_kind="erase"
    )
    failing_iskip = _make_row(
        0x08001000,
        "i",
        outcome="hard_fault",
        operation_kind="other",
        ipsr=3,
    )
    rows = [
        passing_pl_near,
        failing_bc,
        passing_bc_far,
        failing_msa,
        passing_msa,
        failing_iskip,
    ]

    explain_recovery_failures(rows, "success", str(elf), str(tmp_path))

    bc_expl = failing_bc.get("failure_explanation")
    assert bc_expl is not None
    assert bc_expl["cuts"][0]["fault_type"] == "bit_corruption"
    assert bc_expl["cuts"][0]["operation"] == "write"
    assert bc_expl["passing_sibling"] is not None
    # Must pick the bit_corruption sibling at index 8, NOT power_loss at index 4.
    assert bc_expl["passing_sibling"]["operation_index"] == 8
    assert bc_expl["passing_sibling"]["fault_type"] == "bit_corruption"

    msa_expl = failing_msa.get("failure_explanation")
    assert msa_expl is not None
    assert msa_expl["cuts"][0]["fault_type"] == "multi_sector_atomicity"
    assert msa_expl["cuts"][0]["operation"] == "erase"
    assert msa_expl["passing_sibling"]["operation_index"] == 3
    assert msa_expl["passing_sibling"]["fault_type"] == "multi_sector_atomicity"

    # Non-program/erase fault type ('other') gets no explanation and is documented as 'no'.
    assert "failure_explanation" not in failing_iskip

    doc_text = (REPO_ROOT / "docs" / "failure-explanations.md").read_text(
        encoding="utf-8"
    )
    assert "instruction_skip" in doc_text
    assert "anti-rollback" in doc_text
    assert "outcome of the boot being explained" in doc_text or "boot being explained" in doc_text


# ---------------------------------------------------------------------------
# Item 461: calibration cache key hashes transitive runtime helpers
# ---------------------------------------------------------------------------


def test_calibration_cache_key_changes_when_runtime_helper_changes(
    tmp_path: Path, monkeypatch
):
    checkout = tmp_path / "checkout"
    (checkout / "scripts").mkdir(parents=True)
    (checkout / "tests").mkdir(parents=True)
    shutil.copytree(
        REPO_ROOT / "examples" / "phase2_mram_parity",
        checkout / "examples" / "phase2_mram_parity",
    )
    shutil.copytree(REPO_ROOT / "platforms", checkout / "platforms")
    shutil.copyfile(
        REPO_ROOT / "tests" / "ota_fault_point.robot",
        checkout / "tests" / "ota_fault_point.robot",
    )
    # Copy run_runtime_fault_sweep.py plus direct & transitive helpers.
    for helper in (
        "run_runtime_fault_sweep.py",
        "run_runtime_fault_sweep.resc",
        "load_peripherals.py",
        "stimulus.py",
        "boot_outcomes.py",
        "recovery_search.py",
        "recovery_state.py",
    ):
        shutil.copyfile(
            REPO_ROOT / "scripts" / helper,
            checkout / "scripts" / helper,
        )
    unrelated = checkout / "scripts" / "unrelated_unused_helper.py"
    unrelated.write_text("X = 1\n", encoding="utf-8")

    monkeypatch.setattr(audit_bootloader, "REPO_ROOT", checkout)
    profile = load_profile(
        checkout / "examples" / "phase2_mram_parity" / "profile_state_search.yaml"
    )
    base_key = audit_bootloader._compute_calibration_cache_key(
        profile, checkout, robot_suite="tests/ota_fault_point.robot"
    )

    # Unrelated scripts/*.py file must not perturb the cache key.
    unrelated.write_text("X = 2\n", encoding="utf-8")
    after_unrelated = audit_bootloader._compute_calibration_cache_key(
        profile, checkout, robot_suite="tests/ota_fault_point.robot"
    )
    assert after_unrelated == base_key

    # One-line change to direct runtime helper (stimulus.py) invalidates the cache key.
    stim = checkout / "scripts" / "stimulus.py"
    stim.write_text(stim.read_text(encoding="utf-8") + "\n# tweak\n", encoding="utf-8")
    after_direct = audit_bootloader._compute_calibration_cache_key(
        profile, checkout, robot_suite="tests/ota_fault_point.robot"
    )
    assert after_direct != base_key

    # One-line change to transitive runtime helper (recovery_state.py) invalidates too.
    rstate = checkout / "scripts" / "recovery_state.py"
    rstate.write_text(
        rstate.read_text(encoding="utf-8") + "\n# transitive tweak\n", encoding="utf-8"
    )
    after_transitive = audit_bootloader._compute_calibration_cache_key(
        profile, checkout, robot_suite="tests/ota_fault_point.robot"
    )
    assert after_transitive != after_direct


# ---------------------------------------------------------------------------
# Item 462: smaller code/doc/schema alignment fixes
# ---------------------------------------------------------------------------


def test_fault_exception_numbers_shared_between_audit_export_and_explanations(
    tmp_path: Path,
):
    assert boot_outcomes.FAULT_EXCEPTION_NUMBERS == (2, 3, 4, 5, 6)
    assert export_repro.FAULT_EXCEPTION_NUMBERS == boot_outcomes.FAULT_EXCEPTION_NUMBERS
    assert boot_outcomes.FAULT_EXCEPTION_NAMES[2] == "NMI"

    rendered_repro = export_repro._render_reproduce_recovery_py()
    assert "FAULT_EXCEPTION_NUMBERS = (2, 3, 4, 5, 6)" in rendered_repro
    assert "(3, 4, 5, 6)" not in rendered_repro

    runtime_src = (SCRIPTS_DIR / "run_runtime_fault_sweep.py").read_text(
        encoding="utf-8"
    )
    assert "FAULT_EXCEPTION_NUMBERS" in runtime_src
    assert "(3, 4, 5, 6)" not in runtime_src

    elf = tmp_path / "dummy.elf"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 60)
    row = _make_row(0, "w", outcome="hard_fault", ipsr=2)
    ep = _endpoint(row, "success", SourceLocations(str(elf), str(tmp_path)))
    assert ep["exception"] == "NMI"

    how_it_works = (REPO_ROOT / "docs" / "how-it-works.md").read_text(encoding="utf-8")
    assert "`IPSR` 2--6" in how_it_works
    assert "`IPSR` 3--6" not in how_it_works

    explanations_doc = (REPO_ROOT / "docs" / "failure-explanations.md").read_text(
        encoding="utf-8"
    )
    assert '"NMI"' in explanations_doc


def test_require_on_faulted_schema_default_matches_invariants_runtime():
    # Invariants default require_on_faulted to True when omitted.
    api = StimulusAPI(
        peripheral_resolver=lambda _name: (lambda _data: None),
        hook_installer=lambda _sym, _cb: (_sym, _cb),
        hook_remover=lambda _tok: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_loss",
    )
    api.queue_frame("uart", b"ping", response_predicate=lambda line: b"pong" in line)
    status = api.status()
    cycles = [
        {
            "cycle": 0,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "stimulus_status": status,
        }
    ]
    fault_res = FaultResult(
        fault_at=0,
        boot_outcome="success",
        boot_slot="exec",
        nvm_state=None,
        raw_log="",
        is_control=False,
    )
    with pytest.raises(InvariantViolation) as exc_info:
        check_stimulus_completion(
            fault_res,
            invariant_config={"stimulus_completion": {}},
            result_dict={"boot_cycles": cycles, "stimulus_status": status},
            boot_cycles=cycles,
        )
    assert exc_info.value.details["finding_code"] == "stimulus_incomplete"

    # Profile schema and rendered doc both report `true`.
    stim_sec = next(
        sec for sec in PROFILE_SECTIONS if sec.section_id == "stimulus"
    )
    req_field = next(f for f in stim_sec.fields if f.name == "require_on_faulted")
    assert req_field.default == "`true`"

    doc_text = (REPO_ROOT / "docs" / "writing-profiles.md").read_text(encoding="utf-8")
    assert "| `require_on_faulted` | bool | `true` |" in doc_text


def test_parallel_ordinary_sweep_sets_report_and_other_s_to_none():
    report = {
        "execution": {
            "workers": 4,
            "worker_sizing": {"effective_workers": 4},
        },
        "summary": {
            "wall_time_s": 10.0,
            "runtime_sweep": {
                "calibration_wall_s": 1.0,
                "boot_time_breakdown": {
                    "all_boots": {"count": 4, "total_s": 28.0},
                },
            },
        },
        "runtime_sweep_results": [
            {"fault_at": i, "fault_type": "w", "boot_outcome": "success", "elapsed_s": 7.0}
            for i in range(4)
        ],
    }
    analyzed = performance_budget.analyze_audit_report(report)
    breakdown = analyzed["campaign_wall_time_breakdown"]
    assert breakdown["parallel_workers"] == 4
    assert breakdown["phases_s"]["report_and_other_s"] is None


def test_chain_corpus_doc_mentions_replay_positions_opt_in():
    corpus_doc = (REPO_ROOT / "docs" / "chain-corpus.md").read_text(encoding="utf-8")
    assert "`replay_positions`" in corpus_doc

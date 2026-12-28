"""Tests for Item 150: verify_bundle() compares structured custom invariant details."""

from __future__ import annotations

import hashlib
import io
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import export_repro
import invariants
import repro_bundle_checks as bundle_checks


def test_builtin_invariant_names_stay_in_sync_with_registry() -> None:
    """Guard against drift between repro_bundle_checks and invariants._INVARIANT_REGISTRY."""
    expected = set(invariants._INVARIANT_REGISTRY) | {"invariant_evaluation_error"}
    assert bundle_checks._BUILTIN_INVARIANT_NAMES == expected


def _build_custom_invariant_bundle(
    tmp_path: Path,
    *,
    name: str,
    provider_code: str,
    recorded_state: dict,
    recorded_violation_details: dict,
) -> Path:
    """Export a standalone reproducer bundle carrying a custom invariant provider."""
    work = tmp_path / name
    work.mkdir()
    platform_path = work / "plat.repl"
    platform_path.write_text('using "platforms/stm32f4_fast.repl"\n', encoding="utf-8")
    elf_path = work / "fw.elf"
    elf_path.write_bytes(b"\x7fELF" + b"\x00" * 60)
    app_bin = work / "app.bin"
    app_bin.write_bytes(b"\x11" * 4096)

    provider_path = work / "custom_inv.py"
    provider_path.write_text(provider_code, encoding="utf-8")

    probe_path = work / "probe.py"
    probe_path.write_text(
        "def collect_state(bus=None, monitor=None, context=None):\n"
        "    return {}\n",
        encoding="utf-8",
    )

    profile_path = work / "profile.yaml"
    profile_path.write_text(
        f"""schema_version: 1
name: {name}
platform: {platform_path}
flash_backend: faultFlash
bootloader:
  elf: {elf_path}
  entry: 0x08000000
memory:
  sram: {{start: 0x20000000, end: 0x20002000}}
  slots:
    app: {{base: 0x08000000, size: 0x1000}}
images:
  app: {app_bin}
success_criteria:
  pc_in_slot: app
state_probe:
  script: {probe_path}
invariant_providers:
  - {provider_path}
invariants:
  - check_host_exchange
fault_sweep:
  evaluation_mode: execute
  run_duration: 1.0
""",
        encoding="utf-8",
    )

    nvm_bytes = b"\x11" * 4096
    nvm_sha = hashlib.sha256(nvm_bytes).hexdigest()
    snap_path = work / "snap.bin"
    snap_path.write_bytes(nvm_bytes)

    report_row = {
        "fault_at": 7,
        "fault_requested": 7,
        "fault_type": "w",
        "fault_injected": True,
        "fault_address": "0x08000000",
        "boot_outcome": "success",
        "boot_slot": "app",
        "fault_class": "semantic_issue",
        "fault_snapshot_file": str(snap_path),
        "fault_snapshot_sha256": nvm_sha,
        "semantic_state": recorded_state,
        "signals": {},
        "invariant_violations": [
            {
                "name": "check_host_exchange",
                "finding": "exchange_incomplete",
                "description": "host exchange incomplete",
                "details": recorded_violation_details,
            }
        ],
    }
    report = {
        "schema_version": 2,
        "profile": name,
        "profile_path": str(profile_path),
        "runtime_sweep_results": [report_row],
        "summary": {"runtime_sweep": {}},
        "verdict": "FAIL",
    }
    report_path = work / "report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")

    bundle_dir = work / "bundle"
    export_repro.export_reproducer(
        report=report_path,
        point="w[7]",
        profile=profile_path,
        output=bundle_dir,
        repo_root=ROOT,
    )
    return bundle_dir


def _write_replay_result(bundle_dir: Path, semantic_state: dict) -> None:
    (bundle_dir / "result.json").write_text(
        json.dumps(
            {
                "observed_outcome": "success",
                "boot_outcome": "success",
                "final_boot_outcome": "success",
                "boot_slot": "app",
                "semantic_state": semantic_state,
                "signals": {},
            }
        ),
        encoding="utf-8",
    )


@pytest.mark.parametrize("detail_key", ["evidence", "observed", "incomplete"])
def test_at1_and_at2_custom_invariant_evidence_compare_and_verify_bundle(
    tmp_path: Path, detail_key: str
) -> None:
    """AT1 & AT2: differing custom invariant details fail as changed; matching normalized details pass."""
    # Direct compare_failures() unit checks
    recorded = bundle_checks.invariant_failures(
        [
            {
                "name": "check_host_exchange",
                "description": "host exchange incomplete",
                "details": {
                    "finding_code": "exchange_incomplete",
                    "fault_at": 7,
                    detail_key: [
                        {"cycle": 0, "reason": "open_error"},
                        {"cycle": 2, "reason": "crc_bad"},
                    ],
                },
            }
        ]
    )
    same_reordered = bundle_checks.invariant_failures(
        [
            {
                "name": "check_host_exchange",
                "description": "host exchange incomplete",
                "details": {
                    "finding_code": "exchange_incomplete",
                    "fault_at": 99,  # volatile telemetry ignored
                    detail_key: [
                        {"reason": "crc_bad", "cycle": 2},
                        {"reason": "open_error", "cycle": 0},
                    ],
                },
            }
        ]
    )
    different_evidence = bundle_checks.invariant_failures(
        [
            {
                "name": "check_host_exchange",
                "description": "host exchange incomplete",
                "details": {
                    "finding_code": "exchange_incomplete",
                    detail_key: [{"cycle": 1, "reason": "no_reply"}],
                },
            }
        ]
    )

    match_cmp = bundle_checks.compare_failures(recorded, same_reordered)
    assert len(match_cmp["recurred"]) == 1
    assert match_cmp["changed"] == []
    assert match_cmp["missing"] == []
    assert match_cmp["unrecorded"] == []

    diff_cmp = bundle_checks.compare_failures(recorded, different_evidence)
    assert diff_cmp["recurred"] == []
    assert len(diff_cmp["changed"]) == 1
    assert diff_cmp["changed"][0]["finding"] == "exchange_incomplete"
    assert diff_cmp["changed"][0]["observed"] != diff_cmp["changed"][0]["observed_now"]

    # End-to-end export_reproducer + verify_bundle()
    provider_code = f"""
from invariants import InvariantViolation

def check_host_exchange(result, **_):
    state = result.nvm_state if isinstance(result.nvm_state, dict) else {{}}
    items = state.get("items") or []
    if items:
        raise InvariantViolation(
            invariant_name="check_host_exchange",
            description="host exchange incomplete",
            result=result,
            details={{
                "finding_code": "exchange_incomplete",
                "fault_at": result.fault_at,
                {detail_key!r}: items,
            }},
        )

def register_invariants():
    return {{"check_host_exchange": check_host_exchange}}
"""
    recorded_items = [
        {"cycle": 0, "reason": "open_error"},
        {"cycle": 2, "reason": "crc_bad"},
    ]
    bundle_dir = _build_custom_invariant_bundle(
        tmp_path,
        name="custom_" + detail_key,
        provider_code=provider_code,
        recorded_state={"items": recorded_items},
        recorded_violation_details={
            "finding_code": "exchange_incomplete",
            "fault_at": 7,
            detail_key: recorded_items,
        },
    )

    # AT2: Matching replay (different dict key order and list order) -> matches_report=True, exit 0
    _write_replay_result(
        bundle_dir,
        {
            "items": [
                {"reason": "crc_bad", "cycle": 2},
                {"reason": "open_error", "cycle": 0},
            ]
        },
    )
    out_ok = io.StringIO()
    rc_ok = bundle_checks.verify_bundle(bundle_dir, out=out_ok)
    assert rc_ok == 0, out_ok.getvalue()
    res_ok = json.loads((bundle_dir / "result.json").read_text(encoding="utf-8"))
    assert res_ok["matches_report"] is True
    assert len(res_ok["recurred_failures"]) == 1
    assert res_ok["changed_failures"] == []

    # AT1: Replay with different cycle/reason -> changed, matches_report=False, exit 1
    _write_replay_result(
        bundle_dir,
        {"items": [{"cycle": 1, "reason": "no_reply"}]},
    )
    out_bad = io.StringIO()
    rc_bad = bundle_checks.verify_bundle(bundle_dir, out=out_bad)
    assert rc_bad != 0
    res_bad = json.loads((bundle_dir / "result.json").read_text(encoding="utf-8"))
    assert res_bad["matches_report"] is False
    assert res_bad["recurred_failures"] == []
    assert len(res_bad["changed_failures"]) == 1
    assert res_bad["changed_failures"][0]["name"] == "check_host_exchange"
    assert "recorded" in out_bad.getvalue() and "observed" in out_bad.getvalue()


def test_explicit_evidence_key_takes_precedence_over_ancillary_diagnostics() -> None:
    """When details['evidence'] is present, extra diagnostic keys do not break matching."""
    recorded = bundle_checks.invariant_failures(
        [
            {
                "name": "check_host_exchange",
                "details": {
                    "finding_code": "exchange_incomplete",
                    "evidence": [{"cycle": 0, "reason": "open_error"}],
                    "ancillary_note": "audit-host-1",
                },
            }
        ]
    )
    replayed = bundle_checks.invariant_failures(
        [
            {
                "name": "check_host_exchange",
                "details": {
                    "finding_code": "exchange_incomplete",
                    "evidence": [{"reason": "open_error", "cycle": 0}],
                    "ancillary_note": "repro-host-2",
                },
            }
        ]
    )
    cmp_res = bundle_checks.compare_failures(recorded, replayed)
    assert len(cmp_res["recurred"]) == 1
    assert cmp_res["changed"] == []


def test_ordered_scalar_list_in_custom_details_preserves_order() -> None:
    """Ordered scalar sequences inside custom details are not silently reordered."""
    recorded = bundle_checks.invariant_failures(
        [
            {
                "name": "check_boot_sequence",
                "details": {
                    "finding_code": "sequence_mismatch",
                    "outcomes": ["hard_fault", "success"],
                },
            }
        ]
    )
    swapped = bundle_checks.invariant_failures(
        [
            {
                "name": "check_boot_sequence",
                "details": {
                    "finding_code": "sequence_mismatch",
                    "outcomes": ["success", "hard_fault"],
                },
            }
        ]
    )
    cmp_res = bundle_checks.compare_failures(recorded, swapped)
    assert cmp_res["recurred"] == []
    assert len(cmp_res["changed"]) == 1


def test_at3_builtin_after_cut_and_state_relations_stay_intact() -> None:
    """AT3: reference_state_atomicity after_cut/after_repeat and state_relations keep exact semantics."""
    # reference_state_atomicity staged evidence
    rsa_rec = bundle_checks.invariant_failures(
        [
            {
                "name": "reference_state_atomicity",
                "details": {
                    "finding_code": "ATOMICITY_BREAK",
                    "after_cut": [{"path": "q", "actual": 1}],
                    "after_repeat": [{"path": "q", "actual": 2}],
                    "cut_observations": [{"extra": "ignored_by_staged_rule"}],
                },
            }
        ]
    )
    rsa_same = bundle_checks.invariant_failures(
        [
            {
                "name": "reference_state_atomicity",
                "details": {
                    "finding_code": "ATOMICITY_BREAK",
                    "after_cut": [{"actual": 1, "path": "q"}],
                    "after_repeat": [{"actual": 2, "path": "q"}],
                    "cut_observations": [{"extra": "different_ancillary"}],
                },
            }
        ]
    )
    rsa_diff = bundle_checks.invariant_failures(
        [
            {
                "name": "reference_state_atomicity",
                "details": {
                    "finding_code": "ATOMICITY_BREAK",
                    "after_cut": [{"path": "q", "actual": 9}],
                    "after_repeat": [{"path": "q", "actual": 2}],
                },
            }
        ]
    )
    assert len(bundle_checks.compare_failures(rsa_rec, rsa_same)["recurred"]) == 1
    assert len(bundle_checks.compare_failures(rsa_rec, rsa_diff)["changed"]) == 1

    # state_relations observed_operands / observed_tuple
    sr_rec = bundle_checks.invariant_failures(
        [
            {
                "name": "state_relations",
                "details": {
                    "relation": "epoch_match",
                    "observed_operands": {"left": 1, "right": 2},
                },
            }
        ]
    )
    sr_same = bundle_checks.invariant_failures(
        [
            {
                "name": "state_relations",
                "details": {
                    "relation": "epoch_match",
                    "observed_operands": {"right": 2, "left": 1},
                },
            }
        ]
    )
    sr_diff = bundle_checks.invariant_failures(
        [
            {
                "name": "state_relations",
                "details": {
                    "relation": "epoch_match",
                    "observed_operands": {"left": 3, "right": 2},
                },
            }
        ]
    )
    assert len(bundle_checks.compare_failures(sr_rec, sr_same)["recurred"]) == 1
    assert len(bundle_checks.compare_failures(sr_rec, sr_diff)["changed"]) == 1

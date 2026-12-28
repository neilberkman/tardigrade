from __future__ import annotations

import json
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_bootloader  # noqa: E402
import audit_report  # noqa: E402
import markdown_summary  # noqa: E402
import profile_loader  # noqa: E402
import report_security_status  # noqa: E402
import result_checks  # noqa: E402
import verdicts  # noqa: E402
from fault_plan import CalibrationInputs, build_fault_plan  # noqa: E402
from fault_types import OTP_FAULT_TYPE_CODES  # noqa: E402
from test_modes_profiles_and_platforms import copy_guard_boot  # noqa: F401
from tardigrade import cli as tardigrade_cli  # noqa: E402


def _write_profile(tmp_path: Path, body: str, name: str = "item132") -> Path:
    path = tmp_path / f"{name}.yaml"
    path.write_text(textwrap.dedent(body).strip() + "\n", encoding="utf-8")
    return path


def test_structured_verdict_and_always_present_unclassified_findings(tmp_path: Path) -> None:
    profile = profile_loader.load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: structured_verdict
            description: test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            expect:
              should_find_issues: false
            """,
        )
    )
    rows = [
        {
            "is_control": True,
            "fault_at": -1,
            "fault_type": "control",
            "fault_injected": False,
            "boot_outcome": "success",
            "signals": {},
        },
        {
            "is_control": False,
            "fault_at": 1,
            "fault_requested": 1,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "hard_fault",
            "fault_class": "unrecoverable",
            "fault_snapshot": {
                "sha256": "11" * 32,
                "closest_declared_image": {"name": "staging", "differing_bytes": 12},
            },
            "signals": {},
        },
    ]
    result_checks.annotate_result_checks(rows, profile, repo_root=ROOT)
    sweep_summary = audit_report.summarize_runtime_sweep(
        rows,
        total_writes=2,
        profile=profile,
        expected_fault_points=1,
        expected_control_points=1,
        planned_fault_types=["w"],
    )
    assert sweep_summary["unclassified_findings"] == 1
    assert rows[1]["closest_declared_image"] == "staging"
    assert rows[1]["differing_bytes"] == 12
    assert rows[1]["failure_category"] == "fault_finding"

    # Simulate a warning attached to verdict (e.g. read-fault coverage warning).
    sweep_summary["read_fault"] = {"warning": "simulated coverage warning"}
    verdict = audit_report.compute_verdict(sweep_summary, profile.expect)
    report = {
        "profile": profile.name,
        "verdict": verdict,
        "summary": {"runtime_sweep": sweep_summary},
        "expect": {"should_find_issues": False, "mode": "regression"},
        "runtime_sweep_results": rows,
    }
    report_security_status.attach_security_aggregate(report)

    assert report["summary"]["verdict_status"] == "fail"
    assert report["summary"]["has_warnings"] is True
    assert report["summary"]["unclassified_findings"] == 1
    # Re-validating build_security_aggregate on the emitted report must NOT
    # flag the new summary fields as unsupported sections.
    rebuilt = report_security_status.build_security_aggregate(report)
    assert not any("unsupported section" in r for r in rebuilt["inconclusive_reasons"])


def test_verdict_summary_fields_distinguish_pass_fail_error_and_warnings() -> None:
    assert verdicts.verdict_summary_fields("PASS") == {
        "verdict_status": "pass",
        "has_warnings": False,
    }
    assert verdicts.verdict_summary_fields("PASS (WARNING: read-fault coverage)") == {
        "verdict_status": "pass",
        "has_warnings": True,
    }
    assert verdicts.verdict_summary_fields("FAIL -- found 1 issue points") == {
        "verdict_status": "fail",
        "has_warnings": False,
    }
    assert verdicts.verdict_summary_fields("INCONCLUSIVE -- state search stopped") == {
        "verdict_status": "error",
        "has_warnings": False,
    }
    assert verdicts.verdict_summary_fields(
        "FAIL -- campaign incomplete: 1 infrastructure error(s)",
        sweep_summary={"infrastructure_error_points": 1},
    ) == {
        "verdict_status": "error",
        "has_warnings": False,
    }


def test_row_failure_category_and_deduplicated_failed_checks_detail() -> None:
    rows = [
        # Initial timeout
        {
            "fault_at": 0,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "timeout",
            "timeout": True,
            "boot_cycles": [{"cycle": 0, "boot_outcome": "timeout", "stop_reason": "wall_timeout(5s)"}],
            "signals": {},
        },
        # Followup-only timeout (cycle 0 had concrete outcome)
        {
            "fault_at": 1,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "hard_fault",
            "boot_cycles": [
                {"cycle": 0, "boot_outcome": "hard_fault", "stop_reason": "lockup"},
                {"cycle": 1, "boot_outcome": "timeout", "stop_reason": "wall_timeout(5s)"},
            ],
            "signals": {},
        },
        # Infra error
        {
            "fault_at": 2,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "infra_error",
            "infrastructure_error": True,
            "signals": {},
        },
        # Pure invariant violation with duplicate check entries
        {
            "fault_at": 3,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "success",
            "invariant_violations": [
                {"name": "reference_state_atomicity", "details": {"finding_code": "untouched_changed"}},
                {"name": "reference_state_atomicity", "details": {"finding_code": "untouched_changed"}},
                {"name": "reference_state_atomicity", "details": {"finding_code": "verify_only_failed"}},
            ],
            "semantic_assertion_failures": [
                {"path": "records.header", "rule": "equals", "finding_code": "header_mismatch"},
            ],
            "signals": {},
        },
        # Clean success
        {
            "fault_at": 4,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "success",
            "signals": {},
        },
    ]
    for r in rows:
        result_checks._finalize_result_status(r)

    assert rows[0]["failure_category"] == "initial_timeout"
    assert rows[1]["failure_category"] == "followup_timeout"
    assert rows[2]["failure_category"] == "infra_error"
    assert rows[3]["failure_category"] == "invariant_violation"
    assert rows[3]["failed_checks_detail"] == [
        {"check": "reference_state_atomicity", "finding_code": "untouched_changed", "kind": "invariant"},
        {"check": "reference_state_atomicity", "finding_code": "verify_only_failed", "kind": "invariant"},
        {"check": "records.header", "finding_code": "header_mismatch", "kind": "semantic_assertion"},
    ]
    assert "failure_category" not in rows[4]


def test_chain_corpus_summary_exposes_entries_approximate_and_enforces_complete_gate(tmp_path: Path) -> None:
    profile = profile_loader.load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: corpus_approx
            description: test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            fault_sweep:
              evaluation_mode: execute
              phase2_fault:
                enabled: true
                state_search:
                  enabled: true
                  replay_only: true
                  corpus:
                    path: corpus.yaml
            expect:
              should_find_issues: false
            """,
        )
    )
    corpus_path = tmp_path / "corpus.yaml"
    import chain_corpus
    keys = [{
        "kind": "write",
        "function": "write_fn",
        "call_chain": ["caller"],
        "target": {"range": "exec", "offset": 0},
        "occurrence": 1,
        "index_hint": 0,
    }]
    approx_entry_id = chain_corpus.entry_id(keys)
    entry = {
        "id": approx_entry_id,
        "keys": keys,
        "purposes": ["regression"],
        "last_outcome": "no_boot",
        "signature": {"outcome": "no_boot"},
    }
    base_corpus = {"schema_version": 1, "entries": [entry], "retired": []}
    import yaml as _yaml
    corpus_path.write_text(_yaml.safe_dump(base_corpus), encoding="utf-8")
    context = {
        "config": profile.fault_sweep.phase2_fault.state_search.corpus,
        "path": corpus_path,
        "base": base_corpus,
        "file_sha256": audit_bootloader._chain_corpus_file_sha256(corpus_path),
    }
    rows = [
        {
            "fault_at": 0,
            "fault_type": "rs",
            "fault_injected": True,
            "boot_outcome": "no_boot",
            "corpus_replay": {
                "entry_id": approx_entry_id,
                "final": True,
                "resolutions": [{"status": "approximate", "differences": ["occurrence"]}],
            },
            "recovery_state_search_summary": {
                "corpus": {
                    "configured": True,
                    "entries_available": 1,
                    "entries_replayed": 1,
                    "entries_approximate": 1,
                    "entries_not_found": 0,
                    "entries_deferred": 0,
                    "replay_boots": 1,
                    "replay_boots_counted_in_states_booted": False,
                    "records": [
                        {
                            "entry_id": approx_entry_id,
                            "status": "replayed",
                            "resolutions": [{"status": "approximate", "differences": ["occurrence"]}],
                        }
                    ],
                },
            },
        }
    ]
    report, _err = audit_bootloader._finish_chain_corpus(context, profile, rows)
    assert report is not None
    assert report["entries_approximate"] == 1
    assert report["entries_not_found"] == 0
    assert report["summary"]["entries_approximate"] == 1
    assert report["summary"]["entries_not_found"] == 0

    sweep_summary = {
        "campaign_integrity": {"complete": True},
        "unclassified_findings": 0,
        "recovery_state_search": {
            "stopped_reason": "complete",
            "first_cut_states_computed": 1,
            "first_cuts_selected": 1,
            "states_booted": 1,
            "states_reused": 0,
            "states_computed": 1,
            "first_cuts_out_of_range": 0,
            "first_cut_programs_out_of_range": 0,
            "first_cut_erases_out_of_range": 0,
            "cross_checks_run": 0,
            "cross_checks_passed": 0,
            "corpus": {
                "configured": True,
                "entries_available": 1,
                "entries_replayed": 1,
                "entries_approximate": 1,
                "entries_not_found": 0,
                "entries_deferred": 0,
                "replay_boots": 0,
                "replay_boots_counted_in_states_booted": False,
                "replayed_here": True,
            },
        },
    }
    reason = audit_report.complete_state_search_policy_reason(sweep_summary)
    assert reason is not None
    assert "entries_approximate" in reason

    sweep_summary["recovery_state_search"]["corpus"]["entries_approximate"] = 0
    assert audit_report.complete_state_search_policy_reason(sweep_summary) is None

    sweep_summary["recovery_state_search"]["corpus"]["entries_replayed"] = 0
    sweep_summary["recovery_state_search"]["corpus"]["entries_not_found"] = 1
    reason_nf = audit_report.complete_state_search_policy_reason(sweep_summary)
    assert reason_nf is not None
    assert "entries_not_found" in reason_nf


@pytest.mark.parametrize("fault_name", ["command_drop", *OTP_FAULT_TYPE_CODES])
def test_evaluated_kind_gate_counts_command_and_otp_cuts(
    tmp_path: Path, copy_guard_boot, fault_name: str
) -> None:
    command_fault = fault_name == "command_drop"
    platform = (
        "platforms/cortex_m0_nvm_generic_ctrl.repl"
        if command_fault else "platforms/cortex_m0_otp.repl"
    )
    otp_peripheral = "nvm_controller: nvm_ctrl" if command_fault else "otp_peripheral: otp"
    otp_bound = "" if command_fault else "max_otp_blows: 1"
    profile = profile_loader.load_profile(
        _write_profile(
            tmp_path,
            f"""
            schema_version: 1
            name: evaluated_kind_gate
            platform: {platform}
            flash_backend: nvm_ctrl
            {otp_peripheral}
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: {{ start: 0x20000000, end: 0x20020000 }}
              write_granularity: 8
              slots:
                exec: {{ base: 0x10000000, size: 0x1000 }}
                staging: {{ base: 0x10001000, size: 0x1000 }}
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            fault_sweep:
              evaluation_mode: state
              max_writes: 1
              {otp_bound}
              fault_types: [{fault_name}]
              require_evaluated_points_per_kind: true
            expect:
              should_find_issues: false
            """,
            "gate",
        ),
        strict=True,
    )
    plan = build_fault_plan(profile, CalibrationInputs(max_writes=1, total_otp_blows=1))
    code, = plan.fault_types_list
    _, _, point = copy_guard_boot
    control = point("exec", "control", "staging")

    def summarize(rows):
        return audit_report.summarize_runtime_sweep(
            rows, total_writes=1, profile=profile, expected_fault_points=1,
            expected_control_points=1, planned_fault_types=plan.fault_types_list,
        )

    complete = summarize([control, point("exec", code, "staging")])
    assert not complete.get("zero_evaluated_fault_kinds")
    assert verdicts.is_pass_verdict(audit_report.compute_verdict(complete, profile.expect))

    missing = summarize([control])
    assert missing["zero_evaluated_fault_kinds"] == ["single_cut_program"]
    assert missing["campaign_complete"] is False
    verdict = audit_report.compute_verdict(missing, profile.expect)
    assert verdicts.verdict_summary_fields(verdict)["verdict_status"] == "fail"


def test_require_evaluated_points_per_kind_catches_zero_evaluated_erase_kind(tmp_path: Path) -> None:
    profile = profile_loader.load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: eval_kind_gate
            description: test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/vulnerable_ota/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            fault_sweep:
              fault_types: [power_loss, interrupted_erase]
              include_erase_fault_points: true
              require_evaluated_points_per_kind: true
            expect:
              should_find_issues: false
            """,
        )
    )
    assert profile.fault_sweep.require_evaluated_points_per_kind is True
    rows = [
        {
            "is_control": True,
            "fault_at": -1,
            "fault_type": "control",
            "fault_injected": False,
            "boot_outcome": "success",
            "signals": {},
        },
        {
            "is_control": False,
            "fault_at": 1,
            "fault_requested": 1,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "success",
            "signals": {},
        },
        # Erase point was planned (requested=1) but skipped before evaluation (evaluated=0)
        {
            "is_control": False,
            "fault_at": 0,
            "fault_requested": 0,
            "fault_type": "e",
            "fault_injected": False,
            "boot_outcome": "skipped",
            "skip_reason": "filtered_out",
            "signals": {},
        },
    ]
    sweep_summary = audit_report.summarize_runtime_sweep(
        rows,
        total_writes=2,
        profile=profile,
        expected_fault_points=2,
        expected_control_points=1,
        planned_fault_types=["w", "e"],
    )
    assert "single_cut_erase" in sweep_summary.get("zero_evaluated_fault_kinds", [])
    assert "single_cut_erase" in sweep_summary.get("zero_evaluated_fault_kind_error", "")
    assert sweep_summary["campaign_complete"] is False
    verdict = audit_report.compute_verdict(sweep_summary, profile.expect)
    assert verdict.startswith("FAIL")
    assert "single_cut_erase" in verdict

    # Negative check: once an erase point is evaluated, gate passes.
    rows[2]["fault_injected"] = True
    rows[2]["boot_outcome"] = "success"
    rows[2].pop("skip_reason", None)
    sweep_ok = audit_report.summarize_runtime_sweep(
        rows,
        total_writes=2,
        profile=profile,
        expected_fault_points=2,
        expected_control_points=1,
        planned_fault_types=["w", "e"],
    )
    assert "zero_evaluated_fault_kind_error" not in sweep_ok
    assert audit_report.compute_verdict(sweep_ok, profile.expect).startswith("PASS")


def test_markdown_summary_cli_aggregates_directory_and_enforces_fail_on_error(tmp_path: Path, capsys) -> None:
    rep_dir = tmp_path / "reports"
    rep_dir.mkdir()
    (rep_dir / "01_campaign_pass.json").write_text(
        json.dumps({
            "profile": "campaign_a",
            "verdict": "PASS",
            "summary": {
                "verdict_status": "pass",
                "has_warnings": False,
                "unclassified_findings": 0,
                "runtime_sweep": {
                    "issue_points": 0,
                    "point_counts": {"totals": {"evaluated": 50, "requested": 50}},
                },
            },
        }),
        encoding="utf-8",
    )
    (rep_dir / "02_campaign_fail.json").write_text(
        json.dumps({
            "profile": "campaign_b",
            "verdict": "FAIL -- found 2 issue points (WARNING: 1 points timed out)",
            "summary": {
                "verdict_status": "fail",
                "has_warnings": True,
                "unclassified_findings": 1,
                "runtime_sweep": {
                    "issue_points": 2,
                    "unclassified_findings": 1,
                    "point_counts": {"totals": {"evaluated": 39, "requested": 40}},
                },
            },
        }),
        encoding="utf-8",
    )
    (rep_dir / "03_state_search.json").write_text(
        json.dumps({
            "profile": "search_c",
            "verdict": "PASS",
            "summary": {
                "verdict_status": "pass",
                "has_warnings": False,
                "unclassified_findings": 0,
                "runtime_sweep": {
                    "issue_points": 3,
                    "unclassified_findings": 0,
                    "recovery_state_search": {
                        "states_booted": 12,
                        "states_reused": 8,
                        "states_computed": 20,
                    },
                },
                "chain_corpus": {
                    "entries_available": 4,
                    "entries_replayed": 4,
                    "entries_approximate": 1,
                    "entries_not_found": 0,
                    "entries_deferred": 0,
                },
            },
        }),
        encoding="utf-8",
    )
    # Non-report sidecar should be ignored when scanning directory.
    (rep_dir / "01_campaign_pass.json.read_fault_summary.json").write_text(
        json.dumps({"requested": False}), encoding="utf-8"
    )

    out_md = tmp_path / "summary.md"
    rc_ok = tardigrade_cli.main([
        "report", "--markdown-summary", str(rep_dir), "--output", str(out_md),
    ])
    assert rc_ok == 0
    md = out_md.read_text(encoding="utf-8")
    assert "## Tardigrade Audit Summary" in md
    assert "| 01_campaign_pass.json | campaign_a | campaign | PASS | 50 / 50 | 0 (0 / 0) | - | no | PASS |" in md
    assert "| 02_campaign_fail.json | campaign_b | campaign | FAIL | 39 / 40 | 2 (1 / 1) | - | yes |" in md
    assert "| 03_state_search.json | search_c | state-search | PASS | 20 / 20 | 3 (3 / 0) | 4/4 approx=1 | no | PASS |" in md

    rc_fail = tardigrade_cli.main([
        "report", "--markdown-summary", str(rep_dir), "--fail-on-error",
    ])
    assert rc_fail == 1
    captured = capsys.readouterr()
    assert "02_campaign_fail.json" in captured.out

    # Passing-only subset exits 0 even with --fail-on-error
    rc_pass_only = tardigrade_cli.main([
        "report", "--markdown-summary",
        str(rep_dir / "01_campaign_pass.json"),
        str(rep_dir / "03_state_search.json"),
        "--fail-on-error",
    ])
    assert rc_pass_only == 0

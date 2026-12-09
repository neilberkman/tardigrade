# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for ownership verdict explanations/links and report cleanliness."""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import qualify_ownership_verdict, summarize_runtime_sweep  # noqa: E402
from clause_evidence import clause_evidence, clause_html  # noqa: E402
from clause_mapping import decision_wording  # noqa: E402
from merge_runtime_sweep_reports import merge_runtime_sweep_payloads  # noqa: E402
from profile_loader import load_profile  # noqa: E402
from render_results_html import (  # noqa: E402
    render_audit_card,
    render_ownership_layout_panel,
)


# ---------------------------------------------------------------------------
# Item 261: Explain verdict suffixes in getting-started and link in HTML
# ---------------------------------------------------------------------------


def test_getting_started_explains_every_verdict_suffix() -> None:
    doc = (ROOT / "docs/getting-started.md").read_text(encoding="utf-8")
    match = re.search(r"^### Verdict\s*\n(.*?)(?=^### |\Z)", doc, re.M | re.S)
    assert match is not None, "### Verdict section missing from docs/getting-started.md"
    verdict_section = match.group(1)

    audit_report_src = (SCRIPTS / "audit_report.py").read_text(encoding="utf-8")
    # Every suffix/warning pattern appended to PASS/verdict in audit_report.py:
    assert "whole-device layout not assessed" in audit_report_src
    for expected_phrase in (
        "whole-device layout not assessed",
        "ownership_manifest_complete",
        "previous_image",
        "points timed out",
        "dropped unsupported fault type(s)",
    ):
        assert expected_phrase in verdict_section, (
            f"Verdict suffix/warning {expected_phrase!r} not explained in "
            "docs/getting-started.md ### Verdict"
        )


def test_html_report_links_ownership_verdict_to_panel(tmp_path: Path) -> None:
    plan = {
        "status": "not_assessed",
        "reason": "ownership manifest completeness was not asserted",
        "regions": [],
        "bounds": [],
    }
    verdict = qualify_ownership_verdict("PASS", plan)
    assert verdict == "PASS — whole-device layout not assessed"

    payload = {
        "profile": "naive_bare_copy",
        "verdict": verdict,
        "expect": {"control_outcome": "success"},
        "summary": {
            "runtime_sweep": {
                "total_fault_points": 3,
                "bricks": 3,
                "issue_points": 3,
                "brick_rate": 1.0,
                "control": {"boot_outcome": "success", "effective_outcome": "success"},
            },
            "ownership_layout": plan,
        },
        "runtime_sweep_results": [],
    }
    card_html, _ = render_audit_card(tmp_path / "naive_bare_copy.json", payload)
    expected_anchor = "ownership-layout-naive_bare_copy"
    assert f"id='{expected_anchor}'" in card_html
    assert (
        f"<a href='#{expected_anchor}'" in card_html
        and ">whole-device layout not assessed</a>" in card_html
    )

    # Standalone panel default signature stays backwards-compatible.
    panel = render_ownership_layout_panel({"summary": {"ownership_layout": plan}})
    assert "id='ownership-layout-panel'" in panel
    assert "NOT ASSESSED" in panel


# ---------------------------------------------------------------------------
# Item 265: Omit unconfigured rc_injection_config & otadata_*; clause omissions
# ---------------------------------------------------------------------------


def test_rc_injection_config_only_present_when_configured(tmp_path: Path) -> None:
    minimal = load_profile(ROOT / "profiles/naive_bare_copy.yaml", repo_root=ROOT)
    assert minimal.fault_sweep.has_rc_injection() is False

    rc_prof = load_profile(
        ROOT / "profiles/mcuboot_head_move_nrf52_revert_power_and_controller_faults.yaml",
        repo_root=ROOT,
    )
    assert rc_prof.fault_sweep.has_rc_injection() is True

    # HTML card omits rc-injection section when rc_injection_config is absent.
    card_html, _ = render_audit_card(
        tmp_path / "minimal.json",
        {
            "profile": "naive_bare_copy",
            "verdict": "PASS — whole-device layout not assessed",
            "expect": {"control_outcome": "success"},
            "summary": {
                "runtime_sweep": {
                    "total_fault_points": 3,
                    "bricks": 3,
                    "issue_points": 3,
                    "brick_rate": 1.0,
                    "control": {"boot_outcome": "success"},
                }
            },
            "runtime_sweep_results": [],
        },
    )
    assert "rc-injection contract" not in card_html
    assert "flash_area_write" not in card_html


def test_merge_runtime_sweep_payloads_omits_unconfigured_rc_injection_config() -> None:
    def _slice_payload(point: int) -> dict:
        return {
            "profile": "minimal_demo",
            "schema_version": 1,
            "calibrated_writes": 10,
            "calibrated_erases": 0,
            "setup_writes": 0,
            "expect": {"should_find_issues": False, "control_outcome": "success"},
            "runtime_sweep_plan": [{"fault_at": point, "fault_type": "w"}],
            "runtime_sweep_results": [
                {
                    "fault_at": -1,
                    "fault_requested": -1,
                    "fault_type": "control",
                    "is_control": True,
                    "fault_injected": False,
                    "boot_outcome": "success",
                    "signals": {},
                },
                {
                    "fault_at": point,
                    "fault_requested": point,
                    "fault_type": "w",
                    "fault_injected": True,
                    "boot_outcome": "success",
                    "signals": {},
                },
            ],
            "summary": {"runtime_sweep": {}},
        }

    merged = merge_runtime_sweep_payloads([_slice_payload(1), _slice_payload(2)])
    assert "rc_injection_config" not in merged

    p1 = _slice_payload(1)
    p2 = _slice_payload(2)
    rc_cfg = {"symbols": ["flash_area_write"], "return_value": 0xFFFFFFFB, "return_register": 0}
    p1["rc_injection_config"] = rc_cfg
    p2["rc_injection_config"] = dict(rc_cfg)
    merged_rc = merge_runtime_sweep_payloads([p1, p2])
    assert merged_rc["rc_injection_config"] == rc_cfg


def test_runtime_script_guards_otadata_signals_behind_success_otadata_expect() -> None:
    source = (SCRIPTS / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    tree = ast.parse(source, filename="run_runtime_fault_sweep.py")
    func = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "evaluate_boot_outcome"
    )
    func_src = ast.get_source_segment(source, func)
    assert func_src is not None
    # Verify both collect_otadata_signals() and otadata_expect_* assignments are inside
    # `if success_otadata_expect:` blocks rather than unconditionally executed.
    assert "if success_otadata_expect:\n        signals.update(collect_otadata_signals())" in func_src
    assert (
        "if success_otadata_expect:\n"
        "        signals['otadata_expect_scope'] = success_otadata_expect_scope\n"
        "        signals['otadata_expect_enforced'] = enforce_otadata_expect\n"
        "        signals['otadata_expect_ok'] = otadata_expect_ok"
    ) in func_src


def test_clause_evidence_explains_omissions_without_decision_wording() -> None:
    def _complete_report(profile_name: str, fault_rows: list[dict]) -> dict:
        rows = [
            {
                "fault_at": -1,
                "fault_requested": -1,
                "fault_type": "control",
                "is_control": True,
                "fault_injected": False,
                "boot_outcome": "success",
                "signals": {},
            },
            *fault_rows,
        ]
        sweep = summarize_runtime_sweep(
            rows,
            expected_fault_points=len(fault_rows),
            expected_control_points=1,
        )
        return {
            "profile": profile_name,
            "verdict": "PASS",
            "expect": {"control_outcome": "success"},
            "summary": {"runtime_sweep": sweep},
            "runtime_sweep_results": rows,
        }

    # 1. State-mode rows without image_digest or verification_probe -> omitted for lacking criteria.
    report_no_digest = _complete_report(
        "naive_bare_copy",
        [
            {
                "fault_at": idx,
                "fault_requested": idx,
                "fault_type": "w",
                "fault_injected": True,
                "boot_outcome": "no_boot",
                "signals": {},
            }
            for idx in (1, 2, 3)
        ],
    )
    section = clause_evidence(report_no_digest)
    assert not decision_wording(json.dumps(section))
    markup = clause_html(section)
    assert not decision_wording(markup)

    # Second clause selects image_digest/verification_probe (none recorded in state mode).
    second_clause_campaign = section["clauses"][1]["campaigns"][0]
    assert second_clause_campaign["points_evaluated"] == 0
    assert second_clause_campaign["returned_points_omitted"] == 3
    reasons_text = " ".join(second_clause_campaign["omission_reasons"])
    assert "3 point(s) recorded none of the selected criteria" in reasons_text
    assert "image_digest" in reasons_text
    assert "Omission reasons" in markup

    # 2. Non-interruption fault (e.g. bit_corruption 'b') omitted from interruption-scoped clause.
    report_non_interruption = _complete_report(
        "bit_corrupt_only",
        [
            {
                "fault_at": 1,
                "fault_requested": 1,
                "fault_type": "b",
                "fault_injected": True,
                "boot_outcome": "success",
                "signals": {"vtor": "0x0000C000"},
            }
        ],
    )
    sec_skip = clause_evidence(report_non_interruption)
    assert not decision_wording(json.dumps(sec_skip))
    first_clause_campaign = sec_skip["clauses"][0]["campaigns"][0]
    assert any("outside fault_scope 'interruption'" in r for r in first_clause_campaign["omission_reasons"])

    # 3. Campaign with unresolved gaps explains that points were omitted due to gaps.
    report_gap = {
        "profile": "incomplete_run",
        "expect": {"control_outcome": "success"},
        "summary": {
            "runtime_sweep": {
                "requested_fault_points": 2,
                "campaign_complete": False,
                "campaign_integrity": {"complete": False},
            }
        },
        "runtime_sweep_results": [
            {
                "fault_at": 1,
                "fault_type": "w",
                "fault_injected": True,
                "boot_outcome": "success",
                "signals": {},
            }
        ],
    }
    sec_gap = clause_evidence(report_gap)
    assert not decision_wording(json.dumps(sec_gap))
    gap_campaign = sec_gap["clauses"][0]["campaigns"][0]
    assert any("unresolved gaps" in r for r in gap_campaign["omission_reasons"])

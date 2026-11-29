# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""A row that violates several state relations reports each of them."""

import argparse
import html
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from fault_classification import classify_issue_category, result_issue_reasons
from fault_inject import FaultResult
from finding_validator import _state_relation_summary
from invariants import InvariantViolation, check_state_relations, run_invariants
from profile_loader import load_profile
from report_formats import saved_run, write_formats
from report_points import point_findings
from report_security_status import _relation_findings
from result_checks import annotate_result_checks
from sweep import _evaluate_component_state_relations

PROFILE = ROOT / "examples/log_kv_recovery/profile.yaml"


def compare(name, path, op, value):
    return {"name": name, "compare": {"left": {"source": "post", "path": path}, "op": op, "right": {"value": value}}}


CONFIG = {"state_relations": [
    compare("a_is_one", "a", "eq", 1),
    compare("b_is_two", "b", "eq", 2),
    {"name": "pair_allowed", "allowed_tuples": {
        "fields": [{"source": "post", "path": "a"}, {"source": "post", "path": "b"}], "values": [[1, 2], [3, 4]]}},
    {"name": "skipped", "when": compare("", "a", "eq", 99)["compare"], "compare": compare("", "b", "eq", 0)["compare"]},
    compare("c_at_least_five", "c", "ge", 5),
]}


def result(state):
    return FaultResult(fault_at=4, boot_outcome="success", boot_slot="exec", nvm_state=state, raw_log="")


def relations(violations):
    return [violation.details.get("relation", violation.invariant_name) for violation in violations]


def test_every_violated_relation_is_collected_in_declaration_order():
    violations = run_invariants(result({"a": 7, "b": 8, "c": 1}), [check_state_relations], invariant_config=CONFIG)
    assert relations(violations) == ["a_is_one", "b_is_two", "pair_allowed", "c_at_least_five"]
    assert all(violation.invariant_name == "state_relations" for violation in violations)
    assert violations[2].details["observed_tuple"] == [7, 8]
    assert violations[3].details["observed_operands"] == {"left": 1, "right": 5}
    assert run_invariants(result({"a": 1, "b": 2, "c": 5}), [check_state_relations], invariant_config=CONFIG) == []
    assert relations(run_invariants(
        result({"a": 1, "b": 2, "c": 4}), [check_state_relations], invariant_config=CONFIG)) == ["c_at_least_five"]

    # A direct caller still gets the first violation; the rest travel with it.
    with pytest.raises(InvariantViolation) as raised:
        check_state_relations(result({"a": 7, "b": 2, "c": 1}), invariant_config=CONFIG)
    assert raised.value.details["relation"] == "a_is_one"
    assert relations(raised.value.additional_violations) == ["pair_allowed", "c_at_least_five"]


def test_evaluation_error_keeps_its_precedence():
    # `c` is missing. Before any violation that is an evaluation error, as
    # before. After one, the violations found up to the error are reported.
    clean_until_error = run_invariants(result({"a": 1, "b": 2}), [check_state_relations], invariant_config=CONFIG)
    assert [violation.invariant_name for violation in clean_until_error] == ["invariant_evaluation_error"]
    violated_first = run_invariants(result({"a": 7, "b": 8}), [check_state_relations], invariant_config=CONFIG)
    assert relations(violated_first) == ["a_is_one", "b_is_two", "pair_allowed"]


def checked_row(index, state):
    return {"fault_type": "w", "fault_requested": index, "fault_at": index, "fault_injected": True,
            "boot_outcome": "success", "boot_slot": "exec", "semantic_state": state}


def test_row_findings_explanation_and_report_formats_list_every_relation(tmp_path):
    profile = load_profile(PROFILE)
    lost = {"records": {"key1": 0x111111, "key2": 0, "key3": 0}, "updated_record_ok": False,
            "live_records": 1, "sequence": 2}
    kept = {"records": {"key1": 0x111111, "key2": 0x222222, "key3": 0x333333}, "updated_record_ok": True,
            "live_records": 3, "sequence": 9}
    failed, passed = checked_row(2, lost), checked_row(1, kept)
    annotate_result_checks([passed, failed], profile, repo_root=ROOT)

    assert "invariant_violations" not in passed
    names = [item["details"]["relation"] for item in failed["invariant_violations"]]
    assert names == ["untouched_record_preserved", "updated_record_old_or_new", "sequence_never_regresses"]
    assert [item["name"] for item in failed["invariant_violations"]] == ["state_relations"] * 3
    assert "infrastructure_error" not in failed

    # One issue point, one category, whatever the number of relations.
    assert result_issue_reasons(failed, "success") == ["semantic_assertion", "invariant"]
    assert classify_issue_category(failed, "success") == "semantic"
    findings = list(point_findings(failed, "success", "runtime_sweep_results"))
    assert [finding.rule for finding in findings] == ["semantic_assertion", "invariant", "invariant", "invariant"]
    assert len(set(findings)) == 4
    assert _state_relation_summary(failed)["relation"] == "untouched_record_preserved"
    assert [len(part) for part in _relation_findings(failed["invariant_violations"], "row")] == [3, 0]

    report = saved_run({"runtime_sweep_results": [passed, failed]}, tmp_path / "audit.json", ROOT, PROFILE)
    args = argparse.Namespace(junit=tmp_path / "junit", sarif=tmp_path / "sarif", html=tmp_path / "html")
    write_formats(args, [report], ROOT)
    explanation = failed["failure_explanation"]
    assert [check["message"].split("'")[1] for check in explanation["failed_checks"][1:]] == names
    for name in names:
        assert f"State relation '{name}' rejected" in explanation["message"]

    cases = ET.parse(args.junit).findall(".//testcase")
    failures = [case.find("failure") for case in cases if case.find("failure") is not None]
    assert len(cases) == 2 and len(failures) == 1
    assert failures[0].get("message") == explanation["message"]
    sarif = json.loads(args.sarif.read_text())["runs"][0]["results"]
    assert sorted(item["ruleId"] for item in sarif) == ["invariant", "semantic_assertion"]
    for item in sarif:
        assert len(item["properties"]["points"]) == 1
        assert all(f"State relation '{name}' rejected" in item["message"]["text"] for name in names)
    page = html.unescape(args.html.read_text())
    assert all(f"State relation '{name}' rejected" in page for name in names)


def test_multi_component_relations_report_every_violation():
    from types import SimpleNamespace

    config = {"state_relations": [
        {"name": "same_generation", "compare": {
            "left": {"source": "post", "path": "components.controller.generation"}, "op": "eq",
            "right": {"source": "post", "path": "components.worker.generation"}}},
        {"name": "worker_not_ahead", "compare": {
            "left": {"source": "post", "path": "components.worker.generation"}, "op": "le",
            "right": {"source": "post", "path": "components.controller.generation"}}},
    ]}
    profile = SimpleNamespace(invariants=["state_relations"], invariant_config=config)
    combined = {"fault_at": 3, "combined_outcome": "success", "is_control": False, "per_component": {
        "controller": {"boot_outcome": "success", "semantic_state": {"generation": 1}},
        "worker": {"boot_outcome": "success", "semantic_state": {"generation": 4}}}}
    violations = _evaluate_component_state_relations(combined, profile)
    assert [item["details"]["relation"] for item in violations] == ["same_generation", "worker_not_ahead"]
    assert all(item["name"] == "state_relations" and not item["infrastructure_error"] for item in violations)
    assert [len(part) for part in _relation_findings(violations, "combined")] == [2, 0]


def test_reproducer_bundle_checks_match_every_recorded_relation(tmp_path):
    import repro_bundle_checks as bundle_checks

    profile = load_profile(PROFILE)
    lost = {"records": {"key1": 0x111111, "key2": 0, "key3": 0}, "updated_record_ok": False,
            "live_records": 3, "sequence": 2}
    row = checked_row(2, lost)
    annotate_result_checks([row], profile, repo_root=ROOT)
    recorded = bundle_checks.recorded_failures(row)
    assert [item["relation"] for item in recorded] == [
        "untouched_record_preserved", "updated_record_old_or_new", "sequence_never_regresses"]

    config = {"invariants": ["state_relations"], "invariant_config": profile.invariant_config,
              "row_inputs": {"fault_at": 2, "fault_type": "w"}}
    bundle_result = {"observed_outcome": "success", "boot_slot": "exec", "semantic_state": lost}
    observed = bundle_checks.observed_failures(bundle_result, config, tmp_path)
    comparison = bundle_checks.compare_failures(recorded, observed)
    assert [len(comparison[name]) for name in ("recurred", "changed", "missing", "unrecorded")] == [3, 0, 0, 0]

    # A row recorded before every relation was reported lists the first only.
    # A bundle checked now observes the others and says the row lacks them.
    older = bundle_checks.compare_failures(recorded[:1], observed)
    assert [item["relation"] for item in older["unrecorded"]] == [
        "updated_record_old_or_new", "sequence_never_regresses"]
    assert len(older["recurred"]) == 1 and not older["missing"]

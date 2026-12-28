# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Explanations for boots that succeed and then fail the profile's checks."""

import argparse
import base64
import html
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from recovery_explanation import explain_recovery_failures
from recovery_state import PersistentState, merge_operation_traces
from report_formats import saved_run, write_formats

BASE = 0x1000
ELF = ROOT / "examples/log_kv_recovery/firmware.elf"
RELATION = {"name": "state_relations", "finding": "STATE_RELATION_VIOLATION",
            "description": "State relation 'untouched_record_preserved' rejected resolved operands."}
SEQUENCE = {"name": "state_relations", "finding": "STATE_RELATION_VIOLATION",
            "description": "State relation 'sequence_never_regresses' rejected resolved operands."}
ASSERTION = {"scope": "always", "path": "semantic_state.live_records", "expected": 3, "actual": 1}


def nvm(data):
    return PersistentState.from_bytes(bytes(data), base_address=BASE)


def encoded(data):
    return {"base_address": hex(BASE), "size": len(data),
            "zlib_b64": base64.b64encode(zlib.compress(bytes(data), 1)).decode("ascii")}


def searched(indices, data, *, violations=(), assertions=(), outcome="success", context=None):
    """One state-search row and the persistent state its recovery boot started from."""
    state = nvm(data)
    cuts = [{"operation": "write", "operation_index": index, "fault_type": "power_loss",
             "address": f"0x{BASE + index:08X}"} for index in indices]
    if context:
        cuts[-1].update(pc=context.split("@")[0], call_context=context)
    # The search records each booted state on its row, as the runner does.
    row = {"fault_type": "rs", "fault_requested": 0, "fault_injected": True, "boot_outcome": outcome,
           "_pre_recovery_state": encoded(data),
           "recovery_state_search": {"chain": {"cuts": cuts}, "state_identity": state.identity_hex()}}
    if violations:
        row["invariant_violations"] = list(violations)
    if assertions:
        row["semantic_assertion_failures"] = list(assertions)
    return row, state


def explain(pairs, **options):
    """Run the explanation as the audit does."""
    rows = [row for row, _ in pairs]
    explain_recovery_failures(rows, "success", options.pop("elf", None), ROOT, **options)
    return rows


def ranges(row):
    return [(span["address"], span["failing_hex"], span["passing_hex"])
            for span in row["failure_explanation"]["state_comparison"]["ranges"]]


def test_check_failure_on_a_successful_boot_is_compared_with_its_passing_sibling():
    passed, failed, boot_failed = explain([
        searched([0], b"\x00\x00\x00\x00"),
        searched([1], b"\x00\x07\x00\x00", violations=[RELATION], assertions=[ASSERTION]),
        searched([2], b"\x00\x07\x09\x00", outcome="no_boot"),
    ])
    assert "_pre_recovery_state" not in passed and "_pre_recovery_state" not in failed and "failure_explanation" not in passed
    explanation = failed["failure_explanation"]
    assert explanation["recovery"]["outcome"] == "success"
    assert explanation["passing_sibling"] == {
        "operation_index": 0, "fault_type": "power_loss",
        "state_identity": passed["recovery_state_search"]["state_identity"]}
    assert explanation["comparison_reference"] == {
        "kind": "passing_sibling", "reason": "nearest_passing_sibling",
        "state_identity": passed["recovery_state_search"]["state_identity"],
        "cuts": [{"operation": "write", "operation_index": 0, "fault_type": "power_loss",
                  "address": "0x00001000"}]}
    assert ranges(failed) == [("0x00001001", "07", "00")]
    assert [check["rule"] for check in explanation["failed_checks"]] == ["semantic_assertion", "invariant"]
    message = explanation["message"]
    assert "holding 07 instead of 00; recovery observed success" in message
    assert "Checks failed after this boot: always semantic_state.live_records" in message
    assert "State relation 'untouched_record_preserved' rejected resolved operands. " in message
    assert message.endswith("Compared with the nearest passing sibling, write 0.")
    # A boot-level failure keeps its keys and is compared as before.
    boot = boot_failed["failure_explanation"]
    assert sorted(boot) == ["cuts", "message", "passing_sibling", "recovery", "state_comparison"]
    assert boot["passing_sibling"]["operation_index"] == 0
    assert ranges(boot_failed) == [("0x00001001", "0709", "0000")]


def test_without_a_passing_sibling_the_nearest_differing_cut_is_compared():
    context = "0x10000008@0x10000139"
    pairs = [
        searched([1], b"\x01\x00\x00\x00", violations=[SEQUENCE], context=context),
        searched([2], b"\x01\x02\x00\x00", violations=[SEQUENCE]),
        searched([5], b"\x01\x02\x05\x00", violations=[RELATION]),
        searched([9], b"\x01\x02\x05\x09", outcome="no_boot"),
    ]
    first, second, third, boot_failed = explain(pairs, elf=ELF, driver_functions=["mram_write"])

    reference = second["failure_explanation"]["comparison_reference"]
    assert (reference["kind"], reference["reason"]) == ("differing_cut", "no_passing_sibling")
    # Cut 1 is nearer than cut 5. Its finding is the same; its state is not.
    assert reference["differences"] == ["persistent_state"]
    assert reference["state_identity"] == first["recovery_state_search"]["state_identity"]
    assert reference["findings"] == [
        "state_relations STATE_RELATION_VIOLATION: " + SEQUENCE["description"]]
    assert ranges(second) == [("0x00001001", "02", "00")]
    assert second["failure_explanation"]["passing_sibling"] is None
    # Both cuts resolve to the function that wrote and to its caller.
    cut = reference["cuts"][0]
    assert [frame["function"] for frame in cut["call_chain"]] == ["mram_write", "dir_relocate"]
    assert cut["source"]["function"] == "dir_relocate"
    assert first["failure_explanation"]["cuts"][0]["source"]["function"] == "dir_relocate"
    message = second["failure_explanation"]["message"]
    assert "holding 02 where the compared cut holds 00" in message
    assert message.endswith(
        "No passing sibling was observed, so the comparison is with the nearest cut whose "
        "persistent state differs, write 1 in dir_relocate at examples/log_kv_recovery/firmware.c:130.")

    third_reference = third["failure_explanation"]["comparison_reference"]
    assert third_reference["cuts"][0]["operation_index"] == 2
    assert third_reference["differences"] == ["finding", "persistent_state"]
    assert "whose finding and persistent state differ, write 2." in third["failure_explanation"]["message"]

    # Boot-level failures are explained as before.
    boot = boot_failed["failure_explanation"]
    assert "comparison_reference" not in boot and "failed_checks" not in boot
    assert boot["state_comparison"] == {"status": "no_passing_sibling"}
    assert boot["message"].startswith("cut at write 9 (0x00001009) leaves persistent state with no passing sibling")


def test_resolving_the_compared_cut_leaves_its_report_row_alone():
    context = "0x10000008@0x10000139"
    compared, failed = searched([1], b"\x01\x00", context=context), searched([2], b"\x01\x02", violations=[RELATION])
    compared[0]["boot_outcome"] = "timeout"
    compared[0]["timeout"] = True
    other = searched([4], b"\x01\x04", violations=[SEQUENCE], context=context)
    explain([compared, failed, other], elf=ELF, driver_functions=["mram_write"])
    # A timed-out boot is no reference; cut 4 is, and stays as it was recorded
    # until its own explanation resolves it.
    reference = failed[0]["failure_explanation"]["comparison_reference"]
    assert reference["cuts"][0]["operation_index"] == 4
    assert reference["cuts"][0]["source"]["function"] == "dir_relocate"
    assert compared[0]["recovery_state_search"]["chain"]["cuts"][0]["call_context"] == context
    assert "failure_explanation" not in compared[0]


def test_two_cut_reference_prefers_the_same_first_cut():
    pairs = [
        searched([3, 0], b"\x30\x00", violations=[RELATION]),
        searched([3, 4], b"\x30\x04", violations=[RELATION]),
        searched([4, 0], b"\x40\x00", violations=[RELATION]),
        searched([4, 3], b"\x40\x03", violations=[RELATION]),
        searched([6, 1], b"\x60\x01", violations=[SEQUENCE]),
    ]
    rows = explain(pairs)

    def compared(row):
        reference = row["failure_explanation"]["comparison_reference"]
        return [cut["operation_index"] for cut in reference["cuts"]], reference["differences"]

    assert compared(rows[1]) == ([3, 0], ["persistent_state"])
    assert compared(rows[2]) == ([4, 3], ["persistent_state"])
    # The only cut after first cut 6 has no sibling there: the nearest first
    # cut is 4, and under it the nearest second cut is 0.
    assert compared(rows[4]) == ([4, 0], ["finding", "persistent_state"])
    assert rows[4]["failure_explanation"]["message"].endswith(
        "whose finding and persistent state differ, write 4 → write 0.")


def live(index, data, violations=()):
    row = {"fault_type": "w", "fault_requested": index, "fault_injected": True,
           "boot_outcome": "success", "_pre_recovery_state": encoded(data)}
    if violations:
        row["invariant_violations"] = list(violations)
    return row


def test_corrupt_saved_evidence_does_not_prevent_finding_comparison():
    failed = live(3, b"ab", [RELATION])
    failed["_pre_recovery_state"]["persistent_values"] = ["invalid"]
    other = live(4, b"cd", [SEQUENCE])
    explain_recovery_failures([failed, other], "success", None, ROOT)
    for item in (failed, other):
        explanation = item["failure_explanation"]
        assert explanation["comparison_reference"]["differences"] == ["finding"]
        assert explanation["state_comparison"]["status"] == "corrupt_pre_recovery_state"


def test_identical_neighbours_are_skipped_for_a_cut_whose_finding_differs():
    rows = [live(3, b"\x01\x01", [RELATION]), live(4, b"\x01\x01", [RELATION]),
            live(5, b"\x01\x01", [RELATION]), live(7, b"\x01\x01", [SEQUENCE])]
    explain_recovery_failures(rows, "success", None, ROOT)
    reference = rows[0]["failure_explanation"]["comparison_reference"]
    assert reference["differences"] == ["finding"]
    assert reference["cuts"] == [{"operation": "write", "operation_index": 7, "fault_type": "power_loss"}]
    assert rows[0]["failure_explanation"]["state_comparison"]["status"] == "compared_persistent_state"
    assert "leaves persistent bytes matching the compared cut" in rows[0]["failure_explanation"]["message"]
    assert rows[3]["failure_explanation"]["comparison_reference"]["cuts"][0]["operation_index"] == 5


def test_no_differing_cut_is_stated():
    rows = [live(3, b"\x01\x01", [RELATION]), live(4, b"\x01\x01", [RELATION])]
    explain_recovery_failures(rows, "success", None, ROOT)
    explanation = rows[1]["failure_explanation"]
    assert explanation["comparison_reference"] == {
        "kind": "none", "reason": "no_passing_sibling_or_differing_cut"}
    assert explanation["state_comparison"] == {"status": "no_passing_sibling"}
    assert explanation["message"].endswith(
        "No passing sibling and no cut with a different finding or persistent state was observed.")


RANGES = [
    {"start": BASE + 8, "size": 16, "name": "record (before delete)"},
    {"start": BASE + 8, "size": 16, "name": "index (after compaction)"},
    {"start": BASE + 8, "size": 8, "name": "record key"},
    {"start": BASE, "size": 8, "name": "superblock", "slot": "store"},
]


def test_every_range_containing_a_span_is_named():
    from recovery_explanation import _match_probe_ranges

    normalized = [dict(item, end=item["start"] + item["size"]) for item in RANGES]
    assert [item["name"] for item in _match_probe_ranges(BASE + 9, BASE + 11, normalized)] == [
        "record key", "record (before delete)", "index (after compaction)"]
    # A span no range contains keeps the single range covering most of it.
    assert [item["name"] for item in _match_probe_ranges(BASE + 6, BASE + 12, normalized)] == ["record key"]
    assert _match_probe_ranges(BASE + 40, BASE + 44, normalized) == []

    before = bytearray(32)
    after = bytearray(32)
    after[2] = 0x11          # superblock only
    after[20:22] = b"\xab\xcd"  # the bytes two ranges describe at different moments
    rows = explain([
        searched([0], before),
        searched([1], after, violations=[RELATION]),
    ], state_probe=RANGES)
    spans = rows[1]["failure_explanation"]["state_comparison"]["ranges"]
    assert [(span["address"], span.get("field"), span.get("fields"), span.get("slot")) for span in spans] == [
        ("0x00001002", "superblock", None, "store"),
        ("0x00001014", "record (before delete)", ["record (before delete)", "index (after compaction)"], None),
    ]
    from recovery_explanation import _format_range_label
    assert _format_range_label(spans[1]) == (
        "record (before delete) / index (after compaction) 0x00001014..0x00001015 (2 bytes)")


def test_check_failure_explanation_reaches_every_report_format(tmp_path):
    failed = live(2, b"\x05\x00", [RELATION])
    report = saved_run({"runtime_sweep_results": [live(1, b"\x00\x00"), failed]}, tmp_path / "audit.json",
                       ROOT, ROOT / "examples/log_kv_recovery/profile.yaml")
    args = argparse.Namespace(junit=tmp_path / "junit", sarif=tmp_path / "sarif", html=tmp_path / "html")
    write_formats(args, [report], ROOT)
    explanation = failed["failure_explanation"]
    message = explanation["message"]
    assert explanation["comparison_reference"]["kind"] == "passing_sibling"
    assert "holding 05 instead of 00" in message and "Checks failed after this boot" in message
    result = json.loads(args.sarif.read_text())["runs"][0]["results"][0]
    assert result["properties"]["points"][0]["failure_explanation"] == explanation
    failure = ET.parse(args.junit).find(".//failure")
    assert failure.get("message") == message
    assert json.loads(failure.text.split("\n", 1)[1]) == explanation
    assert message in html.unescape(args.html.read_text())


def test_exported_readme_labels_the_compared_cut_and_every_range():
    from types import SimpleNamespace
    import export_repro

    explanation = {
        "message": "m",
        "comparison_reference": {"kind": "differing_cut"},
        "state_comparison": {"status": "compared_persistent_state", "ranges": [
            {"address": "0x00001014", "failing_hex": "abcd", "passing_hex": "0000",
             "field": "record", "fields": ["record", "index"]}]},
    }
    target = SimpleNamespace(
        row={"failure_explanation": explanation}, profile=SimpleNamespace(name="p"), point_name="rs",
        expected_fault_class=None, cuts=((1, "w"),), is_control=False, state_identity=None,
        point_kind="state_search", fault_at=1, fault_type_code="w", component=None)
    state = SimpleNamespace(
        state_identity="", sha256="0" * 64, base_address=0x1000, size=32, backend_kind="mram",
        flash_backend="mramTracker", uncorrectable_words=(), uncorrectable_offsets=(), mram_torn_word="untouched",
        torn_word="untouched", persistent_values={}, state_source="emulator_capture", fully_specified=True,
        specified_regions=(), unspecified_regions=(), renode_version=None, nvm_bytes=bytes(32))
    readme = export_repro._render_readme_md(
        target=target, state=state, provenance={}, renode_version="1.17.0",
        license_decision=export_repro.LicenseDecision(True, "Apache-2.0", "fixture"),
        expected_control_outcome="success", report_outcome="success", repl_files=[], peripheral_files=[])
    assert "  - Address `0x00001014` (record / index): failing `abcd` vs compared cut `0000`" in readme


def test_one_selected_point_is_explained_from_saved_states():
    # `tardigrade debug` explains one row of a saved report and supplies the states itself.
    rows = [live(3, b"\x01\x01", [RELATION]), live(4, b"\x01\x07", [RELATION]), live(6, b"\x01\x09", [SEQUENCE])]
    saved = {id(row): row.pop("_pre_recovery_state") for row in rows}
    explain_recovery_failures(rows, "success", None, ROOT, selected=rows[1],
                              snapshot_for_row=lambda row: saved[id(row)])
    assert "failure_explanation" not in rows[0] and "failure_explanation" not in rows[2]
    explanation = rows[1]["failure_explanation"]
    # Without decoded states only the findings tell the cuts apart.
    assert explanation["comparison_reference"]["differences"] == ["finding"]
    assert explanation["comparison_reference"]["cuts"][0]["operation_index"] == 6
    assert ranges(rows[1]) == [("0x00001001", "07", "09")]


def test_recorded_states_are_decoded_only_for_the_rows_compared(monkeypatch):
    import recovery_explanation

    decoded = []
    original = recovery_explanation._decode_pre_recovery_state

    def counting(encoded_state):
        decoded.append(encoded_state)
        return original(encoded_state)

    monkeypatch.setattr(recovery_explanation, "_decode_pre_recovery_state", counting)
    rows = [live(index, bytes([index, 0])) for index in range(200)]
    rows[150]["invariant_violations"] = [RELATION]
    rows[20]["boot_outcome"] = "no_boot"
    explain_recovery_failures(rows, "success", None, ROOT)
    assert ranges(rows[150]) == [("0x00001000", "96", "95")]
    assert ranges(rows[20]) == [("0x00001000", "14", "13")]
    # Two failing rows and their two siblings, not all 200 recorded states.
    assert len(decoded) == 4
    assert all("_pre_recovery_state" not in row for row in rows)

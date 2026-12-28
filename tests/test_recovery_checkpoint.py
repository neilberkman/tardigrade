# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import base64
import json
from pathlib import Path
import shutil
import sys
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from recovery_search import RecoveryStateExplorer
from recovery_state import PersistentState, merge_operation_traces


INPUTS = dict(firmware_sha256="firmware", profile_sha256="profile",
              tardigrade_revision="revision", renode_version="1.17.0")


def model(limit=100, seconds=100, boots=None, checks=None):
    now = [0]
    baseline = PersistentState.from_bytes(b"\xff" * 8192,
                                          persistent_values={"epoch": b"\x01"})

    def trace(offsets):
        return merge_operation_traces([
            {"write_index": i + 1, "offset": offset, "width": 1, "value": offset}
            for i, offset in enumerate(offsets)
        ], [])

    def boot(state, chain, generation):
        now[0] += 1
        if boots is not None:
            boots.append(state.identity_hex())
        # The deferred trace starts with a different persistent snapshot.
        trace_base = state.write("nvm", 16, bytes([generation]))
        ops = trace([4, 5, 4, 6]) if generation < 3 else ()
        return {"boot_outcome": "success", "boot_slot": "exec"}, ops, trace_base

    def check(state, chain, generation, operation):
        if checks is not None:
            checks.append((state.identity_hex(), generation, operation["sequence"]))
        return {"matched": True}

    return RecoveryStateExplorer(
        baseline, trace([0, 1, 2]), (0, 1, 2), 3, limit, seconds,
        lambda: now[0], boot, backend_kind="mram", torn_word_mode="uncorrectable",
        program_unit=1, cross_check_every=2, cross_check=check,
    )


def saved(explorer):
    return json.loads(json.dumps(explorer.checkpoint(INPUTS)))


def test_wall_checkpoint_holds_verdicts_traces_and_ordered_partial_trace():
    explorer = model(seconds=4)
    results, summary = explorer.run()
    assert summary["stopped_reason"] == "max_wall_time_s"
    assert summary["complete"] is False
    data = saved(explorer)
    assert data["inputs"] == INPUTS
    assert [r["recovery_state_search"]["state_identity"] for r in data["results"]] == [
        r["recovery_state_search"]["state_identity"] for r in results
    ]
    assert all(r["boot_outcome"] == "success" for r in data["results"])
    assert [[op["offset"] for op in t] for t in data["recovery_traces"]] == [[4, 5, 4, 6]] * 4
    assert [frame[:2] for frame in data["trace_queue"]] == [[0, 1], [1, 0], [2, 0], [3, 0]]
    assert data["cross_check_position"] == 0
    assert data["counters"]["states_booted"] == 4
    for _, _, identity, _ in data["trace_queue"]:
        state = data["snapshots"][identity]
        assert state["persistent_values"] == {"epoch": "AQ=="}
        assert state["uncorrectable_words"]
    assert len(data["chunks"]) < sum(len(s["regions"][0][3]) for s in data["snapshots"].values())


def test_restore_handles_character_octets_from_worker_base64(monkeypatch):
    from recovery_checkpoint import SnapshotWriter, restore_snapshots

    raw = bytes(range(256))
    state = PersistentState.from_bytes(raw, persistent_values={"register": raw[::-1]})
    writer = SnapshotWriter()
    identity = writer.reference(state)
    decode = base64.b64decode
    monkeypatch.setattr(base64, "b64decode", lambda text: decode(text).decode("latin-1"))
    restored = restore_snapshots({"chunks": writer.chunks, "snapshots": writer.states})[identity]
    assert restored.materialize() == state.materialize()
    assert restored.persistent_values == state.persistent_values


@pytest.mark.parametrize("key", INPUTS)
def test_resume_refuses_each_changed_input_before_any_boot(key):
    explorer = model(limit=4)
    explorer.run()
    boots = []
    with pytest.raises(ValueError, match=key):
        model(boots=boots).restore(saved(explorer), dict(INPUTS, **{key: "changed"}))
    assert not boots


@pytest.mark.parametrize("first_limit,first_seconds", [(4, 100), (100, 4), (1, 100), (100, 1)])
@pytest.mark.parametrize("additional", [3, 100])
def test_split_matches_single_including_bounded_counts(first_limit, first_seconds, additional):
    boots, checks = [], []
    first = model(first_limit, first_seconds, boots, checks)
    prior, first_summary = first.run()
    assert first_summary["complete"] is False
    data = saved(first)
    if first_summary["stopped_reason"] == "max_new_states":
        assert not data["computed_frontier"]
        assert data["pending_visits"]

    second = model(limit=additional, boots=boots, checks=checks)
    second.restore(data, INPUTS)
    actual, summary = second.run()
    expected_boots, expected_checks = [], []
    single = model(first_limit + additional, first_seconds + 100, expected_boots, expected_checks)
    expected, expected_summary = single.run()
    assert boots == expected_boots
    assert len(boots) == len(set(boots))
    assert checks == expected_checks
    assert summary == expected_summary
    for i, r in enumerate(actual):
        assert r["recovery_state_search"].pop("resume_origin") == (
            "before_resume" if i < len(prior) else "after_resume"
        )
    assert actual == expected
    assert (second.checkpoint(INPUTS) is None) == expected_summary["complete"]


def test_cross_check_sampling_position_survives_a_second_resume():
    checks = []
    first = model(limit=18, seconds=18, checks=checks)
    prior, _ = first.run()
    data = saved(first)
    assert data["cross_check_position"] > 0
    second = model(limit=1, checks=checks)
    second.restore(data, INPUTS)
    interim, _ = second.run()
    third = model(checks=checks)
    third.restore(saved(second), INPUTS)
    results, summary = third.run()
    uninterrupted_checks = []
    _, uninterrupted = model(checks=uninterrupted_checks).run()
    assert checks == uninterrupted_checks
    assert len(prior) < len(interim) < len(results)
    assert uninterrupted == summary


def test_audit_checkpoint_fingerprints_firmware_and_inherited_profile_except_budgets(tmp_path):
    from audit_bootloader import _state_search_checkpoint_vars
    from profile_loader import load_profile
    import yaml

    raw = yaml.safe_load((ROOT / "examples/phase2_mram_parity/profile_state_search.yaml").read_text())
    image = tmp_path / "slot.bin"
    image.write_bytes(b"original")
    raw["images"]["exec"] = str(image)
    base = tmp_path / "base.yaml"
    base.write_text(yaml.safe_dump(raw))
    derived = tmp_path / "derived.yaml"
    derived.write_text("base_profile: base.yaml\n")
    args = SimpleNamespace(profile=derived, output=tmp_path / "r.json", robot_suite="tests/ota_fault_point.robot",
                           robot_var=[], no_hash_bypass=False, progress_stall_timeout_s=2,
                           resume_state_search=None)

    def inputs():
        profile = load_profile(derived)
        variables = _state_search_checkpoint_vars(profile, ROOT, args, profile.robot_vars(ROOT))
        config = next(v.split(":", 1)[1] for v in variables if v.startswith("PHASE2_STATE_SEARCH_B64:"))
        return json.loads(base64.b64decode(config))["checkpoint_inputs"]

    original = inputs()
    derived.write_text("base_profile: base.yaml\nfault_sweep:\n  phase2_fault:\n    state_search:\n"
                       "      max_new_states: 2\n      max_wall_time_s: 2\n")
    assert inputs() == original
    image.write_bytes(b"modified")
    assert inputs()["firmware_sha256"] != original["firmware_sha256"]
    raw["fault_sweep"]["phase2_fault"]["state_search"]["cross_check_every"] = 3
    base.write_text(yaml.safe_dump(raw))
    assert inputs()["profile_sha256"] != original["profile_sha256"]


def test_resume_refuses_changed_search_settings_supplied_to_runner(tmp_path):
    from audit_bootloader import _state_search_checkpoint_vars
    from profile_loader import load_profile

    path = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    profile = load_profile(path)
    args = SimpleNamespace(profile=path, output=tmp_path / "report.json",
                           robot_suite="tests/ota_fault_point.robot", no_hash_bypass=False,
                           resume_state_search=tmp_path / "first.checkpoint.json")
    prefix = "PHASE2_STATE_SEARCH_B64:"

    def settings(variables):
        value = next(v[len(prefix):] for v in variables if v.startswith(prefix))
        return json.loads(base64.b64decode(value))

    variables = profile.robot_vars(ROOT)
    config = settings(_state_search_checkpoint_vars(profile, ROOT, args, variables))
    checkpoint = {"version": 1, "inputs": config["checkpoint_inputs"]}
    args.resume_state_search.write_text(json.dumps(checkpoint))
    changed = settings(variables)
    changed["cross_check_every"] += 1
    override = prefix + base64.b64encode(json.dumps(changed).encode()).decode()
    variables = [override if v.startswith(prefix) else v for v in variables]
    with pytest.raises(ValueError, match="runtime_options_sha256"):
        _state_search_checkpoint_vars(profile, ROOT, args, variables, checkpoint)


def test_resume_refuses_changed_prepared_function_data(tmp_path):
    from audit_bootloader import _state_search_checkpoint_vars
    from chain_corpus_symbols import prepare_recovery_symbols
    from profile_loader import load_profile

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    args = SimpleNamespace(
        profile=Path(profile.profile_path), output=tmp_path / "report.json",
        robot_suite="tests/ota_fault_point.robot", no_hash_bypass=False,
        resume_state_search=tmp_path / "first.checkpoint.json",
    )
    variables = profile.robot_vars(ROOT)
    configured = _state_search_checkpoint_vars(profile, ROOT, args, variables)
    config = json.loads(base64.b64decode(next(v.split(":", 1)[1] for v in configured
                                            if v.startswith("PHASE2_STATE_SEARCH_B64:"))))
    explorer = model(limit=1)
    explorer.run()
    checkpoint = explorer.checkpoint(config["checkpoint_inputs"])
    args.resume_state_search.write_text(json.dumps(checkpoint))
    changed = prepare_recovery_symbols(ROOT / "examples/recovery_coverage_parity/firmware.elf",
                                       require_dwarf=True)
    override = "RECOVERY_SYMBOLS_B64:" + base64.b64encode(json.dumps(changed).encode()).decode()
    variables = [override if v.startswith("RECOVERY_SYMBOLS_B64:") else v for v in variables]
    with pytest.raises(ValueError, match="runtime_options_sha256"):
        _state_search_checkpoint_vars(profile, ROOT, args, variables, checkpoint)


def test_checkpoint_inputs_ignore_corpus_resolver_checkout(tmp_path, monkeypatch):
    from audit_bootloader import _chain_corpus_context, _state_search_checkpoint_vars
    from profile_loader import load_profile

    prefix = "PHASE2_STATE_SEARCH_B64:"

    def inputs(label):
        assets = tmp_path / label / "assets"
        example = Path("examples/phase2_mram_parity")
        shutil.copytree(ROOT / example, assets / example)
        monkeypatch.setattr("audit_bootloader.__file__", str(
            tmp_path / label / "tool/scripts/audit_bootloader.py"
        ))
        profile_path = assets / example / "profile_state_search.yaml"
        profile = load_profile(profile_path)
        args = SimpleNamespace(
            profile=profile_path, corpus=assets / "corpus.yaml", output=assets / "audit.json",
            robot_suite=str(ROOT / "tests/ota_fault_point.robot"),
            no_hash_bypass=False, resume_state_search=None,
        )
        variables = profile.robot_vars(assets)
        _chain_corpus_context(args, profile, assets, variables)
        resolved = _state_search_checkpoint_vars(profile, assets, args, variables)
        payload = next(v[len(prefix):] for v in resolved if v.startswith(prefix))
        return json.loads(base64.b64decode(payload))["checkpoint_inputs"]

    assert inputs("first") == inputs("second")


def test_final_checkpoint_refused():
    with pytest.raises(ValueError, match="final"):
        model().restore({"version": 1, "final": True}, INPUTS)


def test_sum_of_wall_budgets_preserves_exact_deadline_and_unexpanded_queue():
    phases = []
    first = model(limit=3, seconds=5)
    first.run()
    second = model(limit=100, seconds=2, boots=phases)
    second.restore(saved(first), INPUTS)
    rows, summary = second.run()
    expected, total = model(limit=103, seconds=7).run()
    assert len(rows) == 7 and len(phases) == 4
    assert summary == total
    assert summary["unexpanded_states_at_wall_time"] > 0
    for r in rows:
        r["recovery_state_search"].pop("resume_origin")
    assert rows == expected


def test_limited_search_makes_campaign_incomplete():
    from audit_report import summarize_runtime_sweep
    search = model(limit=1)
    results, _ = search.run()
    for result in results:
        result["fault_injected"] = True
    summary = summarize_runtime_sweep(results, expected_fault_points=1, expected_control_points=0)
    assert summary["campaign_complete"] is False
    assert summary["campaign_integrity"]["complete"] is False


@pytest.mark.parametrize("key", ["tardigrade_revision", "firmware_sha256", "profile_sha256"])
def test_cli_names_host_input_mismatch_before_calibration(tmp_path, monkeypatch, capsys, key):
    import audit_bootloader as audit
    path = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    inputs = audit._state_search_inputs(audit.load_profile(path), ROOT)
    inputs[key] = "different"
    source = tmp_path / "first.checkpoint.json"
    source.write_text(json.dumps(model().checkpoint(inputs, elapsed_s=0)))
    monkeypatch.setattr(sys, "argv", ["audit", "--profile", str(path), "--output", str(tmp_path / "run.json"),
                                      "--resume-state-search", str(source), "--no-assert-verdict"])
    monkeypatch.setattr(audit, "ensure_tool", lambda *_args: pytest.fail("started runner selection"))
    assert audit.main() == audit.EXIT_INFRA_FAILURE
    assert "INFRASTRUCTURE FAILURE: state search checkpoint mismatch: " + key in capsys.readouterr().err


@pytest.mark.parametrize("mode", ["plan_only", "replay_only"])
def test_non_resumable_mode_omits_checkpoint_destination_and_refuses_resume(
    tmp_path, mode
):
    from audit_bootloader import _state_search_checkpoint_vars
    from profile_loader import load_profile

    path = tmp_path / (mode + ".yaml")
    base = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    path.write_text(f"base_profile: {base}\nfault_sweep:\n  phase2_fault:\n"
                    "    state_search: {{{}: true}}\n".format(mode))
    profile = load_profile(path, repo_root=ROOT)
    variables = profile.robot_vars(ROOT)
    args = SimpleNamespace(output=tmp_path / "report.json", resume_state_search=None)
    assert _state_search_checkpoint_vars(profile, ROOT, args, variables) == variables
    with pytest.raises(ValueError, match=mode + " cannot resume"):
        _state_search_checkpoint_vars(profile, ROOT, args, variables, previous={"version": 1})


def test_first_cut_counts_match_after_resuming_mid_calibration():
    first = model(limit=1)
    first.run()
    second = model()
    second.restore(saved(first), INPUTS)
    rows = second.run()[1]["first_cut_traces"]
    assert rows == model().run()[1]["first_cut_traces"]
    assert [r["generation_two_candidates"] for r in rows] == [4, 4, 4]


def test_incremental_checkpoint_writer_appends_deltas_and_matches_monolithic_resume(tmp_path):
    from audit_bootloader import _checkpoint_header
    from debug_point import _is_state_search_checkpoint
    from recovery_checkpoint import (
        JOURNAL_FORMAT,
        IncrementalCheckpointWriter,
        checkpoint_journal_path,
        checkpoint_total_size_bytes,
        compact_checkpoint_file,
        load_checkpoint_file,
    )

    ckpt_path = tmp_path / "search.checkpoint.json"
    writer = IncrementalCheckpointWriter(ckpt_path)

    boots, checks = [], []
    first = model(limit=6, seconds=100, boots=boots, checks=checks)

    def save_progress(elapsed_s):
        cp = first.checkpoint(
            INPUTS,
            elapsed_s,
            compact_traces=True,
            snapshot_writer=writer.snapshot_writer,
        )
        if cp is not None:
            writer.write_delta(cp)

    prior, first_summary = first.run(save_progress)
    assert first_summary["complete"] is False
    final_cp = first.checkpoint(
        INPUTS, compact_traces=True, snapshot_writer=writer.snapshot_writer
    )
    assert final_cp is not None
    stub = writer.write_delta(final_cp)

    # Stub is compact and readable by _checkpoint_header and debug_point.
    assert stub["format"] == JOURNAL_FORMAT
    assert _is_state_search_checkpoint(stub) is True
    header = _checkpoint_header(ckpt_path)
    assert header["inputs"] == INPUTS
    assert header["version"] == 1

    # Journal records strictly append deltas without repeating prior rows/traces/chunks.
    journal = Path(checkpoint_journal_path(ckpt_path))
    assert journal.is_file()
    assert checkpoint_total_size_bytes(ckpt_path) == ckpt_path.stat().st_size + journal.stat().st_size
    lines = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) >= 3
    assert lines[0]["record_type"] == "base"
    assert all(rec["record_type"] == "delta" for rec in lines[1:])
    assert sum(len(rec["new_results"]) for rec in lines) == len(prior)
    assert sum(len(rec["new_traces"]) for rec in lines) == len(prior)
    assert all(
        lines[i]["results_start"] == sum(len(r["new_results"]) for r in lines[:i])
        for i in range(len(lines))
    )

    # Simulate a crash mid-append after the stub committed journal_bytes.
    with journal.open("a", encoding="utf-8") as fh:
        fh.write('{"record_type":"delta","truncated":')

    # Resuming directly from the uncompacted journal matches uninterrupted search.
    folded = load_checkpoint_file(ckpt_path)
    assert "format" not in folded and "journal" not in folded
    second = model(limit=100, boots=boots, checks=checks)
    second.restore(folded, INPUTS)
    actual, summary = second.run()

    expected_boots, expected_checks = [], []
    expected, expected_summary = model(
        limit=106, seconds=200, boots=expected_boots, checks=expected_checks
    ).run()
    assert boots == expected_boots
    assert checks == expected_checks
    assert summary == expected_summary
    for i, r in enumerate(actual):
        assert r["recovery_state_search"].pop("resume_origin") == (
            "before_resume" if i < len(prior) else "after_resume"
        )
    assert actual == expected

    # Compaction produces a single canonical version-1 JSON and deletes the journal.
    assert compact_checkpoint_file(ckpt_path) is True
    assert not journal.exists()
    assert compact_checkpoint_file(ckpt_path) is False
    compacted = json.loads(ckpt_path.read_text(encoding="utf-8"))
    assert compacted["version"] == 1
    assert "format" not in compacted
    assert len(compacted["results"]) == len(prior)
    third = model(limit=100)
    third.restore(compacted, INPUTS)
    compacted_rows, compacted_summary = third.run()
    assert compacted_summary == expected_summary
    for r in compacted_rows:
        r["recovery_state_search"].pop("resume_origin")
    assert compacted_rows == expected


class _KilledDuringSave(BaseException):
    """Stands for the process dying while a checkpoint record is being written."""


def _journaled_first_leg(ckpt_path):
    """Run a search that stops early and leaves a journal-format checkpoint."""
    from recovery_checkpoint import IncrementalCheckpointWriter

    writer = IncrementalCheckpointWriter(ckpt_path)
    first = model(limit=6, seconds=100)

    def save_progress(elapsed_s):
        cp = first.checkpoint(
            INPUTS, elapsed_s, compact_traces=True, snapshot_writer=writer.snapshot_writer
        )
        if cp is not None:
            writer.write_delta(cp)

    prior, summary = first.run(save_progress)
    assert summary["complete"] is False
    writer.write_delta(
        first.checkpoint(INPUTS, compact_traces=True, snapshot_writer=writer.snapshot_writer)
    )
    return writer, prior


def test_resumed_search_killed_during_its_first_save_leaves_previous_checkpoint_loadable(tmp_path):
    import recovery_checkpoint
    from recovery_checkpoint import (
        IncrementalCheckpointWriter,
        compact_checkpoint_file,
        load_checkpoint_file,
    )

    ckpt_path = tmp_path / "report.checkpoint.json"
    first_writer, prior = _journaled_first_leg(ckpt_path)
    before = load_checkpoint_file(ckpt_path)
    assert len(before["results"]) == len(prior)
    stub_before = ckpt_path.read_bytes()

    # The resumed search checkpoints to the path it was restored from and
    # saves at once. Its record is cut off partway: the value that cannot be
    # written comes after the rows and traces in the record.
    def killed(_value):
        raise _KilledDuringSave()

    resumed = model(limit=100)
    resumed.restore(load_checkpoint_file(ckpt_path), INPUTS)
    second_writer = IncrementalCheckpointWriter(ckpt_path, default=killed)
    cp = resumed.checkpoint(
        INPUTS, 0.0, compact_traces=True, snapshot_writer=second_writer.snapshot_writer
    )
    cp["process_killed_here"] = object()
    with pytest.raises(_KilledDuringSave):
        second_writer.write_delta(cp)

    assert ckpt_path.read_bytes() == stub_before
    assert load_checkpoint_file(ckpt_path) == before
    # The partial record went to a journal of its own.
    assert second_writer.journal_path != first_writer.journal_path
    assert Path(second_writer.journal_path).stat().st_size > 0

    # The next resume starts from the same checkpoint, and its first complete
    # save switches the stub and removes both earlier journals.
    third = model(limit=100)
    third.restore(load_checkpoint_file(ckpt_path), INPUTS)
    third_writer = IncrementalCheckpointWriter(ckpt_path)
    stub = third_writer.write_delta(
        third.checkpoint(INPUTS, 0.0, compact_traces=True, snapshot_writer=third_writer.snapshot_writer)
    )
    assert stub["journal"] == Path(third_writer.journal_path).name
    assert recovery_checkpoint.checkpoint_journal_files(ckpt_path) == [third_writer.journal_path]
    after = load_checkpoint_file(ckpt_path)
    assert [row["recovery_state_search"]["state_identity"] for row in after["results"]] == [
        row["recovery_state_search"]["state_identity"] for row in before["results"]
    ]
    assert after["recovery_traces"] == before["recovery_traces"]

    rows, summary = third.run()
    expected_rows, expected_summary = model(limit=106, seconds=200).run()
    assert summary == expected_summary
    for row in rows:
        row["recovery_state_search"].pop("resume_origin")
    assert rows == expected_rows

    assert compact_checkpoint_file(ckpt_path) is True
    assert recovery_checkpoint.checkpoint_journal_files(ckpt_path) == []


def test_journal_helpers_cover_numbered_journals_of_one_checkpoint_only(tmp_path):
    from recovery_checkpoint import (
        IncrementalCheckpointWriter,
        checkpoint_journal_files,
        checkpoint_journal_path,
        checkpoint_total_size_bytes,
        cleanup_checkpoint_journal,
        load_checkpoint_file,
    )

    ckpt_path = tmp_path / "report.checkpoint.json"
    first_writer, prior = _journaled_first_leg(ckpt_path)
    assert first_writer.journal_path == checkpoint_journal_path(ckpt_path)
    restored = load_checkpoint_file(ckpt_path)

    # A second writer on the same path takes a numbered journal name.
    resumed = model(limit=100)
    resumed.restore(restored, INPUTS)
    second_writer = IncrementalCheckpointWriter(ckpt_path)
    second_writer.write_delta(
        resumed.checkpoint(INPUTS, 0.0, compact_traces=True, snapshot_writer=second_writer.snapshot_writer)
    )
    journal = Path(second_writer.journal_path)
    assert journal.name == "report.checkpoint.json.journal.1.jsonl"
    assert checkpoint_journal_files(ckpt_path) == [str(journal)]
    assert checkpoint_total_size_bytes(ckpt_path) == (
        ckpt_path.stat().st_size + journal.stat().st_size
    )
    assert len(load_checkpoint_file(ckpt_path)["results"]) == len(prior)

    # Files of another checkpoint and files that only look similar stay.
    other_journal = tmp_path / "other.checkpoint.json.journal.jsonl"
    lookalike = tmp_path / "report.checkpoint.json.journal.notes.jsonl"
    other_journal.write_text("{}\n", encoding="utf-8")
    lookalike.write_text("{}\n", encoding="utf-8")
    cleanup_checkpoint_journal(ckpt_path)
    assert not journal.exists()
    assert other_journal.is_file() and lookalike.is_file()
    assert checkpoint_total_size_bytes(ckpt_path) == ckpt_path.stat().st_size


def _search_whose_first_boot_the_point_budget_stops(limit, boots):
    """Two first cuts; the first boot is stopped after one recovery write."""
    from test_chain_corpus import point_budget_stopped_boot

    def trace(offsets):
        return merge_operation_traces([
            {"write_index": i + 1, "offset": offset, "width": 4, "value": offset + 1}
            for i, offset in enumerate(offsets)
        ], [])

    def boot(state, chain, generation):
        boots.append(generation)
        if len(boots) == 1:
            return point_budget_stopped_boot(), trace([16]), state
        return {"fault_injected": True, "boot_outcome": "success", "signals": {}}, [], state

    return RecoveryStateExplorer(
        PersistentState.from_bytes(bytearray(b"\xff" * 64), name="nvm", base_address=0x08000000),
        trace([0, 8]), first_cuts=[("write", 0), ("write", 1)], max_cuts=2,
        max_new_states=limit, max_wall_time_s=60.0, boot_state=boot,
        clock=lambda: 0.0, flash_base=0x08000000,
    )


@pytest.mark.parametrize("checkpoint_kind", ["monolithic", "journal", "written_without_flag"])
def test_resumed_search_still_reports_point_budget_exceeded(tmp_path, checkpoint_kind):
    from recovery_checkpoint import IncrementalCheckpointWriter, load_checkpoint_file

    expected_rows, expected = _search_whose_first_boot_the_point_budget_stops(10, []).run()
    assert (expected["complete"], expected["stopped_reason"]) == (False, "point_budget_exceeded")

    # The first leg stops on its state limit right after the stopped boot.
    first_boots = []
    first = _search_whose_first_boot_the_point_budget_stops(1, first_boots)
    _, first_summary = first.run()
    assert first_boots == [1]
    assert first_summary["stopped_reason"] == "max_new_states"

    if checkpoint_kind == "journal":
        path = tmp_path / "search.checkpoint.json"
        writer = IncrementalCheckpointWriter(path)
        writer.write_delta(
            first.checkpoint(INPUTS, compact_traces=True, snapshot_writer=writer.snapshot_writer)
        )
        saved_checkpoint = load_checkpoint_file(path)
    else:
        saved_checkpoint = saved(first)
    flag_saved = saved_checkpoint.get("point_budget_truncated")
    if checkpoint_kind == "written_without_flag":
        saved_checkpoint.pop("point_budget_truncated", None)

    resumed_boots = [1]
    resumed = _search_whose_first_boot_the_point_budget_stops(10, resumed_boots)
    resumed.restore(saved_checkpoint, INPUTS)
    rows, summary = resumed.run()

    assert resumed_boots == [1, 1]
    assert (summary["complete"], summary["stopped_reason"]) == (
        expected["complete"], expected["stopped_reason"],
    )
    for row in rows:
        row["recovery_state_search"].pop("resume_origin")
        row.pop("recovery_state_search_summary", None)
    for row in expected_rows:
        row.pop("recovery_state_search_summary", None)
    assert rows == expected_rows
    assert flag_saved is True


def test_incremental_checkpoint_preserves_notice_seed_for_resume(tmp_path):
    from recovery_checkpoint import IncrementalCheckpointWriter, load_checkpoint_file
    from audit_bootloader import _checkpoint_header
    from script_notices import NoticeRecorder

    recorder = NoticeRecorder(str(tmp_path))
    recorder.record('input not verified')
    explorer = model(limit=1)
    explorer.run()
    checkpoint = explorer.checkpoint(INPUTS)
    checkpoint['notices'] = recorder.summary
    output = tmp_path / 'checkpoint.json'
    writer = IncrementalCheckpointWriter(output)
    writer.write_delta(checkpoint)
    assert _checkpoint_header(output)['notices'] == recorder.summary
    assert load_checkpoint_file(output)['notices'] == recorder.summary


def test_notice_transport_paths_do_not_change_checkpoint_or_shard_identity(tmp_path):
    from audit_bootloader import (
        _cleanup_generated_robot_files, _state_search_checkpoint_vars,
        _state_search_shard_inputs,
    )
    from profile_loader import load_profile

    source = ROOT / 'examples/phase2_mram_parity/profile_state_search.yaml'
    profile = load_profile(source)
    args = SimpleNamespace(profile=source, output=tmp_path / 'report.json',
                           robot_suite='tests/ota_fault_point.robot',
                           no_hash_bypass=False, resume_state_search=None)
    variables = profile.robot_vars(ROOT)
    def inputs(extra):
        config = _state_search_checkpoint_vars(profile, ROOT, args, variables + extra)
        encoded = next(v.split(':', 1)[1] for v in config if v.startswith('PHASE2_STATE_SEARCH_B64:'))
        return json.loads(base64.b64decode(encoded))['checkpoint_inputs']
    try:
        base = inputs([])
        for directory in ['first', 'second']:
            extra = ['NOTICE_DIR:' + str(tmp_path / directory),
                     'MULTI_MOUNT_NOTICES:' + str(tmp_path)]
            assert inputs(extra) == base
            assert _state_search_shard_inputs(profile, ROOT, extra) == _state_search_shard_inputs(profile, ROOT)
    finally:
        _cleanup_generated_robot_files(variables)


def test_partial_search_report_includes_bounded_notice_aggregate(tmp_path):
    from recovery_checkpoint import partial_report
    from script_notices import NoticeRecorder

    recorder = NoticeRecorder(str(tmp_path))
    recorder.record('input not verified')
    explorer = model(limit=1)
    rows, summary = explorer.run()
    report = partial_report(summary, 'search.checkpoint.json', len(rows), 0, {},
                            notices=recorder.summary)
    assert report['notices'] == recorder.summary

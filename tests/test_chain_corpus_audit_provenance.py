# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import audit_bootloader  # noqa: E402
from audit_bootloader import (  # noqa: E402
    _bind_chain_corpus_delta_campaign,
    _chain_corpus_context,
    _finish_chain_corpus,
    _record_chain_corpus_delta_audit,
    _state_search_shard_inputs,
)
from chain_corpus import (  # noqa: E402
    ChainCorpusError,
    delta_payload_sha256,
    delta_provenance_refusals,
    empty_corpus,
    load_corpus,
    load_delta,
    make_delta,
    seed_entry,
    write_corpus_atomic,
    write_delta_atomic,
)
from chain_keys import cut_keys, entry_id  # noqa: E402
from profile_loader import load_profile  # noqa: E402
from recovery_checkpoint import json_digest  # noqa: E402
from recovery_search import RecoveryStateExplorer  # noqa: E402
from recovery_search_shard import ShardedRecoveryStateExplorer  # noqa: E402
from recovery_state import PersistentState, merge_operation_traces  # noqa: E402
from renode_runner import CalibrationResult  # noqa: E402
from trigger_discovery import TriggerDiscoveryResult  # noqa: E402
from verdicts import is_pass_verdict  # noqa: E402


def _completed_provenance(shard_index, shard_count):
    return {
        "firmware_sha256": "a" * 64,
        "campaign_sha256": "b" * 64,
        "shard_index": shard_index,
        "shard_count": shard_count,
        "audit": {"status": "passed", "report_sha256": "c" * 64},
    }


def _campaign_profile(path, corpus_path, firmware_path, shard_index, *, order=None):
    lines = [
        "base_profile: {}".format(
            ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml"
        ),
        "bootloader:",
        "  elf: {}".format(firmware_path),
        "fault_sweep:",
        "  phase2_fault:",
        "    state_search:",
        "      shard_count: 2",
        "      shard_index: {}".format(shard_index),
    ]
    if order is not None:
        lines.append("      order: {}".format(order))
    lines.extend([
        "      corpus:",
        "        path: {}".format(corpus_path),
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8")
    return load_profile(path, repo_root=ROOT)


def _complete_campaign_delta(profile, report_path):
    variables = []
    context = _chain_corpus_context(
        SimpleNamespace(corpus=None), profile, ROOT, variables
    )
    envelope = Path(
        dict(item.split(":", 1) for item in variables)["CHAIN_CORPUS_FILE"]
    )
    try:
        inputs = _state_search_shard_inputs(profile, ROOT)
        _bind_chain_corpus_delta_campaign(context, profile, inputs)
        _finish_chain_corpus(context, profile, [])
        report_path.write_text('{"verdict":"FAIL"}\n', encoding="utf-8")
        _record_chain_corpus_delta_audit(context, report_path, "failed")
        report_path.write_text('{"verdict":"PASS"}\n', encoding="utf-8")
        _record_chain_corpus_delta_audit(context, report_path, "passed")
        return inputs, load_delta(context["delta_path"]), Path(context["delta_path"])
    finally:
        envelope.unlink(missing_ok=True)


def test_campaign_identity_uses_corpus_bytes_not_runner_local_path_and_cli_merges(
    tmp_path,
):
    from tardigrade import cli

    firmware = tmp_path / "firmware.elf"
    firmware.write_bytes((ROOT / "examples/phase2_mram_parity/firmware.elf").read_bytes())
    base = empty_corpus()
    profiles = []
    completed = []
    for shard_index, runner in enumerate(("runner-a", "runner-b")):
        directory = tmp_path / runner
        directory.mkdir()
        corpus_path = directory / "corpus.yaml"
        write_corpus_atomic(corpus_path, base)
        profile = _campaign_profile(
            directory / "profile.yaml",
            corpus_path,
            firmware,
            shard_index,
        )
        profiles.append(profile)
        completed.append(_complete_campaign_delta(profile, directory / "audit.json"))

    assert completed[0][0] == completed[1][0]
    first_campaign = completed[0][1]["provenance"]["campaign_sha256"]
    assert completed[1][1]["provenance"]["campaign_sha256"] == first_campaign
    assert cli.main([
        "corpus", "merge",
        *(str(item[2]) for item in completed),
        "--profile", str(profiles[0].profile_path),
    ]) == 0


def test_campaign_identity_retains_semantic_search_settings_and_cli_refuses(
    tmp_path,
):
    from tardigrade import cli

    firmware = tmp_path / "firmware.elf"
    firmware.write_bytes((ROOT / "examples/phase2_mram_parity/firmware.elf").read_bytes())
    corpus_path = tmp_path / "corpus.yaml"
    write_corpus_atomic(corpus_path, empty_corpus())
    profiles = [
        _campaign_profile(
            tmp_path / "profile-{}.yaml".format(index),
            corpus_path,
            firmware,
            index,
            order=order,
        )
        for index, order in enumerate(("breadth_first", "write_site"))
    ]
    completed = [
        _complete_campaign_delta(
            profile, tmp_path / "audit-{}.json".format(index)
        )
        for index, profile in enumerate(profiles)
    ]

    assert completed[0][0]["profile_sha256"] != completed[1][0]["profile_sha256"]
    assert (
        completed[0][1]["provenance"]["campaign_sha256"]
        != completed[1][1]["provenance"]["campaign_sha256"]
    )
    summary = tmp_path / "refusal.json"
    assert cli.main([
        "corpus", "merge",
        *(str(item[2]) for item in completed),
        "--profile", str(profiles[0].profile_path),
        "--summary", str(summary),
    ]) == 1
    assert {item["rule"] for item in json.loads(summary.read_text())["refused"]} == {
        "incompatible_campaign"
    }


def test_campaign_identity_binds_base_corpus_bytes_and_cli_refuses(tmp_path):
    from tardigrade import cli

    firmware = tmp_path / "firmware.elf"
    firmware.write_bytes((ROOT / "examples/phase2_mram_parity/firmware.elf").read_bytes())
    corpora = [empty_corpus(), empty_corpus()]
    corpora[1]["entries"].append(seed_entry("w[0]"))
    profiles = []
    completed = []
    for shard_index, corpus in enumerate(corpora):
        directory = tmp_path / "runner-{}".format(shard_index)
        directory.mkdir()
        corpus_path = directory / "corpus.yaml"
        write_corpus_atomic(corpus_path, corpus)
        profile = _campaign_profile(
            directory / "profile.yaml", corpus_path, firmware, shard_index
        )
        profiles.append(profile)
        completed.append(_complete_campaign_delta(profile, directory / "audit.json"))

    assert completed[0][0] == completed[1][0]
    assert (
        completed[0][1]["provenance"]["campaign_sha256"]
        != completed[1][1]["provenance"]["campaign_sha256"]
    )
    summary = tmp_path / "refusal.json"
    assert cli.main([
        "corpus", "merge",
        *(str(item[2]) for item in completed),
        "--profile", str(profiles[0].profile_path),
        "--summary", str(summary),
    ]) == 1
    rules = {item["rule"] for item in json.loads(summary.read_text())["refused"]}
    assert rules == {"incompatible_campaign", "working_base"}


def test_effective_campaign_inputs_ignore_profile_shard_assignment(tmp_path):
    firmware = tmp_path / "firmware.elf"
    firmware.write_bytes((ROOT / "examples/phase2_mram_parity/firmware.elf").read_bytes())
    profiles = []
    for shard_index in (0, 1):
        path = tmp_path / "shard-{}.yaml".format(shard_index)
        path.write_text(
            "\n".join([
                "base_profile: {}".format(
                    ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml"
                ),
                "bootloader:",
                "  elf: {}".format(firmware),
                "fault_sweep:",
                "  phase2_fault:",
                "    state_search:",
                "      shard_count: 2",
                "      shard_index: {}".format(shard_index),
                "",
            ]),
            encoding="utf-8",
        )
        profiles.append(load_profile(path, repo_root=ROOT))

    first = _state_search_shard_inputs(profiles[0], ROOT)
    second = _state_search_shard_inputs(profiles[1], ROOT)

    assert first == second


def test_shard_delta_lifecycle_invalidates_stale_evidence_and_finishes_after_report(
    tmp_path,
):
    corpus_path = tmp_path / "corpus.yaml"
    base = empty_corpus()
    write_corpus_atomic(corpus_path, base)

    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.shard_count = 2
    search.shard_index = 1
    delta_path = corpus_path.with_name(corpus_path.name + ".shard-1.delta.yaml")
    write_delta_atomic(
        delta_path,
        make_delta(
            base,
            [],
            [],
            provenance=_completed_provenance(1, 2),
        ),
    )

    robot_vars = []
    context = _chain_corpus_context(
        SimpleNamespace(corpus=corpus_path),
        profile,
        ROOT,
        robot_vars,
    )
    envelope = Path(dict(item.split(":", 1) for item in robot_vars)["CHAIN_CORPUS_FILE"])
    try:
        pending = load_delta(delta_path)
        assert pending["provenance"]["audit"] == {"status": "pending"}
        assert pending["provenance"]["firmware_sha256"] == "0" * 64
        assert pending["rows"] == []
        assert {
            item["rule"]
            for item in delta_provenance_refusals([pending], required=True)
        } == {"audit_incomplete"}

        shard_inputs = {
            "firmware_sha256": "d" * 64,
            "profile_sha256": "e" * 64,
            "tardigrade_revision": "f" * 40,
        }
        _bind_chain_corpus_delta_campaign(context, profile, shard_inputs)
        _finish_chain_corpus(context, profile, [])
        completed = load_delta(delta_path)
        assert completed["provenance"]["firmware_sha256"] == "d" * 64
        assert completed["provenance"]["campaign_sha256"] == json_digest({
            "chain_corpus_sha256": context["input_sha256"],
            "profile_sha256": "e" * 64,
            "tardigrade_revision": "f" * 40,
        })
        assert {
            item["rule"]
            for item in delta_provenance_refusals([completed], required=True)
        } == {"audit_incomplete"}

        report_path = tmp_path / "audit.json"
        report_path.write_bytes(b'{"verdict":"FAIL -- assertion"}\n')
        failed_report_sha256 = hashlib.sha256(report_path.read_bytes()).hexdigest()

        _record_chain_corpus_delta_audit(context, report_path, "failed")
        failed = load_delta(delta_path)
        assert failed["provenance"]["audit"] == {
            "status": "failed",
            "report_sha256": failed_report_sha256,
            "verdict_cause_ids": [],
        }
        assert {
            item["rule"]
            for item in delta_provenance_refusals([failed], required=True)
        } == {"audit_failed"}

        with pytest.raises(ValueError, match="passing verdict"):
            _record_chain_corpus_delta_audit(context, report_path, "passed")
        assert load_delta(delta_path) == failed

        report_path.write_bytes(b'{"verdict":"PASS"}\n')
        passed_report_sha256 = hashlib.sha256(report_path.read_bytes()).hexdigest()
        _record_chain_corpus_delta_audit(context, report_path, "passed")
        passed = load_delta(delta_path)
        audit = passed["provenance"]["audit"]
        assert audit["status"] == "passed"
        assert audit["report_sha256"] == passed_report_sha256
        assert audit["delta_sha256"] == delta_payload_sha256(passed)
        assert delta_provenance_refusals([passed], required=True) == []
    finally:
        envelope.unlink(missing_ok=True)


def test_new_shard_run_owns_all_later_delta_transitions(tmp_path):
    corpus_path = tmp_path / "corpus.yaml"
    write_corpus_atomic(corpus_path, empty_corpus())
    profile = load_profile(ROOT / "tests/fixtures/chain_corpus/profile_host_strict.yaml")
    search = profile.fault_sweep.phase2_fault.state_search
    search.shard_count = 2
    search.shard_index = 1

    envelopes = []

    def start_run():
        robot_vars = []
        context = _chain_corpus_context(
            SimpleNamespace(corpus=corpus_path), profile, ROOT, robot_vars
        )
        envelopes.append(Path(
            dict(item.split(":", 1) for item in robot_vars)["CHAIN_CORPUS_FILE"]
        ))
        return context

    try:
        first = start_run()
        second = start_run()
        second_marker = Path(second["delta_path"]).read_bytes()
        with pytest.raises(ChainCorpusError, match="superseded"):
            _bind_chain_corpus_delta_campaign(
                first,
                profile,
                {"firmware_sha256": "d" * 64, "profile_sha256": "e" * 64},
            )
        assert Path(second["delta_path"]).read_bytes() == second_marker

        owner = start_run()
        inputs = {"firmware_sha256": "d" * 64, "profile_sha256": "e" * 64}
        _bind_chain_corpus_delta_campaign(owner, profile, inputs)
        _finish_chain_corpus(owner, profile, [])
        report_path = tmp_path / "audit.json"
        report_path.write_text('{"verdict":"FAIL"}\n', encoding="utf-8")
        _record_chain_corpus_delta_audit(owner, report_path, "failed")

        replacement = start_run()
        replacement_marker = Path(replacement["delta_path"]).read_bytes()
        report_path.write_text('{"verdict":"PASS"}\n', encoding="utf-8")
        with pytest.raises(ChainCorpusError, match="superseded"):
            _record_chain_corpus_delta_audit(owner, report_path, "passed")
        assert Path(replacement["delta_path"]).read_bytes() == replacement_marker
    finally:
        for envelope in envelopes:
            envelope.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Audits run through _main_single.
#
# Calibration and the runtime sweep are stubbed.  The sweep stub runs the real
# state explorer over a small model of a device, with the corpus entries the
# audit handed to the runtime, so the rows, the replay records and the search
# summary are the ones a search returns.
# ---------------------------------------------------------------------------

_MODEL_FRAMES = ("write_image", "boot_go")
_MODEL_CALIBRATION_WRITES = ((0, 1), (0, 2))
# The state left by a cut at the first calibration write, which
# _model_corpus_entry(0) records.
_MODEL_ENTRY_STATE = 1
# The state left by a cut at the second calibration write.  Both shards of a
# two-shard search boot it, also under _BOUNDED_SEARCH.
_MODEL_SECOND_CUT_STATE = 2
# A state one recovery cut after the first, which only shard 0 of two boots,
# also under _BOUNDED_SEARCH.
_MODEL_SHARD_0_STATE = 3
# A state one recovery cut after the first, which only shard 1 of two boots.
_MODEL_SHARD_1_STATE = 5
# The state the model device reaches two recovery cuts after its first cut.
# Both shards boot it.
_MODEL_DEEP_STATE = 20
# A new-state bound the model's search reaches before it has explored
# every state.
_BOUNDED_SEARCH = {"max_new_states": 3}


def _model_trace(values):
    writes = [
        {"write_index": index + 1, "offset": offset, "value": value, "width": 1}
        for index, (offset, value) in enumerate(values)
    ]
    trace = merge_operation_traces(writes, [])
    keys = cut_keys(trace, [_MODEL_FRAMES] * len(trace), 0, ())
    return tuple(
        dict(operation, corpus_key=key) for operation, key in zip(trace, keys)
    )


def _model_corpus_entry(cut=0, *, group_size_hint=None):
    """A passing corpus entry for the cut at one of the model's calibration writes."""
    key = dict(_model_trace(_MODEL_CALIBRATION_WRITES)[cut]["corpus_key"])
    if group_size_hint is not None:
        key["group_size_hint"] = group_size_hint
    return {
        "id": entry_id([key]),
        "keys": [key],
        "purposes": ["boundary"],
        "last_outcome": "pass",
        "ever_passed": True,
        "pass_streak": 1,
    }


def _model_sweep_rows(profile, robot_vars, *, failing_states, wall_time_after_boots):
    """Explore the model as the runtime would for this profile and shard."""
    search = profile.fault_sweep.phase2_fault.state_search
    variables = dict(item.split(":", 1) for item in robot_vars if ":" in item)
    entries = json.loads(
        Path(variables["CHAIN_CORPUS_FILE"]).read_text(encoding="utf-8")
    )["entries"]
    boots = []

    def boot(state, _chain, _generation):
        value = state.materialize()["nvm"][0]
        boots.append(value)
        if value in (1, 2):
            values = range(3, 8) if value == 1 else range(6, 10)
        elif value < 10:
            values = (_MODEL_DEEP_STATE, 21, 1)
        else:
            values = (42,)
        return (
            {
                "fault_injected": True,
                "boot_outcome": "no_boot" if value in failing_states else "success",
                "boot_slot": "exec",
                "signals": {},
            },
            _model_trace([(1, 0xFF), *((0, item) for item in values)]),
        )

    options = dict(
        initial_state=PersistentState.from_bytes(b"\xff\xff"),
        calibration_operations=_model_trace(_MODEL_CALIBRATION_WRITES),
        first_cuts=[0, 1],
        max_cuts=search.max_cuts,
        max_new_states=search.max_new_states,
        max_wall_time_s=1,
        clock=lambda: int(
            wall_time_after_boots is not None and len(boots) >= wall_time_after_boots
        ),
        boot_state=boot,
        backend_kind="mram",
        torn_word_mode="programmed",
        address_ranges=[{"start": 0, "end": 0}],
        cross_check_every=1,
        cross_check=lambda *_: {"matched": True},
        order=search.order,
        corpus_entries=entries,
        corpus_configured=True,
        corpus_replay_max_entries=search.corpus.replay_max_entries,
    )
    if search.shard_count > 1:
        explorer = ShardedRecoveryStateExplorer(
            shard_index=search.shard_index,
            shard_count=search.shard_count,
            shard_partition=search.shard_partition,
            **options,
        )
    else:
        explorer = RecoveryStateExplorer(**options)
    rows, _summary = explorer.run()
    # The Renode batch script completes the explorer's summary with the
    # first-cut selection it made and attaches the shard partition.
    summary = next(
        row["recovery_state_search_summary"]
        for row in rows
        if "recovery_state_search_summary" in row
    )
    summary["first_cut_mode"] = search.first_cut_mode
    summary["first_cut_programs_out_of_range"] = 0
    summary["first_cut_erases_out_of_range"] = 0
    summary["first_cuts_out_of_range"] = 0
    if search.shard_count > 1:
        rows[0]["state_search_shard"] = dict(
            explorer.partition, renode_version="1.17.0"
        )
    return rows


def _write_model_profile(
    path,
    *,
    corpus_path,
    output_path,
    shard_index=None,
    shard_count=2,
    search=None,
    corpus=None,
    expect=None,
):
    state_search = {
        "enabled": True,
        "max_cuts": 4,
        "first_cuts": {"mode": "all"},
        **(search or {}),
    }
    if shard_index is not None:
        state_search.update(
            shard_count=shard_count,
            shard_index=shard_index,
            shard_partition="call_context",
        )
    state_search["corpus"] = {
        "path": str(corpus_path),
        "output_path": str(output_path),
        **(corpus or {}),
    }
    profile = {
        "schema_version": 1,
        "name": "model_state_search",
        "description": "State search over a model device with a chain corpus.",
        "platform": "platforms/stm32f4_fast.repl",
        "flash_backend": "faultFlash",
        "bootloader": {
            "elf": "examples/vulnerable_ota/firmware.elf",
            "entry": 0x08000000,
        },
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20020000},
            "slots": {
                "exec": {"base": 0x08020000, "size": 0x20000},
                "staging": {"base": 0x08040000, "size": 0x20000},
            },
        },
        "fault_sweep": {
            "fault_types": ["power_loss"],
            "phase2_fault": {"enabled": True, "state_search": state_search},
        },
    }
    if expect is not None:
        profile["expect"] = expect
    path.write_text(yaml.safe_dump(profile, sort_keys=False), encoding="utf-8")
    return path


def _run_model_audit(
    tmp_path,
    monkeypatch,
    profile_path,
    report_path,
    *,
    flags=(),
    failing_states=(),
    wall_time_after_boots=None,
    sweep_error=None,
    control_signals=None,
):
    """Run one audit of the model and return its exit status."""
    trace_csv = tmp_path / "trace.csv"
    trace_csv.write_text(
        "write_index,flash_offset,value,width,pc\n"
        "1,0x21000,0x11223344,4,0x08000100\n",
        encoding="utf-8",
    )
    erase_csv = tmp_path / "erase.csv"
    erase_csv.write_text(
        "erase_index,flash_offset,writes_at_this_point,erase_size,pc\n",
        encoding="utf-8",
    )
    calibration = CalibrationResult(
        total_writes=1,
        total_erases=0,
        setup_writes=0,
        trace_file=str(trace_csv),
        erase_trace_file=str(erase_csv),
        trace_file_bin=None,
        erase_trace_file_bin=None,
    )

    def fake_run_runtime_sweep(*_args, **kwargs):
        if sweep_error is not None:
            raise sweep_error
        rows = _model_sweep_rows(
            kwargs["profile"],
            kwargs["robot_vars"],
            failing_states=failing_states,
            wall_time_after_boots=wall_time_after_boots,
        )
        if kwargs.get("include_control"):
            rows.append(
                {
                    "fault_at": 1000000,
                    "fault_requested": 1000000,
                    "fault_type": "control",
                    "fault_injected": False,
                    "is_control": True,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "fault_class": "recovered",
                    "signals": (
                        {"expectations_met": True}
                        if control_signals is None
                        else dict(control_signals)
                    ),
                }
            )
        return rows

    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda _arg: "renode-test")
    monkeypatch.setattr(
        audit_bootloader, "run_calibration", lambda **_kwargs: calibration
    )
    monkeypatch.setattr(audit_bootloader, "run_runtime_sweep", fake_run_runtime_sweep)
    monkeypatch.setattr(
        audit_bootloader,
        "_should_reuse_single_worker_audit_session",
        lambda *_args, **_kwargs: False,
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit_bootloader.py",
            "--profile",
            str(profile_path),
            "--repo-root",
            str(ROOT),
            "--output",
            str(report_path),
            "--workers",
            "1",
            *flags,
        ],
    )
    return audit_bootloader._main_single()


def _model_campaign(tmp_path, *, entries=(), base=None, **profile_options):
    """Write the base corpus and return a function that writes a shard's profile.

    The base corpus holds *entries*, or is *base*, a corpus an earlier
    campaign published.
    """
    corpus_path = tmp_path / "chains.yaml"
    write_corpus_atomic(
        corpus_path,
        dict(empty_corpus(), entries=list(entries)) if base is None else base,
    )
    output_path = tmp_path / "out" / "chains.yaml"

    def profile_for(shard_index=None, **overrides):
        name = "profile.yaml" if shard_index is None else f"shard-{shard_index}.yaml"
        return _write_model_profile(
            tmp_path / name,
            corpus_path=corpus_path,
            output_path=output_path,
            shard_index=shard_index,
            **{**profile_options, **overrides},
        )

    return output_path, profile_for


def _shard_delta_path(output_path, shard_index):
    return output_path.with_name(
        "{}.shard-{}.delta.yaml".format(output_path.name, shard_index)
    )


def _read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


_GROUP_SIZE_REFRESH_POLICY = {
    "error_on_approximate": True,
    "accept_group_size_change": True,
}


@pytest.mark.parametrize("shard_index", [None, 0])
def test_complete_search_audit_passes_an_accepted_group_size_refresh(
    tmp_path, monkeypatch, shard_index
):
    from tardigrade import cli

    # The committed key records a group of three writes; the model has two.
    entry = _model_corpus_entry(group_size_hint=3)
    output_path, profile_for = _model_campaign(
        tmp_path, entries=[entry], corpus=_GROUP_SIZE_REFRESH_POLICY
    )
    profile_path = profile_for(shard_index)
    report_path = tmp_path / "report.json"

    assert _run_model_audit(
        tmp_path,
        monkeypatch,
        profile_path,
        report_path,
        flags=("--require-complete-state-search",),
    ) == 0

    report = _read_json(report_path)
    assert is_pass_verdict(report["verdict"])
    assert report["summary"]["verdict_causes"] == []
    corpus_report = report["summary"]["chain_corpus"]
    assert corpus_report["summary"]["group_size_refreshed"] == [
        {
            "entry_id": entry["id"],
            "cuts": [{"cut_index": 0, "old_group_size": 3, "new_group_size": 2}],
        }
    ]
    assert corpus_report["entries_approximate"] == 0
    assert (
        report["summary"]["runtime_sweep"]["recovery_state_search"]["corpus"][
            "entries_approximate"
        ]
        == 0
    )

    if shard_index is not None:
        delta_path = _shard_delta_path(output_path, shard_index)
        assert load_delta(delta_path)["provenance"]["audit"]["status"] == "passed"
        summary_path = tmp_path / "publish.json"
        assert cli.main([
            "corpus", "publish-shard", str(delta_path),
            "--profile", str(profile_path),
            "--summary", str(summary_path),
        ]) == 0
        assert _read_json(summary_path)["status"] == "published"

    published = {item["id"]: item for item in load_corpus(output_path)["entries"]}
    assert published[entry["id"]]["keys"][0]["group_size_hint"] == 2
    assert published[entry["id"]]["pass_streak"] == 2


def test_complete_search_audit_counts_a_group_size_change_without_the_option(
    tmp_path, monkeypatch
):
    entry = _model_corpus_entry(group_size_hint=3)
    output_path, profile_for = _model_campaign(tmp_path, entries=[entry])
    report_path = tmp_path / "report.json"

    assert _run_model_audit(
        tmp_path,
        monkeypatch,
        profile_for(0),
        report_path,
        flags=("--require-complete-state-search",),
    ) == audit_bootloader.EXIT_ASSERTION_FAILURE

    report = _read_json(report_path)
    assert report["summary"]["chain_corpus"]["entries_approximate"] == 1
    assert [cause["id"] for cause in report["summary"]["verdict_causes"]] == [
        "complete_state_search_policy"
    ]
    delta = load_delta(_shard_delta_path(output_path, 0))
    assert delta["provenance"]["audit"]["status"] == "failed"


def test_merged_shard_reports_pass_an_accepted_group_size_refresh(
    tmp_path, monkeypatch
):
    from tardigrade import cli

    entry = _model_corpus_entry(group_size_hint=3)
    output_path, profile_for = _model_campaign(
        tmp_path, entries=[entry], corpus=_GROUP_SIZE_REFRESH_POLICY
    )
    report_paths = []
    for shard_index in range(2):
        report_path = tmp_path / f"shard-{shard_index}.json"
        assert _run_model_audit(
            tmp_path,
            monkeypatch,
            profile_for(shard_index),
            report_path,
            flags=("--require-complete-state-search",),
        ) == 0
        report_paths.append(report_path)

    merged_path = tmp_path / "merged.json"
    assert cli.main([
        "merge-state-search", "--output", str(merged_path),
        *(str(path) for path in report_paths),
    ]) == 0

    merged = _read_json(merged_path)
    assert is_pass_verdict(merged["verdict"])
    assert merged["summary"]["chain_corpus"]["entries_approximate"] == 0
    assert (
        merged["summary"]["runtime_sweep"]["recovery_state_search"]["corpus"][
            "entries_approximate"
        ]
        == 0
    )

    summary_path = tmp_path / "publish.json"
    assert cli.main([
        "corpus", "merge",
        *(str(_shard_delta_path(output_path, index)) for index in range(2)),
        "--profile", str(profile_for(0)),
        "--summary", str(summary_path),
    ]) == 0
    assert _read_json(summary_path)["group_size_refreshed"] == [
        {
            "entry_id": entry["id"],
            "cuts": [{"cut_index": 0, "old_group_size": 3, "new_group_size": 2}],
        }
    ]
    published = {item["id"]: item for item in load_corpus(output_path)["entries"]}
    assert published[entry["id"]]["keys"][0]["group_size_hint"] == 2


def _publish(tmp_path, command, delta_paths, profile_path, *options):
    """Run a corpus publication command and return its exit status and summary."""
    from tardigrade import cli

    summary_path = tmp_path / "publish.json"
    status = cli.main([
        "corpus", command,
        *(str(path) for path in delta_paths),
        "--profile", str(profile_path),
        "--summary", str(summary_path),
        *options,
    ])
    return status, _read_json(summary_path)


def test_merge_refuses_a_findings_shard_whose_replay_contradicts_a_passing_shard(
    tmp_path, monkeypatch
):
    entry = _model_corpus_entry()
    output_path, profile_for = _model_campaign(
        tmp_path, entries=[entry], corpus={"replay_shard": "all"}
    )
    # Every shard replays the entry.  It passes on shard 0 and fails on
    # shard 1, whose audit fails on that finding.
    assert _run_model_audit(
        tmp_path, monkeypatch, profile_for(0), tmp_path / "shard-0.json"
    ) == 0
    assert _run_model_audit(
        tmp_path,
        monkeypatch,
        profile_for(1),
        tmp_path / "shard-1.json",
        failing_states={_MODEL_ENTRY_STATE},
    ) == audit_bootloader.EXIT_ASSERTION_FAILURE

    delta_paths = [_shard_delta_path(output_path, index) for index in range(2)]
    statuses = [
        load_delta(path)["provenance"]["audit"]["status"] for path in delta_paths
    ]
    assert statuses == ["passed", "failed_findings"]
    replay_outcomes = [
        [
            row["boot_outcome"]
            for row in load_delta(path)["rows"]
            if row.get("corpus_replay_step")
            and row["corpus_replay"]["entry_id"] == entry["id"]
        ]
        for path in delta_paths
    ]
    assert replay_outcomes == [["success"], ["no_boot"]]

    status, summary = _publish(tmp_path, "merge", delta_paths, profile_for(0))

    assert status == 1
    assert summary["status"] == "refused"
    assert [(item["rule"], item["entry_ids"]) for item in summary["refused"]] == [
        ("conflicting_final_replay_rows", [entry["id"]])
    ]
    assert not output_path.exists()


@pytest.mark.parametrize("policy", ["error_on_not_found", "error_on_deferred"])
def test_findings_replay_shard_publishes_when_its_records_satisfy_the_replay_policy(
    tmp_path, monkeypatch, policy
):
    entry = _model_corpus_entry()
    output_path, profile_for = _model_campaign(
        tmp_path, entries=[entry], corpus={policy: True}
    )
    profile_path = profile_for(0)
    assert _run_model_audit(
        tmp_path,
        monkeypatch,
        profile_path,
        tmp_path / "shard-0.json",
        failing_states={_MODEL_DEEP_STATE},
    ) == audit_bootloader.EXIT_ASSERTION_FAILURE
    delta_path = _shard_delta_path(output_path, 0)
    delta = load_delta(delta_path)
    assert delta["provenance"]["audit"]["status"] == "failed_findings"
    assert [
        (record["entry_id"], record["status"]) for record in delta["replay_records"]
    ] == [(entry["id"], "replayed")]

    status, summary = _publish(tmp_path, "publish-shard", [delta_path], profile_path)

    assert status == 0
    assert summary["status"] == "published"
    assert summary["refused"] == []
    published = {item["id"]: item for item in load_corpus(output_path)["entries"]}
    failures = [
        item for item in published.values() if "failure" in item["purposes"]
    ]
    assert len(failures) == 1
    assert failures[0]["id"] in summary["discoveries"]
    # The shard's replay update is not applied.
    assert published[entry["id"]]["pass_streak"] == 1


def test_findings_replay_shard_refusal_names_the_record_that_breaks_the_policy(
    tmp_path, monkeypatch
):
    entries = [_model_corpus_entry(0), _model_corpus_entry(1)]
    output_path, profile_for = _model_campaign(
        tmp_path, entries=entries, corpus={"replay_max_entries": 1}
    )
    assert _run_model_audit(
        tmp_path,
        monkeypatch,
        profile_for(0),
        tmp_path / "shard-0.json",
        failing_states={_MODEL_DEEP_STATE},
    ) == audit_bootloader.EXIT_ASSERTION_FAILURE
    delta_path = _shard_delta_path(output_path, 0)
    delta = load_delta(delta_path)
    assert delta["provenance"]["audit"]["status"] == "failed_findings"
    deferred = [
        record["entry_id"]
        for record in delta["replay_records"]
        if record["status"] == "deferred"
    ]
    assert len(deferred) == 1 and len(delta["replay_records"]) == 2

    # Publication applies a policy the audit did not: every entry replayed.
    strict_profile = profile_for(
        0, corpus={"replay_max_entries": 1, "error_on_deferred": True}
    )
    status, summary = _publish(tmp_path, "publish-shard", [delta_path], strict_profile)

    assert status == 1
    assert [(item["rule"], item["entry_ids"]) for item in summary["refused"]] == [
        ("error_on_deferred", deferred)
    ]
    assert not output_path.exists()


@pytest.mark.parametrize(
    "ending, expected_exit, cause_ids",
    [
        (
            "geometry_preflight_mismatch",
            audit_bootloader.EXIT_ASSERTION_FAILURE,
            ["geometry_preflight"],
        ),
        ("trigger_discovery_failure", audit_bootloader.EXIT_ASSERTION_FAILURE, []),
        ("sweep_error", audit_bootloader.EXIT_INFRA_FAILURE, []),
    ],
    ids=["geometry_preflight_mismatch", "trigger_discovery_failure", "sweep_error"],
)
def test_audit_that_ends_before_completing_its_sweep_fails_the_claimed_delta(
    tmp_path, monkeypatch, ending, expected_exit, cause_ids
):
    output_path, profile_for = _model_campaign(
        tmp_path, entries=[_model_corpus_entry()]
    )
    profile_path = profile_for(0)
    report_path = tmp_path / "report.json"
    sweep_error = None
    if ending == "geometry_preflight_mismatch":
        monkeypatch.setattr(
            audit_bootloader,
            "validate_compiled_flash_map",
            lambda *_args, **_kwargs: {
                "status": "mismatch",
                "reason": "compiled flash map does not match declared slot layout",
                "mismatches": ["exec: compiled offset differs"],
            },
        )
    elif ending == "trigger_discovery_failure":
        monkeypatch.setattr(
            audit_bootloader,
            "should_auto_discover_trigger",
            lambda _profile, _eval_mode: True,
        )
        monkeypatch.setattr(
            audit_bootloader,
            "discover_update_trigger",
            lambda *_args, **_kwargs: TriggerDiscoveryResult(
                selected_profile=None,
                selected_robot_vars=None,
                selected_calibration=None,
                selected_strategy=None,
                failure_reason="no strategy moved the staged image",
            ),
        )
    else:
        sweep_error = RuntimeError("renode-test exited before the first result")

    assert _run_model_audit(
        tmp_path, monkeypatch, profile_path, report_path, sweep_error=sweep_error
    ) == expected_exit

    assert not is_pass_verdict(_read_json(report_path)["verdict"])
    delta_path = _shard_delta_path(output_path, 0)
    delta = load_delta(delta_path)
    assert delta["provenance"]["audit"] == {
        "status": "failed",
        "report_sha256": hashlib.sha256(report_path.read_bytes()).hexdigest(),
        "verdict_cause_ids": cause_ids,
    }
    assert delta["rows"] == [] and delta["replay_records"] == []

    status, summary = _publish(tmp_path, "publish-shard", [delta_path], profile_path)

    assert status == 1
    assert [
        (item["rule"], item["audit_status"]) for item in summary["refused"]
    ] == [("audit_failed", "failed")]
    assert not output_path.exists()


def _delta_audit(output_path, shard_index):
    return load_delta(_shard_delta_path(output_path, shard_index))["provenance"]["audit"]


def _cause_ids(report):
    return [cause["id"] for cause in report["summary"]["verdict_causes"]]


def _failure_entries(corpus_path):
    return [
        entry
        for entry in load_corpus(corpus_path)["entries"]
        if "failure" in entry["purposes"]
    ]


def test_shard_that_fails_only_on_findings_publishes_its_discoveries(
    tmp_path, monkeypatch
):
    entry = _model_corpus_entry()
    output_path, profile_for = _model_campaign(tmp_path, entries=[entry])
    report_paths = [tmp_path / "shard-0.json", tmp_path / "shard-1.json"]
    exits = [
        _run_model_audit(
            tmp_path,
            monkeypatch,
            profile_for(shard_index),
            report_paths[shard_index],
            failing_states={_MODEL_SHARD_1_STATE},
        )
        for shard_index in range(2)
    ]
    assert exits == [0, audit_bootloader.EXIT_ASSERTION_FAILURE]

    assert _cause_ids(_read_json(report_paths[1])) == ["sweep_findings"]
    assert _delta_audit(output_path, 0)["status"] == "passed"
    delta_paths = [_shard_delta_path(output_path, index) for index in range(2)]
    findings_delta = load_delta(delta_paths[1])
    assert findings_delta["provenance"]["audit"] == {
        "status": "failed_findings",
        "report_sha256": hashlib.sha256(report_paths[1].read_bytes()).hexdigest(),
        "verdict_cause_ids": ["sweep_findings"],
        "delta_sha256": delta_payload_sha256(findings_delta),
    }

    status, summary = _publish(tmp_path, "merge", delta_paths, profile_for(0))

    assert status == 0
    assert summary["status"] == "published"
    failures = _failure_entries(output_path)
    assert len(failures) == 1 and failures[0]["last_outcome"] == "fail"
    assert failures[0]["id"] in summary["discoveries"]
    published = {item["id"]: item for item in load_corpus(output_path)["entries"]}
    # The passing replay shard's update is applied.
    assert published[entry["id"]]["pass_streak"] == 2

    status, summary = _publish(
        tmp_path, "publish-shard", delta_paths[:1], profile_for(0), "--siblings"
    )

    assert status == 0
    assert summary["skipped_siblings"] == []
    assert [item["shard_index"] for item in summary["siblings"]] == [0, 1]
    assert [item["id"] for item in _failure_entries(output_path)] == [
        failures[0]["id"]
    ]


def test_complete_search_that_fails_only_on_unclassified_findings_publishes_them(
    tmp_path, monkeypatch
):
    entry = _model_corpus_entry()
    output_path, profile_for = _model_campaign(tmp_path, entries=[entry])
    for shard_index in range(2):
        report_path = tmp_path / f"shard-{shard_index}.json"
        assert _run_model_audit(
            tmp_path,
            monkeypatch,
            profile_for(shard_index),
            report_path,
            flags=(
                "--require-complete-state-search",
                "--fail-on-unclassified-findings",
            ),
            failing_states={_MODEL_DEEP_STATE},
        ) == audit_bootloader.EXIT_ASSERTION_FAILURE
        report = _read_json(report_path)
        assert _cause_ids(report) == [
            "sweep_findings",
            "unclassified_findings",
            "complete_search_unclassified_findings",
        ]
        assert report["summary"]["verdict_causes"][-1]["reason"] == (
            "unclassified_findings must be zero, got 1"
        )
        search = report["summary"]["runtime_sweep"]["recovery_state_search"]
        assert search["stopped_reason"] == "complete"
        assert _delta_audit(output_path, shard_index)["status"] == "failed_findings"

    delta_paths = [_shard_delta_path(output_path, index) for index in range(2)]
    status, summary = _publish(tmp_path, "merge", delta_paths, profile_for(0))

    assert status == 0
    assert summary["status"] == "published"
    failures = _failure_entries(output_path)
    assert failures and all(item["last_outcome"] == "fail" for item in failures)
    assert {item["id"] for item in failures} <= set(summary["discoveries"])


_UNMET_EXPECTED_POINT = {
    "points": {
        "w[5]": {"status": "cut_and_judged", "effective_outcome": "success"},
    },
}


@pytest.mark.parametrize(
    "cause_id, campaign, flags, failing_state",
    [
        pytest.param(
            "expected_points_mismatch",
            {"expect": _UNMET_EXPECTED_POINT},
            (),
            _MODEL_DEEP_STATE,
            id="expected_points_mismatch",
        ),
        pytest.param(
            "required_issue_reason_missing",
            {
                "expect": {
                    "should_find_issues": True,
                    "required_issue_reasons": ["image_hash_mismatch"],
                }
            },
            (),
            _MODEL_DEEP_STATE,
            id="required_issue_reason_missing",
        ),
        pytest.param(
            "chain_corpus_policy",
            {"corpus": {"error_on_regression": True}},
            (),
            _MODEL_ENTRY_STATE,
            id="chain_corpus_policy",
        ),
        pytest.param(
            "complete_state_search_policy",
            {"corpus": {"replay_max_entries": 1}},
            ("--require-complete-state-search",),
            _MODEL_DEEP_STATE,
            id="complete_state_search_policy",
        ),
    ],
)
def test_shard_with_a_cause_other_than_its_findings_is_failed_and_refused(
    tmp_path, monkeypatch, cause_id, campaign, flags, failing_state
):
    output_path, profile_for = _model_campaign(
        tmp_path,
        entries=[_model_corpus_entry(0), _model_corpus_entry(1)],
        **campaign,
    )
    profile_path = profile_for(0)
    report_path = tmp_path / "shard-0.json"

    assert _run_model_audit(
        tmp_path,
        monkeypatch,
        profile_path,
        report_path,
        flags=flags,
        failing_states={failing_state},
    ) == audit_bootloader.EXIT_ASSERTION_FAILURE

    report = _read_json(report_path)
    # The sweep found something, and that is not all the verdict rests on.
    assert report["summary"]["runtime_sweep"]["issue_points"] >= 1
    assert cause_id in _cause_ids(report)
    assert _delta_audit(output_path, 0) == {
        "status": "failed",
        "report_sha256": hashlib.sha256(report_path.read_bytes()).hexdigest(),
        "verdict_cause_ids": _cause_ids(report),
    }

    status, summary = _publish(
        tmp_path, "publish-shard", [_shard_delta_path(output_path, 0)], profile_path
    )

    assert status == 1
    assert [item["rule"] for item in summary["refused"]] == ["audit_failed"]
    assert not output_path.exists()


def test_search_stopped_by_its_wall_time_limit_is_failed_as_incomplete_evidence(
    tmp_path, monkeypatch
):
    output_path, profile_for = _model_campaign(
        tmp_path, entries=[_model_corpus_entry()]
    )
    report_path = tmp_path / "shard-0.json"

    assert _run_model_audit(
        tmp_path,
        monkeypatch,
        profile_for(0),
        report_path,
        wall_time_after_boots=2,
    ) == audit_bootloader.EXIT_INFRA_FAILURE

    causes = _read_json(report_path)["summary"]["verdict_causes"]
    assert [
        (cause["id"], cause["kind"], cause["stopped_reason"]) for cause in causes
    ] == [("coverage_incomplete", "stopped", "max_wall_time_s")]
    assert _delta_audit(output_path, 0)["status"] == "failed"


def test_delta_status_is_failed_unless_every_cause_is_a_sweep_finding(
    tmp_path, monkeypatch
):
    from audit_bootloader import _chain_corpus_delta_audit_status
    from audit_report import _verdict_cause
    from report_enums import VERDICT_CAUSES
    from verdicts import SWEEP_FINDING_VERDICT_CAUSES

    output_path, profile_for = _model_campaign(
        tmp_path, entries=[_model_corpus_entry()]
    )
    report_path = tmp_path / "shard-1.json"
    _run_model_audit(
        tmp_path,
        monkeypatch,
        profile_for(1),
        report_path,
        failing_states={_MODEL_DEEP_STATE},
    )
    summary = _read_json(report_path)["summary"]
    assert _chain_corpus_delta_audit_status(summary) == "failed_findings"

    def status_with(**changes):
        changed = dict(summary, **changes)
        return _chain_corpus_delta_audit_status(
            {key: value for key, value in changed.items() if value is not None}
        )

    findings = list(summary["verdict_causes"])
    assert status_with(verdict_causes=None) == "failed"
    assert status_with(verdict_causes=[]) == "failed"
    assert status_with(verdict_status="error") == "failed"
    assert status_with(
        verdict_causes=findings + [{"id": "not_a_declared_cause", "reason": "x"}]
    ) == "failed"
    for cause_id in VERDICT_CAUSES:
        expected = (
            "failed_findings" if cause_id in SWEEP_FINDING_VERDICT_CAUSES else "failed"
        )
        assert status_with(
            verdict_causes=findings + [_verdict_cause(cause_id, "reason")]
        ) == expected, cause_id
    assert SWEEP_FINDING_VERDICT_CAUSES == {
        "sweep_findings",
        "unclassified_findings",
        "complete_search_unclassified_findings",
    }


def _bound_cause_fields(report):
    return [
        (cause["id"], cause.get("kind"), cause.get("stopped_reason"))
        for cause in report["summary"]["verdict_causes"]
    ]


def _run_bounded_shards(tmp_path, monkeypatch, profile_for, *, flags=(), **model):
    """Audit both shards of a search that stops at its new-state bound."""
    reports = []
    for shard_index in range(2):
        report_path = tmp_path / f"shard-{shard_index}.json"
        assert _run_model_audit(
            tmp_path,
            monkeypatch,
            profile_for(shard_index),
            report_path,
            flags=("--no-assert-verdict", *flags),
            **model,
        ) == 0
        reports.append(_read_json(report_path))
    return reports


def test_search_stopped_at_its_new_state_bound_publishes_only_when_allowed(
    tmp_path, monkeypatch
):
    entry = _model_corpus_entry()
    output_path, profile_for = _model_campaign(
        tmp_path, entries=[entry], search=_BOUNDED_SEARCH
    )
    reports = _run_bounded_shards(
        tmp_path, monkeypatch, profile_for, flags=("--fail-on-unclassified-findings",)
    )

    delta_paths = [_shard_delta_path(output_path, index) for index in range(2)]
    for shard_index, report in enumerate(reports):
        assert _bound_cause_fields(report) == [
            ("coverage_incomplete", "stopped", "max_new_states")
        ]
        delta = load_delta(delta_paths[shard_index])
        assert delta["provenance"]["audit"] == {
            "status": "failed_search_bound",
            "report_sha256": hashlib.sha256(
                (tmp_path / f"shard-{shard_index}.json").read_bytes()
            ).hexdigest(),
            "verdict_cause_ids": ["coverage_incomplete"],
            "delta_sha256": delta_payload_sha256(delta),
        }
    profile_path = profile_for(0)

    status, summary = _publish(tmp_path, "merge", delta_paths, profile_path)
    assert status == 1
    assert [
        (item["rule"], item["delta"], item["audit_status"])
        for item in summary["refused"]
    ] == [
        ("audit_search_bound", 0, "failed_search_bound"),
        ("audit_search_bound", 1, "failed_search_bound"),
    ]
    assert not output_path.exists()

    status, summary = _publish(
        tmp_path, "merge", delta_paths, profile_path, "--allow-bounded-search"
    )
    assert status == 0
    assert summary["status"] == "published"
    published = {item["id"]: item for item in load_corpus(output_path)["entries"]}
    assert summary["discoveries"] and set(summary["discoveries"]) < set(published)
    # The bound is the only cause, so the replay update is applied as well.
    assert published[entry["id"]]["pass_streak"] == 2
    output_path.unlink()

    # The replay shard alone, and with its sibling gathered.
    status, summary = _publish(tmp_path, "publish-shard", delta_paths[:1], profile_path)
    assert status == 1
    assert [item["rule"] for item in summary["refused"]] == ["audit_search_bound"]
    status, summary = _publish(
        tmp_path, "publish-shard", delta_paths[:1], profile_path, "--siblings"
    )
    assert status == 1
    assert [item["rule"] for item in summary["refused"]] == ["audit_search_bound"]
    assert [item["reason"] for item in summary["skipped_siblings"]] == [
        "audit_not_passed"
    ]
    assert not output_path.exists()
    status, summary = _publish(
        tmp_path,
        "publish-shard",
        delta_paths[:1],
        profile_path,
        "--siblings",
        "--allow-bounded-search",
    )
    assert status == 0
    assert summary["skipped_siblings"] == []
    assert [item["shard_index"] for item in summary["siblings"]] == [0, 1]
    assert output_path.exists()

    # The exploration-only shard is validated under the same rule.
    status, summary = _publish(tmp_path, "publish-shard", delta_paths[1:], profile_path)
    assert status == 1
    assert [item["rule"] for item in summary["refused"]] == ["audit_search_bound"]
    status, summary = _publish(
        tmp_path,
        "publish-shard",
        delta_paths[1:],
        profile_path,
        "--allow-bounded-search",
    )
    assert status == 0
    assert summary["status"] == "validated_exploration_shard"


@pytest.mark.parametrize(
    "flags, accompanying",
    [
        ((), ["sweep_findings"]),
        (
            ("--fail-on-unclassified-findings",),
            ["sweep_findings", "unclassified_findings"],
        ),
    ],
    ids=["findings", "unclassified_findings_policy"],
)
def test_bounded_search_with_findings_records_the_bound_and_publishes_them(
    tmp_path, monkeypatch, flags, accompanying
):
    output_path, profile_for = _model_campaign(
        tmp_path, entries=[_model_corpus_entry()], search=_BOUNDED_SEARCH
    )
    reports = _run_bounded_shards(
        tmp_path,
        monkeypatch,
        profile_for,
        flags=flags,
        failing_states={_MODEL_SECOND_CUT_STATE},
    )

    for shard_index, report in enumerate(reports):
        # The bound decides the verdict; the findings are listed after it.
        assert _cause_ids(report) == ["coverage_incomplete", *accompanying]
        assert report["verdict"].startswith(
            "FAIL \u2014 campaign result coverage is incomplete"
        )
        audit = _delta_audit(output_path, shard_index)
        assert audit["status"] == "failed_search_bound"
        assert audit["verdict_cause_ids"] == ["coverage_incomplete", *accompanying]

    delta_paths = [_shard_delta_path(output_path, index) for index in range(2)]
    status, summary = _publish(
        tmp_path, "merge", delta_paths, profile_for(0), "--allow-bounded-search"
    )

    assert status == 0
    failures = _failure_entries(output_path)
    assert len(failures) == 1 and failures[0]["last_outcome"] == "fail"
    assert failures[0]["id"] in summary["discoveries"]


@pytest.mark.parametrize(
    "campaign, flags, model, cause_ids, stderr_note",
    [
        pytest.param(
            {},
            ("--require-complete-state-search",),
            {},
            ["coverage_incomplete", "complete_state_search_policy"],
            None,
            id="complete_search_required",
        ),
        pytest.param(
            {"expect": {"should_find_issues": True}},
            (),
            {},
            ["coverage_incomplete", "expected_findings_missing"],
            None,
            id="expected_findings_missing",
        ),
        pytest.param(
            {},
            (),
            {"control_signals": {}},
            ["coverage_incomplete"],
            "runtime_sweep.control.signals must be an object",
            id="control_expectations_not_reported",
        ),
    ],
)
def test_bounded_search_with_another_failing_source_stays_failed(
    tmp_path, monkeypatch, capsys, campaign, flags, model, cause_ids, stderr_note
):
    output_path, profile_for = _model_campaign(
        tmp_path,
        entries=[_model_corpus_entry()],
        search=_BOUNDED_SEARCH,
        **campaign,
    )
    reports = _run_bounded_shards(
        tmp_path, monkeypatch, profile_for, flags=flags, **model
    )
    stderr = capsys.readouterr().err

    for shard_index, report in enumerate(reports):
        assert _cause_ids(report) == cause_ids
        assert _delta_audit(output_path, shard_index) == {
            "status": "failed",
            "report_sha256": hashlib.sha256(
                (tmp_path / f"shard-{shard_index}.json").read_bytes()
            ).hexdigest(),
            "verdict_cause_ids": cause_ids,
        }
    if stderr_note is None:
        assert "Chain corpus shard delta stays failed" not in stderr
    else:
        assert (
            "Chain corpus shard delta stays failed: the state search stopped at "
            "max_new_states, and " + stderr_note
        ) in stderr

    delta_paths = [_shard_delta_path(output_path, index) for index in range(2)]
    status, summary = _publish(
        tmp_path, "merge", delta_paths, profile_for(0), "--allow-bounded-search"
    )

    assert status == 1
    assert [item["rule"] for item in summary["refused"]] == [
        "audit_failed",
        "audit_failed",
    ]
    assert not output_path.exists()


def test_bounded_search_status_needs_evidence_that_is_incomplete_only_by_the_bound(
    tmp_path, monkeypatch
):
    from audit_bootloader import _chain_corpus_delta_audit_status
    from audit_report import require_clean_bounded_state_search_evidence

    _output_path, profile_for = _model_campaign(
        tmp_path, entries=[_model_corpus_entry()], search=_BOUNDED_SEARCH
    )
    report_path = tmp_path / "shard-0.json"
    _run_model_audit(
        tmp_path,
        monkeypatch,
        profile_for(0),
        report_path,
        flags=("--no-assert-verdict",),
    )
    assert _chain_corpus_delta_audit_status(_read_json(report_path)["summary"]) == (
        "failed_search_bound"
    )

    def spoil_cross_check(runtime):
        runtime["recovery_state_search"]["cross_checks_passed"] -= 1

    def spoil_result(runtime):
        runtime["campaign_integrity"]["incomplete"] = 1

    def spoil_skip_reason(runtime):
        kinds = runtime["point_counts"]["kinds"]
        skipped = next(item for item in kinds.values() if item["skipped"])
        skipped["skip_reasons"] = {"max_wall_time_s": skipped["skipped"]}

    def spoil_wall_time(runtime):
        runtime["recovery_state_search"]["states_excluded_by_wall_time"] = 1

    def spoil_control(runtime):
        runtime["control"]["effective_outcome"] = "hard_fault"

    for spoil, message in (
        (spoil_cross_check, "cross-checks must pass"),
        (spoil_result, "campaign_integrity.incomplete must be zero"),
        (spoil_skip_reason, "must skip only max_new_states"),
        (spoil_wall_time, "states_excluded_by_wall_time must be zero"),
        (spoil_control, "control.effective_outcome must be success"),
    ):
        summary = _read_json(report_path)["summary"]
        spoil(summary["runtime_sweep"])
        with pytest.raises(ValueError, match=message):
            require_clean_bounded_state_search_evidence(summary["runtime_sweep"])
        assert _chain_corpus_delta_audit_status(summary) == "failed", message


def _replayed_entry_ids(delta_path):
    return [
        record["entry_id"]
        for record in load_delta(delta_path)["replay_records"]
        if record["status"] == "replayed"
    ]


def _publish_bounded_shards(tmp_path, monkeypatch, profile_for, output_path, **audit):
    """Audit and merge both shards of a bounded search, allowing bounded searches."""
    reports = _run_bounded_shards(tmp_path, monkeypatch, profile_for, **audit)
    delta_paths = [_shard_delta_path(output_path, index) for index in range(2)]
    status, summary = _publish(
        tmp_path, "merge", delta_paths, profile_for(0), "--allow-bounded-search"
    )
    return reports, delta_paths, status, summary


def test_bounded_search_alone_applies_its_replay_updates_and_rotates_the_replay_window(
    tmp_path, monkeypatch
):
    campaign = {"search": _BOUNDED_SEARCH, "corpus": {"replay_max_entries": 1}}
    first_dir = tmp_path / "first"
    first_dir.mkdir()
    entries = [_model_corpus_entry(0), _model_corpus_entry(1)]
    output_path, profile_for = _model_campaign(first_dir, entries=entries, **campaign)

    reports, delta_paths, status, summary = _publish_bounded_shards(
        first_dir, monkeypatch, profile_for, output_path
    )

    assert [_cause_ids(report) for report in reports] == [["coverage_incomplete"]] * 2
    assert [_delta_audit(output_path, index)["status"] for index in range(2)] == [
        "failed_search_bound",
        "failed_search_bound",
    ]
    replayed = _replayed_entry_ids(delta_paths[0])
    assert len(replayed) == 1
    (deferred,) = {entry["id"] for entry in entries} - set(replayed)
    assert status == 0 and summary["status"] == "published"
    first_corpus = load_corpus(output_path)
    published = {item["id"]: item for item in first_corpus["entries"]}
    assert first_corpus["replay_generation"] == 1
    assert published[replayed[0]]["last_replayed_generation"] == 1
    assert published[replayed[0]]["pass_streak"] == 2
    assert published[replayed[0]]["last_classification"] == "still_passes"
    assert "last_replayed_generation" not in published[deferred]
    assert published[deferred]["pass_streak"] == 1
    assert set(summary["discoveries"]) == set(published) - {
        entry["id"] for entry in entries
    }

    # The next run starts from the published corpus and replays another entry.
    second_dir = tmp_path / "second"
    second_dir.mkdir()
    output_path, profile_for = _model_campaign(
        second_dir, base=first_corpus, **campaign
    )
    _reports, delta_paths, status, summary = _publish_bounded_shards(
        second_dir, monkeypatch, profile_for, output_path
    )

    next_replayed = _replayed_entry_ids(delta_paths[0])
    assert len(next_replayed) == 1 and next_replayed != replayed
    assert status == 0 and summary["status"] == "published"
    second_corpus = load_corpus(output_path)
    published = {item["id"]: item for item in second_corpus["entries"]}
    assert second_corpus["replay_generation"] == 2
    assert published[next_replayed[0]]["last_replayed_generation"] == 2
    assert published[replayed[0]]["last_replayed_generation"] == 1
    assert published[replayed[0]]["pass_streak"] == 2


def test_bounded_search_with_a_finding_publishes_the_discovery_and_no_replay_update(
    tmp_path, monkeypatch
):
    entries = [_model_corpus_entry(0), _model_corpus_entry(1)]
    output_path, profile_for = _model_campaign(
        tmp_path,
        entries=entries,
        search=_BOUNDED_SEARCH,
        corpus={"replay_max_entries": 1},
    )

    # Only the replay shard boots the failing state.
    reports, delta_paths, status, summary = _publish_bounded_shards(
        tmp_path,
        monkeypatch,
        profile_for,
        output_path,
        flags=("--fail-on-unclassified-findings",),
        failing_states={_MODEL_SHARD_0_STATE},
    )

    assert [_delta_audit(output_path, index)["verdict_cause_ids"] for index in range(2)] == [
        ["coverage_incomplete", "sweep_findings", "unclassified_findings"],
        ["coverage_incomplete"],
    ]
    assert reports[0]["summary"]["runtime_sweep"]["unclassified_findings"] == 1
    assert len(_replayed_entry_ids(delta_paths[0])) == 1
    assert status == 0 and summary["status"] == "published"
    corpus = load_corpus(output_path)
    failures = _failure_entries(output_path)
    assert len(failures) == 1 and failures[0]["id"] in summary["discoveries"]
    # The replay shard has a finding beside the bound: no replay update.
    assert "replay_generation" not in corpus
    for entry in entries:
        published = next(item for item in corpus["entries"] if item["id"] == entry["id"])
        assert published["pass_streak"] == 1
        assert "last_replayed_generation" not in published


def test_bounded_shards_whose_replays_contradict_each_other_are_refused(
    tmp_path, monkeypatch
):
    entry = _model_corpus_entry()
    # An exploratory profile reports a failing replay without failing on it,
    # so the bound is the only cause on both shards.
    output_path, profile_for = _model_campaign(
        tmp_path,
        entries=[entry],
        search=_BOUNDED_SEARCH,
        corpus={"replay_shard": "all"},
        expect={"mode": "exploratory"},
    )
    for shard_index, failing_states in enumerate(((), {_MODEL_ENTRY_STATE})):
        assert _run_model_audit(
            tmp_path,
            monkeypatch,
            profile_for(shard_index),
            tmp_path / f"shard-{shard_index}.json",
            flags=("--no-assert-verdict",),
            failing_states=failing_states,
        ) == 0
        audit = _delta_audit(output_path, shard_index)
        assert audit["status"] == "failed_search_bound"
        assert audit["verdict_cause_ids"] == ["coverage_incomplete"]

    delta_paths = [_shard_delta_path(output_path, index) for index in range(2)]
    status, summary = _publish(
        tmp_path, "merge", delta_paths, profile_for(0), "--allow-bounded-search"
    )

    assert status == 1
    assert [(item["rule"], item["entry_ids"]) for item in summary["refused"]] == [
        ("conflicting_final_replay_rows", [entry["id"]])
    ]
    assert not output_path.exists()


@pytest.mark.parametrize("edit", ["findings_removed", "list_removed"])
def test_editing_the_recorded_causes_of_a_signed_delta_is_refused(
    tmp_path, monkeypatch, edit
):
    output_path, profile_for = _model_campaign(
        tmp_path,
        entries=[_model_corpus_entry()],
        search=_BOUNDED_SEARCH,
    )
    _run_bounded_shards(
        tmp_path, monkeypatch, profile_for, failing_states={_MODEL_SHARD_0_STATE}
    )
    delta_path = _shard_delta_path(output_path, 0)
    delta = load_delta(delta_path)
    audit = delta["provenance"]["audit"]
    assert audit["verdict_cause_ids"] == ["coverage_incomplete", "sweep_findings"]
    assert audit["delta_sha256"] == delta_payload_sha256(delta)

    # Make the delta claim the bound was its audit's only cause.
    if edit == "findings_removed":
        audit["verdict_cause_ids"] = ["coverage_incomplete"]
    else:
        del audit["verdict_cause_ids"]
    write_delta_atomic(delta_path, delta)

    status, summary = _publish(
        tmp_path,
        "publish-shard",
        [delta_path],
        profile_for(0),
        "--allow-bounded-search",
    )

    assert status == 1
    assert [item["rule"] for item in summary["refused"]] == ["delta_payload_mismatch"]
    assert not output_path.exists()


def test_bounded_search_delta_without_recorded_causes_publishes_discoveries_only(
    tmp_path, monkeypatch
):
    entry = _model_corpus_entry()
    output_path, profile_for = _model_campaign(
        tmp_path, entries=[entry], search=_BOUNDED_SEARCH
    )
    _run_bounded_shards(tmp_path, monkeypatch, profile_for)
    delta_paths = [_shard_delta_path(output_path, index) for index in range(2)]
    # A delta signed before causes were recorded has no list, and its digest
    # does not cover the audit record.
    for delta_path in delta_paths:
        delta = load_delta(delta_path)
        audit = delta["provenance"]["audit"]
        assert audit.pop("verdict_cause_ids") == ["coverage_incomplete"]
        audit["delta_sha256"] = delta_payload_sha256(delta)
        write_delta_atomic(delta_path, delta)

    status, summary = _publish(
        tmp_path, "merge", delta_paths, profile_for(0), "--allow-bounded-search"
    )

    assert status == 0 and summary["status"] == "published"
    corpus = load_corpus(output_path)
    published = {item["id"]: item for item in corpus["entries"]}
    assert summary["discoveries"] and set(summary["discoveries"]) < set(published)
    assert published[entry["id"]]["pass_streak"] == 1
    assert "replay_generation" not in corpus

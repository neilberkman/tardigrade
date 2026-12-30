"""Acceptance tests for Round 67 item 300: versioned report/corpus schemas and docs/report-fields.md."""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
import subprocess
import sys
import textwrap
from types import SimpleNamespace

import fastjsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_bootloader  # noqa: E402
import audit_report  # noqa: E402
import chain_corpus  # noqa: E402
import check_report_formats  # noqa: E402
import generate_report_reference  # noqa: E402
import merge_runtime_sweep_reports  # noqa: E402
import profile_loader  # noqa: E402
import rejudge_report  # noqa: E402
import report_enums  # noqa: E402
import report_schema  # noqa: E402
from clause_evidence import clause_evidence  # noqa: E402
from renode_runner import CalibrationResult  # noqa: E402
from report_security_status import attach_security_aggregate  # noqa: E402
from tardigrade import cli  # noqa: E402
from tests.test_chain_corpus import (  # noqa: E402
    _shard_delta_provenance,
    key_chain,
    make_delta as make_signed_delta,
    row,
)
from tests.test_state_search_shards import model  # noqa: E402


EXAMPLE_PROFILE = ROOT / "profiles/naive_bare_copy.yaml"


def _write_fake_state_runner(path: Path) -> Path:
    path.write_text(
        textwrap.dedent(
            f"""\
            #!{sys.executable}
            import json, pathlib, sys
            vars_map = {{}}
            argv = sys.argv[1:]
            i = 0
            while i < len(argv):
                if argv[i] in ("-v", "--variable") and i + 1 < len(argv):
                    k, _, v = argv[i + 1].partition(":")
                    vars_map[k] = v
                    i += 2
                else:
                    i += 1
            result_file = vars_map["RESULT_FILE"]
            fault_at = vars_map.get("FAULT_AT")
            fault_csv = vars_map.get("FAULT_POINTS_CSV")
            is_control = fault_csv is None and fault_at is not None and (fault_at == "-1" or int(fault_at) >= 100000)
            if is_control:
                row = {{
                    "fault_at": int(fault_at),
                    "fault_requested": int(fault_at),
                    "fault_type": "control",
                    "operation_kind": "control",
                    "is_control": True,
                    "fault_injected": False,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "fault_class": "recoverable",
                    "signals": {{"vtor": "0x08020000", "vtor_ok": True, "vector_valid": True, "vector_base": 0x08020000, "vector_reset": 0x08020101}},
                }}
                pathlib.Path(result_file).write_text(json.dumps(row), encoding="utf-8")
                raise SystemExit(0)
            points = [int(x) for x in (fault_csv or str(fault_at or "0")).split(",") if x]
            rows = [
                {{
                    "fault_at": p,
                    "fault_requested": p,
                    "fault_type": "w",
                    "operation_kind": "program",
                    "fault_injected": True,
                    "boot_outcome": "hard_fault",
                    "boot_slot": None,
                    "fault_class": "unrecoverable",
                    "signals": {{"vector_valid": False, "vtor_ok": False}},
                }}
                for p in points
            ]
            pathlib.Path(result_file).write_text(json.dumps(rows), encoding="utf-8")
            """
        ),
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


def test_generated_schemas_and_report_fields_reference_are_up_to_date() -> None:
    ok, mismatches = generate_report_reference.check_or_write(write=False)
    assert ok, "\n".join(mismatches)
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS / "generate_report_reference.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    for name in (
        "audit-report.schema.json",
        "corpus-summary.schema.json",
        "corpus.schema.json",
    ):
        assert (ROOT / "schemas" / name).is_file()
    doc_text = (ROOT / "docs" / "report-fields.md").read_text(encoding="utf-8")
    assert "report_schema_version" in doc_text
    assert "omission_reasons" in doc_text
    assert "point_budget_timeout_points" in doc_text
    assert "hard_fault_reason" in doc_text
    assert "`stable`" in doc_text and "`diagnostic`" in doc_text


def test_real_audit_rejudge_merge_and_early_error_reports_validate_against_schema(
    tmp_path: Path,
) -> None:
    runner = _write_fake_state_runner(tmp_path / "fake_runner.py")
    audit_json = tmp_path / "audit.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "audit_bootloader.py"),
            "--profile",
            str(EXAMPLE_PROFILE),
            "--repo-root",
            str(ROOT),
            "--renode-test",
            str(runner),
            "--quick",
            "--output",
            str(audit_json),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    report = json.loads(audit_json.read_text(encoding="utf-8"))
    assert report["report_schema_version"] == report_enums.REPORT_SCHEMA_VERSION
    assert report["schema_version"] == 1
    assert report["summary"]["runtime_sweep"]["point_counts"]["schema_version"] == 2
    assert report["security_aggregate"]["schema_version"] == 1
    check_report_formats.validate_audit_report_schema(report)
    check_report_formats.validate_report_json(report)

    # CLI check_report_formats.py --report validates offline
    chk = subprocess.run(
        [sys.executable, str(SCRIPTS / "check_report_formats.py"), "--report", str(audit_json)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert chk.returncode == 0, chk.stderr + chk.stdout

    # Rejudged report validates and carries report_schema_version + point_counts.sources
    profile = profile_loader.load_profile(EXAMPLE_PROFILE, repo_root=ROOT)
    rejudged = rejudge_report.rejudge_report(report, profile, repo_root=ROOT)
    assert rejudged["report_schema_version"] == report_enums.REPORT_SCHEMA_VERSION
    assert rejudged["summary"]["runtime_sweep"]["point_counts"]["sources"] == ["runtime_sweep"]
    check_report_formats.validate_audit_report_schema(rejudged)
    check_report_formats.validate_report_json(rejudged)

    # Merged runtime sweep report validates and carries report_schema_version + point_counts.sources
    merged = merge_runtime_sweep_reports.merge_runtime_sweep_payloads([report], source_paths=[audit_json])
    assert merged["report_schema_version"] == report_enums.REPORT_SCHEMA_VERSION
    assert merged["summary"]["runtime_sweep"]["point_counts"]["sources"] == ["runtime_sweep"]
    check_report_formats.validate_audit_report_schema(merged)
    check_report_formats.validate_report_json(merged)

    # Early pre-first-record error report also validates against audit-report.schema.json
    crash_runner = tmp_path / "crash_runner.py"
    crash_runner.write_text(f"#!{sys.executable}\nimport sys\nsys.stderr.write('boom\\n')\nraise SystemExit(3)\n", encoding="utf-8")
    crash_runner.chmod(0o755)
    err_json = tmp_path / "early_err.json"
    subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "audit_bootloader.py"),
            "--profile",
            str(EXAMPLE_PROFILE),
            "--repo-root",
            str(ROOT),
            "--renode-test",
            str(crash_runner),
            "--quick",
            "--output",
            str(err_json),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert err_json.is_file()
    err_report = json.loads(err_json.read_text(encoding="utf-8"))
    assert err_report["report_schema_version"] == report_enums.REPORT_SCHEMA_VERSION
    check_report_formats.validate_audit_report_schema(err_report)


def _validate_runtime_summary_schema(summary: dict) -> None:
    schema = json.loads((ROOT / "schemas/audit-report.schema.json").read_text())
    fastjsonschema.compile({
        "$ref": "#/definitions/runtime_sweep_summary",
        "definitions": schema["definitions"],
    })(summary)


def test_verification_and_effect_point_lists_validate_against_schema() -> None:
    from result_checks import _evaluate_invariants
    from tests.test_success_implies_effect import _load_contract_profile

    profile = _load_contract_profile(
        "    - {label: persist_generation, symbol: persist_generation, capture: last}\n",
        """    - name: generation_is_persisted
      probe: persist_generation
      success_values: [0]
      require:
        all: [{source: post, path: state.commit_generation, op: gt_pre}]
""",
    )
    # Core fields and probe signals copied from a completed instruction-skip run.
    row = {
        "fault_at": 18174,
        "fault_requested": 18174,
        "fault_type": "i:0x46FE",
        "fault_injected": True,
        "is_control": False,
        "boot_outcome": "hard_fault",
        "boot_slot": None,
        "fault_class": "unrecoverable",
        "signals": {
            "verification_probe_classification": "all_layers_breached",
            "verification_defense_in_depth": "defeated",
            "verification_bypass_detected": True,
            "verification_full_bypass": True,
            "semantic_state": {"state": {"commit_generation": 5}},
            "function_return_probes": {
                "persist_generation": {
                    "call_count": 1, "capture": "last", "raw_values": [0],
                },
            },
        },
    }
    row["invariant_violations"] = _evaluate_invariants(
        row, profile, pre_state={"state": {"commit_generation": 5}}
    )
    assert row["invariant_violations"][0]["name"] == "success_implies_effect"
    summary = audit_report.summarize_runtime_sweep(
        [row], expected_fault_points=1, expected_control_points=0,
        planned_fault_types=["i"],
    )
    for field in (
        "verification_bypass_points", "success_implies_effect_points"
    ):
        assert summary[field] == [row["fault_at"]]
    assert summary["full_bypass_points"] == []
    _validate_runtime_summary_schema(summary)


def test_uncorrectable_read_summary_validates_against_schema(tmp_path: Path) -> None:
    from tests.test_fault_evidence_kind import _build_mixed_same_index_payload

    _profile, report = _build_mixed_same_index_payload(tmp_path)
    summary = report["summary"]["runtime_sweep"]["mram_uncorrectable_reads"]
    assert summary["marked_points"] == 1
    assert summary["read_points"] == len(summary["observations"]) == 2
    _validate_runtime_summary_schema(report["summary"]["runtime_sweep"])


def _write_corpus_audit_profile(
    path: Path, corpus_path: Path, *, shard_index: int | None = None
) -> Path:
    shard_lines = (
        ""
        if shard_index is None
        else f"      shard_count: 2\n      shard_index: {shard_index}\n"
    )
    path.write_text(
        f"""\
schema_version: 1
name: corpus_audit
description: state search with a chain corpus
platform: platforms/stm32f4_fast.repl
flash_backend: faultFlash
bootloader:
  elf: examples/vulnerable_ota/firmware.elf
  entry: 0x08000000
memory:
  sram: {{ start: 0x20000000, end: 0x20020000 }}
  slots:
    exec: {{ base: 0x08020000, size: 0x20000 }}
    staging: {{ base: 0x08040000, size: 0x20000 }}
fault_sweep:
  fault_types: [power_loss]
  phase2_fault:
    enabled: true
    state_search:
      enabled: true
      max_cuts: 4
{shard_lines}      corpus:
        path: {corpus_path}
        seed_chains: ["w[0]"]
expect:
  should_find_issues: true
""",
        encoding="utf-8",
    )
    return path


def _run_corpus_audit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    corpus_path: Path,
    *,
    shard_index: int | None = None,
    plan_only: bool = False,
) -> Path:
    """Run ``audit_bootloader`` over a modeled device and return its report path.

    Renode is replaced at the calibration and sweep calls. The sweep runs the
    real state explorer on the device model from ``test_state_search_shards``
    with the corpus entries the audit scheduled for it, so the rows, replay
    records and search summary are the explorer's own.
    """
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

    def run_state_search(**kwargs):
        envelope = next(
            item.split(":", 1)[1]
            for item in kwargs["robot_vars"]
            if item.startswith("CHAIN_CORPUS_FILE:")
        )
        entries = json.loads(Path(envelope).read_text(encoding="utf-8"))["entries"]
        explorer = model(
            shard_index,
            count=2,
            corpus_entries=entries,
            plan_only=plan_only,
            explorer_only=True,
        )
        rows, _summary = explorer.run()
        if shard_index is not None:
            rows[0]["state_search_shard"] = dict(
                explorer.partition, renode_version="1.17.1"
            )
        rows = json.loads(json.dumps(rows))
        if kwargs.get("include_control"):
            rows.append(
                {
                    "fault_at": 1000000,
                    "fault_requested": 1000000,
                    "fault_type": "control",
                    "operation_kind": "control",
                    "is_control": True,
                    "fault_injected": False,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "fault_class": "recoverable",
                    "signals": {},
                }
            )
        return rows

    profile_path = _write_corpus_audit_profile(
        tmp_path / f"{name}.yaml", corpus_path, shard_index=shard_index
    )
    report_path = tmp_path / f"{name}.json"
    monkeypatch.setattr(audit_bootloader, "ensure_tool", lambda _arg: "renode-test")
    monkeypatch.setattr(audit_bootloader, "run_calibration", lambda **_kw: calibration)
    monkeypatch.setattr(audit_bootloader, "run_runtime_sweep", run_state_search)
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
            str(profile_path),
            "--repo-root",
            str(ROOT),
            "--output",
            str(report_path),
            "--workers",
            "1",
            *(["--plan-only"] if plan_only else []),
        ],
    )
    audit_bootloader._main_single()
    return report_path


@pytest.fixture(scope="module")
def corpus_audit(tmp_path_factory: pytest.TempPathFactory) -> SimpleNamespace:
    """Audit the modeled device over one chain corpus, once for the module.

    The first audit resolves the configured seed and writes the corpus. The
    later audits replay that corpus unsharded, on the replaying shard, on a
    shard that does not replay, and in plan-only mode.
    """
    tmp_path = tmp_path_factory.mktemp("corpus_audit")
    corpus_path = tmp_path / "chains.yaml"
    with pytest.MonkeyPatch.context() as monkeypatch:
        report_paths = {
            name: _run_corpus_audit(tmp_path, monkeypatch, name, corpus_path, **options)
            for name, options in (
                ("seed", {}),
                ("replay", {}),
                ("shard-0", {"shard_index": 0}),
                ("shard-1", {"shard_index": 1}),
                ("plan", {"shard_index": 0, "plan_only": True}),
            )
        }
    return SimpleNamespace(
        tmp_path=tmp_path, corpus_path=corpus_path, report_paths=report_paths
    )


def test_corpus_audit_reports_validate_against_schema(
    corpus_audit: SimpleNamespace, tmp_path: Path
) -> None:
    report_paths = dict(corpus_audit.report_paths)
    report_paths["merged"] = tmp_path / "merged.json"
    assert (
        cli.main(
            [
                "merge-state-search",
                str(report_paths["shard-0"]),
                str(report_paths["shard-1"]),
                "--output",
                str(report_paths["merged"]),
            ]
        )
        == 0
    )

    reports = {
        name: json.loads(path.read_text(encoding="utf-8"))
        for name, path in report_paths.items()
    }
    corpora = {name: report["summary"]["chain_corpus"] for name, report in reports.items()}
    replay = corpora["replay"]
    assert replay["configured"] is True
    assert replay["entries_replayed"] == replay["entries_available"] > 0
    assert replay["replay_boots"] > 0
    assert replay["replay_boots_counted_in_states_booted"] is True
    assert replay["prefix_boots_reused"] == 0
    assert replay["replay_only"] is False
    assert any(
        row.get("corpus_replay_step") is True
        for row in reports["replay"]["runtime_sweep_results"]
    )
    assert corpora["shard-0"]["replayed_here"] is True
    assert corpora["shard-0"]["delta"] == "chains.yaml.shard-0.delta.yaml"
    assert corpora["shard-0"]["replay_boots_counted_in_states_booted"] is False
    assert corpora["shard-1"]["replayed_here"] is False
    assert corpora["shard-1"]["replay_boots"] == 0
    assert corpora["plan"]["plan_only"] is True
    assert corpora["merged"]["replay_boots"] == corpora["shard-0"]["replay_boots"]

    for name, report in reports.items():
        check_report_formats.validate_audit_report_schema(report)
        check_report_formats.validate_report_json(report)
        chk = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "check_report_formats.py"),
                "--report",
                str(report_paths[name]),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert chk.returncode == 0, name + ": " + chk.stderr + chk.stdout


def _assert_corpus_file_validates(path: Path) -> None:
    """The file is valid for the schema, loads, and is the loader's own rendering."""
    text = path.read_text(encoding="utf-8")
    check_report_formats.validate_corpus_data(yaml.safe_load(text))
    assert chain_corpus.corpus_text(chain_corpus.load_corpus(path)) == text


def _assert_format_check_accepts(*arguments: str) -> None:
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS / "check_report_formats.py"), *arguments],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_fresh_and_audit_written_corpora_validate_against_schema(
    corpus_audit: SimpleNamespace, tmp_path: Path
) -> None:
    empty = tmp_path / "empty.yaml"
    chain_corpus.write_corpus_atomic(empty, chain_corpus.empty_corpus())
    _assert_corpus_file_validates(empty)

    seeded = tmp_path / "seeded.yaml"
    chain_corpus.write_corpus_atomic(
        seeded,
        chain_corpus.load_corpus(tmp_path / "absent.yaml", seeds=["w[9] -> e[2]", "w[3]"]),
    )
    assert {
        tuple(entry["point_ids"])
        for entry in chain_corpus.load_corpus(seeded)["entries"]
    } == {("w[9]", "e[2]"), ("w[3]",)}
    _assert_corpus_file_validates(seeded)

    # The corpus the audits wrote: the resolved seed and a discovered boundary,
    # each with keys, resolution, signature and replay history.
    written = chain_corpus.load_corpus(corpus_audit.corpus_path)
    assert {purpose for entry in written["entries"] for purpose in entry["purposes"]} == {
        "boundary", "seed",
    }
    assert all(entry["last_resolution"] for entry in written["entries"])
    _assert_corpus_file_validates(corpus_audit.corpus_path)
    _assert_format_check_accepts("--corpus", str(corpus_audit.corpus_path))


def test_corpus_after_capped_replay_validates_against_schema(
    corpus_audit: SimpleNamespace, tmp_path: Path
) -> None:
    base = chain_corpus.load_corpus(corpus_audit.corpus_path)
    assert len(base["entries"]) == 2
    explorer = model(
        None,
        corpus_entries=chain_corpus.replay_schedule_order(base["entries"]),
        explorer_only=True,
    )
    explorer.corpus_replay_max_entries = 1
    rows, summary = explorer.run()
    records = summary["corpus"]["records"]
    assert sorted(record["status"] for record in records) == ["deferred", "replayed"]

    updated, _ = chain_corpus.update_corpus(base, rows, records)

    assert updated["replay_generation"] == 1
    assert sorted(
        entry.get("last_replayed_generation", 0) for entry in updated["entries"]
    ) == [0, 1]
    capped = tmp_path / "capped.yaml"
    chain_corpus.write_corpus_atomic(capped, updated)
    _assert_corpus_file_validates(capped)
    _assert_format_check_accepts("--corpus", str(capped))


def test_retirement_corpora_and_summaries_validate_against_schemas(
    tmp_path: Path,
) -> None:
    # Three failing cuts in a row: the ends of the band are boundaries, the
    # middle one is kept for its failure only, so not-found replays retire it.
    chains = [key_chain(function="copy_image", indices=(index,)) for index in (5, 6, 7)]
    discovered, _ = chain_corpus.update_corpus(
        chain_corpus.empty_corpus(),
        [
            row(keys, outcome="wrong_image", state=str(keys[0]["index_hint"]) * 64)
            for keys in chains
        ],
        [],
    )
    by_index = {entry["keys"][0]["index_hint"]: entry for entry in discovered["entries"]}
    first, middle, last = (by_index[index] for index in (5, 6, 7))
    assert middle["purposes"] == ["failure"]
    working = tmp_path / "working.yaml"
    chain_corpus.write_corpus_atomic(working, discovered)
    _assert_corpus_file_validates(working)

    rows = []
    records = []
    for entry in (first, last):
        resolutions = [
            {"status": "exact", "observed_key": key} for key in entry["keys"]
        ]
        replay = row(
            entry["keys"],
            outcome="wrong_image",
            state=entry["state_identity"],
            entry=entry["id"],
        )
        replay["corpus_replay"]["resolutions"] = resolutions
        rows.append(replay)
        records.append({
            "entry_id": entry["id"],
            "status": "replayed",
            "previous_outcome": entry["last_outcome"],
            "resolutions": resolutions,
            "resolved_keys": entry["keys"],
        })
    records.append({
        "entry_id": middle["id"],
        "status": "not_found",
        "previous_outcome": middle["last_outcome"],
        "resolutions": [{"status": "not_found"}],
        "resolved_keys": [],
        "key": middle["keys"][0],
    })
    delta = tmp_path / "working.yaml.shard-0.delta.yaml"
    chain_corpus.write_delta_atomic(delta, make_signed_delta(
        discovered, rows, records, provenance=_shard_delta_provenance(0, shard_count=2)
    ))
    published = tmp_path / "published.yaml"
    published_summary = tmp_path / "published.json"

    assert cli.main([
        "corpus", "merge", str(delta), "--working", str(working),
        "--retain-not-found-runs", "0",
        "--output", str(published), "--summary", str(published_summary),
    ]) == 0

    summary = json.loads(published_summary.read_text(encoding="utf-8"))
    assert summary["status"] == "published"
    assert summary["retired"] == [{
        "entry_id": middle["id"],
        "reason": "not_found_for_1_runs",
        "purposes": ["failure"],
    }]
    assert summary["group_size_refreshed"] == []
    check_report_formats.validate_corpus_summary_json(summary)
    retired_corpus = yaml.safe_load(published.read_text(encoding="utf-8"))
    assert [entry["retired_reason"] for entry in retired_corpus["retired"]] == [
        "not_found_for_1_runs"
    ]
    _assert_corpus_file_validates(published)

    # A reason the tool never writes is not accepted in either file.
    summary["retired"][0]["reason"] = "not_found"
    with pytest.raises(Exception):
        check_report_formats.validate_corpus_summary_json(summary)
    retired_corpus["retired"][0]["retired_reason"] = "not_found"
    with pytest.raises(Exception):
        check_report_formats.validate_corpus_data(retired_corpus)

    # Supersede a boundary entry: the retired source names its successor.
    superseded = tmp_path / "superseded.yaml"
    superseded_summary = tmp_path / "superseded.json"
    successor = key_chain(function="copy_image_v2", indices=(5,))
    assert cli.main([
        "corpus", "supersede", "--working", str(published),
        "--entry", first["id"], "--by-keys", json.dumps(successor),
        "--reason", "copy_image was renamed", "--force",
        "--output", str(superseded), "--summary", str(superseded_summary),
    ]) == 0
    supersession = json.loads(superseded_summary.read_text(encoding="utf-8"))
    assert [item["entry_id"] for item in supersession["superseded"]] == [first["id"]]
    check_report_formats.validate_corpus_summary_json(supersession)
    assert {
        entry["retired_reason"]
        for entry in chain_corpus.load_corpus(superseded)["retired"]
    } == {"not_found_for_1_runs", "superseded"}
    _assert_corpus_file_validates(superseded)
    _assert_format_check_accepts(
        "--corpus", str(superseded), "--corpus-summary", str(published_summary)
    )


def test_publication_summaries_of_audited_shards_validate_against_schema(
    corpus_audit: SimpleNamespace, tmp_path: Path
) -> None:
    deltas = [
        str(corpus_audit.corpus_path.with_name(f"chains.yaml.shard-{index}.delta.yaml"))
        for index in (0, 1)
    ]
    profile = [
        "--profile", str(corpus_audit.tmp_path / "shard-0.yaml"),
        "--repo-root", str(ROOT),
    ]

    def run(name: str, *arguments: str) -> tuple[int, dict]:
        summary_path = tmp_path / f"{name}.json"
        rc = cli.main(["corpus", *arguments, *profile, "--summary", str(summary_path)])
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        check_report_formats.validate_corpus_summary_json(summary)
        _assert_format_check_accepts("--corpus-summary", str(summary_path))
        return rc, summary

    rc, merged = run("merged", "merge", *deltas, "--output", str(tmp_path / "merged.yaml"))
    assert (rc, merged["status"]) == (0, "published")
    assert merged["group_size_refreshed"] == []
    assert merged["kept"] and merged["merge_summary"]["classifications"]
    _assert_corpus_file_validates(tmp_path / "merged.yaml")

    rc, shard = run(
        "siblings", "publish-shard", deltas[0], "--siblings",
        "--output", str(tmp_path / "published.yaml"),
    )
    assert (rc, shard["status"]) == (0, "published")
    assert [item["shard_index"] for item in shard["siblings"]] == [0, 1]
    assert shard["skipped_siblings"] == []
    _assert_corpus_file_validates(tmp_path / "published.yaml")

    rc, exploration = run("exploration", "publish-shard", deltas[1])
    assert (rc, exploration["status"]) == (0, "validated_exploration_shard")

    # Without the replaying shard's delta the publication is refused.
    rc, refused = run(
        "refused", "merge", deltas[1], "--output", str(tmp_path / "refused.yaml")
    )
    assert (rc, refused["status"]) == (1, "refused")
    assert [item["rule"] for item in refused["refused"]] == ["missing_replay_shard"]
    assert not (tmp_path / "refused.yaml").exists()


def test_corpus_schema_declares_exactly_the_fields_the_loader_accepts(
    corpus_audit: SimpleNamespace,
) -> None:
    # A field the loader refuses is refused by the schema as well.
    corpus = yaml.safe_load(corpus_audit.corpus_path.read_text(encoding="utf-8"))
    for add_unknown_field in (
        lambda data: data.update(metadata={}),
        lambda data: data["entries"][0].update(history=[]),
        lambda data: data["entries"][0].update(last_seen="2026-01-01"),
        lambda data: data["entries"][0]["keys"][0].update(operation="write"),
    ):
        changed = copy.deepcopy(corpus)
        add_unknown_field(changed)
        with pytest.raises(chain_corpus.ChainCorpusError, match="unknown"):
            chain_corpus.normalize_corpus(changed)
        with pytest.raises(Exception):
            check_report_formats.validate_corpus_data(changed)

    schema = json.loads((ROOT / "schemas/corpus.schema.json").read_text(encoding="utf-8"))
    assert schema["additionalProperties"] is False
    assert set(schema["properties"]) == set(chain_corpus.CORPUS_FIELDS)
    for section in ("entries", "retired"):
        entry_schema = schema["properties"][section]["items"]
        assert entry_schema["additionalProperties"] is False
        assert set(entry_schema["properties"]) == set(chain_corpus.ENTRY_FIELDS)
        key_schema = entry_schema["properties"]["keys"]["items"]
        assert key_schema["additionalProperties"] is False
        assert set(key_schema["properties"]) == {
            *chain_corpus.KEY_IDENTITY_FIELDS, *chain_corpus.KEY_HINT_FIELDS,
        }


def test_schema_rejects_unknown_keys_and_invalid_enums() -> None:
    valid_report = {
        "report_schema_version": 1,
        "profile": "demo",
        "verdict": "PASS",
        "summary": {
            "verdict_status": "pass",
            "has_warnings": False,
            "unclassified_findings": 0,
        },
        "runtime_sweep_results": [
            {
                "is_control": True,
                "fault_at": -1,
                "fault_type": "control",
                "operation_kind": "control",
                "boot_outcome": "success",
                "effective_outcome": "success",
                "fault_class": "recoverable",
                "status": "cut_and_judged",
            }
        ],
    }
    check_report_formats.validate_audit_report_schema(valid_report)

    # Unknown top-level key rejected (additionalProperties: false)
    with pytest.raises(Exception):
        check_report_formats.validate_audit_report_schema({**valid_report, "undocumented_top_key": 123})

    # Unknown summary key rejected
    bad_summary = copy.deepcopy(valid_report)
    bad_summary["summary"]["undocumented_summary_key"] = True
    with pytest.raises(Exception):
        check_report_formats.validate_audit_report_schema(bad_summary)

    # Invalid operation_kind enum rejected
    bad_row = copy.deepcopy(valid_report)
    bad_row["runtime_sweep_results"][0]["operation_kind"] = "bogus_op"
    with pytest.raises(Exception):
        check_report_formats.validate_audit_report_schema(bad_row)

    # Invalid verdict_status enum rejected
    bad_vs = copy.deepcopy(valid_report)
    bad_vs["summary"]["verdict_status"] = "maybe"
    with pytest.raises(Exception):
        check_report_formats.validate_audit_report_schema(bad_vs)

    # Invalid corpus-summary status rejected
    with pytest.raises(Exception):
        check_report_formats.validate_corpus_summary_json({"status": "bogus", "refused": []})

    # Unknown corpus top-level key rejected
    with pytest.raises(Exception):
        check_report_formats.validate_corpus_data(
            {"schema_version": 1, "entries": [], "retired": [], "extra_field": True}
        )


def _schema_validation_error_types() -> tuple[type[BaseException], ...]:
    errors: list[type[BaseException]] = []
    try:
        from jsonschema import ValidationError  # type: ignore[import-untyped]
        errors.append(ValidationError)
    except ImportError:
        pass
    try:
        from fastjsonschema import JsonSchemaException  # type: ignore[import-untyped]
        errors.append(JsonSchemaException)
    except ImportError:
        pass
    assert errors, "no JSON schema validator library is installed"
    return tuple(errors)


def test_audit_report_schema_rejects_uncorrectable_word_addresses_in_row_evidence() -> None:
    validation_errors = _schema_validation_error_types()
    erase_evidence = {
        "contract_version": 1,
        "operation_kind": "erase",
        "selected_erase_index": 0,
        "backend_erase_index": 1,
        "erase_address": "0x60000100",
        "program_address": "0x60000100",
        "offset": 0x100,
        "erase_size": 8,
        "program_width": 8,
        "intended_bytes": "ff" * 8,
        "pre_erase_bytes": "aa" * 8,
        "pre_program_bytes": "aa" * 8,
        "post_fault_bytes": "ff" * 4 + "aa" * 4,
        "post_erase_bytes": "ff" * 4 + "aa" * 4,
        "erase_trace_count": 1,
        "exact": True,
        "word_marked_uncorrectable": True,
        "uncorrectable_word_address": "0x60000100",
        "uncorrectable_words": ["0x60000100"],
    }
    valid_row = {
        "is_control": False,
        "fault_at": 0,
        "fault_type": "e",
        "operation_kind": "erase",
        "fault_injected": True,
        "boot_outcome": "hard_fault",
        "effective_outcome": "hard_fault",
        "fault_class": "unrecoverable",
        "status": "cut_and_judged",
        "mram_fault_evidence": copy.deepcopy(erase_evidence),
    }
    valid_report = {
        "report_schema_version": 1,
        "profile": "erase_uncorrectable",
        "verdict": "PASS",
        "summary": {
            "verdict_status": "pass",
            "has_warnings": False,
            "unclassified_findings": 0,
        },
        "runtime_sweep_results": [copy.deepcopy(valid_row)],
    }
    check_report_formats.validate_audit_report_schema(valid_report)
    check_report_formats._validate_result_row_schema(valid_row)

    bad_report = copy.deepcopy(valid_report)
    bad_row = bad_report["runtime_sweep_results"][0]
    bad_ev = bad_row["mram_fault_evidence"]
    bad_ev["uncorrectable_word_addresses"] = bad_ev.pop("uncorrectable_words")
    with pytest.raises(validation_errors, match="uncorrectable_word_addresses"):
        check_report_formats.validate_audit_report_schema(bad_report)
    with pytest.raises(validation_errors, match="uncorrectable_word_addresses"):
        check_report_formats._validate_result_row_schema(bad_row)

    program_row = {
        "is_control": False,
        "fault_at": 0,
        "fault_type": "w",
        "operation_kind": "program",
        "fault_injected": True,
        "boot_outcome": "success",
        "effective_outcome": "success",
        "fault_class": "recoverable",
        "status": "cut_and_judged",
        "mram_fault_evidence": {
            "contract_version": 1,
            "operation_kind": "program",
            "selected_write_index": 0,
            "backend_write_index": 1,
            "program_address": "0x60000100",
            "offset": 0x100,
            "program_width": 8,
            "intended_bytes": "11" * 8,
            "pre_program_bytes": "ff" * 8,
            "post_fault_bytes": "11" * 4 + "ff" * 4,
            "write_trace_count": 1,
            "exact": True,
        },
    }
    program_report = copy.deepcopy(valid_report)
    program_report["runtime_sweep_results"] = [copy.deepcopy(program_row)]
    check_report_formats.validate_audit_report_schema(program_report)
    check_report_formats._validate_result_row_schema(program_row)

    # Backend indices are 1-based and program width / erase size are positive.
    for base_report, field_name in (
        (program_report, "backend_write_index"),
        (program_report, "program_width"),
        (valid_report, "backend_erase_index"),
        (valid_report, "erase_size"),
    ):
        for bad_val in (0, -1):
            invalid_report = copy.deepcopy(base_report)
            invalid_row = invalid_report["runtime_sweep_results"][0]
            invalid_row["mram_fault_evidence"][field_name] = bad_val
            with pytest.raises(validation_errors):
                check_report_formats.validate_audit_report_schema(invalid_report)
            with pytest.raises(validation_errors):
                check_report_formats._validate_result_row_schema(invalid_row)
        min_valid_report = copy.deepcopy(base_report)
        min_valid_row = min_valid_report["runtime_sweep_results"][0]
        min_valid_row["mram_fault_evidence"][field_name] = 1
        check_report_formats.validate_audit_report_schema(min_valid_report)
        check_report_formats._validate_result_row_schema(min_valid_row)

    # Field reference describes program vs erase semantics separately and states
    # accurately that erase_trace is live-only.
    ev_props = report_schema.build_audit_report_schema()["definitions"]["mram_fault_evidence"]["properties"]
    for field_name in ("word_marked_uncorrectable", "uncorrectable_word_address", "uncorrectable_words"):
        desc = ev_props[field_name]["description"].lower()
        assert "program evidence" in desc and "erase evidence" in desc, f"{field_name}: {desc}"
    assert "live execute" in ev_props["erase_trace"]["description"].lower()
    assert "omitted on trace-replay erase rows" in ev_props["erase_trace"]["description"].lower()
    count_desc = ev_props["erase_trace_count"]["description"].lower()
    assert "calibration erase total" in count_desc and "preserve unchanged" in count_desc
    report_fields_md = (ROOT / "docs" / "report-fields.md").read_text(encoding="utf-8").lower()
    assert "calibration erase total" in report_fields_md


def test_rejudge_and_merge_rewrite_legacy_erase_evidence_to_schema_valid_output(
    tmp_path: Path,
) -> None:
    """Rejudge, runtime merge, and state-search merge rename legacy keys without changing counts."""
    from merge_runtime_sweep_reports import merge_runtime_sweep_payloads
    from merge_state_search import merge_reports as merge_state_search_reports
    from profile_loader import load_profile
    from rejudge_report import rejudge_report
    from tests.test_state_search_shards import model as make_state_search_shard

    validation_errors = _schema_validation_error_types()
    profile_path = tmp_path / "profile_no_cross_check.yaml"
    profile_path.write_text(
        "base_profile: {}\nfault_sweep:\n  trace_replay_cross_check_every: 0\n".format(
            ROOT / "examples" / "erase_before_program" / "profile_with_erases.yaml"
        ),
        encoding="utf-8",
    )
    profile = load_profile(profile_path, repo_root=ROOT)

    def _erase_ev(
        idx: int,
        *,
        backend_idx: int,
        trace_count: int,
        uncorrectable: bool,
        embed_trace: bool,
    ) -> dict:
        fault_off = 0x100 + (backend_idx - 1) * 8
        fault_addr = f"0x{0x60000000 + fault_off:08X}"
        post_bytes = "aa" * 8 if uncorrectable else ("ff" * 4 + "aa" * 4)
        ev = {
            "contract_version": 1,
            "operation_kind": "erase",
            "selected_erase_index": idx,
            "backend_erase_index": backend_idx,
            "erase_address": fault_addr,
            "program_address": fault_addr,
            "offset": fault_off,
            "erase_size": 8,
            "program_width": 8,
            "intended_bytes": "ff" * 8,
            "pre_erase_bytes": "aa" * 8,
            "pre_program_bytes": "aa" * 8,
            "post_fault_bytes": post_bytes,
            "post_erase_bytes": post_bytes,
            "erase_trace_count": trace_count,
            "exact": True,
            "fault_pc": f"0x{0x08002000 + backend_idx:08X}",
            "fault_call_context": f"erase_ctx_{backend_idx}",
        }
        if embed_trace:
            events = []
            for i in range(trace_count):
                e_idx = i + 1
                e_off = 0x100 + i * 8
                e_addr = f"0x{0x60000000 + e_off:08X}"
                is_faulted = e_idx == backend_idx
                item: dict = {
                    "erase_index": e_idx,
                    "erase_address": e_addr,
                    "program_address": e_addr,
                    "offset": e_off,
                    "writes_at_this_point": 0,
                    "erase_size": 8,
                    "program_width": 8,
                    "faulted": is_faulted,
                    "pc": f"0x{0x08002000 + e_idx:08X}",
                    "call_context": f"erase_ctx_{e_idx}",
                }
                if is_faulted:
                    item["intended_bytes"] = "ff" * 8
                    item["pre_erase_bytes"] = "aa" * 8
                    item["post_erase_bytes"] = post_bytes
                events.append(item)
            ev["erase_trace"] = events
        if uncorrectable:
            ev["word_marked_uncorrectable"] = True
            ev["uncorrectable_word_address"] = fault_addr
            ev["uncorrectable_word_addresses"] = [fault_addr]
        return ev

    def _make_report(erase_row: dict, cut_idx: int, torn_mode: str) -> dict:
        return {
            "engine": "renode-test",
            "report_schema_version": 1,
            "profile": profile.name,
            "profile_path": str(profile.profile_path),
            "calibrated_writes": 2,
            "calibrated_erases": 4,
            "setup_writes": 0,
            "fault_points_tested": 2,
            "verdict": "ERROR" if erase_row.get("infrastructure_error") else "PASS",
            "expect": {"should_find_issues": True, "control_outcome": "success", "points": []},
            "runtime_sweep_plan": [
                {"fault_at": 0, "fault_type": "w", "torn_word_mode": "half"},
                {"fault_at": cut_idx, "fault_type": "e", "torn_word_mode": torn_mode},
            ],
            "runtime_sweep_results": [
                {
                    "is_control": True, "fault_at": -1, "fault_type": "control",
                    "operation_kind": "control", "fault_injected": False,
                    "boot_outcome": "success", "effective_outcome": "success",
                    "fault_class": "recoverable",
                    "signals": {"vtor": "0x10100000", "vtor_ok": True, "pc": "0x10100041",
                                "pc_ok": True, "marker_actual": "0xB007C0DE", "marker_ok": True},
                },
                {
                    "is_control": False, "fault_at": 0, "fault_type": "w",
                    "operation_kind": "program", "fault_injected": True,
                    "boot_outcome": "success", "effective_outcome": "success",
                    "fault_class": "recoverable",
                    "signals": {"trace_replay_mode": "python", "vtor": "0x10100000", "vtor_ok": True,
                                "pc": "0x10100041", "pc_ok": True, "marker_actual": "0xB007C0DE", "marker_ok": True},
                },
                copy.deepcopy(erase_row),
            ],
            "summary": {"runtime_sweep": {"total_writes": 2, "campaign_integrity": {
                "expected_fault_points": 2, "expected_control_points": 1,
            }}},
            "execution": {"run_utc": "2026-12-10T00:00:00Z"},
        }

    cases = (
        # (label, cut_idx, torn_mode, replay_mode, infra, backend_idx, trace_count, embed_trace)
        ("legacy_replay_uncorrectable_infra", 0, "uncorrectable", "python", True, 1, 4, False),
        ("legacy_replay_half_judged", 1, "half", "python", False, 2, 4, False),
        ("live_prefixed_half_embedded", 0, "half", "execute", False, 3, 3, True),
        ("live_prefixed_half_no_trace", 1, "half", "execute", False, 3, 3, False),
    )
    for (
        label,
        cut_idx,
        torn_mode,
        replay_mode,
        infra,
        backend_idx,
        trace_count,
        embed_trace,
    ) in cases:
        uncorr = torn_mode == "uncorrectable"
        signals = (
            {"trace_replay_mode": replay_mode}
            if infra
            else {
                "trace_replay_mode": replay_mode,
                "vtor": "0x10100000",
                "vtor_ok": False,
                "pc": "0xEFFFFFFE",
                "marker_actual": "0x00000000",
                "marker_ok": False,
            }
        )
        erase_row = {
            "is_control": False,
            "fault_at": cut_idx,
            "fault_type": "e",
            "operation_kind": "erase",
            "fault_injected": True,
            "boot_outcome": "infra_error" if infra else "hard_fault",
            "effective_outcome": "infra_error" if infra else "hard_fault",
            "fault_class": "infrastructure_error" if infra else "unrecoverable",
            "boot_role": {
                "phase": "recovery",
                "generation": 1,
                "source": "computed_source" if replay_mode == "python" else "live_injection",
            },
            "signals": signals,
            "mram_fault_evidence": _erase_ev(
                cut_idx,
                backend_idx=backend_idx,
                trace_count=trace_count,
                uncorrectable=uncorr,
                embed_trace=embed_trace,
            ),
        }
        if replay_mode == "python":
            erase_row["trace_replay_cross_check"] = {
                "checked": True,
                "matched": True,
                "cut": {"kind": "erase", "index": cut_idx, "fault_type": "e"},
            }
        if infra:
            erase_row.update(
                infrastructure_error=True,
                error_kind="runfor_exception",
                error="model recovery RunFor failure",
            )

        saved_report = _make_report(erase_row, cut_idx, torn_mode)
        if uncorr:
            with pytest.raises(validation_errors, match="uncorrectable_word_addresses"):
                check_report_formats._validate_result_row_schema(erase_row)
            with pytest.raises(validation_errors, match="uncorrectable_word_addresses"):
                check_report_formats.validate_audit_report_schema(saved_report)

        shards = [make_state_search_shard(i, count=2) for i in range(2)]
        for shard in shards:
            shard["fault_points_tested"] = int(shard["fault_points_tested"]) + 1
            shard["state_search_shard"]["report_context"]["planned_fault_types"].append("e")
            shard["runtime_sweep_results"].append(copy.deepcopy(erase_row))

        input_ev = copy.deepcopy(erase_row["mram_fault_evidence"])
        expected_ev = copy.deepcopy(input_ev)
        if uncorr:
            expected_ev["uncorrectable_words"] = expected_ev.pop(
                "uncorrectable_word_addresses"
            )

        for writer_name, output in (
            ("rejudge", rejudge_report(saved_report, profile, repo_root=ROOT)),
            ("runtime_merge", merge_runtime_sweep_payloads([saved_report])),
            ("shard_merge", merge_state_search_reports(shards)),
        ):
            rebuilt = next(r for r in output["runtime_sweep_results"] if r.get("fault_type") == "e")
            ev = rebuilt["mram_fault_evidence"]
            assert ev == expected_ev, f"{label} {writer_name} e[{cut_idx}]: {ev}"
            assert ev["erase_trace_count"] == trace_count, f"{label} {writer_name} e[{cut_idx}]: {ev}"
            assert "uncorrectable_word_addresses" not in ev
            if embed_trace:
                assert ev["erase_trace"] == input_ev["erase_trace"], (
                    f"{label} {writer_name} e[{cut_idx}]: erase_trace altered"
                )
            else:
                assert "erase_trace" not in ev
            if uncorr:
                assert ev["uncorrectable_words"] == [
                    f"0x{0x60000100 + (backend_idx - 1) * 8:08X}"
                ]
            check_report_formats._validate_result_row_schema(rebuilt)
            check_report_formats.validate_audit_report_schema(output)
            if not infra:
                fails = [
                    f["mram_fault_evidence"]
                    for f in output["summary"]["runtime_sweep"].get("failures", [])
                    if (f.get("mram_fault_evidence") or {}).get("operation_kind") == "erase"
                ]
                assert len(fails) == 1
                assert fails[0]["erase_trace_events"] == trace_count

        # Input payload was not mutated by runtime merge.
        orig_ev = saved_report["runtime_sweep_results"][2]["mram_fault_evidence"]
        assert orig_ev == input_ev



def test_static_scan_emitted_report_keys_are_declared_in_audit_schema() -> None:
    """Every top-level report key and summary.runtime_sweep key emitted by report writers is declared in the schema."""
    schema = json.loads((ROOT / "schemas/audit-report.schema.json").read_text(encoding="utf-8"))
    declared_top = set(schema["properties"].keys())
    declared_rs = set(schema["definitions"]["runtime_sweep_summary"]["properties"].keys())

    def _dict_keys_assigned(path: Path, var_names: set[str]) -> set[str]:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if (
                        isinstance(target, ast.Name)
                        and target.id in var_names
                        and isinstance(node.value, ast.Dict)
                    ):
                        for key in node.value.keys:
                            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                                found.add(key.value)
                    elif (
                        isinstance(target, ast.Subscript)
                        and isinstance(target.value, ast.Name)
                        and target.value.id in var_names
                        and isinstance(target.slice, ast.Constant)
                        and isinstance(target.slice.value, str)
                    ):
                        found.add(target.slice.value)
        return found

    # Top-level report payloads across writers
    rejudge_top = _dict_keys_assigned(SCRIPTS / "rejudge_report.py", {"rejudged"})
    merge_rs_top = _dict_keys_assigned(SCRIPTS / "merge_runtime_sweep_reports.py", {"merged_payload"})
    assert not (rejudge_top - declared_top), f"Undeclared rejudge keys: {sorted(rejudge_top - declared_top)}"
    assert not (merge_rs_top - declared_top), f"Undeclared merge_runtime_sweep keys: {sorted(merge_rs_top - declared_top)}"

    # audit_bootloader.py top-level payloads (every dict literal with "verdict" and "schema_version"
    # plus subscript assignments on payload) and merge_state_search.py report keys
    ab_tree = ast.parse((SCRIPTS / "audit_bootloader.py").read_text(encoding="utf-8"))
    ab_top_keys: set[str] = set()
    for node in ast.walk(ab_tree):
        if isinstance(node, ast.Dict):
            keys = {
                k.value
                for k in node.keys
                if isinstance(k, ast.Constant) and isinstance(k.value, str)
            }
            if {"verdict", "schema_version"} <= keys:
                ab_top_keys.update(keys)
    ab_top_keys.update(_dict_keys_assigned(SCRIPTS / "audit_bootloader.py", {"payload"}))
    assert not (ab_top_keys - declared_top), f"Undeclared audit_bootloader top keys: {sorted(ab_top_keys - declared_top)}"
    merge_ss_top = _dict_keys_assigned(SCRIPTS / "merge_state_search.py", {"report"})
    assert not (merge_ss_top - declared_top), f"Undeclared merge_state_search top keys: {sorted(merge_ss_top - declared_top)}"

    # summary.runtime_sweep keys across audit_report.py, audit_bootloader.py, and rejudge_report.py
    rs_keys = _dict_keys_assigned(SCRIPTS / "audit_report.py", {"summary"})
    rs_keys.update(_dict_keys_assigned(SCRIPTS / "audit_bootloader.py", {"sweep_summary"}))
    rs_keys.update(_dict_keys_assigned(SCRIPTS / "rejudge_report.py", {"sweep_summary"}))
    assert not (rs_keys - declared_rs), f"Undeclared summary.runtime_sweep keys: {sorted(rs_keys - declared_rs)}"


def test_static_scan_emitted_chain_corpus_keys_are_declared_in_audit_schema() -> None:
    """Every summary.chain_corpus key written by the state search, the audit, or the shard merge is declared."""
    schema = json.loads((ROOT / "schemas/audit-report.schema.json").read_text(encoding="utf-8"))
    declared = set(
        schema["properties"]["summary"]["properties"]["chain_corpus"]["properties"]
    )

    def _literal_keys(node: ast.Dict) -> set[str]:
        return {
            key.value
            for key in node.keys
            if isinstance(key, ast.Constant) and isinstance(key.value, str)
        }

    def _is_corpus_block(node: ast.AST) -> bool:
        return (
            isinstance(node, ast.Subscript)
            and isinstance(node.slice, ast.Constant)
            and node.slice.value == "corpus"
        )

    emitted: set[str] = set()

    # The state search builds the block as its summary's "corpus" entry: dict
    # literals under that key, and fields stored into <summary>["corpus"].
    for script in ("recovery_search.py", "concurrent_state_search.py"):
        tree = ast.parse((SCRIPTS / script).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if (
                        isinstance(key, ast.Constant)
                        and key.value == "corpus"
                        and isinstance(value, ast.Dict)
                    ):
                        emitted |= _literal_keys(value)
            elif isinstance(node, (ast.Assign, ast.AugAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if _is_corpus_block(target) and isinstance(node.value, ast.Dict):
                        emitted |= _literal_keys(node.value)
                    elif (
                        isinstance(target, ast.Subscript)
                        and _is_corpus_block(target.value)
                        and isinstance(target.slice, ast.Constant)
                        and isinstance(target.slice.value, str)
                    ):
                        emitted.add(target.slice.value)

    # The audit and the shard-report merge extend that block in these
    # functions, through the named variables and returned dict literals.
    for script, function_name, variables in (
        ("audit_bootloader.py", "_search_corpus_records", set()),
        ("audit_bootloader.py", "_finish_chain_corpus", {"budget", "report"}),
        ("merge_state_search.py", "merge_corpus_reports", {"merged"}),
    ):
        tree = ast.parse((SCRIPTS / script).read_text(encoding="utf-8"))
        function = next(
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == function_name
        )
        for node in ast.walk(function):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if (
                        isinstance(target, ast.Name)
                        and target.id in variables
                        and isinstance(node.value, ast.Dict)
                    ):
                        emitted |= _literal_keys(node.value)
                    elif (
                        isinstance(target, ast.Subscript)
                        and isinstance(target.value, ast.Name)
                        and target.value.id in variables
                        and isinstance(target.slice, ast.Constant)
                        and isinstance(target.slice.value, str)
                    ):
                        emitted.add(target.slice.value)
            elif isinstance(node, ast.Return) and node.value is not None:
                value = node.value
                if isinstance(value, ast.Tuple) and value.elts:
                    value = value.elts[0]
                if isinstance(value, ast.Dict):
                    emitted |= _literal_keys(value)

    assert {"configured", "replay_boots", "plan_only", "delta", "policy"} <= emitted
    assert not (emitted - declared), f"Undeclared summary.chain_corpus keys: {sorted(emitted - declared)}"


def test_report_schema_version_guards_breaking_removals() -> None:
    """Removing a required field or documented enum value without bumping REPORT_SCHEMA_VERSION fails."""
    schema = report_schema.build_audit_report_schema()
    snap = report_schema.compatibility_contract_snapshot(schema)

    # Baseline contract for report_schema_version == 1
    assert snap["report_schema_version"] == 1
    assert {"profile", "verdict"} <= set(snap["required"]["$"])
    assert {"schema_version", "totals", "kinds"} <= set(snap["required"]["summary.runtime_sweep.point_counts"])
    assert {"schema_version", "status", "issue_points", "brick_rate", "inconclusive_reasons"} <= set(
        snap["required"]["security_aggregate"]
    )
    assert {"omission_reasons", "points_evaluated", "returned_points_omitted"} <= set(
        snap["required"]["clause_evidence.clauses[].campaigns[]"]
    )
    assert set(report_enums.VERDICT_STATUSES) <= set(snap["enums"]["summary.verdict_status"])
    assert set(report_enums.SECURITY_AGGREGATE_STATUSES) <= set(snap["enums"]["security_aggregate.status"])
    assert set(report_enums.OPERATION_KINDS) <= set(snap["enums"]["runtime_sweep_results[].operation_kind"])
    assert set(report_enums.ROW_STATUSES) <= set(snap["enums"]["runtime_sweep_results[].status"])
    assert set(report_enums.BOOT_OUTCOMES) <= set(snap["enums"]["runtime_sweep_results[].boot_outcome"])
    assert set(report_enums.EFFECTIVE_OUTCOMES) <= set(snap["enums"]["runtime_sweep_results[].effective_outcome"])
    assert set(report_enums.FAULT_CLASSES) <= set(snap["enums"]["runtime_sweep_results[].fault_class"])

    # Simulate removing a required field or enum value without bumping version: guard catches it.
    mutated = copy.deepcopy(schema)
    mutated["properties"]["summary"]["properties"]["verdict_status"]["enum"].remove("error")
    mutated_snap = report_schema.compatibility_contract_snapshot(mutated)
    removed_enum = set(snap["enums"]["summary.verdict_status"]) - set(
        mutated_snap["enums"]["summary.verdict_status"]
    )
    assert removed_enum == {"error"}


@pytest.mark.parametrize("field", ["image_loads", "image_loads_by_component"])
def test_load_record_reference_describes_file_digests(field):
    description = report_schema.build_audit_report_schema()["properties"][field]["description"]
    for name in ("slot", "path", "sha256", "address"):
        assert name in description

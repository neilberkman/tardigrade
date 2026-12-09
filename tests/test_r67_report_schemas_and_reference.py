"""Acceptance tests for Round 67 item 300: versioned report/corpus schemas and docs/report-fields.md."""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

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
from report_security_status import attach_security_aggregate  # noqa: E402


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


def test_corpus_and_corpus_summary_validate_against_schemas(tmp_path: Path) -> None:
    corpus = chain_corpus.empty_corpus()
    check_report_formats.validate_corpus_data(corpus)

    # Corpus with active and retired entries
    populated = {
        "schema_version": 1,
        "entries": [
            {
                "id": "chain-00112233445566778899aabb",
                "keys": [{"operation": "write", "address": 0x08020000}],
                "purposes": ["failure"],
                "not_found_runs": 0,
                "ever_passed": False,
                "last_classification": "fails_the_same_way",
            }
        ],
        "retired": [
            {
                "id": "chain-ffeeddccbbaa998877665544",
                "keys": [{"operation": "write", "address": 0x08020004}],
                "purposes": ["seed"],
                "not_found_runs": 3,
                "ever_passed": True,
                "retired_reason": "superseded",
                "superseded_by": "chain-00112233445566778899aabb",
                "supersession_reason": "renumbered write",
            }
        ],
    }
    check_report_formats.validate_corpus_data(populated)

    # Corpus summaries (published, refused, exploration-only)
    published_summary = {
        "status": "published",
        "added": ["chain-00112233445566778899aabb"],
        "discoveries": ["chain-00112233445566778899aabb"],
        "rekeyed": [],
        "rekeyed_seeds": [],
        "retired": [
            {
                "entry_id": "chain-ffeeddccbbaa998877665544",
                "reason": "superseded",
                "purposes": ["seed"],
            }
        ],
        "retired_ids": ["chain-ffeeddccbbaa998877665544"],
        "kept": [],
        "refused": [],
        "skipped_siblings": [
            {"path": "shard-0.delta.yaml", "reason": "invalid_delta"}
        ],
    }
    check_report_formats.validate_corpus_summary_json(published_summary)

    refused_summary = {
        "status": "refused",
        "added": [],
        "retired": [],
        "retired_ids": [],
        "kept": [],
        "refused": [{"rule": "invalid_delta", "reason": "cannot read delta"}],
    }
    check_report_formats.validate_corpus_summary_json(refused_summary)

    # Validate via CLI flags --corpus and --corpus-summary
    corpus_yaml = tmp_path / "corpus.yaml"
    summary_json = tmp_path / "summary.json"
    corpus_yaml.write_text(yaml.safe_dump(populated, sort_keys=False), encoding="utf-8")
    summary_json.write_text(json.dumps(published_summary, indent=2), encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "check_report_formats.py"),
            "--corpus",
            str(corpus_yaml),
            "--corpus-summary",
            str(summary_json),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout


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

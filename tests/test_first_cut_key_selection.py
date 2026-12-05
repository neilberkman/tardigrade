#!/usr/bin/env python3
"""Exact first-cut key selection and call-context cache regressions."""

from __future__ import annotations

import ast
import base64
import inspect
import json
import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RUNTIME = SCRIPTS / "run_runtime_fault_sweep.py"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from profile_loader import ProfileError, load_profile  # noqa: E402
from profile_loader import _parse_known_findings  # noqa: E402
from audit_report import summarize_known_findings  # noqa: E402
from recovery_search import (  # noqa: E402
    RecoverySearchError,
    select_first_cut_operations,
)


def _key(*, call_chain=None, target=None, index_hint=99):
    return {
        "kind": "write",
        "function": "persist_record",
        "call_chain": list(call_chain or ["commit_record", "main"]),
        "target": dict(target or {"range": "exec", "offset": 0x10}),
        "occurrence": 1,
        "index_hint": index_hint,
    }


def _captured_key(*, index_hint):
    return dict(
        _key(index_hint=index_hint),
        group_size_hint=1,
        call_chain_occurrence_hint=1,
    )


def _enrich_without_corpus(
    operations, state_search=None, flash_base=0x1000, *,
    symbol_start=None, corpus=None,
):
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    node = next(
        item
        for item in tree.body
        if isinstance(item, ast.FunctionDef)
        and item.name == "_chain_corpus_enrich_operations"
    )

    class Input:
        def WriteLine(self, _value):
            pass

        def Flush(self):
            pass

    class Output:
        def ReadLine(self):
            return json.dumps({"frames": [["persist_record", "commit_record", "main"]]})

    class Process:
        StandardInput = Input()
        StandardOutput = Output()

    namespace = {
        "chain_corpus": corpus,
        "phase2_state_search": state_search or {
            "first_cuts": {"mode": "keys"},
            "chain_key_ranges": [
                {"name": "exec", "start": 0x1000, "end": 0x1100}
            ],
        },
        "_chain_corpus_start_symbols": symbol_start or (lambda: Process()),
        "json": json,
    }
    exec(
        compile(ast.Module(body=[node], type_ignores=[]), str(RUNTIME), "exec"),
        namespace,
        namespace,
    )
    return namespace["_chain_corpus_enrich_operations"](operations, flash_base)


def test_no_corpus_enrichment_resolves_exact_key_after_ordinal_shift() -> None:
    operations = [{
        "kind": "write",
        "operation_index": 7,
        "offset": 0x10,
        "pc": "0x08000100",
        "call_context": "0x08000200@stack",
    }]
    enriched = _enrich_without_corpus(operations)

    assert enriched[0]["corpus_key"] == _captured_key(index_hint=7)
    selected, excluded = select_first_cut_operations(
        enriched,
        {
            "mode": "keys",
            "keys": [_key(index_hint=99)],
            "fault_types": ["power_loss"],
        },
    )

    assert selected == (("write", 7),)
    assert excluded == {"write": 0, "erase": 0}


@pytest.mark.parametrize(
    ("requested", "status"),
    [
        (_key(call_chain=["different_caller"]), "approximate"),
        (_key(target={"address": 0xDEADBEEF}), "not_found"),
    ],
)
def test_key_selection_fails_closed_without_exact_resolution(requested, status) -> None:
    enriched = _enrich_without_corpus([{
        "kind": "write",
        "operation_index": 7,
        "offset": 0x10,
        "pc": "0x08000100",
        "call_context": "0x08000200@stack",
    }])

    with pytest.raises(RecoverySearchError, match=status):
        select_first_cut_operations(
            enriched,
            {
                "mode": "keys",
                "keys": [requested],
                "fault_types": ["power_loss"],
            },
        )


def test_profile_provisions_key_resolution_without_a_corpus(tmp_path: Path) -> None:
    raw = yaml.safe_load(
        (ROOT / "tests/fixtures/chain_corpus/profile.yaml").read_text(
            encoding="utf-8"
        )
    )
    search = raw["fault_sweep"]["phase2_fault"]["state_search"]
    search.pop("corpus", None)
    search["first_cuts"] = {"mode": "keys", "keys": [_key()]}
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

    profile = load_profile(path)
    assert profile.fault_sweep.phase2_fault.state_search.corpus.enabled is False
    encoded = next(
        item.split(":", 1)[1]
        for item in profile.robot_vars(ROOT)
        if item.startswith("PHASE2_STATE_SEARCH_B64:")
    )
    runtime = json.loads(base64.b64decode(encoded))

    assert runtime["first_cuts"]["mode"] == "keys"
    assert runtime["first_cuts"]["keys"] == [_key()]
    assert Path(runtime["chain_key_symbol_command"][1]).name == "chain_corpus_symbols.py"
    assert {item["name"] for item in runtime["chain_key_ranges"]} >= {
        "exec", "staging"
    }
    enriched = _enrich_without_corpus(
        [{
            "kind": "write",
            "operation_index": 7,
            "offset": 0x10,
            "pc": "0x08000100",
            "call_context": "0x08000200@stack",
        }],
        state_search=runtime,
        flash_base=0x10100000,
    )
    assert enriched[0]["corpus_key"] == _captured_key(index_hint=7)


def _known_site_class(function="persist_record"):
    return {
        "known_site": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {
                "positions": {
                    0: {
                        "operation_kind": "program",
                        "ranges": [7],
                        "function": function,
                        "call_chain_contains": ["commit_record"],
                    }
                }
            },
        }
    }


@pytest.mark.parametrize("function,expected", [
    ("persist_record", 1),
    ("different_function", 0),
])
def test_known_write_site_positions_enrich_without_corpus_and_classify(
    function, expected,
) -> None:
    operation = {
        "kind": "write",
        "operation_index": 7,
        "offset": 0x10,
        "pc": "0x08000100",
        "call_context": "0x08000200@stack",
    }
    state_search = {
        "first_cuts": {"mode": "all"},
        "known_finding_key_classes": ["known_site"],
        "chain_key_ranges": [
            {"name": "exec", "start": 0x1000, "end": 0x1100}
        ],
    }
    enriched = _enrich_without_corpus(
        [operation], state_search=state_search
    )
    cut = {
        "operation": "write",
        "operation_index": 7,
        "address": 0x1010,
        "corpus_key": enriched[0]["corpus_key"],
    }
    result = {
        "point_id": "w[7]",
        "state_identity": "known-state",
        "finding_codes": ["RECORD_LOSS"],
        "recovery_state_search": {
            "state_identity": "known-state",
            "chain": {"cuts": [cut]},
        },
    }

    summary = summarize_known_findings(
        [result],
        [{"point_id": "w[7]", "state_identity": "known-state"}],
        _parse_known_findings(_known_site_class(function)),
        named_ranges={"exec": 0x1000},
    )

    assert summary["counts"] == {"known_site": expected}
    assert summary["unclassified"] == 1 - expected


def test_ordinal_only_known_positions_do_not_start_symbol_resolver() -> None:
    operations = [{
        "kind": "write", "operation_index": 7, "offset": 0x10,
        "pc": "0x08000100", "call_context": "0x08000200@stack",
    }]

    returned = _enrich_without_corpus(
        operations,
        state_search={"first_cuts": {"mode": "all"}},
        symbol_start=lambda: pytest.fail("symbol resolver started"),
    )

    assert returned == operations
    assert "corpus_key" not in returned[0]


def test_profile_provisions_symbols_for_known_write_site_class(tmp_path: Path) -> None:
    raw = yaml.safe_load(
        (ROOT / "tests/fixtures/chain_corpus/profile.yaml").read_text(
            encoding="utf-8"
        )
    )
    search = raw["fault_sweep"]["phase2_fault"]["state_search"]
    search.pop("corpus", None)
    search["first_cuts"] = {"mode": "all"}
    raw["known_findings"] = _known_site_class()
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

    profile = load_profile(path)
    encoded = next(
        item.split(":", 1)[1]
        for item in profile.robot_vars(ROOT)
        if item.startswith("PHASE2_STATE_SEARCH_B64:")
    )
    runtime = json.loads(base64.b64decode(encoded))

    assert runtime["first_cuts"]["mode"] == "all"
    assert runtime["known_finding_key_classes"] == ["known_site"]
    assert Path(runtime["chain_key_symbol_command"][1]).name == (
        "chain_corpus_symbols.py"
    )


def test_ordinal_only_known_class_provisions_no_symbol_command(tmp_path: Path) -> None:
    raw = yaml.safe_load(
        (ROOT / "tests/fixtures/chain_corpus/profile.yaml").read_text(
            encoding="utf-8"
        )
    )
    search = raw["fault_sweep"]["phase2_fault"]["state_search"]
    search.pop("corpus", None)
    search["first_cuts"] = {"mode": "all"}
    raw["known_findings"] = {
        "ordinal_only": {
            "finding_codes": ["RECORD_LOSS"],
            "cut_chain": {"positions": {
                0: {"operation_kind": "program", "ranges": [7]},
            }},
        }
    }
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

    profile = load_profile(path)
    encoded = next(
        item.split(":", 1)[1]
        for item in profile.robot_vars(ROOT)
        if item.startswith("PHASE2_STATE_SEARCH_B64:")
    )
    runtime = json.loads(base64.b64decode(encoded))

    assert "known_finding_key_classes" not in runtime
    assert "chain_key_symbol_command" not in runtime


def test_known_write_site_class_without_symbol_source_names_class(tmp_path: Path) -> None:
    raw = yaml.safe_load(
        (ROOT / "tests/fixtures/chain_corpus/profile.yaml").read_text(
            encoding="utf-8"
        )
    )
    raw["bootloader"].pop("elf")
    search = raw["fault_sweep"]["phase2_fault"]["state_search"]
    search.pop("corpus", None)
    search["first_cuts"] = {"mode": "all"}
    raw["known_findings"] = _known_site_class()
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

    with pytest.raises(
        ProfileError,
        match=r"known_findings class\(es\) 'known_site'.+bootloader\.elf",
    ):
        load_profile(path)


@pytest.mark.parametrize("trigger", ["corpus", "keys", "call_context"])
def test_existing_chain_key_triggers_still_enrich_operations(trigger) -> None:
    state_search = {
        "first_cuts": {"mode": "keys" if trigger == "keys" else "all"},
        "chain_key_ranges": [
            {"name": "exec", "start": 0x1000, "end": 0x1100}
        ],
    }
    if trigger == "call_context":
        state_search["shard_partition"] = "call_context"

    enriched = _enrich_without_corpus(
        [{
            "kind": "write", "operation_index": 7, "offset": 0x10,
            "pc": "0x08000100", "call_context": "0x08000200@stack",
        }],
        state_search=state_search,
        corpus={} if trigger == "corpus" else None,
    )

    assert enriched[0]["corpus_key"] == _captured_key(index_hint=7)


def test_profile_rejects_keys_outside_key_mode() -> None:
    with pytest.raises(ProfileError, match="only valid when mode is keys"):
        from profile_loader import RecoveryStateSearchConfig

        RecoveryStateSearchConfig(first_cut_mode="all", first_cut_keys=[_key()])

    with pytest.raises(ProfileError, match="at least one key"):
        RecoveryStateSearchConfig(first_cut_mode="keys")


def test_profile_accepts_corpus_stability_hints_in_first_cut_keys() -> None:
    from profile_loader import RecoveryStateSearchConfig

    key = _captured_key(index_hint=7)
    config = RecoveryStateSearchConfig(
        first_cut_mode="keys", first_cut_keys=[key]
    )

    assert config.first_cut_keys == [key]


def test_runtime_enriches_before_selection_and_selects_before_explorer() -> None:
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    function = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "run_recovery_state_search"
    )

    def call_line(name):
        return min(
            node.lineno
            for node in ast.walk(function)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == name
        )

    assert call_line("_corpus_enrich") < call_line("select_first_cut_operations")
    assert call_line("select_first_cut_operations") < call_line("explorer_class")


def test_chain_key_host_command_is_excluded_from_path_local_hashing() -> None:
    from audit_bootloader import _cache_robot_var_material, _state_search_checkpoint_vars

    def material(command_root):
        payload = {
            "enabled": True,
            "first_cuts": {"mode": "keys", "keys": [_key()]},
            "chain_key_symbol_command": [
                str(command_root / "python"),
                str(command_root / "chain_corpus_symbols.py"),
                str(command_root / "firmware.elf"),
            ],
            "chain_key_ranges": [{"name": "exec", "start": 0x1000, "end": 0x2000}],
        }
        encoded = base64.b64encode(json.dumps(payload).encode()).decode()
        return _cache_robot_var_material(
            ["PHASE2_STATE_SEARCH_B64:" + encoded], checkout_root=ROOT
        )

    assert material(Path("/checkout-a")) == material(Path("/checkout-b"))
    assert "chain_key_symbol_command" in inspect.getsource(
        _state_search_checkpoint_vars
    )

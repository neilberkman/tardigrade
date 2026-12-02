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


def _enrich_without_corpus(operations, state_search=None, flash_base=0x1000):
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
        "chain_corpus": None,
        "phase2_state_search": state_search or {
            "first_cuts": {"mode": "keys"},
            "chain_key_ranges": [
                {"name": "exec", "start": 0x1000, "end": 0x1100}
            ],
        },
        "_chain_corpus_start_symbols": lambda: Process(),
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

    assert enriched[0]["corpus_key"] == _key(index_hint=7)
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
    assert enriched[0]["corpus_key"] == _key(index_hint=7)


def test_profile_rejects_keys_outside_key_mode() -> None:
    with pytest.raises(ProfileError, match="only valid when mode is keys"):
        from profile_loader import RecoveryStateSearchConfig

        RecoveryStateSearchConfig(first_cut_mode="all", first_cut_keys=[_key()])

    with pytest.raises(ProfileError, match="at least one key"):
        RecoveryStateSearchConfig(first_cut_mode="keys")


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

#!/usr/bin/env python3
"""Delayed decay of completed marginal NVM operations."""

from __future__ import annotations

import ast
import base64
import json
import sys
import textwrap
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from marginal_operations import decay_bytes, parse_decay_trigger  # noqa: E402
from profile_loader import ProfileError, load_profile  # noqa: E402
from audit_report import summarize_runtime_sweep  # noqa: E402


def _runtime_functions(*names: str, namespace=None):
    path = SCRIPTS / "run_runtime_fault_sweep.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    wanted = set(names)
    nodes = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in nodes} == wanted
    values = dict(namespace or {})
    exec(
        compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"),
        values,
        values,
    )
    return values


def _profile(tmp_path: Path, fault_sweep: str, peripheral: str = "NRF52NVMC") -> Path:
    (tmp_path / "platform.repl").write_text(
        "faultFlash: Miscellaneous.{} @ sysbus 0x40000000\n".format(peripheral),
        encoding="utf-8",
    )
    (tmp_path / "firmware.elf").write_bytes(b"\x7fELF")
    (tmp_path / "firmware.bin").write_bytes(b"\xff" * 64)
    path = tmp_path / "profile.yaml"
    path.write_text(
        textwrap.dedent(
            """
            schema_version: 1
            name: marginal
            platform: platform.repl
            bootloader: { elf: firmware.elf, entry: 0x10000000 }
            memory:
              sram: { start: 0x20000000, end: 0x20001000 }
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images: { staging: firmware.bin }
            flash_backend: faultFlash
            success_criteria: { vtor_in_slot: exec }
            fault_sweep:
            """
        ).lstrip()
        + fault_sweep,
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize(
    "decay,expected",
    (
        ("next_reset", {"kind": "next_reset"}),
        ({"boots": 3}, {"kind": "boots", "value": 3}),
        ({"retention_us": 1250}, {"kind": "retention_us", "value": 1250}),
    ),
)
def test_profile_wires_each_decay_trigger(tmp_path: Path, decay, expected) -> None:
    decay_yaml = json.dumps(decay)
    profile = load_profile(
        _profile(
            tmp_path,
            "  evaluation_mode: execute\n"
            "  fault_types: [power_loss]\n"
            "  boot_cycles: 3\n"
            "  marginal_operations:\n"
            "    window_us: 75\n"
            "    bit_fraction: 0.25\n"
            "    decay: {}\n"
            "    seed: 49\n".format(decay_yaml),
        ),
        strict=True,
    )
    cfg = profile.fault_sweep.marginal_operations
    assert cfg.enabled is True
    assert cfg.decay.to_dict() == expected
    encoded = next(
        item.split(":", 1)[1]
        for item in profile.robot_vars(ROOT)
        if item.startswith("MARGINAL_OPERATIONS_B64:")
    )
    assert json.loads(base64.b64decode(encoded)) == {
        "window_us": 75.0,
        "bit_fraction": 0.25,
        "decay": expected,
        "seed": 49,
        "direction": "auto",
    }
    values = dict(item.split(":", 1) for item in profile.robot_vars(ROOT))
    assert values["CALIBRATION_TRACE_REQUIRED"] == "true"


def test_omitted_model_is_off_and_adds_no_runtime_variable(tmp_path: Path) -> None:
    profile = load_profile(
        _profile(tmp_path, "  evaluation_mode: execute\n"), strict=True
    )
    assert profile.fault_sweep.marginal_operations.enabled is False
    assert not any(
        item.startswith("MARGINAL_OPERATIONS_B64:")
        for item in profile.robot_vars(ROOT)
    )


def test_program_decay_moves_only_toward_erased_state_and_is_seeded() -> None:
    args = dict(
        previous=bytes.fromhex("ffffffffffffffff"),
        completed=bytes.fromhex("0000000000000000"),
        operation_kind="program",
        erase_fill=0xFF,
        bit_fraction=0.125,
        seed=0x1234,
        operation_index=17,
        address=0x08001230,
    )
    first, evidence = decay_bytes(**args)
    second, second_evidence = decay_bytes(**args)
    assert first == second
    assert evidence == second_evidence
    assert evidence["decayed_bits"] == 8
    assert all((before | after) == after for before, after in zip(args["completed"], first))
    assert first != args["completed"]
    assert first != args["previous"]


def test_runtime_evidence_names_operation_places_cut_and_captures_ecc_status() -> None:
    text = (SCRIPTS / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    assert "'operation_selector': '{}[{}]'.format(" in text
    assert "'completed_before_cut_us': float(cfg['window_us']) / 2.0" in text
    assert "'inside_marginal_window': True" in text
    assert "signals['ecc_status']" in text
    assert "_attach_uncorrectable_read_signals(" in text


def test_erase_decay_restores_only_pre_erase_programmed_bits() -> None:
    previous = bytes.fromhex("0011223344556677")
    completed = b"\xff" * len(previous)
    decayed, evidence = decay_bytes(
        previous=previous,
        completed=completed,
        operation_kind="erase",
        erase_fill=0xFF,
        bit_fraction=0.2,
        seed=8,
        operation_index=2,
        address=0x08002000,
    )
    assert evidence["direction"] == "programmed"
    assert all((after | before) == after for before, after in zip(previous, decayed))
    assert decayed != completed
    assert decayed != previous


def test_ecc_classification_uses_existing_one_and_multi_bit_paths() -> None:
    _, one = decay_bytes(
        previous=b"\xff" * 8,
        completed=b"\xfe" + b"\xff" * 7,
        operation_kind="program",
        erase_fill=0xFF,
        bit_fraction=1.0,
        seed=1,
        operation_index=0,
        address=0x08000000,
    )
    _, two = decay_bytes(
        previous=b"\xff" * 8,
        completed=b"\xfc" + b"\xff" * 7,
        operation_kind="program",
        erase_fill=0xFF,
        bit_fraction=1.0,
        seed=1,
        operation_index=0,
        address=0x08000000,
    )
    assert one["ecc_words"][0]["classification"] == "correctable"
    assert two["ecc_words"][0]["classification"] == "uncorrectable"


def test_followup_boot_restores_only_live_marginal_ecc_marks() -> None:
    class Target:
        def __init__(self):
            self.correctable = set()
            self.uncorrectable = set()

        def ClearCorrectableWords(self):
            self.correctable.clear()

        def ClearUncorrectableWords(self):
            self.correctable.clear()
            self.uncorrectable.clear()

        def ClearUncorrectableReadLog(self):
            pass

        def MarkWordCorrectable(self, offset):
            self.correctable.add(int(offset))

        def MarkWordUncorrectable(self, offset):
            self.uncorrectable.add(int(offset))

        def IsWordCorrectable(self, offset):
            return int(offset) in self.correctable

        def IsWordUncorrectable(self, offset):
            return int(offset) in self.uncorrectable

    target = Target()
    functions = _runtime_functions(
        "_marginal_mark_ecc",
        "_marginal_live_ecc_words",
        namespace={"backend": {"data": target}},
    )
    evidence = {
        "ecc_words": [
            {"offset": 0x10, "classification": "correctable"},
            {"offset": 0x18, "classification": "uncorrectable"},
        ]
    }

    functions["_marginal_mark_ecc"](evidence)
    target.uncorrectable.clear()  # Firmware repaired the second word.
    live = functions["_marginal_live_ecc_words"](evidence)
    functions["_marginal_mark_ecc"](evidence, words=live)

    assert target.correctable == {0x10}
    assert target.uncorrectable == set()


def test_runtime_rejects_overwritten_marginal_operation_before_control_boot() -> None:
    path = SCRIPTS / "run_runtime_fault_sweep.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    function = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "run_marginal_operation"
    )
    comparison_line = next(
        node.lineno for node in ast.walk(function)
        if isinstance(node, ast.Compare)
        and "expected_final" in ast.unparse(node)
        and "completed" in ast.unparse(node)
    )
    control_line = next(
        node.lineno for node in ast.walk(function)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "run_execute_fault"
    )

    assert comparison_line < control_line


def test_decay_trigger_boundaries() -> None:
    assert not parse_decay_trigger("next_reset").due(resets_since_operation=0)
    assert parse_decay_trigger("next_reset").due(resets_since_operation=1)
    assert not parse_decay_trigger({"boots": 3}).due(boots_since_operation=2)
    assert parse_decay_trigger({"boots": 3}).due(boots_since_operation=3)
    retention = parse_decay_trigger({"retention_us": 100.5})
    assert not retention.due(elapsed_us=100.49)
    assert retention.due(elapsed_us=100.5)


def test_runtime_summary_carries_marginal_operation_and_boot_evidence() -> None:
    marginal = {
        "enabled": True,
        "window_us": 10.0,
        "operations": [
            {
                "width": 4,
                "pre_operation_bytes": "ffffffff",
                "decayed_bytes": "00000080",
                "decay_trigger": {"kind": "next_reset"},
                "decayed_at": {"trigger": "next_reset", "boot": 1},
                "ecc_words": [],
            }
        ],
        "boot_observations": [{"cycle": 1, "boot_outcome": "wrong_image"}],
    }
    row = {
        "fault_at": 2,
        "fault_type": "w",
        "fault_injected": True,
        "operation_kind": "program",
        "fault_address": "0x10000008",
        "boot_outcome": "wrong_image",
        "fault_class": "wrong_image",
        "signals": {},
        "marginal_operations": marginal,
    }
    summary = summarize_runtime_sweep([row])
    item = summary["fault_evidence"][0]
    assert item["marginal_operations"] == marginal
    assert item["decayed_at"] == {"trigger": "next_reset", "boot": 1}


@pytest.mark.parametrize(
    "extra,message",
    (
        ("  evaluation_mode: state\n", "requires.*execute"),
        ("  evaluation_mode: execute\n  durability_model: writeback\n", "writeback"),
        ("  evaluation_mode: execute\n  torn_word: partial_bits\n", "cannot be combined"),
        ("  evaluation_mode: execute\n  sweep_strategy: distinct_states\n", "recovery-state search"),
    ),
)
def test_profile_refuses_paths_without_delayed_state_support(
    tmp_path: Path, extra: str, message: str
) -> None:
    body = (
        extra
        + "  fault_types: [power_loss]\n"
        + "  marginal_operations: {window_us: 10, bit_fraction: 0.1, decay: next_reset, seed: 1}\n"
    )
    with pytest.raises(ProfileError, match=message):
        load_profile(_profile(tmp_path, body), strict=True)


@pytest.mark.parametrize(
    "config,message",
    (
        ("{window_us: 0, bit_fraction: 0.1}", "window_us"),
        ("{window_us: 1, bit_fraction: 0}", "bit_fraction"),
        ("{window_us: 1, bit_fraction: 1.1}", "bit_fraction"),
        ("{window_us: 1, bit_fraction: 0.1, decay: {boots: 0}}", "boots"),
        ("{window_us: 1, bit_fraction: 0.1, decay: {retention_us: -1}}", "retention_us"),
        ("{window_us: 1, bit_fraction: 0.1, seed: -1}", "seed"),
    ),
)
def test_profile_rejects_unmodelled_values(
    tmp_path: Path, config: str, message: str
) -> None:
    with pytest.raises(ProfileError, match=message):
        load_profile(
            _profile(
                tmp_path,
                "  evaluation_mode: execute\n"
                "  fault_types: [power_loss]\n"
                "  marginal_operations: {}\n".format(config),
            ),
            strict=True,
        )

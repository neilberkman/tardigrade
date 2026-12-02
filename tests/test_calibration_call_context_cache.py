#!/usr/bin/env python3
"""Calibration-cache coverage for trace call-context companions."""

from __future__ import annotations

import ast
import base64
import json
import os
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RUNTIME = SCRIPTS / "run_runtime_fault_sweep.py"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from calibration_cache import load_calibration, save_calibration  # noqa: E402
from renode_runner import CalibrationResult  # noqa: E402


def _companion(path: Path) -> Path:
    text = str(path)
    return Path(text[:-4] + "_call_context.txt")


def _calibration(tmp_path: Path, context: bytes = b"1:ctx-one\n2:ctx-two\n"):
    write = tmp_path / "write.csv"
    erase = tmp_path / "erase.csv"
    program = tmp_path / "program.csv"
    write.write_bytes(
        b"write_index,flash_offset,value,width,pc\n"
        b"1,4096,0x44332211,4,0x10000100\n"
        b"2,4100,0x88776655,4,0x10000104\n"
    )
    erase.write_bytes(
        b"erase_index,flash_offset,writes_at_this_point,erase_size,pc\n"
        b"1,8192,2,4096,0x10000200\n"
    )
    program.write_bytes(
        b"write_index,program_address,offset,width,intended_hex,"
        b"pre_program_hex,post_program_hex,faulted,pc\n"
        b"1,0x10001000,4096,4,11223344,ffffffff,11223344,false,0x10000100\n"
        b"2,0x10001004,4100,4,55667788,ffffffff,55667788,false,0x10000104\n"
    )
    _companion(write).write_bytes(context)
    _companion(erase).write_bytes(b"1:erase-context\n")
    _companion(program).write_bytes(context)
    return CalibrationResult(
        total_writes=2,
        total_erases=1,
        trace_file=str(write),
        erase_trace_file=str(erase),
        trace_file_bin=None,
        erase_trace_file_bin=None,
        program_trace_file=str(program),
    )


def _load_context_map(path: str):
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name in {"_iter_call_context_records", "load_trace_call_context_map"}
    ]
    namespace = {"os": os}
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"),
        namespace,
        namespace,
    )
    return namespace["load_trace_call_context_map"](path)


def test_all_call_context_companions_round_trip_and_are_reusable(tmp_path: Path) -> None:
    cache = tmp_path / "cache.json"
    calibration = _calibration(tmp_path)
    calibration.trace_file = Path(calibration.trace_file)
    calibration.erase_trace_file = Path(calibration.erase_trace_file)
    calibration.program_trace_file = Path(calibration.program_trace_file)
    save_calibration(str(cache), calibration, "contexts")
    loaded = load_calibration(
        str(cache), "contexts", tmp_path / "work", allow_unsigned=True
    )

    assert loaded is not None
    assert _companion(Path(loaded.trace_file)).read_bytes() == b"1:ctx-one\n2:ctx-two\n"
    assert _companion(Path(loaded.erase_trace_file)).read_bytes() == b"1:erase-context\n"
    assert _companion(Path(loaded.program_trace_file)).read_bytes() == b"1:ctx-one\n2:ctx-two\n"
    assert _load_context_map(loaded.trace_file) == {1: "ctx-one", 2: "ctx-two"}
    assert _load_context_map(loaded.program_trace_file) == {
        1: "ctx-one", 2: "ctx-two"
    }


def test_call_context_digest_tampering_is_rejected(tmp_path: Path) -> None:
    cache = tmp_path / "cache.json"
    save_calibration(str(cache), _calibration(tmp_path), "contexts")
    payload = json.loads(cache.read_text(encoding="utf-8"))
    payload["trace_call_context_file_b64"] = base64.b64encode(
        b"1:tampered\n"
    ).decode("ascii")
    cache.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="digest mismatch"):
        load_calibration(str(cache), "contexts", tmp_path / "work", allow_unsigned=True)


def test_orphan_call_context_is_rejected(tmp_path: Path) -> None:
    cache = tmp_path / "cache.json"
    save_calibration(str(cache), _calibration(tmp_path), "contexts")
    payload = json.loads(cache.read_text(encoding="utf-8"))
    payload["trace_file_b64"] = None
    payload["trace_file_sha256"] = None
    cache.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="requires its trace artifact"):
        load_calibration(str(cache), "contexts", tmp_path / "work", allow_unsigned=True)


@pytest.mark.parametrize(
    ("context", "message"),
    [
        (b"not-an-indexed-record\n", "malformed"),
        (b"3:not-in-trace\n", "absent from its trace"),
        (b"1:first\n1:second\n", "duplicate index"),
        (b"\xff\n", "must be UTF-8"),
    ],
)
def test_malformed_call_context_is_rejected_on_save(
    tmp_path: Path, context: bytes, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        save_calibration(
            str(tmp_path / "cache.json"),
            _calibration(tmp_path, context=context),
            "contexts",
        )

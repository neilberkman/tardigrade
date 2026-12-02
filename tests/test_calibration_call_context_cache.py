#!/usr/bin/env python3
"""Calibration-cache coverage for trace call-context companions."""

from __future__ import annotations

import ast
import base64
import json
import os
import struct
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


def _context_export_helpers():
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name in {
            "_filter_calibration_call_context_records",
            "_write_calibration_call_context_file",
        }
    ]
    namespace = {"os": os}
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"),
        namespace,
        namespace,
    )
    return namespace


def _erase_export_helper():
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_write_calibration_erase_trace_artifacts"
    ]
    namespace = {
        "erase_trace_csv_header": lambda has_pc=False: (
            "erase_index,flash_offset,writes_at_this_point,erase_size,pc"
            if has_pc
            else "erase_index,flash_offset,writes_at_this_point,erase_size"
        ),
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "os": os,
        "struct": struct,
    }
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"),
        namespace,
        namespace,
    )
    return namespace["_write_calibration_erase_trace_artifacts"]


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


def test_stop_truncated_context_exports_round_trip_through_cache(
    tmp_path: Path,
) -> None:
    helpers = _context_export_helpers()
    write_context = helpers["_write_calibration_call_context_file"]
    calibration = _calibration(tmp_path)
    write = Path(calibration.trace_file)
    erase = Path(calibration.erase_trace_file)
    program = Path(calibration.program_trace_file)
    write.write_bytes(
        b"write_index,flash_offset,value,width,pc\n"
        b"1,4096,0x44332211,4,0x10000100\n"
    )
    program.write_bytes(
        b"write_index,program_address,offset,width,intended_hex,"
        b"pre_program_hex,post_program_hex,faulted,pc\n"
        b"1,0x10001000,4096,4,11223344,ffffffff,11223344,false,0x10000100\n"
    )

    assert write_context(
        str(_companion(write)), "1:write-kept\n2:write-after-stop", [1], "write"
    ) == 1
    assert write_context(
        str(_companion(erase)), "1:erase-kept\n2:erase-after-stop", [1], "erase"
    ) == 1
    assert write_context(
        str(_companion(program)),
        "1:program-kept\n2:program-after-stop",
        [1],
        "exact program",
    ) == 1

    cache = tmp_path / "truncated-cache.json"
    save_calibration(str(cache), calibration, "truncated-contexts")
    loaded = load_calibration(
        str(cache), "truncated-contexts", tmp_path / "restored", allow_unsigned=True
    )

    assert loaded is not None
    assert _companion(Path(loaded.trace_file)).read_text() == "1:write-kept\n"
    assert _companion(Path(loaded.erase_trace_file)).read_text() == "1:erase-kept\n"
    assert _companion(Path(loaded.program_trace_file)).read_text() == (
        "1:program-kept\n"
    )


@pytest.mark.parametrize(
    ("context", "message"),
    [
        ("missing-separator", "malformed"),
        ("not-an-index:value", "invalid index"),
        ("1:", "malformed"),
        ("1:first\n1:second", "duplicate index"),
    ],
)
def test_context_export_filter_rejects_malformed_nonempty_records(
    context: str, message: str
) -> None:
    filter_records = _context_export_helpers()[
        "_filter_calibration_call_context_records"
    ]

    with pytest.raises(ValueError, match=message):
        filter_records(context, [1], "write")


def test_all_context_export_paths_filter_by_their_kept_trace_indices() -> None:
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "_write_calibration_call_context_file"
    ]
    observed = sorted(
        (ast.literal_eval(call.args[3]), ast.unparse(call.args[2]))
        for call in calls
    )

    assert observed == [
        ("erase", "[item[0] for item in parsed_erases]"),
        ("exact program", "program_trace_indices"),
        ("exact program", "program_trace_indices"),
        ("write", "[item[0] for item in parsed_trace]"),
    ]


def test_native_program_export_removes_a_stale_companion_when_no_records_survive(
    tmp_path: Path,
) -> None:
    companion = tmp_path / "program_trace_call_context.txt"
    companion.write_text("1:stale\n")
    write_context = _context_export_helpers()[
        "_write_calibration_call_context_file"
    ]

    assert write_context(
        str(companion), "1:after-stop", [], "exact program"
    ) == 0
    assert not companion.exists()


def test_calibration_stop_with_no_retained_erases_omits_binary_and_round_trips(
    tmp_path: Path,
) -> None:
    calibration = _calibration(tmp_path)
    erase = Path(calibration.erase_trace_file)
    erase_binary = erase.with_suffix(".bin")
    erase_binary.write_bytes(b"stale")

    binary_path, retained = _erase_export_helper()(str(erase), [], False)
    write_context = _context_export_helpers()[
        "_write_calibration_call_context_file"
    ]
    assert write_context(
        str(_companion(erase)), "1:after-stop", [], "erase"
    ) == 0

    assert retained == 0
    assert binary_path is None
    assert not erase_binary.exists()
    assert erase.read_text() == (
        "erase_index,flash_offset,writes_at_this_point,erase_size\n"
    )
    assert not _companion(erase).exists()

    calibration.erase_trace_file_bin = binary_path
    cache = tmp_path / "zero-erase-cache.json"
    save_calibration(str(cache), calibration, "zero-retained-erases")
    payload = json.loads(cache.read_text(encoding="utf-8"))
    assert payload["erase_trace_file_bin_b64"] is None

    loaded = load_calibration(
        str(cache),
        "zero-retained-erases",
        tmp_path / "restored-zero-erases",
        allow_unsigned=True,
    )
    assert loaded is not None
    assert loaded.erase_trace_file_bin is None
    assert Path(loaded.erase_trace_file).read_bytes() == erase.read_bytes()


def test_erase_export_preserves_retained_rows_and_binary_companion(
    tmp_path: Path,
) -> None:
    erase = tmp_path / "erase.csv"
    parsed = [
        (1, 0x1000, 3, 4096, 0x10000100),
        (2, 0x2000, 7, 8192, 0),
    ]

    binary_path, retained = _erase_export_helper()(str(erase), parsed, True)

    assert retained == 2
    assert binary_path == str(erase.with_suffix(".bin"))
    assert erase.read_text() == (
        "erase_index,flash_offset,writes_at_this_point,erase_size,pc\n"
        "1,4096,3,4096,0x10000100\n"
        "2,8192,7,8192,\n"
    )
    assert Path(binary_path).read_bytes() == struct.pack(
        "<IIIIII", 3, 0x1000, 4096, 7, 0x2000, 8192
    )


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

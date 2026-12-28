"""Large Robot payloads use verified files instead of oversized argv entries."""

import ast
import base64
import hashlib
import json
from pathlib import Path
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from renode_runner import (  # noqa: E402
    LARGE_RUNTIME_PAYLOAD_THRESHOLD,
    externalize_large_runtime_payloads,
)


def _encoded_payload(size: int, *, as_list: bool = False) -> str:
    obj = [{"data": "x" * size}] if as_list else {"data": "x" * size}
    return base64.b64encode(
        json.dumps(obj, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")


@pytest.mark.parametrize(
    ("inline_key", "file_key", "size", "as_list"),
    [
        ("RECOVERY_COVERAGE_B64", "RECOVERY_COVERAGE_FILE", 1024 * 1024, False),
        ("PHASE2_STATE_SEARCH_B64", "PHASE2_STATE_SEARCH_FILE", 256 * 1024, False),
        ("SETUP_ARGS_B64", "SETUP_ARGS_FILE", 256 * 1024, False),
        ("STIMULUS_FRAMES_B64", "STIMULUS_FRAMES_FILE", 256 * 1024, True),
        ("STATE_PROBE_CONFIG_B64", "STATE_PROBE_CONFIG_FILE", 256 * 1024, False),
    ],
)
def test_large_payload_is_externalized_without_changing_bytes(
    tmp_path: Path, inline_key: str, file_key: str, size: int, as_list: bool
) -> None:
    encoded = _encoded_payload(size, as_list=as_list)
    output = externalize_large_runtime_payloads(
        ["{}:{}".format(inline_key, encoded)], tmp_path
    )
    assert len(output) == 1
    assert output[0].startswith(file_key + ":")
    path = Path(output[0].split(":", 1)[1])
    envelope = json.loads(path.read_text(encoding="utf-8"))
    decoded = base64.b64decode(envelope["payload_b64"])
    assert decoded == base64.b64decode(encoded)
    assert envelope["payload_bytes"] == len(decoded)
    assert envelope["sha256"] == hashlib.sha256(decoded).hexdigest()
    assert max(map(len, output)) < LARGE_RUNTIME_PAYLOAD_THRESHOLD


def test_symbol_table_is_written_from_effective_elf_inputs(tmp_path):
    from elf_symbols import read_elf_symbols
    from tests.test_resolve_symbol import _write_minimal_elf32

    elf = _write_minimal_elf32(tmp_path / 'symbols.elf', [('hook', 0x10000101, 0x12)])
    output = externalize_large_runtime_payloads(['BOOTLOADER_ELF:' + str(elf)], tmp_path / 'run')
    variables = dict(entry.split(':', 1) for entry in output)
    assert 'ELF_SYMBOLS_B64' not in variables
    namespace = _runtime_payload_loader()
    namespace['get_optional_var'] = lambda key, default='': variables.get(key.upper(), default)
    assert namespace['_load_runtime_json_payload'](
        'elf_symbols_b64', 'elf_symbols_file', 'ELF symbols') == {'bootloader': read_elf_symbols(elf)}


@pytest.mark.parametrize('overrides', ['case', 'spaces', 'last'])
def test_symbol_table_uses_robot_variable_precedence(tmp_path, overrides):
    from elf_symbols import read_elf_symbols, runtime_symbol_sources
    from tests.test_resolve_symbol import _write_minimal_elf32

    original = _write_minimal_elf32(tmp_path / 'original.elf', [('hook', 0x10000101, 0x12)])
    selected = _write_minimal_elf32(tmp_path / 'selected.elf', [('hook', 0x10000201, 0x12)])
    variables = ['BOOTLOADER_ELF:' + str(original)]
    if overrides == 'case':
        variables.append('Bootloader_Elf:' + str(selected))
    elif overrides == 'spaces':
        variables.append('Boot_loader Elf:' + str(selected))
    else:
        variables.extend(['bootloader_elf:' + str(original), 'Bootloader_Elf:' + str(selected)])
    expected = {'bootloader': read_elf_symbols(selected)}
    assert runtime_symbol_sources(dict(entry.split(':', 1) for entry in variables)) == expected
    output = dict(entry.split(':', 1) for entry in externalize_large_runtime_payloads(variables, tmp_path / 'run'))
    namespace = _runtime_payload_loader()
    namespace['get_optional_var'] = lambda key, default='': output.get(key.upper(), default)
    assert namespace['_load_runtime_json_payload'](
        'elf_symbols_b64', 'elf_symbols_file', 'ELF symbols') == expected


def test_audit_launches_reuse_one_prepared_symbol_file(tmp_path):
    from tests.test_resolve_symbol import _write_minimal_elf32

    elf = _write_minimal_elf32(tmp_path / 'boot.elf', [('hook', 0x10000101, 0x12)])
    prepared = externalize_large_runtime_payloads(['BOOTLOADER_ELF:' + str(elf)], tmp_path / 'inputs')
    expected = dict(raw.split(':', 1) for raw in prepared)['ELF_SYMBOLS_FILE']
    original_bytes = Path(expected).read_bytes()
    elf.write_bytes(b'not the prepared input')
    for launch in range(10):
        actual = externalize_large_runtime_payloads(prepared, tmp_path / 'launches' / str(launch))
        assert dict(raw.split(':', 1) for raw in actual)['ELF_SYMBOLS_FILE'] == expected
    assert list(tmp_path.rglob('elf_symbols_b64.json')) == [Path(expected)]
    assert Path(expected).read_bytes() == original_bytes


def test_small_payload_preserves_legacy_inline_variable(tmp_path: Path) -> None:
    original = "RECOVERY_COVERAGE_B64:{}".format(_encoded_payload(128))
    assert externalize_large_runtime_payloads([original], tmp_path) == [original]
    assert list(tmp_path.iterdir()) == []


def _runtime_payload_loader():
    path = ROOT / "scripts/run_runtime_fault_sweep.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    node = next(
        item
        for item in tree.body
        if isinstance(item, ast.FunctionDef)
        and item.name == "_load_runtime_json_payload"
    )
    namespace = {
        "base64": base64,
        "hashlib": hashlib,
        "json": json,
    }
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), "exec"), namespace)
    return namespace


def test_runtime_payload_file_refuses_missing_and_truncated_files(
    tmp_path: Path,
) -> None:
    namespace = _runtime_payload_loader()
    values = {
        "recovery_coverage_b64": "",
        "recovery_coverage_file": str(tmp_path / "missing.json"),
    }
    namespace["get_optional_var"] = lambda key, default="": values.get(key, default)
    with pytest.raises(RuntimeError, match="recovery_coverage_file.*missing"):
        namespace["_load_runtime_json_payload"](
            "recovery_coverage_b64", "recovery_coverage_file", "recovery coverage"
        )

    encoded = _encoded_payload(LARGE_RUNTIME_PAYLOAD_THRESHOLD)
    entry = externalize_large_runtime_payloads(
        ["RECOVERY_COVERAGE_B64:" + encoded],
        tmp_path,
    )[0]
    payload_path = Path(entry.split(":", 1)[1])
    envelope = json.loads(payload_path.read_text(encoding="utf-8"))
    envelope["payload_b64"] = envelope["payload_b64"][:-4]
    payload_path.write_text(json.dumps(envelope), encoding="utf-8")
    values["recovery_coverage_file"] = str(payload_path)
    with pytest.raises(RuntimeError, match="recovery_coverage_file.*truncated"):
        namespace["_load_runtime_json_payload"](
            "recovery_coverage_b64", "recovery_coverage_file", "recovery coverage"
        )


def test_large_setup_args_and_stimulus_frames_roundtrip_and_type_checks(
    tmp_path: Path,
) -> None:
    namespace = _runtime_payload_loader()
    big_setup_args = {
        "table": {"entry_{:04d}".format(i): "v" * 256 for i in range(1024)},
        "sentinel": "exact-256k-payload",
    }
    raw_setup_bytes = json.dumps(
        big_setup_args, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    assert len(raw_setup_bytes) > 256 * 1024
    encoded_setup = base64.b64encode(raw_setup_bytes).decode("ascii")

    big_frames = [
        {"peripheral": "uart0", "frames": ["aa" * 512]} for _ in range(260)
    ]
    raw_frames_bytes = json.dumps(
        big_frames, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    assert len(raw_frames_bytes) > 256 * 1024
    encoded_frames = base64.b64encode(raw_frames_bytes).decode("ascii")

    externalized = externalize_large_runtime_payloads(
        [
            "SETUP_ARGS_B64:" + encoded_setup,
            "STIMULUS_FRAMES_B64:" + encoded_frames,
        ],
        tmp_path,
    )
    assert max(map(len, externalized)) < LARGE_RUNTIME_PAYLOAD_THRESHOLD
    ext_map = dict(item.split(":", 1) for item in externalized)
    assert "SETUP_ARGS_FILE" in ext_map
    assert "STIMULUS_FRAMES_FILE" in ext_map

    values = {
        "setup_args_b64": "",
        "setup_args_file": ext_map["SETUP_ARGS_FILE"],
        "stimulus_frames_b64": "",
        "stimulus_frames_file": ext_map["STIMULUS_FRAMES_FILE"],
    }
    namespace["get_optional_var"] = lambda key, default="": values.get(key, default)

    loaded_setup = namespace["_load_runtime_json_payload"](
        "setup_args_b64", "setup_args_file", "setup args", expected_type=dict
    )
    assert loaded_setup == big_setup_args

    loaded_frames = namespace["_load_runtime_json_payload"](
        "stimulus_frames_b64",
        "stimulus_frames_file",
        "stimulus frames",
        expected_type=list,
    )
    assert loaded_frames == big_frames

    # Negative check: mismatched expected_type is rejected.
    with pytest.raises(RuntimeError, match="must be a list"):
        namespace["_load_runtime_json_payload"](
            "setup_args_b64", "setup_args_file", "setup args", expected_type=list
        )
    with pytest.raises(RuntimeError, match="must be a mapping"):
        namespace["_load_runtime_json_payload"](
            "stimulus_frames_b64",
            "stimulus_frames_file",
            "stimulus frames",
            expected_type=dict,
        )

    # Negative check: inline and file variables are mutually exclusive.
    values["setup_args_b64"] = encoded_setup
    with pytest.raises(RuntimeError, match="mutually exclusive"):
        namespace["_load_runtime_json_payload"](
            "setup_args_b64", "setup_args_file", "setup args", expected_type=dict
        )


def test_profile_256k_setup_args_and_update_sequence_use_file_transport(
    tmp_path: Path,
) -> None:
    import yaml

    from audit_session import _extract_var_overrides
    from profile_loader import load_profile

    elf_path = tmp_path / "bl.elf"
    elf_path.write_bytes(b"\x7fELF")
    img_path = tmp_path / "app.bin"
    img_path.write_bytes(b"\x11" * 64)
    setup_py = tmp_path / "setup.resc"
    setup_py.write_text("# setup\n", encoding="utf-8")

    top_payload = {"k_{:04d}".format(i): "a" * 256 for i in range(1050)}
    phase_payload = {"p_{:04d}".format(i): "b" * 256 for i in range(1050)}
    assert len(json.dumps(top_payload)) > 256 * 1024
    assert len(json.dumps(phase_payload)) > 256 * 1024

    profile_data = {
        "schema_version": 1,
        "name": "large_setup_args_test",
        "platform": str(ROOT / "platforms/cortex_m0_nvm.repl"),
        "flash_backend": "nvm_ctrl",
        "bootloader": {"elf": str(elf_path), "entry": 0x10000000},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20020000},
            "write_granularity": 4,
            "slots": {
                "exec": {"base": 0x10000000, "size": 0x4000},
                "staging": {"base": 0x10004000, "size": 0x4000},
            },
        },
        "images": {"staging": str(img_path)},
        "setup_args": top_payload,
        "success_criteria": {"vtor_in_slot": "exec"},
        "update_sequence": [
            {
                "name": "seed",
                "setup_script": str(setup_py),
                "setup_args": phase_payload,
                "fault_injection": False,
                "images": {"staging": str(img_path)},
                "success_criteria": {
                    "vtor_in_slot": "exec",
                    "expected_image": "staging",
                },
            },
            {
                "name": "faulted",
                "setup_script": str(setup_py),
                "setup_args": {"phase": "faulted"},
                "fault_injection": True,
                "images": {"staging": str(img_path)},
            },
        ],
    }
    prof_path = tmp_path / "profile.yaml"
    prof_path.write_text(yaml.safe_dump(profile_data), encoding="utf-8")
    prof = load_profile(prof_path)
    raw_vars = prof.robot_vars(ROOT)
    update_seq_var = next(v for v in raw_vars if v.startswith("UPDATE_SEQUENCE_FILE:"))
    update_seq_path = Path(update_seq_var.split(":", 1)[1])
    try:
        externalized = externalize_large_runtime_payloads(raw_vars, tmp_path / "run")
        assert max(len(v) for v in externalized) < LARGE_RUNTIME_PAYLOAD_THRESHOLD
        assert any(v.startswith("SETUP_ARGS_FILE:") for v in externalized)
        assert not any(v.startswith("SETUP_ARGS_B64:") for v in externalized)

        overrides = _extract_var_overrides(externalized)
        assert "setup_args_file" in overrides
        assert Path(overrides["setup_args_file"]).is_file()

        seq_doc = json.loads(update_seq_path.read_text(encoding="utf-8"))
        assert seq_doc["phases"][0]["setup_args"]["k_0000"] == "a" * 256
        assert seq_doc["phases"][0]["setup_args"]["p_0000"] == "b" * 256
    finally:
        if update_seq_path.exists():
            update_seq_path.unlink()


def test_debug_point_and_export_repro_externalize_large_payloads() -> None:
    for rel in ("scripts/debug_point.py", "scripts/export_repro.py"):
        source = (ROOT / rel).read_text(encoding="utf-8")
        assert "externalize_large_runtime_payloads(" in source

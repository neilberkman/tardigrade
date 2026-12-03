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


def _encoded_payload(size: int) -> str:
    return base64.b64encode(
        json.dumps({"data": "x" * size}, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")


@pytest.mark.parametrize(
    ("inline_key", "file_key", "size"),
    [
        ("RECOVERY_COVERAGE_B64", "RECOVERY_COVERAGE_FILE", 1024 * 1024),
        ("PHASE2_STATE_SEARCH_B64", "PHASE2_STATE_SEARCH_FILE", 256 * 1024),
    ],
)
def test_large_payload_is_externalized_without_changing_bytes(
    tmp_path: Path, inline_key: str, file_key: str, size: int
) -> None:
    encoded = _encoded_payload(size)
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

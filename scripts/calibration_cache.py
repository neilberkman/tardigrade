"""Calibration result caching for tardigrade.

Profiles sharing the same bootloader ELF, images, and fault configuration
produce identical calibration results.  This module saves and loads
calibration artifacts (write/erase counts, trace files) so repeated
calibrations can be skipped.
"""

from __future__ import annotations

import base64
import csv
import dataclasses
import enum
import hashlib
import hmac
import io
import json
import math
import os
import re
import secrets
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from renode_runner import CalibrationResult, validate_barrier_audit
from script_notices import merge_notices
from trace_utils import (
    is_supported_write_trace_width,
    parse_exact_program_trace_csv,
)
from writeback_reconstruction import (
    ERASE_TRACE_CSV_HEADERS,
    EXACT_PROGRAM_TRACE_CSV_HEADERS,
    WRITE_TRACE_CSV_HEADERS,
)


CACHE_VERSION = 8
MAX_CACHE_BYTES = 256 * 1024 * 1024
MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
MAX_COUNTER = 100_000_000
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
CACHE_FIELDS = {
    "cache_key",
    "version",
    "total_writes",
    "total_erases",
    "calibration_exec_hash",
    "calibration_matched_image",
    "calibration_boot_outcome",
    "stop_reason",
    "emulated_s",
    "elapsed_s",
    "pc",
    "executed_instructions",
    "wall_time_breakdown",
    "boot_time_breakdown",
    "peak_rss_bytes",
    "has_peak_rss",
    "setup_writes",
    "total_i2c_transactions",
    "total_otp_blows",
    "barrier_audit",
    "notices",
    "trace_file_b64",
    "trace_file_sha256",
    "trace_call_context_file_b64",
    "trace_call_context_file_sha256",
    "erase_trace_file_b64",
    "erase_trace_file_sha256",
    "erase_trace_call_context_file_b64",
    "erase_trace_call_context_file_sha256",
    "trace_file_bin_b64",
    "trace_file_bin_sha256",
    "program_trace_file_b64",
    "program_trace_file_sha256",
    "program_trace_call_context_file_b64",
    "program_trace_call_context_file_sha256",
    "tracking_base_file_b64",
    "tracking_base_file_sha256",
    "erase_trace_file_bin_b64",
    "erase_trace_file_bin_sha256",
}
OPTIONAL_CACHE_FIELDS = {
    "executed_instructions",
    "wall_time_breakdown",
    "boot_time_breakdown",
    "peak_rss_bytes",
    "has_peak_rss",
}


def _file_sha256(path: str) -> str:
    """Return hex SHA-256 digest of a file's contents."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_binary_b64(path: Optional[str]) -> Optional[str]:
    """Read a binary file and return base64-encoded contents, or None."""
    if not path or not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return base64.b64encode(f.read()).decode("ascii")


def _write_binary_b64(b64_data: Optional[str], dest: str) -> Optional[str]:
    """Write base64-decoded data to *dest*, return the path or None."""
    if not b64_data:
        return None
    if not isinstance(b64_data, str):
        raise ValueError("cached artifact must be a base64 string")
    try:
        data = base64.b64decode(b64_data, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("cached artifact is not valid base64") from exc
    if len(data) > MAX_ARTIFACT_BYTES:
        raise ValueError("cached artifact exceeds size limit")
    os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
    with open(dest, "wb") as f:
        f.write(data)
    return dest


def _artifact_payload(path: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    encoded = _read_binary_b64(path)
    if encoded is None:
        return None, None
    data = base64.b64decode(encoded, validate=True)
    return encoded, hashlib.sha256(data).hexdigest()


def _call_context_companion(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    text = str(path)
    return (
        text[:-4] + "_call_context.txt"
        if text.endswith(".csv")
        else text + "_call_context.txt"
    )


def _decode_artifact(payload: Dict[str, Any], field: str) -> Optional[bytes]:
    encoded = payload[field]
    expected_digest = payload[field.replace("_b64", "_sha256")]
    if encoded is None:
        if expected_digest is not None:
            raise ValueError("{} digest exists without artifact".format(field))
        return None
    if not isinstance(encoded, str) or not encoded:
        raise ValueError("{} must be a non-empty base64 string or null".format(field))
    if not isinstance(expected_digest, str) or not SHA256_RE.fullmatch(
        expected_digest
    ):
        raise ValueError("{} digest must be lowercase SHA-256".format(field))
    try:
        data = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("{} is not valid base64".format(field)) from exc
    if len(data) > MAX_ARTIFACT_BYTES:
        raise ValueError("{} exceeds size limit".format(field))
    actual_digest = hashlib.sha256(data).hexdigest()
    if actual_digest != expected_digest:
        raise ValueError("{} digest mismatch".format(field))
    return data


def _counter(payload: Dict[str, Any], name: str) -> int:
    value = payload[name]
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < 0
        or value > MAX_COUNTER
    ):
        raise ValueError("{} must be a bounded non-negative integer".format(name))
    return value


def _validate_runtime_telemetry(value: Any, name: str, depth: int = 0) -> None:
    if depth > 8:
        raise ValueError("{} exceeds nesting limit".format(name))
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        if len(value) > 4096:
            raise ValueError("{} string is too long".format(name))
        return
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("{} must contain finite numbers".format(name))
        if value < 0:
            raise ValueError("{} must contain non-negative numbers".format(name))
        return
    if isinstance(value, dict):
        if len(value) > 256:
            raise ValueError("{} contains too many fields".format(name))
        for key, item in value.items():
            if not isinstance(key, str) or not key or len(key) > 256:
                raise ValueError("{} contains an invalid field name".format(name))
            _validate_runtime_telemetry(item, "{}.{}".format(name, key), depth + 1)
        return
    if isinstance(value, list):
        if len(value) > 256:
            raise ValueError("{} contains too many entries".format(name))
        for index, item in enumerate(value):
            _validate_runtime_telemetry(
                item, "{}[{}]".format(name, index), depth + 1
            )
        return
    raise ValueError("{} contains an unsupported value".format(name))


def _parse_trace_csv(
    data: bytes,
    *,
    name: str,
    header: Optional[list[str]] = None,
) -> list[tuple[Optional[int], ...]]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("{} must be UTF-8 CSV".format(name)) from exc
    reader = csv.reader(io.StringIO(text, newline=""))
    try:
        actual_header = next(reader)
    except StopIteration as exc:
        raise ValueError("{} is empty".format(name)) from exc
    allowed_headers = (
        ERASE_TRACE_CSV_HEADERS
        if name == "erase trace"
        else WRITE_TRACE_CSV_HEADERS
    )
    if (
        (header is not None and actual_header != list(header))
        or tuple(actual_header) not in allowed_headers
    ):
        raise ValueError("{} has an unexpected header".format(name))
    header = actual_header
    has_width = "width" in header
    has_pc = "pc" in header
    width_index = header.index("width") if has_width else None
    pc_index = header.index("pc") if has_pc else None
    rows: list[tuple[Optional[int], ...]] = []
    previous_index = 0
    for line_number, row in enumerate(reader, start=2):
        if len(row) != len(header):
            raise ValueError("{} row {} has wrong column count".format(name, line_number))
        parsed_values: list[Optional[int]] = []
        for col_index, cell in enumerate(row):
            text_cell = cell.strip()
            if col_index == pc_index and not text_cell:
                parsed_values.append(None)
                continue
            try:
                parsed_values.append(int(text_cell, 0))
            except ValueError as exc:
                raise ValueError(
                    "{} row {} is not numeric".format(name, line_number)
                ) from exc
        values = tuple(parsed_values)
        index_value = values[0]
        offset_value = values[1]
        # Trace indices, offsets, and erase metadata are uint32. Write values
        # may be wider when the CSV exporter records a write width explicitly.
        if index_value is None or not (0 <= index_value <= 0xFFFFFFFF):
            raise ValueError("{} row {} exceeds uint32 range".format(name, line_number))
        if offset_value is None or not (0 <= offset_value <= 0xFFFFFFFF):
            raise ValueError("{} row {} exceeds uint32 range".format(name, line_number))
        if has_pc:
            pc_value = values[pc_index]
            if pc_value is not None and not (1 <= pc_value <= 0xFFFFFFFF):
                raise ValueError(
                    "{} row {} pc exceeds uint32 range".format(name, line_number)
                )
        if name == "erase trace":
            if any(
                val is None or val < 0 or val > 0xFFFFFFFF
                for val in values[2:4]
            ):
                raise ValueError(
                    "{} row {} exceeds uint32 range".format(name, line_number)
                )
        elif has_width:
            width = values[width_index]
            if not is_supported_write_trace_width(width):
                raise ValueError(
                    "{} row {} has unsupported write width {}".format(
                        name, line_number, width
                    )
                )
            value = values[2]
            if value is None or value < 0 or value.bit_length() > width * 8:
                raise ValueError(
                    "{} row {} value exceeds width {}".format(
                        name, line_number, width
                    )
                )
        else:
            value = values[2]
            if value is None or value < 0 or value > 0xFFFFFFFF:
                raise ValueError(
                    "{} row {} exceeds uint32 range".format(name, line_number)
                )
        if index_value <= previous_index:
            raise ValueError("{} indices must be positive and increasing".format(name))
        previous_index = index_value
        rows.append(values)
    return rows


def _validate_trace_pair(
    csv_data: Optional[bytes],
    bin_data: Optional[bytes],
    *,
    erase: bool,
) -> int:
    name = "erase trace" if erase else "write trace"
    # CSV is the canonical trace representation and may be present without a
    # binary companion (for example after a backend emits width-bearing CSV
    # only). A binary artifact without its CSV cannot be validated safely.
    if csv_data is None and bin_data is not None:
        raise ValueError("{} binary artifact requires a CSV artifact".format(name))
    if csv_data is None:
        return 0
    allowed_headers = (
        ERASE_TRACE_CSV_HEADERS if erase else WRITE_TRACE_CSV_HEADERS
    )
    try:
        decoded = csv.reader(io.StringIO(csv_data.decode("utf-8"), newline=""))
        actual_header = next(decoded)
    except UnicodeDecodeError as exc:
        raise ValueError("{} must be UTF-8 CSV".format(name)) from exc
    except StopIteration as exc:
        raise ValueError("{} is empty".format(name)) from exc
    if tuple(actual_header) not in allowed_headers:
        raise ValueError("{} has an unexpected header".format(name))
    header = actual_header
    rows = _parse_trace_csv(csv_data, name=name, header=header)
    if bin_data is None:
        return len(rows)
    if not erase and "width" in header:
        width_index = header.index("width")
        if any(row[width_index] != 4 for row in rows):
            raise ValueError(
                "write trace binary companion requires every width to be 4"
            )
    if len(bin_data) != len(rows) * 12:
        raise ValueError("{} binary record count does not match CSV".format(name))
    binary_rows = list(struct.iter_unpack("<III", bin_data))
    expected_rows = (
        [(row[2], row[1], row[3]) for row in rows]
        if erase
        else [(row[0], row[1], row[2]) for row in rows]
    )
    if binary_rows != expected_rows:
        raise ValueError("{} binary records do not match CSV".format(name))
    return len(rows)


def _trace_indices(data: Optional[bytes], *, name: str) -> set[int]:
    if data is None:
        return set()
    decoded = csv.reader(io.StringIO(data.decode("utf-8"), newline=""))
    header = next(decoded)
    return {
        int(row[0])
        for row in _parse_trace_csv(data, name=name, header=header)
    }


def _validate_call_context_artifact(
    data: Optional[bytes], *, name: str, trace_indices: set[int]
) -> None:
    if data is None:
        return
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("{} call-context artifact must be UTF-8".format(name)) from exc
    observed: set[int] = set()
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        index_text, separator, context = line.partition(":")
        if not separator or not context.strip():
            raise ValueError(
                "{} call-context artifact line {} is malformed".format(
                    name, line_number
                )
            )
        try:
            index = int(index_text.strip(), 0)
        except ValueError as exc:
            raise ValueError(
                "{} call-context artifact line {} has an invalid index".format(
                    name, line_number
                )
            ) from exc
        if index in observed:
            raise ValueError(
                "{} call-context artifact has duplicate index {}".format(name, index)
            )
        if index not in trace_indices:
            raise ValueError(
                "{} call-context index {} is absent from its trace".format(name, index)
            )
        observed.add(index)


def _validate_cache_payload(payload: Any) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("calibration cache must contain a JSON object")
    if type(payload.get("version")) is not int or payload.get("version") != CACHE_VERSION:
        raise ValueError(
            "unsupported calibration cache version {}; regenerate the cache".format(
                payload.get("version")
            )
        )
    required_fields = CACHE_FIELDS - OPTIONAL_CACHE_FIELDS
    if not required_fields.issubset(payload) or not set(payload).issubset(
        CACHE_FIELDS
    ):
        missing = sorted(required_fields - set(payload))
        unknown = sorted(set(payload) - CACHE_FIELDS)
        raise ValueError(
            "calibration cache fields are invalid (missing={}, unknown={})".format(
                missing,
                unknown,
            )
        )
    for field in OPTIONAL_CACHE_FIELDS:
        payload.setdefault(field, None)
    if (
        not isinstance(payload["cache_key"], str)
        or not payload["cache_key"]
        or len(payload["cache_key"]) > 256
    ):
        raise ValueError("cache_key must be a short non-empty string")

    total_writes = _counter(payload, "total_writes")
    total_erases = _counter(payload, "total_erases")
    _counter(payload, "setup_writes")
    _counter(payload, "total_i2c_transactions")
    _counter(payload, "total_otp_blows")

    exec_hash = payload["calibration_exec_hash"]
    if exec_hash is not None and (
        not isinstance(exec_hash, str) or not SHA256_RE.fullmatch(exec_hash)
    ):
        raise ValueError("calibration_exec_hash must be lowercase SHA-256 or null")
    for name in (
        "calibration_matched_image",
        "calibration_boot_outcome",
        "stop_reason",
        "pc",
    ):
        value = payload[name]
        if value is not None and (
            not isinstance(value, str) or not value or len(value) > 256
        ):
            raise ValueError("{} must be a short non-empty string or null".format(name))
    for name in ("emulated_s", "elapsed_s"):
        value = payload[name]
        if value is not None and (
            not isinstance(value, (int, float))
            or isinstance(value, bool)
            or not math.isfinite(value)
            or value < 0
        ):
            raise ValueError("{} must be a finite non-negative number or null".format(name))
    executed_instructions = payload["executed_instructions"]
    if executed_instructions is not None and (
        not isinstance(executed_instructions, int)
        or isinstance(executed_instructions, bool)
        or executed_instructions < 0
        or executed_instructions > 1_000_000_000_000_000
    ):
        raise ValueError(
            "executed_instructions must be a bounded non-negative integer or null"
        )
    wall_time_breakdown = payload["wall_time_breakdown"]
    if wall_time_breakdown is not None and not isinstance(
        wall_time_breakdown, dict
    ):
        raise ValueError("wall_time_breakdown must be an object or null")
    _validate_runtime_telemetry(wall_time_breakdown, "wall_time_breakdown")
    boot_time_breakdown = payload.get("boot_time_breakdown")
    if boot_time_breakdown is not None and not isinstance(
        boot_time_breakdown, dict
    ):
        raise ValueError("boot_time_breakdown must be an object or null")
    _validate_runtime_telemetry(boot_time_breakdown, "boot_time_breakdown")
    peak_rss_bytes = payload.get("peak_rss_bytes")
    if peak_rss_bytes is not None and (
        not isinstance(peak_rss_bytes, int)
        or isinstance(peak_rss_bytes, bool)
        or peak_rss_bytes <= 0
        or peak_rss_bytes > 1_000_000_000_000_000
    ):
        raise ValueError(
            "peak_rss_bytes must be a bounded positive integer or null"
        )
    has_peak_rss = payload.get("has_peak_rss")
    if has_peak_rss is not None and not isinstance(has_peak_rss, bool):
        raise ValueError("has_peak_rss must be a boolean or null")
    payload["has_peak_rss"] = peak_rss_bytes is not None
    validate_barrier_audit(payload["barrier_audit"])
    if payload["notices"] is None:
        raise ValueError("calibration cache notices must be a recorded aggregate")
    payload["notices"] = merge_notices(payload["notices"])

    trace_csv = _decode_artifact(payload, "trace_file_b64")
    trace_context = _decode_artifact(payload, "trace_call_context_file_b64")
    erase_csv = _decode_artifact(payload, "erase_trace_file_b64")
    erase_context = _decode_artifact(
        payload, "erase_trace_call_context_file_b64"
    )
    trace_bin = _decode_artifact(payload, "trace_file_bin_b64")
    program_csv = _decode_artifact(payload, "program_trace_file_b64")
    program_context = _decode_artifact(
        payload, "program_trace_call_context_file_b64"
    )
    tracking_base = _decode_artifact(payload, "tracking_base_file_b64")
    erase_bin = _decode_artifact(payload, "erase_trace_file_bin_b64")
    for context_name, context_data, trace_data in (
        ("write", trace_context, trace_csv),
        ("erase", erase_context, erase_csv),
        ("exact program", program_context, program_csv),
    ):
        if context_data is not None and trace_data is None:
            raise ValueError(
                "{} call-context artifact requires its trace artifact".format(
                    context_name
                )
            )
    write_rows = _validate_trace_pair(trace_csv, trace_bin, erase=False)
    erase_rows = _validate_trace_pair(erase_csv, erase_bin, erase=True)
    program_entries: List[Dict[str, Any]] = []
    if program_csv is not None:
        try:
            program_text = program_csv.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("exact MRAM program trace must be UTF-8 CSV") from exc
        program_entries = parse_exact_program_trace_csv(
            program_text, source="cached exact MRAM program trace"
        )
    _validate_call_context_artifact(
        trace_context,
        name="write",
        trace_indices=_trace_indices(trace_csv, name="write trace"),
    )
    _validate_call_context_artifact(
        erase_context,
        name="erase",
        trace_indices=_trace_indices(erase_csv, name="erase trace"),
    )
    _validate_call_context_artifact(
        program_context,
        name="exact program",
        trace_indices={int(entry["write_index"]) for entry in program_entries},
    )
    if tracking_base is not None and program_csv is None:
        raise ValueError(
            "deferred tracking base requires an exact MRAM program trace"
        )
    # The trace records actual flash mutations, while TotalWordWrites also
    # includes counter-only write attempts (for example, programming an
    # already-erased word with 0xFFFFFFFF).  The trace is therefore a subset
    # of the counter, not an exact accounting of it.
    if write_rows > total_writes:
        raise ValueError("write trace record count is inconsistent with total_writes")
    if len(program_entries) > total_writes:
        raise ValueError(
            "exact program trace record count is inconsistent with total_writes"
        )
    if trace_csv is not None and program_csv is not None:
        decoded = csv.reader(io.StringIO(trace_csv.decode("utf-8"), newline=""))
        write_header = next(decoded)
        legacy_rows = _parse_trace_csv(
            trace_csv, name="write trace", header=write_header
        )
        if len(legacy_rows) != len(program_entries):
            raise ValueError(
                "legacy write trace contradicts exact MRAM program trace count"
            )
        width_index = (
            write_header.index("width") if "width" in write_header else None
        )
        pc_index = write_header.index("pc") if "pc" in write_header else None
        program_header = tuple(
            next(
                csv.reader(
                    io.StringIO(program_csv.decode("utf-8"), newline="")
                )
            )
        )
        program_has_pc = "pc" in program_header
        for legacy, exact in zip(legacy_rows, program_entries):
            if legacy[0] != exact["write_index"] or legacy[1] != exact["offset"]:
                raise ValueError(
                    "legacy write trace contradicts exact MRAM program provenance"
                )
            if (
                width_index is not None
                and legacy[width_index] != exact["program_width"]
            ):
                raise ValueError(
                    "legacy write trace contradicts exact MRAM program width"
                )
            if pc_index is not None and program_has_pc:
                legacy_pc = legacy[pc_index]
                exact_pc = (
                    int(str(exact["pc"]), 16) if exact.get("pc") else None
                )
                if legacy_pc != exact_pc:
                    raise ValueError(
                        "legacy write trace contradicts exact MRAM program pc"
                    )
    if erase_rows and erase_rows != total_erases:
        raise ValueError("erase trace record count does not match total_erases")
    return payload


def _restore_artifact(data: Optional[bytes], destination: Path) -> Optional[str]:
    if data is None:
        return None
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    return str(destination)


def _normalize_cache_value(value: Any) -> Any:
    """Convert configuration objects to deterministic JSON-compatible data."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, enum.Enum):
        return _normalize_cache_value(value.value)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _normalize_cache_value(dataclasses.asdict(value))
    if isinstance(value, dict):
        return {
            str(key): _normalize_cache_value(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_normalize_cache_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        normalized = [_normalize_cache_value(item) for item in value]
        return sorted(
            normalized,
            key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":")),
        )
    if hasattr(value, "__dict__"):
        return _normalize_cache_value({
            key: item
            for key, item in vars(value).items()
            if not key.startswith("_") and not callable(item)
        })
    slots = getattr(type(value), "__slots__", ())
    if isinstance(slots, str):
        slots = (slots,)
    if slots:
        return _normalize_cache_value({
            slot: getattr(value, slot)
            for slot in slots
            if not slot.startswith("_") and hasattr(value, slot)
        })
    raise TypeError(
        "unsupported calibration cache value type: {}".format(type(value).__name__)
    )


def _content_digests(files: Optional[Dict[str, str]]) -> Dict[str, str]:
    """Hash named referenced files without coupling the key to checkout paths."""
    return {
        str(name): _file_sha256(path)
        for name, path in sorted((files or {}).items())
    }


def compute_cache_key(
    *,
    bootloader_elf: str,
    images: Dict[str, str],
    fault_types: List[str],
    flash_backend: Optional[str],
    memory_slots: Dict[str, Any],
    pre_boot_state: List[Any],
    hash_bypass_symbols: List[str],
    write_granularity: int,
    platform_files: Optional[Dict[str, str]] = None,
    setup_files: Optional[Dict[str, str]] = None,
    hook_files: Optional[Dict[str, str]] = None,
    entry_point: Optional[int] = None,
    image_load_addresses: Optional[Dict[str, int]] = None,
    tool_versions: Optional[Dict[str, str]] = None,
    runtime_config: Optional[Dict[str, Any]] = None,
) -> str:
    """Compute a deterministic cache key from calibration inputs.

    Returns a hex SHA-256 digest.
    """
    payload = {
        "key_format": 2,
        "bootloader_elf_sha256": _file_sha256(bootloader_elf),
        "image_sha256": _content_digests(images),
        "fault_types": sorted(fault_types),
        "flash_backend": flash_backend,
        "memory_slots": _normalize_cache_value(memory_slots),
        "pre_boot_state": _normalize_cache_value(pre_boot_state),
        "hash_bypass_symbols": sorted(hash_bypass_symbols),
        "write_granularity": write_granularity,
        "platform_file_sha256": _content_digests(platform_files),
        "setup_file_sha256": _content_digests(setup_files),
        "hook_file_sha256": _content_digests(hook_files),
        "entry_point": entry_point,
        "image_load_addresses": _normalize_cache_value(image_load_addresses or {}),
        "tool_versions": _normalize_cache_value(tool_versions or {}),
        "runtime_config": _normalize_cache_value(runtime_config or {}),
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _local_hmac_key_path() -> Optional[Path]:
    env_path = os.environ.get("TARDIGRADE_CALIBRATION_HMAC_KEY_FILE", "").strip()
    if env_path:
        return Path(env_path).expanduser()
    xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
    if xdg_state:
        return Path(xdg_state).expanduser() / "tardigrade" / "calibration_hmac.key"
    try:
        return Path.home() / ".local" / "state" / "tardigrade" / "calibration_hmac.key"
    except RuntimeError:
        return None


def get_local_calibration_hmac_key(*, create: bool = False) -> Optional[bytes]:
    """Return the per-user private HMAC key for authenticating local calibration caches."""
    key_path = _local_hmac_key_path()
    if key_path is None:
        return None
    try:
        if key_path.is_file():
            raw = key_path.read_text(encoding="ascii").strip().lower()
            if SHA256_RE.fullmatch(raw):
                return bytes.fromhex(raw)
            if not create:
                return None
        elif not create:
            return None
        key_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(key_path.parent, 0o700)
        except OSError:
            pass
        key_bytes = secrets.token_bytes(32)
        try:
            fd = os.open(
                str(key_path),
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
            try:
                os.write(fd, (key_bytes.hex() + "\n").encode("ascii"))
                os.fsync(fd)
            finally:
                os.close(fd)
            return key_bytes
        except FileExistsError:
            raw = key_path.read_text(encoding="ascii").strip().lower()
            if SHA256_RE.fullmatch(raw):
                return bytes.fromhex(raw)
            return None
    except OSError:
        return None


def _hmac_companion_path(cache_path: Path) -> Path:
    return Path(str(cache_path) + ".hmac")


def _compute_cache_hmac(raw: bytes, hmac_key: bytes) -> str:
    return hmac.new(hmac_key, raw, hashlib.sha256).hexdigest()


def _write_hmac_companion(cache_path: Path, digest: str) -> None:
    hmac_path = _hmac_companion_path(cache_path)
    temp_name: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="ascii",
            prefix=".{}-".format(hmac_path.name),
            suffix=".tmp",
            dir=str(hmac_path.parent),
            delete=False,
        ) as stream:
            temp_name = stream.name
            stream.write("v1:{}\n".format(digest))
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.chmod(temp_name, 0o600)
        except OSError:
            pass
        os.replace(temp_name, hmac_path)
        temp_name = None
    finally:
        if temp_name:
            try:
                os.unlink(temp_name)
            except FileNotFoundError:
                pass


class CalibrationCacheAuthError(ValueError):
    """Raised when an existing calibration cache fails local HMAC authentication."""


def _read_hmac_companion(cache_path: Path) -> Optional[str]:
    hmac_path = _hmac_companion_path(cache_path)
    if not hmac_path.is_file():
        return None
    try:
        text = hmac_path.read_text(encoding="ascii").strip().lower()
    except (OSError, UnicodeDecodeError) as exc:
        raise CalibrationCacheAuthError(
            "calibration cache HMAC companion is unreadable"
        ) from exc
    if text.startswith("v1:"):
        digest = text[3:].strip()
    else:
        digest = text
    if not SHA256_RE.fullmatch(digest):
        raise CalibrationCacheAuthError(
            "calibration cache HMAC companion is malformed"
        )
    return digest


def _discard_unauthenticated_cache(cache_path: Path) -> None:
    for target in (cache_path, _hmac_companion_path(cache_path)):
        try:
            target.unlink()
        except OSError:
            pass


def save_calibration(
    path: str,
    cal: CalibrationResult,
    cache_key: str,
    *,
    hmac_key: Optional[bytes] = None,
) -> None:
    """Save calibration result and trace files to a JSON cache file."""
    if str(cal.stop_reason or "").startswith("runfor_infrastructure_error"):
        raise ValueError(
            "refusing to save incomplete calibration with RunFor infrastructure error"
        )
    trace_b64, trace_sha256 = _artifact_payload(cal.trace_file)
    trace_context_b64, trace_context_sha256 = _artifact_payload(
        _call_context_companion(cal.trace_file)
    )
    erase_trace_b64, erase_trace_sha256 = _artifact_payload(cal.erase_trace_file)
    erase_context_b64, erase_context_sha256 = _artifact_payload(
        _call_context_companion(cal.erase_trace_file)
    )
    trace_bin_b64, trace_bin_sha256 = _artifact_payload(cal.trace_file_bin)
    program_trace_b64, program_trace_sha256 = _artifact_payload(
        cal.program_trace_file
    )
    program_context_b64, program_context_sha256 = _artifact_payload(
        _call_context_companion(cal.program_trace_file)
    )
    tracking_base_path = (
        str(cal.program_trace_file) + ".tracking_base.bin"
        if cal.program_trace_file
        else None
    )
    tracking_base_b64, tracking_base_sha256 = _artifact_payload(
        tracking_base_path
    )
    erase_trace_bin_b64, erase_trace_bin_sha256 = _artifact_payload(
        cal.erase_trace_file_bin
    )
    payload: Dict[str, Any] = {
        "cache_key": cache_key,
        "version": CACHE_VERSION,
        "total_writes": cal.total_writes,
        "total_erases": cal.total_erases,
        "calibration_exec_hash": cal.calibration_exec_hash,
        "calibration_matched_image": cal.calibration_matched_image,
        "calibration_boot_outcome": cal.calibration_boot_outcome,
        "stop_reason": cal.stop_reason,
        "emulated_s": cal.emulated_s,
        "elapsed_s": cal.elapsed_s,
        "pc": cal.pc,
        "executed_instructions": cal.executed_instructions,
        "wall_time_breakdown": cal.wall_time_breakdown,
        "boot_time_breakdown": cal.boot_time_breakdown,
        "peak_rss_bytes": cal.peak_rss_bytes,
        "has_peak_rss": bool(
            isinstance(cal.peak_rss_bytes, int)
            and not isinstance(cal.peak_rss_bytes, bool)
            and cal.peak_rss_bytes > 0
        ),
        "setup_writes": cal.setup_writes,
        "total_i2c_transactions": cal.total_i2c_transactions,
        "total_otp_blows": cal.total_otp_blows,
        "barrier_audit": validate_barrier_audit(cal.barrier_audit),
        "notices": merge_notices(cal.notices),
        "trace_file_b64": trace_b64,
        "trace_file_sha256": trace_sha256,
        "trace_call_context_file_b64": trace_context_b64,
        "trace_call_context_file_sha256": trace_context_sha256,
        "erase_trace_file_b64": erase_trace_b64,
        "erase_trace_file_sha256": erase_trace_sha256,
        "erase_trace_call_context_file_b64": erase_context_b64,
        "erase_trace_call_context_file_sha256": erase_context_sha256,
        "trace_file_bin_b64": trace_bin_b64,
        "trace_file_bin_sha256": trace_bin_sha256,
        "program_trace_file_b64": program_trace_b64,
        "program_trace_file_sha256": program_trace_sha256,
        "program_trace_call_context_file_b64": program_context_b64,
        "program_trace_call_context_file_sha256": program_context_sha256,
        "tracking_base_file_b64": tracking_base_b64,
        "tracking_base_file_sha256": tracking_base_sha256,
        "erase_trace_file_bin_b64": erase_trace_bin_b64,
        "erase_trace_file_bin_sha256": erase_trace_bin_sha256,
    }
    _validate_cache_payload(payload)
    destination = Path(path).resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp_name: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix=".{}-".format(destination.name),
            suffix=".tmp",
            dir=str(destination.parent),
            delete=False,
        ) as stream:
            temp_name = stream.name
            json.dump(payload, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, destination)
        temp_name = None
    finally:
        if temp_name:
            try:
                os.unlink(temp_name)
            except FileNotFoundError:
                pass
    if hmac_key is not None:
        raw_written = destination.read_bytes()
        _write_hmac_companion(destination, _compute_cache_hmac(raw_written, hmac_key))
    else:
        try:
            _hmac_companion_path(destination).unlink()
        except FileNotFoundError:
            pass


def load_calibration(
    path: str,
    cache_key: str,
    work_dir: Path,
    *,
    expected_sha256: Optional[str] = None,
    allow_unsigned: bool = False,
    legacy_cache_key: Optional[str] = None,
    hmac_key: Optional[bytes] = None,
    recalibrate_on_unauthenticated: bool = False,
    validate_only: bool = False,
) -> Optional[CalibrationResult]:
    """Load a cached calibration result if the current or legacy key matches.

    Trace files are restored to *work_dir*. Returns None when the file is
    missing, for an explicitly trusted unsigned or HMAC-authenticated cache
    with a key mismatch, or when *recalibrate_on_unauthenticated* is True
    (without *expected_sha256*) and an existing cache cannot be authenticated
    (in which case the unauthenticated cache is discarded and never trusted).
    Pinned caches (*expected_sha256*) always fail closed.
    """
    if expected_sha256 is not None:
        expected_sha256 = expected_sha256.strip().lower()
        if not SHA256_RE.fullmatch(expected_sha256):
            raise ValueError("expected calibration cache SHA-256 is invalid")
    if not os.path.exists(path):
        if expected_sha256 is not None:
            raise ValueError("pinned calibration cache does not exist")
        return None

    resolved_path = Path(path).resolve()
    raw = resolved_path.read_bytes()
    if len(raw) > MAX_CACHE_BYTES:
        raise ValueError("calibration cache exceeds size limit")
    actual_sha256 = hashlib.sha256(raw).hexdigest()
    hmac_verified = False
    auth_error: Optional[str] = None
    if expected_sha256 is None and hmac_key is not None:
        try:
            stored_hmac = _read_hmac_companion(resolved_path)
        except CalibrationCacheAuthError as exc:
            stored_hmac = None
            auth_error = str(exc)
        if stored_hmac is not None:
            expected_hmac = _compute_cache_hmac(raw, hmac_key)
            if not hmac.compare_digest(stored_hmac, expected_hmac):
                auth_error = (
                    "calibration cache HMAC mismatch; cache file was modified or "
                    "written under a different key"
                )
            else:
                hmac_verified = True
    if expected_sha256 is None and not allow_unsigned and not hmac_verified:
        reason = auth_error or (
            "refusing unsigned calibration cache; provide its trusted SHA-256 "
            "or explicitly allow unsigned cache input"
        )
        if recalibrate_on_unauthenticated:
            print(
                "WARNING: discarding unauthenticated calibration cache '{}' ({}); "
                "running fresh calibration.".format(path, reason),
                file=sys.stderr,
            )
            if not validate_only:
                _discard_unauthenticated_cache(resolved_path)
            return None
        raise CalibrationCacheAuthError(reason)
    if expected_sha256 is not None and actual_sha256 != expected_sha256:
        raise ValueError(
            "calibration cache SHA-256 mismatch: expected {}, got {}".format(
                expected_sha256,
                actual_sha256,
            )
        )
    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("calibration cache is not valid UTF-8 JSON") from exc
    payload = _validate_cache_payload(payload)

    if str(payload.get("stop_reason") or "").startswith(
        "runfor_infrastructure_error"
    ):
        raise ValueError(
            "refusing to restore incomplete calibration with RunFor infrastructure error"
        )

    if validate_only:
        return None

    if payload["cache_key"] not in (cache_key, legacy_cache_key):
        if expected_sha256 is not None:
            raise ValueError("pinned calibration cache key does not match this run")
        return None

    trace_csv = _decode_artifact(payload, "trace_file_b64")
    trace_context = _decode_artifact(payload, "trace_call_context_file_b64")
    erase_csv = _decode_artifact(payload, "erase_trace_file_b64")
    erase_context = _decode_artifact(
        payload, "erase_trace_call_context_file_b64"
    )
    trace_bin = _decode_artifact(payload, "trace_file_bin_b64")
    program_csv = _decode_artifact(payload, "program_trace_file_b64")
    program_context = _decode_artifact(
        payload, "program_trace_call_context_file_b64"
    )
    tracking_base = _decode_artifact(payload, "tracking_base_file_b64")
    erase_bin = _decode_artifact(payload, "erase_trace_file_bin_b64")

    # Restore already-validated trace files into work_dir.
    trace_dir = work_dir / "cached_traces"
    trace_dir.mkdir(parents=True, exist_ok=True)
    trace_file = _restore_artifact(trace_csv, trace_dir / "write_trace.csv")
    erase_trace_file = _restore_artifact(erase_csv, trace_dir / "erase_trace.csv")
    trace_file_bin = _restore_artifact(trace_bin, trace_dir / "write_trace.bin")
    program_trace_file = _restore_artifact(
        program_csv, trace_dir / "program_trace.csv"
    )
    if trace_file is not None:
        _restore_artifact(
            trace_context,
            Path(_call_context_companion(trace_file)),
        )
    if erase_trace_file is not None:
        _restore_artifact(
            erase_context,
            Path(_call_context_companion(erase_trace_file)),
        )
    if program_trace_file is not None:
        _restore_artifact(
            program_context,
            Path(_call_context_companion(program_trace_file)),
        )
        _restore_artifact(
            tracking_base,
            Path(program_trace_file + ".tracking_base.bin"),
        )
    erase_trace_file_bin = _restore_artifact(
        erase_bin,
        trace_dir / "erase_trace.bin",
    )

    return CalibrationResult(
        total_writes=payload["total_writes"],
        total_erases=payload["total_erases"],
        trace_file=trace_file,
        erase_trace_file=erase_trace_file,
        trace_file_bin=trace_file_bin,
        erase_trace_file_bin=erase_trace_file_bin,
        program_trace_file=program_trace_file,
        calibration_exec_hash=payload.get("calibration_exec_hash"),
        calibration_matched_image=payload.get("calibration_matched_image"),
        calibration_boot_outcome=payload.get("calibration_boot_outcome"),
        stop_reason=payload.get("stop_reason"),
        emulated_s=payload.get("emulated_s"),
        elapsed_s=payload.get("elapsed_s"),
        pc=payload.get("pc"),
        executed_instructions=payload.get("executed_instructions"),
        wall_time_breakdown=payload.get("wall_time_breakdown"),
        boot_time_breakdown=payload.get("boot_time_breakdown"),
        peak_rss_bytes=payload.get("peak_rss_bytes"),
        setup_writes=payload.get("setup_writes", 0),
        total_i2c_transactions=payload.get("total_i2c_transactions", 0),
        total_otp_blows=payload.get("total_otp_blows", 0),
        barrier_audit=validate_barrier_audit(payload.get("barrier_audit")),
        notices=payload["notices"],
    )

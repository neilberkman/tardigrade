#!/usr/bin/env python3
# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""Built-in explicit-point trial runner for verdict bisection."""

import base64
import csv
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import yaml

from chain_keys import TraceKeys, cut_keys
from fault_classification import (
    result_has_issues,
    result_is_infrastructure_error,
    result_is_skipped,
    result_is_timeout,
)
from profile_loader import (
    MAX_PROFILE_FAULT_POINTS,
    VALID_MRAM_TORN_WORD_MODES,
    VALID_TORN_WORD_MODES,
    load_profile_raw,
)

ROOT = Path(__file__).resolve().parents[1]
POINT_RE = re.compile(r"[we](?:0|[1-9][0-9]*)(?:,[we](?:0|[1-9][0-9]*)){0,7}")
_ALL_TORN_WORD_MODES = frozenset(VALID_MRAM_TORN_WORD_MODES) | frozenset(VALID_TORN_WORD_MODES)
_MRAM_ONLY_TORN_WORD_MODES = frozenset(VALID_MRAM_TORN_WORD_MODES) - frozenset(VALID_TORN_WORD_MODES)


def _parse_torn_word_modes(raw, cut_count):
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    parts = [part.strip().lower() for part in text.split(",")]
    if len(parts) == 1 and cut_count > 1:
        parts = parts * cut_count
    if len(parts) != cut_count:
        raise ValueError(
            f"torn-word mode expects 1 or {cut_count} comma-separated mode(s), got {len(parts)}"
        )
    for mode in parts:
        if mode not in _ALL_TORN_WORD_MODES:
            raise ValueError(f"unsupported torn-word mode {mode!r}")
    return parts


def _choice_modes(choices):
    names = set()
    for item in choices:
        if isinstance(item, str):
            names.add(item.strip().lower())
        elif isinstance(item, dict) and len(item) == 1:
            names.add(str(next(iter(item))).strip().lower())
    return names


def _override_selector_matches(raw_selector, kind, index):
    match = re.match(r"^(program|write|w|erase|e)\[(\d+)\]$", str(raw_selector).strip().lower())
    if match is None:
        return False
    sel_kind = "erase" if match.group(1) in ("erase", "e") else "program"
    return sel_kind == kind and int(match.group(2)) == index


def _pin_torn_word_modes(fault_sweep, cuts, modes):
    if not modes:
        return []
    use_mram = (
        isinstance(fault_sweep.get("mram_torn_word"), list)
        or "mram_torn_word" in fault_sweep
        or fault_sweep.get("mram_torn_word_seed") is not None
        or "mram_torn_word_overrides" in fault_sweep
        or any(mode in _MRAM_ONLY_TORN_WORD_MODES for mode in modes)
    )
    use_flash = (
        isinstance(fault_sweep.get("torn_word"), list)
        or "torn_word" in fault_sweep
        or fault_sweep.get("torn_word_seed") is not None
        or "torn_word_overrides" in fault_sweep
    )
    if use_mram:
        mode_field, override_field = "mram_torn_word", "mram_torn_word_overrides"
    elif use_flash:
        mode_field, override_field = "torn_word", "torn_word_overrides"
    else:
        if len(set(modes)) == 1:
            return ["--torn-word-mode", modes[0]]
        mode_field, override_field = "torn_word", "torn_word_overrides"

    if isinstance(fault_sweep.get(mode_field), list):
        choices = list(fault_sweep[mode_field])
        existing = _choice_modes(choices)
        for mode in modes:
            if mode not in existing:
                choices.append(mode)
                existing.add(mode)
        fault_sweep[mode_field] = choices
        overrides = dict(fault_sweep.get(override_field) or {})
        for (op, index), mode in zip(cuts, modes):
            kind = "erase" if op == "e" else "program"
            for existing_key in list(overrides):
                if _override_selector_matches(existing_key, kind, index):
                    overrides.pop(existing_key)
            overrides[f"{'e' if op == 'e' else 'w'}[{index}]"] = mode
        fault_sweep[override_field] = overrides
        return []

    if len(set(modes)) == 1:
        fault_sweep[mode_field] = modes[0]
        fault_sweep.pop(override_field, None)
        return []

    unique_modes = list(dict.fromkeys(modes))
    fault_sweep[mode_field] = unique_modes
    overrides = {}
    for (op, index), mode in zip(cuts, modes):
        overrides[f"{'e' if op == 'e' else 'w'}[{index}]"] = mode
    fault_sweep[override_field] = overrides
    return []


def _parse_point(point):
    if not isinstance(point, str) or not POINT_RE.fullmatch(point):
        raise ValueError("expected 1 to 8 explicit write/erase cuts, such as w0, w3,w6 or w1,e2,w0")
    return [(token[0], int(token[1:])) for token in point.split(",")]


def _resolve_build_export(raw_path):
    candidate = Path.cwd() / raw_path
    if not candidate.is_file():
        candidate = Path.cwd() / Path(raw_path).name
    if not candidate.is_file():
        raise ValueError(f"missing build export {Path(raw_path).name}")
    return str(candidate.resolve())


def _bind_artifacts(config, profile_path):
    bootloader = config.get("bootloader")
    if not isinstance(bootloader, dict) or not bootloader.get("elf"):
        raise ValueError("profile is missing bootloader.elf")
    bootloader["elf"] = _resolve_build_export(bootloader["elf"])
    images = config.get("images")
    if not isinstance(images, dict) or not images:
        raise ValueError("profile is missing images")
    for slot, image_path in list(images.items()):
        images[slot] = _resolve_build_export(image_path)
    for key in ("firmware_elf", "symbols_elf", "residual_image"):
        if config.get(key):
            config[key] = _resolve_build_export(config[key])
    platform = config.get("platform")
    if isinstance(platform, str) and platform and not (ROOT / platform).is_file():
        relative = profile_path.resolve().parent / platform
        if relative.is_file():
            config["platform"] = str(relative.resolve())


def _configure_point_sweep(config, cuts, torn_word_mode=None):
    if config.get("initial_states") or config.get("components"):
        raise ValueError("explicit point trial requires a single-state, single-component profile")
    for key in ("state_fuzzer", "fuzz_corpus", "boundary_campaigns", "update_sequence"):
        config.pop(key, None)
    fault_sweep = dict(config.get("fault_sweep") or {})
    config["fault_sweep"] = fault_sweep
    fault_sweep["mode"] = "runtime"
    fault_sweep["evaluation_mode"] = "execute"
    for key in (
        "multi_fault",
        "metadata_fault",
        "hook_fault",
        "confirm_cycle",
        "partial_staging",
        "nvs_corruption",
        "instruction_skip_config",
        "read_fault_config",
        "timed_bit_corruption_config",
    ):
        fault_sweep.pop(key, None)
    extra_args = _pin_torn_word_modes(fault_sweep, cuts, _parse_torn_word_modes(torn_word_mode, len(cuts)))
    if len(cuts) == 1:
        op, index = cuts[0]
        fault_sweep.pop("phase2_fault", None)
        fault_sweep["fault_types"] = ["power_loss" if op == "w" else "interrupted_erase"]
        if op == "e":
            fault_sweep["include_erase_fault_points"] = True
        return ["--fault-start", str(index), "--fault-end", str(index + 1), *extra_args]
    fault_sweep["fault_types"] = []
    if any(op == "e" for op, _ in cuts):
        fault_sweep["include_erase_fault_points"] = True
    if len(cuts) == 2:
        (op1, idx1), (op2, idx2) = cuts
        fault_sweep["phase2_fault"] = {
            "enabled": True,
            "first_fault_types": ["power_loss" if op1 == "w" else "interrupted_erase"],
            "fault_types": ["power_loss" if op2 == "w" else "interrupted_erase"],
            "pairs": [[idx1, idx2]],
        }
    else:
        fault_sweep["phase2_fault"] = {
            "enabled": True,
            "first_fault_types": ["power_loss" if cuts[0][0] == "w" else "interrupted_erase"],
            "fault_types": ["power_loss" if cuts[1][0] == "w" else "interrupted_erase"],
            "chains": [[[idx, "power_loss" if op == "w" else "interrupted_erase"] for op, idx in cuts]],
        }
    return ["--fault-start", str(MAX_PROFILE_FAULT_POINTS), *extra_args]


def complete_point_observation(row, cuts):
    """Whether a trial or campaign row observed every requested cut."""
    if (
        not isinstance(row, dict)
        or row.get("is_control")
        or row.get("fault_injected") is not True
        or result_is_skipped(row)
        or result_is_infrastructure_error(row)
        or result_is_timeout(row)
    ):
        return False
    if len(cuts) == 1:
        op, index = cuts[0]
        return row.get("fault_at") == index and row.get("fault_type") == op
    if len(cuts) == 2:
        (op1, idx1), (op2, idx2) = cuts
        expected_type = f"p2:{idx1}:{idx2}:{op1}:{op2}"
        p2 = row.get("phase2_fault")
        if row.get("fault_at") != idx1 or row.get("fault_type") not in ("p2", expected_type):
            return False
        if not isinstance(p2, dict) or p2.get("skip_reason") is not None:
            return False
        return (
            p2.get("p1_fault_at") == idx1
            and p2.get("p2_fault_at") == idx2
            and p2.get("p1_fault_type") == op1
            and p2.get("p2_fault_type") == op2
            and p2.get("p1_injected") is True
            and p2.get("p2_injected") is True
        )
    expected_code = "pc:" + ":".join(f"{idx}:{op}" for op, idx in cuts)
    chain = row.get("phase2_fault_chain")
    if row.get("fault_at") != cuts[0][1] or row.get("fault_type") not in ("pc", expected_code):
        return False
    if not isinstance(chain, dict) or chain.get("skip_reason") is not None:
        return False
    if chain.get("first_unreached_cut") is not None:
        return False
    recorded = chain.get("cuts")
    if (
        chain.get("cut_count") != len(cuts)
        or chain.get("requested_cut_count") != len(cuts)
        or not isinstance(recorded, list)
        or len(recorded) != len(cuts)
    ):
        return False
    return all(
        isinstance(item, dict)
        and item.get("fault_at") == idx
        and item.get("fault_type") == op
        and item.get("injected") is True
        for (op, idx), item in zip(cuts, recorded)
    )


def _parse_point_keys(raw):
    if raw is None:
        return None
    if isinstance(raw, list):
        keys = raw
    elif isinstance(raw, dict):
        keys = [raw]
    else:
        text = str(raw).strip()
        if not text:
            return None
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            keys = [parsed]
        elif isinstance(parsed, list):
            keys = parsed
        else:
            raise ValueError("BISECT_POINT_KEYS must be a JSON cut key or list of cut keys")
    if len(keys) != 1 or not isinstance(keys[0], dict):
        raise ValueError("built-in bisect trial supports a single cut key")
    return keys


def _profile_flash_base_and_ranges(config):
    memory = config.get("memory") if isinstance(config.get("memory"), dict) else {}
    slots = memory.get("slots") if isinstance(memory.get("slots"), dict) else {}
    ranges = []
    min_base = None
    for name, spec in slots.items():
        if not isinstance(spec, dict) or spec.get("base") is None or spec.get("size") is None:
            continue
        start = int(spec["base"])
        size = int(spec["size"])
        if size > 0:
            ranges.append((str(name), start, start + size))
            if min_base is None or start < min_base:
                min_base = start
    if memory.get("flash_base") is not None:
        flash_base = int(memory["flash_base"])
    elif min_base is not None:
        flash_base = min_base
    else:
        flash_base = 0
    return flash_base, ranges


def _load_call_context_map(raw_b64):
    if not raw_b64:
        return {}
    text = base64.b64decode(raw_b64).decode("utf-8", errors="replace")
    result = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#") or ":" not in line:
            continue
        idx_part, ctx_part = line.split(":", 1)
        try:
            result[int(idx_part.strip(), 0)] = ctx_part.strip()
        except ValueError:
            continue
    return result


def _load_operations_from_calibration_cache(cache_path, kind):
    payload = json.loads(cache_path.read_text(encoding="utf-8"))
    if kind == "erase":
        csv_b64 = payload.get("erase_trace_file_b64")
        ctx_b64 = payload.get("erase_trace_call_context_file_b64")
    else:
        csv_b64 = payload.get("trace_file_b64")
        ctx_b64 = payload.get("trace_call_context_file_b64")
    if not csv_b64:
        return []
    contexts = _load_call_context_map(ctx_b64)
    text = base64.b64decode(csv_b64).decode("utf-8")
    reader = csv.DictReader(io.StringIO(text))
    operations = []
    for row in reader:
        if row.get('kind') == 'store':
            continue
        raw_idx = row.get("index") or row.get("write_index") or row.get("erase_index")
        raw_off = row.get("flash_offset")
        if raw_idx is None or raw_off is None:
            continue
        idx = int(str(raw_idx).strip(), 0)
        offset = int(str(raw_off).strip(), 0)
        pc_raw = (row.get("pc") or "").strip()
        operations.append({
            "kind": kind,
            "operation_index": idx - 1,
            "offset": offset,
            "pc": int(pc_raw, 0) if pc_raw else None,
            "call_context": contexts.get(idx),
        })
    return operations


def _resolve_operation_frames(operations, elf_path):
    if all(isinstance(op.get("frames"), list) for op in operations) and operations:
        return [list(op["frames"]) for op in operations]
    if all(op.get("function") for op in operations) and operations:
        return [
            [str(op["function"]), *(str(f) for f in (op.get("call_chain") or ()))]
            for op in operations
        ]
    from chain_corpus_symbols import OperationNames

    resolver = OperationNames(Path(elf_path))
    return [list(resolver.resolve(op.get("pc"), op.get("call_context"))) for op in operations]


def _resolve_single_cut_key(config, key, scratch):
    kind = "erase" if str(key.get("kind") or "") == "erase" else "write"
    cal_config = json.loads(json.dumps(config))
    cal_fs = dict(cal_config.get("fault_sweep") or {})
    cal_config["fault_sweep"] = cal_fs
    cal_fs["mode"] = "runtime"
    cal_fs["evaluation_mode"] = "execute"
    cal_fs.pop("phase2_fault", None)
    cal_fs["fault_types"] = ["interrupted_erase" if kind == "erase" else "power_loss"]
    if kind == "erase":
        cal_fs["include_erase_fault_points"] = True

    cal_profile = scratch / "calibrate-profile.yaml"
    cal_report = scratch / "calibrate-audit.json"
    cal_cache = scratch / "calibration-cache.json"
    cal_profile.write_text(yaml.safe_dump(cal_config))
    subprocess.run([
        sys.executable, str(ROOT / "scripts/audit_bootloader.py"),
        "--profile", str(cal_profile),
        "--output", str(cal_report),
        "--reuse-calibration", str(cal_cache),
        "--renode-test", os.environ.get("RENODE_TEST", "renode-test"),
        "--workers", "1",
        "--fault-start", str(MAX_PROFILE_FAULT_POINTS),
        "--fault-end", str(MAX_PROFILE_FAULT_POINTS),
        "--no-assert-verdict",
    ], check=True)

    cal_data = json.loads(cal_report.read_text()) if cal_report.is_file() else {}
    operations = cal_data.get("calibration_operations")
    if not isinstance(operations, list):
        if cal_cache.is_file():
            operations = _load_operations_from_calibration_cache(cal_cache, kind)
        else:
            operations = []
    if not operations:
        raise ValueError(f"calibration produced no {kind} operations to resolve point key")

    flash_base, ranges = _profile_flash_base_and_ranges(config)
    elf_path = (config.get("bootloader") or {}).get("elf")
    frames = _resolve_operation_frames(operations, elf_path)
    driver_functions = tuple(
        ((config.get("fault_sweep") or {}).get("phase2_fault") or {})
        .get("state_search", {})
        .get("corpus", {})
        .get("driver_functions")
        or ()
    )
    trace_keys = TraceKeys(cut_keys(operations, frames, flash_base, ranges, driver_functions))
    resolution = trace_keys.resolve(key)
    if resolution.get("status") not in ("exact", "approximate") or not isinstance(
        resolution.get("observed"), dict
    ):
        raise ValueError(
            f"point key not found in revision: {resolution.get('reason') or 'unresolved'}"
        )
    observed = resolution["observed"]
    op_code = "e" if observed.get("kind") == "erase" else "w"
    resolved_index = int(observed["index_hint"])
    return (
        op_code,
        resolved_index,
        resolution["status"],
        observed,
        cal_cache if cal_cache.is_file() else None,
    )


def _extract_cut_identity(row, elf_path=None):
    if not isinstance(row, dict):
        return None
    mfe = row.get("mram_fault_evidence") if isinstance(row.get("mram_fault_evidence"), dict) else {}
    sigs = row.get("signals") if isinstance(row.get("signals"), dict) else {}
    identity = {}
    addr = row.get("fault_address")
    if addr is None:
        addr = mfe.get("fault_address")
    if addr is not None:
        identity["fault_address"] = str(addr)
    pc = row.get("fault_pc") or mfe.get("fault_pc")
    if pc is not None:
        identity["fault_pc"] = str(pc)
    ctx = row.get("fault_call_context") or mfe.get("fault_call_context") or sigs.get("fault_call_context")
    if ctx is not None:
        identity["fault_call_context"] = str(ctx)
    if row.get("function"):
        identity["function"] = str(row["function"])
    if isinstance(row.get("call_chain"), list):
        identity["call_chain"] = [str(f) for f in row["call_chain"]]
    if "function" not in identity and pc is not None and elf_path:
        try:
            from chain_corpus_symbols import OperationNames

            names = list(OperationNames(Path(elf_path)).resolve(int(str(pc), 0), ctx))
            if names:
                identity["function"] = names[0]
                identity["call_chain"] = names[1:]
        except Exception:
            pass
    return identity or None


def measure(profile_path, point, *, torn_word_mode=None, point_keys=None):
    effective_keys = _parse_point_keys(
        point_keys if point_keys is not None else os.environ.get("BISECT_POINT_KEYS")
    )
    config = load_profile_raw(profile_path)
    _bind_artifacts(config, profile_path)
    scratch = Path(os.environ["BISECT_RESULT"]).parent

    resolved_point = None
    recorded_point = None
    key_resolution = None
    point_moved = False
    point_moved_reason = None
    cal_cache_path = None
    observed_key = None

    if effective_keys is not None:
        key = effective_keys[0]
        rec_idx = key.get("index_hint")
        rec_op = "e" if str(key.get("kind") or "") == "erase" else "w"
        if isinstance(rec_idx, int) and not isinstance(rec_idx, bool) and rec_idx >= 0:
            recorded_point = f"{rec_op}{rec_idx}"
        elif isinstance(point, str) and POINT_RE.fullmatch(point):
            recorded_point = point
        op_code, resolved_index, key_resolution, observed_key, cal_cache_path = (
            _resolve_single_cut_key(config, key, scratch)
        )
        cuts = [(op_code, resolved_index)]
        resolved_point = f"{op_code}{resolved_index}"
        if recorded_point is not None and resolved_point != recorded_point:
            point_moved = True
            point_moved_reason = f"resolved to {resolved_point} instead of {recorded_point}"
    else:
        cuts = _parse_point(point)

    effective_torn_word_mode = (
        torn_word_mode if torn_word_mode is not None else os.environ.get("BISECT_TORN_WORD_MODE")
    )
    pinned_modes = _parse_torn_word_modes(effective_torn_word_mode, len(cuts))
    slice_args = _configure_point_sweep(config, cuts, torn_word_mode=effective_torn_word_mode)
    if cal_cache_path is not None:
        slice_args = [*slice_args, "--reuse-calibration", str(cal_cache_path)]
    # Keep generated inputs outside the copied build, even if an exported
    # artifact happens to have the same name.
    profile = scratch / "record-profile.yaml"
    report = scratch / "audit.json"
    profile.write_text(yaml.safe_dump(config))
    subprocess.run([
        sys.executable, str(ROOT / "scripts/audit_bootloader.py"), "--profile", str(profile),
        "--output", str(report), "--renode-test", os.environ.get("RENODE_TEST", "renode-test"),
        "--workers", "1", *slice_args, "--no-assert-verdict",
    ], check=True)
    rows = [r for r in json.loads(report.read_text())["runtime_sweep_results"] if not r.get("is_control")]
    if len(rows) != 1:
        raise ValueError(f"expected one point observation, got {len(rows)}")
    row = rows[0]
    if not complete_point_observation(row, cuts):
        raise ValueError("the requested point did not yield a complete observation")
    if pinned_modes and len(cuts) == 1:
        sigs = row.get("signals") if isinstance(row.get("signals"), dict) else {}
        observed_mode = (
            row.get("mram_torn_word")
            or row.get("torn_word")
            or sigs.get("mram_torn_word_mode")
            or sigs.get("torn_word_mode")
        )
        if observed_mode is not None and str(observed_mode).strip().lower() != pinned_modes[0]:
            raise ValueError(
                f"observed torn-word mode {observed_mode!r} did not match pinned mode {pinned_modes[0]!r}"
            )
    if not row.get("boot_outcome"):
        raise ValueError("missing recovery outcome")
    expected_outcome = str((config.get("expect") or {}).get("control_outcome") or "success")
    result = {
        "verdict": "fail" if result_has_issues(row, expected_outcome) else "pass",
        "reason": row["boot_outcome"],
    }
    if resolved_point is not None:
        result["resolved_point"] = resolved_point
    if recorded_point is not None:
        result["recorded_point"] = recorded_point
    if key_resolution is not None:
        result["key_resolution"] = key_resolution
    if point_moved:
        result["point_moved"] = True
        result["point_moved_reason"] = point_moved_reason
    cut_identity = _extract_cut_identity(row, elf_path=(config.get("bootloader") or {}).get("elf"))
    if observed_key is not None:
        cut_identity = dict(cut_identity or {})
        cut_identity.setdefault("function", observed_key.get("function"))
        cut_identity.setdefault("call_chain", list(observed_key.get("call_chain") or ()))
    if cut_identity:
        result["cut_identity"] = cut_identity
    return result


if __name__ == "__main__":
    try:
        verdict = measure(Path(sys.argv[1]), sys.argv[2])
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as exc:
        verdict = {"verdict": "skip", "reason": str(exc)}
    Path(os.environ["BISECT_RESULT"]).write_text(json.dumps(verdict))

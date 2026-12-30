"""Renode execution infrastructure: batch dispatch, calibration, and utilities.

Extracted from audit_bootloader.py to provide a focused module for
invoking renode-test, running fault-point batches, and calibration logic.
"""

from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import json
import hashlib
import math
import os
import signal
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from boot_outcomes import SUPPORTED_BOOT_OUTCOMES, is_canonical_boot_outcome
from fault_types import TRACE_REPLAY_WIRE_CODES
from memory_telemetry import (
    ProcessTreeSampler,
    detect_cgroup_oom_kill,
    format_oom_kill_error,
    get_active_memory_tracker,
    read_cgroup_oom_kill_count,
)
from process_cleanup import (
    format_robot_failure_summary,
    register_child_pgid,
    strip_resc_diagnostics,
    terminate_process_group,
    unregister_child_pgid,
)
from peripheral_sources import (
    PeripheralSourceError,
    resolve_runtime_peripheral_sources,
)
from profile_loader import HeuristicConfig, ProfileConfig, load_profile
from renode_test import renode_test_command
from robot_command import failure_path as runner_failure_path, read_failure as read_runner_failure


DOCKER_RENODE_PREFIX = "docker://"
_TOOL_ROOT = Path(__file__).resolve().parent.parent
BUNDLED_ROBOT_SUITE = "tests/ota_fault_point.robot"
DEFAULT_ROBOT_SUITE = str(_TOOL_ROOT / BUNDLED_ROBOT_SUITE)
CALIBRATION_INCOMPLETE_PREFIXES = (
    "runfor_infrastructure_error",
    "wall_timeout(",
    "instruction_limit(",
    "no_progress_stall(",
    "no_boot_stall(",
    "op_trace_limit",
)

LARGE_RUNTIME_PAYLOAD_THRESHOLD = 64 * 1024
_FILE_TRANSPORT_PAYLOADS = {
    "ELF_SYMBOLS_B64": "ELF_SYMBOLS_FILE",
    "RECOVERY_SYMBOLS_B64": "RECOVERY_SYMBOLS_FILE",
    "PHASE2_STATE_SEARCH_B64": "PHASE2_STATE_SEARCH_FILE",
    "RECOVERY_COVERAGE_B64": "RECOVERY_COVERAGE_FILE",
    "SETUP_ARGS_B64": "SETUP_ARGS_FILE",
    "STIMULUS_FRAMES_B64": "STIMULUS_FRAMES_FILE",
    "STATE_PROBE_CONFIG_B64": "STATE_PROBE_CONFIG_FILE",
    # One entry per planned cut: a large campaign's map exceeds the argv limit.
    "TORN_WORD_POINT_MODES_B64": "TORN_WORD_POINT_MODES_FILE",
}
PERIPHERAL_CACHE_DISABLE_ENV = "TARDIGRADE_DISABLE_PERIPHERAL_CACHE"
PERIPHERAL_CACHE_DIR_ENV = "TARDIGRADE_PERIPHERAL_CACHE_DIR"
PERIPHERAL_BATCH_COMPILE_DISABLE_ENV = "TARDIGRADE_DISABLE_PERIPHERAL_BATCH_COMPILE"
PERIPHERAL_CACHE_DIRNAME = ".peripheral_cache"
PERIPHERAL_COMPILE_ROBOT_VARS = frozenset((
    "PERIPHERAL_SOURCES",
    "PERIPHERAL_CACHE_DIR",
    "PERIPHERAL_CACHE_ENABLED",
    "PERIPHERAL_COMPILER_OPTIONS",
))


def default_peripheral_cache_dir(env: Optional[Dict[str, str]] = None) -> Path:
    """Return the shared per-user directory for compiled C# peripheral assemblies."""
    source = os.environ if env is None else env
    override = str(source.get(PERIPHERAL_CACHE_DIR_ENV, "") or "").strip()
    if override:
        return Path(override).expanduser().resolve()
    xdg_cache = str(source.get("XDG_CACHE_HOME", "") or "").strip()
    if xdg_cache:
        base = Path(xdg_cache).expanduser()
    else:
        home = str(source.get("HOME", "") or "").strip()
        if home:
            base = Path(home).expanduser() / ".cache"
        else:
            try:
                base = Path.home() / ".cache"
            except Exception:
                base = Path(tempfile.gettempdir())
    return (base / "tardigrade" / "peripherals").resolve()


def peripheral_cache_disabled(env: Optional[Dict[str, str]] = None) -> bool:
    """Return True when peripheral assembly caching is explicitly disabled."""
    from env_options import parse_env_bool

    return parse_env_bool(PERIPHERAL_CACHE_DISABLE_ENV, default=False, env=env)


def peripheral_batch_compile_disabled(env: Optional[Dict[str, str]] = None) -> bool:
    """Return True when batched peripheral compilation is explicitly disabled.

    When set, Tardigrade omits ``PERIPHERAL_SOURCES`` so the Robot suite uses
    per-file ``include`` for bundled and extra peripherals instead of compiling
    a single merged peripheral assembly.
    """
    from env_options import parse_env_bool

    return parse_env_bool(PERIPHERAL_BATCH_COMPILE_DISABLE_ENV, default=False, env=env)


def attach_peripheral_compile_vars(
    robot_vars: List[str],
    profile: Any,
    repo_root: Path,
    work_dir: Optional[Path],
    env: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Attach selective peripheral source list and per-work-dir assembly cache vars.

    Preserves any existing ``PERIPHERAL_*`` variables so a run can anchor
    ``PERIPHERAL_CACHE_DIR`` to its root work directory once and share the
    compiled assembly across calibration, sessions, workers, and batches.
    """
    if peripheral_batch_compile_disabled(env):
        return list(robot_vars)

    var_map: Dict[str, str] = {}
    for entry in robot_vars:
        key, sep, val = str(entry).partition(":")
        if sep:
            var_map[key] = val

    additions: List[str] = []
    if "PERIPHERAL_SOURCES" not in var_map:
        platform_repl = var_map.get("PLATFORM_REPL", "").strip()
        if not platform_repl and profile is not None:
            raw_platform = getattr(profile, "platform", None)
            resolve_fn = getattr(profile, "resolve_path", None)
            if raw_platform and callable(resolve_fn):
                try:
                    platform_repl = str(resolve_fn(repo_root, raw_platform))
                except Exception:
                    platform_repl = ""
        if platform_repl and Path(platform_repl).is_file():
            extra_peripherals: List[str] = []
            raw_extras = var_map.get("EXTRA_PERIPHERALS", "").strip()
            if raw_extras:
                extra_peripherals = [
                    p.strip() for p in raw_extras.split(",") if p.strip()
                ]
            elif profile is not None:
                profile_extras = getattr(profile, "extra_peripherals", None) or ()
                resolve_fn = getattr(profile, "resolve_path", None)
                if callable(resolve_fn):
                    extra_peripherals = [
                        str(resolve_fn(repo_root, p)) for p in profile_extras
                    ]
            extra_types: List[str] = []
            if var_map.get("OTP_PERIPHERAL", "").strip() or getattr(
                profile, "otp_peripheral", None
            ):
                extra_types.append("OTPMemory")
            if var_map.get("NVM_CONTROLLER", "").strip() or getattr(
                profile, "nvm_controller", None
            ):
                extra_types.append("GenericNvmController")
            if var_map.get("I2C_FAULT_PERIPHERAL", "").strip() or getattr(
                profile, "i2c_fault_peripheral", None
            ):
                extra_types.append("I2CFaultProxy")
            try:
                resolved_sources = resolve_runtime_peripheral_sources(
                    platform_repl,
                    repo_root,
                    extra_peripherals=extra_peripherals,
                    extra_types=extra_types,
                    include_power_reset_domain=True,
                )
            except PeripheralSourceError:
                resolved_sources = ()
            if resolved_sources:
                additions.append(
                    "PERIPHERAL_SOURCES:{}".format(
                        ",".join(str(p) for p in resolved_sources)
                    )
                )

    cache_disabled = peripheral_cache_disabled(env)
    if "PERIPHERAL_CACHE_ENABLED" not in var_map:
        additions.append(
            "PERIPHERAL_CACHE_ENABLED:{}".format(
                "false" if cache_disabled else "true"
            )
        )
    if not cache_disabled and "PERIPHERAL_CACHE_DIR" not in var_map:
        cache_dir = default_peripheral_cache_dir(env)
        try:
            cache_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            fallback = (
                Path(work_dir).resolve() / PERIPHERAL_CACHE_DIRNAME
                if work_dir is not None
                else Path(tempfile.gettempdir()) / "tardigrade-peripherals-cache"
            )
            try:
                fallback.mkdir(parents=True, exist_ok=True)
                cache_dir = fallback
            except OSError:
                pass
        additions.append("PERIPHERAL_CACHE_DIR:{}".format(cache_dir))

    if not additions:
        return list(robot_vars)
    return merge_robot_vars(robot_vars, additions)


def prepare_elf_symbol_table(
    robot_vars: List[str], run_dir: Path, *, input_root: Optional[Path] = None
) -> List[str]:
    """Prepare one immutable symbol input shared by an audit's launches."""
    from elf_symbols import _variable_key, runtime_symbol_sources

    variables = {}
    for raw in robot_vars:
        key, separator, value = raw.partition(':')
        if separator:
            variables[_variable_key(key)] = value
    if variables.get('elfsymbolsfile') or not variables.get('bootloaderelf'):
        return list(robot_vars)
    sources = runtime_symbol_sources(variables, base_dir=input_root)
    decoded = json.dumps(sources, sort_keys=True).encode('utf-8')
    envelope = {
        "format": "tardigrade-runtime-payload-v1",
        "payload_b64": base64.b64encode(decoded).decode('ascii'),
        "payload_bytes": len(decoded),
        "sha256": hashlib.sha256(decoded).hexdigest(),
    }
    run_dir.mkdir(parents=True, exist_ok=True)
    payload_path = run_dir / 'elf_symbols_b64.json'
    payload_path.write_text(json.dumps(envelope, sort_keys=True, separators=(',', ':')), encoding='utf-8')
    return [raw for raw in robot_vars
            if _variable_key(raw.split(':', 1)[0]) not in ('elfsymbolsb64', 'elfsymbolsfile')] + [
                'ELF_SYMBOLS_FILE:' + str(payload_path)]


def externalize_large_runtime_payloads(
    robot_vars: List[str], run_dir: Path, *, input_root: Optional[Path] = None
) -> List[str]:
    """Move oversized JSON payloads out of argv and into verified files."""
    robot_vars = prepare_elf_symbol_table(robot_vars, run_dir, input_root=input_root)
    output: List[str] = []
    run_dir.mkdir(parents=True, exist_ok=True)
    for raw in robot_vars:
        key, separator, value = str(raw).partition(":")
        file_key = _FILE_TRANSPORT_PAYLOADS.get(key)
        if not separator or file_key is None or (key not in ("ELF_SYMBOLS_B64", "RECOVERY_SYMBOLS_B64") and len(value) <= LARGE_RUNTIME_PAYLOAD_THRESHOLD):
            output.append(raw)
            continue
        try:
            decoded = base64.b64decode(value, validate=True)
        except Exception as exc:
            raise ValueError("{} is not valid base64: {}".format(key, exc)) from exc
        envelope = {
            "format": "tardigrade-runtime-payload-v1",
            "payload_b64": value,
            "payload_bytes": len(decoded),
            "sha256": hashlib.sha256(decoded).hexdigest(),
        }
        payload_path = run_dir / (key.lower() + ".json")
        payload_path.write_text(
            json.dumps(envelope, sort_keys=True, separators=(",", ":")),
            encoding="utf-8",
        )
        output.append("{}:{}".format(file_key, payload_path))
    return output


def _progress(message: str) -> None:
    stamp = dt.datetime.now().strftime("%H:%M:%S")
    print("[audit {}] {}".format(stamp, message), file=sys.stderr, flush=True)


_DEBUG_DIAGNOSTICS = False


def set_debug_diagnostics(enabled: bool) -> bool:
    """Enable or disable verbose ``[resc]`` diagnostics in runner failure messages."""
    global _DEBUG_DIAGNOSTICS
    previous = _DEBUG_DIAGNOSTICS
    _DEBUG_DIAGNOSTICS = bool(enabled)
    return previous


def _include_resc_diagnostics() -> bool:
    return bool(_DEBUG_DIAGNOSTICS)


def _format_failure_stream(text: str) -> str:
    cleaned = _relative_tool_diagnostic(text)
    if _include_resc_diagnostics():
        return cleaned
    return strip_resc_diagnostics(cleaned)


def _relative_tool_diagnostic(message: str) -> str:
    """Keep bundled suite and runtime paths relative in persisted errors."""
    return str(message).replace(str(_TOOL_ROOT / "tests") + "/../", "").replace(
        str(_TOOL_ROOT) + "/", "",
    )


def validate_runner_spec(path: str) -> None:
    """Validate runner syntax without looking for an installed executable."""
    if path.startswith(DOCKER_RENODE_PREFIX) and not path[len(DOCKER_RENODE_PREFIX):].strip():
        raise ValueError(
            "docker renode-test spec must use docker://IMAGE, got {!r}".format(path)
        )


def ensure_tool(path: str) -> str:
    validate_runner_spec(path)
    if path.startswith(DOCKER_RENODE_PREFIX):
        if shutil.which("docker") is None:
            raise FileNotFoundError(
                "docker is required for dockerized renode-test spec '{}'".format(path)
            )
        return path
    if os.path.isabs(path):
        if not os.path.exists(path):
            raise FileNotFoundError("renode-test not found at {}".format(path))
        return path
    resolved = shutil.which(path)
    if resolved is None:
        raise FileNotFoundError(
            "renode-test executable '{}' not found in PATH".format(path)
        )
    return resolved


def prepare_renode_command(
    renode_test: str,
    base_cmd: List[str],
    cwd: Path,
    env: Dict[str, str],
) -> List[str]:
    """Expand docker://IMAGE renode-test specs into a concrete docker run command."""
    if not renode_test.startswith(DOCKER_RENODE_PREFIX):
        return renode_test_command(base_cmd)

    image = renode_test[len(DOCKER_RENODE_PREFIX):].strip()
    platform = os.environ.get("OTA_RENODE_DOCKER_PLATFORM", "linux/amd64")
    mount_dirs: Dict[str, None] = {}

    def add_mount(raw_path: str) -> None:
        if not raw_path or not os.path.isabs(raw_path):
            return
        p = Path(raw_path)
        target = p if p.is_dir() else p.parent
        mount_dirs[str(target)] = None
        try:
            resolved = str(target.resolve())
        except FileNotFoundError:
            resolved = None
        if resolved and resolved != str(target):
            mount_dirs[resolved] = None

    def normalize_container_path(raw_path: str) -> str:
        if not raw_path or not os.path.isabs(raw_path):
            return raw_path
        p = Path(raw_path)
        target = p if p.is_dir() else p.parent
        try:
            resolved_target = target.resolve()
        except FileNotFoundError:
            return raw_path
        if p.is_dir():
            return str(resolved_target)
        return str(resolved_target / p.name)

    add_mount(str(cwd))
    if DEFAULT_ROBOT_SUITE in base_cmd:
        # The bundled suite also loads scripts and peripherals from its checkout.
        add_mount(str(_TOOL_ROOT))
    forwarded_env: List[Tuple[str, str]] = []
    for key in ("DOTNET_BUNDLE_EXTRACT_BASE_DIR", "TMPDIR", "TMP", "TEMP"):
        value = env.get(key)
        if not value:
            continue
        if os.path.isabs(value):
            add_mount(value)
            value = normalize_container_path(value)
        forwarded_env.append((key, value))

    container_args: List[str] = []
    for arg in base_cmd[1:]:
        if os.path.isabs(arg):
            add_mount(arg)
            container_args.append(normalize_container_path(arg))
            continue
        key, sep, value = arg.partition(":")
        if sep and value:
            # Handle comma-separated paths (e.g. EXTRA_PERIPHERALS:/a.cs,/b.cs).
            sub_values = value.split(",") if "," in value else [value]
            any_abs = False
            normalized_subs = []
            for sv in sub_values:
                if os.path.isabs(sv):
                    add_mount(sv)
                    normalized_subs.append(normalize_container_path(sv))
                    any_abs = True
                else:
                    normalized_subs.append(sv)
            if any_abs:
                container_args.append(
                    "{}:{}".format(key, ",".join(normalized_subs))
                )
                continue
        container_args.append(arg)

    container_config_path = "/tmp/renode.config"
    if "--renode-config" in container_args:
        idx = container_args.index("--renode-config")
        if idx + 1 < len(container_args):
            container_args[idx + 1] = container_config_path

    cmd: List[str] = [
        "docker",
        "run",
        "--rm",
        "--platform",
        platform,
    ]
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        cmd.extend(["--user", "{}:{}".format(os.getuid(), os.getgid())])
    if not any(k == "HOME" for k, _ in forwarded_env):
        cmd.extend(["-e", "HOME=/tmp"])
    if "DEBUG_MODE:true" in container_args:
        for arg in container_args:
            if arg.startswith("DEBUG_GDB_PORT:"):
                raw_port = arg.split(":", 1)[1].strip()
                if raw_port.isdigit() and int(raw_port) > 0:
                    cmd.extend(["-p", "{}:{}".format(raw_port, raw_port)])
                break
    for mount_dir in sorted(mount_dirs.keys()):
        cmd.extend(["-v", "{}:{}".format(mount_dir, mount_dir)])
    for key, value in forwarded_env:
        cmd.extend(["-e", "{}={}".format(key, value)])
    cmd.extend(
        [
            "-w",
            str(cwd),
            image,
            "renode-test",
        ]
    )
    cmd.extend(container_args)
    return cmd


def parse_robot_vars(raw_vars: List[str]) -> List[str]:
    parsed: List[str] = []
    for rv in raw_vars:
        key, sep, value = rv.partition(":")
        if not sep or not key or not value:
            raise ValueError("--robot-var must use KEY:VALUE, got '{}'".format(rv))
        parsed.append("{}:{}".format(key, value))
    return parsed


def merge_robot_vars(base: List[str], overlay: List[str]) -> List[str]:
    """Merge two robot var lists, with *overlay* winning on key conflicts.

    Each entry is ``KEY:VALUE``.  Base vars provide campaign-level defaults
    (CLI overrides, stall timeouts, etc.) while overlay vars are the
    component-specific values that should take precedence.
    """
    merged: Dict[str, str] = {}
    for var in base:
        key, _sep, value = var.partition(":")
        if key:
            merged[key] = value
    for var in overlay:
        key, _sep, value = var.partition(":")
        if key:
            merged[key] = value
    return ["{}:{}".format(k, v) for k, v in merged.items()]


def flash_timing_budget(counts: Dict[str, int], probe_seconds: float, variables: Dict[str, str]) -> Dict[str, Any]:
    """Bound a complete boot including time to repeat an interrupted operation."""
    busy_us = sum(int(delay) * int(count) for delay, count in counts.items())
    duration = max(4, float(variables.get("RUN_DURATION") or 0),
                   math.ceil(2 * (probe_seconds + busy_us / 1_000_000)))
    wall = math.ceil(max(300, 120 * duration,
                         float(variables.get("PHASE1_WALL_TIMEOUT_S") or 0),
                         float(variables.get("PHASE2_WALL_TIMEOUT_S") or 0)))
    return {
        "counts_by_duration_us": counts,
        "busy_us": busy_us,
        "probe_emulated_s": probe_seconds,
        "run_duration_s": duration,
        "phase_wall_s": wall,
    }


def calibrate_flash_timing(*, robot_vars, profile, repo_root, renode_test, robot_suite,
                           work_dir, renode_remote_server_dir, keep_run_artifacts):
    variables = dict(var.split(":", 1) for var in robot_vars)
    if variables.get("FLASH_TIMING", "").lower() in ("", "off"):
        return robot_vars, None
    # A separate process prevents the short probe pulses, counters and memory
    # from leaking into the control, planner trace or recovery boots.
    # Before the histogram exists, size the outer guard from the emulated
    # control floor. The default single-point Robot limit can expire first.
    probe_wall = flash_timing_budget({}, 0.0, variables)["phase_wall_s"]
    probe_vars = merge_robot_vars(robot_vars, [
        f"FLASH_TIMING_PHASE_WALL_S:{probe_wall}", f"PHASE2_WALL_TIMEOUT_S:{probe_wall}",
        "FLASH_TIMING_PROBE:true", "HASH_BYPASS_SYMBOLS:",
    ])
    data = run_single_point(
        repo_root=repo_root, renode_test=renode_test, robot_suite=robot_suite,
        profile=profile, fault_at=-1, robot_vars=probe_vars,
        work_dir=work_dir / "flash_timing_probe", is_control=True,
        renode_remote_server_dir=renode_remote_server_dir,
        keep_run_artifacts=keep_run_artifacts,
    )
    signals = data.get("signals", {})
    reason = str(signals.get("phase1_stop_reason", "unknown"))
    if (data.get("boot_outcome") != profile.expect.control_outcome
            or not calibration_completed(reason, profile.expect.control_outcome)
            or "flash_timing_counts" not in signals):
        raise RuntimeError(
            "Cannot size flash timing: clean sizing boot stopped with {} ({}). "
            "Check fault_sweep.run_duration, max_step_limit, phase-one wall timeout and the clean control."
            .format(reason, data.get("boot_outcome"))
        )
    budget = flash_timing_budget(signals["flash_timing_counts"],
                                 signals["phase1_emulated_s"], variables)
    _progress("Flash timing budget " + json.dumps(budget, sort_keys=True))
    duration = budget["run_duration_s"]
    wall = budget["phase_wall_s"]
    stall = float(variables.get("PROGRESS_STALL_TIMEOUT_S") or 0)
    return merge_robot_vars(robot_vars, [
        "FLASH_TIMING_PROBE:false", f"RUN_DURATION:{duration}", f"FLASH_TIMING_PHASE_WALL_S:{wall}",
        f"PHASE1_WALL_TIMEOUT_S:{wall}", f"PHASE2_WALL_TIMEOUT_S:{wall}",
        f"PROGRESS_STALL_TIMEOUT_S:{max(stall, duration) if stall else 0}",
    ]), budget


def timed_suite_minutes(robot_vars: List[str], boots: int) -> int:
    # Each phase has a wall bound. Leave room outside RunFor for Robot startup,
    # flash restore and evidence export.
    for var in robot_vars:
        if var.startswith("FLASH_TIMING_PHASE_WALL_S:"):
            return math.ceil((120 + boots * int(var.split(":", 1)[1])) / 60)
    return 0


def parse_renode_point_timeout(env: Dict[str, str]) -> Optional[float]:
    """Read per-run renode-test timeout from environment.

    OTA_RENODE_POINT_TIMEOUT_S:
      - >0 seconds: enforce timeout
      - <=0: disable timeout
    """
    from env_options import parse_env_float

    value = parse_env_float("OTA_RENODE_POINT_TIMEOUT_S", default=300.0, env=env)
    if value is None or value <= 0:
        return None
    return value


def configured_renode_point_budget(env: Dict[str, str]) -> Optional[float]:
    """Return explicit per-point wall-clock budget when set via CLI or env."""
    if "OTA_RENODE_POINT_TIMEOUT_S" not in env:
        return None
    return parse_renode_point_timeout(env)


def configured_renode_control_budget(env: Dict[str, str]) -> Optional[float]:
    """Return explicit clean-control wall-clock budget when set via CLI or env."""
    from env_options import parse_env_float

    if "OTA_RENODE_CONTROL_TIMEOUT_S" not in env:
        return None
    value = parse_env_float("OTA_RENODE_CONTROL_TIMEOUT_S", default=None, env=env)
    if value is None or value <= 0:
        return None
    return value


DEFAULT_SWEEP_DEADLINE_RESERVE_S = 30.0


def parse_sweep_deadline_seconds(env: Optional[Dict[str, str]] = None) -> Optional[float]:
    """Read optional shared sweep/retry wall-clock budget from environment.

    OTA_SWEEP_DEADLINE_S:
      - >0 seconds: enforce shared deadline across chunks and fallback retries
      - unset or <=0: unbounded (legacy behavior)
    """
    from env_options import parse_env_float

    value = parse_env_float("OTA_SWEEP_DEADLINE_S", default=None, env=env)
    if value is None or value <= 0:
        return None
    return value


def parse_sweep_deadline_reserve_seconds(
    env: Optional[Dict[str, str]] = None,
) -> float:
    """Read optional report-serialization reserve (seconds) for the shared deadline."""
    from env_options import parse_env_float

    value = parse_env_float(
        "OTA_SWEEP_DEADLINE_RESERVE_S",
        default=DEFAULT_SWEEP_DEADLINE_RESERVE_S,
        min_value=0.0,
        env=env,
    )
    return DEFAULT_SWEEP_DEADLINE_RESERVE_S if value is None else float(value)


def validate_sweep_deadline_budget(
    deadline_s: Optional[float],
    reserve_s: float,
) -> None:
    """Reject a sweep deadline reserve that is greater than or equal to the deadline."""
    if deadline_s is None:
        return
    if not math.isfinite(deadline_s) or deadline_s <= 0:
        raise ValueError(
            "--sweep-deadline-s ({}) must be a finite positive number".format(
                deadline_s
            )
        )
    if not math.isfinite(reserve_s) or reserve_s < 0:
        raise ValueError(
            "--sweep-deadline-reserve-s ({}) must be a finite non-negative number".format(
                reserve_s
            )
        )
    if reserve_s >= deadline_s:
        raise ValueError(
            "--sweep-deadline-reserve-s ({:g}s) must be less than "
            "--sweep-deadline-s ({:g}s)".format(reserve_s, deadline_s)
        )


def remaining_deadline_seconds(
    deadline_monotonic: Optional[float],
    *,
    reserve_s: float = 0.0,
    now: Optional[float] = None,
) -> Optional[float]:
    """Return seconds remaining before ``deadline_monotonic - reserve_s``."""
    if deadline_monotonic is None:
        return None
    current = time.monotonic() if now is None else float(now)
    return float(deadline_monotonic) - max(0.0, float(reserve_s)) - current


def parse_renode_robot_timeout_minutes(env: Dict[str, str]) -> Optional[int]:
    """Read optional Robot per-suite timeout override from environment."""
    from env_options import parse_env_float

    value = parse_env_float("OTA_RENODE_ROBOT_TIMEOUT_MINUTES", default=None, env=env)
    if value is None or value <= 0:
        return None
    return int(math.ceil(value))


def profile_robot_timeout_minutes(
    profile: ProfileConfig, *, include_state_search: bool = True,
) -> Optional[int]:
    """Derive a Robot timeout floor from the profile's execute budget."""
    fault_sweep = getattr(profile, "fault_sweep", None)
    if fault_sweep is None:
        return None
    raw = str(getattr(fault_sweep, "run_duration", "") or "").strip()
    if not raw:
        return None
    try:
        duration_s = float(raw)
    except ValueError:
        return None
    if duration_s <= 0:
        return None
    robot_timeout_s = max(120.0, max(4.0, duration_s) * 30.0)
    if include_state_search:
        # Preserve the calibration and control timeout for search profiles.
        phase2 = getattr(fault_sweep, "phase2_fault", None)
        state_search = getattr(phase2, "state_search", None)
        if getattr(state_search, "enabled", False):
            max_wall = getattr(state_search, "max_wall_time_s", None)
            if max_wall is not None:
                robot_timeout_s = max(robot_timeout_s, float(max_wall) + 120.0)
    return int(math.ceil(robot_timeout_s / 60.0))


def prepare_run_environment(
    base_env: Dict[str, str],
    bundle_dir: Path,
    temp_root: Path,
) -> Dict[str, str]:
    """Prepare a subprocess environment with isolated temp directories."""
    env = dict(base_env)
    env.setdefault("DOTNET_BUNDLE_EXTRACT_BASE_DIR", str(bundle_dir))
    temp_root.mkdir(parents=True, exist_ok=True)
    temp_root_str = str(temp_root)
    env["TMPDIR"] = temp_root_str
    env["TMP"] = temp_root_str
    env["TEMP"] = temp_root_str
    return env


def cleanup_transient_runtime_dirs(root: Path) -> int:
    """Recursively remove transient Renode/.NET temp dirs under ``root``.

    Deletes ``.tmp``, ``.dotnet_bundle``, and ``audit_session/tmp`` directories
    at any nesting depth while keeping logs, reports, and retained Robot or
    session artifacts intact.
    """
    root_path = Path(root)
    if not root_path.exists():
        return 0
    removed = 0
    for dirpath, dirnames, _filenames in os.walk(str(root_path), topdown=True):
        parent_name = Path(dirpath).name
        prune: List[str] = []
        for dname in list(dirnames):
            if dname in (".tmp", ".dotnet_bundle") or (
                dname == "tmp" and parent_name == "audit_session"
            ):
                target = Path(dirpath) / dname
                if target.is_symlink():
                    continue
                shutil.rmtree(target, ignore_errors=True)
                prune.append(dname)
                removed += 1
        for dname in prune:
            dirnames.remove(dname)
    return removed


def _renode_process_timeout(timeout_s: Optional[float]) -> Optional[float]:
    if timeout_s is None:
        return None
    return max(float(timeout_s), float(timeout_s) * 1.5)


def _base_fault_type_code(fault_type: Optional[str]) -> str:
    raw = str(fault_type or "")
    return raw.split(":", 1)[0] if ":" in raw else raw


def _is_trace_replay_batch(
    *,
    trace_file: Optional[str],
    trace_file_bin: Optional[str],
    fault_types_list: Optional[List[str]],
    program_trace_file: Optional[str] = None,
) -> bool:
    # An erase trace does not count here.  On its own it rebuilds an erase cut
    # only when no write completed before it; every other cut then runs live,
    # so a batch without a write trace gets the live runtime estimate.
    if not (trace_file or trace_file_bin or program_trace_file):
        return False
    if not fault_types_list:
        return True
    return all(_base_fault_type_code(ft) in TRACE_REPLAY_WIRE_CODES for ft in fault_types_list)


def instruction_skip_batch_budget_seconds(profile, fault_types) -> float:
    """Reserve a local measurement, faulted boots and fault-free retries."""
    count = sum(_base_fault_type_code(ft) == "i" for ft in (fault_types or ()))
    if not count:
        return 0.0
    fs = profile.fault_sweep
    duration = max(4.0, float(getattr(fs, "run_duration", "0.5")))
    stall = getattr(fs, "progress_stall_timeout_s", None)
    stall = 20.0 if stall is None else float(stall)
    recovery = float(getattr(fs, "phase2_wall_timeout_s", 30.0))
    measurement = max(120.0, duration * 30.0, stall * 3.0, recovery)
    faulted = max(600.0, float(getattr(fs, "phase1_wall_timeout_s", None) or 0))
    retries = max(1, int(getattr(fs, "boot_cycles", 1) or 1) - 1)
    return measurement + count * (faulted + retries * recovery)


def _estimate_batch_runtime_seconds(
    *,
    profile: ProfileConfig,
    fault_points: List[int],
    fault_types_list: Optional[List[str]],
    trace_replay: bool,
) -> float:
    configured_point_budget = (
        parse_renode_point_timeout(os.environ)
        if "OTA_RENODE_POINT_TIMEOUT_S" in os.environ
        else None
    )
    follow_up_boots = max(
        0,
        int(getattr(getattr(profile, "fault_sweep", None), "boot_cycles", 1) or 1) - 1,
    )

    def boot_count(fault_type: Optional[str]) -> int:
        raw = str(fault_type or "")
        if raw.startswith("pc:"):
            fields = raw.split(":")[1:]
            chain_boots = max(1, len(fields) // 2)
        elif raw.startswith("p2:"):
            chain_boots = 2
        else:
            chain_boots = 1
        return chain_boots + follow_up_boots

    if configured_point_budget is not None:
        return configured_point_budget * len(fault_points)
    writeback_durability = str(
        getattr(getattr(profile, "fault_sweep", None), "durability_model", "direct")
    ).strip().lower() == "writeback"
    update_sequence_overhead_s = (
        12.0 if getattr(profile, "has_update_sequence", False) else 0.0
    )
    if trace_replay:
        platform = str(getattr(profile, "platform", "") or "").lower()
        if writeback_durability:
            # Writeback power_loss is reconstructed in Python, then the
            # machine is rebooted for recovery and may run follow-up boots.
            # It is therefore much slower than ordinary trace replay.  Keep
            # the estimate conservative until per-profile timing calibration
            # is available; run_runtime_sweep also forces one point/batch.
            writeback_point_cost_s = 120.0
            return update_sequence_overhead_s + sum(
                writeback_point_cost_s * boot_count(
                    fault_types_list[index]
                    if fault_types_list and index < len(fault_types_list)
                    else None
                )
                for index in range(len(fault_points))
            )
        trace_replay_point_cost_s = 1.25 if "stm32f4" in platform else 0.9
        approved_cfg = getattr(
            getattr(profile, "success_criteria", None),
            "approved_image_running",
            None,
        )
        if approved_cfg is not None:
            # approved_image_running disables the fast Python state evaluator
            # and runs every trace-replay point on the CPU through dwell_s
            # (or up to the Phase 2 slice budget on pre-handoff boot faults).
            dwell_s = float(getattr(approved_cfg, "dwell_s", 0.25) or 0.25)
            trace_replay_point_cost_s = max(
                trace_replay_point_cost_s,
                12.0 + max(1.0, dwell_s * 4.0),
            )
        return update_sequence_overhead_s + sum(
            trace_replay_point_cost_s * boot_count(
                fault_types_list[index]
                if fault_types_list and index < len(fault_types_list)
                else None
            )
            for index in range(len(fault_points))
        )

    sequential_faults = {"w", "b", "e", "a", "s", "g", "x", "d", "l", "r", "k"}

    def point_cost(idx: int, fp: int) -> float:
        ft = (
            fault_types_list[idx]
            if fault_types_list and idx < len(fault_types_list)
            else None
        )
        if ft is None or _base_fault_type_code(ft) in sequential_faults:
            return 2.0 + abs(fp) * 0.012
        return 5.0

    return update_sequence_overhead_s + sum(
        point_cost(i, fp) * boot_count(
            fault_types_list[i]
            if fault_types_list and i < len(fault_types_list)
            else None
        )
        for i, fp in enumerate(fault_points)
    )


def _kill_process_group(proc: subprocess.Popen[str]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
        return
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass


def run_renode_subprocess(
    cmd: List[str],
    *,
    cwd: str,
    env: Dict[str, str],
    timeout_s: Optional[float],
    progress_file: Optional[Path] = None,
) -> subprocess.CompletedProcess[str]:
    """Run renode-test with a process-group wall timeout.

    `subprocess.run(timeout=...)` only kills the direct child. Renode hangs can
    leave descendants alive, so launch a fresh session and SIGKILL the process
    group on timeout.
    """
    oom_before = read_cgroup_oom_kill_count()
    sampler: Optional[ProcessTreeSampler] = None
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    # Everything after the launch runs inside the try: an interrupt that
    # arrives while the child is registered or first sampled stops it too.
    try:
        register_child_pgid(proc.pid)
        sampler = ProcessTreeSampler(proc.pid)
        sampler.start()
        if progress_file is None:
            stdout, stderr = proc.communicate(timeout=timeout_s)
        else:
            stdout, stderr = _communicate_with_search_guard(proc, progress_file, timeout_s)
    except subprocess.TimeoutExpired as exc:
        _kill_process_group(proc)
        stdout, stderr = proc.communicate()
        raise subprocess.TimeoutExpired(
            cmd=cmd,
            timeout=exc.timeout,
            output=stdout,
            stderr=stderr,
        )
    except BaseException:
        terminate_process_group(proc.pid, grace_s=2.0)
        try:
            proc.wait(timeout=2.0)
        except Exception:
            pass
        raise
    finally:
        unregister_child_pgid(proc.pid)
        peak_rss_bytes = sampler.stop() if sampler is not None else 0
        active_tracker = get_active_memory_tracker()
        if active_tracker is not None and peak_rss_bytes > 0:
            active_tracker.record_subprocess_peak(peak_rss_bytes)
    completed = subprocess.CompletedProcess(
        args=cmd,
        returncode=int(proc.returncode or 0),
        stdout=stdout or "",
        stderr=stderr or "",
    )
    if peak_rss_bytes > 0:
        setattr(completed, "peak_rss_bytes", int(peak_rss_bytes))
    oom_killed, oom_delta = detect_cgroup_oom_kill(completed.returncode, oom_before)
    setattr(completed, "oom_kill_detected", bool(oom_killed))
    setattr(completed, "oom_kill_delta", int(oom_delta))
    return completed


def _communicate_with_search_guard(
    proc: subprocess.Popen[str], progress_file: Path, startup_s: float,
) -> Tuple[str, str]:
    """Bound time without progress even while the Robot keyword is blocked."""
    allowance_s = startup_s
    deadline = time.monotonic() + allowance_s
    last_sequence = 0
    while True:
        try:
            update = json.loads(progress_file.read_text(encoding="utf-8"))
            sequence = int(update["sequence"])
            next_allowance_s = float(update["timeout_s"])
        except (OSError, ValueError, TypeError, KeyError):
            sequence, next_allowance_s = 0, 0.0
        if sequence > last_sequence and math.isfinite(next_allowance_s) and next_allowance_s > 0:
            last_sequence = sequence
            allowance_s = next_allowance_s
            deadline = time.monotonic() + allowance_s
        remaining_s = deadline - time.monotonic()
        try:
            return proc.communicate(timeout=max(0.0, min(1.0, remaining_s)))
        except subprocess.TimeoutExpired:
            if remaining_s <= 0:
                raise subprocess.TimeoutExpired(proc.args, allowance_s)


class RenodeRunnerError(RuntimeError):
    """Base class for failures produced by the Renode execution boundary."""


class RenodeTimeoutError(RenodeRunnerError):
    """The Renode process exceeded a wall-clock deadline enforced here."""

    def __init__(
        self,
        message: str,
        *,
        partial_results: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        super().__init__(message)
        self.partial_results: Optional[List[Dict[str, Any]]] = (
            list(partial_results) if partial_results else None
        )


class RenodeProtocolError(RenodeRunnerError):
    """Renode returned a malformed or incomplete result payload."""


class RenodeCommandError(RenodeRunnerError):
    """A structured failure record identifies a completed command error."""


def retain_command_failure(rows, exc, fault_points, fault_types=None):
    """Carry command failure evidence without replacing evaluated rows."""
    if rows and isinstance(exc, RenodeCommandError):
        record = {
            'error': _relative_tool_diagnostic(str(exc)),
            'fault_points': list(fault_points),
            'fault_types': list(fault_types or ['w'] * len(fault_points)),
        }
        rows[0].setdefault('runner_command_failures', []).append(record)
    return rows


def _read_runner_failure(result_file):
    try:
        return read_runner_failure(result_file)
    except (ValueError, OSError) as exc:
        raise RenodeProtocolError('runner failure record could not be read: {}'.format(exc)) from exc


class RenodeOomKillError(RenodeRunnerError):
    """A Renode worker process was terminated by a cgroup OOM kill."""

    error_kind = "worker_oom_kill"

    def __init__(
        self,
        message: str,
        *,
        returncode: int = -9,
        oom_kill_delta: int = 1,
        num_workers: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.returncode = int(returncode)
        self.oom_kill_delta = int(oom_kill_delta)
        self.num_workers = int(num_workers) if isinstance(num_workers, int) and num_workers > 0 else None


def quick_subset(points: List[int]) -> List[int]:
    if len(points) <= 3:
        return points
    mid = len(points) // 2
    return sorted(set([points[0], points[mid], points[-1]]))


def _synthetic_failed_batch_results(
    fault_points: List[int],
    fault_types_list: Optional[List[str]],
    error: str,
    *,
    timeout: bool,
    error_kind: str,
    oom_kill_workers: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Return explicit incomplete results when fallback cannot recover.

    Synthetic results never claim that a fault fired.  They exist solely to
    preserve one-result-per-request accounting so report generation can fail
    closed with a useful diagnostic instead of dropping a point.
    """
    from fault_types import operation_kind_for_fault_type

    results: List[Dict[str, Any]] = []
    for idx, fault_at in enumerate(fault_points):
        ft = (
            fault_types_list[idx]
            if fault_types_list and idx < len(fault_types_list) and fault_types_list[idx]
            else "w"
        )
        op_kind = operation_kind_for_fault_type(ft) or "other"
        payload: Dict[str, Any] = {
            "fault_at": fault_at,
            "fault_requested": fault_at,
            "fault_type": ft,
            "operation_kind": op_kind,
            "fault_injected": False,
            "fault_address": "0x00000000",
            "boot_outcome": "timeout" if timeout else "infra_error",
            "boot_slot": None,
            "fault_class": "incomplete" if timeout else "infrastructure_error",
            "timeout": timeout,
            "infrastructure_error": not timeout,
            "error_kind": error_kind,
            "error": error,
        }
        if error_kind == "worker_oom_kill" and isinstance(oom_kill_workers, int) and oom_kill_workers > 0:
            payload["oom_kill_workers"] = int(oom_kill_workers)
        results.append(payload)
    return results


def batch_checkpoint_path(result_file: Path) -> Path:
    """Return the per-batch JSON-lines partial checkpoint path for ``result_file``."""
    return Path(str(result_file) + ".partial.jsonl")


def _attach_read_fault_sidecar_if_present(
    result_file: Path, target: Dict[str, Any]
) -> None:
    sidecar = Path(str(result_file) + ".read_fault_summary.json")
    if not sidecar.is_file():
        return
    try:
        loaded = json.loads(sidecar.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return
    if isinstance(loaded, dict):
        target.setdefault("read_fault_summary", loaded)


def load_complete_batch_result_file(
    result_file: Path,
    expected_fault_points: List[int],
    expected_fault_types: Optional[List[str]] = None,
) -> Optional[List[Dict[str, Any]]]:
    """Validate and return a completed batch result file written before timeout, or None."""
    if not result_file.is_file():
        return None
    try:
        data = json.loads(result_file.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None
    if not isinstance(data, list):
        return None
    try:
        validated = _validate_batch_results(
            data,
            expected_fault_points,
            fault_types_list=expected_fault_types,
        )
    except Exception:
        return None
    if validated and isinstance(validated[0], dict):
        _attach_read_fault_sidecar_if_present(result_file, validated[0])
    return validated


def load_partial_batch_checkpoint(
    result_file: Path,
    expected_fault_points: List[int],
    expected_fault_types: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Recover the longest validated prefix of completed rows from a partial JSONL checkpoint."""
    if (
        len(expected_fault_points) == 1
        and expected_fault_points == [0]
        and expected_fault_types == ["rs"]
    ):
        # A recovery state search ('rs') returns a variable number of state rows
        # for one request entry, with the search-wide summary on row 0. Never
        # accept a partial checkpoint prefix as a completed state search; a
        # complete result file is recovered via load_complete_batch_result_file().
        return []
    ck_path = batch_checkpoint_path(result_file)
    if not ck_path.is_file():
        return []
    parsed: List[Dict[str, Any]] = []
    row_read_fault_summaries: List[Optional[Dict[str, Any]]] = []
    try:
        raw_text = ck_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except (ValueError, TypeError):
            # Stop at a truncated/corrupt trailing line written during SIGKILL.
            break
        if not isinstance(row, dict):
            break
        row_rf = row.pop("_checkpoint_read_fault_summary", None)
        parsed.append(row)
        row_read_fault_summaries.append(
            row_rf if isinstance(row_rf, dict) else None
        )
        if len(parsed) >= len(expected_fault_points):
            break
    if not parsed:
        return []
    # Validate the longest matching prefix against the expected batch plan.
    for count in range(min(len(parsed), len(expected_fault_points)), 0, -1):
        candidate = parsed[:count]
        prefix_points = expected_fault_points[:count]
        prefix_types = (
            expected_fault_types[:count]
            if expected_fault_types is not None
            else None
        )
        try:
            validated = _validate_batch_results(
                candidate,
                prefix_points,
                fault_types_list=prefix_types,
            )
        except Exception:
            continue
        if validated and isinstance(validated[0], dict):
            summary_payload: Optional[Dict[str, Any]] = None
            for idx in range(count - 1, -1, -1):
                candidate_rf = row_read_fault_summaries[idx]
                if isinstance(candidate_rf, dict):
                    summary_payload = candidate_rf
                    break
            if summary_payload is None:
                sidecar = Path(str(result_file) + ".read_fault_summary.json")
                if sidecar.is_file():
                    try:
                        loaded = json.loads(sidecar.read_text(encoding="utf-8"))
                    except (OSError, ValueError, TypeError):
                        loaded = None
                    if isinstance(loaded, dict):
                        summary_payload = loaded
            if summary_payload is not None:
                validated[0].setdefault("read_fault_summary", summary_payload)
        return validated
    return []


def _synthetic_deadline_exceeded_results(
    fault_points: List[int],
    fault_types_list: Optional[List[str]],
    *,
    context: str = "sweep wall-clock deadline",
    remaining_s: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """Return synthetic incomplete rows for points skipped at the shared deadline."""
    detail = (
        "Skipped {} point(s) because the shared {} was reached"
        " (remaining={:.2f}s); stopping retries so report.json can be written cleanly."
        .format(
            len(fault_points),
            context,
            max(0.0, float(remaining_s or 0.0)),
        )
    )
    return _synthetic_failed_batch_results(
        fault_points=fault_points,
        fault_types_list=fault_types_list,
        error=detail,
        timeout=False,
        error_kind="sweep_deadline_exceeded",
    )


def _wire_int(value: Any) -> Optional[int]:
    """Parse a decimal/hex wire value, returning ``None`` when malformed."""
    try:
        return int(str(value), 0)
    except (TypeError, ValueError):
        return None


def _fault_type_semantically_matches(
    expected_type: str,
    observed_type: Any,
    result: Dict[str, Any],
) -> bool:
    """Match canonical planner wire types to normalized runtime results.

    Compound runners intentionally expose structured metadata and often return
    a shorter classification label.  Validate that metadata instead of
    requiring byte-for-byte equality with the dispatch encoding.
    """
    expected = str(expected_type)
    observed = str(observed_type or "")
    if observed == expected:
        return True

    expected_parts = expected.split(":")
    observed_parts = observed.split(":") if observed else []
    signals = result.get("signals")
    if not isinstance(signals, dict):
        signals = {}

    # Clustered bit corruption stores the seed in the peripheral for the run,
    # while the result classification remains the base bit-corruption code.
    if len(expected_parts) == 2 and expected_parts[0] == "b":
        expected_seed = _wire_int(expected_parts[1])
        return bool(
            observed == "b"
            and expected_seed is not None
            and _wire_int(signals.get("corruption_seed")) == expected_seed
        )

    # Metadata faults report the underlying operation code and explicit
    # metadata-run telemetry.
    if len(expected_parts) == 2 and expected_parts[0] == "m":
        return (
            observed == expected_parts[1]
            and "metadata_fault_applied" in signals
            and "metadata_fault_total" in signals
        )

    if len(expected_parts) == 3 and expected_parts[0] == "h":
        metadata = result.get("hook_fault")
        return bool(
            observed == "h:{}".format(expected_parts[2])
            and isinstance(metadata, dict)
            and _wire_int(metadata.get("hook_fault_at")) == _wire_int(expected_parts[1])
            and str(metadata.get("hook_fault_type")) == expected_parts[2]
        )

    if len(expected_parts) == 3 and expected_parts[0] == "cc":
        metadata = result.get("confirm_cycle")
        return bool(
            observed == "cc:{}".format(expected_parts[2])
            and isinstance(metadata, dict)
            and _wire_int(metadata.get("cc_fault_at")) == _wire_int(expected_parts[1])
            and str(metadata.get("cc_fault_type")) == expected_parts[2]
        )

    if len(expected_parts) >= 5 and expected_parts[0] == "p2":
        metadata = result.get("phase2_fault")
        return bool(
            observed == "p2"
            and isinstance(metadata, dict)
            and _wire_int(metadata.get("p1_fault_at")) == _wire_int(expected_parts[1])
            and _wire_int(metadata.get("p2_fault_at")) == _wire_int(expected_parts[2])
            and str(metadata.get("p1_fault_type")) == expected_parts[3]
            and str(metadata.get("p2_fault_type")) == expected_parts[4]
        )

    if len(expected_parts) >= 7 and expected_parts[0] == "pc":
        metadata = result.get("phase2_fault_chain")
        expected_cuts = [
            (_wire_int(expected_parts[index]), expected_parts[index + 1])
            for index in range(1, len(expected_parts), 2)
        ]
        observed_cuts = (
            metadata.get("requested_cuts") or metadata.get("cuts")
            if isinstance(metadata, dict)
            else None
        )
        if not isinstance(observed_cuts, list) or len(observed_cuts) != len(expected_cuts):
            return False
        return bool(
            observed == "pc"
            and all(cut_at is not None for cut_at, _cut_type in expected_cuts)
            and all(
                _wire_int(observed_cut.get("fault_at")) == cut_at
                and str(observed_cut.get("fault_type")) == cut_type
                for observed_cut, (cut_at, cut_type) in zip(
                    observed_cuts, expected_cuts
                )
            )
        )

    if len(expected_parts) >= 3 and expected_parts[0] == "mf":
        sequence = result.get("fault_sequence")
        expected_stages = [token.partition("@") for token in expected_parts[1:]]
        expected_sequence = [_wire_int(point) for point, _, _ in expected_stages]
        expected_codes = [code or "w" for _, _, code in expected_stages]
        try:
            observed_sequence = [int(value) for value in sequence]
        except (TypeError, ValueError):
            return False
        observed_codes = result.get("fault_stage_codes", ["w"] * len(expected_codes))
        return bool(
            observed == "mf"
            and all(value is not None for value in expected_sequence)
            and observed_sequence == expected_sequence
            and list(observed_codes) == expected_codes
        )

    if len(expected_parts) >= 2 and expected_parts[0] == "i":
        expected_address = _wire_int(expected_parts[1])
        if expected_address is None:
            return False
        signal_address = _wire_int(signals.get("skip_address"))
        if observed == "i":
            return signal_address == expected_address
        if len(observed_parts) >= 2 and observed_parts[0] == "i":
            if _wire_int(observed_parts[1]) != expected_address:
                return False
            if len(expected_parts) >= 3:
                observed_model = (
                    observed_parts[2]
                    if len(observed_parts) >= 3
                    else signals.get("instruction_patch_model")
                )
                return str(observed_model) == expected_parts[2]
            return True
        return False

    if len(expected_parts) >= 3 and expected_parts[0] == "tb":
        addresses_match = bool(
            len(observed_parts) >= 3
            and observed_parts[0] == "tb"
            and _wire_int(observed_parts[1]) == _wire_int(expected_parts[1])
            and _wire_int(observed_parts[2]) == _wire_int(expected_parts[2])
        )
        if not addresses_match:
            return False
        if len(expected_parts) >= 4:
            return _wire_int(signals.get("timed_bit_flip_count")) == _wire_int(
                expected_parts[3]
            )
        return True

    if len(expected_parts) == 3 and expected_parts[0] == "c":
        metadata = result.get("cascade")
        return bool(
            observed == "cascade"
            and isinstance(metadata, dict)
            and _wire_int(metadata.get("write_fault_at")) == _wire_int(expected_parts[1])
            and _wire_int(metadata.get("erase_fault_at")) == _wire_int(expected_parts[2])
        )

    return False


def _validate_result_identity(
    result: Any,
    *,
    expected_point: int,
    expected_type: Optional[str] = None,
    expected_control: bool = False,
    result_label: str,
) -> Dict[str, Any]:
    """Validate one runtime result and restore its canonical request identity."""
    if not isinstance(result, dict):
        raise RenodeProtocolError(
            "{} result must be an object, got {}".format(
                result_label, type(result).__name__
            )
        )
    observed_point = result.get("fault_requested", result.get("fault_at"))
    observed_int = _wire_int(observed_point)
    if observed_int is None:
        raise RenodeProtocolError(
            "{} result has no valid fault request identifier".format(result_label)
        )
    if observed_int != int(expected_point):
        raise RenodeProtocolError(
            "{} request mismatch: expected {}, received {}".format(
                result_label, expected_point, observed_point
            )
        )

    if "fault_injected" not in result or type(result.get("fault_injected")) is not bool:
        raise RenodeProtocolError(
            "{} result fault_injected must be a boolean".format(result_label)
        )
    if expected_control and result["fault_injected"]:
        raise RenodeProtocolError(
            "{} result claims a fault fired during a clean control".format(
                result_label
            )
        )
    for field_name in ("timeout", "infrastructure_error"):
        if field_name in result and type(result[field_name]) is not bool:
            raise RenodeProtocolError(
                "{} result {} must be a boolean".format(
                    result_label, field_name
                )
            )

    def validate_outcome(value: Any, field_name: str) -> None:
        if is_canonical_boot_outcome(value):
            return
        raise RenodeProtocolError(
            "{} result {} must be one of {}, got {!r}".format(
                result_label,
                field_name,
                ", ".join(sorted(SUPPORTED_BOOT_OUTCOMES)),
                value,
            )
        )

    validate_outcome(result.get("boot_outcome"), "boot_outcome")
    for field_name in ("initial_boot_outcome", "final_boot_outcome"):
        if field_name in result:
            validate_outcome(result[field_name], field_name)

    if "boot_cycles" in result:
        boot_cycles = result["boot_cycles"]
        if not isinstance(boot_cycles, list):
            raise RenodeProtocolError(
                "{} result boot_cycles must be a list".format(result_label)
            )
        for index, cycle in enumerate(boot_cycles):
            if not isinstance(cycle, dict):
                raise RenodeProtocolError(
                    "{} result boot_cycles[{}] must be an object".format(
                        result_label,
                        index,
                    )
                )
            validate_outcome(
                cycle.get("boot_outcome"),
                "boot_cycles[{}].boot_outcome".format(index),
            )

    if "multi_boot_analysis" in result and result["multi_boot_analysis"] is not None:
        analysis = result["multi_boot_analysis"]
        if not isinstance(analysis, dict):
            raise RenodeProtocolError(
                "{} result multi_boot_analysis must be an object".format(
                    result_label
                )
            )
        for field_name in ("initial_outcome", "final_outcome"):
            if field_name in analysis:
                validate_outcome(
                    analysis[field_name],
                    "multi_boot_analysis.{}".format(field_name),
                )
        if "outcomes_observed" in analysis:
            observed = analysis["outcomes_observed"]
            if not isinstance(observed, list):
                raise RenodeProtocolError(
                    "{} result multi_boot_analysis.outcomes_observed must be a list".format(
                        result_label
                    )
                )
            for index, outcome in enumerate(observed):
                validate_outcome(
                    outcome,
                    "multi_boot_analysis.outcomes_observed[{}]".format(index),
                )

    result.setdefault("fault_requested", int(expected_point))
    if expected_type is not None:
        expected = str(expected_type)
        observed_type = result.get("fault_type")
        if not _fault_type_semantically_matches(expected, observed_type, result):
            raise RenodeProtocolError(
                "{} fault type mismatch: expected {!r}, received {!r}".format(
                    result_label, expected, observed_type
                )
            )
        if str(observed_type) != expected:
            result.setdefault("fault_observed_type", observed_type)
        result["fault_requested_type"] = expected
        result["fault_type"] = expected
    return result


def _validate_batch_results(
    results: Any,
    fault_points: List[int],
    fault_types_list: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Validate result cardinality and positional request identity."""
    if not isinstance(results, list):
        raise RenodeProtocolError(
            "batch result must be a list, got {}".format(type(results).__name__)
        )
    state_search_batch = (
        len(fault_points) == 1
        and fault_points == [0]
        and fault_types_list == ["rs"]
    )
    if not state_search_batch and len(results) != len(fault_points):
        raise RenodeProtocolError(
            "batch result cardinality mismatch: requested {} point(s), received {}"
            .format(len(fault_points), len(results))
        )

    validated: List[Dict[str, Any]] = []
    if state_search_batch and not results:
        raise RenodeProtocolError(
            "recovery state search returned no evaluated persistent states"
        )
    result_requests = (
        [(result, 0, "rs") for result in results]
        if state_search_batch
        else [
            (
                result,
                expected_point,
                str(fault_types_list[idx]) if fault_types_list is not None else "w",
            )
            for idx, (result, expected_point) in enumerate(zip(results, fault_points))
        ]
    )
    for idx, (result, expected_point, expected_type) in enumerate(result_requests):
        validated.append(
            _validate_result_identity(
                result,
                expected_point=expected_point,
                expected_type=expected_type,
                result_label="batch result {}".format(idx),
            )
        )
    return validated


def without_recovery_symbols(robot_vars):
    """Keep recovery function data out of calibration and idle sessions."""
    return [
        value for value in robot_vars
        if str(value).partition(":")[0].strip().upper()
        not in ("RECOVERY_SYMBOLS_B64", "RECOVERY_SYMBOLS_FILE")
    ]


def run_single_point(
    repo_root: Path,
    renode_test: str,
    robot_suite: str,
    profile: ProfileConfig,
    fault_at: int,
    robot_vars: List[str],
    work_dir: Path,
    renode_remote_server_dir: str,
    is_control: bool = False,
    calibration: bool = False,
    keep_run_artifacts: bool = False,
    expected_fault_type: Optional[str] = None,
    control_budget_s: Optional[float] = None,
) -> Dict[str, Any]:
    """Run a single fault point (or calibration) via renode-test."""
    if calibration:
        robot_vars = without_recovery_symbols(robot_vars)
        robot_vars = [
            value for value in robot_vars
            if str(value).partition(":")[0].strip().upper()
            not in ("PHASE2_STATE_SEARCH_B64", "PHASE2_STATE_SEARCH_FILE", "CHAIN_CORPUS_FILE")
        ]
    label = "calibration" if calibration else ("control" if is_control else "fault_{}".format(fault_at))
    point_dir = work_dir / "{}_{}".format(profile.name, label)
    point_dir.mkdir(parents=True, exist_ok=True)

    result_file = point_dir / "result.json"
    # point_dir is reused across calls with the same label; drop any stale
    # read-fault sidecar so a failed run can't leave the previous run's
    # accounting to be picked up (mirrors run_batch).
    stale_sidecar = Path(str(result_file) + ".read_fault_summary.json")
    for stale_path in (result_file, stale_sidecar):
        try:
            stale_path.unlink()
        except FileNotFoundError:
            pass
    rf_results = point_dir / "robot"
    temp_root = point_dir / ".tmp"
    bundle_dir = work_dir / ".dotnet_bundle"
    renode_config = work_dir / "renode.config"
    bundle_dir.mkdir(parents=True, exist_ok=True)

    point_fault_at = -1 if is_control else fault_at
    trace_file = point_dir / "trace.csv" if calibration else None
    erase_trace_file = point_dir / "erase_trace.csv" if calibration else None
    trace_file_bin = point_dir / "trace.bin" if calibration else None
    erase_trace_file_bin = point_dir / "erase_trace.bin" if calibration else None

    # Calibration can take much longer than 2 minutes for large swap operations
    # (e.g. MCUboot HEAD 448KB swap-move). Give it 15 minutes.
    single_point_timeout_m = 15 if calibration else 2
    env = prepare_run_environment(os.environ.copy(), bundle_dir, temp_root)
    profile_timeout_m = profile_robot_timeout_minutes(profile)
    phase_count = 2 if calibration else 1 + int(getattr(getattr(profile, "fault_sweep", None), "boot_cycles", 1) or 1)
    wear = getattr(getattr(profile, "memory", None), "flash_wear", None)
    if is_control and not calibration and wear and wear["cycles"] > 1:
        phase_count = 2 * wear["cycles"]
        profile_timeout_m = 2 + phase_count * max(2, profile_timeout_m or 0)
    profile_timeout_m = max(profile_timeout_m or 0, timed_suite_minutes(robot_vars, phase_count)) or None
    if not calibration and not is_control:
        skip_budget_s = instruction_skip_batch_budget_seconds(
            profile, [expected_fault_type or (
                'i' if 'instruction_skip' in getattr(profile.fault_sweep, 'fault_types', ()) else 'w'
            )],
        )
        if skip_budget_s:
            profile_timeout_m = max(profile_timeout_m or 0, int(math.ceil((120 + skip_budget_s) / 60.0)))
    if profile_timeout_m is not None:
        single_point_timeout_m = max(single_point_timeout_m, profile_timeout_m)
    robot_timeout_override_m = parse_renode_robot_timeout_minutes(env)
    if robot_timeout_override_m is not None:
        single_point_timeout_m = max(single_point_timeout_m, robot_timeout_override_m)

    explicit_point_budget = configured_renode_point_budget(env)
    effective_control_budget: Optional[float] = None
    if is_control and not calibration:
        effective_control_budget = (
            float(control_budget_s)
            if control_budget_s is not None
            else configured_renode_control_budget(env)
        )
        if (
            effective_control_budget is not None
            and not any(str(v).startswith("POINT_BUDGET_S:") for v in robot_vars)
        ):
            extra_budget_vars = ["POINT_BUDGET_S:{}".format(effective_control_budget)]
            if not any(str(v).startswith("POINT_BUDGET_LABEL:") for v in robot_vars):
                extra_budget_vars.append("POINT_BUDGET_LABEL:control_budget")
            robot_vars = merge_robot_vars(robot_vars, extra_budget_vars)
    elif (
        not calibration
        and explicit_point_budget is not None
        and not any(str(v).startswith("POINT_BUDGET_S:") for v in robot_vars)
    ):
        robot_vars = merge_robot_vars(
            robot_vars, ["POINT_BUDGET_S:{}".format(explicit_point_budget)]
        )
    robot_vars = attach_peripheral_compile_vars(
        robot_vars, profile, repo_root, work_dir, env=env
    )
    robot_vars = externalize_large_runtime_payloads(robot_vars, point_dir, input_root=repo_root)

    cmd = [
        renode_test,
        "--renode-config", str(renode_config),
        robot_suite,
        "--results-dir", str(rf_results),
        "--variable", "FAULT_AT:{}".format(point_fault_at),
        "--variable", "RESULT_FILE:{}".format(result_file),
        "--variable", "CALIBRATION_MODE:{}".format("true" if calibration else "false"),
        "--variable", "TRACE_FILE:{}".format(trace_file or ""),
        "--variable", "ERASE_TRACE_FILE:{}".format(erase_trace_file or ""),
        "--variable", "TRACE_FILE_BIN:{}".format(trace_file_bin or ""),
        "--variable", "ERASE_TRACE_FILE_BIN:{}".format(erase_trace_file_bin or ""),
        "--variable", "TEST_TIMEOUT:{} minutes".format(single_point_timeout_m),
        "--variable", "HOST_LAUNCH_EPOCH_S:{:.6f}".format(time.time()),
    ]
    if renode_remote_server_dir:
        cmd.extend(["--robot-framework-remote-server-full-directory", renode_remote_server_dir])

    for rv in robot_vars:
        cmd.extend(["--variable", rv])

    cmd = prepare_renode_command(renode_test, cmd, repo_root, env)
    timeout_s = parse_renode_point_timeout(env)
    if calibration and timeout_s is not None:
        timeout_s = max(timeout_s, 900.0)
    elif is_control and timeout_s is not None:
        control_floor_s = 600.0
        if effective_control_budget is not None:
            control_floor_s = max(control_floor_s, float(effective_control_budget) + 60.0)
        timeout_s = max(timeout_s, control_floor_s)
    if profile_timeout_m is not None:
        profile_timeout_s = float(profile_timeout_m) * 60.0
        timeout_s = (
            profile_timeout_s
            if timeout_s is None
            else max(timeout_s, profile_timeout_s)
        )
    if robot_timeout_override_m is not None:
        robot_timeout_s = float(robot_timeout_override_m) * 60.0
        timeout_s = (
            robot_timeout_s
            if timeout_s is None
            else max(timeout_s, robot_timeout_s)
        )
    process_timeout_s = _renode_process_timeout(timeout_s)

    runner_failure_path(result_file).unlink(missing_ok=True)
    run_succeeded = False
    try:
        try:
            proc = run_renode_subprocess(
                cmd,
                cwd=str(repo_root),
                env=env,
                timeout_s=process_timeout_s,
            )
        except subprocess.TimeoutExpired as exc:
            out = _relative_tool_diagnostic(exc.stdout or "")
            err = _relative_tool_diagnostic(exc.stderr or "")
            raise RenodeTimeoutError(
                "renode-test timed out for {} fault_at={} after {}s\nSTDOUT:\n{}\nSTDERR:\n{}\n"
                "Adjust with OTA_RENODE_POINT_TIMEOUT_S (seconds; <=0 disables timeout).".format(
                    label, fault_at, process_timeout_s, out, err
                )
            )

        if proc.returncode != 0:
            if getattr(proc, "oom_kill_detected", False):
                delta = int(getattr(proc, "oom_kill_delta", 1) or 1)
                raise RenodeOomKillError(
                    format_oom_kill_error(
                        context="during {} fault_at={}".format(label, fault_at),
                        returncode=proc.returncode,
                        oom_kill_delta=delta,
                        num_workers=1,
                        tail_logs="STDOUT:\n{}\nSTDERR:\n{}".format(
                            _relative_tool_diagnostic(proc.stdout),
                            _relative_tool_diagnostic(proc.stderr),
                        ),
                    ),
                    returncode=proc.returncode,
                    oom_kill_delta=delta,
                    num_workers=1,
                )
            rf_summary = format_robot_failure_summary(
                rf_results,
                include_resc=_include_resc_diagnostics(),
            )
            rf_block = (rf_summary + "\n") if rf_summary else ""
            failure = _read_runner_failure(result_file)
            error_class = (RenodeTimeoutError if failure and failure['kind'] == 'timeout'
                           else RenodeCommandError if failure
                           else RenodeRunnerError)
            err_exc = error_class(
                "renode-test failed for {} fault_at={}\n{}STDOUT:\n{}\nSTDERR:\n{}".format(
                    label, fault_at, rf_block + (str(failure['error']) + '\n' if failure else ''), _format_failure_stream(proc.stdout),
                    _format_failure_stream(proc.stderr),
                )
            )
            setattr(err_exc, "returncode", proc.returncode)
            if isinstance(err_exc, RenodeCommandError) and not (is_control or calibration):
                types = [expected_fault_type or 'w']
                return retain_command_failure(_synthetic_failed_batch_results(
                    fault_points=[fault_at], fault_types_list=types,
                    error=_relative_tool_diagnostic(str(err_exc)), timeout=False,
                    error_kind='runner_error',
                ), err_exc, [fault_at], types)[0]
            raise err_exc

        if not result_file.exists():
            raise RuntimeError("Run did not produce {}".format(result_file))

        result = json.loads(result_file.read_text(encoding="utf-8"))
        if calibration:
            if not isinstance(result, dict):
                raise RenodeProtocolError(
                    "calibration result must be an object, got {}".format(
                        type(result).__name__
                    )
                )
            proc_peak_rss = getattr(proc, "peak_rss_bytes", None)
            if (
                isinstance(proc_peak_rss, int)
                and not isinstance(proc_peak_rss, bool)
                and proc_peak_rss > 0
            ):
                result["calibration_peak_rss_bytes"] = int(proc_peak_rss)
        else:
            result = _validate_result_identity(
                result,
                expected_point=point_fault_at,
                expected_type=(
                    "control" if is_control else expected_fault_type
                ),
                expected_control=is_control,
                result_label=label,
            )
        # Stamp the per-run read-fault sidecar onto the result so the audit
        # summary can aggregate single-point runs the same as batch runs.
        sidecar = Path(str(result_file) + ".read_fault_summary.json")
        if sidecar.exists() and isinstance(result, dict):
            try:
                payload = json.loads(sidecar.read_text(encoding="utf-8"))
            except Exception:
                payload = None
            if payload:
                result.setdefault("read_fault_summary", payload)
        run_succeeded = True
        return result
    finally:
        if not keep_run_artifacts and run_succeeded and rf_results.exists():
            shutil.rmtree(rf_results, ignore_errors=True)
        if temp_root.exists():
            shutil.rmtree(temp_root, ignore_errors=True)


@dataclasses.dataclass
class CalibrationResult:
    total_writes: int
    total_erases: int
    trace_file: Optional[str]
    erase_trace_file: Optional[str]
    trace_file_bin: Optional[str]
    erase_trace_file_bin: Optional[str]
    program_trace_file: Optional[str] = None
    calibration_exec_hash: Optional[str] = None
    calibration_matched_image: Optional[str] = None
    calibration_boot_outcome: Optional[str] = None
    stop_reason: Optional[str] = None
    emulated_s: Optional[float] = None
    elapsed_s: Optional[float] = None
    pc: Optional[str] = None
    executed_instructions: Optional[int] = None
    wall_time_breakdown: Optional[Dict[str, Any]] = None
    boot_time_breakdown: Optional[Dict[str, Any]] = None
    setup_writes: int = 0
    total_i2c_transactions: int = 0
    total_otp_blows: int = 0
    barrier_audit: Optional[Dict[str, Any]] = None
    peak_rss_bytes: Optional[int] = None
    notices: Optional[Dict[str, Any]] = None
    writeback_capacity: Optional[int] = None
    calibration_capped: bool = False


def validate_barrier_audit(value: Any) -> Optional[Dict[str, Any]]:
    """Validate and normalize one writeback calibration barrier diagnostic."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError("barrier audit must be an object or null")
    if set(value) == {"error"}:
        error = value["error"]
        if not isinstance(error, str) or not error.strip() or len(error) > 4096:
            raise ValueError("barrier audit error must be a bounded non-empty string")
        return {"error": error}

    required = {
        "total_phases",
        "phases",
        "total_barrier_events",
        "missing_barriers",
        "verdict",
    }
    if set(value) != required:
        raise ValueError("barrier audit fields are invalid")

    def count(container: Dict[str, Any], name: str) -> int:
        result = container.get(name)
        if (
            not isinstance(result, int)
            or isinstance(result, bool)
            or result < 0
            or result > 100_000_000
        ):
            raise ValueError(
                "barrier audit {} must be a bounded non-negative integer".format(
                    name
                )
            )
        return result

    phases_raw = value["phases"]
    if not isinstance(phases_raw, list):
        raise ValueError("barrier audit phases must be a list")
    phases: List[Dict[str, Any]] = []
    for index, phase_raw in enumerate(phases_raw):
        if not isinstance(phase_raw, dict) or set(phase_raw) != {
            "domain",
            "start_write",
            "end_write",
            "write_count",
            "barrier_at_end",
        }:
            raise ValueError("barrier audit phase {} fields are invalid".format(index))
        domain = phase_raw["domain"]
        if not isinstance(domain, str) or not domain or len(domain) > 256:
            raise ValueError("barrier audit phase {} domain is invalid".format(index))
        start_write = count(phase_raw, "start_write")
        end_write = count(phase_raw, "end_write")
        write_count = count(phase_raw, "write_count")
        barrier_at_end = phase_raw["barrier_at_end"]
        if end_write < start_write or write_count <= 0:
            raise ValueError("barrier audit phase {} range is invalid".format(index))
        if not isinstance(barrier_at_end, bool):
            raise ValueError(
                "barrier audit phase {} barrier_at_end must be boolean".format(
                    index
                )
            )
        phases.append(
            {
                "domain": domain,
                "start_write": start_write,
                "end_write": end_write,
                "write_count": write_count,
                "barrier_at_end": barrier_at_end,
            }
        )

    total_phases = count(value, "total_phases")
    total_barrier_events = count(value, "total_barrier_events")
    missing_barriers = count(value, "missing_barriers")
    if total_phases != len(phases):
        raise ValueError("barrier audit total_phases does not match phases")
    observed_missing = sum(1 for phase in phases if not phase["barrier_at_end"])
    if missing_barriers != observed_missing:
        raise ValueError("barrier audit missing_barriers does not match phases")
    expected_verdict = "ok" if missing_barriers == 0 else "missing_barriers"
    if value["verdict"] != expected_verdict:
        raise ValueError("barrier audit verdict does not match phases")
    return {
        "total_phases": total_phases,
        "phases": phases,
        "total_barrier_events": total_barrier_events,
        "missing_barriers": missing_barriers,
        "verdict": expected_verdict,
    }


def calibration_completed(
    stop_reason: Optional[str],
    expected_control_outcome: str = "success",
    total_writes: int = 0,
    total_erases: int = 0,
) -> bool:
    """Return whether a calibration stop reason represents a complete pass."""
    if not stop_reason:
        return False
    if stop_reason == "budget":
        # NVM activity proves only that an operation started.  It cannot prove
        # that an update, metadata transition, or direct-XIP boot completed.
        return False
    if any(stop_reason.startswith(prefix) for prefix in CALIBRATION_INCOMPLETE_PREFIXES):
        return False
    if stop_reason in {"no_boot_no_writes", "no_boot_settled_writes", "no_writes_brick", "vtor_captured_hardfault"}:
        return expected_control_outcome == "no_boot"
    if stop_reason == "post_reset_checks_unmet":
        return expected_control_outcome == "memory_checks_unmet"
    return True


def describe_zero_op_calibration(
    data: Dict[str, Any],
    stop_reason: Optional[str],
    expected_control_outcome: str,
) -> str:
    if expected_control_outcome == "no_boot":
        return "Calibration found 0 NVM operations (expected no_boot baseline)."
    if stop_reason and stop_reason.startswith("console_fatal("):
        signals = data.get("signals") if isinstance(data.get("signals"), dict) else {}
        fatal_pattern = str(signals.get("phase1_console_fatal_pattern") or "").strip()
        last_line = str(signals.get("phase1_console_last_line") or "").strip()
        details = fatal_pattern or stop_reason
        if last_line:
            details = "{}; last_console_line={!r}".format(details, last_line)
        return (
            "WARNING: Calibration found 0 NVM operations because the bootloader "
            "hit a fatal console-detected stop before any flash activity ({}) . "
            "Treat this as a control-path failure or geometry/platform mismatch, "
            "not a stateless/XIP updater."
        ).format(details)
    return (
        "WARNING: Calibration found 0 NVM operations — no flash writes or erases "
        "were recorded by the configured flash_backend. Common causes: "
        "flash_backend does not record this bootloader's writes, no update was "
        "triggered (missing/misplaced staging image or update_trigger), or "
        "bootloader.entry is wrong. No fault points to test."
    )


def build_calibration_result(
    profile: ProfileConfig,
    data: Dict[str, Any],
    *,
    peak_rss_bytes: Optional[int] = None,
) -> CalibrationResult:
    """Validate raw calibration JSON output and construct a CalibrationResult."""
    total_writes = int(data.get("total_writes", 0))
    writeback_capacity = data.get("writeback_capacity")
    if writeback_capacity is not None and (
        type(writeback_capacity) is not int or writeback_capacity < 0
    ):
        raise ValueError("writeback_capacity must be a non-negative integer or null")
    total_erases = int(data.get("total_erases", 0))
    calibration_capped = data.get("calibration_capped", False)
    if type(calibration_capped) is not bool:
        raise ValueError("calibration_capped must be a boolean")
    validate_calibration_bound(profile, calibration_capped)
    count_only_writes = int(data.get("count_only_writes", total_writes))
    if (
        getattr(profile.fault_sweep, "max_writes", "auto") == "auto"
        and count_only_writes != total_writes
    ):
        raise RuntimeError(
            "fault_sweep.max_writes: auto requires the same operation count in "
            "count-only and traced calibration (count-only {}, traced {}). "
            "Use an explicit fault_sweep.max_writes integer for this controller "
            "or calibration mode.".format(count_only_writes, total_writes)
        )
    stop_reason = data.get("calibration_stop_reason")
    if not calibration_completed(stop_reason, profile.expect.control_outcome, total_writes, total_erases):
        limit_detail = ""
        if str(stop_reason or "").startswith("instruction_limit"):
            limit_value = data.get("instruction_limit")
            limit_source = data.get("instruction_limit_source") or "profile"
            limit_detail = (
                " fault_sweep.max_step_limit={} (source={})."
            ).format(limit_value, limit_source)
        raise RuntimeError(
            "Calibration did not complete cleanly (reason={!r}, writes={}, erases={}). "
            "Refusing to run a partial sweep.{}".format(
                stop_reason, total_writes, total_erases, limit_detail
            )
        )
    if total_writes <= 0 and total_erases <= 0:
        print(
            describe_zero_op_calibration(
                data=data,
                stop_reason=stop_reason,
                expected_control_outcome=profile.expect.control_outcome,
            ),
            file=sys.stderr,
        )
    cap = profile.fault_sweep.max_writes_cap
    if total_writes > cap:
        print(
            "WARNING: Calibration found {} writes; the fault plan will be capped to {}".format(
                total_writes, cap
            ),
            file=sys.stderr,
        )
    configured_stop_address = getattr(
        getattr(profile.fault_sweep, "calibration_stop", None),
        "address",
        None,
    )
    if (
        configured_stop_address is not None
        and stop_reason == "calibration_stop_success_criteria"
    ):
        print(
            "WARNING: Calibration stopped on success criteria before configured "
            "address 0x{:08X} was reached; the operation count may be incomplete.".format(
                int(configured_stop_address)
            ),
            file=sys.stderr,
        )
    calibration = CalibrationResult(
        total_writes=total_writes,
        calibration_capped=calibration_capped,
        writeback_capacity=writeback_capacity,
        total_erases=total_erases,
        trace_file=data.get("trace_file"),
        erase_trace_file=data.get("erase_trace_file"),
        trace_file_bin=data.get("trace_file_bin"),
        erase_trace_file_bin=data.get("erase_trace_file_bin"),
        program_trace_file=data.get("program_trace_file"),
        calibration_exec_hash=data.get("calibration_exec_hash"),
        calibration_matched_image=data.get("calibration_matched_image"),
        calibration_boot_outcome=data.get("calibration_boot_outcome"),
        stop_reason=stop_reason,
        emulated_s=data.get("calibration_emulated_s"),
        elapsed_s=data.get("calibration_elapsed_s"),
        pc=data.get("calibration_pc"),
        executed_instructions=data.get("calibration_executed_instructions"),
        wall_time_breakdown=data.get("calibration_wall_time_breakdown"),
        boot_time_breakdown=data.get("boot_time_breakdown"),
        setup_writes=int(data.get("setup_writes", 0)),
        total_i2c_transactions=int(data.get("total_i2c_transactions", 0)),
        total_otp_blows=int(data.get("total_otp_blows", 0)),
        barrier_audit=validate_barrier_audit(data.get("barrier_audit")),
        notices=data.get("notices"),
        peak_rss_bytes=(
            int(peak_rss_bytes)
            if (
                isinstance(peak_rss_bytes, int)
                and not isinstance(peak_rss_bytes, bool)
                and peak_rss_bytes > 0
            )
            else (
                int(data["calibration_peak_rss_bytes"])
                if (
                    isinstance(data.get("calibration_peak_rss_bytes"), int)
                    and not isinstance(data.get("calibration_peak_rss_bytes"), bool)
                    and int(data["calibration_peak_rss_bytes"]) > 0
                )
                else None
            )
        ),
    )

    return calibration


def validate_calibration_bound(profile: ProfileConfig, calibration_capped: bool) -> None:
    """Refuse automatic bounds explicitly cut short by their safety cap."""
    if (
        getattr(profile.fault_sweep, "max_writes", None) == "auto"
        and calibration_capped
    ):
        raise RuntimeError(
            "fault_sweep.max_writes: auto calibration exceeded or was truncated "
            "by fault_sweep.max_writes_cap={}. Raise fault_sweep.max_writes_cap "
            "and recalibrate, or use an explicit fault_sweep.max_writes integer."
            .format(profile.fault_sweep.max_writes_cap)
        )


def run_calibration(
    repo_root: Path,
    renode_test: str,
    robot_suite: str,
    profile: ProfileConfig,
    robot_vars: List[str],
    work_dir: Path,
    renode_remote_server_dir: str,
    keep_run_artifacts: bool = False,
) -> CalibrationResult:
    """Run calibration to discover total NVM writes and erases during a clean update."""
    data = run_single_point(
        repo_root=repo_root,
        renode_test=renode_test,
        robot_suite=robot_suite,
        profile=profile,
        fault_at=0,  # ignored in calibration
        robot_vars=robot_vars,
        work_dir=work_dir,
        renode_remote_server_dir=renode_remote_server_dir,
        calibration=True,
        keep_run_artifacts=keep_run_artifacts,
    )
    return build_calibration_result(profile, data)


def run_batch(
    repo_root: Path,
    renode_test: str,
    robot_suite: str,
    profile: ProfileConfig,
    fault_points: List[int],
    robot_vars: List[str],
    work_dir: Path,
    renode_remote_server_dir: str,
    trace_file: Optional[str] = None,
    program_trace_file: Optional[str] = None,
    erase_trace_file: Optional[str] = None,
    trace_file_bin: Optional[str] = None,
    erase_trace_file_bin: Optional[str] = None,
    fault_types_list: Optional[List[str]] = None,
    bundle_dir: Optional[Path] = None,
    keep_run_artifacts: bool = False,
    deadline_monotonic: Optional[float] = None,
    deadline_reserve_s: float = 0.0,
    max_timeout_s: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """Run multiple fault points in a single Renode session (batch mode).

    fault_types_list: parallel list of fault types per fault point.
    """
    batch_dir = work_dir / "{}_batch".format(profile.name)
    batch_dir.mkdir(parents=True, exist_ok=True)

    result_file = batch_dir / "result.json"
    state_search_batch = fault_types_list == ["rs"]
    search_progress = batch_dir / "state_search_progress.json"
    # The batch dir is reused across batches and the harness only (re)writes
    # the read-fault sidecar on a successful run. Remove any stale sidecar up
    # front so a failed run cannot leave the previous batch's accounting to be
    # picked up and double-counted against this batch's results.
    stale_sidecar = Path(str(result_file) + ".read_fault_summary.json")
    for stale_path in (result_file, stale_sidecar, search_progress):
        try:
            stale_path.unlink()
        except FileNotFoundError:
            pass
    rf_results = batch_dir / "robot"
    temp_root = batch_dir / ".tmp"
    bundle_dir = bundle_dir or (work_dir / ".dotnet_bundle")
    renode_config = work_dir / "renode.config"
    bundle_dir.mkdir(parents=True, exist_ok=True)

    csv = ",".join(str(fp) for fp in fault_points)
    ft_csv = ",".join(fault_types_list) if fault_types_list else ""

    # Determine fault_types mode for the .resc.
    erase_types = {'e', 'a'}
    write_types = {'w', 'b', 's', 'g', 'x', 'd', 'l', 'r', 't', 'k'}

    has_erase = bool(
        fault_types_list
        and any(_base_fault_type_code(ft) in erase_types for ft in fault_types_list)
    )
    has_write = bool(
        fault_types_list
        and any(_base_fault_type_code(ft) in write_types for ft in fault_types_list)
    )
    if has_erase and has_write:
        fault_types_mode = "both"
    elif has_erase:
        fault_types_mode = "erase"
    else:
        fault_types_mode = "write"

    trace_replay_batch = _is_trace_replay_batch(
        trace_file=trace_file,
        trace_file_bin=trace_file_bin,
        program_trace_file=program_trace_file,
        fault_types_list=fault_types_list,
    )
    estimated_s = _estimate_batch_runtime_seconds(
        profile=profile,
        fault_points=fault_points,
        fault_types_list=fault_types_list,
        trace_replay=trace_replay_batch,
    )
    robot_test_timeout_s = max(120, 120 + estimated_s)
    skip_budget_s = instruction_skip_batch_budget_seconds(profile, fault_types_list)
    robot_test_timeout_s = max(robot_test_timeout_s, 120.0 + skip_budget_s)
    # A batch containing a small number of points can otherwise receive a
    # shorter Robot/renode-test budget than the same profile's healthy single
    # point.  Keep the outer suite timeout at least as long as the profile's
    # configured execute budget (the same floor used by run_single_point()).
    profile_timeout_m = profile_robot_timeout_minutes(
        profile, include_state_search=not state_search_batch
    )
    phase_count = len(fault_points) * (2 + int(getattr(getattr(profile, "fault_sweep", None), "boot_cycles", 1) or 1))
    profile_timeout_m = max(profile_timeout_m or 0, timed_suite_minutes(robot_vars, phase_count)) or None
    if profile_timeout_m is not None:
        robot_test_timeout_s = max(
            robot_test_timeout_s,
            float(profile_timeout_m) * 60.0,
        )
    if getattr(profile, "has_update_sequence", False):
        # Multi-phase clean baselines add significant fixed overhead before the
        # fault points run. Keep a higher floor so healthy batches do not trip
        # Robot's per-suite timeout and recursively split.
        robot_test_timeout_s = max(robot_test_timeout_s, 600.0)
    robot_test_timeout_m = max(2, (int(robot_test_timeout_s) + 59) // 60)
    env = prepare_run_environment(os.environ.copy(), bundle_dir, temp_root)
    robot_timeout_override_m = parse_renode_robot_timeout_minutes(env)
    if robot_timeout_override_m is not None:
        robot_test_timeout_m = max(robot_test_timeout_m, robot_timeout_override_m)
    per_point_timeout = parse_renode_point_timeout(env)
    if per_point_timeout is not None and len(fault_points) == 1:
        # Fallback-isolated one-point batches use the subprocess guard below.
        # Keep Robot's in-suite timeout at least that long, or Robot can abort
        # first and force a synthetic timeout even though the execute-mode
        # harness still had runner budget remaining.
        process_guard_s = _renode_process_timeout(per_point_timeout)
        robot_test_timeout_m = max(
            robot_test_timeout_m,
            int(math.ceil(float(process_guard_s) / 60.0)),
        )

    test_timeout = "{} minutes".format(robot_test_timeout_m)
    deadline_cap_s: Optional[float] = None
    rem_s = remaining_deadline_seconds(
        deadline_monotonic, reserve_s=deadline_reserve_s
    )
    for candidate_cap in (max_timeout_s, rem_s):
        if candidate_cap is not None:
            val = float(candidate_cap)
            deadline_cap_s = val if deadline_cap_s is None else min(deadline_cap_s, val)
    if deadline_cap_s is not None:
        if deadline_cap_s <= 0.0:
            raise RenodeTimeoutError(
                "shared sweep wall-clock deadline exhausted before starting batch "
                "({} requested runtime plan entries)".format(len(fault_points))
            )
        clamped_robot_s = min(float(robot_test_timeout_m) * 60.0, deadline_cap_s)
        if clamped_robot_s < 60.0:
            test_timeout = "{} seconds".format(max(1, int(math.ceil(clamped_robot_s))))
        else:
            test_timeout = "{} minutes".format(max(1, int(math.ceil(clamped_robot_s / 60.0))))
    checkpoint = partial = None
    if state_search_batch:
        # The worker renews this separate guard around operations. Robot's
        # blocking remote keyword cannot change its own timeout mid-search.
        search_guard_s = robot_test_timeout_m * 60.0
        if deadline_cap_s is not None:
            search_guard_s = min(search_guard_s, deadline_cap_s)
        test_timeout = "NONE"
        robot_vars = merge_robot_vars(
            [var for var in robot_vars if not var.startswith("TEST_TIMEOUT:")],
            ["STATE_SEARCH_GUARD_TIMEOUT_S:{}".format(search_guard_s)],
        )
        variables = dict(var.split(":", 1) for var in robot_vars)
        if variables.get("STATE_SEARCH_CHECKPOINT"):
            checkpoint = Path(variables["STATE_SEARCH_CHECKPOINT"])
        if variables.get("STATE_SEARCH_PARTIAL_REPORT"):
            partial = Path(variables["STATE_SEARCH_PARTIAL_REPORT"])
        had_checkpoint = checkpoint is not None and checkpoint.exists()
    explicit_point_budget = configured_renode_point_budget(env)
    if (
        explicit_point_budget is not None
        and not any(str(v).startswith("POINT_BUDGET_S:") for v in robot_vars)
    ):
        robot_vars = merge_robot_vars(
            robot_vars, ["POINT_BUDGET_S:{}".format(explicit_point_budget)]
        )
    robot_vars = attach_peripheral_compile_vars(
        robot_vars, profile, repo_root, work_dir, env=env
    )
    robot_vars = externalize_large_runtime_payloads(robot_vars, batch_dir, input_root=repo_root)
    cmd = [
        renode_test,
        "--renode-config", str(renode_config),
        robot_suite,
        "--results-dir", str(rf_results),
        "--variable", "FAULT_POINTS_CSV:{}".format(csv),
        "--variable", "FAULT_AT:0",
        "--variable", "RESULT_FILE:{}".format(result_file),
        "--variable", "CALIBRATION_MODE:false",
        "--variable", "TRACE_FILE:{}".format(trace_file or ""),
        "--variable", "PROGRAM_TRACE_FILE:{}".format(program_trace_file or ""),
        "--variable", "ERASE_TRACE_FILE:{}".format(erase_trace_file or ""),
        "--variable", "TRACE_FILE_BIN:{}".format(trace_file_bin or ""),
        "--variable", "ERASE_TRACE_FILE_BIN:{}".format(erase_trace_file_bin or ""),
        "--variable", "FAULT_TYPES:{}".format(fault_types_mode),
        "--variable", "FAULT_TYPE_CSV:{}".format(ft_csv),
        "--variable", "TEST_TIMEOUT:{}".format(test_timeout),
        "--variable", "HOST_LAUNCH_EPOCH_S:{:.6f}".format(time.time()),
    ]
    if renode_remote_server_dir:
        cmd.extend(["--robot-framework-remote-server-full-directory", renode_remote_server_dir])

    for rv in robot_vars:
        cmd.extend(["--variable", rv])

    cmd = prepare_renode_command(renode_test, cmd, repo_root, env)
    # Scale batch timeout by fault point values, not just count.
    # Execute-mode late fault points (fp=10000+) need long Phase 1
    # emulation — 4s/point is fine for trace replay but way too low
    # for execute-mode where each point must emulate up to fp writes.
    if per_point_timeout is not None:
        if len(fault_points) == 1:
            # Once fallback has isolated a batch to one point, use the same
            # tight wall-time budget as run_single_point() instead of the bulk
            # batch floor. This keeps isolated instruction-skip retries from
            # waiting 120s+ when the caller explicitly requested a lower per-
            # point timeout (e.g. OTA_RENODE_POINT_TIMEOUT_S=40).
            timeout_s = per_point_timeout
        else:
            # Estimate per-point cost: base 2s + 0.012s per fault_at value.
            # 0.012 matches measured ~160s for fp=13000 execute-mode points.
            # instruction_skip uses flat cost (addresses, not write indices).
            timeout_s = min(
                7200.0,  # 2h hard cap to prevent overflow
                max(per_point_timeout, 120.0 + estimated_s),
            )
            if getattr(profile, "has_update_sequence", False):
                timeout_s = min(7200.0, max(timeout_s, 600.0))
        if profile_timeout_m is not None:
            # Keep the subprocess guard at least as long as the profile
            # budget represented by the Robot TEST_TIMEOUT variable. Without
            # this floor, the default 300-second point budget becomes a
            # 450-second process guard while a 10-minute healthy profile run
            # is still active.
            timeout_s = max(timeout_s, float(profile_timeout_m) * 60.0)
    else:
        timeout_s = None
    process_timeout_s = _renode_process_timeout(timeout_s)
    if skip_budget_s and process_timeout_s is not None:
        process_timeout_s = max(float(process_timeout_s), 120.0 + skip_budget_s)
    if deadline_cap_s is not None:
        process_timeout_s = (
            min(float(process_timeout_s), deadline_cap_s)
            if process_timeout_s is not None
            else deadline_cap_s
        )
    guard_options = {}
    if state_search_batch:
        process_timeout_s = search_guard_s
        guard_options["progress_file"] = search_progress

    runner_failure_path(result_file).unlink(missing_ok=True)
    batch_ck_file = batch_checkpoint_path(result_file)
    if batch_ck_file.exists():
        try:
            batch_ck_file.unlink()
        except OSError:
            pass

    batch_succeeded = False
    try:
        try:
            proc = run_renode_subprocess(
                cmd,
                cwd=str(repo_root),
                env=env,
                timeout_s=process_timeout_s,
                **guard_options,
            )
        except subprocess.TimeoutExpired as exc:
            out = _relative_tool_diagnostic(exc.stdout or "")
            err = _relative_tool_diagnostic(exc.stderr or "")
            complete_rows = load_complete_batch_result_file(
                result_file,
                fault_points,
                expected_fault_types=fault_types_list,
            )
            if complete_rows is not None:
                if state_search_batch and complete_rows and isinstance(complete_rows[0], dict):
                    summary = complete_rows[0].get("recovery_state_search_summary")
                    if summary and summary.get("stopped_reason") in (
                        "complete", "max_wall_time_s", "max_new_states", "coverage_plateau",
                    ):
                        if partial is not None:
                            partial.unlink(missing_ok=True)
                        if summary.get("complete") and checkpoint is not None and checkpoint.exists():
                            if had_checkpoint:
                                checkpoint.unlink(missing_ok=True)
                return complete_rows
            partial_rows = load_partial_batch_checkpoint(
                result_file,
                fault_points,
                expected_fault_types=fault_types_list,
            )
            raise RenodeTimeoutError(
                "renode-test batch timed out after {}s "
                "({} requested runtime plan entries)\nSTDOUT:\n{}\nSTDERR:\n{}\n"
                "Adjust with OTA_RENODE_POINT_TIMEOUT_S (seconds; <=0 disables timeout).".format(
                    exc.timeout, len(fault_points), out, err
                ),
                partial_results=partial_rows or None,
            )

        if proc.returncode != 0:
            if getattr(proc, "oom_kill_detected", False):
                delta = int(getattr(proc, "oom_kill_delta", 1) or 1)
                raise RenodeOomKillError(
                    format_oom_kill_error(
                        context="during batch ({} point(s))".format(len(fault_points)),
                        returncode=proc.returncode,
                        oom_kill_delta=delta,
                        tail_logs="STDOUT:\n{}\nSTDERR:\n{}".format(
                            _relative_tool_diagnostic(proc.stdout),
                            _relative_tool_diagnostic(proc.stderr),
                        ),
                    ),
                    returncode=proc.returncode,
                    oom_kill_delta=delta,
                )
            rf_summary = format_robot_failure_summary(
                rf_results,
                include_resc=_include_resc_diagnostics(),
            )
            rf_block = (rf_summary + "\n") if rf_summary else ""
            failure = _read_runner_failure(result_file)
            if failure and failure['kind'] == 'timeout':
                raise RenodeTimeoutError(
                    'Robot batch timed out during {}: {}'.format(failure['keyword'], failure['error']),
                    partial_results=load_partial_batch_checkpoint(
                        result_file, fault_points, expected_fault_types=fault_types_list) or None,
                )
            error_class = (RenodeCommandError if failure
                           else RenodeRunnerError)
            error = error_class(
                "renode-test batch failed\n{}STDOUT:\n{}\nSTDERR:\n{}".format(
                    rf_block + (str(failure['error']) + '\n' if failure else ''),
                    _format_failure_stream(proc.stdout),
                    _format_failure_stream(proc.stderr),
                )
            )
            if failure:
                error.partial_results = load_complete_batch_result_file(
                    result_file, fault_points, expected_fault_types=fault_types_list,
                ) or load_partial_batch_checkpoint(
                    result_file, fault_points, expected_fault_types=fault_types_list,
                )
            raise error

        if not result_file.exists():
            raise RuntimeError("Batch run did not produce {}".format(result_file))

        data = json.loads(result_file.read_text(encoding="utf-8"))
        results_list = data if isinstance(data, list) else [data]

        # Pick up the per-batch read-fault sidecar and stamp the
        # accounting onto the first result entry so downstream summary
        # builders can aggregate it without rereading the sidecar.
        sidecar = Path(str(result_file) + ".read_fault_summary.json")
        if sidecar.exists() and results_list:
            try:
                payload = json.loads(sidecar.read_text(encoding="utf-8"))
            except Exception:
                payload = None
            if payload and isinstance(results_list[0], dict):
                results_list[0].setdefault("read_fault_summary", payload)
        if state_search_batch and results_list and isinstance(results_list[0], dict):
            summary = results_list[0].get("recovery_state_search_summary")
            if summary and summary.get("stopped_reason") in (
                "complete", "max_wall_time_s", "max_new_states", "coverage_plateau",
            ):
                if partial is not None:
                    partial.unlink(missing_ok=True)
                if summary.get("complete") and checkpoint is not None and checkpoint.exists():
                    checkpoint.unlink(missing_ok=True)
        batch_succeeded = True
        return results_list
    finally:
        if not batch_succeeded and not keep_run_artifacts and rf_results.exists():
            failure_logs = work_dir / "failure_logs" / batch_dir.name
            for fname in ("robot_output.xml", "output.xml", "log.html", "report.html"):
                src = rf_results / fname
                if src.is_file():
                    try:
                        failure_logs.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src, failure_logs / fname)
                    except OSError:
                        pass
        if not keep_run_artifacts and rf_results.exists():
            shutil.rmtree(rf_results, ignore_errors=True)
        if temp_root.exists():
            shutil.rmtree(temp_root, ignore_errors=True)


def _group_fault_plan_by_type(
    fault_points: List[int],
    fault_types_list: Optional[List[str]],
) -> List[Tuple[str, List[int], Optional[List[str]]]]:
    """Group contiguous fault points that share the same base fault-type code."""
    if not fault_points:
        return []
    if not fault_types_list:
        return [("w", list(fault_points), None)]

    runs: List[Tuple[str, List[int], Optional[List[str]]]] = []
    for fp, ft in zip(fault_points, fault_types_list):
        base_ft = _base_fault_type_code(ft) or "w"
        if not runs or runs[-1][0] != base_ft:
            runs.append((base_ft, [fp], [ft]))
        else:
            runs[-1][1].append(fp)
            assert runs[-1][2] is not None
            runs[-1][2].append(ft)
    return runs


def _split_batch_plan(
    fault_points: List[int],
    fault_types_list: Optional[List[str]],
    max_batch_points: int,
    max_batch_points_by_type: Optional[Dict[str, int]] = None,
) -> List[Tuple[List[int], Optional[List[str]]]]:
    """Split fault points/types into batches without mixing base fault types."""
    if not fault_points:
        return [(fault_points, fault_types_list)]

    runs = _group_fault_plan_by_type(fault_points, fault_types_list)
    if len(runs) <= 1 and not max_batch_points_by_type:
        if max_batch_points <= 0 or len(fault_points) <= max_batch_points:
            return [(fault_points, fault_types_list)]

        plan: List[Tuple[List[int], Optional[List[str]]]] = []
        for i in range(0, len(fault_points), max_batch_points):
            chunk_points = fault_points[i:i + max_batch_points]
            chunk_types = (
                fault_types_list[i:i + max_batch_points]
                if fault_types_list
                else None
            )
            plan.append((chunk_points, chunk_types))
        return plan

    plan = []
    for base_ft, run_points, run_types in runs:
        run_limit = (
            max_batch_points_by_type.get(base_ft, max_batch_points)
            if max_batch_points_by_type
            else max_batch_points
        )
        if run_limit <= 0 or len(run_points) <= run_limit:
            plan.append((run_points, run_types))
            continue
        for i in range(0, len(run_points), run_limit):
            chunk_points = run_points[i:i + run_limit]
            chunk_types = (
                run_types[i:i + run_limit]
                if run_types
                else None
            )
            plan.append((chunk_points, chunk_types))
    return plan


def _run_batch_with_fallback(
    repo_root: Path,
    renode_test: str,
    robot_suite: str,
    profile: ProfileConfig,
    fault_points: List[int],
    robot_vars: List[str],
    work_dir: Path,
    renode_remote_server_dir: str,
    trace_file: Optional[str] = None,
    program_trace_file: Optional[str] = None,
    erase_trace_file: Optional[str] = None,
    trace_file_bin: Optional[str] = None,
    erase_trace_file_bin: Optional[str] = None,
    fault_types_list: Optional[List[str]] = None,
    bundle_dir: Optional[Path] = None,
    keep_run_artifacts: bool = False,
    _depth: int = 0,
    _fallback_root: Optional[Path] = None,
    deadline_monotonic: Optional[float] = None,
    deadline_reserve_s: float = 0.0,
    min_retry_budget_s: float = 0.0,
) -> List[Dict[str, Any]]:
    """Isolate failed points and preserve completed command failure evidence.

    Fallback directories are FLAT (all at _fallback_root level) to avoid
    deeply nested paths that exceed OS path length limits on macOS.
    Max recursion depth is 10 to prevent infinite spirals.  When
    ``deadline_monotonic`` is set, retry attempts are clamped to the remaining
    budget before ``deadline_reserve_s`` and bisection halts once insufficient
    budget remains.
    """
    _MAX_FALLBACK_DEPTH = 10
    min_budget = max(0.0, float(min_retry_budget_s))
    remaining_before_attempt = remaining_deadline_seconds(
        deadline_monotonic, reserve_s=deadline_reserve_s
    )
    if remaining_before_attempt is not None and remaining_before_attempt <= min_budget:
        _progress(
            "Shared sweep/retry deadline reached before retrying {} point(s) "
            "(fp {}..{}, remaining={:.2f}s); recording incomplete results.".format(
                len(fault_points),
                fault_points[0] if fault_points else 0,
                fault_points[-1] if fault_points else 0,
                max(0.0, remaining_before_attempt),
            )
        )
        return _synthetic_deadline_exceeded_results(
            fault_points=fault_points,
            fault_types_list=fault_types_list,
            context="retry wall-clock deadline",
            remaining_s=remaining_before_attempt,
        )
    try:
        if (
            fault_types_list is not None
            and len(fault_types_list) != len(fault_points)
        ):
            raise RenodeProtocolError(
                "fault type cardinality mismatch: {} point(s), {} type(s)".format(
                    len(fault_points), len(fault_types_list)
                )
            )
        deadline_call_kwargs: Dict[str, Any] = {}
        if deadline_monotonic is not None:
            deadline_call_kwargs["deadline_monotonic"] = deadline_monotonic
            deadline_call_kwargs["deadline_reserve_s"] = deadline_reserve_s
            deadline_call_kwargs["max_timeout_s"] = remaining_before_attempt
        results = run_batch(
            repo_root=repo_root,
            renode_test=renode_test,
            robot_suite=robot_suite,
            profile=profile,
            fault_points=fault_points,
            robot_vars=robot_vars,
            work_dir=work_dir,
            renode_remote_server_dir=renode_remote_server_dir,
            trace_file=trace_file,
            program_trace_file=program_trace_file,
            erase_trace_file=erase_trace_file,
            trace_file_bin=trace_file_bin,
            erase_trace_file_bin=erase_trace_file_bin,
            fault_types_list=fault_types_list,
            bundle_dir=bundle_dir,
            keep_run_artifacts=keep_run_artifacts,
            **deadline_call_kwargs,
        )
        results = _validate_batch_results(
            results,
            fault_points,
            fault_types_list=fault_types_list,
        )
        if len(fault_points) == 1:
            if _depth > 0:
                _progress("Fallback point {} complete.".format(fault_points[0]))
            else:
                _progress(
                    "Single-point batch {} complete.".format(fault_points[0])
                )
        return results
    except RenodeOomKillError:
        raise
    except Exception as exc:
        def finish(rows):
            return retain_command_failure(rows, exc, fault_points, fault_types_list)

        recovered_rows: List[Dict[str, Any]] = []
        raw_partial = getattr(exc, "partial_results", None)
        if (
            isinstance(raw_partial, list)
            and raw_partial
            and len(raw_partial) <= len(fault_points)
        ):
            try:
                recovered_rows = _validate_batch_results(
                    raw_partial,
                    fault_points[: len(raw_partial)],
                    fault_types_list=(
                        fault_types_list[: len(raw_partial)]
                        if fault_types_list is not None
                        else None
                    ),
                )
            except Exception:
                recovered_rows = []
        rem_fault_points = fault_points[len(recovered_rows) :]
        rem_fault_types = (
            fault_types_list[len(recovered_rows) :]
            if fault_types_list is not None
            else None
        )
        if recovered_rows and not rem_fault_points:
            return finish(recovered_rows)

        remaining_after_exc = remaining_deadline_seconds(
            deadline_monotonic, reserve_s=deadline_reserve_s
        )
        if (
            remaining_after_exc is not None
            and remaining_after_exc <= min_budget
            and (
                len(rem_fault_points) > 1
                or isinstance(exc, RenodeTimeoutError)
                or bool(recovered_rows)
            )
        ):
            _progress(
                "Shared sweep/retry deadline reached after failed attempt on {} point(s) "
                "(recovered {}, remaining fp {}..{}, remaining={:.2f}s); recording incomplete results.".format(
                    len(rem_fault_points),
                    len(recovered_rows),
                    rem_fault_points[0] if rem_fault_points else 0,
                    rem_fault_points[-1] if rem_fault_points else 0,
                    max(0.0, remaining_after_exc),
                )
            )
            return finish(recovered_rows + _synthetic_deadline_exceeded_results(
                fault_points=rem_fault_points,
                fault_types_list=rem_fault_types,
                context="retry wall-clock deadline",
                remaining_s=remaining_after_exc,
            ))
        if (
            (len(fault_points) <= 1 and len(rem_fault_points) <= 1)
            or _depth >= _MAX_FALLBACK_DEPTH
        ):
            error_text = str(exc)
            verified_timeout = isinstance(exc, RenodeTimeoutError)
            error_kind = (
                "wall_timeout"
                if verified_timeout
                else "protocol_error"
                if isinstance(exc, RenodeProtocolError)
                else "runner_error"
            )
            if len(rem_fault_points) <= 1:
                if verified_timeout:
                    _progress(
                        "Fallback point {} exceeded the verified wall timeout; recording an incomplete result. {}".format(
                            rem_fault_points[0], error_text
                        )
                    )
                else:
                    _progress(
                        "Fallback point {} failed after isolation; recording an infrastructure error. {}".format(
                            rem_fault_points[0], error_text
                        )
                    )
            if _depth >= _MAX_FALLBACK_DEPTH:
                _progress(
                    "Fallback depth limit ({}) reached for {} points (fp {}..{}); recording incomplete results. {}".format(
                        _MAX_FALLBACK_DEPTH, len(rem_fault_points),
                        rem_fault_points[0], rem_fault_points[-1],
                        error_text,
                    )
                )
            return finish(recovered_rows + _synthetic_failed_batch_results(
                fault_points=rem_fault_points,
                fault_types_list=rem_fault_types,
                error=_relative_tool_diagnostic(error_text),
                timeout=verified_timeout,
                error_kind=error_kind,
            ))
        if len(rem_fault_points) == 1:
            _progress(
                "Batch run failed after recovering {} point(s) (depth {}); "
                "retrying remaining point {} in isolation. {}".format(
                    len(recovered_rows),
                    _depth,
                    rem_fault_points[0],
                    exc,
                )
            )
            return finish(recovered_rows + _run_batch_with_fallback(
                repo_root=repo_root,
                renode_test=renode_test,
                robot_suite=robot_suite,
                profile=profile,
                fault_points=rem_fault_points,
                robot_vars=robot_vars,
                work_dir=work_dir,
                renode_remote_server_dir=renode_remote_server_dir,
                trace_file=trace_file,
                program_trace_file=program_trace_file,
                erase_trace_file=erase_trace_file,
                trace_file_bin=trace_file_bin,
                erase_trace_file_bin=erase_trace_file_bin,
                fault_types_list=rem_fault_types,
                bundle_dir=bundle_dir,
                keep_run_artifacts=keep_run_artifacts,
                _depth=_depth + 1,
                deadline_monotonic=deadline_monotonic,
                deadline_reserve_s=deadline_reserve_s,
                min_retry_budget_s=min_retry_budget_s,
            ))
        mid = max(1, len(rem_fault_points) // 2)
        left_points = rem_fault_points[:mid]
        right_points = rem_fault_points[mid:]
        left_types = rem_fault_types[:mid] if rem_fault_types else None
        right_types = rem_fault_types[mid:] if rem_fault_types else None
        _progress(
            "Batch run failed (depth {}); retrying sub-batches ({} -> {} + {}). {}".format(
                _depth, len(rem_fault_points), len(left_points), len(right_points), exc
            )
        )
        results: List[Dict[str, Any]] = list(recovered_rows)
        # Use a FLAT fallback directory to avoid deeply nested paths.
        # All sub-batches at all depths share the same fallback_root.
        if _fallback_root is None:
            _fallback_root = work_dir / "batch_fallback"
        _fallback_root.mkdir(parents=True, exist_ok=True)
        child_deadline_kwargs: Dict[str, Any] = {}
        if deadline_monotonic is not None:
            child_deadline_kwargs["deadline_monotonic"] = deadline_monotonic
            child_deadline_kwargs["deadline_reserve_s"] = deadline_reserve_s
            child_deadline_kwargs["min_retry_budget_s"] = min_retry_budget_s
        if left_points:
            results.extend(
                _run_batch_with_fallback(
                    repo_root=repo_root,
                    renode_test=renode_test,
                    robot_suite=robot_suite,
                    profile=profile,
                    fault_points=left_points,
                    robot_vars=robot_vars,
                    work_dir=_fallback_root / "d{}_fp{:07d}_{:07d}".format(
                        _depth + 1, left_points[0], left_points[-1]
                    ),
                    renode_remote_server_dir=renode_remote_server_dir,
                    trace_file=trace_file,
                    program_trace_file=program_trace_file,
                    erase_trace_file=erase_trace_file,
                    trace_file_bin=trace_file_bin,
                    erase_trace_file_bin=erase_trace_file_bin,
                    fault_types_list=left_types,
                    bundle_dir=bundle_dir,
                    keep_run_artifacts=keep_run_artifacts,
                    _depth=_depth + 1,
                    _fallback_root=_fallback_root,
                    **child_deadline_kwargs,
                )
            )
        if right_points:
            remaining_before_right = remaining_deadline_seconds(
                deadline_monotonic, reserve_s=deadline_reserve_s
            )
            if (
                remaining_before_right is not None
                and remaining_before_right <= min_budget
            ):
                _progress(
                    "Shared sweep/retry deadline reached before right sub-batch "
                    "({} point(s), fp {}..{}, remaining={:.2f}s); recording incomplete results.".format(
                        len(right_points),
                        right_points[0],
                        right_points[-1],
                        max(0.0, remaining_before_right),
                    )
                )
                results.extend(
                    _synthetic_deadline_exceeded_results(
                        fault_points=right_points,
                        fault_types_list=right_types,
                        context="retry wall-clock deadline",
                        remaining_s=remaining_before_right,
                    )
                )
            else:
                results.extend(
                    _run_batch_with_fallback(
                        repo_root=repo_root,
                        renode_test=renode_test,
                        robot_suite=robot_suite,
                        profile=profile,
                        fault_points=right_points,
                        robot_vars=robot_vars,
                        work_dir=_fallback_root / "d{}_fp{:07d}_{:07d}".format(
                            _depth + 1, right_points[0], right_points[-1]
                        ),
                        renode_remote_server_dir=renode_remote_server_dir,
                        trace_file=trace_file,
                        program_trace_file=program_trace_file,
                        erase_trace_file=erase_trace_file,
                        trace_file_bin=trace_file_bin,
                        erase_trace_file_bin=erase_trace_file_bin,
                        fault_types_list=right_types,
                        bundle_dir=bundle_dir,
                        keep_run_artifacts=keep_run_artifacts,
                        _depth=_depth + 1,
                        _fallback_root=_fallback_root,
                        **child_deadline_kwargs,
                    )
                )
        return finish(results)


def _run_batches_chunked(
    repo_root: Path,
    renode_test: str,
    robot_suite: str,
    profile: ProfileConfig,
    fault_points: List[int],
    robot_vars: List[str],
    work_dir: Path,
    renode_remote_server_dir: str,
    trace_file: Optional[str] = None,
    program_trace_file: Optional[str] = None,
    erase_trace_file: Optional[str] = None,
    trace_file_bin: Optional[str] = None,
    erase_trace_file_bin: Optional[str] = None,
    fault_types_list: Optional[List[str]] = None,
    max_batch_points: int = 0,
    max_batch_points_by_type: Optional[Dict[str, int]] = None,
    keep_run_artifacts: bool = False,
    progress_label: str = "",
    shared_bundle_dir: Optional[Path] = None,
    deadline_monotonic: Optional[float] = None,
    deadline_reserve_s: float = 0.0,
    min_retry_budget_s: float = 0.0,
) -> List[Dict[str, Any]]:
    """Run one or more fault batches with optional fixed-size chunking."""
    if (
        shared_bundle_dir is None
        or (
            work_dir.name.startswith("worker_")
            and shared_bundle_dir == work_dir.parent / ".dotnet_bundle"
        )
    ):
        shared_bundle_dir = work_dir / ".dotnet_bundle"
    shared_bundle_dir.mkdir(parents=True, exist_ok=True)

    plan = _split_batch_plan(
        fault_points=fault_points,
        fault_types_list=fault_types_list,
        max_batch_points=max_batch_points,
        max_batch_points_by_type=max_batch_points_by_type,
    )

    label_prefix = "{} ".format(progress_label) if progress_label else ""

    if len(plan) > 1:
        max_chunk_points = (
            max(len(cp) for cp, _ in plan)
            if max_batch_points_by_type
            else max_batch_points
        )
        _progress(
            "{}sub-batching {} requested runtime plan entries into {} chunks "
            "(max {} requested entries/chunk).".format(
                label_prefix, len(fault_points), len(plan), max_chunk_points
            )
        )

    min_budget = max(0.0, float(min_retry_budget_s))
    chunk_deadline_kwargs: Dict[str, Any] = {}
    if deadline_monotonic is not None:
        chunk_deadline_kwargs["deadline_monotonic"] = deadline_monotonic
        chunk_deadline_kwargs["deadline_reserve_s"] = deadline_reserve_s
        chunk_deadline_kwargs["min_retry_budget_s"] = min_retry_budget_s

    combined: List[Dict[str, Any]] = []
    sweep_start = time.monotonic()
    completed_points = 0
    total_points = len(fault_points)
    warned_long_sweep = False
    for i, (chunk_points, chunk_types) in enumerate(plan):
        remaining_chunk_s = remaining_deadline_seconds(
            deadline_monotonic, reserve_s=deadline_reserve_s
        )
        if remaining_chunk_s is not None and remaining_chunk_s <= min_budget:
            remaining_points: List[int] = []
            remaining_types: List[str] = []
            has_types = chunk_types is not None
            for rem_points, rem_types in plan[i:]:
                remaining_points.extend(rem_points)
                if has_types and rem_types is not None:
                    remaining_types.extend(rem_types)
            _progress(
                "{}shared sweep deadline reached before chunk {}/{} "
                "({} remaining point(s), remaining={:.2f}s); recording incomplete results.".format(
                    label_prefix,
                    i + 1,
                    len(plan),
                    len(remaining_points),
                    max(0.0, remaining_chunk_s),
                )
            )
            combined.extend(
                _synthetic_deadline_exceeded_results(
                    fault_points=remaining_points,
                    fault_types_list=remaining_types if has_types else None,
                    context="chunked sweep wall-clock deadline",
                    remaining_s=remaining_chunk_s,
                )
            )
            break
        chunk_dir = work_dir / "chunk_{:04d}".format(i)
        chunk_dir.mkdir(parents=True, exist_ok=True)
        chunk_start = time.monotonic()
        span = "{}..{}".format(chunk_points[0], chunk_points[-1]) if chunk_points else "empty"
        _progress(
            "{}chunk {}/{} start: {} requested runtime plan entries "
            "(faults {}).".format(
                label_prefix, i + 1, len(plan), len(chunk_points), span
            )
        )
        chunk_results = _run_batch_with_fallback(
            repo_root=repo_root,
            renode_test=renode_test,
            robot_suite=robot_suite,
            profile=profile,
            fault_points=chunk_points,
            robot_vars=robot_vars,
            work_dir=chunk_dir,
            renode_remote_server_dir=renode_remote_server_dir,
            trace_file=trace_file,
            program_trace_file=program_trace_file,
            erase_trace_file=erase_trace_file,
            trace_file_bin=trace_file_bin,
            erase_trace_file_bin=erase_trace_file_bin,
            fault_types_list=chunk_types,
            bundle_dir=shared_bundle_dir,
            keep_run_artifacts=keep_run_artifacts,
            **chunk_deadline_kwargs,
        )
        combined.extend(chunk_results)
        completed_points += len(chunk_points)
        chunk_elapsed_s = time.monotonic() - chunk_start
        _progress(
            "{}chunk {}/{} complete: {} returned runtime result records in {:.1f}s.".format(
                label_prefix,
                i + 1,
                len(plan),
                len(chunk_results),
                chunk_elapsed_s,
            )
        )
        remaining_points = max(0, total_points - completed_points)
        if len(plan) > 1 and completed_points > 0 and remaining_points > 0:
            from sweep import format_duration_estimate

            elapsed_total_s = max(0.001, time.monotonic() - sweep_start)
            rate_s_per_point = elapsed_total_s / float(completed_points)
            remaining_est_s = rate_s_per_point * float(remaining_points)
            eta_text = format_duration_estimate(remaining_est_s)
            _progress(
                "{}{:.1f} s/point, about {} remaining ({}/{} points).".format(
                    label_prefix,
                    rate_s_per_point,
                    eta_text,
                    completed_points,
                    total_points,
                )
            )
            if not warned_long_sweep and remaining_est_s > 3600.0:
                warned_long_sweep = True
                print(
                    "WARNING: Estimated remaining sweep runtime (about {} at {:.1f} s/point) "
                    "exceeds 1 hour; consider --workers N, --fault-start/--fault-end, "
                    "--quick, or a heuristic profile.".format(
                        eta_text, rate_s_per_point
                    ),
                    file=sys.stderr,
                )
    return combined


def normalize_classic_result(data: Dict[str, Any], fault_at: int) -> Dict[str, Any]:
    """Normalize a classic .resc result to the runtime sweep format."""
    nvm = data.get("nvm_state", {})
    return {
        "fault_at": fault_at,
        "fault_requested": fault_at,
        "fault_injected": nvm.get("faulted", False),
        "fault_address": nvm.get("fault_address", "0x00000000"),
        "boot_outcome": data.get("boot_outcome", "hard_fault"),
        "boot_slot": data.get("boot_slot"),
        "actual_writes": nvm.get("write_index", 0),
        "signals": {
            "evaluation_mode": nvm.get("evaluation_mode", "state"),
            "chosen_slot": nvm.get("chosen_slot"),
            "requested_slot": nvm.get("requested_slot"),
            "replica0_valid": nvm.get("replica0_valid"),
            "replica1_valid": nvm.get("replica1_valid"),
        },
    }

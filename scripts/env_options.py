# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Single-source declaration, parsing, validation, and docs for environment variables."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from typing import Mapping, Optional, Tuple


class EnvOptionError(RuntimeError):
    """Raised when an environment variable holds an invalid value.

    Subclasses ``RuntimeError`` for compatibility with callers and tests that
    catch ``RuntimeError`` from timeout and budget helpers.
    """


@dataclass(frozen=True)
class EnvOption:
    name: str
    value_type: str  # "string" | "path" | "bool" | "int" | "float"
    default: str
    effect: str
    commands: Tuple[str, ...]
    internal: bool = False
    min_value: Optional[float] = None
    allow_nonpositive: bool = True


_BOOL_TRUE = frozenset({"1", "true", "yes", "on"})
_BOOL_FALSE = frozenset({"0", "false", "no", "off"})

# Standard OS/shell/container variables read directly (not Tardigrade options).
STANDARD_SYSTEM_ENV_VARS = frozenset({
    "PATH",
    "TMPDIR",
    "TMP",
    "TEMP",
    "HOME",
    "USER",
    "CI",
    "TERM",
    "DOTNET_BUNDLE_EXTRACT_BASE_DIR",
    "LC_ALL",
    "GIT_TERMINAL_PROMPT",
    "PYTHONDONTWRITEBYTECODE",
})


ENV_OPTIONS: Tuple[EnvOption, ...] = (
    # --- Core audit, runner, and CLI variables ---
    EnvOption(
        name="RENODE_TEST",
        value_type="path",
        default="renode-test (on PATH)",
        effect="Default path or docker://IMAGE spec for --renode-test.",
        commands=("audit", "doctor", "init", "demo", "debug", "export-repro", "self-test"),
    ),
    EnvOption(
        name="RENODE",
        value_type="path",
        default="renode (on PATH)",
        effect="Renode CLI binary used by exported reproducer bundles and check_repro_bundle.py.",
        commands=("export-repro", "check-repro-bundle"),
    ),
    EnvOption(
        name="RENODE_REMOTE_SERVER_DIR",
        value_type="path",
        default="unset",
        effect="Default directory containing Renode remote server binaries for --renode-remote-server-dir.",
        commands=("audit", "self-test"),
    ),
    EnvOption(
        name="OTA_RENODE_POINT_TIMEOUT_S",
        value_type="float",
        default="300",
        effect=(
            "Per-run renode-test timeout in seconds (default 300s; <=0 disables timeout). "
            "When explicitly set, also acts as the per-point wall-clock budget inside batches "
            "(overridden by --point-budget-s)."
        ),
        commands=("audit", "self-test"),
        allow_nonpositive=True,
    ),
    EnvOption(
        name="OTA_RENODE_CONTROL_TIMEOUT_S",
        value_type="float",
        default="unset",
        effect="Clean-control wall-clock budget in seconds (<=0 disables; overridden by --control-budget-s).",
        commands=("audit", "self-test"),
        allow_nonpositive=True,
    ),
    EnvOption(
        name="OTA_SWEEP_DEADLINE_S",
        value_type="float",
        default="unset",
        effect="Shared wall-clock deadline in seconds across chunks and fallback retries (<=0 disables; overridden by --sweep-deadline-s).",
        commands=("audit",),
        allow_nonpositive=True,
    ),
    EnvOption(
        name="OTA_SWEEP_DEADLINE_RESERVE_S",
        value_type="float",
        default="30",
        effect="Report-serialization reserve in seconds subtracted from the sweep deadline (must be >=0; overridden by --sweep-deadline-reserve-s).",
        commands=("audit",),
        min_value=0.0,
        allow_nonpositive=True,
    ),
    EnvOption(
        name="OTA_MAX_BATCH_POINTS",
        value_type="int",
        default="0",
        effect="Default value for --max-batch-points (0 = auto; must be >=0).",
        commands=("audit",),
        min_value=0,
        allow_nonpositive=True,
    ),
    EnvOption(
        name="OTA_PROGRESS_STALL_TIMEOUT_S",
        value_type="float",
        default="20",
        effect="Default no-progress stall timeout in seconds when neither --progress-stall-timeout-s nor profile fault_sweep.progress_stall_timeout_s is set (<=0 disables).",
        commands=("audit",),
        allow_nonpositive=True,
    ),
    EnvOption(
        name="OTA_RENODE_ROBOT_TIMEOUT_MINUTES",
        value_type="float",
        default="unset",
        effect="Robot Framework per-suite timeout override in minutes (<=0 disables override).",
        commands=("audit", "self-test"),
        allow_nonpositive=True,
    ),
    EnvOption(
        name="OTA_RENODE_DOCKER_PLATFORM",
        value_type="string",
        default="linux/amd64",
        effect="Docker --platform argument used with docker://IMAGE runners.",
        commands=("audit", "demo", "debug", "export-repro"),
    ),
    EnvOption(
        name="OTA_VALIDATION_WORKERS",
        value_type="int",
        default="8",
        effect="Thread count for parallel instruction-skip finding validation (must be >=1).",
        commands=("audit",),
        min_value=1,
        allow_nonpositive=False,
    ),
    EnvOption(
        name="TARDIGRADE_DISABLE_SESSION_REUSE",
        value_type="bool",
        default="false",
        effect="Disable persistent Renode session reuse across calibration, control, and batches.",
        commands=("audit",),
    ),
    EnvOption(
        name="TARDIGRADE_DISABLE_PERIPHERAL_CACHE",
        value_type="bool",
        default="false",
        effect="Disable compiled C# peripheral assembly caching.",
        commands=("audit",),
    ),
    EnvOption(
        name="TARDIGRADE_PERIPHERAL_CACHE_DIR",
        value_type="path",
        default="XDG_CACHE_HOME/tardigrade/peripherals (or ~/.cache/tardigrade/peripherals)",
        effect=(
            "Shared directory for compiled C# peripheral assemblies reused across "
            "audit processes (overridden by --peripheral-cache-dir)."
        ),
        commands=("audit", "debug", "export-repro", "self-test"),
    ),
    EnvOption(
        name="TARDIGRADE_DISABLE_PERIPHERAL_BATCH_COMPILE",
        value_type="bool",
        default="false",
        effect="Disable batched compilation of C# peripherals and fall back to per-file includes.",
        commands=("audit",),
    ),
    EnvOption(
        name="TARDIGRADE_FULL_FIRST_CUT_STATES",
        value_type="bool",
        default="false",
        effect="Same as --full-first-cut-states (disable first-cut persistent-state deduplication).",
        commands=("audit",),
    ),
    EnvOption(
        name="TARDIGRADE_EMBED_EVIDENCE_WRITE_TRACE",
        value_type="bool",
        default="false",
        effect="Embed full write_trace (live and replay) and live erase_trace arrays in mram_fault_evidence instead of counts only.",
        commands=("audit",),
    ),
    EnvOption(
        name="TARDIGRADE_CGROUP_DIR",
        value_type="path",
        default="auto (/proc/self/cgroup)",
        effect="Explicit cgroup v2 directory read for memory-aware worker sizing (disables ancestor walk).",
        commands=("audit",),
    ),
    EnvOption(
        name="TARDIGRADE_CALIBRATION_HMAC_KEY_FILE",
        value_type="path",
        default="XDG_STATE_HOME/tardigrade/calibration_cache.key",
        effect="Path to the HMAC key file used to authenticate reusable calibration cache files.",
        commands=("audit",),
    ),
    EnvOption(
        name="XDG_STATE_HOME",
        value_type="path",
        default="~/.local/state",
        effect="Base directory for default calibration cache HMAC key storage.",
        commands=("audit",),
    ),
    EnvOption(
        name="XDG_CACHE_HOME",
        value_type="path",
        default="~/.cache",
        effect=(
            "Base directory for per-user caches (including DWARF line-index and "
            "compiled C# peripheral assembly caches)."
        ),
        commands=("audit", "report", "debug", "export-repro"),
    ),
    EnvOption(
        name="TARDIGRADE_RUNNER_IMAGE",
        value_type="string",
        default="tardigrade-runner:1.17.1",
        effect="Docker image tag built and run by ./demo --docker.",
        commands=("demo",),
    ),
    EnvOption(
        name="TARDIGRADE_DEMO_IMAGE",
        value_type="string",
        default="TARDIGRADE_RUNNER_IMAGE",
        effect="Override Docker image name used by ./demo --docker.",
        commands=("demo",),
    ),
    EnvOption(
        name="TARDIGRADE_DEMO_CONTAINER_PREFIX",
        value_type="string",
        default="tardigrade-demo",
        effect="Docker container name prefix for ./demo --docker runs.",
        commands=("demo",),
    ),
    EnvOption(
        name="REPRO_BUNDLE_DIR",
        value_type="path",
        default="unset",
        effect="Root directory of an exported reproducer bundle when running inside it.",
        commands=("export-repro",),
    ),
    EnvOption(
        name="REPRO_PYTHON",
        value_type="path",
        default="python3",
        effect="Python interpreter used by an exported reproducer bundle's run.sh.",
        commands=("export-repro",),
    ),
    EnvOption(
        name="REPRO_DOCKER_IMAGE",
        value_type="string",
        default="unset",
        effect="Docker image used by an exported reproducer bundle's run.sh --docker.",
        commands=("export-repro",),
    ),
    EnvOption(
        name="REPRO_CONTAINER_PREFIX",
        value_type="string",
        default="tardigrade-repro",
        effect="Docker container name prefix for exported reproducer bundle runs.",
        commands=("export-repro",),
    ),
    EnvOption(
        name="BISECT_OUT",
        value_type="path",
        default="unset",
        effect="Output path handed to a verdict-bisect trial command by tardigrade bisect.",
        commands=("bisect",),
    ),
    EnvOption(
        name="BISECT_RESULT",
        value_type="path",
        default="unset",
        effect="Result JSON path handed to a verdict-bisect trial script (record_recovery_trial.py).",
        commands=("bisect",),
    ),
    EnvOption(
        name="BISECT_TORN_WORD_MODE",
        value_type="string",
        default="unset",
        effect="Optional torn-word mode (or comma-separated per-cut modes) pinned by tardigrade bisect for record_recovery_trial.py.",
        commands=("bisect",),
    ),
    EnvOption(
        name="BISECT_POINT_KEYS",
        value_type="string",
        default="unset",
        effect="Optional JSON list of chain keys handed to record_recovery_trial.py by tardigrade bisect --keys.",
        commands=("bisect",),
    ),
    # --- Internal hand-off, CI, and benchmark helper variables ---
    EnvOption(
        name="TARDIGRADE_PGID_REGISTRY_DIR",
        value_type="path",
        default="unset",
        effect="Internal process-group registry directory shared between a parent (the tardigrade audit CLI or scripts/run_scenario.py) and its child audit process.",
        commands=("audit",),
        internal=True,
    ),
    EnvOption(
        name="TARDIGRADE_DEMO_IN_DOCKER",
        value_type="bool",
        default="false",
        effect="Internal marker set by ./demo --docker when executing inside the runner container.",
        commands=("demo",),
        internal=True,
    ),
    EnvOption(
        name="GITHUB_WORKSPACE",
        value_type="path",
        default="unset",
        effect="GitHub Actions checkout root used for relative SARIF URIs when set.",
        commands=("report",),
        internal=True,
    ),
    EnvOption(
        name="GITHUB_STEP_SUMMARY",
        value_type="path",
        default="unset",
        effect="GitHub Actions step summary path used by CI summary scripts.",
        commands=(),
        internal=True,
    ),
    EnvOption(
        name="PR_LABELS_JSON",
        value_type="string",
        default="unset",
        effect="Pull-request labels JSON passed in CI to check_changelog_cli.py.",
        commands=(),
        internal=True,
    ),
    EnvOption(
        name="PR_BODY",
        value_type="string",
        default="unset",
        effect="Pull-request body text passed in CI to check_changelog_cli.py.",
        commands=(),
        internal=True,
    ),
    EnvOption(
        name="TARDIGRADE_BENCH_ROOT",
        value_type="path",
        default="unset",
        effect="Internal override root for benchmark_recovery_search_prefix.py.",
        commands=(),
        internal=True,
    ),
    EnvOption(
        name="POWERLOSS_BENCHMARK_RENODE_VERSION",
        value_type="string",
        default="unset",
        effect="Optional Renode version label recorded by powerloss_benchmark.py.",
        commands=(),
        internal=True,
    ),
    EnvOption(
        name="BAREBOX_VEXPRESS_IMG",
        value_type="path",
        default="unset",
        effect="Image path for standalone boot_barebox_vexpress_renode.py helper.",
        commands=(),
        internal=True,
    ),
    EnvOption(
        name="OPTEE_VEXPRESS_ELF",
        value_type="path",
        default="unset",
        effect="ELF path for standalone boot_optee_vexpress_renode.py helper.",
        commands=(),
        internal=True,
    ),
    EnvOption(
        name="RENODE_REPO",
        value_type="path",
        default="unset",
        effect="Renode checkout path for standalone boot_uboot_qemu_arm64_renode.py helper.",
        commands=(),
        internal=True,
    ),
    EnvOption(
        name="UBOOT_QEMU_ARM64_ELF",
        value_type="path",
        default="unset",
        effect="U-Boot ELF path for standalone boot_uboot_qemu_arm64_renode.py helper.",
        commands=(),
        internal=True,
    ),
)

ENV_OPTIONS_BY_NAME = {opt.name: opt for opt in ENV_OPTIONS}
DECLARED_ENV_VAR_NAMES = frozenset(ENV_OPTIONS_BY_NAME)


def parse_env_bool(
    name: str,
    *,
    default: bool = False,
    env: Optional[Mapping[str, str]] = None,
) -> bool:
    """Parse a strict boolean environment variable (1/true/yes/on or 0/false/no/off)."""
    source = os.environ if env is None else env
    raw = source.get(name)
    if raw is None or not str(raw).strip():
        return bool(default)
    norm = str(raw).strip().lower()
    if norm in _BOOL_TRUE:
        return True
    if norm in _BOOL_FALSE:
        return False
    raise EnvOptionError(
        "Invalid {}={!r} (must be a boolean: 1/true/yes/on or 0/false/no/off)".format(
            name, raw
        )
    )


def parse_env_int(
    name: str,
    *,
    default: Optional[int] = None,
    min_value: Optional[int] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[int]:
    """Parse an integer environment variable with optional lower bound."""
    source = os.environ if env is None else env
    raw = source.get(name)
    if raw is None or not str(raw).strip():
        return default
    text = str(raw).strip()
    try:
        value = int(text, 10)
    except ValueError:
        raise EnvOptionError("Invalid {}={!r} (is not an integer)".format(name, raw))
    if min_value is not None and value < min_value:
        raise EnvOptionError(
            "Invalid {}={!r} (must be >= {})".format(name, raw, min_value)
        )
    return value


def parse_env_float(
    name: str,
    *,
    default: Optional[float] = None,
    min_value: Optional[float] = None,
    allow_nonpositive: bool = True,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[float]:
    """Parse a finite floating-point environment variable."""
    source = os.environ if env is None else env
    raw = source.get(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        value = float(str(raw).strip())
    except ValueError:
        raise EnvOptionError(
            "Invalid {}='{}' (must be numeric)".format(name, raw)
        )
    if not math.isfinite(value):
        raise EnvOptionError(
            "Invalid {}='{}' (must be a finite number)".format(name, raw)
        )
    if min_value is not None and value < min_value:
        if min_value == 0.0:
            raise EnvOptionError(
                "Invalid {}='{}' (must be non-negative)".format(name, raw)
            )
        raise EnvOptionError(
            "Invalid {}='{}' (must be >= {:g})".format(name, raw, min_value)
        )
    if not allow_nonpositive and value <= 0:
        raise EnvOptionError(
            "Invalid {}='{}' (must be positive)".format(name, raw)
        )
    return value


def validate_env_option(
    option: EnvOption,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> None:
    """Validate one declared environment option if present in ``env``."""
    source = os.environ if env is None else env
    raw = source.get(option.name)
    if raw is None or not str(raw).strip():
        return
    if option.value_type == "bool":
        parse_env_bool(option.name, env=source)
    elif option.value_type == "int":
        min_v = int(option.min_value) if option.min_value is not None else None
        parse_env_int(option.name, min_value=min_v, env=source)
    elif option.value_type == "float":
        parse_env_float(
            option.name,
            min_value=option.min_value,
            allow_nonpositive=option.allow_nonpositive,
            env=source,
        )


def validate_command_env(
    command: str,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> None:
    """Validate every non-string declared environment variable for ``command``."""
    for option in ENV_OPTIONS:
        if command in option.commands:
            validate_env_option(option, env=env)


def public_env_options(command: Optional[str] = None) -> Tuple[EnvOption, ...]:
    """Return non-internal environment options, optionally filtered by command."""
    return tuple(
        opt
        for opt in ENV_OPTIONS
        if not opt.internal and (command is None or command in opt.commands)
    )


def format_command_env_epilog(command: str) -> str:
    """Render a concise epilog block listing public env vars read by ``command``."""
    opts = public_env_options(command)
    if not opts:
        return ""
    lines = ["Environment variables:"]
    for opt in opts:
        lines.append(f"  {opt.name} ({opt.value_type}, default: {opt.default}): {opt.effect}")
    return "\n".join(lines)


def render_env_markdown_table(*, include_internal: bool = False) -> str:
    """Render a Markdown reference table of declared environment variables."""
    rows = [opt for opt in ENV_OPTIONS if include_internal or not opt.internal]
    lines = [
        "| Variable | Type | Default | Commands | Effect |",
        "| --- | --- | --- | --- | --- |",
    ]
    for opt in rows:
        cmds = ", ".join(f"`{c}`" for c in opt.commands) if opt.commands else "—"
        lines.append(
            f"| `{opt.name}` | `{opt.value_type}` | `{opt.default}` | {cmds} | {opt.effect} |"
        )
    return "\n".join(lines)

#!/usr/bin/env python3
"""YAML profile loader for OTA bootloader fault-injection testing.

Parses declarative bootloader profiles, validates against schema_version 1,
and emits robot variables / temp files for the fault-injection harness.

Usage as library::

    from profile_loader import load_profile, ProfileConfig

    profile = load_profile("profiles/naive_bare_copy.yaml")
    robot_vars = profile.robot_vars(repo_root)

Usage as CLI (for debugging)::

    python3 scripts/profile_loader.py profiles/naive_bare_copy.yaml
"""

from __future__ import annotations

from erase_geometry import erase_geometry_at, prepare_erase_regions

import base64
import difflib
import fnmatch
import hashlib
import io
import json
import math
import re
import struct
import sys
import tempfile
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from fault_inject import BootloaderRegionConfig, FaultDistributionConfig, MetadataFaultRegion
from fault_types import (
    BUNDLED_STORAGE_MODELS, unbundled_storage_effect_message,
    CLASSIFICATION_ONLY_FAULT_TYPES,
    I2C_FAULT_TYPE_CODES,
    IMPLEMENTED_FAULT_TYPES,
    KNOWN_FAULT_TYPES,
    MULTI_FAULT_STAGE_FAULT_TYPES,
    OTP_FAULT_TYPE_CODES,
    PHASE2_FAULT_TYPES,
    TRACE_COVERAGE_FAULT_TYPES,
)
from torn_word import (
    DEFAULT_WEIGHT,
    VALID_MRAM_TORN_WORD_MODES,
    VALID_TORN_WORD_MODES,
    choice_error,
)
from thumb_instructions import enumerate_instruction_skip_addresses, make_elf_halfword_reader
from boot_outcomes import DEVICE_BOOT_OUTCOMES
from layout_validation import LayoutValidationError, validate_ownership_plan
from platform_repl import (
    ParsedPlatformRepl,
    READ_FAULT_MODELS,
    ERASE_FAULT_MODES_BY_MODEL,
    WRITE_FAULT_MODES_BY_MODEL,
    resolve_storage_model,
    SUPPORTED_FLASH_BACKEND_TYPES,
    backend_erase_fill,
    backend_supports_erase,
    extra_fault_backend_types,
    parse_platform_repl,
)
from verdicts import EXPECTATION_MODES, expectation_mode
from input_digests import InputPins, check_pinned_file, read_input_bytes
from profile_schema import strict_keys as _schema_strict_keys
from reference_state_predicates import is_predicate_dict, validate_expected_value
from update_protocol_analyzer import (
    UpdateProtocolError,
    UpdateProtocolModel,
    analyze_update_protocol,
    parse_update_protocol,
)
from authorization_review_analyzer import (
    AuthorizationReviewError,
    AuthorizationReviewModel,
    analyze_authorization_review,
    parse_authorization_review,
)
from security_state_layout import (
    analyze_persistent_state_layout,
    PersistentStateLayout,
    SecurityStateLayoutError,
    parse_persistent_state_layout,
)
from terminal_error_escape import (
    TerminalErrorPathConfig,
    build_terminal_runtime_payload,
    discover_terminal_error_paths,
    parse_terminal_error_paths,
    terminal_snapshot_identity,
)
from boundary_campaigns import (
    BoundaryCampaign,
    BoundaryCampaignError,
    boundary_campaign_dict,
    parse_boundary_campaign,
    resolve_boundary_capacity,
    resolve_boundary_values,
    resolve_followup_value,
)
from recovery_coverage import (
    RecoveryCoverageError,
    AUTO_COVERAGE_MECHANISM,
    COVERAGE_MECHANISM_CHOICES,
    SUPPORTED_STATE_SEARCH_ORDERS,
    build_recovery_coverage_scope,
)

try:
    import yaml
except ImportError:
    yaml = None  # type: ignore[assignment]

SUPPORTED_SCHEMA_VERSIONS = {1}

MAX_PROFILE_FAULT_POINTS = 1_000_000
MAX_PROFILE_STEP_LIMIT = 2_000_000_000
MAX_STATE_FUZZ_ITERATIONS = 100_000
MAX_MULTI_FAULT_PAIRS = 100_000
MAX_MULTI_FAULTS_PER_RUN = 64
MAX_BOOT_CYCLES = 1_000
DEFAULT_APPROVED_IMAGE_DWELL_S = 0.25

from marginal_operations import parse_decay_trigger

VALID_SWEEP_STRATEGIES: FrozenSet[str] = frozenset(
    {
        "heuristic",
        "exhaustive",
        "full",
        "distinct_states",
    }
)

SUPPORTED_DISTINCT_STATES_FAULT_TYPES: FrozenSet[str] = frozenset(
    {
        "power_loss",
        "interrupted_erase",
        "swap_progress",
    }
)


def _is_mram_backend(
    platform: Optional[str],
    flash_backend: Optional[str],
    extra_peripherals: Optional[List[str]] = None,
    profile_path: Optional[Path] = None,
    repo_root: Optional[Path] = None,
) -> bool:
    backend_lower = str(flash_backend or "").strip().lower()
    if backend_lower.startswith("sysbus."):
        backend_lower = backend_lower[len("sysbus."):]
    platform_lower = str(platform or "").strip().lower()
    peripherals_lower = [str(p).strip().lower() for p in (extra_peripherals or [])]
    has_mram_peripheral = any("mram" in p for p in peripherals_lower)
    non_mram_backends = {
        "fast",
        "faultflash",
        "nvmc",
        "nvm_ctrl",
        "flash",
        "stm32f1",
        "stm32f4",
        "stm32h7",
        "stm32l4",
        "spinor",
        "spi_nor",
        "i2ceeprom",
        "i2c_eeprom",
    }
    if backend_lower:
        if "mram" in backend_lower:
            return True
        if backend_lower in non_mram_backends:
            return False
        if has_mram_peripheral:
            return True
    if "mram" in Path(platform_lower).name or has_mram_peripheral:
        return True
    if platform:
        default_root = Path(__file__).resolve().parents[1]
        candidates = []
        if profile_path is not None:
            candidates.append(Path(profile_path).resolve().parent / platform)
        if repo_root is not None:
            candidates.append(Path(repo_root) / platform)
        candidates.append(default_root / platform)
        candidates.append(Path(platform))
        for candidate in candidates:
            try:
                if candidate.is_file():
                    repl_text = candidate.read_text(encoding="utf-8", errors="ignore").lower()
                    if "mram" in repl_text or "custommemoryfaulttracker" in repl_text:
                        return True
            except OSError:
                continue
    return False


def _parse_mram_torn_word(value: Any) -> Tuple[str, Tuple[Tuple[str, int], ...]]:
    return _parse_torn_word_setting(
        value, "fault_sweep.mram_torn_word", VALID_MRAM_TORN_WORD_MODES
    )


def _parse_torn_word(value: Any) -> Tuple[str, Tuple[Tuple[str, int], ...]]:
    return _parse_torn_word_setting(value, "fault_sweep.torn_word", VALID_TORN_WORD_MODES)


def _parse_torn_word_setting(
    value: Any, field: str, valid_modes: Sequence[str]
) -> Tuple[str, Tuple[Tuple[str, int], ...]]:
    """Return the scalar or first mode and any per-cut choices."""
    scalar = isinstance(value, str)
    if scalar:
        value = [value]
    if not isinstance(value, list) or not value:
        raise ProfileError(
            "{} must be a mode name or a non-empty list of modes, got {!r}".format(
                field, value
            )
        )
    choices: List[Tuple[str, int]] = []
    for entry in value:
        if isinstance(entry, str):
            mode, weight = entry, DEFAULT_WEIGHT
        elif isinstance(entry, dict) and len(entry) == 1:
            mode, weight = next(iter(entry.items()))
        else:
            raise ProfileError(
                "{} list entries must be a mode name or a one-key mapping "
                "{{mode: weight}}, got {!r}".format(field, entry)
            )
        error = choice_error(mode, weight, valid_modes, choices)
        if error == "unknown":
            raise ProfileError(
                "Invalid {} '{}'. Valid: {}".format(field, mode, sorted(valid_modes))
            )
        if error == "duplicate":
            raise ProfileError("{} lists '{}' more than once".format(field, mode))
        if error == "weight":
            raise ProfileError(
                "{} weight for '{}' must be a positive integer, got {!r}".format(
                    field, mode, weight
                )
            )
        choices.append((mode, weight))
    return choices[0][0], () if scalar else tuple(choices)


def _parse_torn_word_overrides(
    value: Any,
    *,
    field: str,
    valid_modes: Sequence[str],
) -> Dict[Tuple[str, int], str]:
    """Parse ``program[N]`` / ``erase[N]`` per-cut mode overrides."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ProfileError("{} must be a mapping of cut selectors to modes".format(field))
    parsed: Dict[Tuple[str, int], str] = {}
    selector_re = re.compile(r"^(program|write|w|erase|e)\[(\d+)\]$")
    for raw_selector, raw_mode in value.items():
        selector = str(raw_selector).strip().lower()
        match = selector_re.match(selector)
        if match is None:
            raise ProfileError(
                "{} selector {!r} must be program[N], w[N], erase[N], or e[N]".format(
                    field, raw_selector
                )
            )
        mode = str(raw_mode).strip().lower()
        if mode not in valid_modes:
            raise ProfileError(
                "Invalid {} mode {!r}. Valid: {}".format(
                    field, raw_mode, sorted(valid_modes)
                )
            )
        kind = "erase" if match.group(1) in ("erase", "e") else "program"
        key = (kind, int(match.group(2)))
        if key in parsed:
            raise ProfileError(
                "{} lists {}[{}] more than once".format(field, kind, key[1])
            )
        parsed[key] = mode
    return parsed


def _read_repl_tree_text(path: Path, _seen: Optional[set[Path]] = None) -> str:
    if _seen is None:
        _seen = set()
    resolved = path.resolve()
    if resolved in _seen or not resolved.is_file():
        return ""
    _seen.add(resolved)
    text = resolved.read_text(encoding="utf-8", errors="ignore")
    chunks = [text]
    for raw_line in text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        m_using = re.match(r'^using\s+"([^"]+)"', line, re.IGNORECASE)
        if not m_using:
            continue
        include_rel = m_using.group(1).strip()
        include_path = (
            Path(include_rel)
            if Path(include_rel).is_absolute()
            else (resolved.parent / include_rel)
        )
        if include_path.is_file():
            chunks.append(_read_repl_tree_text(include_path, _seen))
    return "\n".join(chunks)


def _validate_torn_word_backend(
    fs: Optional["FaultSweepConfig"],
    platform: Optional[str],
    flash_backend: Optional[str],
    extra_peripherals: Optional[List[str]] = None,
    profile_path: Optional[Path] = None,
) -> None:
    if fs is None or not getattr(fs, "torn_word_explicit", False):
        return
    if _is_mram_backend(
        platform, flash_backend, extra_peripherals, profile_path=profile_path
    ):
        raise ProfileError(
            "fault_sweep.torn_word selects flash outcomes; use "
            "fault_sweep.mram_torn_word on MRAM backends"
        )
    if not platform:
        return
    default_root = Path(__file__).resolve().parents[1]
    candidates = []
    if profile_path is not None:
        candidates.append(Path(profile_path).resolve().parent / platform)
    candidates.append(default_root / platform)
    candidates.append(Path(platform))
    supported_types = (
        "NRF52NVMC",
        "STM32F1FlashController",
        "STM32F4FlashController",
        "STM32F4FastFlash",
        "STM32H7FlashController",
        "STM32H7FastFlash",
        "STM32L4FlashController",
        "An521NvmInterceptor",
        "CFIFlash",
        "SPINORFlash",
        "I2CEEPROM",
    )
    torn_word_mode = getattr(fs, "torn_word", "fixed")
    torn_word_modes = {torn_word_mode} | {
        mode for mode, _ in getattr(fs, "torn_word_choices", ())
    }
    for candidate in candidates:
        try:
            if not candidate.is_file():
                continue
            platform_text = _read_repl_tree_text(candidate)
            if not any(type_name in platform_text for type_name in supported_types):
                raise ProfileError(
                    "fault_sweep.torn_word is not supported by the flash "
                    "peripheral declared in '{}'".format(platform)
                )
            if "uncorrectable" in torn_word_modes:
                if "STM32L4FlashController" not in platform_text:
                    raise ProfileError(
                        "fault_sweep.torn_word 'uncorrectable' requires an ECC "
                        "flash peripheral with uncorrectable read-fault support "
                        "in '{}'".format(platform)
                    )
                eval_mode = str(getattr(fs, "evaluation_mode", None) or "").strip().lower()
                if eval_mode == "state":
                    raise ProfileError(
                        "fault_sweep.torn_word 'uncorrectable' requires "
                        "evaluation_mode 'execute'"
                    )
                durability = (
                    str(getattr(fs, "durability_model", None) or "direct").strip().lower()
                )
                if durability == "writeback":
                    raise ProfileError(
                        "fault_sweep.torn_word 'uncorrectable' is not supported "
                        "with durability_model 'writeback'"
                    )
            return
        except ProfileError:
            raise
        except OSError:
            continue


def _validate_mram_torn_word_backend(
    fs: Optional["FaultSweepConfig"],
    platform: Optional[str],
    flash_backend: Optional[str],
    extra_peripherals: Optional[List[str]] = None,
    profile_path: Optional[Path] = None,
) -> None:
    if fs is None:
        return
    torn_word_mode = getattr(fs, "mram_torn_word", "half")
    torn_word_modes = {torn_word_mode} | {
        mode for mode, _ in getattr(fs, "mram_torn_word_choices", ())
    }
    torn_word_seed = int(getattr(fs, "mram_torn_word_seed", 0) or 0)
    if (
        not getattr(fs, "mram_torn_word_explicit", False)
        and torn_word_mode == "half"
        and torn_word_seed == 0
    ):
        return
    is_mram = _is_mram_backend(
        platform, flash_backend, extra_peripherals, profile_path=profile_path
    )
    include_erase_fault_points = bool(
        getattr(fs, "include_erase_fault_points", False)
    )
    if not is_mram and not include_erase_fault_points:
        raise ProfileError(
            "fault_sweep.mram_torn_word is only supported on MRAM backends "
            "(got flash_backend='{}', platform='{}')".format(
                flash_backend or "", platform or ""
            )
        )
    if "uncorrectable" in torn_word_modes:
        backend_lower = str(flash_backend or "").strip().lower()
        platform_name_lower = Path(str(platform or "")).name.lower()
        supports_uncorrectable = is_mram or (
            "nvm" in backend_lower and "nvmc" not in backend_lower
        ) or (
            "nvm" in platform_name_lower and "nvmc" not in platform_name_lower
        )
        if not supports_uncorrectable:
            raise ProfileError(
                "fault_sweep.mram_torn_word 'uncorrectable' requires an MRAM "
                "or NVMemory backend with uncorrectable read-fault support "
                "(got flash_backend='{}', platform='{}')".format(
                    flash_backend or "", platform or ""
                )
            )
        eval_mode = str(getattr(fs, "evaluation_mode", None) or "").strip().lower()
        if eval_mode == "state":
            raise ProfileError(
                "fault_sweep.mram_torn_word 'uncorrectable' requires "
                "evaluation_mode 'execute' (state mode does not execute the "
                "CPU and cannot model a bus error on read)"
            )
        if "uncorrectable" in torn_word_modes:
            durability = (
                str(getattr(fs, "durability_model", None) or "direct").strip().lower()
            )
            if durability == "writeback":
                raise ProfileError(
                    "fault_sweep.mram_torn_word 'uncorrectable' is not supported "
                    "with durability_model 'writeback'"
                )
    if getattr(fs, "mram_torn_word_adjacent", False):
        context = "fault_sweep.mram_torn_word_adjacent"
        if not is_mram:
            raise ProfileError(
                "{} is only supported on MRAM backends (got flash_backend='{}', "
                "platform='{}')".format(context, flash_backend or "", platform or "")
            )
        eval_mode = str(getattr(fs, "evaluation_mode", None) or "").strip().lower()
        if eval_mode == "state":
            raise ProfileError("{} requires evaluation_mode 'execute'".format(context))
        durability = (
            str(getattr(fs, "durability_model", None) or "direct").strip().lower()
        )
        if durability == "writeback":
            raise ProfileError(
                "{} is not supported with durability_model 'writeback'".format(context)
            )
        for attribute, label in (
            ("phase2_fault", "phase2_fault"),
            ("multi_fault", "multi_fault"),
            ("marginal_operations", "marginal_operations"),
        ):
            if getattr(getattr(fs, attribute, None), "enabled", False):
                raise ProfileError(
                    "{} is not supported with fault_sweep.{}".format(context, label)
                )


def _validate_marginal_operations_backend(
    fs: Optional["FaultSweepConfig"],
    platform: Optional[str],
    flash_backend: Optional[str],
    extra_peripherals: Optional[List[str]] = None,
    profile_path: Optional[Path] = None,
) -> None:
    config = getattr(fs, "marginal_operations", None) if fs is not None else None
    if config is None or not config.enabled:
        return
    backend_lower = str(flash_backend or "").strip().lower()
    if "otp" in backend_lower:
        raise ProfileError(
            "fault_sweep.marginal_operations does not support one-time-programmable memory"
        )
    is_mram = _is_mram_backend(
        platform, flash_backend, extra_peripherals, profile_path=profile_path
    )
    if is_mram and config.direction == "auto":
        raise ProfileError(
            "fault_sweep.marginal_operations on MRAM requires an explicit "
            "direction from the part documentation"
        )
    if "power_loss" in set(fs.fault_types) and config.direction == "programmed":
        raise ProfileError(
            "fault_sweep.marginal_operations direction 'programmed' cannot "
            "change an already completed program operation"
        )


def _read_repl_with_includes(repl_path: Path, _seen: Optional[set] = None) -> str:
    seen = set(_seen or ())
    try:
        resolved = repl_path.resolve()
    except OSError:
        return ""
    if resolved in seen or not repl_path.is_file():
        return ""
    seen.add(resolved)
    try:
        text = repl_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""
    parts = [text]
    for match in re.finditer(r'using\s+"([^"]+)"', text):
        inc_path = repl_path.parent / match.group(1)
        if inc_path.is_file():
            parts.append(_read_repl_with_includes(inc_path, seen))
    return "\n".join(parts)


def _validate_distinct_states_strategy(
    fs: Optional["FaultSweepConfig"],
    platform: Optional[str],
    flash_backend: Optional[str],
    extra_peripherals: Optional[List[str]] = None,
    nvm_controller: Optional[str] = None,
    otp_peripheral: Optional[str] = None,
    profile_path: Optional[Path] = None,
) -> None:
    if fs is None:
        return
    p2 = getattr(fs, "phase2_fault", None)
    ss = getattr(p2, "state_search", None) if p2 is not None else None
    strategy_is_distinct = getattr(fs, "sweep_strategy", "heuristic") == "distinct_states"
    ss_uses_distinct = bool(
        p2 is not None
        and getattr(p2, "enabled", False)
        and ss is not None
        and getattr(ss, "enabled", False)
        and getattr(ss, "first_cut_mode", "") == "distinct_states"
    )
    if not strategy_is_distinct and not ss_uses_distinct:
        return

    mode = str(getattr(fs, "mode", "runtime") or "").strip().lower()
    if mode != "runtime":
        raise ProfileError(
            "fault_sweep.sweep_strategy 'distinct_states' requires "
            "fault_sweep.mode 'runtime' (got {!r})".format(getattr(fs, "mode", None))
        )
    eval_mode = str(getattr(fs, "evaluation_mode", None) or "").strip().lower()
    if eval_mode != "execute":
        raise ProfileError(
            "fault_sweep.sweep_strategy 'distinct_states' requires "
            "fault_sweep.evaluation_mode 'execute' (got {!r})".format(
                getattr(fs, "evaluation_mode", None)
            )
        )
    durability = str(getattr(fs, "durability_model", "direct") or "direct").strip().lower()
    if durability != "direct":
        raise ProfileError(
            "fault_sweep.sweep_strategy 'distinct_states' does not support "
            "fault_sweep.durability_model {!r}; direct durability is required".format(
                durability
            )
        )
    max_writes = getattr(fs, "max_writes", "auto")
    if not (isinstance(max_writes, str) and max_writes.strip().lower() == "auto"):
        if int(max_writes) <= 0:
            raise ProfileError(
                "fault_sweep.sweep_strategy 'distinct_states' requires "
                "fault_sweep.max_writes 'auto' or a positive integer (got {!r})".format(
                    max_writes
                )
            )
    if nvm_controller is not None:
        raise ProfileError(
            "fault_sweep.sweep_strategy 'distinct_states' cannot canonicalize a "
            "separate nvm_controller ({!r})".format(nvm_controller)
        )
    if otp_peripheral is not None:
        raise ProfileError(
            "fault_sweep.sweep_strategy 'distinct_states' cannot canonicalize a "
            "separate otp_peripheral ({!r})".format(otp_peripheral)
        )
    backend_lower = str(flash_backend or "").strip().lower()
    if backend_lower.startswith("sysbus."):
        backend_lower = backend_lower[len("sysbus."):]
    if "otp" in backend_lower:
        raise ProfileError(
            "fault_sweep.sweep_strategy 'distinct_states' does not support OTP "
            "flash_backend {!r}".format(flash_backend)
        )
    if backend_lower in ("nvm_ctrl", "gfc", "generic_nvm"):
        raise ProfileError(
            "fault_sweep.sweep_strategy 'distinct_states' requires a direct "
            "trace-capable flash or MRAM backend; controller-only flash_backend "
            "{!r} cannot supply the calibration operation trace".format(flash_backend)
        )

    is_mram = _is_mram_backend(
        platform, flash_backend, extra_peripherals, profile_path=profile_path
    )
    tracking_start = int(getattr(fs, "tracking_start_address", 0) or 0)
    if tracking_start != 0 and not is_mram:
        raise ProfileError(
            "fault_sweep.sweep_strategy 'distinct_states' with nonzero "
            "fault_sweep.tracking_start_address requires an MRAM backend with "
            "TrackingBaseSnapshot support (got platform={!r}, flash_backend={!r})".format(
                platform, flash_backend
            )
        )

    if platform:
        if "cortex_m0_traceless.repl" in str(platform).lower():
            raise ProfileError(
                "fault_sweep.sweep_strategy 'distinct_states' requires a "
                "width-explicit trace-capable backend in platform {!r}".format(platform)
            )
        default_root = Path(__file__).resolve().parents[1]
        candidates = []
        if profile_path is not None:
            candidates.append(Path(profile_path).resolve().parent / platform)
        candidates.append(default_root / platform)
        candidates.append(Path(platform))
        trace_capable_types = (
            "NRF52NVMC",
            "STM32F4FlashController",
            "STM32F4FastFlash",
            "STM32H7FlashController",
            "STM32H7FastFlash",
            "An521NvmInterceptor",
            "CFIFlash",
            "MappedMRAMTracker",
            "CustomMemoryFaultTracker",
            "Memory.NVMemory",
        )
        for candidate in candidates:
            if not candidate.is_file():
                continue
            platform_text = _read_repl_with_includes(candidate)
            if not any(type_name in platform_text for type_name in trace_capable_types):
                raise ProfileError(
                    "fault_sweep.sweep_strategy 'distinct_states' requires a "
                    "width-explicit trace-capable backend in platform {!r}; "
                    "declared peripherals cannot supply a width-explicit "
                    "calibration operation trace".format(platform)
                )
            break

    if strategy_is_distinct:
        p2_replaces_single_cuts = bool(
            p2 is not None
            and getattr(p2, "enabled", False)
            and (
                bool(getattr(p2, "pairs", None))
                or bool(getattr(p2, "chains", None))
                or bool(ss is not None and getattr(ss, "enabled", False))
            )
        )
        if not p2_replaces_single_cuts:
            configured_types = list(getattr(fs, "fault_types", None) or [])
            unsupported_types = sorted(
                set(configured_types) - SUPPORTED_DISTINCT_STATES_FAULT_TYPES
            )
            if unsupported_types:
                raise ProfileError(
                    "fault_sweep.sweep_strategy 'distinct_states' requires halting "
                    "first-cut fault types (power_loss, interrupted_erase, "
                    "swap_progress); fault_sweep.fault_types {!r} cannot be "
                    "canonicalized from the calibration trace".format(unsupported_types)
                )
            include_erase_points = bool(getattr(fs, "include_erase_fault_points", False))
            if not configured_types and not include_erase_points:
                raise ProfileError(
                    "fault_sweep.sweep_strategy 'distinct_states' requires at "
                    "least one write or erase first-cut fault type in "
                    "fault_sweep.fault_types"
                )
            if (
                "interrupted_erase" in configured_types
                and is_mram
                and not (
                    include_erase_points
                    and getattr(fs, "include_erase_fault_points_explicit", True)
                )
            ):
                raise ProfileError(
                    "fault_sweep.sweep_strategy 'distinct_states' with "
                    "interrupted_erase on an MRAM backend requires "
                    "fault_sweep.include_erase_fault_points: true"
                )


_MAX_INHERITANCE_DEPTH = 10

# GCC clone suffixes, in the order the compiler appends them.
# A single symbol may chain multiple suffixes (e.g. ``foo.constprop.0.isra.1``),
# so stripping is applied iteratively.  Keep this list in sync with GCC's
# ``cgraph_node::create_clone`` and ``symtab_node::clone_alias_target``.
_GCC_CLONE_SUFFIX_TAGS = (
    "constprop",
    "part",
    "isra",
    "cold",
    "localalias",
    "lto_priv",
)

# ``cold`` is emitted both numbered (``foo.cold.0``) and unnumbered
# (``foo.cold``) depending on GCC version; everything else is always
# followed by a decimal counter.
_CLONE_SUFFIX_PATTERN = re.compile(
    r"(?:"
    r"\.(?:constprop|part|isra|localalias|lto_priv)\.\d+"
    r"|\.cold(?:\.\d+)?"
    r")$"
)


def _deep_merge_profile_data(base: Any, override: Any) -> Any:
    """Deep-merge two profile data structures.

    Semantics:
    - dicts merge recursively (override keys win)
    - lists replace (not append)
    - scalars replace
    """
    if isinstance(base, dict) and isinstance(override, dict):
        merged = dict(base)
        for key, value in override.items():
            if key in merged:
                merged[key] = _deep_merge_profile_data(merged[key], value)
            else:
                merged[key] = value
        return merged
    return override


def _format_resolved_base_path(
    base_path: Path,
    repo_root: Optional[Path] = None,
) -> str:
    resolved = base_path.resolve()
    if repo_root is not None:
        try:
            return resolved.relative_to(Path(repo_root).resolve()).as_posix()
        except ValueError:
            pass
    return str(resolved)


def _looks_like_project_root(
    candidate: Path,
    *,
    allow_packaged_runtime: bool = False,
) -> bool:
    try:
        resolved = candidate.resolve()
    except OSError:
        return False
    builtin_root = Path(__file__).resolve().parent.parent
    is_packaged = (
        builtin_root.name == "runtime"
        and (builtin_root.parent / "cli.py").is_file()
    )
    if is_packaged and resolved == builtin_root:
        return bool(allow_packaged_runtime)
    if not is_packaged and resolved == builtin_root:
        return True
    return (
        (resolved / "scripts" / "audit_bootloader.py").is_file()
        or (resolved / "platforms").is_dir()
        or (resolved / ".git").exists()
    )


def infer_profile_project_root(
    profile_path: Path,
    *,
    allow_packaged_runtime: bool = False,
) -> Optional[Path]:
    """Return the enclosing checkout root for *profile_path*, or its parent directory.

    Returns ``None`` when *profile_path* lies inside an installed wheel's
    packaged runtime directory and ``allow_packaged_runtime`` is False so
    user-writable outputs never land inside ``site-packages``.
    """
    resolved_profile = Path(profile_path).expanduser().resolve()
    builtin_root = Path(__file__).resolve().parent.parent
    is_packaged = (
        builtin_root.name == "runtime"
        and (builtin_root.parent / "cli.py").is_file()
    )
    if is_packaged:
        try:
            resolved_profile.relative_to(builtin_root)
        except ValueError:
            pass
        else:
            return builtin_root if allow_packaged_runtime else None

    for ancestor in resolved_profile.parents:
        if ancestor == ancestor.parent:
            break
        if _looks_like_project_root(
            ancestor,
            allow_packaged_runtime=allow_packaged_runtime,
        ):
            return ancestor.resolve()
    return resolved_profile.parent.resolve()


def _record_profile_value_sources(
    node: Any,
    source_path: Path,
    field_sources: Dict[str, Path],
    value_sources: Dict[str, Path],
    prefix: str = "",
) -> None:
    """Record which profile YAML file declared each scalar field and string value."""
    if isinstance(node, dict):
        for raw_key, child in node.items():
            key = str(raw_key)
            if not prefix and key == "base_profile":
                continue
            child_ctx = "{}.{}".format(prefix, key) if prefix else key
            _record_profile_value_sources(
                child, source_path, field_sources, value_sources, child_ctx
            )
    elif isinstance(node, list):
        if prefix:
            field_sources[prefix] = source_path
        for idx, item in enumerate(node):
            item_ctx = "{}[{}]".format(prefix, idx) if prefix else "[{}]".format(idx)
            _record_profile_value_sources(
                item, source_path, field_sources, value_sources, item_ctx
            )
    elif isinstance(node, str):
        if prefix:
            field_sources[prefix] = source_path
        stripped = node.strip()
        if stripped:
            value_sources[stripped] = source_path


def _resolve_base_profile(
    data: Dict[str, Any],
    profile_path: Path,
    _seen: Optional[tuple] = None,
    *,
    _strict_root: Optional[Path] = None,
    _base_chain: Optional[List[Tuple[str, Path]]] = None,
    _resolved_bases: Optional[List[Dict[str, str]]] = None,
    _repo_root: Optional[Path] = None,
    _field_sources: Optional[Dict[str, Path]] = None,
    _value_sources: Optional[Dict[str, Path]] = None,
) -> Dict[str, Any]:
    """Resolve ``base_profile`` inheritance chain.

    If *data* contains a ``base_profile`` key, the referenced profile is loaded,
    its own ``base_profile`` chain is resolved first, and then *data* is
    deep-merged on top of the base.  The ``base_profile`` key is always omitted
    from the returned dict; callers that need the inheritance chain can pass
    ``_resolved_bases`` to collect ``[{"path": ..., "sha256": ...}]`` records
    outside the merged profile body.

    Cycle detection uses a set of resolved absolute paths.  Chains deeper than
    ``_MAX_INHERITANCE_DEPTH`` are rejected to catch indirect cycles.
    """
    data = dict(data)
    current_resolved = profile_path.resolve()
    base_rel = data.pop("base_profile", None)
    if base_rel is None:
        if _field_sources is not None and _value_sources is not None:
            _record_profile_value_sources(
                data, current_resolved, _field_sources, _value_sources
            )
        return data

    if yaml is None:
        raise ProfileError("PyYAML is required for profile loading.")

    if _strict_root is not None:
        _validate_strict_relative_path(
            base_rel,
            "base_profile",
            allow_parent_segments=True,
        )

    # Resolve the base path relative to the directory of the current profile.
    base_path = (profile_path.parent / base_rel).resolve()
    if _strict_root is not None:
        strict_root = _strict_root.resolve()
        try:
            base_path.relative_to(strict_root)
        except ValueError as exc:
            raise ProfileError(
                "base_profile {!r} escapes strict profile boundary {} "
                "(resolved to {})".format(base_rel, strict_root, base_path)
            ) from exc
    if _base_chain is not None:
        _base_chain.append((str(base_rel), base_path))
    if not base_path.exists():
        raise ProfileError(
            "base_profile '{}' not found (resolved to {})".format(base_rel, base_path)
        )

    seen = set(_seen) if _seen else set()
    seen.add(current_resolved)

    if base_path in seen:
        raise ProfileError(
            "base_profile cycle detected: {} -> {}".format(current_resolved, base_path)
        )

    if len(seen) >= _MAX_INHERITANCE_DEPTH:
        raise ProfileError(
            "base_profile chain too deep (>{} levels)".format(_MAX_INHERITANCE_DEPTH)
        )

    base_bytes = base_path.read_bytes()
    if _resolved_bases is not None:
        _resolved_bases.append({
            "path": _format_resolved_base_path(base_path, _repo_root),
            "sha256": hashlib.sha256(base_bytes).hexdigest(),
        })
    base_data = _load_yaml_document(base_bytes.decode("utf-8"), base_path)

    if not isinstance(base_data, dict):
        raise ProfileError(
            "base_profile '{}' must be a YAML mapping, got {}".format(
                base_rel, type(base_data).__name__
            )
        )

    # Recursively resolve the base's own base_profile, passing the growing
    # set of seen paths.
    base_data = _resolve_base_profile(
        base_data,
        base_path,
        _seen=tuple(seen),
        _strict_root=_strict_root,
        _base_chain=_base_chain,
        _resolved_bases=_resolved_bases,
        _repo_root=_repo_root,
        _field_sources=_field_sources,
        _value_sources=_value_sources,
    )

    if _field_sources is not None and _value_sources is not None:
        _record_profile_value_sources(
            data, current_resolved, _field_sources, _value_sources
        )

    child_criteria = data.get("success_criteria")

    # Deep-merge: child overrides base.
    merged = _deep_merge_profile_data(base_data, data)
    merged.pop("base_profile", None)
    if (
        isinstance(child_criteria, dict)
        and (
            child_criteria.get("image_hash") is True
            or child_criteria.get("approved_image_running") is not None
        )
        and "marker_address" not in child_criteria
        and "marker_value" not in child_criteria
        and isinstance(merged.get("success_criteria"), dict)
    ):
        merged["success_criteria"].pop("marker_address", None)
        merged["success_criteria"].pop("marker_value", None)
    return merged

class ProfileError(Exception):
    """Raised when a profile is invalid or unsupported."""


class InputDigestError(ProfileError):
    """A pinned input could not be verified."""


class ProfileWarning(UserWarning):
    """Warning emitted while loading a profile (formatted as PROFILE WARNING: on CLI)."""




@contextmanager
def format_profile_warnings_as_lines(
    stream: Optional[Any] = None,
    *,
    suppress: bool = False,
):
    """Intercept ProfileWarning during profile load and print one-line PROFILE WARNING: messages."""
    import warnings as _warnings

    target_stream = sys.stderr if stream is None else stream
    seen: set[str] = set()
    with _warnings.catch_warnings(record=True) as caught:
        _warnings.simplefilter("always", ProfileWarning)
        try:
            yield
        finally:
            for record in caught:
                if issubclass(record.category, ProfileWarning):
                    if not suppress:
                        msg = str(record.message).strip()
                        if msg and msg not in seen:
                            seen.add(msg)
                            print("PROFILE WARNING: {}".format(msg), file=target_stream)
                else:
                    _warnings.showwarning(
                        record.message,
                        record.category,
                        record.filename,
                        record.lineno,
                        file=target_stream,
                        line=record.line,
                    )


def _refuse_known_findings_memory_check_mismatch(
    known_findings: Sequence[Mapping[str, Any]],
    success_criteria: Optional["SuccessCriteriaConfig"],
) -> None:
    """Refuse memory checks in finding matchers that do not inspect memory checks."""
    if not known_findings or success_criteria is None:
        return
    memory_checks = getattr(success_criteria, "memory_checks", ()) or ()
    configured_names: set[str] = set()
    for idx, check in enumerate(memory_checks):
        for attr in ("name", "symbol"):
            val = str(getattr(check, attr, "") or "").strip()
            if val:
                configured_names.add(val)
        configured_names.add("memory_check[{}]".format(idx))
        configured_names.add("memory_checks[{}]".format(idx))
        addr = getattr(check, "address", None)
        if addr is not None:
            addr_i = int(addr)
            for fmt in ("0x{:08X}", "0x{:08x}", "0x{:X}", "0x{:x}"):
                configured_names.add("memory_check[{}] @ {}".format(idx, fmt.format(addr_i)))
    if not configured_names:
        return
    field_replacements = (
        ("exactly_failed_checks", "exactly_failed_memory_checks"),
        ("none_failed_checks", "none_failed_memory_checks"),
        ("failed_checks", "failed_memory_checks"),
    )
    for finding in known_findings:
        class_name = str(finding.get("name") or "<unnamed>")
        for old_field, new_field in field_replacements:
            listed = finding.get(old_field)
            if not listed:
                continue
            for check_name in listed:
                if str(check_name) in configured_names:
                    raise ProfileError(
                        "known_findings class '{}' lists memory check '{}' in '{}'; "
                        "memory checks are not matched by '{}' — move '{}' to '{}'".format(
                            class_name,
                            check_name,
                            old_field,
                            old_field,
                            check_name,
                            new_field,
                        ),
                    )


# ---------------------------------------------------------------------------
# Profile data model
# ---------------------------------------------------------------------------

class SlotConfig:
    __slots__ = ("base", "size", "compiled_offset")

    def __init__(
        self,
        base: int,
        size: int,
        compiled_offset: Optional[int] = None,
    ) -> None:
        self.base = base
        self.size = size
        self.compiled_offset = compiled_offset


class MemoryRegionConfig:
    """A declared flash region and its erase-sector granularity.

    ``sector_size`` is optional for postmortem-only regions, but is required
    for erase geometry entries.  Keeping this small mapping generic avoids
    coupling evidence collection to a particular bootloader.
    """

    # ``_fill_file`` is private so regions without one keep the calibration
    # cache material they had before the field existed; the file's bytes reach
    # the cache key through the generated Robot variable.
    __slots__ = (
        "name", "base", "size", "sector_size", "parent", "power_loss_fill",
        "_fill_file", "_fill_explicit",
    )

    def __init__(
        self,
        base: int,
        size: int,
        sector_size: Optional[int] = None,
        name: Optional[str] = None,
        parent: Optional[str] = None,
        power_loss_fill: int = 0,
        fill_file: Optional[str] = None,
        fill_explicit: bool = False,
    ) -> None:
        self.name = str(name) if name is not None else None
        self.base = int(base)
        self.size = int(size)
        self.sector_size = int(sector_size) if sector_size is not None else None
        self.parent = str(parent) if parent is not None else None
        self.power_loss_fill = power_loss_fill
        self._fill_file = str(fill_file) if fill_file is not None else None
        self._fill_explicit = bool(fill_explicit)

    @property
    def has_reset_contents(self) -> bool:
        """Whether the profile sets this region's reset contents itself.

        An explicit ``fill: 0`` counts: it asks for the reset-contents rules,
        unlike a region that omits the keys and keeps the zero clear it
        always had.
        """
        return bool(self._fill_explicit or self.power_loss_fill or self._fill_file)

    @property
    def fill_file(self) -> Optional[str]:
        """Profile path of the reset image written at the region base, if any."""
        return self._fill_file


# A reset image is register-sized state, and its bytes travel to the sweep
# runtime inside a Robot variable.
VOLATILE_FILL_FILE_MAX_BYTES = 4096


def _parse_erase_fill_byte(value: Any, field: str = "memory.erase_fill") -> int:
    if isinstance(value, bool):
        raise ProfileError(
            "{}: expected integer byte 0x00-0xFF, got {!r}".format(field, value)
        )
    parsed = _parse_int(value, field)
    if not (0 <= parsed <= 0xFF):
        raise ProfileError(
            "{} must be 0x00-0xFF, got 0x{:X}".format(field, parsed)
        )
    return parsed


class MemoryConfig:
    __slots__ = (
        "sram_start",
        "sram_end",
        "write_granularity",
        "page_size",
        "page_size_explicit",
        "flash_timing",
        "flash_wear",
        "erase_fill",
        "slots",
        "bootloader_region",
        "trace_address_map",
        "erase_regions",
        "postmortem_partitions",
        "volatile_regions",
        "volatile_regions_auto",
        "retained_regions",
        "vbat_present",
        "persistent_ranges",
        # Private so profiles without it keep their calibration cache
        # material; the setting reaches the key through its Robot variable.
        "_word_wear",
        "_resolved_erase_geometry",
    )

    def __init__(
        self,
        sram_start: int,
        sram_end: int,
        write_granularity: int,
        slots: Dict[str, SlotConfig],
        page_size: int = 4096,
        bootloader_region: Optional[BootloaderRegionConfig] = None,
        trace_address_map: Optional[List[Dict[str, int]]] = None,
        erase_regions: Optional[List[MemoryRegionConfig]] = None,
        postmortem_partitions: Optional[List[MemoryRegionConfig]] = None,
        volatile_regions: Optional[List[MemoryRegionConfig]] = None,
        volatile_regions_auto: bool = False,
        page_size_explicit: Optional[bool] = None,
        erase_fill: Optional[int] = None,
        retained_regions: Optional[List[MemoryRegionConfig]] = None,
        vbat_present: Optional[bool] = None,
        flash_timing: Optional[str | Dict[str, int]] = None,
        flash_wear: Optional[Dict[str, Any]] = None,
        persistent_ranges: Optional[List[MemoryRegionConfig]] = None,
        word_wear: Optional[Dict[str, int]] = None,
    ) -> None:
        self.flash_timing = flash_timing
        self.flash_wear = flash_wear
        self._word_wear = dict(word_wear) if word_wear else None
        self.sram_start = sram_start
        self.sram_end = sram_end
        if isinstance(write_granularity, bool) or not isinstance(write_granularity, int) or write_granularity <= 0:
            raise ProfileError(
                "memory.write_granularity: expected positive integer, got {!r}".format(
                    write_granularity
                )
            )
        self.write_granularity = write_granularity
        self._resolved_erase_geometry = None
        self.page_size = page_size
        self.page_size_explicit = (
            bool(page_size != 4096)
            if page_size_explicit is None
            else bool(page_size_explicit)
        )
        self.erase_fill = (
            _parse_erase_fill_byte(erase_fill, "memory.erase_fill")
            if erase_fill is not None
            else None
        )
        self.slots = slots
        self.bootloader_region = bootloader_region
        # Optional mapping from backend trace offsets to CPU-visible absolute
        # addresses.  This is needed for aliased memories while preserving
        # the historical zero-based trace format.
        self.trace_address_map = trace_address_map or []
        self.erase_regions = erase_regions or []
        self.postmortem_partitions = postmortem_partitions or []
        self.volatile_regions = volatile_regions or []
        self.volatile_regions_auto = bool(volatile_regions_auto)
        self.retained_regions = retained_regions or []
        self.vbat_present = vbat_present
        self.persistent_ranges = persistent_ranges or []

    @property
    def word_wear(self) -> Optional[Dict[str, int]]:
        """``{"correctable_after": C, "uncorrectable_after": U}`` or None when off."""
        return self._word_wear


class ResidualImageConfig:
    """Configuration for residual-image testing on direct-XIP bootloaders.

    When a smaller image replaces a larger one in-place, stale bytes from the
    previous image may remain in the slot tail.  On MRAM (no erase cycle) this
    is guaranteed; on flash it depends on whether the OTA process erases the
    full slot before writing.

    ``slot`` names the memory slot to contaminate (must exist in memory.slots).
    ``prior_image`` is the path to the larger (old) image binary (optional if
    ``fill_pattern`` is set -- the fill alone can model an erased slot).
    ``fill_pattern`` optionally fills the slot before any image load.  When set
    WITHOUT ``prior_image``, it fills the full slot then the actual image is
    loaded on top.  When set WITH ``prior_image``, the prior image is loaded
    first, then the region from actual_image_size to prior_image_size is filled
    (the residual tail only).
    """

    __slots__ = ("slot", "prior_image", "fill_pattern")

    def __init__(
        self,
        slot: str,
        prior_image: Optional[str] = None,
        fill_pattern: Optional[int] = None,
    ) -> None:
        self.slot = slot
        self.prior_image = prior_image
        if fill_pattern is not None:
            fill_pattern = int(fill_pattern)
            if not (0 <= fill_pattern <= 0xFF):
                raise ProfileError(
                    "residual_image.fill_pattern must be 0x00-0xFF, got 0x{:02X}".format(
                        fill_pattern
                    )
                )
        self.fill_pattern = fill_pattern


class MemoryCheck:
    """Post-execution memory assertion."""

    __slots__ = (
        "address",
        "expected_value",
        "mask",
        "op",
        "image",
        "width",
        "symbol",
        "image_addresses",
    )

    def __init__(
        self,
        address: Optional[int] = None,
        expected_value: Optional[int] = None,
        mask: int = 0xFFFFFFFF,
        op: str = "eq",
        image: Optional[str] = None,
        width: int = 4,
        symbol: Optional[str] = None,
        image_addresses: Optional[Dict[str, int]] = None,
    ) -> None:
        self.address = int(address) if address is not None else None
        self.expected_value = int(expected_value) if expected_value is not None else None
        self.mask = int(mask)
        if op not in ("eq", "ne", "ge", "le", "nonzero"):
            raise ProfileError(
                "memory_check: op must be one of eq, ne, ge, le, nonzero; got '{}'".format(op)
            )
        self.op = op
        self.image = image
        self.width = width
        self.symbol = symbol
        self.image_addresses = dict(image_addresses) if image_addresses else None

    @property
    def is_image_scoped(self) -> bool:
        return (
            self.image is not None
            or bool(self.image_addresses)
        )

    def address_for_image(self, matched_image: Optional[str]) -> Optional[int]:
        if self.image is not None and self.image != matched_image:
            return None
        if self.image_addresses:
            if matched_image not in self.image_addresses:
                return None
            return int(self.image_addresses[matched_image])
        return self.address


class ApprovedImageRunning:
    """Atomic digest, executable-extent, and dwell success criterion."""

    __slots__ = ("slot", "images", "dwell_s")

    def __init__(
        self,
        slot: str,
        images: List[str],
        dwell_s: float = DEFAULT_APPROVED_IMAGE_DWELL_S,
    ) -> None:
        self.slot = str(slot).strip()
        self.images = list(images)
        self.dwell_s = float(dwell_s)


class SuccessCriteria:
    __slots__ = (
        "vtor_in_slot",
        "vector_table_offset",
        "vector_table_offset_source",
        "pc_in_slot",
        "marker_address",
        "marker_value",
        "image_hash",
        "expected_image",
        "allowed_images",
        "image_hash_slot",
        "image_hash_extent",
        "otadata_expect",
        "otadata_expect_scope",
        "bootloader_integrity",
        "config_checks",
        "boot_register_values",
        "max_reset_vector_offset",
        "memory_checks",
        "terminal_after_reset",
        "allow_fault_after_success",
        "approved_image_running",
        "previous_image",
    )

    def __init__(
        self,
        vtor_in_slot: Optional[str] = None,
        vector_table_offset: int = 0,
        pc_in_slot: Optional[str] = None,
        marker_address: Optional[int] = None,
        marker_value: Optional[int] = None,
        image_hash: bool = False,
        expected_image: Optional[str] = None,
        allowed_images: Optional[List[str]] = None,
        image_hash_slot: Optional[str] = None,
        otadata_expect: Optional[Dict[str, List[str]]] = None,
        otadata_expect_scope: str = "always",
        bootloader_integrity: bool = False,
        config_checks: Optional[List[ConfigCheck]] = None,
        boot_register_values: Optional[Dict[str, int]] = None,
        max_reset_vector_offset: Optional[int] = None,
        memory_checks: Optional[List["MemoryCheck"]] = None,
        terminal_after_reset: bool = False,
        allow_fault_after_success: bool = False,
        vector_table_offset_source: Optional[str] = None,
        approved_image_running: Optional[ApprovedImageRunning] = None,
        image_hash_extent: Union[int, str] = "auto",
        previous_image: Optional[str] = None,
    ) -> None:
        self.image_hash_extent = parse_image_hash_extent(image_hash_extent)
        self.vtor_in_slot = vtor_in_slot
        self.vector_table_offset = max(0, int(vector_table_offset))
        # "image_header" until resolve_image_header_vector_offset() replaces
        # vector_table_offset with the expected image's ih_hdr_size.
        self.vector_table_offset_source = vector_table_offset_source
        self.pc_in_slot = pc_in_slot
        self.marker_address = marker_address
        self.marker_value = marker_value
        self.image_hash = image_hash
        self.expected_image = expected_image
        self.allowed_images = list(allowed_images or [])
        self.image_hash_slot = image_hash_slot
        self.otadata_expect = otadata_expect or {}
        self.otadata_expect_scope = otadata_expect_scope
        self.bootloader_integrity = bootloader_integrity
        self.config_checks = config_checks or []
        self.boot_register_values = boot_register_values or {}
        if max_reset_vector_offset is not None:
            max_reset_vector_offset = int(max_reset_vector_offset)
            if max_reset_vector_offset < 0:
                raise ProfileError(
                    "success_criteria.max_reset_vector_offset must be >= 0, got {}".format(
                        max_reset_vector_offset
                    )
                )
        self.max_reset_vector_offset = max_reset_vector_offset
        self.memory_checks = memory_checks or []
        self.terminal_after_reset = bool(terminal_after_reset)
        self.allow_fault_after_success = bool(allow_fault_after_success)
        self.approved_image_running = approved_image_running
        self.previous_image = previous_image

    @property
    def has_image_scoped_checks(self) -> bool:
        return any(
            check.is_image_scoped
            for check in (*self.memory_checks, *self.config_checks)
        )



class MultiFaultConfig:
    """Configuration for multi-fault (sequential interruption) sweeps."""

    __slots__ = (
        "enabled",
        "max_faults_per_run",
        "strategy",
        "fallback_strategy",
        "max_pairs",
        "seed",
        "sequences",
        "sequence_stage_types",
    )

    def __init__(
        self,
        enabled: bool = False,
        max_faults_per_run: int = 2,
        strategy: str = "pairwise_interesting",
        fallback_strategy: str = "boundary_pairs",
        max_pairs: int = 5000,
        seed=None,
        sequences=None,
        sequence_stage_types=None,
    ) -> None:
        self.enabled = enabled
        self.max_faults_per_run = max(2, int(max_faults_per_run))
        if self.max_faults_per_run > MAX_MULTI_FAULTS_PER_RUN:
            raise ProfileError(
                "fault_sweep.multi_fault.max_faults_per_run exceeds safety "
                "limit {}".format(MAX_MULTI_FAULTS_PER_RUN)
            )
        self.strategy = strategy
        self.fallback_strategy = fallback_strategy
        self.max_pairs = max(1, int(max_pairs))
        if self.max_pairs > MAX_MULTI_FAULT_PAIRS:
            raise ProfileError(
                "fault_sweep.multi_fault.max_pairs exceeds safety limit {}".format(
                    MAX_MULTI_FAULT_PAIRS
                )
            )
        self.seed = seed
        self.sequences = sequences or []
        self.sequence_stage_types = sequence_stage_types or []


class Phase2FaultConfig:
    """Configuration for injecting faults during Phase 2 recovery writes."""

    __slots__ = (
        "enabled",
        "first_fault_types",
        "fault_types",
        "max_points",
        "pairs",
        "typed_pairs",
        "chains",
        "state_search",
    )

    def __init__(
        self,
        enabled: bool = False,
        first_fault_types: Optional[List[str]] = None,
        fault_types: Optional[List[str]] = None,
        max_points: int = 0,
        pairs: Optional[List[Tuple[int, int]]] = None,
        chains: Optional[List[List[Tuple[int, str]]]] = None,
        state_search: Optional["RecoveryStateSearchConfig"] = None,
        typed_pairs: Optional[List[Tuple[int, Optional[str], int, Optional[str]]]] = None,
    ) -> None:
        self.enabled = enabled
        self.first_fault_types = (
            ["power_loss"]
            if first_fault_types is None
            else list(first_fault_types)
        )
        self.fault_types = ["power_loss"] if fault_types is None else list(fault_types)
        self.max_points = max(0, int(max_points))
        self.pairs = list(pairs or [])
        self.typed_pairs = list(typed_pairs or [])
        self.chains = [list(chain) for chain in (chains or [])]
        self.state_search = state_search or RecoveryStateSearchConfig()
        if self.max_points > MAX_PROFILE_FAULT_POINTS:
            raise ProfileError(
                "fault_sweep.phase2_fault.max_points exceeds safety limit {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )


class ChainCorpusConfig:
    """Persistent recovery-chain replay and retention policy."""

    __slots__ = (
        "path",
        "output_path",
        "replay_max_entries",
        "replay_max_wall_time_s",
        "retain_not_found_runs",
        "max_entries",
        "error_on_regression",
        "error_on_different_failure",
        "error_on_not_found",
        "error_on_deferred",
        "error_on_approximate",
        "accept_group_size_change",
        "seed_chains",
        "replay_shard",
        "_error_on_deferred_explicit",
    )

    def __init__(
        self,
        path: Optional[str] = None,
        output_path: Optional[str] = None,
        replay_max_entries: int = 100,
        replay_max_wall_time_s: Optional[float] = None,
        retain_not_found_runs: int = 3,
        max_entries: int = 1000,
        error_on_regression: bool = False,
        error_on_different_failure: bool = False,
        error_on_not_found: bool = False,
        error_on_deferred: bool = False,
        error_on_approximate: bool = False,
        accept_group_size_change: bool = False,
        seed_chains: Optional[List[str]] = None,
        replay_shard: Any = 0,
        error_on_deferred_explicit: bool = False,
    ) -> None:
        self.path = str(path).strip() if path is not None else None
        if self.path == "":
            raise ProfileError("state_search.corpus.path must not be empty")
        self.output_path = str(output_path).strip() if output_path is not None else None
        if self.output_path == "":
            raise ProfileError("state_search.corpus.output_path must not be empty")
        self._error_on_deferred_explicit = bool(error_on_deferred_explicit)
        if type(replay_max_entries) is not int or not 0 <= replay_max_entries <= MAX_PROFILE_FAULT_POINTS:
            raise ProfileError(
                "state_search.corpus.replay_max_entries must be an integer from 0 through {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )
        self.replay_max_entries = replay_max_entries
        if replay_max_wall_time_s is not None:
            replay_max_wall_time_s = _parse_positive_float(
                replay_max_wall_time_s, "state_search.corpus.replay_max_wall_time_s"
            )
        self.replay_max_wall_time_s = replay_max_wall_time_s
        if type(retain_not_found_runs) is not int or not 0 <= retain_not_found_runs <= 1000000:
            raise ProfileError(
                "state_search.corpus.retain_not_found_runs must be a non-negative integer"
            )
        self.retain_not_found_runs = retain_not_found_runs
        if type(max_entries) is not int or not 1 <= max_entries <= MAX_PROFILE_FAULT_POINTS:
            raise ProfileError(
                "state_search.corpus.max_entries must be an integer from 1 through {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )
        self.max_entries = max_entries
        self.error_on_regression = bool(error_on_regression)
        self.error_on_different_failure = bool(error_on_different_failure)
        self.error_on_not_found = bool(error_on_not_found)
        self.error_on_deferred = bool(error_on_deferred)
        self.error_on_approximate = bool(error_on_approximate)
        self.accept_group_size_change = bool(accept_group_size_change)
        if replay_shard != "all" and (type(replay_shard) is not int or replay_shard < 0):
            raise ProfileError(
                "state_search.corpus.replay_shard must be a non-negative integer or 'all'"
            )
        self.replay_shard = replay_shard
        if seed_chains is None:
            seed_chains = []
        if not isinstance(seed_chains, list) or not all(
            isinstance(item, str) and item.strip() for item in seed_chains
        ):
            raise ProfileError("state_search.corpus.seed_chains must be a list of point-id strings")
        # Validate the established point-id grammar without importing the host
        # persistence module into Renode-facing profile code.
        point = re.compile(r"^\s*[we]\[\d+\]\s*$", re.IGNORECASE)
        for chain in seed_chains:
            tokens = re.split(r"\s*(?:->|,)\s*", chain.strip())
            if not tokens or any(point.fullmatch(token) is None for token in tokens):
                raise ProfileError(
                    "state_search.corpus.seed_chains contains invalid point-id chain {!r}".format(chain)
                )
        self.seed_chains = list(seed_chains)
        if self.seed_chains and not self.path:
            raise ProfileError("state_search.corpus.seed_chains requires corpus.path")

    @property
    def enabled(self) -> bool:
        return bool(self.path or self.seed_chains)

    def to_runtime_dict(self) -> Dict[str, Any]:
        return {
            "replay_max_entries": self.replay_max_entries,
            "replay_max_wall_time_s": self.replay_max_wall_time_s,
            "retain_not_found_runs": self.retain_not_found_runs,
            "max_entries": self.max_entries,
            "error_on_regression": self.error_on_regression,
            "error_on_different_failure": self.error_on_different_failure,
            "error_on_not_found": self.error_on_not_found,
            "error_on_deferred": self.error_on_deferred,
            "error_on_approximate": self.error_on_approximate,
            "accept_group_size_change": self.accept_group_size_change,
            **({"replay_shard": self.replay_shard} if self.replay_shard != 0 else {}),
        }


def _parse_first_cut_keys(raw: Any, context: str) -> List[Dict[str, Any]]:
    """Validate first-cut keys with the canonical chain-key schema."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("{}: expected list".format(context))
    keys: List[Dict[str, Any]] = []
    required = {
        "kind", "function", "call_chain", "target", "occurrence", "index_hint",
    }
    optional = {"group_size_hint", "call_chain_occurrence_hint"}
    for index, value in enumerate(raw):
        item_context = "{}[{}]".format(context, index)
        if not isinstance(value, dict):
            raise ProfileError("{}: expected mapping".format(item_context))
        missing = sorted(required - set(value))
        unknown = sorted(set(value) - required - optional)
        if missing or unknown:
            raise ProfileError(
                "{}: invalid chain key (missing={}, unknown={})".format(
                    item_context, missing, unknown
                )
            )
        kind = value["kind"]
        if kind not in ("write", "erase"):
            raise ProfileError("{}.kind: expected write or erase".format(item_context))
        function = value["function"]
        if not isinstance(function, str) or not function.strip():
            raise ProfileError("{}.function: expected non-empty text".format(item_context))
        call_chain = value["call_chain"]
        if not isinstance(call_chain, list) or not all(
            isinstance(frame, str) and frame.strip() for frame in call_chain
        ):
            raise ProfileError(
                "{}.call_chain: expected a list of function names".format(item_context)
            )
        target = value["target"]
        if not isinstance(target, dict) or set(target) not in (
            {"address"}, {"range", "offset"}
        ):
            raise ProfileError(
                "{}.target: expected address or range and offset".format(item_context)
            )
        if "address" in target:
            address = target["address"]
            if type(address) is not int or not 0 <= address <= 0xFFFFFFFF:
                raise ProfileError(
                    "{}.target.address: expected uint32".format(item_context)
                )
            normalized_target = {"address": int(address)}
        else:
            range_name = target["range"]
            offset = target["offset"]
            if not isinstance(range_name, str) or not range_name.strip():
                raise ProfileError(
                    "{}.target.range: expected non-empty text".format(item_context)
                )
            if type(offset) is not int or not 0 <= offset <= 0xFFFFFFFF:
                raise ProfileError(
                    "{}.target.offset: expected uint32".format(item_context)
                )
            normalized_target = {"range": range_name.strip(), "offset": int(offset)}
        occurrence = value["occurrence"]
        index_hint = value["index_hint"]
        if type(occurrence) is not int or not 1 <= occurrence <= MAX_PROFILE_FAULT_POINTS:
            raise ProfileError(
                "{}.occurrence: expected a positive bounded integer".format(item_context)
            )
        if type(index_hint) is not int or not 0 <= index_hint < MAX_PROFILE_FAULT_POINTS:
            raise ProfileError(
                "{}.index_hint: expected a bounded non-negative integer".format(item_context)
            )
        normalized = {
            "kind": kind,
            "function": function.strip(),
            "call_chain": [frame.strip() for frame in call_chain],
            "target": normalized_target,
            "occurrence": int(occurrence),
            "index_hint": int(index_hint),
        }
        for field in sorted(optional):
            if field not in value:
                continue
            hint = value[field]
            if (
                type(hint) is not int
                or not 1 <= hint <= MAX_PROFILE_FAULT_POINTS
            ):
                raise ProfileError(
                    "{}.{}: expected a positive bounded integer".format(
                        item_context, field
                    )
                )
            normalized[field] = int(hint)
        keys.append(normalized)
    return keys


def _validate_worker_sizing_spec(
    raw_workers: Any,
    *,
    max_workers: Any = None,
    worker_memory_headroom: Any = None,
    worker_memory_growth_factor: Any = None,
    context: str,
    default_workers: Optional[int],
) -> Tuple[Optional[Union[int, str]], Optional[int], Optional[float], Optional[float]]:
    """Validate ``workers``, ``max_workers``, ``worker_memory_headroom``, and ``worker_memory_growth_factor``.

    Supports:
      - ``workers: 1..64`` (explicit integer)
      - ``workers: auto`` (memory-aware auto sizing)
      - ``workers: {mode: auto, max: 1..64, headroom: (0, 1], growth_factor: [1, 16]}``
      - Sibling ``max_workers``, ``worker_memory_headroom``, and ``worker_memory_growth_factor``
    """

    def _parse_bound_int(value: Any, field_ctx: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > 64:
            raise ProfileError(
                "{}: expected an integer from 1 through 64".format(field_ctx)
            )
        return int(value)

    def _parse_headroom_float(value: Any, field_ctx: str) -> float:
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(float(value))
            or not (0.0 < float(value) <= 1.0)
        ):
            raise ProfileError(
                "{}: expected a finite number in (0, 1]".format(field_ctx)
            )
        return float(value)

    def _parse_growth_float(value: Any, field_ctx: str) -> float:
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(float(value))
            or not (1.0 <= float(value) <= 16.0)
        ):
            raise ProfileError(
                "{}: expected a finite number in [1.0, 16.0]".format(field_ctx)
            )
        return float(value)

    map_max: Optional[int] = None
    map_headroom: Optional[float] = None
    map_growth: Optional[float] = None

    if raw_workers is None:
        parsed_workers: Optional[Union[int, str]] = default_workers
    elif isinstance(raw_workers, str) and raw_workers.strip().lower() == "auto":
        parsed_workers = "auto"
    elif isinstance(raw_workers, dict):
        workers_ctx = "{}.workers".format(context)
        if not raw_workers:
            raise ProfileError(
                "{}: mapping must specify at least one field (use 'auto' or an integer 1..64)".format(
                    workers_ctx
                )
            )
        allowed_map_keys = _schema_strict_keys("fault_sweep.workers")
        unknown_keys = sorted(str(k) for k in set(raw_workers) - allowed_map_keys)
        if unknown_keys:
            raise ProfileError(
                "{}: unknown field(s): {}".format(workers_ctx, ", ".join(unknown_keys))
            )
        raw_mode = raw_workers.get("mode", "auto")
        if not isinstance(raw_mode, str) or raw_mode.strip().lower() != "auto":
            raise ProfileError(
                "{}.mode: expected 'auto' (use an integer 1..64 for explicit worker counts)".format(
                    workers_ctx
                )
            )
        parsed_workers = "auto"
        raw_max_a = raw_workers.get("max")
        raw_max_b = raw_workers.get("max_workers")
        if raw_max_a is not None:
            map_max = _parse_bound_int(raw_max_a, "{}.max".format(workers_ctx))
        if raw_max_b is not None:
            parsed_b = _parse_bound_int(raw_max_b, "{}.max_workers".format(workers_ctx))
            if map_max is not None and map_max != parsed_b:
                raise ProfileError(
                    "{}: conflicting 'max' ({}) and 'max_workers' ({})".format(
                        workers_ctx, map_max, parsed_b
                    )
                )
            map_max = parsed_b
        raw_hr_a = raw_workers.get("headroom")
        raw_hr_b = raw_workers.get("memory_headroom")
        if raw_hr_a is not None:
            map_headroom = _parse_headroom_float(
                raw_hr_a, "{}.headroom".format(workers_ctx)
            )
        if raw_hr_b is not None:
            parsed_hr_b = _parse_headroom_float(
                raw_hr_b, "{}.memory_headroom".format(workers_ctx)
            )
            if map_headroom is not None and not math.isclose(map_headroom, parsed_hr_b):
                raise ProfileError(
                    "{}: conflicting 'headroom' and 'memory_headroom'".format(workers_ctx)
                )
            map_headroom = parsed_hr_b
        raw_gf_a = raw_workers.get("growth_factor")
        raw_gf_b = raw_workers.get("memory_growth_factor")
        if raw_gf_a is not None:
            map_growth = _parse_growth_float(
                raw_gf_a, "{}.growth_factor".format(workers_ctx)
            )
        if raw_gf_b is not None:
            parsed_gf_b = _parse_growth_float(
                raw_gf_b, "{}.memory_growth_factor".format(workers_ctx)
            )
            if map_growth is not None and not math.isclose(map_growth, parsed_gf_b):
                raise ProfileError(
                    "{}: conflicting 'growth_factor' and 'memory_growth_factor'".format(
                        workers_ctx
                    )
                )
            map_growth = parsed_gf_b
    elif (
        isinstance(raw_workers, bool)
        or not isinstance(raw_workers, int)
        or raw_workers < 1
        or raw_workers > 64
    ):
        raise ProfileError(
            "{}.workers: expected an integer from 1 through 64, 'auto', or a mapping".format(
                context
            )
        )
    else:
        parsed_workers = int(raw_workers)

    parsed_max_workers: Optional[int] = map_max
    if max_workers is not None:
        sibling_max = _parse_bound_int(max_workers, "{}.max_workers".format(context))
        if parsed_max_workers is not None and parsed_max_workers != sibling_max:
            raise ProfileError(
                "{}: conflicting workers.max ({}) and max_workers ({})".format(
                    context, parsed_max_workers, sibling_max
                )
            )
        parsed_max_workers = sibling_max

    parsed_headroom: Optional[float] = map_headroom
    if worker_memory_headroom is not None:
        sibling_hr = _parse_headroom_float(
            worker_memory_headroom, "{}.worker_memory_headroom".format(context)
        )
        if parsed_headroom is not None and not math.isclose(parsed_headroom, sibling_hr):
            raise ProfileError(
                "{}: conflicting workers.headroom and worker_memory_headroom".format(
                    context
                )
            )
        parsed_headroom = sibling_hr

    parsed_growth: Optional[float] = map_growth
    if worker_memory_growth_factor is not None:
        sibling_gf = _parse_growth_float(
            worker_memory_growth_factor,
            "{}.worker_memory_growth_factor".format(context),
        )
        if parsed_growth is not None and not math.isclose(parsed_growth, sibling_gf):
            raise ProfileError(
                "{}: conflicting workers.growth_factor and worker_memory_growth_factor".format(
                    context
                )
            )
        parsed_growth = sibling_gf

    if (
        isinstance(parsed_workers, int)
        and parsed_max_workers is not None
        and parsed_workers > parsed_max_workers
    ):
        raise ProfileError(
            "{}: explicit workers ({}) exceeds max_workers ({})".format(
                context, parsed_workers, parsed_max_workers
            )
        )

    return parsed_workers, parsed_max_workers, parsed_headroom, parsed_growth


class RecoveryStateSearchConfig:
    """Trace-derived recovery-state exploration limits and selection."""

    __slots__ = (
        "enabled",
        "plan_only",
        "replay_only",
        "first_cut_mode",
        "first_cut_mode_explicit",
        "use_distinct_first_cuts",
        "max_distinct_states",
        "first_cut_ranges",
        "first_cut_keys",
        "max_cuts",
        "max_new_states",
        "max_wall_time_s",
        "address_ranges",
        "cross_check_every",
        "determinism_preflight",
        "determinism_preflight_explicit",
        "shard_count",
        "shard_index",
        "shard_partition",
        "order",
        "max_boots_without_new_coverage",
        "corpus",
        "read_set_reuse_enabled",
        "read_set_verify_every",
        "read_set_max_entries",
        "snapshot_start_enabled",
        "snapshot_start_address",
        "snapshot_start_verify_every",
        "snapshot_start_followup_cycles",
        "workers",
        "workers_explicit",
        "max_workers",
        "worker_memory_headroom",
        "worker_memory_growth_factor",
        "strip_driver_functions",
    )

    def __init__(
        self,
        enabled: bool = False,
        first_cut_mode: str = "quick",
        first_cut_mode_explicit: bool = False,
        use_distinct_first_cuts: bool = False,
        max_distinct_states: Optional[int] = None,
        first_cut_ranges: Optional[List[Tuple[int, int]]] = None,
        first_cut_keys: Optional[List[Dict[str, Any]]] = None,
        max_cuts: int = 2,
        max_new_states: int = 1000,
        max_wall_time_s: float = 900.0,
        address_ranges: Optional[List[Tuple[int, int]]] = None,
        cross_check_every: int = 100,
        plan_only: bool = False,
        replay_only: bool = False,
        shard_count: int = 1,
        shard_index: int = 0,
        shard_partition: str = "state_identity",
        order: str = "breadth_first",
        max_boots_without_new_coverage: Optional[int] = None,
        determinism_preflight: int = 0,
        determinism_preflight_explicit: bool = False,
        corpus: Optional[ChainCorpusConfig] = None,
        read_set_reuse_enabled: bool = False,
        read_set_verify_every: int = 10,
        read_set_max_entries: int = 4096,
        snapshot_start_enabled: bool = False,
        snapshot_start_address: Optional[Any] = None,
        snapshot_start_verify_every: int = 10,
        snapshot_start_followup_cycles: bool = True,
        workers: Union[int, str, Dict[str, Any]] = 1,
        workers_explicit: bool = False,
        max_workers: Optional[int] = None,
        worker_memory_headroom: Optional[float] = None,
        worker_memory_growth_factor: Optional[float] = None,
        strip_driver_functions: bool = True,
    ) -> None:
        self.strip_driver_functions = bool(strip_driver_functions)
        self.enabled = bool(enabled)
        self.plan_only = bool(plan_only)
        self.replay_only = bool(replay_only)
        if self.plan_only and not self.enabled:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.plan_only requires state_search.enabled"
            )
        if self.replay_only and not self.enabled:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.replay_only requires state_search.enabled"
            )
        if self.plan_only and self.replay_only:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search cannot enable both plan_only and replay_only"
            )
        if type(determinism_preflight) is not int or not 0 <= determinism_preflight <= MAX_PROFILE_FAULT_POINTS:
            raise ProfileError("state_search.determinism_preflight must be a non-negative first-cut count")
        if determinism_preflight and not self.enabled:
            raise ProfileError("state_search.determinism_preflight requires state_search.enabled")
        self.determinism_preflight = determinism_preflight
        self.determinism_preflight_explicit = bool(determinism_preflight_explicit)
        self.first_cut_mode = str(first_cut_mode).strip().lower()
        self.first_cut_mode_explicit = bool(first_cut_mode_explicit)
        self.use_distinct_first_cuts = bool(
            use_distinct_first_cuts or self.first_cut_mode == "distinct_states"
        )
        self.max_distinct_states = (
            None if max_distinct_states is None else int(max_distinct_states)
        )
        if self.first_cut_mode not in (
            "quick", "all", "ranges", "distinct_states", "keys"
        ):
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.first_cuts.mode: "
                "expected quick, all, ranges, distinct_states, or keys"
            )
        self.first_cut_ranges = list(first_cut_ranges or [])
        self.first_cut_keys = _parse_first_cut_keys(
            first_cut_keys,
            "fault_sweep.phase2_fault.state_search.first_cuts.keys",
        )
        if self.first_cut_mode == "ranges" and not self.first_cut_ranges:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.first_cuts.ranges: "
                "at least one range is required when mode is ranges"
            )
        if self.first_cut_mode != "ranges" and self.first_cut_ranges:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.first_cuts.ranges: "
                "only valid when mode is ranges"
            )
        if self.first_cut_mode == "keys" and not self.first_cut_keys:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.first_cuts.keys: "
                "at least one key is required when mode is keys"
            )
        if self.first_cut_mode != "keys" and self.first_cut_keys:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.first_cuts.keys: "
                "only valid when mode is keys"
            )
        self.max_cuts = _parse_int(
            max_cuts, "fault_sweep.phase2_fault.state_search.max_cuts"
        )
        if self.max_cuts < 2 or self.max_cuts > 8:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.max_cuts: "
                "expected an integer from 2 through 8"
            )
        self.max_new_states = _parse_int(
            max_new_states, "fault_sweep.phase2_fault.state_search.max_new_states"
        )
        if self.max_new_states < 1 or self.max_new_states > MAX_PROFILE_FAULT_POINTS:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.max_new_states: "
                "expected an integer from 1 through {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )
        self.max_wall_time_s = _parse_positive_float(
            max_wall_time_s, "fault_sweep.phase2_fault.state_search.max_wall_time_s"
        )
        if not (0 < self.max_wall_time_s <= 86400):
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.max_wall_time_s: "
                "expected a positive number no greater than 86400"
            )
        if type(shard_count) is not int or shard_count < 1:
            raise ProfileError("state_search.shard_count must be a positive integer")
        if type(shard_index) is not int or not 0 <= shard_index < shard_count:
            raise ProfileError("state_search.shard_index must be an integer in [0, shard_count)")
        self.shard_count = shard_count
        self.shard_index = shard_index
        if not isinstance(shard_partition, str):
            raise ProfileError(
                "state_search.shard_partition must be state_identity or call_context"
            )
        self.shard_partition = shard_partition.strip().lower()
        if self.shard_partition not in ("state_identity", "call_context"):
            raise ProfileError(
                "state_search.shard_partition must be state_identity or call_context"
            )
        self.address_ranges = list(address_ranges or [])
        self.cross_check_every = _parse_int(
            cross_check_every,
            "fault_sweep.phase2_fault.state_search.cross_check_every",
        )
        if self.cross_check_every < 0 or self.cross_check_every > MAX_PROFILE_FAULT_POINTS:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.cross_check_every: "
                "expected an integer from 0 through {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )
        if not isinstance(order, str):
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.order: "
                "expected breadth_first, coverage_guided, best_first, or write_site"
            )
        normalized_order = order.strip().lower()
        if normalized_order not in SUPPORTED_STATE_SEARCH_ORDERS:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.order: "
                "expected breadth_first, coverage_guided, best_first, or write_site"
            )
        self.order = normalized_order
        if (
            self.shard_count > 1
            and self.shard_partition == "call_context"
            and self.order in ("coverage_guided", "best_first")
        ):
            raise ProfileError(
                "state_search.shard_partition call_context requires "
                "state_search.order breadth_first or write_site"
            )
        if max_boots_without_new_coverage is not None:
            if (
                isinstance(max_boots_without_new_coverage, bool)
                or not isinstance(max_boots_without_new_coverage, int)
                or max_boots_without_new_coverage < 1
                or max_boots_without_new_coverage > MAX_PROFILE_FAULT_POINTS
            ):
                raise ProfileError(
                    "fault_sweep.phase2_fault.state_search.max_boots_without_new_coverage: "
                    "expected an integer from 1 through {}".format(
                        MAX_PROFILE_FAULT_POINTS
                    )
                )
            self.max_boots_without_new_coverage: Optional[int] = int(
                max_boots_without_new_coverage
            )
        else:
            self.max_boots_without_new_coverage = None
        self.corpus = corpus or ChainCorpusConfig()
        self.read_set_reuse_enabled = bool(read_set_reuse_enabled)
        if self.read_set_reuse_enabled and not self.enabled:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.read_set_reuse requires state_search.enabled"
            )
        if (
            isinstance(read_set_verify_every, bool)
            or not isinstance(read_set_verify_every, int)
            or read_set_verify_every < 1
            or read_set_verify_every > MAX_PROFILE_FAULT_POINTS
        ):
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.read_set_reuse.verify_every: "
                "expected an integer from 1 through {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )
        self.read_set_verify_every = int(read_set_verify_every)
        if (
            isinstance(read_set_max_entries, bool)
            or not isinstance(read_set_max_entries, int)
            or read_set_max_entries < 1
            or read_set_max_entries > MAX_PROFILE_FAULT_POINTS
        ):
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.read_set_reuse.max_entries: "
                "expected an integer from 1 through {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )
        self.read_set_max_entries = int(read_set_max_entries)
        self.snapshot_start_enabled = bool(snapshot_start_enabled)
        if self.snapshot_start_enabled and not self.enabled:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.snapshot_start requires state_search.enabled"
            )
        if snapshot_start_address is None:
            self.snapshot_start_address: Optional[Any] = None
        elif isinstance(snapshot_start_address, bool):
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.snapshot_start.address: "
                "expected integer address or symbol string"
            )
        elif isinstance(snapshot_start_address, int):
            if not 0 <= snapshot_start_address <= 0xFFFFFFFF:
                raise ProfileError(
                    "fault_sweep.phase2_fault.state_search.snapshot_start.address: "
                    "expected 32-bit address"
                )
            self.snapshot_start_address = int(snapshot_start_address)
        elif isinstance(snapshot_start_address, str) and snapshot_start_address.strip():
            raw_addr = snapshot_start_address.strip()
            try:
                parsed_addr = int(raw_addr, 0)
            except ValueError:
                self.snapshot_start_address = raw_addr
            else:
                if not 0 <= parsed_addr <= 0xFFFFFFFF:
                    raise ProfileError(
                        "fault_sweep.phase2_fault.state_search.snapshot_start.address: "
                        "expected 32-bit address"
                    )
                self.snapshot_start_address = parsed_addr
        else:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.snapshot_start.address: "
                "expected integer address or non-empty symbol string"
            )
        if (
            isinstance(snapshot_start_verify_every, bool)
            or not isinstance(snapshot_start_verify_every, int)
            or snapshot_start_verify_every < 1
            or snapshot_start_verify_every > MAX_PROFILE_FAULT_POINTS
        ):
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.snapshot_start.verify_every: "
                "expected an integer from 1 through {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )
        self.snapshot_start_verify_every = int(snapshot_start_verify_every)
        self.snapshot_start_followup_cycles = bool(snapshot_start_followup_cycles)
        (
            parsed_workers,
            parsed_max_workers,
            parsed_headroom,
            parsed_growth_factor,
        ) = _validate_worker_sizing_spec(
            workers,
            max_workers=max_workers,
            worker_memory_headroom=worker_memory_headroom,
            worker_memory_growth_factor=worker_memory_growth_factor,
            context="fault_sweep.phase2_fault.state_search",
            default_workers=1,
        )
        if (
            parsed_workers == "auto"
            or (isinstance(parsed_workers, int) and parsed_workers > 1)
            or parsed_max_workers is not None
            or parsed_headroom is not None
            or parsed_growth_factor is not None
        ) and not self.enabled:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.workers requires state_search.enabled"
            )
        assert parsed_workers is not None
        self.workers: Union[int, str] = parsed_workers
        self.workers_explicit = bool(
            workers_explicit
            or self.workers == "auto"
            or (isinstance(self.workers, int) and self.workers > 1)
        )
        self.max_workers: Optional[int] = parsed_max_workers
        self.worker_memory_headroom: Optional[float] = parsed_headroom
        self.worker_memory_growth_factor: Optional[float] = parsed_growth_factor
        if self.replay_only and self.shard_count != 1:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.replay_only requires shard_count 1"
            )
        if self.corpus.replay_shard != "all" and self.corpus.replay_shard >= self.shard_count:
            raise ProfileError(
                "state_search.corpus.replay_shard must be 'all' or an integer in "
                "[0, shard_count); got {} with shard_count={}".format(
                    self.corpus.replay_shard, self.shard_count
                )
            )

    def to_runtime_dict(self) -> Dict[str, Any]:
        first_cuts_payload: Dict[str, Any] = {
            "mode": self.first_cut_mode,
            "ranges": [
                {"start": start, "end": end}
                for start, end in self.first_cut_ranges
            ],
        }
        if self.use_distinct_first_cuts or self.first_cut_mode == "distinct_states":
            first_cuts_payload["distinct_states"] = True
            if self.max_distinct_states is not None:
                first_cuts_payload["max_distinct_states"] = int(
                    self.max_distinct_states
                )
        if self.first_cut_mode == "keys":
            first_cuts_payload["keys"] = [dict(key) for key in self.first_cut_keys]
        payload: Dict[str, Any] = {
            "enabled": self.enabled,
            **({"plan_only": True} if self.plan_only else {}),
            **({"replay_only": True} if self.replay_only else {}),
            "first_cuts": first_cuts_payload,
            "max_cuts": self.max_cuts,
            "max_new_states": self.max_new_states,
            "max_wall_time_s": self.max_wall_time_s,
            "address_ranges": [
                {"start": start, "end": end}
                for start, end in self.address_ranges
            ],
            "cross_check_every": self.cross_check_every,
            **({"determinism_preflight": self.determinism_preflight} if self.determinism_preflight else {}),
            **({"determinism_preflight_explicit": True} if self.determinism_preflight_explicit else {}),
            **({"shard_count": self.shard_count, "shard_index": self.shard_index}
               if self.shard_count > 1 else {}),
            **({"shard_partition": self.shard_partition}
               if self.shard_count > 1 and self.shard_partition != "state_identity" else {}),
            "order": self.order,
            "max_boots_without_new_coverage": self.max_boots_without_new_coverage,
            **({"corpus": self.corpus.to_runtime_dict()} if self.corpus.enabled else {}),
            **(
                {
                    "read_set_reuse": {
                        "enabled": True,
                        "verify_every": self.read_set_verify_every,
                        "max_entries": self.read_set_max_entries,
                    }
                }
                if self.read_set_reuse_enabled
                else {}
            ),
            **(
                {
                    "snapshot_start": {
                        "enabled": True,
                        "address": self.snapshot_start_address,
                        "verify_every": self.snapshot_start_verify_every,
                        "followup_cycles": self.snapshot_start_followup_cycles,
                    }
                }
                if self.snapshot_start_enabled
                else {}
            ),
            **(
                {"workers": self.workers}
                if (
                    self.workers == "auto"
                    or (isinstance(self.workers, int) and self.workers > 1)
                )
                and not self.replay_only
                and not self.plan_only
                else {}
            ),
            **(
                {"max_workers": self.max_workers}
                if self.max_workers is not None
                and not self.replay_only
                and not self.plan_only
                else {}
            ),
            **(
                {"worker_memory_headroom": self.worker_memory_headroom}
                if self.worker_memory_headroom is not None
                and not self.replay_only
                and not self.plan_only
                else {}
            ),
            **(
                {"worker_memory_growth_factor": self.worker_memory_growth_factor}
                if self.worker_memory_growth_factor is not None
                and not self.replay_only
                and not self.plan_only
                else {}
            ),
        }
        return payload


class RecoveryCoverageConfig:
    """Configuration for recovery-boot code coverage recording."""

    __slots__ = (
        "enabled",
        "functions",
        "source_files",
        "address_ranges",
        "mechanism",
        "function_match",
        "scope",
    )

    def __init__(
        self,
        enabled: bool = False,
        functions: Optional[List[str]] = None,
        source_files: Optional[List[str]] = None,
        address_ranges: Optional[List[Tuple[int, int]]] = None,
        mechanism: str = AUTO_COVERAGE_MECHANISM,
        function_match: str = "substring",
        scope: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.enabled = bool(enabled)
        self.functions = list(functions or [])
        self.source_files = list(source_files or [])
        self.address_ranges = list(address_ranges or [])
        normalized_mechanism = (
            str(mechanism or AUTO_COVERAGE_MECHANISM).strip().lower()
        )
        if normalized_mechanism not in COVERAGE_MECHANISM_CHOICES:
            raise ProfileError(
                "fault_sweep.recovery_coverage.mechanism: expected one of {}, got {!r}".format(
                    list(COVERAGE_MECHANISM_CHOICES), mechanism
                )
            )
        self.mechanism = normalized_mechanism
        normalized_function_match = str(function_match or "substring").strip().lower()
        if normalized_function_match not in ("substring", "exact"):
            raise ProfileError(
                "fault_sweep.recovery_coverage.function_match: expected "
                "'substring' or 'exact', got {!r}".format(function_match)
            )
        self.function_match = normalized_function_match
        if self.enabled and not (
            self.functions or self.source_files or self.address_ranges
        ):
            raise ProfileError(
                "fault_sweep.recovery_coverage: requires at least one of "
                "functions, source_files, or address_ranges when enabled"
            )
        self.scope = scope

    def to_runtime_dict(self) -> Dict[str, Any]:
        if not self.enabled:
            return {"enabled": False}
        if isinstance(self.scope, dict):
            return {
                "enabled": True,
                "mechanism": self.scope.get("mechanism", self.mechanism),
                "granularity": self.scope.get("granularity", "function_only"),
                "line_info_available": bool(
                    self.scope.get("line_info_available")
                ),
                "probe_pcs": list(self.scope.get("probe_pcs") or ()),
                "active_intervals": list(
                    self.scope.get("active_intervals") or ()
                ),
                "basic_blocks": [
                    [int(bb["start"]), int(bb["end"])]
                    for bb in (self.scope.get("basic_blocks") or ())
                ],
            }
        return {
            "enabled": True,
            "mechanism": self.mechanism,
            "functions": list(self.functions),
            "source_files": list(self.source_files),
            "address_ranges": [
                {"start": start, "end": end}
                for start, end in self.address_ranges
            ],
        }


class HookFaultConfig:
    """Configuration for injecting faults during boot-cycle hook writes."""

    __slots__ = ("enabled", "fault_types", "max_points")

    def __init__(
        self,
        enabled: bool = False,
        fault_types: Optional[List[str]] = None,
        max_points: int = 0,
    ) -> None:
        self.enabled = enabled
        self.fault_types = ["power_loss"] if fault_types is None else list(fault_types)
        self.max_points = max(0, int(max_points))
        if self.max_points > MAX_PROFILE_FAULT_POINTS:
            raise ProfileError(
                "fault_sweep.hook_fault.max_points exceeds safety limit {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )


class ConfirmCycleConfig:
    """Configuration for confirm-phase fault injection.

    Models the two-phase update pattern where firmware calls a confirm
    function after self-test to promote PENDING_TEST to ACCEPTED and
    ratchet the rollback floor.  Faults are injected during the NVM
    writes that the confirm function performs.
    """

    __slots__ = (
        "enabled",
        "confirm_function",
        "post_confirm_assertions",
        "expected_ratchet_version",
        "fault_types",
        "max_points",
    )

    def __init__(
        self,
        enabled: bool = False,
        confirm_function: Optional[str] = None,
        post_confirm_assertions: Optional[List[Dict[str, Any]]] = None,
        expected_ratchet_version: Optional[int] = None,
        fault_types: Optional[List[str]] = None,
        max_points: int = 0,
    ) -> None:
        self.enabled = enabled
        self.confirm_function = confirm_function
        self.post_confirm_assertions = post_confirm_assertions or []
        self.expected_ratchet_version = expected_ratchet_version
        self.fault_types = ["power_loss"] if fault_types is None else list(fault_types)
        self.max_points = max(0, int(max_points))
        if self.max_points > MAX_PROFILE_FAULT_POINTS:
            raise ProfileError(
                "fault_sweep.confirm_cycle.max_points exceeds safety limit {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )


class ReadFaultConfig:
    """Configuration for read-time bit-flip fault injection."""

    __slots__ = ("target_regions", "bit_flip_count", "fault_probability", "seed")

    def __init__(
        self,
        target_regions: Optional[List[Tuple[int, int]]] = None,
        bit_flip_count: int = 1,
        fault_probability: float = 1.0,
        seed: int = 0,
    ) -> None:
        self.target_regions: List[Tuple[int, int]] = target_regions or []
        parsed_flips = _parse_int(bit_flip_count, "fault_sweep.read_fault_config.bit_flip_count")
        self.bit_flip_count = max(1, parsed_flips)
        self.fault_probability = _parse_probability(
            fault_probability, "fault_sweep.read_fault_config.fault_probability"
        )
        self.seed = _parse_seed(seed, "fault_sweep.read_fault_config.seed")
        for i, (start, end) in enumerate(self.target_regions):
            if end <= start:
                raise ProfileError(
                    "read_fault_config.target_regions[{}]: end (0x{:X}) must be > start (0x{:X})".format(
                        i, end, start
                    )
                )

class I2CFaultConfig:
    """Configuration for I2C bus fault injection via I2CFaultProxy.

    Models faults on the I2C bus between the CPU and an external device
    (e.g. a secure element used for signature verification during boot).
    The proxy peripheral intercepts I2C transactions and injects the
    configured fault at a specified transaction index.
    """

    __slots__ = (
        "peripheral_name",
        "target_address",
        "fault_types",
        "fault_types_explicit",
        "fault_at_transaction",
        "fault_seed",
    )

    def __init__(
        self,
        peripheral_name: str = "i2cProxy",
        target_address: int = 0,
        fault_types: Optional[List[str]] = None,
        fault_at_transaction: int = 0,
        fault_seed: int = 0,
    ) -> None:
        self.peripheral_name = peripheral_name
        if not (0 <= target_address <= 127):
            raise ProfileError(
                "i2c_fault_config.target_address must be 0-127 (7-bit I2C address), got {}".format(
                    target_address
                )
            )
        self.target_address = target_address
        valid_i2c = {"i2c_nack", "i2c_timeout", "i2c_bit_flip", "i2c_truncated", "i2c_wrong_address"}
        self.fault_types_explicit = fault_types is not None
        supplied = fault_types or ["i2c_nack"]
        for ft in supplied:
            if ft not in valid_i2c:
                raise ProfileError(
                    "i2c_fault_config.fault_types: unknown I2C fault type {!r}. "
                    "Valid: {}".format(ft, sorted(valid_i2c))
                )
        self.fault_types: List[str] = supplied
        self.fault_at_transaction = max(
            0,
            _parse_int(
                fault_at_transaction,
                "fault_sweep.i2c_fault_config.fault_at_transaction",
            ),
        )
        self.fault_seed = _parse_seed(
            fault_seed, "fault_sweep.i2c_fault_config.fault_seed"
        )


class InstructionSkipConfig:
    """Configuration for instruction-skip (voltage glitch) fault injection.

    Models a voltage glitch that causes the CPU to skip one or more
    instructions.  Each fault point is an instruction address; the sweep
    replaces the instruction at that address with a Thumb NOP (``0xBF00``)
    and verifies the system still boots correctly.

    ``target_addresses`` is a list of ``(start, end)`` address ranges to
    scan.  Fault points are instruction addresses, not arbitrary halfword
    offsets: the planner skips second halfwords of 32-bit Thumb
    instructions.  ``skip_count`` controls how many consecutive
    instructions to NOP (default 1).
    """

    __slots__ = ("target_addresses", "skip_count", "include_literal_pools", "severity_model")

    def __init__(
        self,
        target_addresses: Optional[List[Tuple[int, int]]] = None,
        skip_count: int = 1,
        include_literal_pools: bool = False,
        severity_model: str = "security",
    ) -> None:
        self.target_addresses: List[Tuple[int, int]] = target_addresses or []
        self.skip_count = max(1, int(skip_count))
        self.include_literal_pools = bool(include_literal_pools)
        self.severity_model = str(severity_model or "security").strip().lower() or "security"
        if self.severity_model not in {"security", "availability"}:
            raise ProfileError(
                "instruction_skip_config.severity_model: expected 'security' or 'availability'"
            )
        for i, (start, end) in enumerate(self.target_addresses):
            if end <= start:
                raise ProfileError(
                    "instruction_skip_config.target_addresses[{}]: "
                    "end (0x{:X}) must be > start (0x{:X})".format(i, end, start)
                )
            if start % 2 != 0:
                raise ProfileError(
                    "instruction_skip_config.target_addresses[{}]: "
                    "start (0x{:X}) must be halfword-aligned".format(i, start)
                )


class TimedBitCorruptionConfig:
    """Configuration for timed bit-corruption (TOCTOU) fault injection.

    Models time-of-check-to-time-of-use vulnerabilities where memory is
    re-read after validation.  Each pair specifies a trigger address
    (code point where the read-fault is armed) and a corrupt address
    (memory address that returns corrupted data on next read).
    """

    __slots__ = ("pairs",)

    def __init__(self, pairs=None):
        self.pairs = pairs or []
        for i, pair in enumerate(self.pairs):
            if "trigger" not in pair:
                raise ProfileError(
                    "timed_bit_corruption_config.pairs[{}]: missing 'trigger'".format(i)
                )
            if "corrupt_address" not in pair:
                raise ProfileError(
                    "timed_bit_corruption_config.pairs[{}]: missing 'corrupt_address'".format(i)
                )


class VerificationProbeConfig:
    """Configuration for deterministic verification-layer return probes."""

    __slots__ = (
        "symbol",
        "return_register",
        "return_register_index",
        "success_value",
        "label",
    )

    def __init__(
        self,
        *,
        symbol: str,
        return_register: str = "r0",
        return_register_index: int = 0,
        success_value: int = 0,
        label: Optional[str] = None,
    ) -> None:
        self.symbol = str(symbol).strip()
        if not self.symbol:
            raise ProfileError("verification_probes.symbol: expected non-empty string")
        self.return_register = str(return_register).strip().lower()
        self.return_register_index = int(return_register_index)
        self.success_value = int(success_value)
        self.label = str(label or self.symbol).strip()
        if not self.label:
            raise ProfileError("verification_probes.label: expected non-empty string")

    def to_runtime_dict(self) -> Dict[str, Any]:
        return {
            "symbol": self.symbol,
            "return_register": self.return_register,
            "return_register_index": self.return_register_index,
            "success_value": self.success_value,
            "label": self.label,
        }


class FunctionReturnProbeConfig:
    """Capture return values from a function on every execute-mode run.

    This deliberately shares the runtime entry/return hook used by
    ``verification_probes``.  Verification probes remain instruction-skip
    telemetry; these probes are general return telemetry and are independent
    of the selected fault type.
    """

    __slots__ = (
        "symbol", "return_register", "return_register_index", "label", "capture"
    )

    def __init__(
        self,
        *,
        symbol: str,
        return_register: str = "r0",
        return_register_index: int = 0,
        label: Optional[str] = None,
        capture: str = "last",
    ) -> None:
        self.symbol = str(symbol).strip()
        if not self.symbol:
            raise ProfileError("fault_sweep.function_return_probes.symbol: expected non-empty string")
        self.return_register = str(return_register).strip().lower()
        self.return_register_index = int(return_register_index)
        self.label = str(label or self.symbol).strip()
        if not self.label:
            raise ProfileError("fault_sweep.function_return_probes.label: expected non-empty string")
        self.capture = str(capture or "last").strip().lower()
        if self.capture not in {"first", "last", "all"}:
            raise ProfileError(
                "fault_sweep.function_return_probes.capture: expected 'first', 'last', or 'all'"
            )

    def to_runtime_dict(self) -> Dict[str, Any]:
        return {
            "symbol": self.symbol,
            "return_register": self.return_register,
            "return_register_index": self.return_register_index,
            "label": self.label,
            "capture": self.capture,
        }


class MetadataFaultConfig:
    """Configuration for faulting host-side metadata/setup writes before boot."""

    __slots__ = ("enabled", "fault_types")

    def __init__(
        self,
        enabled: bool = False,
        fault_types: Optional[List[str]] = None,
    ) -> None:
        self.enabled = enabled
        self.fault_types = ["power_loss"] if fault_types is None else list(fault_types)


class MetadataDeltaFieldConfig:
    """A single metadata field to track across boot cycles."""

    __slots__ = ("address", "name", "min_delta", "max_delta", "when")

    def __init__(
        self,
        address: int,
        name: str,
        min_delta: Optional[int] = None,
        max_delta: Optional[int] = None,
        when: Optional[str] = None,
    ) -> None:
        self.address = address
        self.name = name
        self.min_delta = min_delta
        self.max_delta = max_delta
        self.when = when


class MetadataDeltaConfig:
    """Configuration for tracking metadata field changes across fault recovery.

    After each fault point's recovery boot, metadata fields at specified NVM
    addresses are read and compared against their pre-fault values.  Delta
    assertions (min_delta, max_delta) detect boot count suppression, boot
    count exhaustion, and rollback floor regression.
    """

    __slots__ = ("enabled", "fields")

    def __init__(
        self,
        enabled: bool = False,
        fields: Optional[List["MetadataDeltaFieldConfig"]] = None,
    ) -> None:
        self.enabled = enabled
        self.fields = fields or []


class ComponentConfig:
    """Configuration for a single component in a multi-component profile.

    Each component represents an independently updatable firmware image
    (e.g. application MCU, radio coprocessor) with its own platform,
    bootloader, memory layout, images, and success criteria.
    """

    __slots__ = (
        "name",
        "platform",
        "bootloader_elf",
        "bootloader_entry",
        "bootloader_algorithm",
        "driver_functions",
        "memory",
        "images",
        "pre_boot_state",
        "setup_script",
        "extra_peripherals",
        "success_criteria",
        "fault_sweep",
        "flash_backend",
    )

    def __init__(
        self,
        name: str,
        platform: str,
        bootloader_elf: str,
        bootloader_entry: int,
        memory: "MemoryConfig",
        images: Dict[str, str],
        pre_boot_state: List["PreBootWrite"],
        setup_script: Optional[str] = None,
        extra_peripherals: Optional[List[str]] = None,
        success_criteria: Optional["SuccessCriteria"] = None,
        fault_sweep: Optional["FaultSweepConfig"] = None,
        flash_backend: Optional[str] = None,
        bootloader_algorithm: Optional[str] = None,
        driver_functions: Optional[List[str]] = None,
    ) -> None:
        self.name = name
        self.platform = platform
        self.bootloader_elf = bootloader_elf
        self.bootloader_entry = bootloader_entry
        self.bootloader_algorithm = _parse_bootloader_algorithm(
            bootloader_algorithm,
            "bootloader.algorithm",
        )
        self.driver_functions: Tuple[str, ...] = tuple(driver_functions or ())
        self.memory = memory
        self.images = images
        self.pre_boot_state = pre_boot_state
        self.setup_script = setup_script
        self.extra_peripherals = extra_peripherals or []
        self.success_criteria = success_criteria or SuccessCriteria()
        self.fault_sweep = fault_sweep
        self.flash_backend = flash_backend

    def to_profile_config(
        self,
        parent: "ProfileConfig",
    ) -> "ProfileConfig":
        """Convert this component into a standalone ProfileConfig.

        Inherits expect, invariants, and other top-level settings from
        the parent multi-component profile.
        """
        # Component-local execution inputs win when present.  Otherwise carry
        # the fully resolved parent contract (including a selected initial
        # state) into the standalone component campaign.
        has_resolved_initial_state = bool(
            getattr(parent, "resolved_initial_state_name", None)
        )
        component_pre_boot_state = (
            list(parent.pre_boot_state)
            if has_resolved_initial_state
            else (
                list(self.pre_boot_state)
                if self.pre_boot_state
                else list(parent.pre_boot_state)
            )
        )
        component_setup_script = (
            parent.setup_script
            if has_resolved_initial_state
            else (self.setup_script or parent.setup_script)
        )
        component_extra_peripherals = list(parent.extra_peripherals)
        for peripheral in self.extra_peripherals:
            if peripheral not in component_extra_peripherals:
                component_extra_peripherals.append(peripheral)
        component_bootloader_region = (
            getattr(self.memory, "bootloader_region", None)
            or parent.bootloader_region
        )

        resolved = ProfileConfig(
            schema_version=parent.schema_version,
            name="{}/{}".format(parent.name, self.name),
            description="Component '{}' of {}".format(self.name, parent.name),
            platform=self.platform,
            bootloader_elf=self.bootloader_elf,
            bootloader_entry=self.bootloader_entry,
            bootloader_algorithm=(
                self.bootloader_algorithm
                if self.bootloader_algorithm is not None
                else getattr(parent, "bootloader_algorithm", None)
            ),
            memory=self.memory,
            images=self.images,
            pre_boot_state=component_pre_boot_state,
            setup_script=component_setup_script,
            extra_peripherals=component_extra_peripherals,
            success_criteria=self.success_criteria,
            fault_sweep=self.fault_sweep or parent.fault_sweep,
            state_fuzzer=parent.state_fuzzer,
            expect=parent.expect,
            profile_path=parent.profile_path,
            resolved_base_profiles=getattr(parent, "resolved_base_profiles", []),
            scenario=parent.scenario,
            update_trigger=parent.update_trigger,
            update_sequence=parent.update_sequence,
            state_probe=parent.state_probe,
            semantic_assertions=parent.semantic_assertions,
            invariants=parent.invariants,
            invariant_providers=parent.invariant_providers,
            invariant_config=parent.invariant_config,
            flash_backend=self.flash_backend or parent.flash_backend,
            nvm_controller=parent.nvm_controller,
            otp_peripheral=parent.otp_peripheral,
            initial_states=[],
            metadata_fault_regions=parent.metadata_fault_regions,
            nvs_region=parent.nvs_region,
            security_policy=parent.security_policy,
            update_protocol=parent.update_protocol,
            authorization_review=getattr(parent, "authorization_review", None),
            bootloader_region=component_bootloader_region,
            success_criteria_overrides=parent.success_criteria_overrides,
            boot_register_pre_writes=parent.boot_register_pre_writes,
            boot_registers=parent.boot_registers,
            write_order_constraints=parent.write_order_constraints,
            fuzz_corpus=parent.fuzz_corpus,
            residual_image=parent.residual_image,
            firmware_elf=parent.firmware_elf,
            symbols_elf=parent.symbols_elf,
            persistent_state_layout=getattr(parent, "persistent_state_layout", None),
            terminal_error_paths=getattr(parent, "terminal_error_paths", []),
            boundary_campaigns=getattr(parent, "boundary_campaigns", []),
            boundary_campaign=getattr(parent, "boundary_campaign", None),
            boundary_value=getattr(parent, "boundary_value", None),
            boundary_previous_value=getattr(parent, "boundary_previous_value", None),
            target_source=getattr(parent, "target_source", None),
            known_findings=getattr(parent, "known_findings", []),
            ownership_manifest_complete=parent.ownership_manifest_complete,
            driver_functions=list(
                self.driver_functions
                if getattr(self, "driver_functions", None)
                else getattr(parent, "driver_functions", ())
            ),
            setup_args=parent.setup_args,
            setup_phases=list(getattr(parent, "setup_phases", ()) or ()),
            setup_on_recovery=bool(getattr(parent, "setup_on_recovery", True)),
            stimulus_frames=parent.stimulus_frames,
            stimulus_config=dict(getattr(parent, "stimulus_config", None) or {}),
            bundle_support_files=parent.bundle_support_files,
            emulation_advance_immediately=bool(
                getattr(parent, "emulation_advance_immediately", True)
            ),
            machine_properties=dict(getattr(parent, "machine_properties", None) or {}),
        )
        resolved.auto_update_trigger = bool(
            getattr(parent, "auto_update_trigger", False)
        )
        resolved.image_load_addresses = dict(
            getattr(parent, "image_load_addresses", {}) or {}
        )
        resolved.resolved_initial_state_name = getattr(
            parent,
            "resolved_initial_state_name",
            None,
        )
        resolved._input_field_sources = dict(
            getattr(parent, "_input_field_sources", None) or {}
        )
        resolved._input_value_sources = dict(
            getattr(parent, "_input_value_sources", None) or {}
        )
        for attribute in ("input_entries", "input_sha256"):
            if hasattr(parent, attribute):
                setattr(resolved, attribute, getattr(parent, attribute))
        return resolved


class MultiComponentConfig:
    """Top-level configuration for multi-component fault injection."""

    __slots__ = ("components", "fault_matrix")

    def __init__(
        self,
        components: List[ComponentConfig],
        fault_matrix: str = "cross_product",
    ) -> None:
        self.components = components
        self.fault_matrix = fault_matrix
class NvsRegionConfig:
    """Configuration for an NVS (non-volatile storage) region on flash."""
    __slots__ = ("address", "size", "snapshot", "parent")

    def __init__(
        self,
        address: int,
        size: int,
        snapshot: Optional[str] = None,
        parent: Optional[str] = None,
    ) -> None:
        self.address = address
        self.size = size
        self.snapshot = snapshot
        self.parent = parent


class ConfigCheck:
    """A single post-boot config check: verify memory at an address."""
    __slots__ = (
        "address",
        "expected",
        "nonzero",
        "range_min",
        "range_max",
        "mask",
        "expected_masked",
        "image",
        "symbol",
        "image_addresses",
    )
    def __init__(self, address: Optional[int] = None, expected: Optional[int] = None, nonzero: bool = False,
                 range_min: Optional[int] = None, range_max: Optional[int] = None,
                 mask: Optional[int] = None, expected_masked: Optional[int] = None,
                 image: Optional[str] = None, symbol: Optional[str] = None,
                 image_addresses: Optional[Dict[str, int]] = None) -> None:
        self.address = int(address) if address is not None else None
        self.expected = expected
        self.nonzero = nonzero
        self.range_min = range_min
        self.range_max = range_max
        self.mask = mask
        self.expected_masked = expected_masked
        self.image = image
        self.symbol = symbol
        self.image_addresses = dict(image_addresses) if image_addresses else None

    @property
    def is_image_scoped(self) -> bool:
        return (
            self.image is not None
            or bool(self.image_addresses)
        )

    def address_for_image(self, matched_image: Optional[str]) -> Optional[int]:
        if self.image is not None and self.image != matched_image:
            return None
        if self.image_addresses:
            if matched_image not in self.image_addresses:
                return None
            return int(self.image_addresses[matched_image])
        return self.address

    def evaluate(self, actual_value: int) -> bool:
        """Evaluate this check against an actual memory value."""
        if self.expected is not None and actual_value != self.expected:
            return False
        if self.nonzero and actual_value == 0:
            return False
        if self.range_min is not None and actual_value < self.range_min:
            return False
        if self.range_max is not None and actual_value > self.range_max:
            return False
        if self.mask is not None and self.expected_masked is not None:
            if (actual_value & self.mask) != (self.expected_masked & self.mask):
                return False
        return True

    def describe_failure(self, actual_value: int) -> str:
        """Return a human-readable failure description."""
        parts = ["config check at 0x{:X} failed:".format(self.address)]
        parts.append("actual=0x{:X}".format(actual_value))
        if self.expected is not None:
            parts.append("expected=0x{:X}".format(self.expected))
        if self.nonzero:
            parts.append("expected nonzero")
        if self.range_min is not None or self.range_max is not None:
            parts.append("expected range [{}, {}]".format(
                "0x{:X}".format(self.range_min) if self.range_min is not None else "-inf",
                "0x{:X}".format(self.range_max) if self.range_max is not None else "+inf"))
        if self.mask is not None:
            parts.append("mask=0x{:X} expected_masked=0x{:X}".format(
                self.mask, self.expected_masked if self.expected_masked is not None else 0))
        return " ".join(parts)


class NvsCorruptionConfig:
    """Configuration for NVS corruption fault injection."""
    __slots__ = (
        "enabled",
        "modes",
        "bit_flip_counts",
        "erase_fractions",
        "truncate_offsets",
        "seed",
    )

    def __init__(
        self,
        enabled: bool = False,
        modes: Optional[List[str]] = None,
        bit_flip_counts: Optional[List[int]] = None,
        erase_fractions: Optional[List[float]] = None,
        truncate_offsets: Optional[List[Optional[int]]] = None,
        seed: int = 0,
    ) -> None:
        self.enabled = enabled
        self.modes = modes or ["bit_flip", "partial_erase", "truncate"]
        self.bit_flip_counts = bit_flip_counts or [1, 4, 16]
        self.erase_fractions = erase_fractions or [0.25, 0.5, 1.0]
        self.truncate_offsets = truncate_offsets
        self.seed = seed

    def variant_specs(self) -> List[Dict[str, Any]]:
        """Expand configured NVS tuning values into runtime fault variants."""
        variants: List[Dict[str, Any]] = []
        for mode in self.modes:
            if mode == "bit_flip":
                variants.extend(
                    {"mode": mode, "bit_flip_count": int(count)}
                    for count in self.bit_flip_counts
                )
            elif mode == "partial_erase":
                variants.extend(
                    {"mode": mode, "erase_fraction": float(fraction)}
                    for fraction in self.erase_fractions
                )
            elif mode == "truncate":
                offsets = (
                    self.truncate_offsets
                    if self.truncate_offsets is not None
                    else [16]
                )
                variants.extend(
                    {"mode": mode, "truncate_offset": offset}
                    for offset in offsets
                )
            elif mode == "scramble":
                variants.append({"mode": mode})

        if len(variants) > MAX_PROFILE_FAULT_POINTS:
            raise ProfileError(
                "fault_sweep.nvs_corruption expands beyond safety limit {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )
        return variants


class HeuristicConfig:
    """Configuration knobs for the heuristic write-trace classifier."""

    __slots__ = (
        "tier2_step",
        "tier3_step",
        "discontinuity_window",
        "target_points",
        "preserve_critical_tiers",
        "shard_count",
        "shard_index",
        "random_tail_budget",
        "critical_regions",
    )

    def __init__(
        self,
        tier2_step: int = 3,
        tier3_step: int = 100,
        discontinuity_window: int = 3,
        target_points: Optional[int] = None,
        preserve_critical_tiers: bool = True,
        shard_count: int = 1,
        shard_index: int = 0,
        random_tail_budget: int = 0,
        critical_regions: Optional[List[Tuple[int, int]]] = None,
    ) -> None:
        self.tier2_step = int(tier2_step)
        self.tier3_step = int(tier3_step)
        self.discontinuity_window = int(discontinuity_window)
        self.target_points = None if target_points is None else int(target_points)
        self.preserve_critical_tiers = bool(preserve_critical_tiers)
        self.shard_count = int(shard_count)
        self.shard_index = int(shard_index)
        self.random_tail_budget = int(random_tail_budget)
        self.critical_regions = critical_regions or []
        self._validate()

    def _validate(self) -> None:
        if self.tier2_step < 1:
            raise ValueError(
                "heuristic.tier2_step must be >= 1, got {}".format(self.tier2_step)
            )
        if self.tier3_step < 1:
            raise ValueError(
                "heuristic.tier3_step must be >= 1, got {}".format(self.tier3_step)
            )
        if self.discontinuity_window < 0:
            raise ValueError(
                "heuristic.discontinuity_window must be >= 0, got {}".format(
                    self.discontinuity_window
                )
            )
        if self.target_points is not None and self.target_points < 1:
            raise ValueError(
                "heuristic.target_points must be >= 1 or None, got {}".format(
                    self.target_points
                )
            )
        if self.shard_count < 1:
            raise ValueError(
                "heuristic.shard_count must be >= 1, got {}".format(self.shard_count)
            )
        if not (0 <= self.shard_index < self.shard_count):
            raise ValueError(
                "heuristic.shard_index must be in [0, shard_count), got {} with shard_count={}".format(
                    self.shard_index, self.shard_count
                )
            )
        if self.random_tail_budget < 0:
            raise ValueError(
                "heuristic.random_tail_budget must be >= 0, got {}".format(
                    self.random_tail_budget
                )
            )
        for idx, (start, end) in enumerate(self.critical_regions):
            if end <= start:
                raise ValueError(
                    "heuristic.critical_regions[{}]: end (0x{:X}) must be > start (0x{:X})".format(
                        idx, end, start
                    )
                )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to a JSON-compatible dict."""
        return {
            "tier2_step": self.tier2_step,
            "tier3_step": self.tier3_step,
            "discontinuity_window": self.discontinuity_window,
            "target_points": self.target_points,
            "preserve_critical_tiers": self.preserve_critical_tiers,
            "shard_count": self.shard_count,
            "shard_index": self.shard_index,
            "random_tail_budget": self.random_tail_budget,
            "critical_regions": list(self.critical_regions),
        }


class WritebackConfig:
    """Configuration for the writeback-cache durability model."""

    __slots__ = ("buffer_capacity", "domains", "barriers", "erase_flushes_domain")

    def __init__(
        self,
        buffer_capacity: Any = "auto",
        domains: Any = "auto",
        barriers: Optional[List[Dict[str, Any]]] = None,
        erase_flushes_domain: bool = False,
    ) -> None:
        self.buffer_capacity = buffer_capacity
        self.domains = domains
        self.barriers: List[Dict[str, Any]] = barriers if barriers is not None else []
        self.erase_flushes_domain = bool(erase_flushes_domain)


class RcInjectionConfig:
    """Configuration for non-halting return-code injection faults.

    Values are kept in the representation used by the target CPU: the return
    value is always an unsigned 32-bit word, while ``return_register`` is the
    Arm register number to overwrite on return.
    """

    __slots__ = (
        "symbols",
        "return_value",
        "return_register",
        "require_applied",
        "severity_model",
    )

    def __init__(
        self,
        symbols: Optional[List[str]] = None,
        return_value: int = -5,
        return_register: int = 0,
        require_applied: bool = True,
        severity_model: str = "security",
    ) -> None:
        raw_symbols = symbols if symbols is not None else ["flash_area_write"]
        if not isinstance(raw_symbols, list):
            raise ProfileError(
                "fault_sweep.rc_injection_config.symbols: expected non-empty list"
            )
        if any(not isinstance(symbol, str) for symbol in raw_symbols):
            raise ProfileError(
                "fault_sweep.rc_injection_config.symbols: expected ELF symbol names"
            )
        values = [symbol.strip() for symbol in raw_symbols]
        if not values or any(not symbol for symbol in values):
            raise ProfileError(
                "fault_sweep.rc_injection_config.symbols: expected a non-empty list"
            )
        if len(values) != len(set(values)):
            raise ProfileError(
                "fault_sweep.rc_injection_config.symbols: symbols must be unique"
            )
        self.symbols = values

        if type(return_value) is bool or not isinstance(return_value, int):
            raise ProfileError(
                "fault_sweep.rc_injection_config.return_value: expected a 32-bit integer"
            )
        if return_value < -0x80000000 or return_value > 0xFFFFFFFF:
            raise ProfileError(
                "fault_sweep.rc_injection_config.return_value: expected -2147483648..4294967295"
            )
        self.return_value = int(return_value) & 0xFFFFFFFF

        if type(return_register) is bool or not isinstance(return_register, int):
            raise ProfileError(
                "fault_sweep.rc_injection_config.return_register: expected integer 0..15"
            )
        if return_register < 0 or return_register > 15:
            raise ProfileError(
                "fault_sweep.rc_injection_config.return_register: expected integer 0..15"
            )
        self.return_register = int(return_register)
        if type(require_applied) is not bool:
            raise ProfileError(
                "fault_sweep.rc_injection_config.require_applied: expected boolean"
            )
        self.require_applied = require_applied
        self.severity_model = str(severity_model or "security").strip().lower()
        if self.severity_model not in {"security", "availability"}:
            raise ProfileError(
                "fault_sweep.rc_injection_config.severity_model: expected "
                "'security' or 'availability'"
            )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "symbols": list(self.symbols),
            "return_value": self.return_value,
            "return_register": self.return_register,
            "require_applied": self.require_applied,
            "severity_model": self.severity_model,
        }

    def to_runtime_dict(self) -> Dict[str, Any]:
        """Alias used by profile-to-runtime serializers."""
        return self.to_dict()


# Descriptive alias for callers that prefer the long configuration name.
ReturnCodeInjectionConfig = RcInjectionConfig


class CalibrationStopConfig:
    """Optional operation boundary for execute-mode calibration."""

    __slots__ = ("address", "symbol", "success_criteria")

    def __init__(
        self,
        address: Optional[int] = None,
        symbol: Optional[str] = None,
        success_criteria: bool = False,
    ) -> None:
        if address is not None:
            address = int(address)
            if address <= 0 or address > 0xFFFFFFFF:
                raise ProfileError(
                    "fault_sweep.calibration_stop.address must be a nonzero 32-bit address"
                )
            if address % 2:
                raise ProfileError(
                    "fault_sweep.calibration_stop.address must be halfword-aligned"
                )
        self.address = address
        self.symbol = str(symbol).strip() if symbol is not None else None
        self.success_criteria = bool(success_criteria)

    @property
    def enabled(self) -> bool:
        return self.address is not None or self.success_criteria


class MarginalOperationsConfig:
    """Completed operations that decay after a later physical trigger."""

    __slots__ = (
        "enabled", "window_us", "bit_fraction", "decay", "seed", "direction",
    )

    def __init__(
        self,
        enabled: bool = False,
        window_us: Optional[float] = None,
        bit_fraction: Optional[float] = None,
        decay: Any = "next_reset",
        seed: int = 0,
        direction: str = "auto",
    ) -> None:
        self.enabled = bool(enabled)
        if not self.enabled:
            self.window_us = 0.0
            self.bit_fraction = 0.0
            self.decay = parse_decay_trigger("next_reset")
            self.seed = 0
            self.direction = "auto"
            return
        if isinstance(window_us, bool):
            raise ProfileError(
                "fault_sweep.marginal_operations.window_us must be a positive number"
            )
        try:
            self.window_us = float(window_us)
        except (TypeError, ValueError) as exc:
            raise ProfileError(
                "fault_sweep.marginal_operations.window_us must be a positive number"
            ) from exc
        if not math.isfinite(self.window_us) or self.window_us <= 0:
            raise ProfileError(
                "fault_sweep.marginal_operations.window_us must be a positive number"
            )
        if isinstance(bit_fraction, bool):
            raise ProfileError(
                "fault_sweep.marginal_operations.bit_fraction must be greater than 0 and at most 1"
            )
        try:
            self.bit_fraction = float(bit_fraction)
        except (TypeError, ValueError) as exc:
            raise ProfileError(
                "fault_sweep.marginal_operations.bit_fraction must be greater than 0 and at most 1"
            ) from exc
        if not math.isfinite(self.bit_fraction) or not 0 < self.bit_fraction <= 1:
            raise ProfileError(
                "fault_sweep.marginal_operations.bit_fraction must be greater than 0 and at most 1"
            )
        try:
            self.decay = parse_decay_trigger(decay)
        except ValueError as exc:
            raise ProfileError(
                "fault_sweep.marginal_operations.{}".format(exc)
            ) from exc
        self.seed = _parse_seed(seed, "fault_sweep.marginal_operations.seed")
        if not isinstance(direction, str):
            raise ProfileError(
                "fault_sweep.marginal_operations.direction must be auto, erased, or programmed"
            )
        self.direction = direction.strip().lower()
        if self.direction not in ("auto", "erased", "programmed"):
            raise ProfileError(
                "fault_sweep.marginal_operations.direction must be auto, erased, or programmed"
            )

    def to_runtime_dict(self) -> Dict[str, Any]:
        return {
            "window_us": self.window_us,
            "bit_fraction": self.bit_fraction,
            "decay": self.decay.to_dict(),
            "seed": self.seed,
            "direction": self.direction,
        }


def _parse_marginal_operations(raw: Any) -> MarginalOperationsConfig:
    if raw is None or raw is False:
        return MarginalOperationsConfig()
    if not isinstance(raw, dict):
        raise ProfileError(
            "fault_sweep.marginal_operations expects a mapping or false"
        )
    enabled = _parse_bool(
        raw.get("enabled", True),
        "fault_sweep.marginal_operations.enabled",
    )
    return MarginalOperationsConfig(
        enabled=enabled,
        window_us=raw.get("window_us"),
        bit_fraction=raw.get("bit_fraction"),
        decay=raw.get("decay", "next_reset"),
        seed=raw["seed"] if "seed" in raw else 0,
        direction=raw["direction"] if "direction" in raw else "auto",
    )


class TraceReplayCrossCheckConfig:
    __slots__ = ("first", "last", "every_sampled", "every")

    def __init__(
        self,
        first: Optional[bool] = None,
        last: Optional[bool] = None,
        every_sampled: Optional[int] = None,
        every: Optional[int] = None,
    ) -> None:
        if first is not None and not isinstance(first, bool):
            raise ProfileError(
                "fault_sweep.trace_replay_cross_check.first must be a boolean"
            )
        if last is not None and not isinstance(last, bool):
            raise ProfileError(
                "fault_sweep.trace_replay_cross_check.last must be a boolean"
            )
        for name, raw_val in (
            ("every_sampled", every_sampled),
            ("every", every),
        ):
            if raw_val is None:
                continue
            if isinstance(raw_val, bool):
                raise ProfileError(
                    "fault_sweep.trace_replay_cross_check.{} must be a non-negative integer".format(
                        name
                    )
                )
            try:
                parsed = int(raw_val)
            except (TypeError, ValueError) as exc:
                raise ProfileError(
                    "fault_sweep.trace_replay_cross_check.{} must be a non-negative integer".format(
                        name
                    )
                ) from exc
            if isinstance(raw_val, float) and parsed != raw_val:
                raise ProfileError(
                    "fault_sweep.trace_replay_cross_check.{} must be a non-negative integer".format(
                        name
                    )
                )
            if parsed < 0:
                raise ProfileError(
                    "fault_sweep.trace_replay_cross_check.{} must be a non-negative integer".format(
                        name
                    )
                )
        self.first: Optional[bool] = first
        self.last: Optional[bool] = last
        self.every_sampled: Optional[int] = (
            int(every_sampled) if every_sampled is not None else None
        )
        self.every: Optional[int] = int(every) if every is not None else None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "first": self.first,
            "last": self.last,
            "every_sampled": self.every_sampled,
            "every": self.every,
        }


def _parse_trace_replay_cross_check(
    raw: Any,
) -> Optional[TraceReplayCrossCheckConfig]:
    if raw is None:
        return None
    if raw is False:
        return TraceReplayCrossCheckConfig(every=0)
    if not isinstance(raw, dict):
        raise ProfileError(
            "fault_sweep.trace_replay_cross_check must be a mapping or false"
        )
    allowed = {"first", "last", "every_sampled", "every"}
    unknown = sorted(set(raw.keys()) - allowed)
    if unknown:
        raise ProfileError(
            "fault_sweep.trace_replay_cross_check has unknown key(s): {}".format(
                ", ".join(unknown)
            )
        )
    return TraceReplayCrossCheckConfig(
        first=raw.get("first"),
        last=raw.get("last"),
        every_sampled=raw.get("every_sampled"),
        every=raw.get("every"),
    )


class FaultSweepConfig:
    __slots__ = (
        "mode",
        "max_writes",
        "max_otp_blows",
        "max_writes_cap",
        "max_step_limit",
        "run_duration",
        "calibration_time_slice",
        "phase1_time_slice",
        "phase2_time_slice",
        "phase1_wall_timeout_s",
        "phase2_wall_timeout_s",
        "runfor_watchdog_timeout_s",
        "fault_types",
        "evaluation_mode",
        "sweep_strategy",
        "sweep_strategy_explicit",
        "sweep_hash_bypass_symbols",
        "progress_stall_timeout_s",
        "boot_cycles",
        "boot_cycle_hook",
        "boot_cycle_hook_mutates_state",
        "boot_cycle_hook_skip_on_terminal_fault",
        "firmware_reset_symbol",
        "stimulus_tick_counter_symbol",
        "stimulus_scheduler_state_symbol",
        "setup_once_per_machine",
        "_raw_boot_cycle_hook",
        "_resolved_boot_cycle_hook",
        "vtor_settle_iters",
        "tracking_start_address",
        "tracking_start_symbol",
        "recovery_tracking_start_address",
        "recovery_tracking_start_symbol",
        "calibration_stop",
        "expected_rollback_at_cycle",
        "phase2_fault",
        "hook_fault",
        "confirm_cycle",
        "multi_fault",
        "read_fault_config",
        "instruction_skip_config",
        "timed_bit_corruption_config",
        "verification_probes",
        "function_return_probes",
        "metadata_fault",
        "metadata_delta",
        "partial_staging",
        "nvs_corruption",
        "nvs_corruption_explicit",
        "fault_distribution",
        "fault_distribution_explicit",
        "heuristic_config",
        "max_heuristic_points",
        "max_heuristic_points_explicit",
        "max_distinct_states",
        "quick_use_heuristic",
        "boot_registers",
        "reset_mode",
        "write_order_constraints",
        "i2c_fault_config",
        "durability_model",
        "writeback",
        "rc_injection_config",
        "rc_injection_config_explicit",
        "mram_torn_word",
        "mram_torn_word_explicit",
        "mram_torn_word_seed",
        "mram_torn_word_choices",
        "mram_torn_word_overrides",
        "mram_torn_word_adjacent",
        "torn_word",
        "torn_word_explicit",
        "torn_word_seed",
        "torn_word_choices",
        "torn_word_overrides",
        "include_erase_fault_points",
        "include_erase_fault_points_explicit",
        "require_planned_points_per_kind",
        "require_evaluated_points_per_kind",
        "require_judged_points_per_mode",
        "allow_followup_timeout",
        "points",
        "trace_replay_cross_check_every",
        "report_uncorrectable_marks",
        "trace_replay_cross_check",
        "_driver_functions",
        "recovery_coverage",
        "marginal_operations",
        "fault_handler_early_stop",
        "skip_followup_on_terminal_fault",
        "cut_rotation",
        "stimulus_early_stop",
        "workers",
        "max_workers",
        "worker_memory_headroom",
        "worker_memory_growth_factor",
    )

    def __init__(
        self,
        mode: str = "runtime",
        max_writes: Any = "auto",
        max_otp_blows: Optional[int] = None,
        max_writes_cap: int = 100000,
        max_step_limit: Optional[int] = None,
        run_duration: str = "0.5",
        calibration_time_slice: Optional[str] = None,
        phase1_time_slice: Optional[str] = None,
        phase2_time_slice: Optional[str] = None,
        fault_types: Optional[List[str]] = None,
        evaluation_mode: Optional[str] = None,
        sweep_strategy: str = "heuristic",
        sweep_strategy_explicit: bool = False,
        sweep_hash_bypass_symbols: Optional[List[str]] = None,
        progress_stall_timeout_s: Optional[float] = None,
        boot_cycles: int = 1,
        boot_cycle_hook: Optional[str] = None,
        boot_cycle_hook_mutates_state: bool = True,
        boot_cycle_hook_skip_on_terminal_fault: bool = False,
        firmware_reset_symbol: Optional[str] = None,
        stimulus_tick_counter_symbol: Optional[str] = None,
        stimulus_scheduler_state_symbol: Optional[str] = None,
        setup_once_per_machine: bool = False,
        vtor_settle_iters: int = 0,
        tracking_start_address: int = 0,
        tracking_start_symbol: Optional[str] = None,
        calibration_stop: Optional["CalibrationStopConfig"] = None,
        expected_rollback_at_cycle: Optional[int] = None,
        phase2_fault: Optional["Phase2FaultConfig"] = None,
        hook_fault: Optional["HookFaultConfig"] = None,
        confirm_cycle: Optional["ConfirmCycleConfig"] = None,
        multi_fault=None,
        read_fault_config: Optional["ReadFaultConfig"] = None,
        instruction_skip_config: Optional["InstructionSkipConfig"] = None,
        timed_bit_corruption_config: Optional["TimedBitCorruptionConfig"] = None,
        verification_probes: Optional[List["VerificationProbeConfig"]] = None,
        function_return_probes: Optional[List["FunctionReturnProbeConfig"]] = None,
        metadata_fault: Optional["MetadataFaultConfig"] = None,
        metadata_delta: Optional["MetadataDeltaConfig"] = None,
        partial_staging: Optional[Any] = None,
        nvs_corruption: Optional["NvsCorruptionConfig"] = None,
        nvs_corruption_explicit: bool = False,
        fault_distribution: Optional["FaultDistributionConfig"] = None,
        fault_distribution_explicit: bool = False,
        heuristic_config: Optional["HeuristicConfig"] = None,
        max_heuristic_points: Optional[int] = 2000,
        max_heuristic_points_explicit: bool = False,
        max_distinct_states: Optional[int] = None,
        quick_use_heuristic: bool = False,
        boot_registers: Optional[List[Dict[str, Any]]] = None,
        reset_mode: str = "warm",
        write_order_constraints: Optional[List[Dict[str, Any]]] = None,
        i2c_fault_config: Optional["I2CFaultConfig"] = None,
        durability_model: str = "direct",
        writeback: Optional["WritebackConfig"] = None,
        rc_injection_config: Optional["RcInjectionConfig"] = None,
        rc_injection_config_explicit: bool = False,
        phase1_wall_timeout_s: Optional[float] = None,
        phase2_wall_timeout_s: Optional[float] = 30.0,
        runfor_watchdog_timeout_s: Optional[float] = 300.0,
        mram_torn_word: Any = "half",
        mram_torn_word_explicit: bool = False,
        mram_torn_word_seed: int = 0,
        mram_torn_word_overrides: Any = None,
        mram_torn_word_adjacent: bool = False,
        torn_word: Any = "fixed",
        torn_word_explicit: bool = False,
        torn_word_seed: int = 0,
        torn_word_overrides: Any = None,
        include_erase_fault_points: bool = False,
        include_erase_fault_points_explicit: bool = True,
        require_planned_points_per_kind: bool = False,
        require_evaluated_points_per_kind: bool = False,
        require_judged_points_per_mode: bool = False,
        allow_followup_timeout: bool = False,
        points: Optional[List[Tuple[int, str]]] = None,
        trace_replay_cross_check_every: int = 100,
        report_uncorrectable_marks: bool = False,
        trace_replay_cross_check: Optional[
            Union[TraceReplayCrossCheckConfig, Dict[str, Any]]
        ] = None,
        recovery_tracking_start_address: Optional[int] = None,
        recovery_tracking_start_symbol: Optional[str] = None,
        driver_functions: Optional[List[str]] = None,
        recovery_coverage: Optional["RecoveryCoverageConfig"] = None,
        marginal_operations: Optional["MarginalOperationsConfig"] = None,
        fault_handler_early_stop: Optional[Dict[str, Any]] = None,
        skip_followup_on_terminal_fault: bool = False,
        cut_rotation: Optional[Dict[str, int]] = None,
        stimulus_early_stop: Optional[Dict[str, Any]] = None,
        workers: Optional[Union[int, str, Dict[str, Any]]] = None,
        max_workers: Optional[int] = None,
        worker_memory_headroom: Optional[float] = None,
        worker_memory_growth_factor: Optional[float] = None,
    ) -> None:
        self._driver_functions: Tuple[str, ...] = tuple(driver_functions or ())
        if not isinstance(mode, str) or mode != "runtime":
            raise ProfileError(
                "fault_sweep.mode: only 'runtime' is supported "
                "(requires fault_sweep.mode 'runtime', got {!r})".format(mode)
            )
        self.mode = mode
        if isinstance(max_writes, str) and max_writes.strip().lower() == "auto":
            self.max_writes = "auto"
        else:
            fixed_writes = _parse_int(max_writes, "fault_sweep.max_writes")
            if fixed_writes < 0 or fixed_writes > MAX_PROFILE_FAULT_POINTS:
                raise ProfileError(
                    "fault_sweep.max_writes must be between 0 and {}".format(
                        MAX_PROFILE_FAULT_POINTS
                    )
                )
            self.max_writes = fixed_writes
        self.max_otp_blows = (
            None
            if max_otp_blows is None
            else _parse_int(max_otp_blows, "fault_sweep.max_otp_blows")
        )
        if self.max_otp_blows is not None and self.max_otp_blows < 1:
            raise ProfileError(
                "fault_sweep.max_otp_blows must be >= 1 when configured"
            )
        if (
            self.max_otp_blows is not None
            and self.max_otp_blows > MAX_PROFILE_FAULT_POINTS
        ):
            raise ProfileError(
                "fault_sweep.max_otp_blows exceeds safety limit {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )
        self.max_writes_cap = _parse_int(max_writes_cap, "fault_sweep.max_writes_cap")
        if self.max_writes_cap < 1 or self.max_writes_cap > MAX_PROFILE_FAULT_POINTS:
            raise ProfileError(
                "fault_sweep.max_writes_cap must be between 1 and {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )
        self.max_step_limit = (
            None
            if max_step_limit is None
            else _parse_int(max_step_limit, "fault_sweep.max_step_limit")
        )
        if (
            self.max_step_limit is not None
            and (
                self.max_step_limit < 1
                or self.max_step_limit > MAX_PROFILE_STEP_LIMIT
            )
        ):
            raise ProfileError(
                "fault_sweep.max_step_limit must be between 1 and {}".format(
                    MAX_PROFILE_STEP_LIMIT
                )
            )
        self.run_duration = _parse_positive_duration_str(
            run_duration, "fault_sweep.run_duration"
        )
        parsed_vtor_settle = _parse_int(
            vtor_settle_iters, "fault_sweep.vtor_settle_iters"
        )
        if parsed_vtor_settle < 0:
            raise ProfileError(
                "fault_sweep.vtor_settle_iters: expected non-negative integer, got {!r}".format(
                    vtor_settle_iters
                )
            )
        self.vtor_settle_iters = parsed_vtor_settle
        self.tracking_start_address = _parse_int(
            tracking_start_address, "fault_sweep.tracking_start_address"
        )
        self.tracking_start_symbol = tracking_start_symbol
        if self.tracking_start_address < 0 or self.tracking_start_address > 0xFFFFFFFF:
            raise ProfileError(
                "fault_sweep.tracking_start_address must be a 32-bit address"
            )
        if recovery_tracking_start_address is not None and (
            isinstance(recovery_tracking_start_address, bool)
            or not isinstance(recovery_tracking_start_address, int)
            or not 0 <= recovery_tracking_start_address <= 0xFFFFFFFF
        ):
            raise ProfileError(
                "fault_sweep.recovery_tracking_start_address must be reset or a 32-bit address"
            )
        self.recovery_tracking_start_address = recovery_tracking_start_address
        self.recovery_tracking_start_symbol = recovery_tracking_start_symbol
        self.calibration_stop = calibration_stop or CalibrationStopConfig()
        self.calibration_time_slice = (
            None
            if calibration_time_slice is None
            else _parse_positive_duration_str(
                calibration_time_slice, "fault_sweep.calibration_time_slice"
            )
        )
        self.phase1_time_slice = (
            None
            if phase1_time_slice is None
            else _parse_positive_duration_str(
                phase1_time_slice, "fault_sweep.phase1_time_slice"
            )
        )
        self.phase2_time_slice = (
            None
            if phase2_time_slice is None
            else _parse_positive_duration_str(
                phase2_time_slice, "fault_sweep.phase2_time_slice"
            )
        )
        if phase1_wall_timeout_s is not None:
            try:
                phase1_wall_timeout_s = float(phase1_wall_timeout_s)
            except (TypeError, ValueError) as exc:
                raise ProfileError(
                    "fault_sweep.phase1_wall_timeout_s: expected positive number"
                ) from exc
            if not math.isfinite(phase1_wall_timeout_s) or phase1_wall_timeout_s <= 0:
                raise ProfileError(
                    "fault_sweep.phase1_wall_timeout_s: expected positive number"
                )
        self.phase1_wall_timeout_s = phase1_wall_timeout_s
        if phase2_wall_timeout_s is None:
            phase2_wall_timeout_s = 30.0
        try:
            phase2_wall_timeout_s = float(phase2_wall_timeout_s)
        except (TypeError, ValueError) as exc:
            raise ProfileError(
                "fault_sweep.phase2_wall_timeout_s: expected positive number"
            ) from exc
        if not math.isfinite(phase2_wall_timeout_s) or phase2_wall_timeout_s <= 0:
            raise ProfileError(
                "fault_sweep.phase2_wall_timeout_s: expected positive number"
            )
        self.phase2_wall_timeout_s = phase2_wall_timeout_s
        if runfor_watchdog_timeout_s is None:
            runfor_watchdog_timeout_s = 300.0
        try:
            runfor_watchdog_timeout_s = float(runfor_watchdog_timeout_s)
        except (TypeError, ValueError) as exc:
            raise ProfileError(
                "fault_sweep.runfor_watchdog_timeout_s: expected positive number"
            ) from exc
        if (
            not math.isfinite(runfor_watchdog_timeout_s)
            or runfor_watchdog_timeout_s <= 0
        ):
            raise ProfileError(
                "fault_sweep.runfor_watchdog_timeout_s: expected positive number"
            )
        self.runfor_watchdog_timeout_s = runfor_watchdog_timeout_s
        self.fault_types = ["power_loss"] if fault_types is None else list(fault_types)
        if evaluation_mode is None:
            self.evaluation_mode = None
        else:
            if not isinstance(evaluation_mode, str):
                raise ProfileError(
                    "fault_sweep.evaluation_mode: expected 'execute' or 'state', got {!r}".format(
                        evaluation_mode
                    )
                )
            normalized_eval = evaluation_mode.strip().lower()
            if normalized_eval not in ("execute", "state"):
                raise ProfileError(
                    "fault_sweep.evaluation_mode: expected 'execute' or 'state', got {!r}".format(
                        evaluation_mode
                    )
                )
            self.evaluation_mode = normalized_eval
        self.sweep_strategy = str(sweep_strategy).strip()
        if self.sweep_strategy not in VALID_SWEEP_STRATEGIES:
            raise ProfileError(
                "fault_sweep.sweep_strategy: expected one of {}, got {!r}".format(
                    sorted(VALID_SWEEP_STRATEGIES), sweep_strategy
                )
            )
        self.sweep_strategy_explicit = bool(sweep_strategy_explicit)
        self.sweep_hash_bypass_symbols = sweep_hash_bypass_symbols or []
        self.progress_stall_timeout_s = progress_stall_timeout_s
        self.boot_cycles = _parse_int(boot_cycles, "fault_sweep.boot_cycles")
        if self.boot_cycles < 1:
            raise ProfileError("fault_sweep.boot_cycles: expected integer >= 1")
        if self.boot_cycles > MAX_BOOT_CYCLES:
            raise ProfileError(
                "fault_sweep.boot_cycles exceeds safety limit {}".format(
                    MAX_BOOT_CYCLES
                )
            )
        self.boot_cycle_hook = str(boot_cycle_hook).strip() if boot_cycle_hook else None
        self.boot_cycle_hook_mutates_state = bool(boot_cycle_hook_mutates_state)
        self.boot_cycle_hook_skip_on_terminal_fault = bool(
            boot_cycle_hook_skip_on_terminal_fault
        )
        self.firmware_reset_symbol = (
            str(firmware_reset_symbol).strip() if firmware_reset_symbol else None
        )
        self.stimulus_tick_counter_symbol = (
            str(stimulus_tick_counter_symbol).strip()
            if stimulus_tick_counter_symbol
            else None
        )
        self.stimulus_scheduler_state_symbol = (
            str(stimulus_scheduler_state_symbol).strip()
            if stimulus_scheduler_state_symbol
            else None
        )
        self.setup_once_per_machine = bool(setup_once_per_machine)
        self.fault_handler_early_stop = (
            dict(fault_handler_early_stop)
            if isinstance(fault_handler_early_stop, dict)
            else {"mode": "off", "symbols": [], "addresses": []}
        )
        self.skip_followup_on_terminal_fault = bool(skip_followup_on_terminal_fault)
        # {"count": M, "index": N}: this run is run N of an M-run rotation
        # over the planned program and erase cuts; None runs every cut.
        self.cut_rotation = dict(cut_rotation) if cut_rotation else None
        self.stimulus_early_stop = (
            dict(stimulus_early_stop)
            if isinstance(stimulus_early_stop, dict)
            else {"mode": "off", "settle_s": 0.0}
        )
        (
            fs_workers,
            fs_max_workers,
            fs_headroom,
            fs_growth_factor,
        ) = _validate_worker_sizing_spec(
            workers,
            max_workers=max_workers,
            worker_memory_headroom=worker_memory_headroom,
            worker_memory_growth_factor=worker_memory_growth_factor,
            context="fault_sweep",
            default_workers=None,
        )
        self.workers: Optional[Union[int, str]] = fs_workers
        self.max_workers: Optional[int] = fs_max_workers
        self.worker_memory_headroom: Optional[float] = fs_headroom
        self.worker_memory_growth_factor: Optional[float] = fs_growth_factor
        self._raw_boot_cycle_hook = self.boot_cycle_hook
        self._resolved_boot_cycle_hook = self.boot_cycle_hook
        if expected_rollback_at_cycle is None:
            self.expected_rollback_at_cycle = None
        else:
            parsed_rollback = _parse_int(
                expected_rollback_at_cycle, "fault_sweep.expected_rollback_at_cycle"
            )
            if parsed_rollback < 1:
                raise ProfileError(
                    "fault_sweep.expected_rollback_at_cycle: expected integer >= 1"
                )
            self.expected_rollback_at_cycle = parsed_rollback
        self.phase2_fault = phase2_fault or Phase2FaultConfig()
        self.hook_fault = hook_fault or HookFaultConfig()
        self.confirm_cycle = confirm_cycle or ConfirmCycleConfig()
        self.multi_fault = multi_fault or MultiFaultConfig()
        self.read_fault_config = read_fault_config
        self.instruction_skip_config = instruction_skip_config
        self.timed_bit_corruption_config = timed_bit_corruption_config
        self.verification_probes = verification_probes or []
        self.function_return_probes = function_return_probes or []
        self.metadata_fault = metadata_fault or MetadataFaultConfig()
        self.metadata_delta = metadata_delta or MetadataDeltaConfig()
        self.partial_staging = partial_staging
        self.nvs_corruption = nvs_corruption or NvsCorruptionConfig()
        self.nvs_corruption_explicit = bool(nvs_corruption_explicit)
        self.fault_distribution = fault_distribution or FaultDistributionConfig()
        self.fault_distribution_explicit = bool(fault_distribution_explicit)
        self.heuristic_config = heuristic_config
        self.max_heuristic_points = (
            None
            if max_heuristic_points is None
            else _parse_int(max_heuristic_points, "fault_sweep.max_heuristic_points")
        )
        self.max_heuristic_points_explicit = bool(max_heuristic_points_explicit)
        self.max_distinct_states = (
            None
            if max_distinct_states is None
            else _parse_int(max_distinct_states, "fault_sweep.max_distinct_states")
        )
        if self.max_distinct_states is not None and self.max_distinct_states < 1:
            raise ProfileError(
                "fault_sweep.max_distinct_states must be >= 1 or None, got {}".format(
                    self.max_distinct_states
                )
            )
        if (
            self.max_distinct_states is not None
            and self.max_distinct_states > MAX_PROFILE_FAULT_POINTS
        ):
            raise ProfileError(
                "fault_sweep.max_distinct_states exceeds safety limit {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )
        if (
            self.max_distinct_states is not None
            and self.sweep_strategy != "distinct_states"
        ):
            raise ProfileError(
                "fault_sweep.max_distinct_states is only valid when "
                "fault_sweep.sweep_strategy is 'distinct_states'"
            )
        if self.sweep_strategy == "distinct_states" and self.phase2_fault.state_search.enabled:
            self.phase2_fault.state_search.use_distinct_first_cuts = True
            self.phase2_fault.state_search.max_distinct_states = (
                self.max_distinct_states
            )
            if not self.phase2_fault.state_search.first_cut_mode_explicit:
                self.phase2_fault.state_search.first_cut_mode = "distinct_states"
        self.quick_use_heuristic = bool(quick_use_heuristic)
        if self.max_heuristic_points is not None and self.max_heuristic_points < 1:
            raise ValueError(
                "fault_sweep.max_heuristic_points must be >= 1 or None, got {}".format(
                    self.max_heuristic_points
                )
            )
        if (
            self.max_heuristic_points is not None
            and self.max_heuristic_points > MAX_PROFILE_FAULT_POINTS
        ):
            raise ProfileError(
                "fault_sweep.max_heuristic_points exceeds safety limit {}".format(
                    MAX_PROFILE_FAULT_POINTS
                )
            )
        self.boot_registers = boot_registers or []
        if not isinstance(reset_mode, str) or reset_mode not in ("warm", "cold"):
            raise ProfileError(
                "fault_sweep.reset_mode: expected 'warm' or 'cold', got {!r}".format(
                    reset_mode
                )
            )
        self.reset_mode = reset_mode
        self.write_order_constraints = write_order_constraints or []
        self.i2c_fault_config = i2c_fault_config
        self.durability_model = durability_model
        self.writeback = writeback
        self.rc_injection_config = rc_injection_config or RcInjectionConfig()
        self.rc_injection_config_explicit = bool(rc_injection_config_explicit)
        self.mram_torn_word, self.mram_torn_word_choices = _parse_mram_torn_word(
            mram_torn_word
        )
        self.mram_torn_word_explicit = (
            bool(mram_torn_word_explicit)
            or self.mram_torn_word != "half"
            or bool(self.mram_torn_word_choices)
        )
        parsed_seed = _parse_seed(
            mram_torn_word_seed, "fault_sweep.mram_torn_word_seed"
        )
        self.mram_torn_word_seed = parsed_seed
        self.mram_torn_word_overrides = _parse_torn_word_overrides(
            mram_torn_word_overrides,
            field="fault_sweep.mram_torn_word_overrides",
            valid_modes=VALID_MRAM_TORN_WORD_MODES,
        )
        configured_mram_modes = {
            mode for mode, _weight in self.mram_torn_word_choices
        } or {self.mram_torn_word}
        unavailable_mram_overrides = sorted(
            set(self.mram_torn_word_overrides.values()) - configured_mram_modes
        )
        if unavailable_mram_overrides:
            raise ProfileError(
                "fault_sweep.mram_torn_word_overrides uses mode(s) not present in "
                "fault_sweep.mram_torn_word: {}".format(
                    ", ".join(unavailable_mram_overrides)
                )
            )
        if self.mram_torn_word_overrides and not self.mram_torn_word_choices:
            raise ProfileError(
                "fault_sweep.mram_torn_word_overrides requires the list form of "
                "fault_sweep.mram_torn_word"
            )
        self.mram_torn_word_adjacent = bool(mram_torn_word_adjacent)
        if self.mram_torn_word_adjacent and len(self.mram_torn_word_choices) < 2:
            raise ProfileError(
                "fault_sweep.mram_torn_word_adjacent requires fault_sweep."
                "mram_torn_word to list at least two modes: the adjacent word "
                "takes a mode other than the cut's"
            )
        self.torn_word, self.torn_word_choices = _parse_torn_word(torn_word)
        self.torn_word_explicit = bool(torn_word_explicit)
        if self.torn_word_explicit and (
            self.mram_torn_word_explicit or parsed_seed != 0
        ):
            raise ProfileError(
                "fault_sweep.torn_word and fault_sweep.mram_torn_word cannot "
                "be configured together"
            )
        parsed_torn_seed = _parse_seed(
            torn_word_seed, "fault_sweep.torn_word_seed"
        )
        if parsed_torn_seed and not self.torn_word_explicit:
            raise ProfileError(
                "fault_sweep.torn_word_seed requires fault_sweep.torn_word"
            )
        self.torn_word_seed = parsed_torn_seed
        self.torn_word_overrides = _parse_torn_word_overrides(
            torn_word_overrides,
            field="fault_sweep.torn_word_overrides",
            valid_modes=VALID_TORN_WORD_MODES,
        )
        configured_flash_modes = {
            mode for mode, _weight in self.torn_word_choices
        } or {self.torn_word}
        unavailable_flash_overrides = sorted(
            set(self.torn_word_overrides.values()) - configured_flash_modes
        )
        if unavailable_flash_overrides:
            raise ProfileError(
                "fault_sweep.torn_word_overrides uses mode(s) not present in "
                "fault_sweep.torn_word: {}".format(
                    ", ".join(unavailable_flash_overrides)
                )
            )
        if self.torn_word_overrides and not self.torn_word_choices:
            raise ProfileError(
                "fault_sweep.torn_word_overrides requires the list form of "
                "fault_sweep.torn_word"
            )
        self.include_erase_fault_points = bool(include_erase_fault_points)
        self.include_erase_fault_points_explicit = bool(
            include_erase_fault_points_explicit
        )
        self.require_planned_points_per_kind = bool(require_planned_points_per_kind)
        self.require_evaluated_points_per_kind = bool(require_evaluated_points_per_kind)
        self.require_judged_points_per_mode = bool(require_judged_points_per_mode)
        self.allow_followup_timeout = bool(allow_followup_timeout)
        self.points = list(points) if points is not None else None
        if self.points and any(ft in ("interrupted_erase", "multi_sector_atomicity", "e", "a") for _, ft in self.points):
            if self.include_erase_fault_points_explicit and not self.include_erase_fault_points:
                raise ProfileError(
                    "fault_sweep.points contains an erase fault point, which contradicts "
                    "fault_sweep.include_erase_fault_points: false"
                )
            self.include_erase_fault_points = True
        self.report_uncorrectable_marks = _parse_bool(
            report_uncorrectable_marks, "fault_sweep.report_uncorrectable_marks"
        )
        self.trace_replay_cross_check_every = _parse_int(
            trace_replay_cross_check_every,
            "fault_sweep.trace_replay_cross_check_every",
        )
        if self.trace_replay_cross_check_every < 0:
            raise ProfileError(
                "fault_sweep.trace_replay_cross_check_every must be a non-negative integer"
            )
        if isinstance(trace_replay_cross_check, TraceReplayCrossCheckConfig):
            self.trace_replay_cross_check: Optional[TraceReplayCrossCheckConfig] = (
                trace_replay_cross_check
            )
        else:
            self.trace_replay_cross_check = _parse_trace_replay_cross_check(
                trace_replay_cross_check
            )
        if (
            self.trace_replay_cross_check is not None
            and self.trace_replay_cross_check.every is not None
        ):
            self.trace_replay_cross_check_every = int(
                self.trace_replay_cross_check.every
            )
        self.recovery_coverage = recovery_coverage or RecoveryCoverageConfig()
        self.marginal_operations = marginal_operations or MarginalOperationsConfig()

    def has_rc_injection(self) -> bool:
        """Return True when rc_injection / driver_error is configured on this profile."""
        if getattr(self, "rc_injection_config_explicit", False):
            return True
        return bool(set(self.fault_types or ()) & {"rc_injection", "driver_error"})


class StateFuzzerConfig:
    __slots__ = ("enabled", "metadata_model", "iterations", "seed")

    def __init__(
        self,
        enabled: bool = False,
        metadata_model: Any = "ab_replica",
        iterations: int = 100,
        seed: int = 0,
    ) -> None:
        self.enabled = bool(enabled)
        self.metadata_model = metadata_model
        self.iterations = max(1, int(iterations))
        if self.iterations > MAX_STATE_FUZZ_ITERATIONS:
            raise ProfileError(
                "state_fuzzer.iterations exceeds safety limit {}".format(
                    MAX_STATE_FUZZ_ITERATIONS
                )
            )
        self.seed = _parse_seed(seed, "state_fuzzer.seed")


class SecurityPolicyConfig:
    """Security policy declarations for adversarial fault scenarios.

    Models security-relevant properties from the Uptane/SUIT threat model
    at the flash level: rollback protection and TOCTOU race conditions.
    """

    __slots__ = ("anti_rollback", "minimum_version", "toctou_protection")

    def __init__(
        self,
        anti_rollback: bool = False,
        minimum_version: Optional[int] = None,
        toctou_protection: bool = False,
    ) -> None:
        self.anti_rollback = anti_rollback
        self.minimum_version = minimum_version
        self.toctou_protection = toctou_protection


class StateProbeConfig:
    __slots__ = ("script", "format", "contract_version", "required_paths", "config")

    def __init__(
        self,
        script: str,
        format: str = "tardigrade.semantic-state/v1",
        contract_version: int = 1,
        required_paths: Optional[List[str]] = None,
        config: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.script = script
        self.format = format
        self.contract_version = max(1, int(contract_version))
        self.required_paths = required_paths or []
        self.config = dict(config or {})


class TargetSourceConfig:
    """Explicit provenance for the source used to build the target artifact.

    This is deliberately supplied by the profile.  In particular, the loader
    must not try to infer a target revision from an ELF path or from the
    repository containing the audit tool: containerized runs commonly have no
    target source checkout available.
    """

    __slots__ = ("name", "repository", "revision")

    def __init__(
        self,
        revision: str,
        *,
        name: Optional[str] = None,
        repository: Optional[str] = None,
    ) -> None:
        self.name = name
        self.repository = repository
        self.revision = revision

    def to_dict(self) -> Dict[str, str]:
        """Return deterministic, JSON-ready provenance fields."""
        result: Dict[str, str] = {"revision": self.revision}
        if self.name is not None:
            result["name"] = self.name
        if self.repository is not None:
            result["repository"] = self.repository
        return result


class ExpectConfig:
    __slots__ = (
        "mode",
        "should_find_issues",
        "control_outcome",
        "allow_semantic_only_issues",
        "allow_control_only_issues",
        "allow_followup_timeout",
        "required_issue_reasons",
        "ignored_issue_fault_types",
        "findings_per_mode",
        "points",
    )

    def __init__(
        self,
        should_find_issues: bool = False,
        control_outcome: str = "success",
        allow_semantic_only_issues: bool = False,
        allow_control_only_issues: bool = False,
        allow_followup_timeout: bool = False,
        required_issue_reasons: Optional[List[str]] = None,
        ignored_issue_fault_types: Optional[List[str]] = None,
        findings_per_mode: Any = False,
        points: Optional[Dict[str, Dict[str, Any]]] = None,
        mode: str = "regression",
    ) -> None:
        if not isinstance(mode, str) or mode.strip().lower() not in EXPECTATION_MODES:
            raise ProfileError(
                "expect.mode: expected 'regression', 'exploratory', or 'hunt', got {!r}".format(
                    mode
                )
            )
        self.mode = expectation_mode({"mode": mode})
        for field_name, value in (
            ("should_find_issues", should_find_issues),
            ("allow_semantic_only_issues", allow_semantic_only_issues),
            ("allow_control_only_issues", allow_control_only_issues),
            ("allow_followup_timeout", allow_followup_timeout),
        ):
            if type(value) is not bool:
                raise ProfileError(
                    "expect.{}: expected boolean, got {}".format(
                        field_name, type(value).__name__
                    )
                )
        self.should_find_issues = should_find_issues
        self.control_outcome = control_outcome
        self.allow_semantic_only_issues = allow_semantic_only_issues
        self.allow_control_only_issues = allow_control_only_issues
        self.allow_followup_timeout = allow_followup_timeout
        self.required_issue_reasons = required_issue_reasons or []
        self.ignored_issue_fault_types = ignored_issue_fault_types or []
        if type(findings_per_mode) is bool:
            self.findings_per_mode = findings_per_mode
        elif isinstance(findings_per_mode, list):
            normalized_modes: List[str] = []
            for index, value in enumerate(findings_per_mode):
                if not isinstance(value, str) or not value.strip():
                    raise ProfileError(
                        "expect.findings_per_mode[{}]: expected non-empty string".format(
                            index
                        )
                    )
                mode_name = value.strip().lower()
                if mode_name in normalized_modes:
                    raise ProfileError(
                        "expect.findings_per_mode lists {!r} more than once".format(
                            mode_name
                        )
                    )
                normalized_modes.append(mode_name)
            self.findings_per_mode = normalized_modes
        else:
            raise ProfileError("expect.findings_per_mode: expected boolean or list")
        self.points = {
            str(point_id): dict(requirements)
            for point_id, requirements in (points or {}).items()
        }


class PreBootWrite:
    __slots__ = ("address", "u32")

    def __init__(self, address: int, u32: int) -> None:
        self.address = address
        self.u32 = u32


class UpdateTrigger:
    """Declarative update trigger -- generates pre_boot_state writes automatically."""
    __slots__ = ("type", "slot", "fields")

    def __init__(self, type: str, slot: str, fields: Optional[Dict[str, Any]] = None) -> None:
        self.type = type
        self.slot = slot
        self.fields = fields or {}


class UpdatePhase:
    """One phase in a multi-update runtime sequence."""

    __slots__ = (
        "name",
        "description",
        "images",
        "start_images",
        "image_keys",
        "setup_script",
        "setup_phases",
        "setup_on_recovery",
        "setup_args",
        "stimulus_frames",
        "pre_boot_state",
        "success_criteria",
        "boot_cycles",
        "boot_cycle_hook",
        "boot_cycle_hook_mutates_state",
        "boot_cycle_hook_skip_on_terminal_fault",
        "_raw_boot_cycle_hook",
        "_resolved_boot_cycle_hook",
        "expected_rollback_at_cycle",
        "fault_injection",
        "fault_types",
    )

    def __init__(
        self,
        name: str,
        description: str = "",
        images: Optional[Dict[str, str]] = None,
        start_images: Optional[Dict[str, str]] = None,
        setup_script: Optional[str] = None,
        setup_phases: Optional[Sequence[str]] = None,
        setup_on_recovery: bool = True,
        setup_args: Optional[Dict[str, Any]] = None,
        stimulus_frames: Optional[List[Dict[str, Any]]] = None,
        pre_boot_state: Optional[List["PreBootWrite"]] = None,
        success_criteria: Optional["SuccessCriteria"] = None,
        boot_cycles: int = 1,
        boot_cycle_hook: Optional[str] = None,
        boot_cycle_hook_mutates_state: bool = True,
        boot_cycle_hook_skip_on_terminal_fault: bool = False,
        expected_rollback_at_cycle: Optional[int] = None,
        fault_injection: bool = False,
        fault_types: Optional[List[str]] = None,
    ) -> None:
        self.name = name
        self.description = description
        self.images = images or {}
        self.start_images = start_images or {}
        self.image_keys: Dict[str, str] = {}
        self.setup_script = str(setup_script).strip() if setup_script else None
        self.setup_phases: Tuple[str, ...] = tuple(
            str(p).strip() for p in (setup_phases or ()) if str(p).strip()
        )
        self.setup_on_recovery: bool = bool(setup_on_recovery)
        self.setup_args = dict(setup_args or {})
        self.stimulus_frames = [dict(item) for item in (stimulus_frames or [])]
        self.pre_boot_state = pre_boot_state or []
        self.success_criteria = success_criteria or SuccessCriteria()
        self.boot_cycles = max(1, int(boot_cycles))
        if self.boot_cycles > MAX_BOOT_CYCLES:
            raise ProfileError(
                "update_sequence.boot_cycles exceeds safety limit {}".format(
                    MAX_BOOT_CYCLES
                )
            )
        self.boot_cycle_hook = str(boot_cycle_hook).strip() if boot_cycle_hook else None
        self.boot_cycle_hook_mutates_state = bool(boot_cycle_hook_mutates_state)
        self.boot_cycle_hook_skip_on_terminal_fault = bool(
            boot_cycle_hook_skip_on_terminal_fault
        )
        self._raw_boot_cycle_hook = self.boot_cycle_hook
        self._resolved_boot_cycle_hook = self.boot_cycle_hook
        self.expected_rollback_at_cycle = (
            None
            if expected_rollback_at_cycle is None
            else max(1, int(expected_rollback_at_cycle))
        )
        self.fault_injection = bool(fault_injection)
        self.fault_types = ["power_loss"] if fault_types is None else list(fault_types)


class InitialStateConfig:
    """A named initial-state seed for sweep matrix expansion."""
    __slots__ = ("name", "description", "pre_boot_state", "setup_script",
                 "update_trigger", "expect_overrides", "boundary_campaign",
                 "boundary_value", "boundary_previous_value")

    def __init__(self, name: str, description: str = "",
                 pre_boot_state: Optional[List[PreBootWrite]] = None,
                 setup_script: Optional[str] = None,
                 update_trigger: Optional[UpdateTrigger] = None,
                 expect_overrides: Optional[Dict[str, Any]] = None,
                 boundary_campaign: Optional[BoundaryCampaign] = None,
                 boundary_value: Optional[int] = None,
                 boundary_previous_value: Optional[int] = None) -> None:
        self.name = name
        self.description = description
        self.pre_boot_state = pre_boot_state
        self.setup_script = setup_script
        self.update_trigger = update_trigger
        self.expect_overrides = expect_overrides or {}
        self.boundary_campaign = boundary_campaign
        self.boundary_value = boundary_value
        self.boundary_previous_value = boundary_previous_value


class BootRegisterPreWrite:
    """An address/value pair to write before capturing boot registers."""
    __slots__ = ("address", "value")

    def __init__(self, address: int, value: int) -> None:
        self.address = address
        self.value = value


class BootRegisterDef:
    """A register to capture at boot-detection time."""
    __slots__ = ("address", "name")

    def __init__(self, address: int, name: str) -> None:
        self.address = address
        self.name = name


class WriteOrderConstraint:
    """Assert that writes to one region precede writes to another."""
    __slots__ = ("first_start", "first_size", "then_start", "then_size", "label", "bidirectional")

    def __init__(
        self,
        first_start: int,
        first_size: int,
        then_start: int,
        then_size: int,
        label: str = "",
        bidirectional: bool = False,
    ) -> None:
        self.first_start = first_start
        self.first_size = first_size
        self.then_start = then_start
        self.then_size = then_size
        self.label = label
        self.bidirectional = bidirectional


# MCUboot trailer magic: 4 words written at (slot_end - 16).
MCUBOOT_GOOD_MAGIC = [0xF395C277, 0x7FEFD260, 0x0F505235, 0x8079B62C]
MCUBOOT_ALIGNED_MAGIC_SUFFIX = bytes(
    [0x2D, 0xE1, 0x5D, 0x29, 0x41, 0x0B, 0x8D, 0x77, 0x67, 0x9C, 0x11, 0x0F, 0x1F, 0x8A]
)


def _mcuboot_good_magic_words(max_align: int) -> List[int]:
    """Return the MCUboot GOOD magic words for a given BOOT_MAX_ALIGN."""
    if max_align == 8:
        return list(MCUBOOT_GOOD_MAGIC)
    if max_align <= 0 or max_align > 0xFFFF:
        raise ProfileError(
            "update_trigger.max_align must fit in a 16-bit MCUboot trailer magic field"
        )
    magic_bytes = struct.pack("<H", max_align) + MCUBOOT_ALIGNED_MAGIC_SUFFIX
    return list(struct.unpack("<4I", magic_bytes))


def _align_down(value: int, align: int) -> int:
    if align <= 0:
        raise ProfileError("alignment must be > 0")
    return value - (value % align)


MCUBOOT_IMAGE_MAGIC = 0x96F3B83D
MCUBOOT_TLV_INFO_MAGIC = 0x6907
MCUBOOT_TLV_PROT_INFO_MAGIC = 0x6908
VECTOR_TABLE_OFFSET_IMAGE_HEADER = "image_header"


def resolve_image_header_vector_offset(
    criteria: SuccessCriteria,
    images: Dict[str, str],
    *,
    profile_path: Optional[Path],
    ctx: str,
) -> None:
    """Set ``vector_table_offset`` from the expected image's MCUboot header.

    Zephyr links an MCUboot application's vector table at
    CONFIG_ROM_START_OFFSET, which is also the signed ih_hdr_size.  That
    value depends on the Zephyr release that built the image (0x200 on 3.7,
    0x400 for STM32 on current main), so a profile shared by both builds
    reads it from the image instead of pinning one release's value.
    """
    if criteria.vector_table_offset_source != VECTOR_TABLE_OFFSET_IMAGE_HEADER:
        return
    name = criteria.expected_image or (
        criteria.approved_image_running.images[0]
        if criteria.approved_image_running is not None
        and criteria.approved_image_running.images
        else "staging"
    )
    field = ctx + ".vector_table_offset"
    if name not in images:
        raise ProfileError(
            "{}: image_header needs images.{} (the image expected to boot)".format(
                field, name
            )
        )
    image_path = _resolve_existing_profile_path(
        images[name],
        repo_root=Path(__file__).resolve().parents[1],
        profile_path=profile_path,
        ctx=field,
    )
    image_key = ctx.removesuffix("success_criteria") + "images.{}".format(name)
    entries = _LOAD_PINS.entries.values() if _LOAD_PINS else ()
    blob = read_input_bytes(image_path, entries, source_key=image_key)
    start = 0
    while start < len(blob) and blob[start] == 0xFF:
        start += 1
    if start + 12 > len(blob) or struct.unpack_from("<I", blob, start)[0] != MCUBOOT_IMAGE_MAGIC:
        raise ProfileError(
            "{}: {} has no MCUboot image header".format(field, image_path)
        )
    criteria.vector_table_offset = int(struct.unpack_from("<H", blob, start + 8)[0])


def _resolve_elf_symbol_address(
    elf_path: Path,
    symbol_name: str,
    *,
    ctx: str,
) -> int:
    from elf_symbols import read_elf_symbols, SymbolError

    try:
        with _open_symbol_elf(elf_path) as handle:
            source = read_elf_symbols(elf_path, contents=handle.read())
        addresses = sorted({symbol['address'] for symbol in source['symbols']
                            if symbol['name'] == symbol_name})
    except (OSError, SymbolError) as exc:
        raise ProfileError('{}: symbol {!r}: {}'.format(ctx, symbol_name, exc)) from exc

    if not addresses:
        raise ProfileError(
            "{}: symbol {!r} not found in '{}'".format(ctx, symbol_name, elf_path)
        )
    if len(addresses) > 1:
        raise ProfileError(
            "{}: symbol {!r} is ambiguous in '{}' ({})".format(
                ctx,
                symbol_name,
                elf_path,
                ", ".join("0x{:X}".format(addr) for addr in addresses),
            )
        )
    return addresses[0]


def resolve_image_check_symbols(
    criteria: SuccessCriteria,
    images: Dict[str, str],
    *,
    profile_path: Optional[Path],
    ctx: str,
    symbol_source: Optional[str] = None,
    image_keys: Optional[Dict[str, str]] = None,
) -> None:
    """Resolve symbol checks from the profile source or each allowed image ELF."""
    for kind, checks in (
        ("memory_checks", criteria.memory_checks),
        ("config_checks", criteria.config_checks),
    ):
        for index, check in enumerate(checks):
            if check.symbol is None:
                continue
            field = "{}.{}[{}].symbol".format(ctx, kind, index)
            if not criteria.allowed_images and check.image is None:
                if not symbol_source:
                    raise ProfileError(
                        "{}: no symbols_elf or bootloader.elf is configured".format(
                            field
                        )
                    )
                elf_path = _resolve_existing_profile_path(
                    symbol_source,
                    profile_path=profile_path,
                    ctx=field,
                )
                check.address = _resolve_elf_symbol_address(
                    elf_path, check.symbol, ctx=field
                )
                check.image_addresses = None
                continue
            target_images = (
                [check.image]
                if check.image is not None
                else list(criteria.allowed_images)
            )
            resolved_by_image: Dict[str, int] = {}
            for img_name in target_images:
                if img_name not in images:
                    raise ProfileError(
                        "{}: image {!r} is not present in the effective images mapping".format(
                            field, img_name
                        )
                    )
                img_rel = images[img_name]
                candidate = _resolve_profile_input_path(
                    img_rel,
                    profile_path=profile_path,
                )
                key = image_keys[img_name] if image_keys else "images.{}".format(img_name)
                image = b""
                if candidate.is_file():
                    entries = _LOAD_PINS.entries.values() if _LOAD_PINS else ()
                    image = read_input_bytes(candidate, entries, source_key=key)
                if image[:4] == b"\x7fELF":
                    elf_path = candidate
                else:
                    elf_rel = str(Path(img_rel).with_suffix(".elf"))
                    elf_path = _resolve_existing_profile_path(
                        elf_rel,
                        profile_path=profile_path,
                        ctx="{} ({})".format(field, img_name),
                    )
                    if _LOAD_PINS is not None:
                        _LOAD_PINS.bind(
                            key.replace("images.", "image_symbols_elf.", 1), elf_rel, elf_path
                        )
                resolved_by_image[img_name] = _resolve_elf_symbol_address(
                    elf_path,
                    check.symbol,
                    ctx="{} ({})".format(field, img_name),
                )
            check.image_addresses = resolved_by_image
            if check.image is not None:
                check.address = resolved_by_image[check.image]


def resolve_override_check_symbols(
    overrides: Dict[str, Dict[str, Any]],
    *,
    symbol_source: Optional[str],
    profile_path: Optional[Path],
    allowed_images: bool = False,
) -> None:
    """Resolve unscoped symbol checks embedded in per-fault overrides."""
    for fault_type, values in overrides.items():
        for kind in ("memory_checks", "config_checks"):
            checks = values.get(kind)
            if not isinstance(checks, list):
                continue
            for index, check in enumerate(checks):
                if not isinstance(check, dict) or "symbol" not in check:
                    continue
                field = "success_criteria_overrides.{}.{}[{}].symbol".format(
                    fault_type, kind, index
                )
                if allowed_images:
                    raise ProfileError(
                        "success_criteria_overrides.{}.{}: declare image-scoped "
                        "checks in success_criteria".format(fault_type, kind)
                    )
                if "address" in check:
                    raise ProfileError(
                        "{}: use either address or symbol, not both".format(field)
                    )
                symbol = check.get("symbol")
                if not isinstance(symbol, str) or not symbol.strip():
                    raise ProfileError("{}: expected a non-empty symbol name".format(field))
                if not symbol_source:
                    raise ProfileError(
                        "{}: no symbols_elf or bootloader.elf is configured".format(
                            field
                        )
                    )
                elf_path = _resolve_existing_profile_path(
                    symbol_source,
                    profile_path=profile_path,
                    ctx=field,
                )
                check["address"] = _resolve_elf_symbol_address(
                    elf_path, symbol.strip(), ctx=field
                )


def mcuboot_validated_image_extent(blob: bytes, slot_size: int = 0) -> Optional[int]:
    """Return the byte extent validated by MCUboot's bootutil_img_validate, or None."""
    if not blob or len(blob) < 32:
        return None
    ih_magic = struct.unpack_from("<I", blob, 0)[0]
    if ih_magic != MCUBOOT_IMAGE_MAGIC:
        return None
    ih_hdr_size, ih_protect_tlv_size, ih_img_size = struct.unpack_from(
        "<HHI", blob, 8
    )
    if ih_hdr_size < 32:
        return None
    prot_off = int(ih_hdr_size) + int(ih_img_size)
    unprot_off = prot_off + int(ih_protect_tlv_size)
    if ih_protect_tlv_size > 0:
        if ih_protect_tlv_size < 4 or prot_off + 4 > len(blob):
            return None
        prot_magic, prot_tot = struct.unpack_from("<HH", blob, prot_off)
        if prot_magic != MCUBOOT_TLV_PROT_INFO_MAGIC or prot_tot != ih_protect_tlv_size:
            return None
    if unprot_off + 4 > len(blob):
        return None
    tlv_magic, tlv_tot = struct.unpack_from("<HH", blob, unprot_off)
    if tlv_magic != MCUBOOT_TLV_INFO_MAGIC or tlv_tot < 4:
        return None
    extent = unprot_off + int(tlv_tot)
    if extent <= 0:
        return None
    if int(slot_size) > 0 and extent > int(slot_size):
        return None
    return extent


def image_executable_extent(
    blob: bytes,
    slot_size: int = 0,
) -> Tuple[int, int, str]:
    """Return ``(offset, size, source)`` for an image's executable payload.

    MCUboot's header and TLV areas are not executable payload.  A raw image
    has no self-describing header, so its artifact length is the only bounded
    executable extent available.
    """
    blob_size = len(blob)
    slot_limit = int(slot_size)
    if slot_limit > 0 and blob_size > slot_limit:
        raise ProfileError(
            "image artifact is 0x{:X} bytes, larger than its 0x{:X}-byte slot".format(
                blob_size, slot_limit
            )
        )
    if blob_size >= 32 and struct.unpack_from("<I", blob, 0)[0] == MCUBOOT_IMAGE_MAGIC:
        header_size, _protected_tlv_size, image_size = struct.unpack_from(
            "<HHI", blob, 8
        )
        code_end = int(header_size) + int(image_size)
        validated_end = mcuboot_validated_image_extent(blob, slot_size=slot_limit)
        if (
            header_size < 32
            or image_size <= 0
            or code_end > blob_size
            or validated_end is None
            or code_end > validated_end
        ):
            raise ProfileError("MCUboot image has an invalid executable payload extent")
        return int(header_size), int(image_size), "mcuboot_header"
    if blob_size <= 0:
        raise ProfileError("image artifact is empty")
    return 0, blob_size, "artifact_size"


def last_erase_sector_reserve(
    slot_base: int,
    slot_size: int,
    erase_regions: Any = None,
    declared_sector_size: Optional[int] = None,
) -> Optional[int]:
    """Return the size of the slot's last erase sector when declared, else None."""
    slot_size = int(slot_size)
    if slot_size <= 0:
        return None
    slot_base = int(slot_base)
    slot_end = slot_base + slot_size
    if not erase_regions and declared_sector_size is None:
        return None
    _unit, start = erase_geometry_at(
        slot_end - 1, erase_regions, declared_sector_size, slot_base
    )
    if start is None:
        return None
    reserve = slot_end - start
    if 0 < reserve < slot_size:
        return reserve
    return None


IMAGE_HASH_EXTENT_MODES = ("auto", "slot", "image")


def parse_image_hash_extent(
    raw: Any,
    field_name: str = "success_criteria.image_hash_extent",
) -> Union[int, str]:
    """Return 'auto', 'slot', 'image' or a positive byte count."""
    if raw is None:
        return "auto"
    if isinstance(raw, bool):
        raise ProfileError(
            "{}: expected auto, slot, image or a byte count, got bool".format(field_name)
        )
    if isinstance(raw, str):
        token = raw.strip().lower()
        if token in IMAGE_HASH_EXTENT_MODES:
            return token
        try:
            raw = int(token, 0)
        except ValueError:
            raise ProfileError(
                "{}: expected auto, slot, image or a byte count, got {!r}".format(
                    field_name, raw
                )
            ) from None
    if not isinstance(raw, int):
        raise ProfileError(
            "{}: expected auto, slot, image or a byte count, got {}".format(
                field_name, type(raw).__name__
            )
        )
    if raw <= 0:
        raise ProfileError("{}: byte count must be > 0, got {}".format(field_name, raw))
    return int(raw)


def resolve_raw_hash_extent(
    slot_size: int,
    *,
    slot_base: int = 0,
    erase_regions: Any = None,
    declared_sector_size: Optional[int] = None,
    mode: Union[int, str] = "auto",
    image_length: Optional[int] = None,
    content_length: Optional[int] = None,
) -> Tuple[int, str]:
    """Resolve `(extent_bytes, source)` for a slot holding a headerless image.

    `image_length` is the longest configured headerless image file and
    `content_length` the longest one after trailing erased bytes are dropped.

    - byte count: that many bytes (`profile`).
    - `slot`: the whole slot (`slot`).
    - `image`: `image_length` (`image_size`).
    - `auto`: the slot minus its last erase sector when the geometry is known
      and no image has content in that sector (`last_erase_sector`); otherwise
      `image_length` (`image_size`); the whole slot when no image is known.
    """
    slot_size = int(slot_size)
    mode = parse_image_hash_extent(mode)
    if isinstance(mode, int):
        return mode, "profile"
    if mode == "slot":
        return slot_size, "slot"
    if mode == "auto":
        reserve = last_erase_sector_reserve(
            slot_base,
            slot_size,
            erase_regions=erase_regions,
            declared_sector_size=declared_sector_size,
        )
        if reserve is not None and int(content_length or 0) <= slot_size - reserve:
            return slot_size - reserve, "last_erase_sector"
    if image_length is not None and int(image_length) > 0:
        return int(image_length), "image_size"
    return slot_size, "slot"


def resolve_slot_hash_extent(
    blob: bytes,
    slot_size: int,
    *,
    slot_base: int = 0,
    erase_regions: Any = None,
    declared_sector_size: Optional[int] = None,
    raw_extent: Optional[Tuple[int, str]] = None,
) -> Tuple[int, str]:
    """Resolve `(extent_bytes, source)` for hashing `blob` as slot content.

    A valid MCUboot header and TLV block decide the extent. Otherwise
    `raw_extent`, the pair resolved once for the profile by
    `ProfileConfig.image_hash_extents`, is used as given. Without it the
    extent is the slot minus its last erase sector when geometry is passed,
    else the whole slot.
    """
    slot_size = int(slot_size)
    mcu_extent = mcuboot_validated_image_extent(blob, slot_size=slot_size)
    if mcu_extent is not None:
        return mcu_extent, "mcuboot_header"
    if raw_extent is not None and 0 < int(raw_extent[0]) <= slot_size:
        return int(raw_extent[0]), str(raw_extent[1])
    return resolve_raw_hash_extent(
        slot_size,
        slot_base=slot_base,
        erase_regions=erase_regions,
        declared_sector_size=declared_sector_size,
    )


def format_image_hash_extents(extents: Dict[str, Tuple[int, str]]) -> str:
    """Encode `{slot: (extent, source)}` as `slot=bytes:source,...`."""
    return ",".join(
        "{}={}:{}".format(name, int(extents[name][0]), extents[name][1])
        for name in sorted(extents)
    )


def _strip_erased_prefix_before_mcuboot_header(raw_bytes: bytes, slot_size: int) -> bytes:
    if (
        len(raw_bytes) >= 32
        and struct.unpack_from("<I", raw_bytes, 0)[0] != MCUBOOT_IMAGE_MAGIC
        and raw_bytes[0] == 0xFF
    ):
        stripped = raw_bytes.lstrip(b"\xff")
        if (
            len(stripped) >= 32
            and struct.unpack_from("<I", stripped, 0)[0] == MCUBOOT_IMAGE_MAGIC
            and mcuboot_validated_image_extent(stripped, slot_size=slot_size)
            is not None
        ):
            return stripped
    return raw_bytes


VALID_SCENARIOS = {"runtime"}

VALID_BOOTLOADER_ALGORITHMS = frozenset(
    {
        "swap-offset",
        "swap-move",
        "swap-scratch",
        "overwrite-only",
        "direct-xip",
        "ram-load",
    }
)


def _parse_driver_functions(raw: Any, context: str) -> List[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("{}: expected list of function names or patterns".format(context))
    out: List[str] = []
    for index, item in enumerate(raw):
        if not isinstance(item, str) or not item.strip():
            raise ProfileError("{}[{}]: expected non-empty string".format(context, index))
        val = item.strip()
        if val not in out:
            out.append(val)
    return out


def _parse_bootloader_algorithm(
    raw: Any,
    context: str = "bootloader.algorithm",
) -> Optional[str]:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ProfileError(
            "{}: expected string, got {}".format(context, type(raw).__name__)
        )
    normalized = raw.strip().lower().replace("_", "-")
    if normalized == "overwrite":
        normalized = "overwrite-only"
    if not normalized or normalized not in VALID_BOOTLOADER_ALGORITHMS:
        raise ProfileError(
            "{}: invalid algorithm {!r}. Valid: {}".format(
                context, raw, sorted(VALID_BOOTLOADER_ALGORITHMS)
            )
        )
    return normalized


def _build_profile_ownership_plan(profile: "ProfileConfig") -> Dict[str, Any]:
    """Build the single normalized durable-byte ownership plan for a profile."""

    memory = profile.memory
    bounds = [
        {
            "name": region.name or "erase_region_{}".format(index),
            "base": region.base,
            "size": region.size,
        }
        for index, region in enumerate(memory.erase_regions)
    ]
    geometry = []
    persistent_layout = profile.persistent_state_layout
    if persistent_layout is not None:
        geometry = [
            {
                "name": "persistent_erase_region_{}".format(index),
                "base": region.start,
                "size": region.end - region.start,
            }
            for index, region in enumerate(persistent_layout.erase_regions)
        ]

    regions: List[Dict[str, Any]] = []
    if profile.bootloader_region is not None:
        regions.append({
            "id": "bootloader",
            "kind": "bootloader",
            "base": profile.bootloader_region.base,
            "size": profile.bootloader_region.size,
        })
    for name, slot in sorted(memory.slots.items()):
        regions.append({
            "id": "slot:{}".format(name),
            "kind": "slot",
            "base": slot.base,
            "size": slot.size,
        })
    for region in memory.postmortem_partitions:
        regions.append({
            "id": "partition:{}".format(region.name),
            "kind": "partition",
            "base": region.base,
            "size": region.size,
            "parent": region.parent,
        })
    for region in profile.metadata_fault_regions:
        regions.append({
            "id": "metadata:{}".format(region.name),
            "kind": "metadata",
            "base": region.start,
            "size": region.end - region.start,
            "parent": region.parent,
        })
    if profile.nvs_region is not None:
        regions.append({
            "id": "nvs",
            "kind": "nvs",
            "base": profile.nvs_region.address,
            "size": profile.nvs_region.size,
            "parent": profile.nvs_region.parent,
        })
    if persistent_layout is not None:
        for field in persistent_layout.fields:
            regions.append({
                "id": "persistent:{}".format(field.name),
                "kind": "persistent_field",
                "base": field.base,
                "size": field.size,
                "parent": field.parent,
                "role": field.role,
            })

    complete = profile.ownership_manifest_complete
    if complete and profile.bootloader_region is None:
        raise ProfileError(
            "ownership_manifest_complete requires bootloader_region"
        )
    try:
        return validate_ownership_plan({
            "version": 1,
            "complete": complete,
            "bounds": bounds,
            "geometry": geometry,
            "regions": regions,
        })
    except LayoutValidationError as exc:
        raise ProfileError("memory ownership preflight: {}".format(exc)) from exc


class ProfileConfig:
    """Fully-parsed bootloader profile."""

    def __init__(
        self,
        schema_version: int,
        name: str,
        description: str,
        platform: str,
        bootloader_elf: str,
        bootloader_entry: int,
        memory: MemoryConfig,
        images: Dict[str, str],
        pre_boot_state: List[PreBootWrite],
        setup_script: Optional[str],
        extra_peripherals: Optional[List[str]],
        success_criteria: SuccessCriteria,
        fault_sweep: FaultSweepConfig,
        state_fuzzer: StateFuzzerConfig,
        expect: ExpectConfig,
        profile_path: Optional[Path] = None,
        scenario: str = "runtime",
        update_trigger: Optional[UpdateTrigger] = None,
        update_sequence: Optional[List["UpdatePhase"]] = None,
        state_probe: Optional[StateProbeConfig] = None,
        semantic_assertions: Optional[Dict[str, Dict[str, Any]]] = None,
        invariants: Optional[List[str]] = None,
        invariant_providers: Optional[List[str]] = None,
        invariant_config: Optional[Dict[str, Any]] = None,
        flash_backend: Optional[str] = None,
        nvm_controller: Optional[str] = None,
        otp_peripheral: Optional[str] = None,
        initial_states: Optional[List["InitialStateConfig"]] = None,
        metadata_fault_regions: Optional[List[MetadataFaultRegion]] = None,
        multi_component: Optional["MultiComponentConfig"] = None,
        nvs_region: Optional[NvsRegionConfig] = None,
        security_policy: Optional["SecurityPolicyConfig"] = None,
        update_protocol: Optional[UpdateProtocolModel] = None,
        authorization_review: Optional[AuthorizationReviewModel] = None,
        bootloader_region: Optional[BootloaderRegionConfig] = None,
        success_criteria_overrides: Optional[Dict[str, Dict[str, Any]]] = None,
        boot_register_pre_writes: Optional[List[BootRegisterPreWrite]] = None,
        boot_registers: Optional[List[BootRegisterDef]] = None,
        write_order_constraints: Optional[List[WriteOrderConstraint]] = None,
        fuzz_corpus: Optional[str] = None,

        residual_image: Optional["ResidualImageConfig"] = None,

        firmware_elf: Optional[str] = None,
        symbols_elf: Optional[str] = None,
        persistent_state_layout: Optional[PersistentStateLayout] = None,
        terminal_error_paths: Optional[List[TerminalErrorPathConfig]] = None,
        boundary_campaigns: Optional[List[BoundaryCampaign]] = None,
        boundary_campaign: Optional[BoundaryCampaign] = None,
        boundary_value: Optional[int] = None,
        boundary_previous_value: Optional[int] = None,
        target_source: Optional[TargetSourceConfig] = None,
        known_findings: Optional[List[Dict[str, Any]]] = None,
        ownership_manifest_complete: bool = False,
        bootloader_algorithm: Optional[str] = None,
        driver_functions: Optional[List[str]] = None,
        setup_args: Optional[Dict[str, Any]] = None,
        setup_phases: Optional[Sequence[str]] = None,
        setup_on_recovery: bool = True,
        stimulus_frames: Optional[List[Dict[str, Any]]] = None,
        stimulus_config: Optional[Dict[str, Any]] = None,
        bundle_support_files: Optional[List[str]] = None,
        emulation_advance_immediately: bool = True,
        machine_properties: Optional[Dict[str, Dict[str, Any]]] = None,
        resolved_base_profiles: Optional[List[Dict[str, str]]] = None,

    ) -> None:
        self.schema_version = schema_version
        self.name = name
        self.description = description
        self.platform = platform
        self.bootloader_elf = bootloader_elf
        self.bootloader_entry = bootloader_entry
        self.bootloader_algorithm = _parse_bootloader_algorithm(
            bootloader_algorithm,
            "bootloader.algorithm",
        )
        merged_drivers: List[str] = []
        for item in list(driver_functions or []) + list(getattr(fault_sweep, "_driver_functions", ()) or ()):
            text = str(item).strip()
            if text and text not in merged_drivers:
                merged_drivers.append(text)
        self.driver_functions: Tuple[str, ...] = tuple(merged_drivers)
        self.memory = memory
        self.images = images
        self.pre_boot_state = pre_boot_state
        self.setup_script = setup_script
        self.setup_phases: Tuple[str, ...] = tuple(
            str(p).strip() for p in (setup_phases or ()) if str(p).strip()
        )
        self.setup_on_recovery: bool = bool(setup_on_recovery)
        self.setup_args: Dict[str, Any] = dict(setup_args or {})
        self.stimulus_frames: List[Dict[str, Any]] = [
            dict(item) for item in (stimulus_frames or [])
        ]
        self.stimulus_config: Dict[str, Any] = dict(stimulus_config or {})
        self.bundle_support_files: List[str] = list(bundle_support_files or [])
        self.emulation_advance_immediately: bool = bool(emulation_advance_immediately)
        self.machine_properties: Dict[str, Dict[str, Any]] = {
            str(periph): dict(props)
            for periph, props in (machine_properties or {}).items()
        }
        self.extra_peripherals = extra_peripherals or []
        self.success_criteria = success_criteria
        self.fault_sweep = fault_sweep
        if memory.flash_timing and (
            fault_sweep.mode != "runtime"
            or fault_sweep.evaluation_mode != "execute"
        ):
            raise ProfileError("memory.flash_timing requires a runtime execute profile")
        if memory.flash_wear and (
            scenario != "runtime" or fault_sweep.mode != "runtime"
            or fault_sweep.evaluation_mode != "execute"
        ):
            raise ProfileError("memory.flash_wear requires a runtime execute profile")
        if memory.word_wear:
            wear_context = "memory.word_wear"
            # The fault types, nested fault settings, operation timing and
            # rotation are checked by validate_word_wear_campaign, once the
            # update sequence has been resolved.
            if (
                getattr(fault_sweep, "mode", None) != "runtime"
                or getattr(fault_sweep, "evaluation_mode", None) == "state"
            ):
                raise ProfileError(
                    "{} requires a runtime execute profile".format(wear_context)
                )
            if (
                str(getattr(fault_sweep, "durability_model", None) or "direct")
                .strip().lower() == "writeback"
            ):
                raise ProfileError(
                    "{} is not supported with durability_model 'writeback'".format(
                        wear_context
                    )
                )
            if fault_sweep.phase2_fault.state_search.enabled:
                raise ProfileError(
                    "{} is not supported with recovery-state search, which "
                    "computes states without executing their programs".format(
                        wear_context
                    )
                )
            if memory.flash_wear:
                raise ProfileError(
                    "{} and memory.flash_wear cannot be configured together".format(
                        wear_context
                    )
                )
        self.state_fuzzer = state_fuzzer
        self.expect = expect
        configured_torn_modes = [
            mode
            for mode, _weight in (
                self.fault_sweep.mram_torn_word_choices
                or self.fault_sweep.torn_word_choices
            )
        ]
        requested_finding_modes = self.expect.findings_per_mode
        if requested_finding_modes is True and not configured_torn_modes:
            raise ProfileError(
                "expect.findings_per_mode requires list-form mram_torn_word or torn_word"
            )
        if isinstance(requested_finding_modes, list):
            unavailable_modes = sorted(
                set(requested_finding_modes) - set(configured_torn_modes)
            )
            if unavailable_modes:
                raise ProfileError(
                    "expect.findings_per_mode names mode(s) not configured by the "
                    "list-form torn-word campaign: {}".format(
                        ", ".join(unavailable_modes)
                    )
                )
        self.profile_path = profile_path
        self.requires_build: Optional[str] = None
        self.resolved_base_profiles: List[Dict[str, str]] = [
            dict(item) for item in (resolved_base_profiles or ())
        ]
        self.scenario = scenario
        self.update_trigger = update_trigger
        self.auto_update_trigger = False
        self.resolved_initial_state_name: Optional[str] = None
        self.image_load_addresses: Dict[str, int] = {}
        self.update_sequence: List[UpdatePhase] = update_sequence or []
        self.state_probe = state_probe
        self.semantic_assertions = semantic_assertions or {}
        self.invariants = invariants or []
        self.invariant_providers = invariant_providers or []
        self.invariant_config = invariant_config or {}
        self.flash_backend = flash_backend
        self.nvm_controller = nvm_controller
        self.otp_peripheral = otp_peripheral
        self.security_policy = security_policy or SecurityPolicyConfig()
        self.update_protocol = update_protocol
        self.authorization_review = authorization_review
        self.initial_states: List[InitialStateConfig] = initial_states or []
        self.metadata_fault_regions: List[MetadataFaultRegion] = metadata_fault_regions or []
        self.multi_component: Optional[MultiComponentConfig] = multi_component
        self.nvs_region = nvs_region
        memory_bootloader_region = getattr(memory, "bootloader_region", None)
        if bootloader_region is not None and memory_bootloader_region is not None:
            top_level_range = (bootloader_region.base, bootloader_region.size)
            memory_range = (
                memory_bootloader_region.base,
                memory_bootloader_region.size,
            )
            if top_level_range != memory_range:
                raise ProfileError(
                    "bootloader_region conflicts with memory.bootloader_region: "
                    "top-level is base=0x{:X}, size=0x{:X}; memory is "
                    "base=0x{:X}, size=0x{:X}".format(
                        bootloader_region.base,
                        bootloader_region.size,
                        memory_bootloader_region.base,
                        memory_bootloader_region.size,
                    )
                )
        canonical_bootloader_region = bootloader_region or memory_bootloader_region
        self.bootloader_region: Optional[BootloaderRegionConfig] = (
            canonical_bootloader_region
        )
        # ``memory.bootloader_region`` was the original spelling.  Preserve it
        # as a compatibility alias while all production consumers use the
        # canonical top-level property.
        self.memory.bootloader_region = canonical_bootloader_region
        self.success_criteria_overrides: Dict[str, Dict[str, Any]] = success_criteria_overrides or {}
        self.boot_register_pre_writes: List[BootRegisterPreWrite] = boot_register_pre_writes or []
        self.boot_registers: List[BootRegisterDef] = boot_registers or []
        self.write_order_constraints: List[WriteOrderConstraint] = write_order_constraints or []
        self.fuzz_corpus: Optional[str] = fuzz_corpus

        self.residual_image: Optional[ResidualImageConfig] = residual_image

        self.firmware_elf: Optional[str] = firmware_elf
        self.symbols_elf: Optional[str] = symbols_elf
        self.persistent_state_layout: Optional[PersistentStateLayout] = persistent_state_layout
        declared_regions = list(memory.erase_regions)
        if not declared_regions and persistent_state_layout is not None:
            declared_regions = [{"base": r.start, "size": r.end - r.start,
                                 "sector_size": r.erase_size}
                                for r in persistent_state_layout.erase_regions]
        self._slot_geometry = memory._resolved_erase_geometry or (
            prepare_erase_regions(declared_regions),
            memory.page_size if memory.page_size_explicit else None,
        )
        self.terminal_error_paths: List[TerminalErrorPathConfig] = terminal_error_paths or []
        self.boundary_campaigns: List[BoundaryCampaign] = boundary_campaigns or []
        self.boundary_campaign = boundary_campaign
        self.boundary_value = boundary_value
        self.boundary_previous_value = boundary_previous_value
        self.target_source: Optional[TargetSourceConfig] = target_source
        self.known_findings: List[Dict[str, Any]] = list(known_findings or [])
        key_position_classes = _known_finding_key_position_classes(
            self.known_findings
        )
        state_search = self.fault_sweep.phase2_fault.state_search
        if state_search.enabled and key_position_classes and not self.bootloader_elf:
            raise ProfileError(
                "known_findings class(es) {} use write-site key fields, but "
                "the state search has no bootloader.elf symbol source".format(
                    ", ".join(repr(name) for name in key_position_classes)
                )
            )
        self.ownership_manifest_complete = ownership_manifest_complete
        self.dropped_fault_types: List[Dict[str, str]] = []
        if self.multi_component is None:
            _validate_mram_torn_word_backend(
                self.fault_sweep,
                self.platform,
                self.flash_backend,
                self.extra_peripherals,
                profile_path=self.profile_path,
            )
            _validate_torn_word_backend(
                self.fault_sweep,
                self.platform,
                self.flash_backend,
                self.extra_peripherals,
                profile_path=self.profile_path,
            )
            _validate_marginal_operations_backend(
                self.fault_sweep,
                self.platform,
                self.flash_backend,
                self.extra_peripherals,
                profile_path=self.profile_path,
            )
            _validate_distinct_states_strategy(
                self.fault_sweep,
                self.platform,
                self.flash_backend,
                self.extra_peripherals,
                nvm_controller=self.nvm_controller,
                otp_peripheral=self.otp_peripheral,
                profile_path=self.profile_path,
            )
        self.ownership_plan: Dict[str, Any] = _build_profile_ownership_plan(self)
        if isinstance(self.multi_component, MultiComponentConfig):
            self.ownership_plan["components"] = {
                component.name: component.to_profile_config(self).ownership_plan
                for component in self.multi_component.components
            }


    @property
    def is_multi_component(self) -> bool:
        """Return True if this profile defines a multi-component scenario."""
        return (
            self.multi_component is not None
            and len(self.multi_component.components) >= 2
        )

    @property
    def has_update_sequence(self) -> bool:
        """Return True if this profile defines multi-phase runtime updates."""
        return bool(self.update_sequence)

    @property
    def allow_followup_timeout(self) -> bool:
        """Return True when follow-up cycle timeouts are explicitly tolerated."""
        return bool(
            getattr(self.expect, "allow_followup_timeout", False)
            or getattr(self.fault_sweep, "allow_followup_timeout", False)
        )

    @property
    def faulted_update_phase(self) -> Optional["UpdatePhase"]:
        """Return the phase that injects runtime faults, if configured."""
        for phase in self.update_sequence:
            if phase.fault_injection:
                return phase
        return None

    def component_profiles(self) -> List["ProfileConfig"]:
        """Return per-component ProfileConfig instances.

        Each component is converted into a standalone ProfileConfig that
        can be individually calibrated and swept.  Returns an empty list
        for single-component profiles.
        """
        if not self.is_multi_component:
            return []
        return [
            comp.to_profile_config(self)
            for comp in self.multi_component.components
        ]

    def resolve_initial_state(self, state: "InitialStateConfig") -> "ProfileConfig":
        """Return a new ProfileConfig with the given initial state applied."""
        new_pre_boot = (list(state.pre_boot_state) if state.pre_boot_state is not None
                        else list(self.pre_boot_state))
        new_setup = state.setup_script if state.setup_script is not None else self.setup_script
        new_trigger = state.update_trigger if state.update_trigger is not None else self.update_trigger
        new_expect = self.expect
        if state.expect_overrides:
            eo = state.expect_overrides
            new_expect = ExpectConfig(
                mode=eo.get("mode", self.expect.mode),
                should_find_issues=eo.get("should_find_issues", self.expect.should_find_issues),
                control_outcome=eo.get("control_outcome", self.expect.control_outcome),
                allow_semantic_only_issues=eo.get("allow_semantic_only_issues", self.expect.allow_semantic_only_issues),
                allow_control_only_issues=eo.get("allow_control_only_issues", self.expect.allow_control_only_issues),
                allow_followup_timeout=eo.get("allow_followup_timeout", self.expect.allow_followup_timeout),
                required_issue_reasons=eo.get("required_issue_reasons", self.expect.required_issue_reasons),
                ignored_issue_fault_types=eo.get(
                    "ignored_issue_fault_types",
                    self.expect.ignored_issue_fault_types,
                ),
                findings_per_mode=eo.get(
                    "findings_per_mode", self.expect.findings_per_mode
                ),
                points=eo.get("points", self.expect.points),
            )
        resolved = ProfileConfig(
            schema_version=self.schema_version, name="{}/{}".format(self.name, state.name),
            description=state.description or self.description, platform=self.platform,
            bootloader_elf=self.bootloader_elf, bootloader_entry=self.bootloader_entry,
            bootloader_algorithm=self.bootloader_algorithm,
            memory=self.memory, images=self.images, pre_boot_state=new_pre_boot,
            setup_script=new_setup, extra_peripherals=self.extra_peripherals,
            success_criteria=self.success_criteria, fault_sweep=self.fault_sweep,
            state_fuzzer=self.state_fuzzer, expect=new_expect, profile_path=self.profile_path,
            scenario=self.scenario, update_trigger=new_trigger, update_sequence=self.update_sequence,
            state_probe=self.state_probe,
            semantic_assertions=self.semantic_assertions,
            invariants=self.invariants, invariant_providers=self.invariant_providers,
            invariant_config=self.invariant_config,
            flash_backend=self.flash_backend,
            nvm_controller=self.nvm_controller,
            otp_peripheral=self.otp_peripheral,
            initial_states=[],
            metadata_fault_regions=self.metadata_fault_regions,
            multi_component=self.multi_component,
            nvs_region=self.nvs_region,
            security_policy=self.security_policy,
            update_protocol=self.update_protocol,
            authorization_review=self.authorization_review,
            bootloader_region=self.bootloader_region,
            success_criteria_overrides=self.success_criteria_overrides,
            boot_register_pre_writes=self.boot_register_pre_writes,
            boot_registers=self.boot_registers,
            write_order_constraints=self.write_order_constraints,
            fuzz_corpus=self.fuzz_corpus,

            residual_image=self.residual_image,

            firmware_elf=self.firmware_elf,
            symbols_elf=self.symbols_elf,
            persistent_state_layout=self.persistent_state_layout,
            terminal_error_paths=self.terminal_error_paths,
            boundary_campaigns=self.boundary_campaigns,
            boundary_campaign=state.boundary_campaign or getattr(self, "boundary_campaign", None),
            boundary_value=(state.boundary_value if state.boundary_value is not None
                            else getattr(self, "boundary_value", None)),
            boundary_previous_value=(
                state.boundary_previous_value
                if state.boundary_previous_value is not None
                else getattr(self, "boundary_previous_value", None)
            ),
            target_source=getattr(self, "target_source", None),
            known_findings=getattr(self, "known_findings", []),
            ownership_manifest_complete=self.ownership_manifest_complete,
            driver_functions=list(getattr(self, "driver_functions", ()) or ()),
            setup_args=self.setup_args,
            setup_phases=list(self.setup_phases),
            setup_on_recovery=bool(self.setup_on_recovery),
            stimulus_frames=self.stimulus_frames,
            stimulus_config=dict(self.stimulus_config),
            bundle_support_files=self.bundle_support_files,
            emulation_advance_immediately=bool(
                getattr(self, "emulation_advance_immediately", True)
            ),
            machine_properties=self.machine_properties,
            resolved_base_profiles=getattr(self, "resolved_base_profiles", []),

        )
        if state.update_trigger is not None and state.pre_boot_state is None:
            resolved.pre_boot_state = resolved.expand_update_trigger()
        for attribute in ("input_entries", "input_sha256"):
            if hasattr(self, attribute):
                setattr(resolved, attribute, getattr(self, attribute))
        resolved.auto_update_trigger = bool(getattr(self, "auto_update_trigger", False))
        resolved.resolved_initial_state_name = state.name
        resolved.image_load_addresses = dict(
            getattr(self, "image_load_addresses", {}) or {}
        )
        resolved.dropped_fault_types = [
            dict(item) for item in (getattr(self, "dropped_fault_types", None) or ())
        ]
        resolved.requires_build = getattr(self, "requires_build", None)
        resolved._input_field_sources = dict(
            getattr(self, "_input_field_sources", None) or {}
        )
        resolved._input_value_sources = dict(
            getattr(self, "_input_value_sources", None) or {}
        )
        return resolved

    def effective_image_load_addresses(self) -> Dict[str, int]:
        """Return the runtime image load base for each declared slot."""
        overrides = dict(getattr(self, "image_load_addresses", {}) or {})
        return {
            slot_name: int(overrides.get(slot_name, slot_cfg.base))
            for slot_name, slot_cfg in self.memory.slots.items()
        }

    def _raw_input_path(self, value: str) -> str:
        fs = getattr(self, "fault_sweep", None)
        if (
            fs is not None
            and getattr(fs, "_raw_boot_cycle_hook", None)
            and value == getattr(fs, "_resolved_boot_cycle_hook", None)
        ):
            return str(fs._raw_boot_cycle_hook)
        for phase in getattr(self, "update_sequence", ()) or ():
            if (
                getattr(phase, "_raw_boot_cycle_hook", None)
                and value == getattr(phase, "_resolved_boot_cycle_hook", None)
            ):
                return str(phase._raw_boot_cycle_hook)
        mc = getattr(self, "multi_component", None)
        for comp in getattr(mc, "components", ()) or ():
            comp_fs = getattr(comp, "fault_sweep", None)
            if (
                comp_fs is not None
                and getattr(comp_fs, "_raw_boot_cycle_hook", None)
                and value == getattr(comp_fs, "_resolved_boot_cycle_hook", None)
            ):
                return str(comp_fs._raw_boot_cycle_hook)
        return value

    def resolve_input_path(
        self,
        repo_root: Path,
        value: str,
        *,
        ctx: Optional[str] = None,
    ) -> str:
        """Resolve a profile input path across repo_root, declaring project root, cwd, and profile directory."""
        raw_value = self._raw_input_path(value)
        resolved = _resolve_profile_input_path(
            raw_value,
            repo_root=repo_root,
            profile_path=self.profile_path,
            ctx=ctx,
            field_sources=getattr(self, "_input_field_sources", None),
            value_sources=getattr(self, "_input_value_sources", None),
        )
        if getattr(self, "input_entries", None) and raw_value in (
            self.bootloader_elf, self.symbols_elf, self.firmware_elf
        ):
            check_pinned_file(self.input_entries, resolved)
        return str(resolved)

    def resolve_path(self, repo_root: Path, value: str) -> str:
        """Resolve a path relative to repo_root, declaring project root, cwd, or the profile directory."""
        return self.resolve_input_path(repo_root, value)

    def volatile_region_fill_data(
        self, repo_root: Path, index: int
    ) -> Optional[bytes]:
        """Read the reset image of ``memory.volatile_regions[index]``, if it names one."""
        region = self.memory.volatile_regions[index]
        if not region.fill_file:
            return None
        ctx = "memory.volatile_regions[{}].fill_file".format(index)
        resolved = Path(self.resolve_input_path(repo_root, region.fill_file, ctx=ctx))
        try:
            data = resolved.read_bytes()
        except OSError as exc:
            raise ProfileError("{}: cannot read {}: {}".format(ctx, resolved, exc))
        limit = min(int(region.size), VOLATILE_FILL_FILE_MAX_BYTES)
        if not data or len(data) > limit:
            raise ProfileError(
                "{}: {} holds {} byte(s); expected 1..{} (the region size, "
                "at most {} bytes)".format(
                    ctx, resolved, len(data), limit, VOLATILE_FILL_FILE_MAX_BYTES
                )
            )
        return data

    def volatile_region_payload(self, repo_root: Path) -> List[Dict[str, Any]]:
        """Explicit volatile regions as the sweep runtime and bundles read them.

        ``fill`` and ``fill_data`` (lowercase hex of the reset image) appear
        only on a region that states reset contents, so a profile without a
        reset fill produces the payload it produced before the keys existed.
        Such a region always carries ``fill``, also when it is zero and also
        beside an image: the bytes past the end of the image take it, and
        the runtime tells a stated zero from a region that states nothing.
        """
        _refuse_reset_fill_matching_success_marker(self, repo_root)
        payload: List[Dict[str, Any]] = []
        for index, region in enumerate(self.memory.volatile_regions):
            entry: Dict[str, Any] = {
                "name": region.name or "volatile_{}".format(index),
                "base": region.base,
                "size": region.size,
            }
            if region.has_reset_contents:
                entry["fill"] = int(region.power_loss_fill)
            data = self.volatile_region_fill_data(repo_root, index)
            if data is not None:
                entry["fill_data"] = data.hex()
            payload.append(entry)
        return payload

    def symbol_source_path(self, repo_root: Path) -> Optional[str]:
        """Resolve the ELF used for symbols and DWARF without changing load input."""
        source = self.symbols_elf or self.bootloader_elf
        return self.resolve_path(repo_root, source) if source else None

    def generate_pre_boot_bin(self) -> Optional[str]:
        """Write pre_boot_state entries to a temp .bin file.

        Returns the temp file path, or None if no pre_boot_state.
        The caller is responsible for cleanup.
        """
        if not self.pre_boot_state:
            return None

        # Format: sequence of (u32 address, u32 value) pairs.
        data = bytearray()
        for write in self.pre_boot_state:
            data.extend(struct.pack("<II", write.address, write.u32))

        tmp = tempfile.NamedTemporaryFile(
            prefix="pre_boot_state_", suffix=".bin", delete=False
        )
        tmp.write(bytes(data))
        tmp.close()
        return tmp.name

    def image_pad_byte(self, repo_root: Optional[Path] = None) -> int:
        """Return the erased-memory byte used to pad short images for digesting.

        Uses ``memory.erase_fill`` when set; otherwise ``0x00`` for MRAM
        backends and ``0xFF`` for all other backends.
        """
        declared = getattr(self.memory, "erase_fill", None)
        if declared is not None:
            return int(declared) & 0xFF
        if _is_mram_backend(
            self.platform,
            self.flash_backend,
            self.extra_peripherals,
            profile_path=self.profile_path,
            repo_root=repo_root,
        ):
            return 0x00
        return 0xFF

    def _platform_erase_geometry(
        self,
        repo_root: Path,
        parsed: Optional[ParsedPlatformRepl] = None,
    ) -> Tuple[List[Dict[str, int]], Optional[int]]:
        """Read the selected model's erase geometry, including constructor defaults."""
        if not self.platform:
            return [], None
        if parsed is None:
            repl_path = Path(self.resolve_path(repo_root, self.platform))
            if not repl_path.is_file():
                return [], None
            parsed = parse_platform_repl(repl_path, repo_root)
        model = parsed.peripherals.get((self.flash_backend or "").removeprefix("sysbus."))
        if model is None:
            return [], None
        if model.short_type == "STM32F4FlashInterceptor":
            model = parsed.peripherals.get(model.properties.get("controller", "").removeprefix("sysbus."))
            if model is None:
                return [], None
        if model.short_type in {"NVMemory", "CustomMemoryFaultTracker", "OTPMemory"}:
            # WordSize is a program unit, not an erase unit.
            return [], None
        properties = dict(model.properties)
        for peripheral, overrides in self.machine_properties.items():
            if peripheral.removeprefix("sysbus.") == model.name:
                properties.update({key.lower(): value for key, value in overrides.items()})
        if model.short_type == "MappedMRAMTracker" and _parse_int(
            properties.get("eraseaddressregisteroffset", -1), "platform EraseAddressRegisterOffset"
        ) < 0:
            return [], None
        defaults = {
            "NRF52NVMC": 4096, "SPINORFlash": 4096, "I2CEEPROM": 64,
            "MappedMRAMTracker": 4096,
            "NVMemoryController": 4096, "GenericNvmController": 4096,
            "STM32F1FlashController": 0x400, "STM32L4FlashController": 0x800,
            "STM32F4FastFlash": 0x20000, "STM32F4FlashController": 0x20000,
            "STM32H7FastFlash": 0x20000, "STM32H7FlashController": 0x20000,
            "An521NvmInterceptor": 0x20000, "CFIFlash": 0x20000,
        }
        page_size = _parse_int(properties.get("pagesize", defaults.get(model.short_type, 0)), "platform PageSize")
        if page_size <= 0:
            page_size = defaults.get(model.short_type)
        regions: List[Dict[str, int]] = []
        if model.short_type in {"STM32F4FastFlash", "STM32F4FlashController"}:
            base = _parse_int(properties.get("flashbaseaddress", 0x08000000), "platform FlashBaseAddress")
            flash_size = _parse_int(properties.get("flashsize", 0x200000), "platform FlashSize")
            bank = [0x4000, 0x4000, 0x4000, 0x4000, 0x10000] + [0x20000] * 7
            offset = 0
            for sector_size in bank + bank:
                if offset >= flash_size:
                    break
                size = min(sector_size, flash_size - offset)
                regions.append(
                    {
                        "base": base + offset,
                        "size": size,
                        "sector_size": size,
                    }
                )
                offset += size
        return regions, page_size

    def _resolve_page_size(self, repo_root: Path, parsed: ParsedPlatformRepl) -> None:
        """Resolve the run's fallback erase unit once for all host tools."""
        if self.memory._resolved_erase_geometry is not None:
            self._slot_geometry = self.memory._resolved_erase_geometry
            return
        plat_regions, model_size = self._platform_erase_geometry(repo_root, parsed)
        if model_size is not None:
            if self.memory.page_size_explicit and self.memory.page_size != model_size:
                raise ProfileError(
                    "memory.page_size={} contradicts flash_backend {!r} model PageSize={}".format(
                        self.memory.page_size, self.flash_backend, model_size
                    )
                )
            self.memory.page_size = model_size

        erase_regions: List[Any] = list(self.memory.erase_regions)
        if not erase_regions and self.persistent_state_layout is not None:
            erase_regions = [
                {"base": region.start, "size": region.end - region.start,
                 "sector_size": region.erase_size}
                for region in self.persistent_state_layout.erase_regions
            ]
        declared_sector_size: Optional[int] = (
            int(self.memory.page_size) if self.memory.page_size_explicit else None
        )
        for modeled in plat_regions:
            spans = [(modeled["base"], modeled["base"] + modeled["size"])]
            for declared in erase_regions:
                lo = int(declared["base"] if isinstance(declared, dict) else declared.base)
                hi = lo + int(declared["size"] if isinstance(declared, dict) else declared.size)
                spans = [(a, b) for start, end in spans
                         for a, b in ((start, min(end, lo)), (max(start, hi), end)) if a < b]
            erase_regions.extend({"base": lo, "size": hi - lo,
                                  "sector_base": modeled["base"],
                                  "sector_size": modeled["sector_size"]} for lo, hi in spans)
        if declared_sector_size is None:
            declared_sector_size = model_size
        self._slot_geometry = (prepare_erase_regions(erase_regions), declared_sector_size)
        self.memory._resolved_erase_geometry = self._slot_geometry

    def _slot_erase_geometry(self, repo_root=None):
        """Read the geometry resolved at load time; the root does not re-resolve it."""
        return self._slot_geometry

    def _image_hash_target_slots(
        self, criteria: Optional["SuccessCriteria"]
    ) -> List[str]:
        """Slots whose digest is compared against the configured images."""
        targets: List[str] = []
        hash_slot = str(getattr(criteria, "image_hash_slot", None) or "").strip()
        if getattr(criteria, "image_hash", False):
            if hash_slot == "any":
                for slot_name in self.memory.slots:
                    if slot_name not in targets:
                        targets.append(slot_name)
            else:
                if hash_slot not in self.memory.slots:
                    hash_slot = "exec"
                if hash_slot in self.memory.slots and hash_slot not in targets:
                    targets.append(hash_slot)
        approved = getattr(criteria, "approved_image_running", None)
        if approved is not None and approved.slot in self.memory.slots:
            if approved.slot not in targets:
                targets.append(approved.slot)
        return targets

    def _read_image_bytes(self, path: Path) -> bytes:
        return read_input_bytes(path, getattr(self, "input_entries", ()))

    def image_hash_extents(
        self,
        repo_root: Path,
        images: Optional[Dict[str, str]] = None,
        criteria: Optional["SuccessCriteria"] = None,
    ) -> Dict[str, Tuple[int, str]]:
        """Return `{slot: (extent, source)}` for slots holding a headerless image.

        Every evaluator (the in-emulator sweep, the offline state evaluator and
        the exported reproducer) hashes a slot without a valid MCUboot header
        over exactly this extent. Raises ProfileError when a configured
        headerless image does not fit the slot its digest is compared in, or
        has content beyond a byte count stated in the profile.
        """
        criteria = criteria if criteria is not None else self.success_criteria
        images = images if images is not None else self.images
        mode = getattr(criteria, "image_hash_extent", "auto")
        pad = bytes([self.image_pad_byte(repo_root)])
        erase_regions, declared_sector_size = self._slot_erase_geometry(repo_root)
        blobs: Dict[str, bytes] = {}
        for name, rel in sorted((images or {}).items()):
            if not rel:
                continue
            path = Path(self.resolve_path(repo_root, rel))
            if path.is_file():
                blobs[name] = self._read_image_bytes(path)
        targets = self._image_hash_target_slots(criteria)
        extents: Dict[str, Tuple[int, str]] = {}
        for slot_name, slot in self.memory.slots.items():
            slot_size = int(slot.size)
            if slot_size <= 0:
                continue
            strict = slot_name in targets
            lengths: Dict[str, Tuple[int, int]] = {}
            for name, blob in blobs.items():
                blob = _strip_erased_prefix_before_mcuboot_header(blob, slot_size)
                if mcuboot_validated_image_extent(blob, slot_size=slot_size) is not None:
                    continue
                if len(blob) > slot_size:
                    if strict:
                        raise ProfileError(
                            "images.{}: {} bytes (0x{:X}) do not fit slot {!r} of {} bytes "
                            "(0x{:X}); its image hash would leave out the end of the "
                            "image".format(
                                name, len(blob), len(blob), slot_name, slot_size, slot_size
                            )
                        )
                    continue
                lengths[name] = (len(blob), len(blob.rstrip(pad)))
            if isinstance(mode, int) and mode > slot_size:
                if strict:
                    raise ProfileError(
                        "success_criteria.image_hash_extent: {} bytes (0x{:X}) exceed slot "
                        "{!r} of {} bytes (0x{:X})".format(
                            mode, mode, slot_name, slot_size, slot_size
                        )
                    )
                continue
            extent, source = resolve_raw_hash_extent(
                slot_size,
                slot_base=int(slot.base),
                erase_regions=erase_regions,
                declared_sector_size=declared_sector_size,
                mode=mode,
                image_length=max((v[0] for v in lengths.values()), default=None),
                content_length=max((v[1] for v in lengths.values()), default=None),
            )
            if strict:
                for name, (_file_len, content_len) in lengths.items():
                    if content_len > extent:
                        raise ProfileError(
                            "images.{}: content runs to byte {} (0x{:X}) but the image hash "
                            "of slot {!r} covers {} bytes (0x{:X}, {}); raise "
                            "success_criteria.image_hash_extent or set it to 'image' or "
                            "'slot'".format(
                                name, content_len, content_len, slot_name,
                                extent, extent, source,
                            )
                        )
            extents[slot_name] = (int(extent), source)
        return extents

    def _resolve_slot_hash_extent(
        self,
        repo_root: Path,
        raw_bytes: bytes,
        slot_name: Optional[str] = None,
        raw_extents: Optional[Dict[str, Tuple[int, str]]] = None,
        criteria: Optional["SuccessCriteria"] = None,
    ) -> Tuple[Optional[int], str]:
        criteria = criteria if criteria is not None else self.success_criteria
        target_name = slot_name
        if not target_name and criteria is not None:
            candidate_slot = str(criteria.image_hash_slot or "").strip()
            if candidate_slot and candidate_slot in self.memory.slots:
                target_name = candidate_slot
        if (target_name or "exec") not in self.memory.slots:
            target_name = "exec"
        target_slot = self.memory.slots.get(target_name or "exec")
        slot_size = int(target_slot.size) if target_slot is not None else 0
        slot_base = int(target_slot.base) if target_slot is not None else 0

        mcu_extent = mcuboot_validated_image_extent(raw_bytes, slot_size=slot_size)
        if mcu_extent is not None:
            return mcu_extent, "mcuboot_header"

        if target_slot is None or slot_size <= 0:
            return None, "image_size"

        if raw_extents is None:
            raw_extents = self.image_hash_extents(repo_root, criteria=criteria)
        return resolve_slot_hash_extent(
            raw_bytes,
            slot_size,
            slot_base=slot_base,
            raw_extent=raw_extents.get(target_name or "exec"),
        )

    def _compute_image_digests(
        self,
        repo_root: Path,
        images: Dict[str, str],
        criteria: Optional["SuccessCriteria"] = None,
    ) -> Dict[str, str]:
        import hashlib

        pad_byte = self.image_pad_byte(repo_root)
        raw_extents = self.image_hash_extents(repo_root, images, criteria)
        digests: Dict[str, str] = {}
        for img_name, img_path in images.items():
            resolved = self.resolve_path(repo_root, img_path)
            raw = self._read_image_bytes(Path(resolved))
            data_size, _extent_path = self._resolve_slot_hash_extent(
                repo_root, raw, raw_extents=raw_extents, criteria=criteria
            )
            if data_size is not None:
                if len(raw) >= data_size:
                    raw = raw[:data_size]
                else:
                    raw = raw + (bytes([pad_byte]) * (data_size - len(raw)))
            digests[img_name] = hashlib.sha256(raw).hexdigest()
        return digests

    def _success_criteria_runtime_dict(
        self,
        repo_root: Path,
        criteria: "SuccessCriteria",
        images: Dict[str, str],
    ) -> Dict[str, Any]:
        digests = (
            self._compute_image_digests(repo_root, images, criteria)
            if criteria.image_hash
            else {}
        )
        expected_exec_sha256 = ""
        expected_name = criteria.expected_image or "staging"
        if expected_name in digests:
            expected_exec_sha256 = digests[expected_name]
        allowed_image_hashes = [
            {"name": name, "sha256": digests[name]}
            for name in criteria.allowed_images
            if name in digests
        ]
        digest_names: Dict[str, List[str]] = {}
        for entry in allowed_image_hashes:
            digest_names.setdefault(entry["sha256"], []).append(entry["name"])
        collisions = [names for names in digest_names.values() if len(names) > 1]
        if collisions:
            raise ProfileError(
                "success_criteria.allowed_images contains indistinguishable image "
                "content: {}".format(
                    "; ".join(", ".join(names) for names in collisions)
                )
            )

        approved_running = self._approved_image_running_runtime_dict(
            repo_root, criteria, images
        )

        return {
            "vtor_in_slot": criteria.vtor_in_slot or "",
            "vector_table_offset": int(criteria.vector_table_offset),
            "pc_in_slot": criteria.pc_in_slot or "",
            "marker_address": criteria.marker_address,
            "marker_value": criteria.marker_value,
            "image_hash": bool(criteria.image_hash),
            "expected_image": criteria.expected_image or "",
            "allowed_images": list(criteria.allowed_images),
            "allowed_image_hashes": allowed_image_hashes,
            "image_hash_slot": criteria.image_hash_slot or "",
            "image_hash_extents": (
                {
                    name: {"extent": int(extent), "source": source}
                    for name, (extent, source) in self.image_hash_extents(
                        repo_root, images, criteria
                    ).items()
                }
                if criteria.image_hash or approved_running is not None
                else {}
            ),
            "image_exec_sha256": digests.get("exec", ""),
            "image_staging_sha256": digests.get("staging", ""),
            "previous_image_sha256": digests.get(criteria.previous_image or "exec", ""),
            "expected_exec_sha256": expected_exec_sha256,
            "otadata_expect": criteria.otadata_expect,
            "otadata_expect_scope": criteria.otadata_expect_scope or "always",
            "terminal_after_reset": bool(criteria.terminal_after_reset),
            "allow_fault_after_success": bool(criteria.allow_fault_after_success),
            "approved_image_running": approved_running,
            "success_checks": self._success_checks_runtime_dict(criteria),
        }

    def _approved_image_running_runtime_dict(
        self,
        repo_root: Path,
        criteria: "SuccessCriteria",
        images: Dict[str, str],
    ) -> Optional[Dict[str, Any]]:
        approved = criteria.approved_image_running
        if approved is None:
            return None
        slot = self.memory.slots[approved.slot]
        pad_byte = self.image_pad_byte(repo_root)
        specs: List[Dict[str, Any]] = []
        digests: Dict[str, str] = {}
        known_images: Dict[str, str] = {}
        raw_extents = self.image_hash_extents(repo_root, images, criteria)

        def _relocated_slot_bytes_and_digest(image_rel: str, image_key: str) -> Tuple[bytes, int, str, str]:
            resolved_path = self.resolve_path(repo_root, image_rel)
            raw_bytes = _strip_erased_prefix_before_mcuboot_header(
                self._read_image_bytes(Path(resolved_path)), slot.size
            )
            d_extent, d_source = self._resolve_slot_hash_extent(
                repo_root,
                raw_bytes,
                slot_name=approved.slot,
                raw_extents=raw_extents,
                criteria=criteria,
            )
            if d_extent is None or d_extent <= 0:
                raise ProfileError(
                    "success_criteria.approved_image_running cannot resolve the "
                    "digest extent for images.{}".format(image_key)
                )
            if len(raw_bytes) >= d_extent:
                d_bytes = raw_bytes[:d_extent]
            else:
                d_bytes = raw_bytes + bytes([pad_byte]) * (d_extent - len(raw_bytes))
            return raw_bytes, int(d_extent), str(d_source), hashlib.sha256(d_bytes).hexdigest()

        for name in approved.images:
            raw, digest_extent, digest_source, digest = _relocated_slot_bytes_and_digest(
                images[name], name
            )
            prior = digests.get(digest)
            if prior is not None:
                raise ProfileError(
                    "success_criteria.approved_image_running images {!r} and {!r} "
                    "have indistinguishable approved content".format(prior, name)
                )
            digests[digest] = name
            known_images[name] = digest
            code_offset, code_size, extent_source = image_executable_extent(
                raw, slot_size=slot.size
            )
            specs.append(
                {
                    "name": name,
                    "sha256": digest,
                    "digest_extent": int(digest_extent),
                    "digest_extent_source": digest_source,
                    "code_offset": int(code_offset),
                    "code_size": int(code_size),
                    "code_start": int(slot.base) + int(code_offset),
                    "code_end": int(slot.base) + int(code_offset) + int(code_size),
                    "code_extent_source": extent_source,
                    "extent_source": extent_source,
                    "artifact_size": len(raw),
                }
            )
        for img_name, img_rel in sorted(images.items()):
            if img_name in known_images or not img_rel:
                continue
            try:
                _raw_other, _ext_other, _src_other, other_digest = _relocated_slot_bytes_and_digest(
                    img_rel, img_name
                )
                known_images[img_name] = other_digest
            except Exception:
                continue
        return {
            "slot": approved.slot,
            "slot_base": int(slot.base),
            "slot_size": int(slot.size),
            "dwell_s": float(approved.dwell_s),
            "images": specs,
            "known_images": known_images,
        }

    def _success_checks_runtime_dict(
        self,
        criteria: "SuccessCriteria",
    ) -> Dict[str, Any]:
        """Return the versioned structured post-boot check contract."""
        return {
            "contract_version": 1,
            "memory_checks": [
                {
                    **({"address": check.address} if check.address is not None else {}),
                    **({"addresses": dict(check.image_addresses)} if check.image_addresses else {}),
                    **({"symbol": check.symbol} if check.symbol is not None else {}),
                    "expected_value": check.expected_value,
                    "mask": check.mask,
                    "op": check.op,
                    **({"width": check.width} if check.width != 4 else {}),
                    **({"image": check.image} if check.image is not None else {}),
                }
                for check in criteria.memory_checks
            ],
            "config_checks": [
                {
                    **({"address": check.address} if check.address is not None else {}),
                    **({"addresses": dict(check.image_addresses)} if check.image_addresses else {}),
                    **({"symbol": check.symbol} if check.symbol is not None else {}),
                    "expected": check.expected,
                    "nonzero": check.nonzero,
                    "range_min": check.range_min,
                    "range_max": check.range_max,
                    "mask": check.mask,
                    "expected_masked": check.expected_masked,
                    **({"image": check.image} if check.image is not None else {}),
                }
                for check in criteria.config_checks
            ],
            "bootloader_integrity": bool(criteria.bootloader_integrity),
            "bootloader_region": (
                {
                    "base": self.bootloader_region.base,
                    "size": self.bootloader_region.size,
                }
                if self.bootloader_region is not None
                else None
            ),
        }

    def update_sequence_runtime_payload(self, repo_root: Path) -> Optional[Dict[str, Any]]:
        """Serialize update_sequence for the Renode runtime script."""
        if not self.update_sequence:
            return None

        phases_payload: List[Dict[str, Any]] = []
        fault_phase_index = -1
        for idx, phase in enumerate(self.update_sequence):
            if phase.fault_injection:
                fault_phase_index = idx
            resolved_delta = {
                name: self.resolve_path(repo_root, path)
                for name, path in phase.images.items()
            }
            resolved_start = {
                name: self.resolve_path(repo_root, path)
                for name, path in phase.start_images.items()
            }
            phases_payload.append(
                {
                    "index": idx,
                    "name": phase.name,
                    "description": phase.description,
                    "images": resolved_delta,
                    "start_images": resolved_start,
                    "setup_script": (
                        self.resolve_path(repo_root, phase.setup_script)
                        if phase.setup_script
                        else ""
                    ),
                    "setup_phases": list(getattr(phase, "setup_phases", ()) or ()),
                    "setup_on_recovery": bool(
                        getattr(phase, "setup_on_recovery", True)
                    ),
                    "setup_args": {
                        **self.setup_args,
                        **phase.setup_args,
                    },
                    "stimulus_frames": (
                        list(self.stimulus_frames) + list(phase.stimulus_frames)
                    ),
                    "pre_boot_state": [
                        {"address": int(write.address), "u32": int(write.u32)}
                        for write in phase.pre_boot_state
                    ],
                    "success_criteria": self._success_criteria_runtime_dict(
                        repo_root,
                        phase.success_criteria,
                        phase.start_images,
                    ),
                    "boot_cycles": int(phase.boot_cycles),
                    "boot_cycle_hook": (
                        self.resolve_path(repo_root, phase.boot_cycle_hook)
                        if phase.boot_cycle_hook
                        else ""
                    ),
                    "boot_cycle_hook_skip_on_terminal_fault": bool(
                        getattr(phase, "boot_cycle_hook_skip_on_terminal_fault", False)
                    ),
                    "expected_rollback_at_cycle": phase.expected_rollback_at_cycle,
                    "fault_injection": bool(phase.fault_injection),
                    "fault_types": list(phase.fault_types),
                }
            )

        payload = {
            "fault_phase_index": fault_phase_index,
            "phases": phases_payload,
        }
        atomicity = self.invariant_config.get("reference_state_atomicity", {})
        control = atomicity.get("control", {}) if isinstance(atomicity, dict) else {}
        fault_site = control.get("fault_site") if isinstance(control, dict) else None
        if (
            "reference_state_atomicity" in self.invariants
            and isinstance(fault_site, dict)
            and fault_site.get("phase") is not None
        ):
            # The runtime must know when a declared expected-fault setup phase
            # is allowed to end non-successfully. It also records the same
            # outcome/address evidence that the host-side invariant checks.
            payload["control_fault_site"] = fault_site
        return payload

    def generate_update_sequence_file(self, repo_root: Path) -> Optional[str]:
        """Write the runtime update_sequence payload to a temp JSON file."""
        payload = self.update_sequence_runtime_payload(repo_root)
        if payload is None:
            return None
        tmp = tempfile.NamedTemporaryFile(
            prefix="update_sequence_", suffix=".json", delete=False
        )
        tmp.write(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        tmp.close()
        return tmp.name

    def expand_update_trigger(self) -> List[PreBootWrite]:
        """Expand update_trigger into PreBootWrite entries.

        Returns empty list if no update_trigger is set.
        """
        if self.update_trigger is None:
            return []

        trigger = self.update_trigger
        if trigger.slot not in self.memory.slots:
            raise ProfileError(
                "update_trigger.slot '{}' not found in memory.slots".format(trigger.slot)
            )
        slot = self.memory.slots[trigger.slot]
        slot_end = slot.base + slot.size

        if trigger.type == "mcuboot_trailer_magic":
            # MCUboot GOOD magic: 4 words at slot_end - 16.
            align = _parse_int(trigger.fields.get("max_align", 8), "update_trigger.max_align")
            magic_base = slot_end - 16
            image_ok_addr = _align_down(magic_base - align, align)
            copy_done_addr = image_ok_addr - align
            swap_info_addr = copy_done_addr - align
            unprotected_tlv_sizes_addr = swap_info_addr - align
            swap_size_addr = swap_info_addr - align
            if trigger.fields.get("unprotected_tlv_sizes") is not None:
                # Swap-offset stores unprotected TLV sizes between swap_info and
                # swap_size in the trailer metadata area.
                swap_size_addr = unprotected_tlv_sizes_addr - align
            writes: List[PreBootWrite] = []
            for i, val in enumerate(_mcuboot_good_magic_words(align)):
                writes.append(PreBootWrite(address=magic_base + i * 4, u32=val))
            if trigger.fields.get("image_ok") is not None:
                writes.append(PreBootWrite(
                    address=image_ok_addr,
                    u32=_parse_int(trigger.fields["image_ok"], "update_trigger.image_ok"),
                ))
            # Optional copy_done field for revert / resume scenarios.
            if trigger.fields.get("copy_done") is not None:
                writes.append(PreBootWrite(
                    address=copy_done_addr,
                    u32=_parse_int(trigger.fields["copy_done"], "update_trigger.copy_done"),
                ))
            if trigger.fields.get("swap_info") is not None and trigger.fields.get("swap_type") is not None:
                raise ProfileError(
                    "update_trigger may specify either swap_info or swap_type, not both"
                )
            swap_info = None
            if trigger.fields.get("swap_info") is not None:
                swap_info = _parse_int(trigger.fields["swap_info"], "update_trigger.swap_info")
            elif trigger.fields.get("swap_type") is not None:
                swap_type = _parse_int(trigger.fields["swap_type"], "update_trigger.swap_type")
                image_num = _parse_int(trigger.fields.get("image_num", 0), "update_trigger.image_num")
                if swap_type < 0 or swap_type > 0xF:
                    raise ProfileError("update_trigger.swap_type must fit in 4 bits")
                if image_num < 0 or image_num > 0xF:
                    raise ProfileError("update_trigger.image_num must fit in 4 bits")
                swap_info = (image_num << 4) | swap_type
            if swap_info is not None:
                writes.append(PreBootWrite(address=swap_info_addr, u32=swap_info))
            if trigger.fields.get("unprotected_tlv_sizes") is not None:
                writes.append(PreBootWrite(
                    address=unprotected_tlv_sizes_addr,
                    u32=_parse_int(
                        trigger.fields["unprotected_tlv_sizes"],
                        "update_trigger.unprotected_tlv_sizes",
                    ),
                ))
            if trigger.fields.get("swap_size") is not None:
                writes.append(PreBootWrite(
                    address=swap_size_addr,
                    u32=_parse_int(trigger.fields["swap_size"], "update_trigger.swap_size"),
                ))
            return writes

        raise ProfileError(
            "Unknown update_trigger type '{}'.".format(trigger.type)
        )

    def robot_vars(self, repo_root: Path, *, materialize: bool = True) -> List[str]:
        """Generate Robot Framework --variable arguments for this profile."""
        mem = self.memory
        if mem.vbat_present:
            platform_stem = Path(self.platform).stem.lower()
            if not (platform_stem.startswith("stm32") or "h753" in platform_stem or "h743" in platform_stem):
                raise ProfileError("memory.vbat_present requires a platform with a backup domain")
        if mem.retained_regions:
            for region in mem.retained_regions:
                if any(
                    region.base < slot.base + slot.size and slot.base < region.base + region.size
                    for slot in mem.slots.values()
                ):
                    raise ProfileError("reset RAM overlaps a persistent slot")
        sc = self.success_criteria
        fs = self.fault_sweep

        vars_list: List[str] = [
            "PLATFORM_REPL:{}".format(self.resolve_path(repo_root, self.platform)),
            "BOOTLOADER_ELF:{}".format(self.resolve_path(repo_root, self.bootloader_elf)),
            "BOOTLOADER_ENTRY:0x{:08X}".format(self.bootloader_entry),
            "EMULATION_ADVANCE_IMMEDIATELY:{}".format(
                "true" if getattr(self, "emulation_advance_immediately", True) else "false"
            ),
            "SRAM_START:0x{:08X}".format(mem.sram_start),
            "SRAM_END:0x{:08X}".format(mem.sram_end),
            "WRITE_GRANULARITY:{}".format(mem.write_granularity),
            "RUN_DURATION:{}".format(fs.run_duration),
            "MAX_STEP_LIMIT:{}".format(
                fs.max_step_limit if fs.max_step_limit is not None else 0
            ),
            "MAX_WRITES_CAP:{}".format(fs.max_writes_cap),
            "BOOT_CYCLES:{}".format(fs.boot_cycles),
            "FIRMWARE_RESET_SYMBOL:{}".format(fs.firmware_reset_symbol or ""),
            "STIMULUS_TICK_COUNTER_SYMBOL:{}".format(
                fs.stimulus_tick_counter_symbol or ""
            ),
            "STIMULUS_SCHEDULER_STATE_SYMBOL:{}".format(
                fs.stimulus_scheduler_state_symbol or ""
            ),
            "SETUP_ONCE_PER_MACHINE:{}".format(
                "true" if fs.setup_once_per_machine else "false"
            ),
            "VTOR_SETTLE_ITERS:{}".format(fs.vtor_settle_iters),
            "TRACKING_START_ADDRESS:0x{:08X}".format(fs.tracking_start_address),
            "MRAM_TORN_WORD:{}".format(fs.mram_torn_word),
            "IMAGE_PAD_BYTE:0x{:02X}".format(self.image_pad_byte(repo_root)),
            "MRAM_TORN_WORD_SEED:{}".format(fs.mram_torn_word_seed),
            *(
                ["MRAM_TORN_WORD_ADJACENT:true"]
                if fs.mram_torn_word_adjacent
                else []
            ),
            "INCLUDE_ERASE_FAULT_POINTS:{}".format(
                "true" if fs.include_erase_fault_points else "false"
            ),
            "TRACE_REPLAY_CROSS_CHECK_EVERY:{}".format(
                fs.trace_replay_cross_check_every
            ),
            *(
                ["REPORT_UNCORRECTABLE_MARKS:true"]
                if fs.report_uncorrectable_marks
                else []
            ),
            "HEURISTIC_TRACE_REQUIRED:{}".format(
                str(
                    fs.sweep_strategy == "heuristic"
                    and fs.sweep_strategy_explicit
                ).lower()
            ),
            "CALIBRATION_TRACE_REQUIRED:{}".format(
                str(
                    bool(set(fs.fault_types) & TRACE_COVERAGE_FAULT_TYPES)
                    or fs.phase2_fault.state_search.enabled
                    or fs.sweep_strategy == "distinct_states"
                    or fs.marginal_operations.enabled
                ).lower()
            ),
            "RUNTIME_MODE:true",
        ]
        if self.symbols_elf:
            vars_list.append(
                "SYMBOLS_ELF:{}".format(
                    self.resolve_path(repo_root, self.symbols_elf)
                )
            )
        if fs.recovery_tracking_start_address is not None:
            vars_list.append(
                "RECOVERY_TRACKING_START_ADDRESS:0x{:08X}".format(
                    fs.recovery_tracking_start_address
                )
            )
        if fs.mram_torn_word_choices:
            vars_list.append(
                "MRAM_TORN_WORD_CHOICES:{}".format(
                    ",".join(
                        "{}:{}".format(mode, weight)
                        for mode, weight in fs.mram_torn_word_choices
                    )
                )
            )
        if fs.torn_word_explicit:
            vars_list.extend(
                [
                    "TORN_WORD:{}".format(fs.torn_word),
                    "TORN_WORD_SEED:{}".format(fs.torn_word_seed),
                    "TORN_WORD_EXPLICIT:true",
                ]
            )
            if fs.torn_word_choices:
                vars_list.append(
                    "TORN_WORD_CHOICES:{}".format(
                        ",".join(
                            "{}:{}".format(mode, weight)
                            for mode, weight in fs.torn_word_choices
                        )
                    )
                )
        if fs.marginal_operations.enabled:
            marginal_payload = base64.b64encode(
                json.dumps(
                    fs.marginal_operations.to_runtime_dict(),
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).decode("ascii")
            vars_list.append(
                "MARGINAL_OPERATIONS_B64:{}".format(marginal_payload)
            )
        if mem.erase_fill is not None:
            vars_list.append("MEMORY_ERASE_FILL:0x{:02X}".format(mem.erase_fill))
        if mem.volatile_regions:
            volatile_payload = self.volatile_region_payload(repo_root)
            encoded_volatile = base64.b64encode(
                json.dumps(
                    volatile_payload, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
            ).decode("ascii")
            vars_list.append("VOLATILE_REGIONS_B64:{}".format(encoded_volatile))
        if mem.volatile_regions_auto:
            vars_list.append("VOLATILE_REGIONS_AUTO:true")
        if mem.retained_regions:
            retained_payload = [
                {
                    "name": region.name or "retained_{}".format(index),
                    "base": region.base,
                    "size": region.size,
                    "fill": region.power_loss_fill,
                }
                for index, region in enumerate(mem.retained_regions)
            ]
            encoded_retained = base64.b64encode(
                json.dumps(
                    retained_payload, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
            ).decode("ascii")
            vars_list.append("RETAINED_REGIONS_B64:{}".format(encoded_retained))
        if mem.vbat_present is not None:
            vars_list.append(
                "VBAT_PRESENT:{}".format("true" if mem.vbat_present else "false")
            )
        if fs.calibration_stop.address is not None:
            vars_list.append(
                "CALIBRATION_STOP_ADDRESS:0x{:08X}".format(
                    fs.calibration_stop.address
                )
            )
        if fs.calibration_stop.success_criteria:
            vars_list.append("CALIBRATION_STOP_ON_SUCCESS:true")
        if fs.calibration_time_slice:
            vars_list.append(
                "CALIBRATION_TIME_SLICE:{}".format(fs.calibration_time_slice)
            )
        if fs.phase1_time_slice:
            vars_list.append("PHASE1_TIME_SLICE:{}".format(fs.phase1_time_slice))
        if fs.phase2_time_slice:
            vars_list.append("PHASE2_TIME_SLICE:{}".format(fs.phase2_time_slice))
        if fs.phase1_wall_timeout_s is not None:
            vars_list.append(
                "PHASE1_WALL_TIMEOUT_S:{}".format(fs.phase1_wall_timeout_s)
            )
        vars_list.append(
            "PHASE2_WALL_TIMEOUT_S:{}".format(fs.phase2_wall_timeout_s)
        )
        vars_list.append(
            "RUNFOR_WATCHDOG_TIMEOUT_S:{}".format(
                fs.runfor_watchdog_timeout_s
            )
        )
        fhes = fs.fault_handler_early_stop if isinstance(fs.fault_handler_early_stop, dict) else {}
        if (
            fhes.get("mode", "off") != "off"
            or fhes.get("symbols")
            or fhes.get("addresses")
        ):
            encoded_fhes = base64.b64encode(
                json.dumps(fhes, sort_keys=True).encode("utf-8")
            ).decode("ascii")
            vars_list.append("FAULT_HANDLER_EARLY_STOP_B64:{}".format(encoded_fhes))
        if fs.skip_followup_on_terminal_fault:
            vars_list.append("SKIP_FOLLOWUP_ON_TERMINAL_FAULT:true")
        if getattr(fs, "boot_cycle_hook_skip_on_terminal_fault", False):
            vars_list.append("BOOT_CYCLE_HOOK_SKIP_ON_TERMINAL_FAULT:true")
        ses = fs.stimulus_early_stop if isinstance(fs.stimulus_early_stop, dict) else {}
        if ses.get("mode", "off") != "off":
            encoded_ses = base64.b64encode(
                json.dumps(ses, sort_keys=True).encode("utf-8")
            ).decode("ascii")
            vars_list.append("STIMULUS_EARLY_STOP_B64:{}".format(encoded_ses))
        if fs.boot_cycle_hook:
            vars_list.append(
                "BOOT_CYCLE_HOOK:{}".format(
                    self.resolve_path(repo_root, fs.boot_cycle_hook)
                )
            )
        if fs.expected_rollback_at_cycle is not None:
            vars_list.append(
                "EXPECTED_ROLLBACK_AT_CYCLE:{}".format(
                    fs.expected_rollback_at_cycle
                )
            )
        if fs.phase2_fault.enabled:
            vars_list.append("PHASE2_FAULT_ENABLED:true")
            if fs.phase2_fault.max_points > 0:
                vars_list.append(
                    "PHASE2_FAULT_MAX_POINTS:{}".format(fs.phase2_fault.max_points)
                )
            if fs.phase2_fault.state_search.enabled:
                state_search_runtime = (
                    fs.phase2_fault.state_search.to_runtime_dict()
                )
                key_position_classes = _known_finding_key_position_classes(
                    self.known_findings
                )
                if key_position_classes:
                    state_search_runtime["known_finding_key_classes"] = (
                        key_position_classes
                    )
                state_search_runtime["first_cuts"]["fault_types"] = list(
                    fs.phase2_fault.first_fault_types
                )
                state_search_runtime["fault_types"] = list(
                    fs.phase2_fault.fault_types
                )
                if (
                    fs.phase2_fault.state_search.first_cut_mode == "keys"
                    or fs.phase2_fault.state_search.shard_partition == "call_context"
                    or key_position_classes
                ):
                    named_ranges = [
                        {
                            "name": str(region.name),
                            "start": int(region.start),
                            "end": int(region.end),
                        }
                        for region in (self.metadata_fault_regions or ())
                    ]
                    named_ranges.extend(
                        {
                            "name": str(name),
                            "start": int(slot.base),
                            "end": int(slot.base + slot.size),
                        }
                        for name, slot in sorted(self.memory.slots.items())
                    )
                    state_search_runtime["chain_key_ranges"] = named_ranges
                if (
                    fs.phase2_fault.state_search.order == "best_first"
                    and fs.heuristic_config is not None
                    and fs.heuristic_config.critical_regions
                ):
                    state_search_runtime["critical_regions"] = [
                        {"start": int(start), "end": int(end)}
                        for start, end in fs.heuristic_config.critical_regions
                    ]
                if (
                    fs.phase2_fault.state_search.order == "best_first"
                    and self.metadata_fault_regions
                ):
                    state_search_runtime["metadata_regions"] = [
                        {"start": int(region.start), "end": int(region.end)}
                        for region in self.metadata_fault_regions
                    ]
                if fs.phase2_fault.state_search.order == "write_site" and self.driver_functions:
                    state_search_runtime["write_site_driver_functions"] = list(self.driver_functions)
                if (
                    self.driver_functions
                    and getattr(
                        fs.phase2_fault.state_search, "strip_driver_functions", True
                    )
                ):
                    state_search_runtime["driver_functions"] = list(
                        self.driver_functions
                    )
                    if isinstance(state_search_runtime.get("first_cuts"), dict):
                        state_search_runtime["first_cuts"]["driver_functions"] = list(
                            self.driver_functions
                        )
                if self.bootloader_region is not None:
                    state_search_runtime["bootloader_region"] = {
                        "base": int(self.bootloader_region.base),
                        "size": int(self.bootloader_region.size),
                    }
                if self.memory.persistent_ranges:
                    state_search_runtime["persistent_ranges"] = [
                        {
                            "base": int(region.base),
                            "size": int(region.size),
                            **(
                                {"name": str(region.name)}
                                if region.name
                                else {}
                            ),
                        }
                        for region in self.memory.persistent_ranges
                    ]
                state_search_payload = base64.b64encode(
                    json.dumps(
                        state_search_runtime,
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).decode("ascii")
                vars_list.append(
                    "PHASE2_STATE_SEARCH_B64:{}".format(state_search_payload)
                )

        if fs.recovery_coverage.enabled:
            cov_runtime = fs.recovery_coverage.to_runtime_dict()
            cov_payload = base64.b64encode(
                json.dumps(
                    cov_runtime,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).decode("ascii")
            vars_list.append(
                "RECOVERY_COVERAGE_B64:{}".format(cov_payload)
            )

        if fs.confirm_cycle.enabled:
            vars_list.append("CONFIRM_CYCLE_ENABLED:true")
            if fs.confirm_cycle.confirm_function:
                vars_list.append(
                    "CONFIRM_CYCLE_FUNCTION:{}".format(
                        fs.confirm_cycle.confirm_function
                    )
                )
            if fs.confirm_cycle.max_points > 0:
                vars_list.append(
                    "CONFIRM_CYCLE_MAX_POINTS:{}".format(
                        fs.confirm_cycle.max_points
                    )
                )
            if fs.confirm_cycle.post_confirm_assertions:
                import json as _json

                vars_list.append(
                    "CONFIRM_CYCLE_ASSERTIONS:{}".format(
                        _json.dumps(fs.confirm_cycle.post_confirm_assertions)
                    )
                )
            if fs.confirm_cycle.expected_ratchet_version is not None:
                vars_list.append(
                    "CONFIRM_CYCLE_RATCHET_VERSION:{}".format(
                        fs.confirm_cycle.expected_ratchet_version
                    )
                )
            if self.firmware_elf:
                vars_list.append(
                    "FIRMWARE_ELF:{}".format(
                        self.resolve_path(repo_root, self.firmware_elf)
                    )
                )

        if self.boot_register_pre_writes:
            pw_parts = []
            for pw in self.boot_register_pre_writes:
                pw_parts.append("0x{:08X}=0x{:08X}".format(pw.address, pw.value))
            vars_list.append("BOOT_REGISTER_PRE_WRITES:{}".format(",".join(pw_parts)))
        if self.boot_registers:
            parts = []
            for reg in self.boot_registers:
                parts.append("0x{:08X}={}".format(reg.address, reg.name))
            vars_list.append("BOOT_REGISTERS:{}".format(",".join(parts)))
        if fs.reset_mode != "warm":
            vars_list.append("RESET_MODE:{}".format(fs.reset_mode))

        # Slot info.
        for slot_name, slot_cfg in mem.slots.items():
            prefix = "SLOT_{}_".format(slot_name.upper())
            vars_list.append("{}BASE:0x{:08X}".format(prefix, slot_cfg.base))
            vars_list.append("{}SIZE:0x{:08X}".format(prefix, slot_cfg.size))

        load_addresses = self.effective_image_load_addresses()
        for slot_name, load_addr in load_addresses.items():
            vars_list.append(
                "IMAGE_{}_LOAD_ADDR:0x{:08X}".format(slot_name.upper(), int(load_addr))
            )

        # Set both the initial load and reload paths, including empty slots.
        for img_name in mem.slots:
            img_path = self.images.get(img_name)
            resolved = self.resolve_path(repo_root, img_path) if img_path else ""
            vars_list.append("IMAGE_{}:{}".format(img_name.upper(), resolved))
            vars_list.append("IMAGE_{}_PATH:{}".format(img_name.upper(), resolved))

        # Success criteria.
        if sc.vtor_in_slot:
            vars_list.append("SUCCESS_VTOR_SLOT:{}".format(sc.vtor_in_slot))
        else:
            vars_list.append("SUCCESS_VTOR_SLOT:")
        vars_list.append(
            "SUCCESS_VECTOR_OFFSET:0x{:08X}".format(sc.vector_table_offset)
        )
        if sc.pc_in_slot:
            vars_list.append("SUCCESS_PC_SLOT:{}".format(sc.pc_in_slot))
        if sc.terminal_after_reset:
            vars_list.append("SUCCESS_TERMINAL_AFTER_RESET:true")
        if sc.allow_fault_after_success:
            vars_list.append("SUCCESS_ALLOW_FAULT_AFTER_SUCCESS:true")
        approved_running = self._approved_image_running_runtime_dict(
            repo_root, sc, self.images
        )
        if approved_running is not None:
            encoded_approved = base64.b64encode(
                json.dumps(
                    approved_running, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
            ).decode("ascii")
            vars_list.append(
                "APPROVED_IMAGE_RUNNING_B64:{}".format(encoded_approved)
            )
        if sc.marker_address is not None:
            vars_list.append("SUCCESS_MARKER_ADDR:0x{:08X}".format(sc.marker_address))
        if sc.marker_value is not None:
            vars_list.append("SUCCESS_MARKER_VALUE:0x{:08X}".format(sc.marker_value))
        if sc.otadata_expect:
            encoded_entries: List[str] = []
            for key in sorted(sc.otadata_expect.keys()):
                values = [v for v in sc.otadata_expect[key] if v]
                if not values:
                    continue
                encoded_entries.append("{}={}".format(key, "|".join(values)))
            vars_list.append("SUCCESS_OTADATA_EXPECT:{}".format(";".join(encoded_entries)))
        else:
            vars_list.append("SUCCESS_OTADATA_EXPECT:")
        vars_list.append(
            "SUCCESS_OTADATA_EXPECT_SCOPE:{}".format(sc.otadata_expect_scope or "always")
        )

        # Postmortem evidence layout.  Base64-encoded JSON keeps nested
        # geometry and optional non-image partitions safe across Robot and
        # Renode command parsing. Include the resolved fallback for every run.
        if mem.page_size:
            layout: Dict[str, Any] = {
                "contract_version": 1,
                "effective_page_size": int(mem.page_size),
                "erase_regions": [
                    {
                        "base": region.base,
                        "size": region.size,
                        "sector_size": region.sector_size,
                    }
                    for region in mem.erase_regions
                ],
                "partitions": [
                    {
                        "name": region.name,
                        "base": region.base,
                        "size": region.size,
                        "parent": region.parent,
                    }
                    for region in mem.postmortem_partitions
                ],
            }
            if not layout["erase_regions"] and self.persistent_state_layout is not None:
                layout["erase_regions"] = [
                    {"base": region.start, "size": region.end - region.start,
                     "sector_size": region.erase_size}
                    for region in self.persistent_state_layout.erase_regions
                ]
            if mem.page_size_explicit:
                layout["page_size"] = int(mem.page_size)
            encoded_layout = base64.b64encode(
                json.dumps(layout, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).decode("ascii")
            vars_list.append("POSTMORTEM_LAYOUT_B64:{}".format(encoded_layout))

        # Image hash mode: pre-compute SHA-256 of each image binary over the
        # extent chosen by image_hash_extents (see docs/writing-profiles.md),
        # and hand the same extents to the runtime.
        if sc.image_hash or approved_running is not None:
            encoded_extents = format_image_hash_extents(
                self.image_hash_extents(repo_root, self.images, sc)
            )
            if encoded_extents:
                vars_list.append("IMAGE_HASH_EXTENTS:{}".format(encoded_extents))
        if sc.image_hash:
            vars_list.append("SUCCESS_IMAGE_HASH:true")
            if sc.image_hash_slot:
                vars_list.append("SUCCESS_IMAGE_HASH_SLOT:{}".format(sc.image_hash_slot))
            image_digests = self._compute_image_digests(repo_root, self.images, sc)
            vars_list.append("PREVIOUS_IMAGE_SHA256:{}".format(
                image_digests.get(sc.previous_image or "exec", "")
            ))
            for img_name, digest in image_digests.items():
                vars_list.append("IMAGE_{}_SHA256:{}".format(img_name.upper(), digest))
            # expected_image: which image should be in exec after a successful operation.
            expected = sc.expected_image or "staging"
            vars_list.append("EXPECTED_IMAGE_NAME:{}".format(sc.expected_image or ""))
            if expected in image_digests:
                vars_list.append("EXPECTED_EXEC_SHA256:{}".format(image_digests[expected]))
            else:
                vars_list.append("EXPECTED_EXEC_SHA256:")
            allowed_payload = [
                {"name": name, "sha256": image_digests[name]}
                for name in sc.allowed_images
            ]
            digest_names: Dict[str, List[str]] = {}
            for entry in allowed_payload:
                digest_names.setdefault(entry["sha256"], []).append(entry["name"])
            collisions = [names for names in digest_names.values() if len(names) > 1]
            if collisions:
                raise ProfileError(
                    "success_criteria.allowed_images contains indistinguishable image "
                    "content: {}".format(
                        "; ".join(", ".join(names) for names in collisions)
                    )
                )
            if allowed_payload:
                encoded_allowed = base64.b64encode(
                    json.dumps(
                        allowed_payload,
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("utf-8")
                ).decode("ascii")
                vars_list.append(
                    "ALLOWED_IMAGE_HASHES_B64:{}".format(encoded_allowed)
                )

        # Pre-boot state.
        pre_boot_bin = self.generate_pre_boot_bin() if materialize else None
        if pre_boot_bin:
            vars_list.append("PRE_BOOT_STATE_BIN:{}".format(pre_boot_bin))
        update_sequence_file = self.generate_update_sequence_file(repo_root) if materialize else None
        if not materialize:
            self.update_sequence_runtime_payload(repo_root)
        if update_sequence_file:
            vars_list.append("UPDATE_SEQUENCE_FILE:{}".format(update_sequence_file))

        # Setup script.
        vars_list.append(
            "PROFILE_REPO_ROOT:{}".format(str(Path(repo_root).resolve()))
        )
        if self.setup_script:
            vars_list.append(
                "SETUP_SCRIPT:{}".format(self.resolve_path(repo_root, self.setup_script))
            )
        if self.setup_phases:
            vars_list.append("SETUP_PHASES:{}".format(",".join(self.setup_phases)))
        if not self.setup_on_recovery:
            vars_list.append("SETUP_ON_RECOVERY:false")
        if bool((self.stimulus_config or {}).get("require_completion", False)):
            vars_list.append("STIMULUS_REQUIRE_COMPLETION:true")
        if self.setup_args:
            vars_list.append(
                "SETUP_ARGS_B64:{}".format(
                    base64.b64encode(
                        json.dumps(
                            self.setup_args, sort_keys=True, separators=(",", ":")
                        ).encode("utf-8")
                    ).decode("ascii")
                )
            )
        if self.stimulus_frames:
            vars_list.append(
                "STIMULUS_FRAMES_B64:{}".format(
                    base64.b64encode(
                        json.dumps(
                            self.stimulus_frames,
                            sort_keys=True,
                            separators=(",", ":"),
                        ).encode("utf-8")
                    ).decode("ascii")
                )
            )
        if self.machine_properties:
            vars_list.append(
                "MACHINE_PROPERTIES_B64:{}".format(
                    base64.b64encode(
                        json.dumps(
                            self.machine_properties,
                            sort_keys=True,
                            separators=(",", ":"),
                        ).encode("utf-8")
                    ).decode("ascii")
                )
            )
        # Boundary campaigns use fixed harness variables for transport.  The
        # runner materializes the validated declared name inside Renode just
        # before including the setup script; exposing an arbitrary Robot
        # variable here could collide with FAULT_AT/RESULT_FILE/etc.
        boundary = getattr(self, "boundary_campaign", None)
        boundary_value = getattr(self, "boundary_value", None)
        if boundary is not None and boundary_value is not None:
            vars_list.append(
                "BOUNDARY_SETUP_ENV:{}".format(boundary.setup_environment)
            )
            vars_list.append("BOUNDARY_VALUE:{}".format(int(boundary_value)))
        boundary_state_file = getattr(self, "boundary_durable_state_file", None)
        if boundary_state_file:
            vars_list.append("BOUNDARY_DURABLE_STATE_FILE:{}".format(boundary_state_file))
        boundary_phase = getattr(self, "boundary_phase", None)
        if boundary_phase:
            vars_list.append("BOUNDARY_PHASE:{}".format(boundary_phase))
        if self.state_probe is not None:
            vars_list.append(
                "STATE_PROBE:{}".format(
                    self.resolve_path(repo_root, self.state_probe.script)
                )
            )
            if self.state_probe.config:
                vars_list.append(
                    "STATE_PROBE_CONFIG_B64:{}".format(
                        base64.b64encode(
                            json.dumps(
                                self.state_probe.config,
                                sort_keys=True,
                                separators=(",", ":"),
                            ).encode("utf-8")
                        ).decode("ascii")
                    )
                )

        # Bootloader integrity check.
        if sc.bootloader_integrity:
            vars_list.append("SUCCESS_BOOTLOADER_INTEGRITY:true")

        if self.memory.persistent_ranges:
            encoded_persistent_ranges = base64.b64encode(
                json.dumps(
                    [
                        {
                            "base": int(region.base),
                            "size": int(region.size),
                            **({"name": str(region.name)} if region.name else {}),
                        }
                        for region in self.memory.persistent_ranges
                    ],
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).decode("ascii")
            vars_list.append(
                "PERSISTENT_RANGES_B64:{}".format(encoded_persistent_ranges)
            )

        # Bootloader region.
        if self.bootloader_region is not None:
            vars_list.append(
                "BOOTLOADER_REGION_BASE:0x{:08X}".format(
                    self.bootloader_region.base
                )
            )
            vars_list.append(
                "BOOTLOADER_REGION_SIZE:0x{:08X}".format(
                    self.bootloader_region.size
                )
            )

        # Structured post-boot observations.  Base64-encoded JSON avoids Robot
        # and Renode quoting ambiguities while retaining a versioned contract.
        success_checks = self._success_checks_runtime_dict(sc)
        if (
            success_checks["memory_checks"]
            or success_checks["config_checks"]
            or success_checks["bootloader_integrity"]
        ):
            encoded_success_checks = base64.b64encode(
                json.dumps(
                    success_checks,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).decode("ascii")
            vars_list.append("SUCCESS_CHECKS_B64:{}".format(encoded_success_checks))

        # Flash backend: explicit sysbus name for the fault-injectable controller.
        if self.flash_backend:
            vars_list.append("FLASH_BACKEND:{}".format(self.flash_backend))

        timing = self.memory.flash_timing
        if timing:
            if isinstance(timing, dict):
                vars_list.append("FLASH_TIMING:{program_us},{erase_us}".format(**timing))
            else:
                vars_list.append("FLASH_TIMING:{}".format(timing))

        wear = self.memory.flash_wear
        if wear:
            _validate_flash_wear_campaign(self)
            encoded_wear = base64.b64encode(json.dumps(wear).encode("utf-8")).decode("ascii")
            vars_list.append("FLASH_WEAR_B64:{}".format(encoded_wear))
        if mem.word_wear:
            vars_list.append(
                "WORD_WEAR:{},{}".format(
                    mem.word_wear["correctable_after"],
                    mem.word_wear["uncorrectable_after"],
                )
            )

        # NVM controller: optional separate command-based controller peripheral
        # (e.g. for MRAM platforms where flash_backend is the memory, not the
        # controller).  Enables command_drop fault injection on MRAM paths.
        if self.nvm_controller:
            vars_list.append("NVM_CONTROLLER:{}".format(self.nvm_controller))

        # OTP peripheral: sysbus name for OTP/eFuse memory region.
        if self.otp_peripheral:
            vars_list.append("OTP_PERIPHERAL:{}".format(self.otp_peripheral))

        # Extra peripherals: comma-separated list of .cs files to compile
        # before platform loading (e.g. controller stubs for custom SoCs).
        if self.extra_peripherals:
            resolved = [
                self.resolve_path(repo_root, p) for p in self.extra_peripherals
            ]
            vars_list.append("EXTRA_PERIPHERALS:{}".format(",".join(resolved)))

        # Read fault config: emit when read_bit_flip is an active fault type.
        if "read_bit_flip" in fs.fault_types and fs.read_fault_config is not None:
            rfc = fs.read_fault_config
            if rfc.target_regions:
                region_strs = [
                    "0x{:08X}-0x{:08X}".format(s, e) for s, e in rfc.target_regions
                ]
                vars_list.append(
                    "READ_FAULT_REGIONS:{}".format(",".join(region_strs))
                )
            vars_list.append(
                "READ_FAULT_BIT_FLIPS:{}".format(rfc.bit_flip_count)
            )
            vars_list.append(
                "READ_FAULT_PROBABILITY:{}".format(rfc.fault_probability)
            )
            vars_list.append("READ_FAULT_SEED:{}".format(rfc.seed))

        # Return-code injection configuration.  These scalar variables are
        # consumed by the Renode runtime and preserve arbitrary ELF symbols.
        rci = fs.rc_injection_config
        vars_list.append("RC_INJECTION_SYMBOLS:{}".format(",".join(rci.symbols)))
        vars_list.append("RC_INJECTION_RETURN_VALUE:{}".format(rci.return_value))
        vars_list.append("RC_INJECTION_RETURN_REGISTER:{}".format(rci.return_register))
        vars_list.append(
            "RC_INJECTION_REQUIRE_APPLIED:{}".format(
                "true" if rci.require_applied else "false"
            )
        )

        # Instruction skip config: emit target address ranges and skip count.
        if "instruction_skip" in fs.fault_types and fs.instruction_skip_config is not None:
            isc = fs.instruction_skip_config
            if isc.target_addresses:
                region_strs = [
                    "0x{:08X}-0x{:08X}".format(s, e)
                    for s, e in isc.target_addresses
                ]
                vars_list.append(
                    "INSTRUCTION_SKIP_REGIONS:{}".format(",".join(region_strs))
                )
            vars_list.append(
                "INSTRUCTION_SKIP_COUNT:{}".format(isc.skip_count)
            )
        if fs.verification_probes:
            encoded = base64.b64encode(
                json.dumps(
                    [probe.to_runtime_dict() for probe in fs.verification_probes],
                    sort_keys=True,
                ).encode("utf-8")
            ).decode("ascii")
            vars_list.append("VERIFICATION_PROBES:{}".format(encoded))
        if fs.function_return_probes:
            encoded = base64.b64encode(
                json.dumps(
                    [probe.to_runtime_dict() for probe in fs.function_return_probes],
                    sort_keys=True,
                ).encode("utf-8")
            ).decode("ascii")
            vars_list.append("FUNCTION_RETURN_PROBES:{}".format(encoded))

        # Terminal-error campaigns receive the declarative contract.  The
        # campaign runner may replace this with the emitted-ELF-resolved
        # payload; retaining the declaration here also makes ordinary runtime
        # results self-describing.
        if self.terminal_error_paths:
            terminal_elf = self.resolve_path(repo_root, self.bootloader_elf)
            terminal_discovery = discover_terminal_error_paths(
                terminal_elf, self.terminal_error_paths
            )
            terminal_payload = json.dumps(
                build_terminal_runtime_payload(
                    terminal_discovery, self.terminal_error_paths
                ),
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            encoded = base64.b64encode(terminal_payload).decode("ascii")
            vars_list.append("TERMINAL_ERROR_PATHS_B64:{}".format(encoded))
            vars_list.append(
                "TERMINAL_ERROR_ARTIFACT_HASH:{}".format(
                    hashlib.sha256(terminal_payload).hexdigest()
                )
            )
            vars_list.append(
                "TERMINAL_ERROR_SNAPSHOT_HASH:{}".format(
                    terminal_snapshot_identity(
                        terminal_elf,
                        {
                            name: self.resolve_path(repo_root, image)
                            for name, image in self.images.items()
                        },
                        self.pre_boot_state,
                    )
                )
            )

        # I2C fault config: emit when any i2c_* fault type is active.
        i2c_types_active = [ft for ft in fs.fault_types if ft.startswith("i2c_")]
        if i2c_types_active and fs.i2c_fault_config is not None:
            ifc = fs.i2c_fault_config
            vars_list.append("I2C_FAULT_PERIPHERAL:{}".format(ifc.peripheral_name))
            vars_list.append("I2C_FAULT_TARGET_ADDRESS:{}".format(ifc.target_address))
            # Encode fault types as comma-separated type codes.
            i2c_codes = ",".join(
                str(I2C_FAULT_TYPE_CODES.get(ft, 0)) for ft in i2c_types_active
            )
            vars_list.append("I2C_FAULT_TYPE_CODES:{}".format(i2c_codes))
            vars_list.append("I2C_FAULT_TYPES:{}".format(",".join(i2c_types_active)))
            if ifc.fault_at_transaction > 0:
                vars_list.append(
                    "I2C_FAULT_AT_TRANSACTION:{}".format(ifc.fault_at_transaction)
                )
            vars_list.append("I2C_FAULT_SEED:{}".format(ifc.fault_seed))

        # Per-profile stall timeout override.
        if fs.progress_stall_timeout_s is not None:
            vars_list.append(
                "PROGRESS_STALL_TIMEOUT_S:{}".format(fs.progress_stall_timeout_s)
            )
            vars_list.append("PROGRESS_STALL_TIMEOUT_CONFIGURED:true")

        # Metadata fault regions: semicolon-separated list of name,start,end triples.
        if self.metadata_fault_regions:
            encoded = ";".join(
                "{},0x{:X},0x{:X}".format(r.name, r.start, r.end)
                for r in self.metadata_fault_regions
            )
            vars_list.append("METADATA_FAULT_REGIONS:{}".format(encoded))

        # Metadata delta tracking: semicolon-separated field specs.
        md = fs.metadata_delta
        if md.enabled and md.fields:
            field_specs: List[str] = []
            for f in md.fields:
                parts = ["0x{:08X}".format(f.address), f.name]
                if f.min_delta is not None:
                    parts.append("min={}".format(f.min_delta))
                if f.max_delta is not None:
                    parts.append("max={}".format(f.max_delta))
                if f.when is not None:
                    parts.append("when={}".format(f.when))
                field_specs.append(",".join(parts))
            vars_list.append(
                "METADATA_DELTA_FIELDS:{}".format(";".join(field_specs))
            )

        # NVS region config.
        if self.nvs_region:
            vars_list.append(
                "NVS_REGION_ADDR:0x{:08X}".format(self.nvs_region.address)
            )
            vars_list.append(
                "NVS_REGION_SIZE:0x{:08X}".format(self.nvs_region.size)
            )
            if self.nvs_region.snapshot:
                vars_list.append(
                    "NVS_REGION_SNAPSHOT:{}".format(
                        self.resolve_path(repo_root, self.nvs_region.snapshot)
                    )
                )

        # NVS corruption config (modes + seed for runtime dispatch).
        nvs_cfg = self.fault_sweep.nvs_corruption
        if nvs_cfg.enabled and self.nvs_region:
            variant_specs = nvs_cfg.variant_specs()
            vars_list.append(
                "NVS_CORRUPTION_MODES:{}".format(",".join(nvs_cfg.modes))
            )
            vars_list.append(
                "NVS_CORRUPTION_SEED:{}".format(nvs_cfg.seed)
            )
            encoded_variants = base64.b64encode(
                json.dumps(
                    variant_specs,
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).decode("ascii")
            vars_list.append(
                "NVS_CORRUPTION_VARIANTS_B64:{}".format(encoded_variants)
            )

        # Writeback durability model.
        vars_list.append("DURABILITY_MODEL:{}".format(fs.durability_model))
        if fs.writeback is not None:
            wb = fs.writeback
            vars_list.append("WRITEBACK_BUFFER_CAPACITY:{}".format(wb.buffer_capacity))
            barrier_strs = []
            for b in wb.barriers:
                addr = b.get("address")
                if isinstance(addr, int) and not isinstance(addr, bool):
                    barrier_strs.append("0x{:X}".format(addr))
                else:
                    barrier_strs.append(str(addr if addr is not None else b.get("symbol", "")))
            vars_list.append("WRITEBACK_BARRIERS:{}".format(",".join(barrier_strs)))
            vars_list.append(
                "WRITEBACK_ERASE_FLUSHES:{}".format("true" if wb.erase_flushes_domain else "false")
            )

        # Config checks: semicolon-separated list of check specs.
        if sc.config_checks:
            check_parts: List[str] = []
            for chk in sc.config_checks:
                addr_val = chk.address
                if addr_val is None and chk.image_addresses:
                    addr_val = next(iter(chk.image_addresses.values()))
                parts: List[str] = (
                    ["addr=0x{:X}".format(addr_val)]
                    if addr_val is not None
                    else ["symbol={}".format(chk.symbol or "")]
                )
                if chk.expected is not None:
                    parts.append("expected=0x{:08X}".format(chk.expected))
                if chk.nonzero:
                    parts.append("nonzero=true")
                if chk.mask is not None:
                    parts.append("mask=0x{:08X}".format(chk.mask))
                if chk.expected_masked is not None:
                    parts.append(
                        "expected_masked=0x{:08X}".format(chk.expected_masked)
                    )
                check_parts.append(",".join(parts))
            vars_list.append(
                "CONFIG_CHECKS:{}".format(";".join(check_parts))
            )
        # Security policy: advisory fields for adversarial fault classification.
        sp = self.security_policy
        if sp.anti_rollback:
            vars_list.append("SECURITY_ANTI_ROLLBACK:true")
        if sp.minimum_version is not None:
            vars_list.append(
                "SECURITY_MINIMUM_VERSION:{}".format(sp.minimum_version)
            )
        if sp.toctou_protection:
            vars_list.append("SECURITY_TOCTOU_PROTECTION:true")

        # Success criteria overrides: per-fault-type criteria as base64-encoded
        # JSON.  Base64 avoids brace/quote escaping issues in Robot→Renode
        # variable passing.
        if self.success_criteria_overrides:
            raw_json = json.dumps(self.success_criteria_overrides, separators=(",", ":"))
            b64 = base64.b64encode(raw_json.encode()).decode().rstrip("=")
            vars_list.append("SUCCESS_CRITERIA_OVERRIDES:{}".format(b64))

        # Residual image: load a prior (larger) image before the actual image
        # to simulate stale tail bytes left after an in-place update.
        if self.residual_image is not None:
            ri = self.residual_image
            vars_list.append(
                "RESIDUAL_IMAGE_SLOT:{}".format(ri.slot)
            )
            if ri.prior_image is not None:
                vars_list.append(
                    "RESIDUAL_IMAGE_PRIOR:{}".format(
                        self.resolve_path(repo_root, ri.prior_image)
                    )
                )
            if ri.fill_pattern is not None:
                vars_list.append(
                    "RESIDUAL_IMAGE_FILL:0x{:02X}".format(ri.fill_pattern)
                )

        # Max reset vector offset: flag if the reset vector points beyond the
        # authenticated image boundary.
        if sc.max_reset_vector_offset is not None:
            vars_list.append(
                "MAX_RESET_VECTOR_OFFSET:0x{:08X}".format(sc.max_reset_vector_offset)
            )

        recovery_symbols = recovery_symbol_table(self, repo_root)
        if recovery_symbols is not None:
            vars_list.append("RECOVERY_SYMBOLS_B64:" + base64.b64encode(
                json.dumps(recovery_symbols, sort_keys=True, separators=(",", ":")).encode()
            ).decode("ascii"))
        return vars_list

    def boundary_followup_robot_vars(self) -> List[str]:
        """Return fixed transport variables for the previous phase."""
        campaign = getattr(self, "boundary_campaign", None)
        previous = getattr(self, "boundary_previous_value", None)
        candidate = getattr(self, "boundary_value", None)
        if campaign is None or candidate is None or previous is None or campaign.follow_up is None:
            return []
        resolve_followup_value(int(candidate))
        return ["BOUNDARY_VALUE:{}".format(int(previous)), "BOUNDARY_PHASE:follow_up"]
# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def _load_yaml_document(source: Any, path: Path) -> Any:
    """Parse one YAML document from a profile file.

    A syntax error is a ProfileError on one line that names the file and the
    one-based line and column PyYAML reported.
    """
    try:
        return yaml.safe_load(source)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
        detail = " ".join(
            str(part)
            for part in (getattr(exc, "context", None), getattr(exc, "problem", None))
            if part
        ) or str(exc)
        detail = " ".join(detail.split())
        if mark is not None:
            message = "{}: YAML syntax error at line {}, column {}: {}".format(
                path, mark.line + 1, mark.column + 1, detail
            )
        else:
            message = "{}: YAML syntax error: {}".format(path, detail)
        raise ProfileError(message) from exc


def _parse_int(value: Any, field_name: str) -> int:
    """Parse an integer from YAML (handles hex strings like 0x10000000)."""
    if isinstance(value, bool):
        raise ProfileError("{}: expected integer, got {!r}".format(field_name, value))
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text:
            try:
                return int(text, 0)
            except ValueError:
                pass
    raise ProfileError("{}: expected integer, got {!r}".format(field_name, value))


def _parse_uint32(value: Any, field_name: str) -> int:
    """Parse an unsigned 32-bit integer (0..0xFFFFFFFF), such as an address or a word."""
    parsed = _parse_int(value, field_name)
    if parsed < 0 or parsed > 0xFFFFFFFF:
        raise ProfileError(
            "{} must be between 0 and 0xFFFFFFFF, got {}".format(field_name, parsed)
        )
    return parsed


def _parse_seed(value: Any, field_name: str) -> int:
    """Parse an unsigned 32-bit integer seed (0..0xFFFFFFFF)."""
    return _parse_uint32(value, field_name)


def _parse_path_list(raw: Any, field_name: str) -> List[str]:
    """Parse a list of non-empty path strings; one string stands for a one-item list."""
    if isinstance(raw, str):
        return [_parse_non_empty_str(raw, field_name)]
    if not isinstance(raw, list):
        raise ProfileError(
            "{}: expected list of paths, got {!r}".format(field_name, raw)
        )
    return [
        _parse_non_empty_str(item, "{}[{}]".format(field_name, index))
        for index, item in enumerate(raw)
    ]


def _parse_probability(value: Any, field_name: str) -> float:
    """Parse a finite floating-point probability in [0.0, 1.0]."""
    if isinstance(value, bool):
        raise ProfileError(
            "{}: expected number in [0.0, 1.0], got {!r}".format(field_name, value)
        )
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ProfileError(
            "{}: expected number in [0.0, 1.0], got {!r}".format(field_name, value)
        ) from exc
    if not math.isfinite(parsed) or not (0.0 <= parsed <= 1.0):
        raise ProfileError(
            "{}: must be in [0.0, 1.0], got {!r}".format(field_name, value)
        )
    return parsed


def _parse_positive_duration_str(value: Any, field_name: str) -> str:
    """Parse a positive finite duration (seconds) and return its normalized string form."""
    if isinstance(value, bool) or value is None:
        raise ProfileError(
            "{}: expected positive number, got {!r}".format(field_name, value)
        )
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ProfileError(
                "{}: expected positive number, got {!r}".format(field_name, value)
            )
        _parse_positive_float(text, field_name)
        return text
    if isinstance(value, (int, float)):
        _parse_positive_float(value, field_name)
        return str(value)
    raise ProfileError(
        "{}: expected positive number, got {!r}".format(field_name, value)
    )


def _parse_non_empty_str(value: Any, field_name: str) -> str:
    """Parse a non-empty string value without coercing non-string types."""
    if not isinstance(value, str) or not value.strip():
        raise ProfileError(
            "{}: expected non-empty string, got {!r}".format(field_name, value)
        )
    return value.strip()


def _parse_positive_float(value: Any, field_name: str) -> float:
    """Parse a finite, strictly positive floating-point value."""
    if isinstance(value, bool):
        raise ProfileError("{}: expected positive number, got {!r}".format(field_name, value))
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        raise ProfileError("{}: expected positive number, got {!r}".format(field_name, value))
    if not math.isfinite(parsed) or parsed <= 0:
        raise ProfileError("{}: expected positive number, got {!r}".format(field_name, value))
    return parsed


def _parse_bool(value: Any, field_name: str) -> bool:
    """Parse a YAML boolean without accepting truthy strings or integers."""
    if type(value) is not bool:
        raise ProfileError(
            "{}: expected boolean, got {}".format(
                field_name, type(value).__name__
            )
        )
    return value


_PROFILE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _parse_profile_identifier(value: Any, field_name: str) -> str:
    """Parse a profile-controlled identifier that is safe in path names."""
    if not isinstance(value, str) or not _PROFILE_IDENTIFIER_RE.fullmatch(value):
        raise ProfileError(
            "{}: expected safe identifier matching {}, got {!r}".format(
                field_name,
                _PROFILE_IDENTIFIER_RE.pattern,
                value,
            )
        )
    return value


def _normalize_criterion_token(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return "0x{:08X}".format(value & 0xFFFFFFFF)
    text = str(value).strip()
    if not text:
        return ""
    if text.lower() in ("true", "false"):
        return text.lower()
    try:
        parsed = int(text, 0)
    except ValueError:
        return text
    return "0x{:08X}".format(parsed & 0xFFFFFFFF)


def _parse_otadata_expect(raw: Any) -> Dict[str, List[str]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ProfileError("success_criteria.otadata_expect: expected mapping")

    parsed: Dict[str, List[str]] = {}
    for key, value in raw.items():
        token_key = str(key).strip()
        if not token_key:
            continue

        values: List[Any]
        if isinstance(value, list):
            values = value
        else:
            values = [value]

        token_values: List[str] = []
        for item in values:
            token = _normalize_criterion_token(item)
            if token:
                token_values.append(token)
        if not token_values:
            raise ProfileError(
                "success_criteria.otadata_expect.{}: expected non-empty value list".format(
                    token_key
                )
            )
        parsed[token_key] = token_values

    return parsed


def _require(data: Dict[str, Any], key: str, context: str = "") -> Any:
    """Require a key to exist in a dict."""
    if key not in data:
        where = " in {}".format(context) if context else ""
        raise ProfileError("missing required field '{}'{}.".format(key, where))
    return data[key]


def _image_path(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ProfileError("{}: expected a non-empty image path".format(field))
    return value


def _parse_images(raw: Any, field: str, slots: Dict[str, SlotConfig]) -> Dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ProfileError("{}: expected mapping".format(field))
    images: Dict[str, str] = {}
    for slot, path in raw.items():
        if slot not in slots:
            raise ProfileError("{}.{}: no such slot in memory.slots".format(field, slot))
        images[slot] = _image_path(path, "{}.{}".format(field, slot))
    return images


def _parse_slots(raw: Dict[str, Any]) -> Dict[str, SlotConfig]:
    slots: Dict[str, SlotConfig] = {}
    for name, slot_data in raw.items():
        base = _parse_uint32(_require(slot_data, "base", "slots.{}".format(name)), "slots.{}.base".format(name))
        size = _parse_int(_require(slot_data, "size", "slots.{}".format(name)), "slots.{}.size".format(name))
        compiled_offset = None
        if slot_data.get("compiled_offset") is not None:
            compiled_offset = _parse_int(
                slot_data["compiled_offset"],
                "slots.{}.compiled_offset".format(name),
            )
            if compiled_offset < 0:
                raise ProfileError(
                    "slots.{}.compiled_offset must be >= 0".format(name)
                )
        slots[name] = SlotConfig(
            base=base,
            size=size,
            compiled_offset=compiled_offset,
        )
    return slots


def _parse_bootloader_region(raw: Optional[Dict[str, Any]]) -> Optional[BootloaderRegionConfig]:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ProfileError("bootloader_region: expected mapping with base and size")
    base = _parse_int(_require(raw, "base", "bootloader_region"), "bootloader_region.base")
    size = _parse_int(_require(raw, "size", "bootloader_region"), "bootloader_region.size")
    if size <= 0:
        raise ProfileError("bootloader_region.size must be > 0, got 0x{:X}".format(size))
    return BootloaderRegionConfig(base=base, size=size)


def _parse_memory_regions(
    raw: Optional[Any], field: str, require_sector_size: bool = False
) -> List[MemoryRegionConfig]:
    """Parse generic flash-geometry or postmortem partition declarations."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("{}: expected list".format(field))
    regions: List[MemoryRegionConfig] = []
    names = set()
    for index, entry in enumerate(raw):
        path = "{}[{}]".format(field, index)
        if not isinstance(entry, dict):
            raise ProfileError("{}: expected mapping".format(path))
        base = _parse_int(_require(entry, "base", path), "{}.base".format(path))
        size = _parse_int(_require(entry, "size", path), "{}.size".format(path))
        if base < 0 or size <= 0 or base + size > 0x100000000:
            raise ProfileError("{}: invalid 32-bit range".format(path))
        sector_raw = entry.get("sector_size", entry.get("erase_size"))
        sector_size = None
        if sector_raw is not None:
            sector_size = _parse_int(sector_raw, "{}.sector_size".format(path))
            if sector_size <= 0 or sector_size > size:
                raise ProfileError("{}.sector_size must be in 1..size".format(path))
        if require_sector_size and sector_size is None:
            raise ProfileError("{}: missing sector_size".format(path))
        name = entry.get("name")
        if name is not None:
            name = _parse_non_empty_str(name, "{}.name".format(path))
            if name in names:
                raise ProfileError("{}: name must be non-empty and unique".format(path))
            names.add(name)
        parent = entry.get("parent")
        if parent is not None:
            if field != "memory.postmortem_partitions":
                raise ProfileError(
                    "{}.parent is only valid for postmortem partitions".format(path)
                )
            parent = str(parent).strip()
            if not parent:
                raise ProfileError(
                    "{}.parent must be a non-empty ownership id".format(path)
                )
        fill = 0
        fill_file = None
        fill_explicit = False
        if field == "memory.retained_regions":
            _reject_unknown_keys(entry, frozenset({"name", "base", "size", "fill"}), path)
            fill = _parse_erase_fill_byte(entry.get("fill", 0), path + ".fill")
        elif field == "memory.volatile_regions":
            if entry.get("fill") is not None:
                fill = _parse_erase_fill_byte(entry["fill"], path + ".fill")
                fill_explicit = True
            if entry.get("fill_file") is not None:
                fill_file = _parse_non_empty_str(
                    entry["fill_file"], path + ".fill_file"
                )
        regions.append(
            MemoryRegionConfig(
                base=base,
                size=size,
                sector_size=sector_size,
                name=name,
                parent=parent,
                power_loss_fill=fill,
                fill_file=fill_file,
                fill_explicit=fill_explicit,
            )
        )
    regions.sort(key=lambda region: (region.base, region.size))
    if field != "memory.postmortem_partitions":
        for index, current in enumerate(regions):
            prior = regions[index - 1] if index else None
            if prior is not None and current.base < prior.base + prior.size:
                raise ProfileError("{}: overlapping ranges".format(field))
    return regions


def _parse_persistent_ranges(raw: Optional[Any]) -> List[MemoryRegionConfig]:
    """Parse declared persistent-data subranges on a memory-mapped NVM device.

    Each entry accepts either half-open ``{base, size}`` or inclusive
    ``{start, end}`` (matching ``state_search.address_ranges``), plus an
    optional unique ``name``.
    """
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("memory.persistent_ranges: expected list")
    regions: List[MemoryRegionConfig] = []
    names = set()
    for index, entry in enumerate(raw):
        path = "memory.persistent_ranges[{}]".format(index)
        if not isinstance(entry, dict):
            raise ProfileError("{}: expected mapping".format(path))
        has_base_size = "base" in entry or "size" in entry
        has_start_end = "start" in entry or "end" in entry
        if has_base_size and has_start_end:
            raise ProfileError(
                "{}: use either (base, size) or (start, end), not both".format(path)
            )
        if has_base_size:
            base = _parse_int(_require(entry, "base", path), "{}.base".format(path))
            size = _parse_int(_require(entry, "size", path), "{}.size".format(path))
            if base < 0 or size <= 0 or base + size > 0x100000000:
                raise ProfileError("{}: invalid 32-bit range".format(path))
        elif has_start_end:
            start = _parse_int(_require(entry, "start", path), "{}.start".format(path))
            end = _parse_int(_require(entry, "end", path), "{}.end".format(path))
            if start < 0 or end < start or end > 0xFFFFFFFF:
                raise ProfileError("{}: invalid 32-bit range".format(path))
            base = start
            size = (end - start) + 1
        else:
            raise ProfileError(
                "{}: missing (base, size) or (start, end)".format(path)
            )
        name = entry.get("name")
        if name is not None:
            name = _parse_non_empty_str(name, "{}.name".format(path))
            if name in names:
                raise ProfileError(
                    "{}: name must be non-empty and unique".format(path)
                )
            names.add(name)
        regions.append(MemoryRegionConfig(base=base, size=size, name=name))
    regions.sort(key=lambda region: (region.base, region.size))
    for index, current in enumerate(regions):
        prior = regions[index - 1] if index else None
        if prior is not None and current.base < prior.base + prior.size:
            raise ProfileError("memory.persistent_ranges: overlapping ranges")
    return regions


def _parse_volatile_regions(raw: Optional[Any]) -> Tuple[List[MemoryRegionConfig], bool]:
    """Parse explicit volatile regions and the optional runtime auto marker."""
    if raw == "auto":
        return [], True
    if raw is None:
        return [], False
    if not isinstance(raw, list):
        raise ProfileError("memory.volatile_regions: expected list or auto")
    auto = False
    explicit = []
    for index, entry in enumerate(raw):
        if entry == "auto":
            if auto:
                raise ProfileError(
                    "memory.volatile_regions[{}]: duplicate auto entry".format(index)
                )
            auto = True
            continue
        if isinstance(entry, str):
            raise ProfileError(
                "memory.volatile_regions[{}]: expected mapping or auto".format(index)
            )
        explicit.append(entry)
    return _parse_memory_regions(explicit, "memory.volatile_regions"), auto


def _parse_flash_timing(raw: Any) -> Optional[str | Dict[str, int]]:
    # PyYAML also decodes unquoted 'off' as False.
    if raw is None or raw is False or raw == "off":
        return None
    if raw in ("typical", "maximum"):
        return raw
    if isinstance(raw, dict) and set(raw) == {"program_us", "erase_us"}:
        if all(type(v) is int and 0 < v <= 0xFFFFFFFF for v in raw.values()):
            return dict(raw)
    raise ProfileError(
        "memory.flash_timing expects off, typical, maximum, or positive uint32 "
        "program_us and erase_us"
    )


def _parse_word_wear(raw: Any) -> Optional[Dict[str, int]]:
    """Parse ``memory.word_wear`` into its two program counts, or None when off."""
    context = "memory.word_wear"
    if raw is None or raw is False or raw == "off":
        return None
    if not isinstance(raw, dict):
        raise ProfileError(
            "{}: expected off or a mapping with correctable_after and "
            "uncorrectable_after".format(context)
        )
    unknown = sorted(
        str(key) for key in set(raw) - {"correctable_after", "uncorrectable_after"}
    )
    if unknown:
        raise ProfileError("{}: unknown field(s): {}".format(context, ", ".join(unknown)))
    values = {}
    for key in ("correctable_after", "uncorrectable_after"):
        value = _require(raw, key, context)
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 0xFFFFFFFF:
            raise ProfileError(
                "{}.{}: expected integer in 1..4294967295".format(context, key)
            )
        values[key] = int(value)
    if values["correctable_after"] > values["uncorrectable_after"]:
        raise ProfileError(
            "{}: correctable_after must not exceed uncorrectable_after".format(context)
        )
    return values


def _parse_flash_wear(raw: Any) -> Optional[Dict[str, Any]]:
    if raw is None or raw is False or raw == "off":
        return None
    if not isinstance(raw, dict) or set(raw) - {"mode", "endurance_cycles", "seed", "cycles"}:
        raise ProfileError("memory.flash_wear expects off or a mapping with mode, endurance_cycles, seed and cycles")
    mode = raw.get("mode", "count")
    if mode not in ("count", "fail"):
        raise ProfileError("memory.flash_wear.mode expects count or fail")
    wear = {"mode": mode}
    for field, default, minimum in (
        ("endurance_cycles", None, 1), ("seed", 0, 0), ("cycles", 1, 1)
    ):
        value = raw.get(field, default)
        if (field in raw or value is not None) and (type(value) is not int or not minimum <= value <= 0xFFFFFFFF):
            raise ProfileError("memory.flash_wear.{} must be a uint32 >= {}".format(field, minimum))
        wear[field] = value
    return wear


def _sets_operation_timing(property_path: str, value: Any) -> bool:
    """Whether a machine property gives a memory model a program or erase delay."""
    name = property_path.split(".")[-1]
    if name in ("WriteLatencyMicros", "EraseLatencyMicros"):
        try:
            return int(str(value), 0) != 0
        except ValueError:
            return True
    if name == "OperationTiming":
        return str(value).strip().lower() != "off"
    return False


def validate_word_wear_campaign(profile: ProfileConfig) -> None:
    """Refuse the campaigns whose programs ``memory.word_wear`` cannot count.

    Checked on the resolved profile, once the faulted update phase has set
    the fault types, and again on the effective settings before calibration.
    The memory models count a program when it completes with no fault
    applied to it, and stop counting at a cut until the recovery boot. That
    holds for one power-loss program cut or one interrupted erase per point,
    with programs that complete when the firmware makes them.
    """
    memory = profile.memory
    components = list(
        getattr(getattr(profile, "multi_component", None), "components", None) or ()
    )
    if components and (
        getattr(memory, "word_wear", None)
        or any(getattr(getattr(c, "memory", None), "word_wear", None) for c in components)
    ):
        # A component brings its own memory, fault sweep and operation model
        # and is calibrated, planned and dispatched apart from its parent.
        raise ProfileError(
            "memory.word_wear is not supported in a multi-component profile: "
            "each component runs its own campaign, outside the checks wear "
            "is supported under"
        )
    if not getattr(memory, "word_wear", None):
        return
    context = "memory.word_wear"
    fault_sweep = profile.fault_sweep
    configured = set(str(name) for name in (getattr(fault_sweep, "fault_types", None) or ()))
    for phase in getattr(profile, "update_sequence", None) or ():
        if getattr(phase, "fault_injection", False):
            configured.update(str(name) for name in (getattr(phase, "fault_types", None) or ()))
    unsupported = sorted(configured - {"power_loss", "interrupted_erase"})
    if unsupported:
        raise ProfileError(
            "{} is supported with the power_loss and interrupted_erase "
            "fault types only (got {})".format(context, ", ".join(unsupported))
        )
    # Each of these plans or runs faults beside the one cut per point.
    secondary = [
        "fault_sweep." + nested
        for nested in (
            "phase2_fault", "metadata_fault", "marginal_operations",
            "multi_fault", "hook_fault", "confirm_cycle",
        )
        if getattr(getattr(fault_sweep, nested, None), "enabled", False)
    ]
    if getattr(fault_sweep, "partial_staging", None) is not None:
        secondary.append("fault_sweep.partial_staging")
    if getattr(getattr(profile, "state_fuzzer", None), "enabled", False):
        secondary.append("state_fuzzer")
    if secondary:
        raise ProfileError(
            "{} is not supported with {}: wear is counted for "
            "a single power_loss or interrupted_erase cut per point".format(
                context, secondary[0]
            )
        )
    timed_properties = sorted(
        "{}.{}".format(peripheral, path)
        for peripheral, properties in (
            getattr(profile, "machine_properties", None) or {}
        ).items()
        for path, value in dict(properties).items()
        if _sets_operation_timing(str(path), value)
    )
    if timed_properties:
        # The runtime reads the same from the device, where a platform's own
        # default shows as well.
        raise ProfileError(
            "{} is not supported with operation timing set in "
            "machine_properties ({}): a timed restore or image copy returns "
            "before its programs complete, and they then overwrite the state "
            "the next boot starts from".format(context, ", ".join(timed_properties))
        )
    if getattr(memory, "flash_timing", None):
        # A timed bulk copy by tooling returns before its programs complete.
        # They are not counted, but each one rewrites its word, clears its
        # mark and advances the write count during the boot that follows.
        raise ProfileError(
            "{} is not supported with memory.flash_timing: a timed restore or "
            "image copy returns before its programs complete, and they then "
            "overwrite the state the next boot starts from".format(context)
        )
    if getattr(fault_sweep, "cut_rotation", None):
        raise ProfileError(
            "{} is not supported with fault_sweep.cut_rotation: wear runs every "
            "cut live, and a rotated run is credited only for cut states "
            "rebuilt from the calibration trace".format(context)
        )


def _validate_flash_wear_campaign(profile: ProfileConfig) -> None:
    wear = profile.memory.flash_wear
    assert wear is not None
    sweep = profile.fault_sweep
    if wear["mode"] == "fail" or wear["cycles"] > 1:
        if (sweep.max_writes != 0 or sweep.fault_types or sweep.boot_cycles != 1
                or sweep.durability_model != "direct" or sweep.reset_mode != "warm"
                or sweep.boot_cycle_hook or profile.update_sequence or profile.multi_component
                or profile.initial_states or profile.setup_script or profile.residual_image):
            raise ProfileError(
                "flash wear failure and repeat cycles require an independent control: "
                "max_writes: 0, fault_types: [], boot_cycles: 1, warm resets, direct durability, "
                "and no custom boot or setup sequence"
            )
    if wear["cycles"] > 1:
        trigger = profile.update_trigger
        if (trigger is None or trigger.type != "mcuboot_trailer_magic" or trigger.slot != "staging"
                or set(trigger.fields) - {"max_align"}
                or set(profile.images) != {"exec", "staging"}):
            raise ProfileError(
                "repeat flash wear cycles require two images and an explicit "
                "staging mcuboot_trailer_magic test-upgrade trigger"
            )
        if [(w.address, w.u32) for w in profile.pre_boot_state] != [
            (w.address, w.u32) for w in profile.expand_update_trigger()
        ]:
            raise ProfileError("repeat flash wear cycles require only the generated staging trailer writes")


def _parse_memory(raw: Dict[str, Any]) -> MemoryConfig:
    sram = _require(raw, "sram", "memory")
    sram_start = _parse_uint32(_require(sram, "start", "memory.sram"), "memory.sram.start")
    sram_end = _parse_int(_require(sram, "end", "memory.sram"), "memory.sram.end")
    if sram_end < 0 or sram_end > 0x100000000:
        # The end is exclusive, so a range that reaches the top of the 32-bit
        # address space ends at 0x100000000.
        raise ProfileError(
            "memory.sram.end must be between 0 and 0x100000000, got {}".format(sram_end)
        )
    write_granularity = _parse_int(raw.get("write_granularity", 8), "memory.write_granularity")
    if write_granularity <= 0:
        raise ProfileError("memory.write_granularity must be > 0")
    page_size = _parse_int(raw.get("page_size", 4096), "memory.page_size")
    if page_size <= 0:
        raise ProfileError("memory.page_size must be > 0")
    raw_erase_fill = raw.get("erase_fill")
    erase_fill = (
        _parse_erase_fill_byte(raw_erase_fill, "memory.erase_fill")
        if raw_erase_fill is not None
        else None
    )
    slots = _parse_slots(_require(raw, "slots", "memory"))
    bootloader_region = _parse_bootloader_region(raw.get("bootloader_region"))
    erase_regions = _parse_memory_regions(
        raw.get("erase_regions"), "memory.erase_regions", require_sector_size=True
    )
    postmortem_partitions = _parse_memory_regions(
        raw.get("postmortem_partitions"), "memory.postmortem_partitions"
    )
    volatile_regions, volatile_regions_auto = _parse_volatile_regions(
        raw.get("volatile_regions")
    )
    persistent_ranges = _parse_persistent_ranges(raw.get("persistent_ranges"))
    if any(region.sector_size is not None for region in volatile_regions):
        raise ProfileError("memory.volatile_regions does not accept sector_size")
    for region in volatile_regions:
        # memory.sram is itself cleared to zero, and the order in which two
        # overlapping ranges are written is not part of the profile.
        if (region.power_loss_fill or region.fill_file) and (
            region.base < sram_end and sram_start < region.base + region.size
        ):
            raise ProfileError(
                "memory.volatile_regions: region {} sets a reset fill but "
                "overlaps memory.sram, which resets to zero".format(
                    region.name or "at 0x{:08X}".format(region.base)
                )
            )
    for index, partition in enumerate(postmortem_partitions):
        if not partition.name:
            raise ProfileError(
                "memory.postmortem_partitions[{}]: missing name".format(index)
            )
    trace_address_map = []
    raw_trace_map = raw.get("trace_address_map", [])
    if not isinstance(raw_trace_map, list):
        raise ProfileError("memory.trace_address_map: expected list")
    for index, entry in enumerate(raw_trace_map):
        if not isinstance(entry, dict):
            raise ProfileError(
                "memory.trace_address_map[{}]: expected mapping".format(index)
            )
        for key in ("offset_start", "offset_end", "address_addend"):
            if key not in entry:
                raise ProfileError(
                    "memory.trace_address_map[{}]: missing {}".format(index, key)
                )
        offset_start = _parse_int(
            entry["offset_start"],
            "memory.trace_address_map[{}].offset_start".format(index),
        )
        offset_end = _parse_int(
            entry["offset_end"],
            "memory.trace_address_map[{}].offset_end".format(index),
        )
        address_addend = _parse_int(
            entry["address_addend"],
            "memory.trace_address_map[{}].address_addend".format(index),
        )
        if (
            offset_start < 0
            or offset_end <= offset_start
            or offset_end > 0x100000000
            or address_addend < 0
            or address_addend + offset_end > 0x100000000
        ):
            raise ProfileError(
                "memory.trace_address_map[{}]: invalid range or 32-bit address bound".format(index)
            )
        trace_address_map.append({
            "offset_start": offset_start,
            "offset_end": offset_end,
            "address_addend": address_addend,
        })
    for index, current in enumerate(trace_address_map):
        for prior in trace_address_map[:index]:
            if max(current["offset_start"], prior["offset_start"]) < min(
                current["offset_end"], prior["offset_end"]
            ):
                raise ProfileError(
                    "memory.trace_address_map: overlapping offset ranges"
                )
    return MemoryConfig(
        sram_start=sram_start,
        sram_end=sram_end,
        write_granularity=write_granularity,
        page_size=page_size,
        slots=slots,
        bootloader_region=bootloader_region,
        trace_address_map=trace_address_map,
        erase_regions=erase_regions,
        postmortem_partitions=postmortem_partitions,
        volatile_regions=volatile_regions,
        volatile_regions_auto=volatile_regions_auto,
        retained_regions=_parse_memory_regions(raw.get("retained_regions"), "memory.retained_regions"),
        vbat_present=_parse_bool(raw["vbat_present"], "memory.vbat_present") if "vbat_present" in raw else None,
        page_size_explicit=("page_size" in raw),
        flash_timing=_parse_flash_timing(raw.get("flash_timing")),
        flash_wear=_parse_flash_wear(raw.get("flash_wear")),
        word_wear=_parse_word_wear(raw.get("word_wear")),
        erase_fill=erase_fill,
        persistent_ranges=persistent_ranges,
    )


def _parse_allowed_images(raw: Any) -> List[str]:
    if raw is None:
        return []
    if not isinstance(raw, list) or not raw:
        raise ProfileError(
            "success_criteria.allowed_images: expected a non-empty list of image names"
        )
    names: List[str] = []
    seen = set()
    for index, value in enumerate(raw):
        if not isinstance(value, str) or not value.strip():
            raise ProfileError(
                "success_criteria.allowed_images[{}]: expected a non-empty string".format(
                    index
                )
            )
        name = value.strip()
        if name in seen:
            raise ProfileError(
                "success_criteria.allowed_images[{}]: duplicate image name {!r}".format(
                    index, name
                )
            )
        seen.add(name)
        names.append(name)
    return names


def _parse_approved_image_running(raw: Any) -> Optional[ApprovedImageRunning]:
    if raw is None:
        return None
    field = "success_criteria.approved_image_running"
    if not isinstance(raw, dict):
        raise ProfileError("{}: expected mapping".format(field))
    slot = str(raw.get("slot", "")).strip()
    if not slot:
        raise ProfileError("{}.slot: expected a non-empty slot name".format(field))
    raw_images = raw.get("images")
    if not isinstance(raw_images, list) or not raw_images:
        raise ProfileError("{}.images: expected a non-empty list of image names".format(field))
    images: List[str] = []
    seen = set()
    for index, value in enumerate(raw_images):
        name = str(value).strip() if isinstance(value, str) else ""
        if not name:
            raise ProfileError(
                "{}.images[{}]: expected a non-empty image name".format(field, index)
            )
        if name in seen:
            raise ProfileError(
                "{}.images[{}]: duplicate image name {!r}".format(field, index, name)
            )
        seen.add(name)
        images.append(name)
    dwell_s = _parse_positive_float(
        raw.get("dwell_s", DEFAULT_APPROVED_IMAGE_DWELL_S),
        field + ".dwell_s",
    )
    return ApprovedImageRunning(slot=slot, images=images, dwell_s=dwell_s)


def _parse_success_criteria(raw: Optional[Dict[str, Any]]) -> SuccessCriteria:
    if raw is None:
        return SuccessCriteria()
    if not isinstance(raw, dict):
        raise ProfileError("success_criteria: expected mapping")
    otadata_expect_scope = str(raw.get("otadata_expect_scope", "always")).strip().lower()
    if otadata_expect_scope not in ("always", "control"):
        raise ProfileError(
            "success_criteria.otadata_expect_scope: expected 'always' or 'control'"
        )
    image_hash = _parse_bool(
        raw.get("image_hash", False), "success_criteria.image_hash"
    )
    allowed_images = _parse_allowed_images(raw.get("allowed_images"))
    if allowed_images and raw.get("expected_image") is not None:
        raise ProfileError(
            "success_criteria: expected_image and allowed_images are alternatives; use only one"
        )
    if allowed_images and not image_hash:
        raise ProfileError(
            "success_criteria.allowed_images requires success_criteria.image_hash: true"
        )
    memory_checks = _parse_memory_checks(raw.get("memory_checks"))
    config_checks = _parse_config_checks(raw.get("config_checks"))
    for kind, checks in (("memory_checks", memory_checks), ("config_checks", config_checks)):
        for index, check in enumerate(checks):
            if check.image is not None and check.image not in allowed_images:
                raise ProfileError(
                    "success_criteria.{}[{}].image={!r} must name a member of "
                    "success_criteria.allowed_images".format(kind, index, check.image)
                )
    previous_image = raw.get("previous_image")
    if previous_image is not None:
        if not isinstance(previous_image, str) or not previous_image.strip():
            raise ProfileError("success_criteria.previous_image: expected a non-empty image name")
        if not image_hash:
            raise ProfileError("success_criteria.previous_image requires success_criteria.image_hash: true")
        previous_image = previous_image.strip()
    expected_image = None
    if "expected_image" in raw:
        expected_image = _parse_non_empty_str(
            raw["expected_image"], "success_criteria.expected_image"
        )
    vtor_in_slot = (
        _parse_non_empty_str(raw["vtor_in_slot"], "success_criteria.vtor_in_slot")
        if "vtor_in_slot" in raw
        else None
    )
    pc_in_slot = (
        _parse_non_empty_str(raw["pc_in_slot"], "success_criteria.pc_in_slot")
        if "pc_in_slot" in raw
        else None
    )
    image_hash_slot = (
        _parse_non_empty_str(raw["image_hash_slot"], "success_criteria.image_hash_slot")
        if "image_hash_slot" in raw
        else None
    )
    marker_address = None
    if "marker_address" in raw:
        marker_address = _parse_int(raw["marker_address"], "success_criteria.marker_address")
        if marker_address < 0 or marker_address > 0xFFFFFFFF:
            raise ProfileError(
                "success_criteria.marker_address: expected 32-bit address, got {!r}".format(
                    raw["marker_address"]
                )
            )
    max_reset_vector_offset = None
    if "max_reset_vector_offset" in raw:
        max_reset_vector_offset = _parse_int(
            raw["max_reset_vector_offset"], "success_criteria.max_reset_vector_offset"
        )
        if max_reset_vector_offset < 0:
            raise ProfileError(
                "success_criteria.max_reset_vector_offset: expected non-negative integer, got {!r}".format(
                    raw["max_reset_vector_offset"]
                )
            )
    return SuccessCriteria(
        vtor_in_slot=vtor_in_slot,
        vector_table_offset=(
            0
            if raw.get("vector_table_offset") == VECTOR_TABLE_OFFSET_IMAGE_HEADER
            else _parse_int(raw.get("vector_table_offset", 0), "success_criteria.vector_table_offset")
        ),
        vector_table_offset_source=(
            VECTOR_TABLE_OFFSET_IMAGE_HEADER
            if raw.get("vector_table_offset") == VECTOR_TABLE_OFFSET_IMAGE_HEADER
            else None
        ),
        pc_in_slot=pc_in_slot,
        marker_address=marker_address,
        marker_value=_parse_uint32(raw["marker_value"], "success_criteria.marker_value") if "marker_value" in raw else None,
        image_hash=image_hash,
        expected_image=expected_image,
        allowed_images=allowed_images,
        previous_image=previous_image,
        image_hash_slot=image_hash_slot,
        image_hash_extent=parse_image_hash_extent(raw.get("image_hash_extent")),
        otadata_expect=_parse_otadata_expect(raw.get("otadata_expect")),
        otadata_expect_scope=otadata_expect_scope,
        bootloader_integrity=_parse_bool(
            raw.get("bootloader_integrity", False),
            "success_criteria.bootloader_integrity",
        ),
        config_checks=config_checks,
        boot_register_values=_parse_boot_register_values(raw.get("boot_register_values")),
        max_reset_vector_offset=max_reset_vector_offset,
        memory_checks=memory_checks,
        terminal_after_reset=_parse_bool(
            raw.get("terminal_after_reset", False),
            "success_criteria.terminal_after_reset",
        ),
        allow_fault_after_success=_parse_bool(
            raw.get("allow_fault_after_success", False),
            "success_criteria.allow_fault_after_success",
        ),
        approved_image_running=_parse_approved_image_running(
            raw.get("approved_image_running")
        ),
    )


def _validate_success_image_names(
    criteria: SuccessCriteria,
    images: Dict[str, str],
    context: str,
) -> None:
    if criteria.previous_image is not None and criteria.previous_image not in images:
        raise ProfileError(
            "{}.previous_image={!r} is not present in the effective images mapping".format(
                context, criteria.previous_image
            )
        )
    names = list(criteria.allowed_images)
    if criteria.expected_image:
        names.append(str(criteria.expected_image))
    for name in names:
        if name not in images:
            raise ProfileError(
                "{}.{}={!r} is not present in the effective images mapping".format(
                    context,
                    "allowed_images" if criteria.allowed_images else "expected_image",
                    name,
                )
            )
    if criteria.approved_image_running is not None:
        for name in criteria.approved_image_running.images:
            if name not in images:
                raise ProfileError(
                    "{}.approved_image_running.images={!r} is not present in the effective images mapping".format(
                        context,
                        name,
                    )
                )


def _validate_approved_image_running_slot(
    criteria: SuccessCriteria,
    slots: Dict[str, SlotConfig],
    context: str,
) -> None:
    approved = criteria.approved_image_running
    if approved is not None and approved.slot not in slots:
        raise ProfileError(
            "{}.approved_image_running.slot={!r} is not present in memory.slots".format(
                context, approved.slot
            )
        )


def _format_unknown_slot_error(
    field_ctx: str,
    slot_name: str,
    slots: Dict[str, SlotConfig],
) -> str:
    available = sorted(slots)
    matches = difflib.get_close_matches(slot_name, available, n=1, cutoff=0.6)
    hint = "; did you mean '{}'?".format(matches[0]) if matches else ""
    return (
        "{}={!r} is not a declared slot in memory.slots (declared: {}){}".format(
            field_ctx,
            slot_name,
            ", ".join(available) if available else "none",
            hint,
        )
    )


def _validate_success_criteria_slot_names(
    criteria: SuccessCriteria,
    slots: Dict[str, SlotConfig],
    context: str,
    overrides: Optional[Dict[str, Dict[str, Any]]] = None,
) -> None:
    """Validate that every slot name referenced in success criteria exists in memory.slots."""
    for field_name, allow_any in (
        ("vtor_in_slot", True),
        ("pc_in_slot", True),
        ("image_hash_slot", True),
    ):
        slot_name = getattr(criteria, field_name, None)
        if slot_name is None:
            continue
        if not isinstance(slot_name, str) or not slot_name.strip():
            raise ProfileError(
                "{}.{}: expected non-empty slot name, got {!r}".format(
                    context, field_name, slot_name
                )
            )
        if allow_any and slot_name == "any":
            continue
        if slot_name not in slots:
            raise ProfileError(
                _format_unknown_slot_error(
                    "{}.{}".format(context, field_name),
                    slot_name,
                    slots,
                )
            )
    if overrides:
        for fault_type, override in overrides.items():
            if not isinstance(override, dict):
                continue
            ov_ctx = "success_criteria_overrides.{}".format(fault_type)
            for field_name, allow_any in (
                ("vtor_in_slot", True),
                ("image_hash_slot", True),
            ):
                if field_name not in override:
                    continue
                slot_name = override[field_name]
                if not isinstance(slot_name, str) or not slot_name.strip():
                    raise ProfileError(
                        "{}.{}: expected non-empty slot name, got {!r}".format(
                            ov_ctx, field_name, slot_name
                        )
                    )
                if allow_any and slot_name == "any":
                    continue
                if slot_name not in slots:
                    raise ProfileError(
                        _format_unknown_slot_error(
                            "{}.{}".format(ov_ctx, field_name),
                            slot_name,
                            slots,
                        )
                    )


def _validate_image_scoped_checks(
    criteria: SuccessCriteria,
    slots: Dict[str, SlotConfig],
    fault_sweep: FaultSweepConfig,
    overrides: Dict[str, Dict[str, Any]],
    context: str,
) -> None:
    if not criteria.has_image_scoped_checks:
        return
    if str(fault_sweep.evaluation_mode or "state").strip().lower() != "execute":
        raise ProfileError(
            "{}: image-scoped checks require fault_sweep.evaluation_mode: execute".format(context)
        )
    for override_name, override in [("", {}), *overrides.items()]:
        check_context = (
            "success_criteria_overrides." + override_name if override_name else context
        )
        if not _parse_bool(override.get("image_hash", True), check_context + ".image_hash"):
            raise ProfileError("{}: image-scoped checks require image_hash".format(check_context))
        slot = override.get("image_hash_slot", criteria.image_hash_slot)
        if slot and slot != "any" and (not isinstance(slot, str) or slot not in slots):
            raise ProfileError("{}.image_hash_slot={!r} is not present in memory.slots".format(
                check_context, slot
            ))


def _validate_boot_register_values(
    profile: ProfileConfig,
    top_level: SuccessCriteria,
) -> None:
    """Refuse expected boot register values that no row is compared with.

    The ``boot_registers_match`` invariant makes the comparison, and no
    success criterion does.  It reads the values from the one
    ``success_criteria`` block a row is judged by: a component's block in a
    multi-component profile, otherwise the profile's own, which an update
    sequence has replaced with the block of its fault-injection phase.  The
    row holds the registers that ``boot_registers`` names, captured when its
    boot is executed.
    """
    components = (
        list(profile.multi_component.components) if profile.is_multi_component else []
    )
    declared = [("success_criteria", top_level)]
    declared.extend(
        ("update_sequence[{}].success_criteria".format(index), phase.success_criteria)
        for index, phase in enumerate(profile.update_sequence)
        if phase.success_criteria is not top_level
    )
    declared.extend(
        (
            "multi_component.{}.success_criteria".format(component.name),
            component.success_criteria,
        )
        for component in components
    )
    if components:
        judged = [
            (component.success_criteria, component.fault_sweep or profile.fault_sweep)
            for component in components
        ]
        judged_by = (
            "the rows of a multi_component profile are judged by each "
            "component's success_criteria"
        )
    else:
        judged = [(profile.success_criteria, profile.fault_sweep)]
        judged_by = (
            "the rows of an update_sequence profile are judged by the "
            "success_criteria of its fault_injection phase"
        )
    captured = [register.name for register in profile.boot_registers]
    for context, criteria in declared:
        if not criteria.boot_register_values:
            continue
        field = context + ".boot_register_values"
        fault_sweep = next(
            (sweep for block, sweep in judged if block is criteria), None
        )
        if fault_sweep is None:
            raise ProfileError(
                "{} is compared with no row: {}".format(field, judged_by)
            )
        if not {"boot_registers_match", "strict"} & set(profile.invariants):
            raise ProfileError(
                "{} requires boot_registers_match under invariants: that "
                "invariant makes the comparison".format(field)
            )
        for name in criteria.boot_register_values:
            if name not in captured:
                raise ProfileError(
                    "{}.{}: no boot_registers entry has this name, so the "
                    "register is never captured (boot_registers names: {})".format(
                        field, name, ", ".join(captured) or "none"
                    )
                )
        if fault_sweep.evaluation_mode != "execute":
            raise ProfileError(
                "{} requires fault_sweep.evaluation_mode 'execute': state "
                "evaluation captures no boot register".format(field)
            )


def _parse_terminal_error_paths(raw: Optional[Any]) -> List[TerminalErrorPathConfig]:
    """Parse binary-driven terminal-error escape declarations."""
    try:
        return parse_terminal_error_paths(raw)
    except (TypeError, ValueError, KeyError) as exc:
        raise ProfileError(str(exc)) from exc


def _parse_check_image(entry: Dict[str, Any], context: str) -> Optional[str]:
    if "image" not in entry:
        return None
    image = entry["image"]
    if not isinstance(image, str) or not image.strip():
        raise ProfileError("{}.image: expected a non-empty image name".format(context))
    return image.strip()


def _parse_check_symbol(entry: Dict[str, Any], context: str) -> Optional[str]:
    if "symbol" not in entry:
        return None
    symbol = entry["symbol"]
    if not isinstance(symbol, str) or not symbol.strip():
        raise ProfileError("{}.symbol: expected a non-empty symbol name".format(context))
    return symbol.strip()


def _parse_memory_checks(raw: Optional[list]) -> List[MemoryCheck]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("success_criteria.memory_checks: expected list")
    if not raw:
        return []
    checks = []
    for i, entry in enumerate(raw):
        context = "memory_checks[{}]".format(i)
        if not isinstance(entry, dict):
            raise ProfileError(
                "memory_checks[{}]: expected mapping".format(i)
            )
        has_address = "address" in entry
        has_symbol = "symbol" in entry
        if has_address and has_symbol:
            raise ProfileError("{}: use either address or symbol, not both".format(context))
        if not has_address and not has_symbol:
            raise ProfileError("memory_checks[{}]: missing 'address'".format(i))
        symbol = _parse_check_symbol(entry, context)
        address = (
            _parse_uint32(entry["address"], "memory_checks[{}].address".format(i))
            if has_address
            else None
        )
        width = _parse_int(entry.get("width", 4), context + ".width")
        if width not in (1, 2, 4):
            raise ProfileError("{}.width: expected 1, 2 or 4 bytes".format(context))
        op = str(entry.get("op", "eq")).strip().lower()
        if op not in {"eq", "ne", "ge", "le", "nonzero"}:
            raise ProfileError(
                "memory_checks[{}].op: expected one of eq, ne, ge, le, "
                "nonzero; got '{}'".format(i, op)
            )
        if op != "nonzero" and "expected_value" not in entry:
            raise ProfileError(
                "memory_checks[{}].expected_value is required for op '{}'".format(
                    i, op
                )
            )
        checks.append(MemoryCheck(
            address=address,
            expected_value=(
                _parse_int(entry["expected_value"], "memory_checks[{}].expected_value".format(i))
                if "expected_value" in entry else None
            ),
            mask=_parse_int(entry.get("mask", 0xFFFFFFFF), "memory_checks[{}].mask".format(i)),
            op=op,
            image=_parse_check_image(entry, context),
            width=width,
            symbol=symbol,
        ))
    return checks


def _parse_success_criteria_overrides(
    raw: Optional[Dict[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    """Parse per-fault-type success criteria overrides.

    Returns a dict mapping fault type names (e.g. 'read_bit_flip') to
    partial success criteria dicts that merge over the global criteria
    at evaluation time.
    """
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ProfileError(
            "success_criteria_overrides: expected mapping, got {}".format(
                type(raw).__name__
            )
        )
    result: Dict[str, Dict[str, Any]] = {}
    for fault_type_name, overrides in raw.items():
        fault_type_name = str(fault_type_name)
        if fault_type_name not in KNOWN_FAULT_TYPES:
            raise ProfileError(
                "success_criteria_overrides: unknown fault type '{}'. "
                "Known types: {}".format(
                    fault_type_name, sorted(KNOWN_FAULT_TYPES)
                )
            )
        if not isinstance(overrides, dict):
            raise ProfileError(
                "success_criteria_overrides.{}: expected mapping, got {}".format(
                    fault_type_name, type(overrides).__name__
                )
            )
        for kind in ("memory_checks", "config_checks"):
            checks = overrides.get(kind)
            if isinstance(checks, list) and any(
                isinstance(check, dict) and "image" in check
                for check in checks
            ):
                raise ProfileError(
                    "success_criteria_overrides.{}.{}: declare image-scoped checks "
                    "in success_criteria".format(fault_type_name, kind)
                )
        result[fault_type_name] = dict(overrides)
    return result


def _parse_heuristic_config(
    raw: Optional[Dict[str, Any]],
    *,
    bootloader_elf: Optional[str] = None,
    profile_path: Optional[Path] = None,
) -> Optional[HeuristicConfig]:
    """Parse the optional heuristic sub-config from fault_sweep."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.heuristic: expected mapping")
    critical_regions_raw = raw.get("critical_regions", [])
    if not isinstance(critical_regions_raw, list):
        raise ProfileError("fault_sweep.heuristic.critical_regions: expected list")
    critical_regions: List[Tuple[int, int]] = []
    for i, region in enumerate(critical_regions_raw):
        ctx = "fault_sweep.heuristic.critical_regions[{}]".format(i)
        if not isinstance(region, dict):
            raise ProfileError("{}: expected mapping with start/end or symbol".format(ctx))
        has_symbol = "symbol" in region
        has_start = "start" in region
        has_end = "end" in region
        if has_symbol:
            if has_start or has_end:
                raise ProfileError("{}: use either symbol or start/end, not both".format(ctx))
            symbol_query = str(_require(region, "symbol", ctx)).strip()
            if not symbol_query:
                raise ProfileError("{}.symbol: expected non-empty string".format(ctx))
            critical_regions.extend(
                _resolve_instruction_skip_symbol_targets(
                    symbol_query,
                    bootloader_elf=bootloader_elf,
                    profile_path=profile_path,
                    skip_count=1,
                    ctx="{}.symbol".format(ctx),
                )
            )
            continue
        start = _parse_int(_require(region, "start", ctx), "{}.start".format(ctx))
        end = _parse_int(_require(region, "end", ctx), "{}.end".format(ctx))
        critical_regions.append((start, end))
    try:
        return HeuristicConfig(
            tier2_step=_parse_int(
                raw["tier2_step"] if "tier2_step" in raw else 3,
                "fault_sweep.heuristic.tier2_step",
            ),
            tier3_step=_parse_int(
                raw["tier3_step"] if "tier3_step" in raw else 100,
                "fault_sweep.heuristic.tier3_step",
            ),
            discontinuity_window=_parse_int(
                raw["discontinuity_window"] if "discontinuity_window" in raw else 3,
                "fault_sweep.heuristic.discontinuity_window",
            ),
            target_points=(
                _parse_int(raw["target_points"], "fault_sweep.heuristic.target_points")
                if "target_points" in raw
                else None
            ),
            preserve_critical_tiers=_parse_bool(
                raw["preserve_critical_tiers"] if "preserve_critical_tiers" in raw else True,
                "fault_sweep.heuristic.preserve_critical_tiers",
            ),
            shard_count=_parse_int(
                raw["shard_count"] if "shard_count" in raw else 1,
                "fault_sweep.heuristic.shard_count",
            ),
            shard_index=_parse_int(
                raw["shard_index"] if "shard_index" in raw else 0,
                "fault_sweep.heuristic.shard_index",
            ),
            random_tail_budget=_parse_int(
                raw["random_tail_budget"] if "random_tail_budget" in raw else 0,
                "fault_sweep.heuristic.random_tail_budget",
            ),
            critical_regions=critical_regions,
        )
    except ValueError as exc:
        raise ProfileError("fault_sweep.{}".format(exc)) from exc


def _check_conditional_fault_sweep_blocks(
    fs: FaultSweepConfig,
    *,
    strict: bool,
) -> None:
    """Refuse a conditional fault_sweep block without its enabler."""
    campaign_lists = {
        "fault_sweep.fault_types", "fault_sweep.phase2_fault.first_fault_types",
        "fault_sweep.phase2_fault.fault_types", "fault_sweep.hook_fault.fault_types",
        "fault_sweep.metadata_fault.fault_types", "fault_sweep.confirm_cycle.fault_types",
    }
    all_types = {ft for key, types, _hook in _configured_fault_type_lists(fs)
                 if key in campaign_lists for ft in types}

    messages: List[str] = []
    if fs.read_fault_config is not None and "read_bit_flip" not in all_types:
        messages.append(
            "read_fault_config is set but 'read_bit_flip' is not in "
            "fault_types. The read fault configuration will have no effect."
        )
    if fs.instruction_skip_config is not None and "instruction_skip" not in all_types:
        messages.append(
            "instruction_skip_config is set but 'instruction_skip' is not in "
            "fault_types. The instruction skip configuration will have no effect."
        )
    if fs.i2c_fault_config is not None and not (all_types & set(I2C_FAULT_TYPE_CODES)):
        messages.append(
            "i2c_fault_config is set but no I2C fault type ({}) is in "
            "fault_types. The I2C fault configuration will have no effect.".format(
                ", ".join(sorted(I2C_FAULT_TYPE_CODES))
            )
        )
    if (fs.i2c_fault_config is not None
            and fs.i2c_fault_config.fault_types_explicit
            and set(fs.i2c_fault_config.fault_types) != set(fs.fault_types) & set(I2C_FAULT_TYPE_CODES)):
        messages.append(
            "fault_sweep.i2c_fault_config.fault_types must match the I2C types in "
            "fault_sweep.fault_types; only fault_sweep.fault_types schedules transactions"
        )
    if getattr(fs, "rc_injection_config_explicit", False) and not (
        all_types & {"rc_injection", "driver_error"}
    ):
        messages.append(
            "rc_injection_config is set but neither 'rc_injection' nor "
            "'driver_error' is in fault_types. The return-code injection "
            "configuration will have no effect."
        )
    if (
        fs.timed_bit_corruption_config is not None
        and "timed_bit_corruption" not in all_types
    ):
        messages.append(
            "timed_bit_corruption_config is set but 'timed_bit_corruption' is "
            "not in fault_types. The timed bit-corruption configuration will "
            "have no effect."
        )
    if (
        getattr(fs, "nvs_corruption_explicit", False)
        and "nvs_corruption" not in all_types
    ):
        messages.append(
            "nvs_corruption is set but 'nvs_corruption' is not in fault_types. "
            "The NVS corruption configuration will have no effect."
        )
    if (
        getattr(fs, "fault_distribution_explicit", False)
        and "bit_corruption" not in all_types
    ):
        messages.append(
            "fault_distribution is set but 'bit_corruption' is not in "
            "fault_types. The fault distribution configuration will have no effect."
        )
    if (
        getattr(fs, "max_heuristic_points_explicit", False)
        and fs.sweep_strategy != "heuristic"
    ):
        messages.append(
            "fault_sweep.max_heuristic_points is only valid when "
            "fault_sweep.sweep_strategy is 'heuristic'"
        )

    if messages:
        raise ProfileError("; ".join(messages))


def _check_fault_options(fs: FaultSweepConfig, *, strict: bool = False) -> None:
    """Refuse configured options whose enabling fault is absent."""

    if fs.boot_cycle_hook is not None and fs.boot_cycles <= 1:
        raise ProfileError(
            "fault_sweep.boot_cycle_hook requires fault_sweep.boot_cycles >= 2; "
            "the hook will never run with boot_cycles=1"
        )
    for name in ("hook_fault", "confirm_cycle"):
        config = getattr(fs, name)
        if config.enabled and Path(str(fs.boot_cycle_hook or "")).suffix.lower() != ".py":
            raise ProfileError(
                "fault_sweep.{} requires a Python fault_sweep.boot_cycle_hook (.py); "
                "hook {!r} cannot intercept faulted writes".format(name, fs.boot_cycle_hook)
            )
    all_types = {ft for _key, types, _hook in _configured_fault_type_lists(fs) for ft in types}
    if "instruction_skip" in all_types and fs.instruction_skip_config is None:
        raise ProfileError(
            "fault_sweep.fault_types: 'instruction_skip' requires "
            "fault_sweep.instruction_skip_config; no target instructions are configured"
        )
    if fs.verification_probes and "instruction_skip" not in all_types:
        raise ProfileError(
            "fault_sweep.verification_probes requires 'instruction_skip' in fault_types"
        )
    _check_conditional_fault_sweep_blocks(fs, strict=strict)


def _configured_fault_type_lists(fs: FaultSweepConfig):
    """Yield effective fault selections with their profile key and hook context."""
    yield "fault_sweep.fault_types", list(fs.fault_types), False
    for name in ("phase2_fault", "hook_fault", "metadata_fault", "confirm_cycle"):
        config = getattr(fs, name, None)
        if config is None or not config.enabled:
            continue
        prefix = "fault_sweep." + name
        yield prefix + ".fault_types", list(config.fault_types), name in {"hook_fault", "confirm_cycle"}
        if name == "phase2_fault":
            yield prefix + ".first_fault_types", list(config.first_fault_types), False
            for i, (_first, first_type, _second, second_type) in enumerate(config.typed_pairs):
                yield "{}.pairs[{}]".format(prefix, i), [ft for ft in (first_type, second_type) if ft], False
            for i, chain in enumerate(config.chains):
                yield "{}.chains[{}]".format(prefix, i), [ft for _index, ft in chain], False
    for i, (_index, ft) in enumerate(fs.points or ()):
        yield "fault_sweep.points[{}]".format(i), [ft], False
    if fs.multi_fault and fs.multi_fault.enabled:
        for i, types in enumerate(fs.multi_fault.sequence_stage_types):
            if types:
                yield "fault_sweep.multi_fault.sequences[{}]".format(i), list(types), False


def _describe_non_erase_backend(
    parsed: ParsedPlatformRepl,
    flash_backend: Optional[str],
    platform: str,
) -> str:
    """Return a factual description of the platform backend that lacks erase support."""
    name = (flash_backend or "").strip()
    if name.startswith("sysbus."):
        name = name[len("sysbus."):]
    periph = parsed.peripherals.get(name) if name else None
    if periph is not None:
        return "flash_backend {!r} has type '{}' which does not support erase".format(
            flash_backend, periph.short_type
        )
    declared = parsed.peripherals_of_types(SUPPORTED_FLASH_BACKEND_TYPES)
    if declared:
        desc = ", ".join("{} ({})".format(p.name, p.short_type) for p in declared)
        return "platform backend(s) do not support erase: {}".format(desc)
    return "platform '{}' declares no erase-capable backend".format(platform)


def _fault_type_missing_peripheral(
    fault_type: str,
    parsed: ParsedPlatformRepl,
    *,
    platform: str,
    flash_backend: Optional[str],
    nvm_controller: Optional[str],
    otp_peripheral: Optional[str],
    fs: FaultSweepConfig,
    hook_bus: bool = False,
    metadata: bool = False,
    operation_timing: Any = None,
) -> Optional[str]:
    """Return the missing peripheral/capability description if ``fault_type`` cannot run on ``parsed``."""
    selected = flash_backend or ""
    try:
        model = resolve_storage_model(parsed, selected)
    except ValueError as exc:
        return "resolvable flash_backend {!r}: {}".format(selected, exc)
    kind = model.short_type
    if kind == "STM32F4FlashInterceptor":
        return "flash_backend selecting the STM32F4FlashController; STM32F4FlashInterceptor has no fault-arming interface"
    modes = WRITE_FAULT_MODES_BY_MODEL.get(kind)
    if kind == "STM32F4FlashController" and any(
        p.short_type == "STM32F4FlashInterceptor"
        and p.properties.get("controller", "").removeprefix("sysbus.") == model.name
        for p in parsed.peripherals.values()
    ):
        timing = operation_timing if operation_timing is not None else model.properties.get("operationtiming", "off")
        timing_name = str(timing).strip('"').lower().rsplit(".", 1)[-1]
        if timing_name not in {"typical", "maximum", "1", "2"}:
            modes = WRITE_FAULT_MODES_BY_MODEL["STM32F4FlashInterceptor"]
    if kind not in BUNDLED_STORAGE_MODELS:
        if fault_type in {"power_loss", "swap_progress", "security_state_erase"}:
            return None
        if fault_type in {
            "bit_corruption", "silent_write_failure", "write_rejection", "rc_injection",
            "write_disturb", "wear_leveling_corruption", "driver_error",
            "multi_sector_atomicity", "read_bit_flip", "timed_bit_corruption",
        }:
            return unbundled_storage_effect_message(fault_type, selected, model.type_name)
    elif modes is None:
        return "known storage model capabilities for {}".format(kind)
    if metadata:
        if fault_type == "command_drop":
            return "metadata_fault command_drop effect; metadata preload stops as power_loss instead of dropping one command"
        return None
    if hook_bus:
        selected_peripheral = parsed.peripherals[selected.removeprefix("sysbus.")]
        if selected_peripheral.short_type in {"NVMemoryController", "GenericNvmController"}:
            return "hook_fault/confirm_cycle support; the separate-controller run path skips these bus faults"
        return None
    write_modes = {
        "power_loss": 0, "swap_progress": 0, "security_state_erase": 0,
        "bit_corruption": 1, "silent_write_failure": 2, "write_rejection": 3,
        "rc_injection": 3, "write_disturb": 4, "wear_leveling_corruption": 5,
        "driver_error": 6,
    }
    if fault_type in write_modes:
        original = parsed.peripherals.get(selected.removeprefix("sysbus."))
        while original:
            if original.properties.get("aliastarget"):
                return "write-fault arming on NVMemory AliasTarget (FaultAtWordWrite and WriteFaultMode are not forwarded)"
            if original.short_type not in {"NVMemoryController", "GenericNvmController"}:
                break
            original = parsed.peripherals.get(original.properties.get("nvm", "").removeprefix("sysbus."))
        if modes is None or write_modes[fault_type] not in modes:
            return "{} write effect (WriteFaultMode {})".format(kind, write_modes[fault_type])
    if fault_type in {"read_bit_flip", "timed_bit_corruption"}:
        if kind not in READ_FAULT_MODELS:
            return "CPU/bus read interception; {} does not implement {}".format(kind, fault_type)
        if fault_type == "read_bit_flip" and kind in {"SPINORFlash", "I2CEEPROM"}:
            return "read-fault runner support for {} (fast backend does not arm read faults)".format(kind)
        original = parsed.peripherals.get(selected.removeprefix("sysbus."))
        while original:
            if original.properties.get("aliastarget"):
                return "read-fault arming on NVMemory AliasTarget (read-fault properties are not forwarded)"
            if original.short_type not in {"NVMemoryController", "GenericNvmController"}:
                break
            original = parsed.peripherals.get(original.properties.get("nvm", "").removeprefix("sysbus."))
    if fault_type in {"interrupted_erase", "multi_sector_atomicity"}:
        erase_mode = 0 if fault_type == "interrupted_erase" else 1
        if erase_mode not in ERASE_FAULT_MODES_BY_MODEL.get(kind, (0,)):
            return "{} erase effect (EraseFaultMode {} is not implemented)".format(kind, erase_mode)

    if fault_type in OTP_FAULT_TYPE_CODES:
        if otp_peripheral:
            otp_name = otp_peripheral.strip()
            if otp_name.startswith("sysbus."):
                otp_name = otp_name[len("sysbus."):]
            p = parsed.peripherals.get(otp_name)
            if p is not None and p.short_type == "OTPMemory":
                return None
        return "otp_peripheral selecting an OTPMemory peripheral"

    if fault_type in I2C_FAULT_TYPE_CODES:
        config = fs.i2c_fault_config
        proxy_name = config.peripheral_name.removeprefix("sysbus.") if config else ""
        proxy = parsed.peripherals.get(proxy_name)
        if proxy is not None and proxy.short_type == "I2CFaultProxy":
            return None
        return "fault_sweep.i2c_fault_config.peripheral_name selecting an I2CFaultProxy peripheral"

    if fault_type == "command_drop":
        if nvm_controller:
            ctrl_name = nvm_controller.strip()
            if ctrl_name.startswith("sysbus."):
                ctrl_name = ctrl_name[len("sysbus."):]
            p = parsed.peripherals.get(ctrl_name)
            if p is not None and p.short_type == "GenericNvmController":
                return None
        return "nvm_controller selecting a GenericNvmController peripheral"

    if fault_type in {"interrupted_erase", "multi_sector_atomicity"}:
        if (
            getattr(fs, "include_erase_fault_points", False)
            and getattr(fs, "include_erase_fault_points_explicit", False)
        ):
            return None
        if backend_supports_erase(parsed, flash_backend, platform):
            return None
        return "erase-capable flash backend ({})".format(
            _describe_non_erase_backend(parsed, flash_backend, platform)
        )

    return None


def check_fault_platform_compatibility(
    fs: FaultSweepConfig,
    parsed: ParsedPlatformRepl,
    *,
    platform: str,
    flash_backend: Optional[str] = None,
    nvm_controller: Optional[str] = None,
    otp_peripheral: Optional[str] = None,
    has_other_campaigns: bool = False,
    emit_warning: bool = True,
    profile_path: Optional[Path] = None,
    field_sources: Optional[Mapping[str, Path]] = None,
    operation_timing: Any = None,
) -> List[Dict[str, str]]:
    """Refuse every fault whose effect is absent from the selected model."""
    if not parsed.peripherals:
        raise ProfileError(
            "platform {!r}: cannot resolve storage model for flash_backend {!r}; "
            "unresolved platform descriptions: {}".format(
                platform, flash_backend, ", ".join(parsed.unresolved_usings) or "no peripheral declarations"
            )
        )
    backend_name = (flash_backend or "").removeprefix("sysbus.")
    if backend_name not in parsed.peripherals:
        candidates = sorted(parsed.peripherals)
        matches = difflib.get_close_matches(backend_name, candidates, n=1, cutoff=0.6)
        hint = "; did you mean {!r}?".format(matches[0]) if matches else ""
        raise ProfileError("flash_backend: {} on platform {!r}{}; declared peripherals: {}".format(
            "required" if not backend_name else "peripheral {!r} was not found".format(flash_backend),
            platform, hint, ", ".join(candidates)))
    for field_path, configured, hook in _configured_fault_type_lists(fs):
        for ft in configured:
            if field_path.startswith("fault_sweep.multi_fault.sequences") and ft not in MULTI_FAULT_STAGE_FAULT_TYPES:
                missing = "multi_fault.sequences stage support; this fault type cannot be armed as a sequence stage"
            elif field_path.startswith("fault_sweep.points[") and ft in {
                "instruction_skip", "timed_bit_corruption", "nvs_corruption",
            }:
                missing = "an encoded address or variant payload; fault_sweep.points supplies only operation indices"
            else:
                missing = _fault_type_missing_peripheral(
                    ft, parsed, platform=platform, flash_backend=flash_backend,
                    nvm_controller=nvm_controller, otp_peripheral=otp_peripheral,
                    fs=fs, hook_bus=hook,
                    metadata=(field_path == "fault_sweep.metadata_fault.fault_types"),
                    operation_timing=operation_timing,
                )
            if missing is not None:
                try:
                    model_name = resolve_storage_model(parsed, flash_backend or "").type_name
                except ValueError as exc:
                    model_name = "unresolved ({})".format(exc)
                locations = []
                if profile_path is not None:
                    for key in (field_path, "flash_backend", "platform"):
                        source_key = re.sub(r"\[\d+\]", "", key)
                        source = (field_sources or {}).get(source_key, profile_path)
                        locations.append("{} in '{}'".format(key, source))
                raise ProfileError(
                    "{}: fault_type {!r} cannot be injected: requires {}; "
                    "flash_backend {!r} selects model '{}' on platform '{}'{}".format(
                        field_path, ft, missing, flash_backend, model_name, platform,
                        "; selected by " + ", ".join(locations) if locations else "",
                    )
                )
    selections = [("nvm_controller", nvm_controller), ("otp_peripheral", otp_peripheral)]
    if fs.i2c_fault_config is not None:
        selections.append(("fault_sweep.i2c_fault_config.peripheral_name", fs.i2c_fault_config.peripheral_name))
    for key, selected in selections:
        if selected and selected.removeprefix("sysbus.") not in parsed.peripherals:
            raise ProfileError("{}: selected peripheral {!r} is not declared in the resolved part "
                               "of platform {!r}; unresolved includes: {}".format(
                                   key, selected, platform, ", ".join(parsed.unresolved_usings) or "none"))
    return []


def validate_runtime_observation_compat(
    profile: ProfileConfig, evaluation_mode: Optional[str] = None,
) -> None:
    """Refuse observations that the selected runtime path does not collect."""
    fs = profile.fault_sweep
    mode = evaluation_mode or fs.evaluation_mode
    if mode != "execute":
        if profile.memory.write_granularity not in (4, 8):
            raise ProfileError(
                "memory.write_granularity {} is not supported with evaluation_mode {!r}; "
                "state copies require 4 or 8 bytes".format(profile.memory.write_granularity, mode)
            )
        for key, configured in (
            ("fault_sweep.metadata_delta", bool(fs.metadata_delta.enabled and fs.metadata_delta.fields)),
            ("fault_sweep.confirm_cycle", fs.confirm_cycle.enabled),
            ("fault_sweep.function_return_probes", bool(fs.function_return_probes)),
        ):
            if configured:
                raise ProfileError("{} is not supported with evaluation_mode {!r}".format(key, mode))
    if (
        fs.confirm_cycle.enabled
        and "nvm_ctrl" in str(profile.flash_backend).lower()
        and not _is_mram_backend(
            profile.platform, profile.flash_backend, profile.extra_peripherals,
            profile_path=profile.profile_path,
        )
    ):
        raise ProfileError(
            "fault_sweep.confirm_cycle is not supported with the slow nvm_ctrl backend"
        )
    if not (fs.metadata_delta.enabled and fs.metadata_delta.fields):
        return
    if fs.mode != "runtime":
        raise ProfileError("fault_sweep.metadata_delta is not supported with fault_sweep.mode {!r}; "
                           "metadata deltas require runtime execute boots".format(fs.mode))
    unsupported = sorted(set(fs.fault_types) & {
        "instruction_skip", "read_bit_flip", "reset_at_time",
        "timed_bit_corruption", "nvs_corruption",
    })
    unsupported.extend(
        "fault_sweep." + name for name in (
            "phase2_fault", "hook_fault", "confirm_cycle", "metadata_fault",
            "multi_fault", "marginal_operations",
        ) if getattr(getattr(fs, name), "enabled", False)
    )
    if unsupported:
        raise ProfileError(
            "fault_sweep.metadata_delta is not supported with {}: "
            "these paths do not collect metadata deltas".format(", ".join(unsupported))
        )


def _validate_component_runtime_inputs(
    profile: ProfileConfig,
    repo_root: Path,
    *,
    ctx_prefix: str = "",
) -> List[Dict[str, str]]:
    """Validate input paths, .repl flash_backend/memory regions, and fault-type compatibility."""
    global _ACTIVE_REQUIRES_BUILD
    prev_requires_build = _ACTIVE_REQUIRES_BUILD
    _ACTIVE_REQUIRES_BUILD = getattr(profile, "requires_build", None)
    try:
        return _validate_component_runtime_inputs_inner(
            profile, repo_root, ctx_prefix=ctx_prefix
        )
    finally:
        _ACTIVE_REQUIRES_BUILD = prev_requires_build


def _refuse_reset_fill_matching_success_marker(
    profile: "ProfileConfig", repo_root: Path
) -> None:
    """Refuse reset contents that write bytes of a success marker's expected value.

    A marker in volatile memory is evidence that firmware ran only while the
    reset before the boot cannot produce its value. A filled region that
    covers the marker in whole or in part is refused when every marker byte
    it writes equals the expected byte: the bytes it does not write keep
    whatever an earlier boot left there.
    """
    regions = list(profile.memory.volatile_regions)
    if not any(region.has_reset_contents for region in regions):
        return
    criteria_sets = [("success_criteria", profile.success_criteria)]
    for phase_index, phase in enumerate(profile.update_sequence or []):
        criteria_sets.append(
            (
                "update_sequence[{}].success_criteria".format(phase_index),
                phase.success_criteria,
            )
        )
    images: Dict[int, bytes] = {}
    for context, criteria in criteria_sets:
        address = getattr(criteria, "marker_address", None)
        value = getattr(criteria, "marker_value", None)
        if address is None or value is None:
            continue
        expected = (int(value) & 0xFFFFFFFF).to_bytes(4, "little")
        written = []
        for marker_offset in range(4):
            byte_address = int(address) + marker_offset
            for index, region in enumerate(regions):
                offset = byte_address - int(region.base)
                if not 0 <= offset < int(region.size):
                    continue
                if index not in images:
                    images[index] = profile.volatile_region_fill_data(repo_root, index) or b""
                image = images[index]
                if region.has_reset_contents:
                    reset_byte = (
                        image[offset] if offset < len(image)
                        else int(region.power_loss_fill or 0) & 0xFF
                    )
                    written.append((index, reset_byte == expected[marker_offset]))
                break
        if written and all(matches for _index, matches in written):
            raise ProfileError(
                "memory.volatile_regions[{}]: the reset contents at 0x{:08X} write "
                "{} byte(s) of {}.marker_value 0x{:08X}, so a reset alone would "
                "satisfy the marker".format(
                    written[0][0],
                    int(address),
                    len(written),
                    context,
                    int(value) & 0xFFFFFFFF,
                )
            )


def _validate_component_runtime_inputs_inner(
    profile: ProfileConfig,
    repo_root: Path,
    *,
    ctx_prefix: str = "",
) -> List[Dict[str, str]]:
    """Validate input paths, .repl flash_backend/memory regions, and fault-type compatibility."""
    def _ctx(name: str) -> str:
        return "{}.{}".format(ctx_prefix, name) if ctx_prefix else name

    field_sources = getattr(profile, "_input_field_sources", None)
    value_sources = getattr(profile, "_input_value_sources", None)

    def _resolve_req(raw_value: str, name: str) -> Path:
        return _resolve_existing_profile_path(
            profile._raw_input_path(raw_value),
            repo_root=repo_root,
            profile_path=profile.profile_path,
            ctx=_ctx(name),
            field_sources=field_sources,
            value_sources=value_sources,
            source_field=name,
        )

    resolved_platform = _resolve_req(profile.platform, "platform")
    _resolve_req(profile.bootloader_elf, "bootloader.elf")
    if profile.symbols_elf:
        _resolve_req(profile.symbols_elf, "symbols_elf")
    if profile.firmware_elf:
        _resolve_req(profile.firmware_elf, "firmware_elf")
    for slot_name, image_path in profile.images.items():
        _resolve_req(image_path, "images.{}".format(slot_name))
    if profile.setup_script:
        _resolve_req(profile.setup_script, "setup_script")
    if profile.state_probe is not None and profile.state_probe.script:
        _resolve_req(profile.state_probe.script, "state_probe.script")
    resolved_extras: List[Path] = []
    for index, extra_path in enumerate(profile.extra_peripherals or ()):
        resolved_extras.append(
            _resolve_req(extra_path, "extra_peripherals[{}]".format(index))
        )
    if profile.nvs_region is not None and profile.nvs_region.snapshot:
        _resolve_req(profile.nvs_region.snapshot, "nvs_region.snapshot")
    for index, region in enumerate(profile.memory.volatile_regions):
        if region.fill_file:
            _resolve_req(
                region.fill_file,
                "memory.volatile_regions[{}].fill_file".format(index),
            )
            profile.volatile_region_fill_data(repo_root, index)
    _refuse_reset_fill_matching_success_marker(profile, repo_root)
    if profile.residual_image is not None and profile.residual_image.prior_image:
        _resolve_req(profile.residual_image.prior_image, "residual_image.prior_image")
    ps = profile.fault_sweep.partial_staging
    if ps is not None:
        ps_enabled = (
            ps.get("enabled", True)
            if isinstance(ps, dict)
            else getattr(ps, "enabled", False)
        )
        ps_staging_image = (
            ps.get("staging_image")
            if isinstance(ps, dict)
            else getattr(ps, "staging_image", None)
        )
        if ps_enabled and ps_staging_image:
            _resolve_req(ps_staging_image, "fault_sweep.partial_staging.staging_image")
    for index, phase in enumerate(profile.update_sequence):
        for slot_name, image_path in phase.images.items():
            _resolve_req(
                image_path,
                "update_sequence[{}].images.{}".format(index, slot_name),
            )
        if phase.setup_script:
            _resolve_req(
                phase.setup_script,
                "update_sequence[{}].setup_script".format(index),
            )
    for index, state in enumerate(profile.initial_states):
        if state.setup_script:
            _resolve_req(
                state.setup_script,
                "initial_states[{}].setup_script".format(index),
            )

    parsed = parse_platform_repl(resolved_platform, repo_root)
    supported_types = set(SUPPORTED_FLASH_BACKEND_TYPES) | extra_fault_backend_types(resolved_extras)
    supported_backends = parsed.peripherals_of_types(supported_types)
    supported_desc = (
        ", ".join("{} ({})".format(p.name, p.short_type) for p in supported_backends)
        if supported_backends
        else "none declared"
    )

    if not profile.flash_backend and not parsed.has_unresolved_using and supported_backends:
        raise ProfileError(
            "{}: required on platform '{}' (supported fault-backend peripherals "
            "on this platform: {})".format(
                _ctx("flash_backend"),
                profile.platform,
                supported_desc,
            )
        )
    if profile.flash_backend:
        fb_raw = profile.flash_backend.strip()
        fb_name = fb_raw[len("sysbus."):] if fb_raw.startswith("sysbus.") else fb_raw
        periph = parsed.peripherals.get(fb_name)
        if periph is not None:
            if periph.short_type not in supported_types:
                raise ProfileError(
                    "{}: peripheral {!r} on platform '{}' has type '{}', which is not a "
                    "supported fault-injection backend. Supported fault-backend peripherals "
                    "on this platform: {}".format(
                        _ctx("flash_backend"),
                        profile.flash_backend,
                        profile.platform,
                        periph.type_name,
                        supported_desc,
                    )
                )
        elif not parsed.has_unresolved_using:
            candidates = sorted(parsed.peripherals)
            matches = difflib.get_close_matches(fb_name, candidates, n=1, cutoff=0.6)
            hint = "; did you mean '{}'?".format(matches[0]) if matches else ""
            raise ProfileError(
                "{}: peripheral {!r} was not found on platform '{}'{} "
                "(supported fault-backend peripherals on this platform: {})".format(
                    _ctx("flash_backend"),
                    profile.flash_backend,
                    profile.platform,
                    hint,
                    supported_desc,
                )
            )

    if profile.memory.erase_fill is not None and profile.flash_backend:
        repl_erase_fill = backend_erase_fill(parsed, profile.flash_backend)
        declared_erase_fill = int(profile.memory.erase_fill) & 0xFF
        if repl_erase_fill is not None and declared_erase_fill != repl_erase_fill:
            raise ProfileError(
                "{}: memory.erase_fill (0x{:02X}) disagrees with platform backend {!r} "
                "EraseFill (0x{:02X}) on platform '{}'".format(
                    _ctx("memory.erase_fill"),
                    declared_erase_fill,
                    profile.flash_backend,
                    repl_erase_fill,
                    profile.platform,
                )
            )

    if profile.nvm_controller and not parsed.has_unresolved_using:
        ctrl_raw = profile.nvm_controller.strip()
        ctrl_name = ctrl_raw[len("sysbus."):] if ctrl_raw.startswith("sysbus.") else ctrl_raw
        if ctrl_name not in parsed.peripherals:
            matches = difflib.get_close_matches(ctrl_name, sorted(parsed.peripherals), n=1, cutoff=0.6)
            hint = "; did you mean '{}'?".format(matches[0]) if matches else ""
            raise ProfileError(
                "{}: peripheral {!r} was not found on platform '{}'{}".format(
                    _ctx("nvm_controller"),
                    profile.nvm_controller,
                    profile.platform,
                    hint,
                )
            )

    if profile.otp_peripheral and not parsed.has_unresolved_using:
        otp_raw = profile.otp_peripheral.strip()
        otp_name = otp_raw[len("sysbus."):] if otp_raw.startswith("sysbus.") else otp_raw
        otp_periph = parsed.peripherals.get(otp_name)
        if otp_periph is None:
            matches = difflib.get_close_matches(otp_name, sorted(parsed.peripherals), n=1, cutoff=0.6)
            hint = "; did you mean '{}'?".format(matches[0]) if matches else ""
            raise ProfileError(
                "{}: peripheral {!r} was not found on platform '{}'{}".format(
                    _ctx("otp_peripheral"),
                    profile.otp_peripheral,
                    profile.platform,
                    hint,
                )
            )
        if otp_periph.short_type != "OTPMemory":
            raise ProfileError(
                "{}: peripheral {!r} on platform '{}' has type '{}', expected OTPMemory".format(
                    _ctx("otp_peripheral"),
                    profile.otp_peripheral,
                    profile.platform,
                    otp_periph.type_name,
                )
            )

    if not parsed.has_unresolved_using and parsed.memory_regions:
        for slot_name, slot in profile.memory.slots.items():
            if not parsed.covers_range(slot.base, slot.size):
                regions_str = ", ".join(
                    "[0x{:X}, 0x{:X})".format(start, end)
                    for start, end in parsed.memory_regions
                )
                raise ProfileError(
                    "{}: slot {!r} [0x{:X}, 0x{:X}) lies outside every memory region "
                    "of platform '{}' (platform memory regions: {})".format(
                        _ctx("memory.slots.{}".format(slot_name)),
                        slot_name,
                        slot.base,
                        slot.base + slot.size,
                        profile.platform,
                        regions_str,
                    )
                )

    has_other_campaigns = bool(
        (profile.state_fuzzer and profile.state_fuzzer.enabled)
        or profile.boundary_campaigns
    )
    return check_fault_platform_compatibility(
        profile.fault_sweep,
        parsed,
        platform=profile.platform,
        flash_backend=profile.flash_backend,
        nvm_controller=profile.nvm_controller,
        otp_peripheral=profile.otp_peripheral,
        has_other_campaigns=has_other_campaigns,
        emit_warning=False,
        operation_timing=_effective_operation_timing(profile, parsed),
    )


def _effective_operation_timing(profile: ProfileConfig, parsed: ParsedPlatformRepl) -> Any:
    name = str(profile.flash_backend or "").removeprefix("sysbus.")
    selected = parsed.peripherals.get(name)
    timing = selected.properties.get("operationtiming", "off") if selected else "off"
    for peripheral_name, properties in profile.machine_properties.items():
        if peripheral_name.removeprefix("sysbus.") == name:
            for key, value in properties.items():
                if key == "OperationTiming":
                    timing = value
    return profile.memory.flash_timing or timing


def _validate_instruction_skip_stall_budget(profile, parsed, stall_timeout_s=None):
    fs = profile.fault_sweep
    if "instruction_skip" not in fs.fault_types:
        return
    stall = fs.progress_stall_timeout_s if stall_timeout_s is None else stall_timeout_s
    stall = 20.0 if stall is None else float(stall)
    cpu = parsed.peripherals.get("cpu")
    rate = cpu.properties.get("performanceinmips") if cpu else None
    for name, properties in profile.machine_properties.items():
        if name.removeprefix("sysbus.") == "cpu":
            rate = properties.get("PerformanceInMips", rate)
    # A platform default or a rate assigned by setup is resolved on the CPU
    # before the first instruction-skip point instead of guessing it here.
    if rate is None:
        return
    try:
        mips = float(rate)
    except (TypeError, ValueError):
        return
    from instruction_budget import resolve_instruction_limit
    timing = str(_effective_operation_timing(profile, parsed) or '').strip().lower()
    ceiling = resolve_instruction_limit(fs.max_step_limit or 0, fs.run_duration, mips, timing)['value']
    if mips > 0 and stall > 0 and ceiling <= stall * mips * 1000000:
        raise ProfileError(
            "instruction_skip: fault_sweep.max_step_limit={} must exceed "
            "fault_sweep.progress_stall_timeout_s={} at CPU PerformanceInMips={}".format(
                ceiling, stall, mips
            )
        )


def validate_effective_fault_settings(profile: ProfileConfig, repo_root: Path | str,
                                      *, evaluation_mode: Optional[str] = None,
                                      progress_stall_timeout_s: Optional[float] = None) -> None:
    """Validate effective selections after inheritance, phase and CLI overrides."""
    root = Path(repo_root)
    if profile.is_multi_component:
        for component in profile.multi_component.components:
            validate_effective_fault_settings(component.to_profile_config(profile), root,
                                              evaluation_mode=evaluation_mode,
                                              progress_stall_timeout_s=progress_stall_timeout_s)
        return
    if profile.fault_sweep.metadata_delta.enabled and profile.fault_sweep.metadata_delta.fields:
        validate_runtime_observation_compat(profile, evaluation_mode)
    repl = _resolve_profile_input_path(profile.platform, repo_root=root,
                                       profile_path=profile.profile_path)
    if not repl.is_file():
        raise ProfileError(
            "platform {!r}: cannot resolve platform description (file not found) for flash_backend {!r}".format(
                profile.platform, profile.flash_backend
            )
        )
    parsed = parse_platform_repl(repl, root)
    profile._resolve_page_size(root, parsed)
    if profile.fault_sweep.partial_staging is not None:
        from partial_staging import parse_partial_staging_config

        ps_images: Dict[str, str] = dict(profile.images)
        for phase in profile.update_sequence:
            ps_images.update(phase.images)
            ps_images.update(phase.start_images)
        try:
            parse_partial_staging_config(
                profile.fault_sweep.partial_staging,
                ps_images,
                profile.memory.slots,
                sector_size=profile.memory.page_size,
            )
        except (ValueError, TypeError) as exc:
            raise ProfileError("fault_sweep.{}".format(exc)) from exc
    _validate_instruction_skip_stall_budget(profile, parsed, progress_stall_timeout_s)
    for i, phase in enumerate(profile.update_sequence):
        for ft in phase.fault_types if phase.fault_injection else ():
            missing = _fault_type_missing_peripheral(
                ft, parsed, platform=profile.platform, flash_backend=profile.flash_backend,
                nvm_controller=profile.nvm_controller, otp_peripheral=profile.otp_peripheral,
                fs=profile.fault_sweep,
                operation_timing=_effective_operation_timing(profile, parsed),
            )
            if missing:
                try:
                    model_name = resolve_storage_model(parsed, profile.flash_backend or "").type_name
                except ValueError as exc:
                    model_name = "unresolved ({})".format(exc)
                sources = getattr(profile, "_input_field_sources", None) or {}
                key = "update_sequence[{}].fault_types".format(i)
                raise ProfileError(
                    "{}: fault_type {!r} requires {}; flash_backend {!r} selects model '{}' "
                    "on platform {!r}; selected by {} in '{}', flash_backend in '{}', "
                    "platform in '{}'".format(
                        key, ft, missing, profile.flash_backend, model_name, profile.platform,
                        key, sources.get(key, sources.get("update_sequence", profile.profile_path)),
                        sources.get("flash_backend", profile.profile_path),
                        sources.get("platform", profile.profile_path),
                    )
                )

    check_fault_platform_compatibility(
        profile.fault_sweep, parsed, platform=profile.platform,
        flash_backend=profile.flash_backend, nvm_controller=profile.nvm_controller,
        otp_peripheral=profile.otp_peripheral,
        profile_path=profile.profile_path,
        field_sources=getattr(profile, "_input_field_sources", None),
        operation_timing=_effective_operation_timing(profile, parsed),
    )
    _check_fault_options(profile.fault_sweep)
    mode = evaluation_mode or profile.fault_sweep.evaluation_mode
    if profile.success_criteria.image_hash and mode != "execute":
        raise ProfileError(
            "success_criteria.image_hash requires fault_sweep.evaluation_mode 'execute'; "
            "evaluation_mode {!r} does not evaluate image digests".format(mode)
        )


def validate_profile_runtime_inputs(
    profile: ProfileConfig,
    repo_root: Path | str,
    *,
    evaluation_mode: Optional[str] = None,
) -> List[Dict[str, str]]:
    """Validate all runtime input paths, platform .repl backend/memory, and fault compatibility."""
    root = Path(repo_root)
    validate_effective_fault_settings(profile, root)
    if profile.is_multi_component:
        dropped: List[Dict[str, str]] = []
        for component in profile.multi_component.components:
            comp_profile = component.to_profile_config(profile)
            validate_runtime_observation_compat(
                comp_profile, comp_profile.fault_sweep.evaluation_mode or evaluation_mode,
            )
            comp_dropped = _validate_component_runtime_inputs(
                comp_profile,
                root,
                ctx_prefix="multi_component.{}".format(component.name),
            )
            dropped.extend(comp_dropped)
        profile.dropped_fault_types = dropped
        return dropped
    validate_runtime_observation_compat(profile, evaluation_mode)
    dropped = _validate_component_runtime_inputs(profile, root)
    profile.dropped_fault_types = dropped
    return dropped


def _resolve_boundary_symbol(
    symbol: Any,
    *,
    symbol_elf: Optional[str],
    profile_path: Optional[Path],
    field: str,
) -> Tuple[str, int]:
    if not isinstance(symbol, str) or not symbol.strip():
        raise ProfileError("{}: expected a non-empty symbol name".format(field))
    if not symbol_elf:
        raise ProfileError("{}: symbol resolution requires bootloader.elf".format(field))
    elf_path = _resolve_existing_profile_path(
        symbol_elf, profile_path=profile_path, ctx=field
    )
    from elf_symbols import read_elf_symbols, SymbolError

    name = symbol.strip()
    try:
        with _open_symbol_elf(elf_path) as handle:
            source = read_elf_symbols(elf_path, contents=handle.read())
        matches = [entry for entry in source['symbols'] if entry['name'] == name]
    except (OSError, SymbolError) as exc:
        raise ProfileError('{}: symbol {!r}: {}'.format(field, name, exc)) from exc
    if not matches:
        raise ProfileError("{}: symbol {!r} not found in '{}'".format(field, name, elf_path))
    if len(matches) != 1:
        raise ProfileError(
            "{}: symbol {!r} is duplicated in '{}'".format(field, name, elf_path)
        )
    return name, int(matches[0]["address"]) & ~1


def _parse_calibration_stop(
    raw: Any,
    *,
    symbol_elf: Optional[str] = None,
    profile_path: Optional[Path] = None,
) -> CalibrationStopConfig:
    if raw is None:
        return CalibrationStopConfig()
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.calibration_stop: expected mapping")
    unknown = sorted(set(raw) - {"address", "symbol", "success_criteria"})
    if unknown:
        raise ProfileError(
            "fault_sweep.calibration_stop: unknown field(s): {}".format(
                ", ".join(map(str, unknown))
            )
        )
    if "address" in raw and "symbol" in raw:
        raise ProfileError(
            "fault_sweep.calibration_stop: use either address or symbol, not both"
        )
    address = None
    symbol = None
    if "address" in raw:
        address = _parse_int(
            raw.get("address"),
            "fault_sweep.calibration_stop.address",
        )
    elif "symbol" in raw:
        symbol, address = _resolve_boundary_symbol(
            raw.get("symbol"),
            symbol_elf=symbol_elf,
            profile_path=profile_path,
            field="fault_sweep.calibration_stop.symbol",
        )
    success_criteria = _parse_bool(
        raw.get("success_criteria", False),
        "fault_sweep.calibration_stop.success_criteria",
    )
    config = CalibrationStopConfig(
        address=address,
        symbol=symbol,
        success_criteria=success_criteria,
    )
    if not config.enabled:
        raise ProfileError(
            "fault_sweep.calibration_stop must configure address and/or success_criteria: true"
        )
    return config


def _parse_fault_handler_early_stop(raw: Any) -> Dict[str, Any]:
    if raw is None or raw is False:
        return {"mode": "off", "symbols": [], "addresses": []}
    if raw is True:
        return {"mode": "self_branch", "symbols": [], "addresses": []}
    if isinstance(raw, str):
        mode = raw.strip().lower()
        if mode in ("off", "false", "none"):
            return {"mode": "off", "symbols": [], "addresses": []}
        if mode in ("self_branch", "any"):
            return {"mode": mode, "symbols": [], "addresses": []}
        raise ProfileError(
            "fault_sweep.fault_handler_early_stop: expected boolean, 'off', "
            "'self_branch', 'any', or a mapping, got {!r}".format(raw)
        )
    if not isinstance(raw, dict):
        raise ProfileError(
            "fault_sweep.fault_handler_early_stop: expected boolean, string, or mapping"
        )
    if not raw:
        raise ProfileError(
            "fault_sweep.fault_handler_early_stop: mapping must specify at least one field "
            "(use true/'self_branch' or false/'off')"
        )
    allowed = {"mode", "symbols", "addresses"}
    unknown = set(raw.keys()) - allowed
    if unknown:
        raise ProfileError(
            "fault_sweep.fault_handler_early_stop: unknown key(s): {}".format(
                ", ".join(sorted(unknown))
            )
        )
    mode_raw = raw.get("mode", "self_branch")
    if isinstance(mode_raw, bool):
        mode = "self_branch" if mode_raw else "off"
    elif isinstance(mode_raw, str):
        mode = mode_raw.strip().lower()
    else:
        raise ProfileError(
            "fault_sweep.fault_handler_early_stop.mode: expected 'off', 'self_branch', or 'any'"
        )
    if mode not in ("off", "self_branch", "any"):
        raise ProfileError(
            "fault_sweep.fault_handler_early_stop.mode: expected 'off', 'self_branch', or 'any', got {!r}".format(
                mode_raw
            )
        )
    symbols_raw = raw.get("symbols") or []
    if not isinstance(symbols_raw, list) or any(
        not isinstance(item, str) or not item.strip() for item in symbols_raw
    ):
        raise ProfileError(
            "fault_sweep.fault_handler_early_stop.symbols: expected list of non-empty strings"
        )
    symbols = [item.strip() for item in symbols_raw]
    addresses_raw = raw.get("addresses") or []
    if not isinstance(addresses_raw, list):
        raise ProfileError(
            "fault_sweep.fault_handler_early_stop.addresses: expected list of addresses"
        )
    addresses = [
        _parse_int(item, "fault_sweep.fault_handler_early_stop.addresses[{}]".format(idx)) & ~1
        for idx, item in enumerate(addresses_raw)
    ]
    return {"mode": mode, "symbols": symbols, "addresses": addresses}


def _parse_stimulus_early_stop(raw: Any) -> Dict[str, Any]:
    if raw is None or raw is False:
        return {"mode": "off", "settle_s": 0.0}
    if raw is True:
        return {"mode": "immediate", "settle_s": 0.0}
    if isinstance(raw, str):
        mode = raw.strip().lower()
        if mode in ("off", "false", "none"):
            return {"mode": "off", "settle_s": 0.0}
        if mode in ("immediate", "halt"):
            return {"mode": "immediate", "settle_s": 0.0}
        if mode == "slice":
            return {"mode": "slice", "settle_s": 0.0}
        raise ProfileError(
            "fault_sweep.stimulus_early_stop: expected boolean, 'off', "
            "'slice', 'immediate', or a mapping, got {!r}".format(raw)
        )
    if not isinstance(raw, dict):
        raise ProfileError(
            "fault_sweep.stimulus_early_stop: expected boolean, string, or mapping"
        )
    if not raw:
        raise ProfileError(
            "fault_sweep.stimulus_early_stop: mapping must specify at least one field "
            "(use true/'immediate' or false/'off')"
        )
    allowed = {"mode", "settle_s", "response_timeout_s"}
    unknown = set(raw.keys()) - allowed
    if unknown:
        raise ProfileError(
            "fault_sweep.stimulus_early_stop: unknown key(s): {}".format(
                ", ".join(sorted(unknown))
            )
        )
    mode_raw = raw.get("mode", "immediate")
    if isinstance(mode_raw, bool):
        mode = "immediate" if mode_raw else "off"
    elif isinstance(mode_raw, str):
        mode = mode_raw.strip().lower()
        if mode == "halt":
            mode = "immediate"
    else:
        raise ProfileError(
            "fault_sweep.stimulus_early_stop.mode: expected 'off', 'slice', or 'immediate'"
        )
    if mode not in ("off", "slice", "immediate"):
        raise ProfileError(
            "fault_sweep.stimulus_early_stop.mode: expected 'off', 'slice', or 'immediate', got {!r}".format(
                mode_raw
            )
        )
    settle_raw = raw.get("settle_s", 0.0)
    if (
        isinstance(settle_raw, bool)
        or not isinstance(settle_raw, (int, float))
        or not math.isfinite(float(settle_raw))
        or float(settle_raw) < 0.0
    ):
        raise ProfileError(
            "fault_sweep.stimulus_early_stop.settle_s: expected non-negative finite number"
        )
    parsed: Dict[str, Any] = {"mode": mode, "settle_s": float(settle_raw)}
    if "response_timeout_s" in raw and raw["response_timeout_s"] is not None:
        timeout_raw = raw["response_timeout_s"]
        if (
            isinstance(timeout_raw, bool)
            or not isinstance(timeout_raw, (int, float))
            or not math.isfinite(float(timeout_raw))
            or float(timeout_raw) <= 0.0
        ):
            raise ProfileError(
                "fault_sweep.stimulus_early_stop.response_timeout_s: expected positive finite number"
            )
        parsed["response_timeout_s"] = float(timeout_raw)
    return parsed


def _is_non_executable_nvm_platform(platform: str) -> bool:
    platform_name = Path(platform).name.lower()
    return (
        ("nvm" in platform_name or "otp" in platform_name)
        and "flash_fast" not in platform_name
        and "hybrid" not in platform_name
        and "external_nvm" not in platform_name
    )


def _parse_evaluation_mode(
    raw: Dict[str, Any], *, default: Optional[str] = None
) -> Optional[str]:
    if "evaluation_mode" not in raw:
        return default
    value = raw["evaluation_mode"]
    if not isinstance(value, str):
        raise ProfileError(
            "fault_sweep.evaluation_mode: expected 'execute' or 'state', got {!r}".format(
                value
            )
        )
    normalized = value.strip().lower()
    if normalized not in ("execute", "state"):
        raise ProfileError(
            "fault_sweep.evaluation_mode: expected 'execute' or 'state', got {!r}".format(
                value
            )
        )
    return normalized


def _parse_writeback_barriers(
    raw_barriers: Any,
    *,
    symbol_source: Optional[str],
    profile_path: Optional[Path],
    resolve_symbols: bool = True,
) -> List[Dict[str, Any]]:
    if raw_barriers is None:
        return []
    if not isinstance(raw_barriers, list):
        raise ProfileError("fault_sweep.writeback.barriers: expected list")
    parsed: List[Dict[str, Any]] = []
    for index, item in enumerate(raw_barriers):
        ctx = "fault_sweep.writeback.barriers[{}]".format(index)
        if not isinstance(item, dict):
            raise ProfileError("{}: expected mapping".format(ctx))
        _reject_unknown_keys(item, _schema_strict_keys("fault_sweep.writeback.barriers[]"), ctx)
        barrier_type: Optional[str] = None
        if "type" in item:
            if not isinstance(item["type"], str) or not item["type"].strip():
                raise ProfileError("{}.type: expected non-empty string".format(ctx))
            barrier_type = item["type"].strip()
        has_addr = "address" in item and item["address"] is not None
        has_sym = "symbol" in item and item["symbol"] is not None
        if "address" in item and item["address"] is None:
            raise ProfileError("{}.address: expected non-negative integer".format(ctx))
        if "symbol" in item and item["symbol"] is None:
            raise ProfileError("{}.symbol: expected non-empty string".format(ctx))
        if has_addr == has_sym:
            raise ProfileError(
                "{}: expected exactly one of 'address' or 'symbol'".format(ctx)
            )
        if has_addr:
            addr = _parse_int(item["address"], ctx + ".address")
            if addr < 0:
                raise ProfileError(
                    "{}.address: expected non-negative integer, got {!r}".format(
                        ctx, item["address"]
                    )
                )
            entry_out: Dict[str, Any] = {"address": addr}
        else:
            sym = item["symbol"]
            if not isinstance(sym, str) or not sym.strip():
                raise ProfileError("{}.symbol: expected non-empty string".format(ctx))
            if resolve_symbols:
                resolved_name, resolved_addr = _resolve_boundary_symbol(
                    sym,
                    symbol_elf=symbol_source,
                    profile_path=profile_path,
                    field=ctx + ".symbol",
                )
                entry_out = {"symbol": resolved_name, "address": resolved_addr}
            else:
                entry_out = {"symbol": sym.strip()}
        if barrier_type is not None:
            entry_out["type"] = barrier_type
        parsed.append(entry_out)
    return parsed


def _parse_fault_sweep(
    raw: Optional[Dict[str, Any]],
    *,
    bootloader_elf: Optional[str] = None,
    symbols_elf: Optional[str] = None,
    profile_path: Optional[Path] = None,
    persistent_ranges: Optional[Sequence[PersistentRangeConfig]] = None,
    default_evaluation_mode: Optional[str] = None,
) -> FaultSweepConfig:
    if raw is None:
        return FaultSweepConfig(evaluation_mode=default_evaluation_mode)
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep: expected mapping")
    removed_keys = {
        "error_on_zero_points_per_kind",
        "fail_on_empty_fault_kind",
        "fail_on_zero_planned_points_per_kind",
        "fail_on_zero_point_fault_kind",
        "require_nonempty_fault_kinds",
        "require_points_per_fault_kind",
    }.intersection(raw)
    if removed_keys:
        raise ProfileError(
            "fault_sweep: unknown field(s): {}".format(
                ", ".join(sorted(removed_keys))
            )
        )
    partial_staging = raw.get("partial_staging")
    if partial_staging is not None:
        if not isinstance(partial_staging, dict):
            raise ProfileError("fault_sweep.partial_staging: expected mapping")
        partial_staging_enabled = _parse_bool(
            partial_staging.get("enabled", True),
            "fault_sweep.partial_staging.enabled",
        )
        if not partial_staging_enabled:
            partial_staging = None
    fault_types = _normalize_fault_types(
        raw.get("fault_types"),
        "fault_sweep.fault_types",
        allow_empty=True,
    )
    eval_mode = _parse_evaluation_mode(raw, default=default_evaluation_mode)
    if "hash_bypass_symbols" in raw:
        raise ProfileError(
            "fault_sweep.hash_bypass_symbols was renamed to "
            "fault_sweep.sweep_hash_bypass_symbols"
        )
    sweep_hash_bypass = None
    if "sweep_hash_bypass_symbols" in raw:
        raw_bypass = raw["sweep_hash_bypass_symbols"]
        if isinstance(raw_bypass, list):
            sweep_hash_bypass = [
                _parse_non_empty_str(
                    item, "fault_sweep.sweep_hash_bypass_symbols[{}]".format(idx)
                )
                for idx, item in enumerate(raw_bypass)
            ]
        elif isinstance(raw_bypass, str) and raw_bypass.strip():
            sweep_hash_bypass = [raw_bypass.strip()]
        else:
            raise ProfileError(
                "fault_sweep.sweep_hash_bypass_symbols: expected list of non-empty symbol strings"
            )
    stall_timeout = None
    if "progress_stall_timeout_s" in raw:
        raw_stall = raw["progress_stall_timeout_s"]
        if isinstance(raw_stall, bool) or raw_stall is None:
            raise ProfileError(
                "fault_sweep.progress_stall_timeout_s: expected non-negative finite number"
            )
        try:
            stall_timeout = float(raw_stall)
        except (TypeError, ValueError) as exc:
            raise ProfileError(
                "fault_sweep.progress_stall_timeout_s: expected non-negative finite number"
            ) from exc
        if not math.isfinite(stall_timeout) or stall_timeout < 0:
            raise ProfileError(
                "fault_sweep.progress_stall_timeout_s: expected non-negative finite number"
            )
    boot_cycles = (
        _parse_int(raw["boot_cycles"], "fault_sweep.boot_cycles")
        if "boot_cycles" in raw
        else 1
    )
    if boot_cycles < 1:
        raise ProfileError("fault_sweep.boot_cycles: expected integer >= 1")
    boot_cycle_hook, boot_cycle_hook_mutates_state, boot_cycle_hook_skip_on_terminal_fault = (
        _parse_boot_cycle_hook_spec(
            raw.get("boot_cycle_hook"),
            raw_mutates=raw.get("boot_cycle_hook_mutates_state"),
            raw_skip=raw.get("boot_cycle_hook_skip_on_terminal_fault"),
            context="fault_sweep.boot_cycle_hook",
        )
    )
    firmware_reset_symbol = (
        _parse_non_empty_str(
            raw["firmware_reset_symbol"], "fault_sweep.firmware_reset_symbol"
        )
        if "firmware_reset_symbol" in raw
        else None
    )
    stimulus_tick_counter_symbol = (
        _parse_non_empty_str(
            raw["stimulus_tick_counter_symbol"],
            "fault_sweep.stimulus_tick_counter_symbol",
        )
        if "stimulus_tick_counter_symbol" in raw
        else None
    )
    stimulus_scheduler_state_symbol = (
        _parse_non_empty_str(
            raw["stimulus_scheduler_state_symbol"],
            "fault_sweep.stimulus_scheduler_state_symbol",
        )
        if "stimulus_scheduler_state_symbol" in raw
        else None
    )
    expected_rollback_at_cycle = None
    if "expected_rollback_at_cycle" in raw:
        expected_rollback_at_cycle = _parse_int(
            raw["expected_rollback_at_cycle"],
            "fault_sweep.expected_rollback_at_cycle",
        )
        if expected_rollback_at_cycle < 1:
            raise ProfileError(
                "fault_sweep.expected_rollback_at_cycle: expected integer >= 1"
            )
    hook_fault = _parse_hook_fault(raw.get("hook_fault"))
    confirm_cycle = _parse_confirm_cycle(raw.get("confirm_cycle"))

    # -- Boot-cycle config consistency checks --
    if expected_rollback_at_cycle is not None and boot_cycles <= 1:
        raise ProfileError(
            "fault_sweep.expected_rollback_at_cycle requires boot_cycles >= 2 "
            "(currently boot_cycles={})".format(boot_cycles)
        )
    if hook_fault.enabled and not boot_cycle_hook:
        raise ProfileError(
            "fault_sweep.hook_fault.enabled requires boot_cycle_hook to be set"
        )
    if hook_fault.enabled and boot_cycles <= 1:
        raise ProfileError(
            "fault_sweep.hook_fault.enabled requires boot_cycles >= 2 "
            "(currently boot_cycles={})".format(boot_cycles)
        )
    multi_fault_config = _parse_multi_fault(raw.get("multi_fault"))
    if hook_fault.enabled and multi_fault_config.enabled:
        import warnings

        warnings.warn(
            "fault_sweep: both hook_fault and multi_fault are enabled. "
            "Compound fault sequences during hook writes are experimental "
            "and may produce unexpected interactions.",
            ProfileWarning,
            stacklevel=2,
        )
    if expected_rollback_at_cycle is not None and expected_rollback_at_cycle >= boot_cycles:
        import warnings

        warnings.warn(
            "fault_sweep.expected_rollback_at_cycle={} but boot_cycles={}; "
            "rollback must happen before the last cycle to be observable".format(
                expected_rollback_at_cycle, boot_cycles
            ),
            ProfileWarning,
            stacklevel=2,
        )
    if confirm_cycle.enabled and not boot_cycle_hook:
        raise ProfileError(
            "fault_sweep.confirm_cycle.enabled requires boot_cycle_hook to be set"
        )
    raw_boot_cycle_hook = boot_cycle_hook
    resolved_boot_cycle_hook = (
        str(
            _resolve_existing_profile_path(
                boot_cycle_hook,
                profile_path=profile_path,
                ctx="fault_sweep.boot_cycle_hook",
            )
        )
        if boot_cycle_hook is not None
        else None
    )

    raw_durability = raw["durability_model"] if "durability_model" in raw else "direct"
    if not isinstance(raw_durability, str) or raw_durability not in ("direct", "writeback"):
        raise ProfileError(
            "fault_sweep.durability_model: expected 'direct' or 'writeback', "
            "got {!r}".format(raw_durability)
        )
    durability_model = raw_durability
    if (
        durability_model == "writeback"
        and eval_mode != "execute"
    ):
        raise ProfileError(
            "fault_sweep.durability_model=writeback requires "
            "fault_sweep.evaluation_mode 'execute'"
        )
    symbol_source = symbols_elf or bootloader_elf
    writeback = None
    if durability_model == "writeback":
        wb_raw = raw.get("writeback")
        if wb_raw is None:
            wb_raw = {}
        elif not isinstance(wb_raw, dict):
            raise ProfileError("fault_sweep.writeback: expected mapping")
        domains = wb_raw.get("domains", "auto")
        if domains not in ("auto", None):
            raise ProfileError(
                "fault_sweep.writeback.domains: custom domains are not supported; "
                "use 'auto'"
            )
        barriers = _parse_writeback_barriers(
            wb_raw.get("barriers", []),
            symbol_source=symbol_source,
            profile_path=profile_path,
            resolve_symbols=True,
        )
        writeback = WritebackConfig(
            buffer_capacity=wb_raw.get("buffer_capacity", "auto"),
            domains="auto",
            barriers=barriers,
            erase_flushes_domain=_parse_bool(
                wb_raw.get("erase_flushes_domain", False),
                "fault_sweep.writeback.erase_flushes_domain",
            ),
        )
    elif raw.get("writeback") is not None:
        wb_raw = raw.get("writeback")
        if not isinstance(wb_raw, dict):
            raise ProfileError("fault_sweep.writeback: expected mapping")
        if "barriers" in wb_raw:
            _parse_writeback_barriers(
                wb_raw.get("barriers"),
                symbol_source=symbol_source,
                profile_path=profile_path,
                resolve_symbols=False,
            )
    if "tracking_start_address" in raw and "tracking_start_symbol" in raw:
        raise ProfileError(
            "fault_sweep.tracking_start_symbol: use either tracking_start_address "
            "or tracking_start_symbol, not both"
        )
    tracking_start_symbol = None
    if "tracking_start_symbol" in raw:
        tracking_start_symbol, tracking_start_address = _resolve_boundary_symbol(
            raw.get("tracking_start_symbol"),
            symbol_elf=symbol_source,
            profile_path=profile_path,
            field="fault_sweep.tracking_start_symbol",
        )
    else:
        tracking_start_address = _parse_int(
            raw.get("tracking_start_address", 0),
            "fault_sweep.tracking_start_address",
        )

    if (
        "recovery_tracking_start_address" in raw
        and "recovery_tracking_start_symbol" in raw
    ):
        raise ProfileError(
            "fault_sweep.recovery_tracking_start_symbol: use either "
            "recovery_tracking_start_address or recovery_tracking_start_symbol, not both"
        )
    recovery_tracking_start_symbol = None
    if "recovery_tracking_start_symbol" in raw:
        recovery_tracking_start_symbol, recovery_tracking_start_address = (
            _resolve_boundary_symbol(
                raw.get("recovery_tracking_start_symbol"),
                symbol_elf=symbol_source,
                profile_path=profile_path,
                field="fault_sweep.recovery_tracking_start_symbol",
            )
        )
    elif "recovery_tracking_start_address" not in raw:
        recovery_tracking_start_address = None
    elif raw["recovery_tracking_start_address"] == "reset":
        recovery_tracking_start_address = 0
    else:
        recovery_tracking_start_address = _parse_int(
            raw["recovery_tracking_start_address"],
            "fault_sweep.recovery_tracking_start_address",
        )

    raw_nvs_corruption = raw.get("nvs_corruption")
    nvs_corruption_explicit = (
        raw_nvs_corruption is not None
        and raw_nvs_corruption is not False
        and not (
            isinstance(raw_nvs_corruption, dict)
            and raw_nvs_corruption.get("enabled") is False
        )
    )
    raw_sweep_strategy = raw["sweep_strategy"] if "sweep_strategy" in raw else "heuristic"
    if not isinstance(raw_sweep_strategy, str):
        raise ProfileError(
            "fault_sweep.sweep_strategy: expected one of {}, got {!r}".format(
                sorted(VALID_SWEEP_STRATEGIES), raw_sweep_strategy
            )
        )
    max_heuristic_points_val = (
        2000
        if "max_heuristic_points" not in raw
        else (
            None
            if raw["max_heuristic_points"] is None
            else _parse_int(
                raw["max_heuristic_points"], "fault_sweep.max_heuristic_points"
            )
        )
    )
    try:
        fs_cfg = FaultSweepConfig(
            mode=raw["mode"] if "mode" in raw else "runtime",
            max_writes=raw["max_writes"] if "max_writes" in raw else "auto",
            max_otp_blows=(
                _parse_int(raw["max_otp_blows"], "fault_sweep.max_otp_blows")
                if "max_otp_blows" in raw
                else None
            ),
            max_writes_cap=(
                _parse_int(raw["max_writes_cap"], "fault_sweep.max_writes_cap")
                if "max_writes_cap" in raw
                else 100000
            ),
            max_step_limit=(
                _parse_int(raw["max_step_limit"], "fault_sweep.max_step_limit")
                if "max_step_limit" in raw
                else None
            ),
            run_duration=(
                _parse_positive_duration_str(
                    raw["run_duration"], "fault_sweep.run_duration"
                )
                if "run_duration" in raw
                else "0.5"
            ),
            calibration_time_slice=(
                _parse_positive_duration_str(
                    raw["calibration_time_slice"],
                    "fault_sweep.calibration_time_slice",
                )
                if "calibration_time_slice" in raw
                else None
            ),
            phase1_time_slice=(
                _parse_positive_duration_str(
                    raw["phase1_time_slice"], "fault_sweep.phase1_time_slice"
                )
                if "phase1_time_slice" in raw
                else None
            ),
            phase2_time_slice=(
                _parse_positive_duration_str(
                    raw["phase2_time_slice"], "fault_sweep.phase2_time_slice"
                )
                if "phase2_time_slice" in raw
                else None
            ),
            phase1_wall_timeout_s=(
                None
                if raw.get("phase1_wall_timeout_s") is None
                else _parse_positive_float(
                    raw.get("phase1_wall_timeout_s"),
                    "fault_sweep.phase1_wall_timeout_s",
                )
            ),
            phase2_wall_timeout_s=(
                30.0
                if raw.get("phase2_wall_timeout_s") is None
                else _parse_positive_float(
                    raw.get("phase2_wall_timeout_s"),
                    "fault_sweep.phase2_wall_timeout_s",
                )
            ),
            runfor_watchdog_timeout_s=(
                300.0
                if raw.get("runfor_watchdog_timeout_s") is None
                else _parse_positive_float(
                    raw.get("runfor_watchdog_timeout_s"),
                    "fault_sweep.runfor_watchdog_timeout_s",
                )
            ),
            fault_types=fault_types,
            evaluation_mode=eval_mode,
            sweep_strategy=raw_sweep_strategy,
            sweep_strategy_explicit="sweep_strategy" in raw,
            sweep_hash_bypass_symbols=sweep_hash_bypass,
            progress_stall_timeout_s=stall_timeout,
            boot_cycles=boot_cycles,
            boot_cycle_hook=resolved_boot_cycle_hook,
            boot_cycle_hook_mutates_state=boot_cycle_hook_mutates_state,
            boot_cycle_hook_skip_on_terminal_fault=boot_cycle_hook_skip_on_terminal_fault,
            firmware_reset_symbol=firmware_reset_symbol,
            stimulus_tick_counter_symbol=stimulus_tick_counter_symbol,
            stimulus_scheduler_state_symbol=stimulus_scheduler_state_symbol,
            setup_once_per_machine=_parse_bool(
                raw.get("setup_once_per_machine", False),
                "fault_sweep.setup_once_per_machine",
            ),
            vtor_settle_iters=(
                _parse_int(raw["vtor_settle_iters"], "fault_sweep.vtor_settle_iters")
                if "vtor_settle_iters" in raw
                else 0
            ),
            tracking_start_address=tracking_start_address,
            tracking_start_symbol=tracking_start_symbol,
            recovery_tracking_start_address=recovery_tracking_start_address,
            recovery_tracking_start_symbol=recovery_tracking_start_symbol,
            calibration_stop=_parse_calibration_stop(
                raw.get("calibration_stop"),
                symbol_elf=symbol_source,
                profile_path=profile_path,
            ),
            expected_rollback_at_cycle=expected_rollback_at_cycle,
            phase2_fault=_parse_phase2_fault(
                raw.get("phase2_fault"),
                default_fault_types=fault_types,
                persistent_ranges=persistent_ranges,
            ),
            hook_fault=hook_fault,
            confirm_cycle=confirm_cycle,
            multi_fault=multi_fault_config,
            read_fault_config=_parse_read_fault_config(raw.get("read_fault_config")),
            instruction_skip_config=_parse_instruction_skip_config(
                raw.get("instruction_skip_config"),
                bootloader_elf=bootloader_elf,
                profile_path=profile_path,
            ),
            timed_bit_corruption_config=_parse_timed_bit_corruption_config(
                raw.get("timed_bit_corruption_config"),
            ),
            verification_probes=_parse_verification_probe_config(raw),
            function_return_probes=_parse_function_return_probes(
                raw.get("function_return_probes")
            ),
            metadata_fault=_parse_metadata_fault(raw.get("metadata_fault")),
            metadata_delta=_parse_metadata_delta(raw.get("metadata_delta")),
            partial_staging=partial_staging,
            nvs_corruption=_parse_nvs_corruption(raw_nvs_corruption),
            nvs_corruption_explicit=nvs_corruption_explicit,
            fault_distribution=_parse_fault_distribution(raw.get("fault_distribution")),
            fault_distribution_explicit=raw.get("fault_distribution") is not None,
            heuristic_config=_parse_heuristic_config(
                raw.get("heuristic"),
                bootloader_elf=bootloader_elf,
                profile_path=profile_path,
            ),
            max_heuristic_points=max_heuristic_points_val,
            max_heuristic_points_explicit="max_heuristic_points" in raw,
            max_distinct_states=raw.get("max_distinct_states"),
            quick_use_heuristic=_parse_bool(
                raw.get("quick_use_heuristic", False),
                "fault_sweep.quick_use_heuristic",
            ),
            reset_mode=raw["reset_mode"] if "reset_mode" in raw else "warm",
            i2c_fault_config=_parse_i2c_fault_config(raw.get("i2c_fault_config")),
            durability_model=durability_model,
            writeback=writeback,
            rc_injection_config=_parse_rc_injection_config(
                raw.get("rc_injection_config")
            ),
            rc_injection_config_explicit=raw.get("rc_injection_config") is not None,
            mram_torn_word=raw.get("mram_torn_word", "half"),
            mram_torn_word_explicit="mram_torn_word" in raw,
            mram_torn_word_seed=raw.get("mram_torn_word_seed", 0),
            mram_torn_word_adjacent=_parse_bool(
                raw.get("mram_torn_word_adjacent", False),
                "fault_sweep.mram_torn_word_adjacent",
            ),
            mram_torn_word_overrides=raw.get("mram_torn_word_overrides"),
            torn_word=raw.get("torn_word", "fixed"),
            torn_word_explicit="torn_word" in raw,
            torn_word_seed=raw.get("torn_word_seed", 0),
            torn_word_overrides=raw.get("torn_word_overrides"),
            include_erase_fault_points=(
                _parse_bool(
                    raw["include_erase_fault_points"],
                    "fault_sweep.include_erase_fault_points",
                )
                if "include_erase_fault_points" in raw
                and raw["include_erase_fault_points"] is not None
                else bool(set(fault_types) & {"interrupted_erase", "multi_sector_atomicity"})
            ),
            include_erase_fault_points_explicit=(
                "include_erase_fault_points" in raw
                and raw["include_erase_fault_points"] is not None
            ),
            require_planned_points_per_kind=_parse_bool(
                raw.get("require_planned_points_per_kind", False),
                "fault_sweep.require_planned_points_per_kind",
            ),
            require_evaluated_points_per_kind=_parse_bool(
                raw.get("require_evaluated_points_per_kind", False),
                "fault_sweep.require_evaluated_points_per_kind",
            ),
            require_judged_points_per_mode=_parse_bool(
                raw.get("require_judged_points_per_mode", False),
                "fault_sweep.require_judged_points_per_mode",
            ),
            allow_followup_timeout=_parse_bool(
                raw.get("allow_followup_timeout", False),
                "fault_sweep.allow_followup_timeout",
            ),
            points=_parse_fault_sweep_points(
                raw.get("points"),
                default_fault_types=fault_types,
            ),
            trace_replay_cross_check_every=raw.get(
                "trace_replay_cross_check_every", 100
            ),
            report_uncorrectable_marks=raw.get("report_uncorrectable_marks", False),
            trace_replay_cross_check=_parse_trace_replay_cross_check(
                raw.get("trace_replay_cross_check")
            ),
            driver_functions=_parse_driver_functions(
                raw.get("driver_functions"),
                "fault_sweep.driver_functions",
            ),
            recovery_coverage=_parse_fault_sweep_recovery_coverage(
                raw,
                bootloader_elf=symbol_source,
                profile_path=profile_path,
            ),
            marginal_operations=_parse_marginal_operations(
                raw.get("marginal_operations")
            ),
            fault_handler_early_stop=_parse_fault_handler_early_stop(
                raw.get("fault_handler_early_stop")
            ),
            skip_followup_on_terminal_fault=_parse_bool(
                raw.get("skip_followup_on_terminal_fault", False),
                "fault_sweep.skip_followup_on_terminal_fault",
            ),
            cut_rotation=_parse_cut_rotation(raw.get("cut_rotation")),
            stimulus_early_stop=_parse_stimulus_early_stop(
                raw.get("stimulus_early_stop")
            ),
            workers=raw.get("workers"),
            max_workers=raw.get("max_workers"),
            worker_memory_headroom=raw.get("worker_memory_headroom"),
            worker_memory_growth_factor=raw.get("worker_memory_growth_factor"),
        )
    except ValueError as exc:
        raise ProfileError(str(exc)) from exc
    fs_cfg._raw_boot_cycle_hook = raw_boot_cycle_hook
    fs_cfg._resolved_boot_cycle_hook = resolved_boot_cycle_hook
    if fs_cfg.recovery_coverage.enabled:
        if str(fs_cfg.mode).strip().lower() != "runtime":
            raise ProfileError(
                "fault_sweep.recovery_coverage requires fault_sweep.mode runtime"
            )
        if fs_cfg.evaluation_mode != "execute":
            raise ProfileError(
                "fault_sweep.recovery_coverage requires "
                "fault_sweep.evaluation_mode execute"
            )
    if (
        fs_cfg.phase2_fault.state_search.order == "coverage_guided"
        and not fs_cfg.recovery_coverage.enabled
    ):
        raise ProfileError(
            "fault_sweep.phase2_fault.state_search.order 'coverage_guided' "
            "requires fault_sweep.recovery_coverage to be enabled"
        )
    if (
        fs_cfg.phase2_fault.state_search.max_boots_without_new_coverage
        is not None
        and not fs_cfg.recovery_coverage.enabled
    ):
        raise ProfileError(
            "fault_sweep.phase2_fault.state_search.max_boots_without_new_coverage "
            "requires fault_sweep.recovery_coverage to be enabled"
        )
    if (
        "interrupted_erase" in fs_cfg.phase2_fault.first_fault_types
        and not fs_cfg.include_erase_fault_points
    ):
        raise ProfileError(
            "fault_sweep.phase2_fault.first_fault_types: interrupted_erase "
            "requires fault_sweep.include_erase_fault_points: true"
        )
    if fs_cfg.recovery_tracking_start_address is not None and fs_cfg.evaluation_mode != "execute":
        raise ProfileError("fault_sweep.recovery_tracking_start_address requires execute evaluation mode")
    if fs_cfg.phase2_fault.state_search.enabled:
        ss_cfg = fs_cfg.phase2_fault.state_search
        if str(fs_cfg.mode).strip().lower() != "runtime":
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search requires fault_sweep.mode runtime"
            )
        if fs_cfg.evaluation_mode != "execute":
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search requires "
                "fault_sweep.evaluation_mode execute"
            )
        if fs_cfg.durability_model != "direct":
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search does not support the "
                "writeback durability model"
            )
        if not ss_cfg.replay_only and not ss_cfg.plan_only:
            preflight_requirers: List[str] = []
            if ss_cfg.read_set_reuse_enabled:
                preflight_requirers.append("read_set_reuse")
            if fs_cfg.recovery_coverage.enabled:
                preflight_requirers.append("recovery_coverage")
            if preflight_requirers:
                if (
                    ss_cfg.determinism_preflight_explicit
                    and ss_cfg.determinism_preflight == 0
                ):
                    raise ProfileError(
                        "fault_sweep.phase2_fault.state_search.determinism_preflight: "
                        "explicit 0 is incompatible with {} (requires "
                        "determinism_preflight >= 1; omit determinism_preflight "
                        "to auto-enable 1)".format(", ".join(preflight_requirers))
                    )
                if (
                    not ss_cfg.determinism_preflight_explicit
                    and ss_cfg.determinism_preflight == 0
                ):
                    ss_cfg.determinism_preflight = 1
    if fs_cfg.marginal_operations.enabled:
        if fs_cfg.evaluation_mode != "execute":
            raise ProfileError(
                "fault_sweep.marginal_operations requires "
                "fault_sweep.evaluation_mode execute"
            )
        if fs_cfg.durability_model != "direct":
            raise ProfileError(
                "fault_sweep.marginal_operations does not support the "
                "writeback durability model"
            )
        if fs_cfg.phase2_fault.state_search.enabled:
            raise ProfileError(
                "recovery-state search does not support marginal operations; "
                "disable fault_sweep.phase2_fault.state_search"
            )
        if fs_cfg.sweep_strategy == "distinct_states":
            raise ProfileError(
                "recovery-state search does not support marginal operations; "
                "use an execute sweep strategy"
            )
        unsupported_faults = sorted(
            set(fs_cfg.fault_types) - {"power_loss", "interrupted_erase"}
        )
        if unsupported_faults:
            raise ProfileError(
                "fault_sweep.marginal_operations supports only power_loss and "
                "interrupted_erase points (got {})".format(
                    ", ".join(unsupported_faults)
                )
            )
        if fs_cfg.torn_word_explicit or fs_cfg.mram_torn_word_explicit:
            raise ProfileError(
                "fault_sweep.marginal_operations cannot be combined with "
                "torn_word or mram_torn_word"
            )
        if (
            fs_cfg.marginal_operations.decay.kind == "boots"
            and fs_cfg.boot_cycles < int(fs_cfg.marginal_operations.decay.value)
        ):
            raise ProfileError(
                "fault_sweep.marginal_operations decay after {} boots requires "
                "fault_sweep.boot_cycles >= {}".format(
                    int(fs_cfg.marginal_operations.decay.value),
                    int(fs_cfg.marginal_operations.decay.value),
                )
            )
    if (
        fs_cfg.phase2_fault.chains
        and fs_cfg.evaluation_mode != "execute"
    ):
        raise ProfileError(
            "fault_sweep.phase2_fault.chains requires "
            "fault_sweep.evaluation_mode execute"
        )
    if any(
        chain and chain[0][1] == "interrupted_erase"
        for chain in (fs_cfg.phase2_fault.chains or [])
    ) or any(
        tp[1] == "interrupted_erase"
        for tp in (getattr(fs_cfg.phase2_fault, "typed_pairs", None) or [])
    ):
        if (
            fs_cfg.include_erase_fault_points_explicit
            and not fs_cfg.include_erase_fault_points
        ):
            raise ProfileError(
                "fault_sweep.phase2_fault erase-first chains/pairs contradict "
                "fault_sweep.include_erase_fault_points: false"
            )
        fs_cfg.include_erase_fault_points = True
    return fs_cfg


_EXPLICIT_CUT_TOKEN_RE = re.compile(
    r"^(?:"
    r"(?P<ft1>[A-Za-z_]+)\s*(?:\[\s*(?P<idx1>-?\d+)\s*\]|:\s*(?P<idx2>-?\d+)|@\s*(?P<idx3>-?\d+))"
    r"|(?P<idx4>-?\d+)\s*(?:@|:)\s*(?P<ft2>(?!0[xX][0-9A-Fa-f]+\b)[A-Za-z_]+)"
    r"|(?P<idx5>-?\d+)"
    r")(?:\s*@\s*0x[0-9A-Fa-f]+)?$"
)


def _normalize_explicit_cut_fault_type(raw_type: Any, context: str) -> str:
    text = str(raw_type or "").strip().lower()
    alias_map = {
        "write": "power_loss",
        "program": "power_loss",
        "w": "power_loss",
        "erase": "interrupted_erase",
        "e": "interrupted_erase",
    }
    mapped = alias_map.get(text, text)
    normalized = _normalize_fault_types([mapped], context)
    return normalized[0]


def _parse_explicit_cut_spec(
    raw_item: Any,
    context: str,
    *,
    default_fault_type: Optional[str] = None,
) -> Tuple[int, Optional[str]]:
    if isinstance(raw_item, bool):
        raise ProfileError("{}: index must be an integer".format(context))
    if isinstance(raw_item, int):
        if raw_item < 0:
            raise ProfileError("{}: index must be non-negative".format(context))
        return int(raw_item), default_fault_type
    if isinstance(raw_item, list):
        if len(raw_item) != 2:
            raise ProfileError("{}: expected [operation_index, fault_type]".format(context))
        idx_val, ft_val = raw_item
        if isinstance(idx_val, bool) or not isinstance(idx_val, int):
            raise ProfileError("{}: operation index must be an integer".format(context))
        if idx_val < 0:
            raise ProfileError("{}: operation index must be non-negative".format(context))
        ft_norm = _normalize_explicit_cut_fault_type(ft_val, "{}.fault_type".format(context))
        return int(idx_val), ft_norm
    if isinstance(raw_item, dict):
        raw_idx = (
            raw_item.get("fault_at")
            if "fault_at" in raw_item
            else raw_item.get(
                "operation_index",
                raw_item.get("FAULT_POINTS_CSV", raw_item.get("fault_points_csv")),
            )
        )
        if raw_idx is None or isinstance(raw_idx, bool):
            raise ProfileError("{}: mapping requires fault_at or operation_index".format(context))
        try:
            idx_int = int(str(raw_idx).strip(), 0)
        except (TypeError, ValueError) as exc:
            raise ProfileError("{}: operation index must be an integer".format(context)) from exc
        if idx_int < 0:
            raise ProfileError("{}: operation index must be non-negative".format(context))
        raw_ft = (
            raw_item.get("fault_type")
            or raw_item.get("operation_kind")
            or raw_item.get("operation")
            or raw_item.get("FAULT_TYPE_CSV")
            or raw_item.get("fault_type_csv")
        )
        ft_norm = (
            _normalize_explicit_cut_fault_type(raw_ft, "{}.fault_type".format(context))
            if raw_ft is not None
            else default_fault_type
        )
        return idx_int, ft_norm
    if isinstance(raw_item, str):
        m = _EXPLICIT_CUT_TOKEN_RE.match(raw_item.strip())
        if not m:
            raise ProfileError("{}: invalid point selector {!r}".format(context, raw_item))
        idx_str = (
            m.group("idx1")
            or m.group("idx2")
            or m.group("idx3")
            or m.group("idx4")
            or m.group("idx5")
        )
        ft_str = m.group("ft1") or m.group("ft2")
        idx_int = int(idx_str)
        if idx_int < 0:
            raise ProfileError("{}: operation index must be non-negative".format(context))
        ft_norm = (
            _normalize_explicit_cut_fault_type(ft_str, "{}.fault_type".format(context))
            if ft_str is not None
            else default_fault_type
        )
        return idx_int, ft_norm
    raise ProfileError("{}: expected integer or typed point selector".format(context))


def _parse_fault_sweep_points(
    raw: Any,
    *,
    default_fault_types: Optional[Sequence[str]] = None,
) -> Optional[List[Tuple[int, str]]]:
    if raw is None:
        return None
    if not isinstance(raw, list) or not raw:
        raise ProfileError("fault_sweep.points: expected non-empty list")
    if len(raw) > MAX_PROFILE_FAULT_POINTS:
        raise ProfileError(
            "fault_sweep.points exceeds safety limit {}".format(MAX_PROFILE_FAULT_POINTS)
        )
    default_ft = "power_loss"
    if default_fault_types and len(default_fault_types) == 1:
        default_ft = str(default_fault_types[0])
    parsed: List[Tuple[int, str]] = []
    for idx, item in enumerate(raw):
        pt_idx, pt_ft = _parse_explicit_cut_spec(
            item,
            "fault_sweep.points[{}]".format(idx),
            default_fault_type=default_ft,
        )
        parsed.append((pt_idx, pt_ft or default_ft))
    return parsed


def _parse_phase2_fault(
    raw: Optional[Dict[str, Any]],
    *,
    default_fault_types: Optional[Sequence[str]] = None,
    persistent_ranges: Optional[Sequence[PersistentRangeConfig]] = None,
) -> Phase2FaultConfig:
    if raw is None:
        return Phase2FaultConfig()
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.phase2_fault: expected mapping")
    enabled = _parse_bool(raw.get("enabled", False), "fault_sweep.phase2_fault.enabled")
    state_search_raw = raw.get("state_search")
    state_search_enabled = bool(
        isinstance(state_search_raw, dict)
        and _parse_bool(
            state_search_raw.get("enabled", False),
            "fault_sweep.phase2_fault.state_search.enabled",
        )
    )
    derived_first: List[str] = ["power_loss"]
    derived_p2: List[str] = ["power_loss"]
    if enabled and default_fault_types:
        cand_first = [
            ft for ft in default_fault_types
            if ft in {"power_loss", "interrupted_erase"}
        ]
        if cand_first:
            derived_first = cand_first
        allowed_p2 = (
            {"power_loss", "interrupted_erase"}
            if state_search_enabled
            else PHASE2_FAULT_TYPES
        )
        cand_p2 = [ft for ft in default_fault_types if ft in allowed_p2]
        if cand_p2:
            derived_p2 = cand_p2
    first_fault_types = _normalize_fault_types(
        raw["first_fault_types"]
        if "first_fault_types" in raw and raw["first_fault_types"] is not None
        else derived_first,
        "fault_sweep.phase2_fault.first_fault_types",
    )
    unsupported_first = sorted(
        set(first_fault_types) - {"power_loss", "interrupted_erase"}
    )
    if unsupported_first:
        raise ProfileError(
            "fault_sweep.phase2_fault.first_fault_types: unsupported first-cut "
            "fault type(s) {}. Supported: {}".format(
                unsupported_first,
                ["interrupted_erase", "power_loss"],
            )
        )
    fault_types = _normalize_fault_types(
        raw["fault_types"]
        if "fault_types" in raw and raw["fault_types"] is not None
        else derived_p2,
        "fault_sweep.phase2_fault.fault_types",
    )
    unsupported = sorted(set(fault_types) - PHASE2_FAULT_TYPES)
    if unsupported:
        raise ProfileError(
            "fault_sweep.phase2_fault.fault_types: unsupported recovery-phase "
            "fault type(s) {}. Supported: {}".format(
                unsupported,
                sorted(PHASE2_FAULT_TYPES),
            )
        )
    max_points = (
        _parse_int(raw["max_points"], "fault_sweep.phase2_fault.max_points")
        if "max_points" in raw
        else 0
    )
    if max_points < 0:
        raise ProfileError(
            "fault_sweep.phase2_fault.max_points: expected non-negative integer"
        )
    pairs_raw = raw.get("pairs", [])
    if not isinstance(pairs_raw, list):
        raise ProfileError("fault_sweep.phase2_fault.pairs: expected list")
    pairs: List[Tuple[int, int]] = []
    typed_pairs: List[Tuple[int, Optional[str], int, Optional[str]]] = []
    for index, pair_raw in enumerate(pairs_raw):
        field = "fault_sweep.phase2_fault.pairs[{}]".format(index)
        if not isinstance(pair_raw, list) or len(pair_raw) != 2:
            raise ProfileError(
                "{}: expected [first_operation_index, recovery_operation_index]".format(
                    field
                )
            )
        first_index, first_ft = _parse_explicit_cut_spec(
            pair_raw[0], "{}[0]".format(field), default_fault_type=None
        )
        second_index, second_ft = _parse_explicit_cut_spec(
            pair_raw[1], "{}[1]".format(field), default_fault_type=None
        )
        if first_ft is not None and first_ft not in {"power_loss", "interrupted_erase"}:
            raise ProfileError(
                "{}[0]: fault type must be power_loss or interrupted_erase".format(field)
            )
        if second_ft is not None and second_ft not in PHASE2_FAULT_TYPES:
            raise ProfileError(
                "{}[1]: unsupported recovery-phase fault type {!r}".format(field, second_ft)
            )
        pairs.append((first_index, second_index))
        typed_pairs.append((first_index, first_ft, second_index, second_ft))
    if len(pairs) > MAX_PROFILE_FAULT_POINTS:
        raise ProfileError(
            "fault_sweep.phase2_fault.pairs exceeds safety limit {}".format(
                MAX_PROFILE_FAULT_POINTS
            )
        )
    chains_raw = raw.get("chains", [])
    if not isinstance(chains_raw, list):
        raise ProfileError("fault_sweep.phase2_fault.chains: expected list")
    chains: List[List[Tuple[int, str]]] = []
    for chain_index, chain_raw in enumerate(chains_raw):
        chain_field = "fault_sweep.phase2_fault.chains[{}]".format(chain_index)
        if not isinstance(chain_raw, list) or not 2 <= len(chain_raw) <= 8:
            raise ProfileError(
                "{}: expected 2 through 8 [operation_index, fault_type] cuts".format(
                    chain_field
                )
            )
        chain: List[Tuple[int, str]] = []
        for cut_index, cut_raw in enumerate(chain_raw):
            cut_field = "{}[{}]".format(chain_field, cut_index)
            operation_index, normalized_type = _parse_explicit_cut_spec(
                cut_raw, cut_field, default_fault_type=None
            )
            if normalized_type is None:
                raise ProfileError(
                    "{}: expected [operation_index, fault_type]".format(cut_field)
                )
            if normalized_type not in {"power_loss", "interrupted_erase"}:
                raise ProfileError(
                    "{}: fault type must be power_loss or interrupted_erase".format(
                        cut_field
                    )
                )
            chain.append((int(operation_index), normalized_type))
        chains.append(chain)
    if len(chains) > MAX_PROFILE_FAULT_POINTS:
        raise ProfileError(
            "fault_sweep.phase2_fault.chains exceeds safety limit {}".format(
                MAX_PROFILE_FAULT_POINTS
            )
        )
    if pairs and not enabled:
        raise ProfileError(
            "fault_sweep.phase2_fault.pairs: requires phase2_fault.enabled"
        )
    if chains and not enabled:
        raise ProfileError(
            "fault_sweep.phase2_fault.chains: requires phase2_fault.enabled"
        )
    if pairs and chains:
        raise ProfileError(
            "fault_sweep.phase2_fault.chains: cannot be combined with phase2_fault.pairs"
        )
    if first_fault_types != ["power_loss"] and not enabled:
        raise ProfileError(
            "fault_sweep.phase2_fault.first_fault_types: requires "
            "phase2_fault.enabled"
        )
    state_search = _parse_recovery_state_search(
        raw.get("state_search"),
        persistent_ranges=persistent_ranges,
    )
    if state_search.enabled and not enabled:
        raise ProfileError(
            "fault_sweep.phase2_fault.state_search: requires phase2_fault.enabled"
        )
    if state_search.enabled and (pairs or chains):
        raise ProfileError(
            "fault_sweep.phase2_fault.state_search: cannot be combined with "
            "phase2_fault.pairs or phase2_fault.chains"
        )
    if state_search.enabled and max_points:
        raise ProfileError(
            "fault_sweep.phase2_fault.state_search: cannot be combined with "
            "phase2_fault.max_points"
        )
    unsupported_state_search_types = sorted(
        set(fault_types) - {"power_loss", "interrupted_erase"}
    )
    if state_search.enabled and unsupported_state_search_types:
        raise ProfileError(
            "fault_sweep.phase2_fault.state_search: recovery cuts support only "
            "power_loss and interrupted_erase; non-halting recovery faults can "
            "change the remainder of the trace"
        )
    return Phase2FaultConfig(
        enabled=enabled,
        first_fault_types=first_fault_types,
        fault_types=fault_types,
        max_points=max_points,
        pairs=pairs,
        typed_pairs=typed_pairs,
        chains=chains,
        state_search=state_search,
    )


def _parse_recovery_state_ranges(
    raw: Any,
    context: str,
    maximum: int,
    *,
    persistent_ranges: Optional[Sequence[PersistentRangeConfig]] = None,
    allow_address_forms: bool = False,
) -> List[Tuple[int, int]]:
    pr_list = list(persistent_ranges or ())
    pr_by_name = {
        str(pr.name).strip(): pr
        for pr in pr_list
        if getattr(pr, "name", None) and str(pr.name).strip()
    }
    if raw is None:
        return []
    if allow_address_forms and isinstance(raw, str):
        token = raw.strip().lower()
        if token == "persistent_ranges":
            if not pr_list:
                raise ProfileError(
                    "{}: 'persistent_ranges' shorthand requires memory.persistent_ranges".format(
                        context
                    )
                )
            return [(int(pr.base), int(pr.base + pr.size - 1)) for pr in pr_list]
        raise ProfileError(
            "{}: expected list or 'persistent_ranges'".format(context)
        )
    if not isinstance(raw, list):
        raise ProfileError("{}: expected list".format(context))
    ranges: List[Tuple[int, int]] = []
    for index, item in enumerate(raw):
        item_context = "{}[{}]".format(context, index)
        if not isinstance(item, dict):
            raise ProfileError("{}: expected mapping".format(item_context))
        if allow_address_forms:
            _reject_unknown_keys(
                item,
                _schema_strict_keys("fault_sweep.phase2_fault.state_search.address_ranges[]"),
                item_context,
            )
            ref_name = item.get("range") if "range" in item else item.get("persistent_range")
            has_ref = "range" in item or "persistent_range" in item
            has_start_end = "start" in item or "end" in item
            has_base_size = "base" in item or "size" in item
            forms = int(has_ref) + int(has_start_end) + int(has_base_size)
            if forms != 1:
                raise ProfileError(
                    "{}: specify exactly one of (start, end), (base, size), or range".format(
                        item_context
                    )
                )
            if has_ref:
                if not isinstance(ref_name, str) or not ref_name.strip():
                    raise ProfileError(
                        "{}.range: expected non-empty persistent range name".format(
                            item_context
                        )
                    )
                pr_match = pr_by_name.get(ref_name.strip())
                if pr_match is None:
                    raise ProfileError(
                        "{}.range: unknown persistent range {!r}".format(
                            item_context, ref_name.strip()
                        )
                    )
                start = int(pr_match.base)
                end = int(pr_match.base + pr_match.size - 1)
            elif has_base_size:
                if "base" not in item or "size" not in item:
                    raise ProfileError(
                        "{}: base and size are required".format(item_context)
                    )
                base_val = _parse_int(item["base"], "{}.base".format(item_context))
                size_val = _parse_int(item["size"], "{}.size".format(item_context))
                if size_val <= 0:
                    raise ProfileError(
                        "{}.size: expected positive integer".format(item_context)
                    )
                start = base_val
                end = base_val + size_val - 1
            else:
                if "start" not in item or "end" not in item:
                    raise ProfileError(
                        "{}: start and end are required".format(item_context)
                    )
                start = _parse_int(item["start"], "{}.start".format(item_context))
                end = _parse_int(item["end"], "{}.end".format(item_context))
        else:
            _reject_unknown_keys(item, frozenset({"start", "end"}), item_context)
            if "start" not in item or "end" not in item:
                raise ProfileError("{}: start and end are required".format(item_context))
            start = _parse_int(item["start"], "{}.start".format(item_context))
            end = _parse_int(item["end"], "{}.end".format(item_context))
        if start < 0 or end < start or end > maximum:
            raise ProfileError(
                "{}: expected 0 <= start <= end <= {}".format(
                    item_context, maximum
                )
            )
        ranges.append((start, end))
    return ranges


def _parse_recovery_state_search(
    raw: Optional[Dict[str, Any]],
    *,
    persistent_ranges: Optional[Sequence[PersistentRangeConfig]] = None,
) -> RecoveryStateSearchConfig:
    if raw is None:
        return RecoveryStateSearchConfig()
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.phase2_fault.state_search: expected mapping")
    first_cuts = raw.get("first_cuts", {})
    if not isinstance(first_cuts, dict):
        raise ProfileError(
            "fault_sweep.phase2_fault.state_search.first_cuts: expected mapping"
        )
    first_ranges = _parse_recovery_state_ranges(
        first_cuts.get("ranges", []),
        "fault_sweep.phase2_fault.state_search.first_cuts.ranges",
        MAX_PROFILE_FAULT_POINTS - 1,
    )
    first_keys = _parse_first_cut_keys(
        first_cuts.get("keys", []),
        "fault_sweep.phase2_fault.state_search.first_cuts.keys",
    )
    if "address_ranges" in raw and raw["address_ranges"] is not None:
        address_ranges = _parse_recovery_state_ranges(
            raw["address_ranges"],
            "fault_sweep.phase2_fault.state_search.address_ranges",
            0xFFFFFFFF,
            persistent_ranges=persistent_ranges,
            allow_address_forms=True,
        )
    elif persistent_ranges:
        address_ranges = [
            (int(pr.base), int(pr.base + pr.size - 1))
            for pr in persistent_ranges
        ]
    else:
        address_ranges = []
    max_wall_time_s = (
        _parse_positive_float(
            raw["max_wall_time_s"],
            "fault_sweep.phase2_fault.state_search.max_wall_time_s",
        )
        if "max_wall_time_s" in raw
        else 900.0
    )
    if "max_boots_without_new_coverage" in raw and "plateau_boots" in raw:
        raise ProfileError(
            "fault_sweep.phase2_fault.state_search: specify only one of "
            "max_boots_without_new_coverage or plateau_boots"
        )
    raw_plateau = raw.get(
        "max_boots_without_new_coverage", raw.get("plateau_boots")
    )
    max_boots_without_new_coverage: Optional[int] = None
    if raw_plateau is not None:
        if isinstance(raw_plateau, bool) or not isinstance(raw_plateau, int):
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.max_boots_without_new_coverage: "
                "expected positive integer"
            )
        max_boots_without_new_coverage = int(raw_plateau)
    replay_only_val = _parse_bool(
        raw.get("replay_only", False),
        "fault_sweep.phase2_fault.state_search.replay_only",
    )
    corpus_raw = raw.get("corpus")
    if corpus_raw is None:
        corpus = ChainCorpusConfig(error_on_deferred=bool(replay_only_val))
    elif isinstance(corpus_raw, str):
        corpus = ChainCorpusConfig(
            path=corpus_raw,
            error_on_deferred=bool(replay_only_val),
        )
    elif isinstance(corpus_raw, dict):
        eod_explicit = (
            "error_on_deferred" in corpus_raw
            and corpus_raw["error_on_deferred"] is not None
        )
        default_eod = bool(replay_only_val)
        corpus = ChainCorpusConfig(
            path=corpus_raw.get("path"),
            output_path=corpus_raw.get("output_path"),
            replay_max_entries=corpus_raw.get("replay_max_entries", 100),
            replay_max_wall_time_s=corpus_raw.get("replay_max_wall_time_s"),
            retain_not_found_runs=corpus_raw.get("retain_not_found_runs", 3),
            max_entries=corpus_raw.get("max_entries", 1000),
            error_on_regression=_parse_bool(
                corpus_raw.get("error_on_regression", False),
                "fault_sweep.phase2_fault.state_search.corpus.error_on_regression",
            ),
            error_on_different_failure=_parse_bool(
                corpus_raw.get("error_on_different_failure", False),
                "fault_sweep.phase2_fault.state_search.corpus.error_on_different_failure",
            ),
            error_on_not_found=_parse_bool(
                corpus_raw.get("error_on_not_found", False),
                "fault_sweep.phase2_fault.state_search.corpus.error_on_not_found",
            ),
            error_on_deferred=_parse_bool(
                corpus_raw.get("error_on_deferred", default_eod),
                "fault_sweep.phase2_fault.state_search.corpus.error_on_deferred",
            ),
            error_on_approximate=_parse_bool(
                corpus_raw.get("error_on_approximate", False),
                "fault_sweep.phase2_fault.state_search.corpus.error_on_approximate",
            ),
            accept_group_size_change=_parse_bool(
                corpus_raw.get("accept_group_size_change", False),
                "fault_sweep.phase2_fault.state_search.corpus.accept_group_size_change",
            ),
            seed_chains=corpus_raw.get("seed_chains", []),
            replay_shard=corpus_raw.get("replay_shard", 0),
            error_on_deferred_explicit=eod_explicit,
        )
    else:
        raise ProfileError(
            "fault_sweep.phase2_fault.state_search.corpus: expected path string or mapping"
        )
    read_set_raw = raw.get("read_set_reuse")
    read_set_reuse_enabled = False
    read_set_verify_every = 10
    read_set_max_entries = 4096
    if read_set_raw is None:
        pass
    elif isinstance(read_set_raw, bool):
        read_set_reuse_enabled = bool(read_set_raw)
    elif isinstance(read_set_raw, dict):
        read_set_reuse_enabled = _parse_bool(
            read_set_raw.get("enabled", True),
            "fault_sweep.phase2_fault.state_search.read_set_reuse.enabled",
        )
        raw_verify_every = read_set_raw.get("verify_every", 10)
        if isinstance(raw_verify_every, bool) or not isinstance(raw_verify_every, int):
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.read_set_reuse.verify_every: "
                "expected positive integer"
            )
        read_set_verify_every = int(raw_verify_every)
        raw_max_entries = read_set_raw.get("max_entries", 4096)
        if isinstance(raw_max_entries, bool) or not isinstance(raw_max_entries, int):
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.read_set_reuse.max_entries: "
                "expected positive integer"
            )
        read_set_max_entries = int(raw_max_entries)
    else:
        raise ProfileError(
            "fault_sweep.phase2_fault.state_search.read_set_reuse: expected boolean or mapping"
        )
    snapshot_start_raw = raw.get("snapshot_start")
    snapshot_start_enabled = False
    snapshot_start_address = None
    snapshot_start_verify_every = 10
    snapshot_start_followup_cycles = True
    if snapshot_start_raw is None:
        pass
    elif isinstance(snapshot_start_raw, bool):
        snapshot_start_enabled = bool(snapshot_start_raw)
    elif isinstance(snapshot_start_raw, dict):
        snapshot_start_enabled = _parse_bool(
            snapshot_start_raw.get("enabled", True),
            "fault_sweep.phase2_fault.state_search.snapshot_start.enabled",
        )
        snapshot_start_address = snapshot_start_raw.get("address")
        raw_snap_verify_every = snapshot_start_raw.get("verify_every", 10)
        if isinstance(raw_snap_verify_every, bool) or not isinstance(raw_snap_verify_every, int):
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.snapshot_start.verify_every: "
                "expected positive integer"
            )
        snapshot_start_verify_every = int(raw_snap_verify_every)
        snapshot_start_followup_cycles = _parse_bool(
            snapshot_start_raw.get("followup_cycles", True),
            "fault_sweep.phase2_fault.state_search.snapshot_start.followup_cycles",
        )
    else:
        raise ProfileError(
            "fault_sweep.phase2_fault.state_search.snapshot_start: expected boolean or mapping"
        )
    workers_explicit = "workers" in raw and raw["workers"] is not None
    raw_workers = raw.get("workers", 1)
    strip_driver_functions = True
    if "strip_driver_functions" in raw and raw["strip_driver_functions"] is not None:
        strip_driver_functions = _parse_bool(
            raw["strip_driver_functions"],
            "fault_sweep.phase2_fault.state_search.strip_driver_functions",
        )
    chain_keys_raw = raw.get("chain_keys")
    if chain_keys_raw is not None:
        if not isinstance(chain_keys_raw, dict):
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.chain_keys: expected mapping"
            )
        unknown_ck = sorted(set(chain_keys_raw) - {"strip_driver_functions"})
        if unknown_ck:
            raise ProfileError(
                "fault_sweep.phase2_fault.state_search.chain_keys: unknown key(s): {}".format(
                    ", ".join(unknown_ck)
                )
            )
        if (
            "strip_driver_functions" in chain_keys_raw
            and chain_keys_raw["strip_driver_functions"] is not None
        ):
            strip_driver_functions = _parse_bool(
                chain_keys_raw["strip_driver_functions"],
                "fault_sweep.phase2_fault.state_search.chain_keys.strip_driver_functions",
            )
    return RecoveryStateSearchConfig(
        enabled=_parse_bool(
            raw.get("enabled", False),
            "fault_sweep.phase2_fault.state_search.enabled",
        ),
        plan_only=_parse_bool(
            raw.get("plan_only", False),
            "fault_sweep.phase2_fault.state_search.plan_only",
        ),
        replay_only=_parse_bool(
            raw.get("replay_only", False),
            "fault_sweep.phase2_fault.state_search.replay_only",
        ),
        first_cut_mode=str(first_cuts.get("mode", "quick")),
        first_cut_mode_explicit="mode" in first_cuts,
        first_cut_ranges=first_ranges,
        first_cut_keys=first_keys,
        max_cuts=(
            _parse_int(raw["max_cuts"], "fault_sweep.phase2_fault.state_search.max_cuts")
            if "max_cuts" in raw
            else 2
        ),
        max_new_states=(
            _parse_int(
                raw["max_new_states"],
                "fault_sweep.phase2_fault.state_search.max_new_states",
            )
            if "max_new_states" in raw
            else 1000
        ),
        max_wall_time_s=max_wall_time_s,
        address_ranges=address_ranges,
        cross_check_every=(
            _parse_int(
                raw["cross_check_every"],
                "fault_sweep.phase2_fault.state_search.cross_check_every",
            )
            if "cross_check_every" in raw
            else 100
        ),
        determinism_preflight=(
            0 if raw.get("determinism_preflight") is None else raw.get("determinism_preflight")
        ),
        determinism_preflight_explicit=(
            "determinism_preflight" in raw and raw["determinism_preflight"] is not None
        ),
        shard_count=raw.get("shard_count", 1),
        shard_index=raw.get("shard_index", 0),
        shard_partition=(
            raw["shard_partition"] if "shard_partition" in raw else "state_identity"
        ),
        order=raw["order"] if "order" in raw else "breadth_first",
        max_boots_without_new_coverage=max_boots_without_new_coverage,
        corpus=corpus,
        read_set_reuse_enabled=read_set_reuse_enabled,
        read_set_verify_every=read_set_verify_every,
        read_set_max_entries=read_set_max_entries,
        snapshot_start_enabled=snapshot_start_enabled,
        snapshot_start_address=snapshot_start_address,
        snapshot_start_verify_every=snapshot_start_verify_every,
        snapshot_start_followup_cycles=snapshot_start_followup_cycles,
        workers=raw_workers,
        workers_explicit=workers_explicit,
        max_workers=raw.get("max_workers"),
        worker_memory_headroom=raw.get("worker_memory_headroom"),
        worker_memory_growth_factor=raw.get("worker_memory_growth_factor"),
        strip_driver_functions=strip_driver_functions,
    )


def _parse_string_list_field(raw: Any, context: str) -> List[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("{}: expected list of strings".format(context))
    items: List[str] = []
    for index, item in enumerate(raw):
        if not isinstance(item, str) or not item.strip():
            raise ProfileError(
                "{}[{}]: expected non-empty string".format(context, index)
            )
        text = item.strip()
        if text not in items:
            items.append(text)
    return items


def _parse_recovery_coverage(
    raw: Optional[Dict[str, Any]],
    *,
    bootloader_elf: Optional[str] = None,
    profile_path: Optional[Path] = None,
    context: str = "fault_sweep.recovery_coverage",
) -> RecoveryCoverageConfig:
    if raw is None:
        return RecoveryCoverageConfig()
    if not isinstance(raw, dict):
        raise ProfileError("{}: expected mapping".format(context))
    _reject_unknown_keys(
        raw,
        _schema_strict_keys("fault_sweep.recovery_coverage"),
        context,
    )
    enabled = _parse_bool(
        raw.get("enabled", True), "{}.enabled".format(context)
    )
    functions = _parse_string_list_field(
        raw.get("functions"), "{}.functions".format(context)
    )
    source_files = _parse_string_list_field(
        raw.get("source_files"), "{}.source_files".format(context)
    )
    address_ranges = _parse_recovery_state_ranges(
        raw.get("address_ranges", []),
        "{}.address_ranges".format(context),
        0xFFFFFFFF,
    )
    mechanism = str(raw.get("mechanism", AUTO_COVERAGE_MECHANISM))
    function_match = str(raw.get("function_match", "substring"))
    cfg = RecoveryCoverageConfig(
        enabled=enabled,
        functions=functions,
        source_files=source_files,
        address_ranges=address_ranges,
        mechanism=mechanism,
        function_match=function_match,
    )
    if not cfg.enabled:
        return cfg

    resolved_elf: Optional[Path] = None
    if bootloader_elf:
        if cfg.functions or cfg.source_files:
            resolved_elf = _resolve_existing_profile_path(
                bootloader_elf,
                profile_path=profile_path,
                ctx="bootloader.elf",
            )
        else:
            candidate = _resolve_profile_input_path(
                bootloader_elf,
                profile_path=profile_path,
            )
            if candidate.is_file():
                resolved_elf = candidate
    elif cfg.functions or cfg.source_files:
        raise ProfileError(
            "{}: functions and source_files require bootloader.elf".format(
                context
            )
        )

    repo_root = _LOAD_REPO_ROOT or Path(__file__).resolve().parent.parent
    if resolved_elf is not None:
        _check_load_input(resolved_elf)
    try:
        cfg.scope = build_recovery_coverage_scope(
            elf_path=str(resolved_elf) if resolved_elf is not None else None,
            functions=cfg.functions,
            source_files=cfg.source_files,
            address_ranges=[
                {"start": start, "end": end}
                for start, end in cfg.address_ranges
            ],
            mechanism=cfg.mechanism,
            function_match=cfg.function_match,
            repo_root=str(repo_root),
        )
    except RecoveryCoverageError as exc:
        raise ProfileError("{}: {}".format(context, exc)) from exc
    return cfg


def _parse_fault_sweep_recovery_coverage(
    raw_fault_sweep: Dict[str, Any],
    *,
    bootloader_elf: Optional[str] = None,
    profile_path: Optional[Path] = None,
) -> RecoveryCoverageConfig:
    top_raw = raw_fault_sweep.get("recovery_coverage")
    phase2_raw = raw_fault_sweep.get("phase2_fault")
    state_search_raw = (
        phase2_raw.get("state_search")
        if isinstance(phase2_raw, dict)
        else None
    )
    nested_raw = (
        state_search_raw.get("recovery_coverage")
        if isinstance(state_search_raw, dict)
        else None
    )
    if top_raw is not None and nested_raw is not None:
        raise ProfileError(
            "fault_sweep.recovery_coverage cannot be configured in both "
            "fault_sweep and fault_sweep.phase2_fault.state_search"
        )
    if nested_raw is not None:
        return _parse_recovery_coverage(
            nested_raw,
            bootloader_elf=bootloader_elf,
            profile_path=profile_path,
            context="fault_sweep.phase2_fault.state_search.recovery_coverage",
        )
    return _parse_recovery_coverage(
        top_raw,
        bootloader_elf=bootloader_elf,
        profile_path=profile_path,
        context="fault_sweep.recovery_coverage",
    )


def _parse_hook_fault(raw: Optional[Dict[str, Any]]) -> HookFaultConfig:
    if raw is None:
        return HookFaultConfig()
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.hook_fault: expected mapping")
    enabled = _parse_bool(raw.get("enabled", False), "fault_sweep.hook_fault.enabled")
    fault_types = _normalize_fault_types(
        raw.get("fault_types", ["power_loss"]),
        "fault_sweep.hook_fault.fault_types",
    )
    valid_hook_types = {"power_loss", "bit_corruption", "command_drop"}
    parsed_types: List[str] = []
    for ft in fault_types:
        if ft not in valid_hook_types:
            raise ProfileError(
                "fault_sweep.hook_fault.fault_types: unsupported type '{}'; "
                "only {} are supported.".format(
                    ft, sorted(valid_hook_types)
                )
            )
        parsed_types.append(ft)
    max_points = (
        _parse_int(raw["max_points"], "fault_sweep.hook_fault.max_points")
        if "max_points" in raw
        else 0
    )
    if max_points < 0:
        raise ProfileError(
            "fault_sweep.hook_fault.max_points: expected non-negative integer"
        )
    return HookFaultConfig(
        enabled=enabled,
        fault_types=parsed_types,
        max_points=max_points,
    )


def _parse_confirm_cycle(raw: Optional[Dict[str, Any]]) -> "ConfirmCycleConfig":
    if raw is None:
        return ConfirmCycleConfig()
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.confirm_cycle: expected mapping")
    enabled = _parse_bool(raw.get("enabled", False), "fault_sweep.confirm_cycle.enabled")
    confirm_function = raw.get("confirm_function")
    if confirm_function is not None:
        # A symbol name, or an address written as a string or a YAML integer.
        if isinstance(confirm_function, bool) or not isinstance(
            confirm_function, (str, int)
        ):
            raise ProfileError(
                "fault_sweep.confirm_cycle.confirm_function: expected non-empty "
                "symbol name or address, got {!r}".format(confirm_function)
            )
        confirm_function = str(confirm_function).strip()
        if not confirm_function:
            raise ProfileError(
                "fault_sweep.confirm_cycle.confirm_function: expected non-empty "
                "symbol name or address"
            )
    if enabled and not confirm_function:
        raise ProfileError(
            "fault_sweep.confirm_cycle.confirm_function is required when "
            "confirm_cycle is enabled"
        )
    post_confirm_assertions = raw.get("post_confirm_assertions")
    if post_confirm_assertions is not None:
        if not isinstance(post_confirm_assertions, list):
            raise ProfileError(
                "fault_sweep.confirm_cycle.post_confirm_assertions: expected list"
            )
        for idx, assertion in enumerate(post_confirm_assertions):
            if not isinstance(assertion, dict):
                raise ProfileError(
                    "fault_sweep.confirm_cycle.post_confirm_assertions[{}]: "
                    "expected mapping".format(idx)
                )
            if "address" not in assertion:
                raise ProfileError(
                    "fault_sweep.confirm_cycle.post_confirm_assertions[{}]: "
                    "missing 'address'".format(idx)
                )
            if "expected" not in assertion:
                raise ProfileError(
                    "fault_sweep.confirm_cycle.post_confirm_assertions[{}]: "
                    "missing 'expected'".format(idx)
                )
            actx = "fault_sweep.confirm_cycle.post_confirm_assertions[{}]".format(idx)
            # The runtime reads one 32-bit word at the address and compares it
            # with the expected word, or with each word of an expected list.
            _parse_uint32(assertion["address"], actx + ".address")
            expected_raw = assertion["expected"]
            if isinstance(expected_raw, list):
                if not expected_raw:
                    raise ProfileError(
                        "{}.expected: expected a 32-bit value or a non-empty "
                        "list of them".format(actx)
                    )
                for eidx, item in enumerate(expected_raw):
                    _parse_uint32(item, "{}.expected[{}]".format(actx, eidx))
            else:
                _parse_uint32(expected_raw, actx + ".expected")
            if assertion.get("label") is not None:
                _parse_non_empty_str(assertion["label"], actx + ".label")
    expected_ratchet_version = None
    if "expected_ratchet_version" in raw:
        expected_ratchet_version = _parse_int(
            raw["expected_ratchet_version"],
            "fault_sweep.confirm_cycle.expected_ratchet_version",
        )
        if expected_ratchet_version < 0:
            raise ProfileError(
                "fault_sweep.confirm_cycle.expected_ratchet_version: "
                "expected non-negative integer"
            )
    fault_types = _normalize_fault_types(
        raw.get("fault_types", ["power_loss"]),
        "fault_sweep.confirm_cycle.fault_types",
    )
    valid_confirm_types = {"power_loss", "bit_corruption", "command_drop"}
    parsed_types: List[str] = []
    for ft in fault_types:
        if ft not in valid_confirm_types:
            raise ProfileError(
                "fault_sweep.confirm_cycle.fault_types: unsupported type '{}'; "
                "only {} are "
                "supported.".format(ft, sorted(valid_confirm_types))
            )
        parsed_types.append(ft)
    max_points = (
        _parse_int(raw["max_points"], "fault_sweep.confirm_cycle.max_points")
        if "max_points" in raw
        else 0
    )
    if max_points < 0:
        raise ProfileError(
            "fault_sweep.confirm_cycle.max_points: expected non-negative integer"
        )
    return ConfirmCycleConfig(
        enabled=enabled,
        confirm_function=confirm_function,
        post_confirm_assertions=post_confirm_assertions or [],
        expected_ratchet_version=expected_ratchet_version,
        fault_types=parsed_types,
        max_points=max_points,
    )


def _parse_multi_fault(raw):
    """Parse multi_fault configuration from profile YAML."""
    if raw is None:
        return MultiFaultConfig()
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.multi_fault: expected mapping")
    enabled = _parse_bool(raw.get("enabled", False), "fault_sweep.multi_fault.enabled")
    max_faults_per_run = (
        _parse_int(
            raw["max_faults_per_run"], "fault_sweep.multi_fault.max_faults_per_run"
        )
        if "max_faults_per_run" in raw
        else 2
    )
    if max_faults_per_run < 2:
        raise ProfileError(
            "fault_sweep.multi_fault.max_faults_per_run: expected integer >= 2"
        )
    if max_faults_per_run > MAX_MULTI_FAULTS_PER_RUN:
        raise ProfileError(
            "fault_sweep.multi_fault.max_faults_per_run exceeds safety limit {}".format(
                MAX_MULTI_FAULTS_PER_RUN
            )
        )
    strategy = raw["strategy"] if "strategy" in raw else "pairwise_interesting"
    known_strategies = {"explicit", "pairwise_interesting", "random_sample"}
    if not isinstance(strategy, str) or strategy not in known_strategies:
        raise ProfileError(
            "fault_sweep.multi_fault.strategy: must be one of {}, got {!r}".format(
                sorted(known_strategies), strategy
            )
        )
    fallback_strategy = (
        raw["fallback_strategy"] if "fallback_strategy" in raw else "boundary_pairs"
    )
    known_fallback = {"none", "boundary_pairs", "random_sample"}
    if not isinstance(fallback_strategy, str) or fallback_strategy not in known_fallback:
        raise ProfileError(
            "fault_sweep.multi_fault.fallback_strategy: must be one of {}, got {!r}".format(
                sorted(known_fallback), fallback_strategy
            )
        )
    max_pairs = (
        _parse_int(raw["max_pairs"], "fault_sweep.multi_fault.max_pairs")
        if "max_pairs" in raw
        else 5000
    )
    if max_pairs < 1:
        raise ProfileError(
            "fault_sweep.multi_fault.max_pairs: expected positive integer"
        )
    seed = (
        _parse_seed(raw["seed"], "fault_sweep.multi_fault.seed")
        if "seed" in raw
        else None
    )
    sequences_raw = raw.get("sequences")
    sequences = None
    if sequences_raw is not None:
        if not isinstance(sequences_raw, list):
            raise ProfileError(
                "fault_sweep.multi_fault.sequences: expected list of lists"
            )
        if len(sequences_raw) > max_pairs:
            raise ProfileError(
                "fault_sweep.multi_fault.sequences contains {} entries, exceeding "
                "max_pairs={}".format(len(sequences_raw), max_pairs)
            )
        sequences = []
        sequence_stage_types: List[Optional[List[str]]] = []
        for i, seq in enumerate(sequences_raw):
            if not isinstance(seq, list) or len(seq) < 2:
                raise ProfileError(
                    "fault_sweep.multi_fault.sequences[{}]: expected list of >= 2 integers".format(i)
                )
            if len(seq) > max_faults_per_run:
                raise ProfileError(
                    "fault_sweep.multi_fault.sequences[{}] exceeds "
                    "max_faults_per_run={}".format(i, max_faults_per_run)
                )
            parsed_sequence: List[int] = []
            parsed_types: List[Optional[str]] = []
            for j, x in enumerate(seq):
                pt_idx, pt_ft = _parse_explicit_cut_spec(
                    x,
                    "fault_sweep.multi_fault.sequences[{}][{}]".format(i, j),
                    default_fault_type=None,
                )
                parsed_sequence.append(pt_idx)
                parsed_types.append(pt_ft)
            sequences.append(parsed_sequence)
            if any(t is not None for t in parsed_types):
                sequence_stage_types.append([t or "power_loss" for t in parsed_types])
            else:
                sequence_stage_types.append(None)
    else:
        sequence_stage_types = []
    return MultiFaultConfig(
        enabled=enabled,
        max_faults_per_run=max_faults_per_run,
        strategy=strategy,
        fallback_strategy=fallback_strategy,
        max_pairs=max_pairs,
        seed=seed,
        sequences=sequences,
        sequence_stage_types=sequence_stage_types,
    )


def _parse_read_fault_config(raw: Optional[Dict[str, Any]]) -> Optional[ReadFaultConfig]:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ProfileError("read_fault_config: expected mapping")
    target_regions_raw = raw.get("target_regions", [])
    if not isinstance(target_regions_raw, list):
        raise ProfileError("read_fault_config.target_regions: expected list")
    target_regions: List[Tuple[int, int]] = []
    for i, region in enumerate(target_regions_raw):
        ctx = "read_fault_config.target_regions[{}]".format(i)
        if not isinstance(region, dict):
            raise ProfileError("{}: expected mapping with start/end".format(ctx))
        start = _parse_int(_require(region, "start", ctx), "{}.start".format(ctx))
        end = _parse_int(_require(region, "end", ctx), "{}.end".format(ctx))
        target_regions.append((start, end))
    bit_flip_count = (
        _parse_int(raw["bit_flip_count"], "fault_sweep.read_fault_config.bit_flip_count")
        if "bit_flip_count" in raw
        else 1
    )
    if bit_flip_count < 1:
        raise ProfileError(
            "fault_sweep.read_fault_config.bit_flip_count: expected integer >= 1"
        )
    fault_probability = (
        _parse_probability(
            raw["fault_probability"], "fault_sweep.read_fault_config.fault_probability"
        )
        if "fault_probability" in raw
        else 1.0
    )
    seed = (
        _parse_seed(raw["seed"], "fault_sweep.read_fault_config.seed")
        if "seed" in raw
        else 0
    )
    return ReadFaultConfig(
        target_regions=target_regions,
        bit_flip_count=bit_flip_count,
        fault_probability=fault_probability,
        seed=seed,
    )


def _count_instruction_skip_fault_points(
    start: int,
    end: int,
    skip_count: int,
    *,
    elf_path: Optional[str] = None,
) -> int:
    if elf_path:
        try:
            read_halfword = make_elf_halfword_reader(elf_path)
            return len(
                enumerate_instruction_skip_addresses(
                    read_halfword,
                    start,
                    end,
                    skip_count=skip_count,
                )
            )
        except Exception:
            pass
    stop = max(end - (max(1, skip_count) - 1) * 2, start)
    return len(range(start, stop, 2))


# Repository root and declaring-profile source maps for the load_profile call
# in progress.  Load-time checks of relative inputs try them in the same order
# run-time resolution uses.
_LOAD_REPO_ROOT: Optional[Path] = None
_LOAD_FIELD_SOURCES: Optional[Dict[str, Path]] = None
_LOAD_VALUE_SOURCES: Optional[Dict[str, Path]] = None
_LOAD_PINS: Optional[InputPins] = None


def _check_load_input(path: Path) -> Optional[str]:
    if _LOAD_PINS is not None:
        return check_pinned_file(_LOAD_PINS.entries.values(), path)
    return None


def _open_symbol_elf(path: Path):
    """Parse the same bytes that passed the pin check."""
    if _LOAD_PINS is not None and any(
        entry["resolved"].resolve() == path.resolve() for entry in _LOAD_PINS.entries.values()
    ):
        return io.BytesIO(read_input_bytes(path, _LOAD_PINS.entries.values()))
    return path.open("rb")


def _declaring_profile_for_input(
    value: str | Path,
    *,
    ctx: Optional[str] = None,
    field_sources: Optional[Mapping[str, Path]] = None,
    value_sources: Optional[Mapping[str, Path]] = None,
) -> Optional[Path]:
    f_map = field_sources if field_sources is not None else _LOAD_FIELD_SOURCES
    v_map = value_sources if value_sources is not None else _LOAD_VALUE_SOURCES
    if ctx and f_map:
        matched = f_map.get(ctx)
        if matched is not None:
            return matched
    raw_key = str(value).strip()
    if raw_key and v_map:
        matched = v_map.get(raw_key)
        if matched is not None:
            return matched
    return None


def _profile_input_path_candidates(
    value: str | Path,
    *,
    repo_root: Optional[Path] = None,
    profile_path: Optional[Path] = None,
    ctx: Optional[str] = None,
    field_sources: Optional[Mapping[str, Path]] = None,
    value_sources: Optional[Mapping[str, Path]] = None,
) -> List[Path]:
    candidate = Path(value)
    if candidate.is_absolute():
        return [candidate]
    if repo_root is None:
        repo_root = _LOAD_REPO_ROOT
    effective_repo_root = (
        Path(repo_root)
        if repo_root is not None
        else Path(__file__).resolve().parent.parent
    )
    if not effective_repo_root.is_absolute():
        effective_repo_root = Path.cwd() / effective_repo_root

    candidates: List[Path] = []

    def _add(base_dir: Optional[Path]) -> None:
        if base_dir is None:
            return
        resolved = base_dir / candidate
        if resolved not in candidates:
            candidates.append(resolved)

    if repo_root is not None:
        _add(effective_repo_root)

    declaring_profile = _declaring_profile_for_input(
        value,
        ctx=ctx,
        field_sources=field_sources,
        value_sources=value_sources,
    )
    is_inherited = False
    if declaring_profile is not None:
        if profile_path is None:
            is_inherited = True
        else:
            try:
                is_inherited = declaring_profile.resolve() != Path(profile_path).resolve()
            except OSError:
                is_inherited = str(declaring_profile) != str(profile_path)

    if declaring_profile is not None and is_inherited:
        declaring_root = infer_profile_project_root(
            declaring_profile,
            allow_packaged_runtime=True,
        )
        _add(declaring_root)
        _add(declaring_profile.parent)

    if repo_root is None:
        _add(effective_repo_root)

    _add(Path.cwd())

    if declaring_profile is not None and not is_inherited:
        declaring_root = infer_profile_project_root(
            declaring_profile,
            allow_packaged_runtime=True,
        )
        _add(declaring_root)
        _add(declaring_profile.parent)

    if profile_path is not None:
        profile_parent = Path(profile_path).parent
        if not profile_parent.is_absolute():
            profile_parent = Path.cwd() / profile_parent
        _add(infer_profile_project_root(profile_path, allow_packaged_runtime=True))
        _add(profile_parent)
    return candidates


def _resolve_profile_input_path(
    value: str | Path,
    *,
    repo_root: Optional[Path] = None,
    profile_path: Optional[Path] = None,
    ctx: Optional[str] = None,
    field_sources: Optional[Mapping[str, Path]] = None,
    value_sources: Optional[Mapping[str, Path]] = None,
) -> Path:
    candidates = _profile_input_path_candidates(
        value,
        repo_root=repo_root,
        profile_path=profile_path,
        ctx=ctx,
        field_sources=field_sources,
        value_sources=value_sources,
    )
    for path_candidate in candidates:
        if path_candidate.exists():
            return path_candidate
    candidate = Path(value)
    if not candidate.is_absolute():
        builtin_candidate = Path(__file__).resolve().parent.parent / candidate
        if builtin_candidate.exists():
            return builtin_candidate
    return candidates[0]


_ACTIVE_REQUIRES_BUILD: Optional[str] = None


def _resolve_existing_profile_path(
    value: str,
    *,
    repo_root: Optional[Path] = None,
    profile_path: Optional[Path],
    ctx: str,
    requires_build: Optional[str] = None,
    field_sources: Optional[Mapping[str, Path]] = None,
    value_sources: Optional[Mapping[str, Path]] = None,
    source_field: Optional[str] = None,
) -> Path:
    candidates = _profile_input_path_candidates(
        value,
        repo_root=repo_root,
        profile_path=profile_path,
        ctx=source_field or ctx,
        field_sources=field_sources,
        value_sources=value_sources,
    )
    candidate = Path(value)
    if not candidate.is_absolute():
        builtin_candidate = Path(__file__).resolve().parent.parent / candidate
        if builtin_candidate not in candidates and builtin_candidate.is_file():
            candidates.append(builtin_candidate)
    tried: List[str] = []
    for path_candidate in candidates:
        tried.append(str(path_candidate))
        if path_candidate.is_file():
            return path_candidate
    build_hint = requires_build if requires_build is not None else _ACTIVE_REQUIRES_BUILD
    suffix = (
        "; build required artifacts first: {}".format(build_hint)
        if build_hint
        else ""
    )
    raise ProfileError(
        "{}: could not resolve path {!r}; tried {}; "
        "pass --repo-root <checkout> if these paths are relative to a checkout{}".format(
            ctx,
            value,
            ", ".join(tried),
            suffix,
        )
    )


@lru_cache(maxsize=None)
def _load_elf_function_symbols(elf_path: str, digest: Optional[str] = None) -> List[Tuple[str, int, Optional[int]]]:
    from elf_symbols import read_elf_symbols, SymbolError

    elf_file_path = Path(elf_path)
    try:
        with _open_symbol_elf(elf_file_path) as handle:
            source = read_elf_symbols(elf_file_path, contents=handle.read())
        raw_symbols = [(s['name'], s['address'], s['size']) for s in source['symbols']
                       if s['type'] == 'STT_FUNC']
    except (OSError, SymbolError) as exc:
        raise ProfileError("failed to read function symbols from '{}': {}".format(elf_file_path, exc)) from exc

    raw_symbols.sort(key=lambda item: (item[1], item[0]))
    resolved_symbols: List[Tuple[str, int, Optional[int]]] = []
    for idx, (name, start, size) in enumerate(raw_symbols):
        end: Optional[int] = None
        if size > 0:
            end = start + size
        else:
            for _, next_start, _ in raw_symbols[idx + 1:]:
                if next_start > start:
                    end = next_start
                    break
        resolved_symbols.append((name, start, end))
    return resolved_symbols


def _is_glob_pattern(query: str) -> bool:
    """Return True if *query* contains glob metacharacters (``*``, ``?``, ``[``)."""
    return any(ch in query for ch in ("*", "?", "["))


def _match_symbol_query(query: str, name: str) -> bool:
    """Match a symbol query against a symbol name.

    * If *query* contains glob metacharacters it is matched with
      :func:`fnmatch.fnmatchcase` (case-sensitive).
    * Otherwise it falls back to a plain substring test (``query in name``),
      which preserves backward compatibility.
    """
    if _is_glob_pattern(query):
        return fnmatch.fnmatchcase(name, query)
    return query in name


def _strip_gcc_clone_suffixes(name: str) -> str:
    """Return *name* with any trailing GCC clone suffixes removed.

    GCC appends suffixes such as ``.constprop.0`` or ``.isra.1`` to clones
    of a base function.  Multiple suffixes may chain
    (``foo.constprop.0.isra.1``), so we strip iteratively until no
    recognised suffix remains.
    """
    stripped = name
    while True:
        next_name = _CLONE_SUFFIX_PATTERN.sub("", stripped)
        if next_name == stripped:
            return stripped
        stripped = next_name


def _find_clone_siblings(
    base_name: str,
    symbols: List[Tuple[str, int, Optional[int]]],
    already_matched: set,
) -> List[Tuple[str, int, Optional[int]]]:
    """Return symbols whose name strips to *base_name* and are not yet matched.

    Used to auto-include compiler-generated clones (``<base>.constprop.N``,
    ``<base>.part.N``, ``<base>.isra.N``, ``<base>.cold.N``, ...) whenever
    the user's query resolves to a base function.  Without this, the
    ``-Os -ffunction-sections`` compiler pass can silently move a portion
    of the target function into a sibling clone that the sweep never
    touches.
    """
    if not base_name:
        return []
    out: List[Tuple[str, int, Optional[int]]] = []
    for sym_name, start, end in symbols:
        if sym_name in already_matched:
            continue
        if _strip_gcc_clone_suffixes(sym_name) != base_name:
            continue
        out.append((sym_name, start, end))
    return out


def _resolve_instruction_skip_symbol_targets(
    symbol_query: str,
    *,
    bootloader_elf: Optional[str],
    profile_path: Optional[Path],
    skip_count: int,
    ctx: str,
) -> List[Tuple[int, int]]:
    if not bootloader_elf:
        raise ProfileError(
            "{}: symbol resolution requires bootloader.elf".format(ctx)
        )
    try:
        elf_path = _resolve_existing_profile_path(
            bootloader_elf,
            profile_path=profile_path,
            ctx="bootloader.elf",
        )
        # Include the verified digest in the symbol cache key across profile loads.
        functions = _load_elf_function_symbols(str(elf_path), _check_load_input(elf_path))
    except InputDigestError:
        raise
    except ProfileError as exc:
        raise ProfileError('{}: symbol {!r}: {}'.format(ctx, symbol_query, exc)) from exc
    available_symbols = sorted({name for name, _, _ in functions})
    query_matches = [
        (name, start, end)
        for name, start, end in functions
        if _match_symbol_query(symbol_query, name)
    ]
    if not query_matches:
        raise ProfileError(
            "{}: no function symbols matching {!r} in {}. "
            "Available function symbols: {}".format(
                ctx,
                symbol_query,
                elf_path,
                ", ".join(available_symbols),
            )
        )

    # Auto-include compiler-generated clone siblings so -Os/-ffunction-sections
    # cannot silently move part of a target function into a clone that the
    # sweep never touches.  For every function the query matches, find all
    # symbols whose name strips down to the same base and include them.
    matched_names: set = {name for name, _, _ in query_matches}
    clone_additions: List[Tuple[str, int, Optional[int]]] = []
    clone_base_to_adds: Dict[str, List[str]] = {}
    seen_bases: set = set()
    for name, _, _ in query_matches:
        base = _strip_gcc_clone_suffixes(name)
        if base in seen_bases:
            continue
        seen_bases.add(base)
        siblings = _find_clone_siblings(base, functions, matched_names)
        if not siblings:
            continue
        clone_additions.extend(siblings)
        matched_names.update(s[0] for s in siblings)
        clone_base_to_adds[base] = [s[0] for s in siblings]

    matches = list(query_matches) + clone_additions

    resolved_ranges: List[Tuple[int, int]] = []
    seen_ranges: set = set()
    unresolved_symbols: List[str] = []
    total_bytes = 0
    total_points = 0
    query_match_names = {n for n, _, _ in query_matches}
    for name, start, end in matches:
        if end is None or end <= start:
            unresolved_symbols.append(name)
            continue
        if (start, end) in seen_ranges:
            continue
        seen_ranges.add((start, end))
        resolved_ranges.append((start, end))
        is_clone = name not in query_match_names
        points = _count_instruction_skip_fault_points(
            start,
            end,
            skip_count,
            elf_path=str(elf_path),
        )
        total_bytes += end - start
        total_points += points
        print(
            "Resolved {!r} -> {}{} [0x{:x}, 0x{:x}) ({} bytes, {} fault points)".format(
                symbol_query,
                name,
                " (clone sibling)" if is_clone else "",
                start,
                end,
                end - start,
                points,
            ),
            file=sys.stderr,
        )
    if unresolved_symbols:
        raise ProfileError(
            "{}: matched function symbols without a resolvable end address in {}: {}".format(
                ctx,
                elf_path,
                ", ".join(unresolved_symbols),
            )
        )
    # Summary line makes coverage totals visible in audit logs so a
    # run-over-run comparison catches silent coverage shrinkage.
    print(
        "Resolved {!r} -> {} symbol range(s), {} bytes, {} fault points total{}".format(
            symbol_query,
            len(resolved_ranges),
            total_bytes,
            total_points,
            " (incl. {} clone sibling(s): {})".format(
                sum(len(v) for v in clone_base_to_adds.values()),
                ", ".join(sorted(s for v in clone_base_to_adds.values() for s in v)),
            ) if clone_base_to_adds else "",
        ),
        file=sys.stderr,
    )
    return resolved_ranges


def _parse_timed_bit_corruption_config(
    raw: Optional[Dict[str, Any]],
) -> Optional[TimedBitCorruptionConfig]:
    """Parse timed_bit_corruption_config from profile YAML."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ProfileError(
            "fault_sweep.timed_bit_corruption_config: expected mapping"
        )
    pairs_raw = raw.get("pairs", [])
    if not isinstance(pairs_raw, list):
        raise ProfileError(
            "fault_sweep.timed_bit_corruption_config.pairs: expected list"
        )
    pairs = []
    for index, entry in enumerate(pairs_raw):
        context = "fault_sweep.timed_bit_corruption_config.pairs[{}]".format(
            index
        )
        if not isinstance(entry, dict):
            raise ProfileError("{}: expected mapping".format(context))
        trigger = entry.get("trigger", {})
        if isinstance(trigger, int):
            trigger = {"address": trigger}
        if not isinstance(trigger, dict):
            raise ProfileError("{}.trigger: expected mapping".format(context))
        if "symbol" in trigger:
            raise ProfileError(
                "{}.trigger.symbol is not supported; use an explicit address".format(
                    context
                )
            )
        if "address" not in trigger:
            raise ProfileError("{}.trigger.address is required".format(context))
        if "corrupt_address" not in entry:
            raise ProfileError("{}.corrupt_address is required".format(context))
        bit_flips = (
            _parse_int(entry["bit_flips"], "{}.bit_flips".format(context))
            if "bit_flips" in entry
            else 1
        )
        if bit_flips < 1:
            raise ProfileError("{}.bit_flips must be >= 1".format(context))
        pairs.append({
            "trigger": {
                "address": _parse_int(
                    trigger["address"],
                    "{}.trigger.address".format(context),
                )
            },
            "corrupt_address": _parse_int(
                entry["corrupt_address"],
                "{}.corrupt_address".format(context),
            ),
            "bit_flips": bit_flips,
        })
    return TimedBitCorruptionConfig(pairs=pairs)


def _parse_instruction_skip_config(
    raw: Optional[Dict[str, Any]],
    *,
    bootloader_elf: Optional[str] = None,
    profile_path: Optional[Path] = None,
) -> Optional[InstructionSkipConfig]:
    """Parse instruction_skip_config from fault_sweep YAML block."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ProfileError("instruction_skip_config: expected mapping")
    skip_count = (
        _parse_int(raw["skip_count"], "fault_sweep.instruction_skip_config.skip_count")
        if "skip_count" in raw
        else 1
    )
    if skip_count < 1:
        raise ProfileError(
            "fault_sweep.instruction_skip_config.skip_count: expected integer >= 1"
        )
    target_addresses_raw = raw.get("target_addresses", [])
    if not isinstance(target_addresses_raw, list):
        raise ProfileError("instruction_skip_config.target_addresses: expected list")
    target_addresses: List[Tuple[int, int]] = []
    for i, region in enumerate(target_addresses_raw):
        ctx = "instruction_skip_config.target_addresses[{}]".format(i)
        if not isinstance(region, dict):
            raise ProfileError("{}: expected mapping with start/end or symbol".format(ctx))
        has_symbol = "symbol" in region
        has_start = "start" in region
        has_end = "end" in region
        if has_symbol:
            if has_start or has_end:
                raise ProfileError(
                    "{}: use either symbol or start/end, not both".format(ctx)
                )
            symbol_query = str(_require(region, "symbol", ctx)).strip()
            if not symbol_query:
                raise ProfileError("{}.symbol: expected non-empty string".format(ctx))
            target_addresses.extend(
                _resolve_instruction_skip_symbol_targets(
                    symbol_query,
                    bootloader_elf=bootloader_elf,
                    profile_path=profile_path,
                    skip_count=skip_count,
                    ctx="{}.symbol".format(ctx),
                )
            )
            continue
        start = _parse_int(_require(region, "start", ctx), "{}.start".format(ctx))
        end = _parse_int(_require(region, "end", ctx), "{}.end".format(ctx))
        target_addresses.append((start, end))
    include_literal_pools = _parse_bool(
        raw.get("include_literal_pools", False),
        "fault_sweep.instruction_skip.include_literal_pools",
    )
    severity_model = str(raw.get("severity_model", "security") or "security").strip().lower()
    return InstructionSkipConfig(
        target_addresses=target_addresses,
        skip_count=skip_count,
        include_literal_pools=include_literal_pools,
        severity_model=severity_model,
    )



def _parse_probe_register(raw: Any, ctx: str) -> Tuple[str, int]:
    if isinstance(raw, int) and not isinstance(raw, bool):
        raw = "r{}".format(raw)
    text = str(raw or "r0").strip().lower()
    if not text:
        raise ProfileError("{}.return_register: expected non-empty register name".format(ctx))
    prefix = text[0]
    if prefix not in ("r", "w", "x"):
        raise ProfileError(
            "{}.return_register: expected rN/wN/xN register, got {!r}".format(ctx, text)
        )
    try:
        index = int(text[1:], 10)
    except Exception:
        raise ProfileError(
            "{}.return_register: expected numeric register suffix, got {!r}".format(
                ctx, text
            )
        )
    if not (0 <= index <= 15):
        raise ProfileError(
            "{}.return_register: expected register index 0-15, got {}".format(ctx, index)
        )
    return "r{}".format(index), index


def _parse_verification_probes(raw: Optional[Any]) -> List[VerificationProbeConfig]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("fault_sweep.verification_probes: expected list")
    probes: List[VerificationProbeConfig] = []
    seen_labels = set()
    for i, entry in enumerate(raw):
        ctx = "fault_sweep.verification_probes[{}]".format(i)
        if not isinstance(entry, dict):
            raise ProfileError("{}: expected mapping".format(ctx))
        symbol = _parse_non_empty_str(
            _require(entry, "symbol", ctx), "{}.symbol".format(ctx)
        )
        reg_name, reg_index = _parse_probe_register(
            entry.get("return_register", "r0"), ctx
        )
        success_value = _parse_int(
            entry.get("success_value", 0), "{}.success_value".format(ctx)
        )
        label = (
            _parse_non_empty_str(entry["label"], "{}.label".format(ctx))
            if entry.get("label") is not None
            else symbol
        )
        if label in seen_labels:
            raise ProfileError(
                "{}.label: duplicate verification probe label {!r}".format(ctx, label)
            )
        seen_labels.add(label)
        probes.append(
            VerificationProbeConfig(
                symbol=symbol,
                return_register=reg_name,
                return_register_index=reg_index,
                success_value=success_value,
                label=label,
            )
        )
    return probes


def _parse_verification_bypass_probe(raw: Optional[Any]) -> List[VerificationProbeConfig]:
    if raw is None:
        return []
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.verification_bypass_probe: expected mapping")
    enabled = _parse_bool(
        raw.get("enabled", False),
        "fault_sweep.verification_bypass_probe.enabled",
    )
    if not enabled:
        return []
    probe_functions = raw.get("probe_functions", [])
    if not isinstance(probe_functions, list):
        raise ProfileError(
            "fault_sweep.verification_bypass_probe.probe_functions: expected list"
        )
    normalized: List[Dict[str, Any]] = []
    for i, entry in enumerate(probe_functions):
        ctx = "fault_sweep.verification_bypass_probe.probe_functions[{}]".format(i)
        if not isinstance(entry, dict):
            raise ProfileError("{}: expected mapping".format(ctx))
        _parse_non_empty_str(_require(entry, "symbol", ctx), "{}.symbol".format(ctx))
        for label_key in ("label", "layer"):
            if entry.get(label_key) is not None:
                _parse_non_empty_str(
                    entry[label_key], "{}.{}".format(ctx, label_key)
                )
        normalized.append(
            {
                "symbol": _require(entry, "symbol", ctx),
                "return_register": entry.get("return_register", "r0"),
                "success_value": entry.get(
                    "success_value",
                    entry.get("expected_success_value", 0),
                ),
                "label": entry.get("label", entry.get("layer")),
            }
        )
    return _parse_verification_probes(normalized)


def _parse_verification_probe_config(raw: Dict[str, Any]) -> List[VerificationProbeConfig]:
    has_new = "verification_probes" in raw
    has_old = "verification_bypass_probe" in raw
    if has_new and has_old:
        raise ProfileError(
            "fault_sweep: use either verification_probes or "
            "verification_bypass_probe, not both"
        )
    if has_new:
        return _parse_verification_probes(raw.get("verification_probes"))
    if has_old:
        return _parse_verification_bypass_probe(raw.get("verification_bypass_probe"))
    return []


def _parse_function_return_probes(raw: Optional[Any]) -> List[FunctionReturnProbeConfig]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("fault_sweep.function_return_probes: expected list")
    probes: List[FunctionReturnProbeConfig] = []
    seen_labels = set()
    for i, entry in enumerate(raw):
        ctx = "fault_sweep.function_return_probes[{}]".format(i)
        if not isinstance(entry, dict):
            raise ProfileError("{}: expected mapping".format(ctx))
        symbol = str(_require(entry, "symbol", ctx)).strip()
        reg_name, reg_index = _parse_probe_register(
            entry.get("return_register", "r0"), ctx
        )
        label = str(entry.get("label", symbol)).strip()
        if label in seen_labels:
            raise ProfileError("{}.label: duplicate function return probe label {!r}".format(ctx, label))
        seen_labels.add(label)
        capture = str(entry.get("capture", "last") or "last").strip().lower()
        probes.append(
            FunctionReturnProbeConfig(
                symbol=symbol,
                return_register=reg_name,
                return_register_index=reg_index,
                label=label,
                capture=capture,
            )
        )
    return probes


def _parse_i2c_fault_config(raw):
    # type: (Optional[Dict[str, Any]]) -> Optional[I2CFaultConfig]
    """Parse i2c_fault_config block from fault_sweep YAML."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.i2c_fault_config: expected mapping")
    peripheral_name = (
        _parse_non_empty_str(
            raw["peripheral_name"], "fault_sweep.i2c_fault_config.peripheral_name"
        )
        if "peripheral_name" in raw
        else "i2cProxy"
    )
    target_address = (
        _parse_int(raw["target_address"], "fault_sweep.i2c_fault_config.target_address")
        if "target_address" in raw
        else 0
    )
    fault_types_raw = None
    if "fault_types" in raw:
        supplied = raw["fault_types"]
        fault_types_raw = [str(ft) for ft in supplied] if isinstance(supplied, list) else [str(supplied)]
        if not fault_types_raw:
            raise ProfileError(
                "fault_sweep.i2c_fault_config.fault_types cannot be empty; "
                "select the I2C types scheduled by fault_sweep.fault_types"
            )
    fault_at = (
        _parse_int(
            raw["fault_at_transaction"],
            "fault_sweep.i2c_fault_config.fault_at_transaction",
        )
        if "fault_at_transaction" in raw
        else 0
    )
    seed = (
        _parse_seed(raw["fault_seed"], "fault_sweep.i2c_fault_config.fault_seed")
        if "fault_seed" in raw
        else 0
    )
    return I2CFaultConfig(
        peripheral_name=peripheral_name,
        target_address=target_address,
        fault_types=fault_types_raw,
        fault_at_transaction=fault_at,
        fault_seed=seed,
    )


def _parse_metadata_fault(raw):
    """Parse metadata_fault config from fault_sweep YAML block."""
    if raw is None:
        return MetadataFaultConfig()
    if isinstance(raw, bool):
        return MetadataFaultConfig(enabled=raw)
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.metadata_fault: expected mapping or bool")
    enabled = _parse_bool(raw.get("enabled", False), "fault_sweep.metadata_fault.enabled")
    raw_types = raw.get("fault_types")
    fault_types = None
    if raw_types is not None:
        if isinstance(raw_types, str):
            raw_types = [raw_types]
        if not isinstance(raw_types, list):
            raise ProfileError("metadata_fault.fault_types: expected list of strings")
        valid_mf_types = {"power_loss", "bit_corruption", "command_drop"}
        fault_types = []
        for ft in raw_types:
            ft_str = str(ft).strip()
            if ft_str not in valid_mf_types:
                raise ProfileError(
                    "fault_sweep.metadata_fault.fault_types: unsupported type "
                    "'{}'; only {} are supported".format(
                        ft_str,
                        sorted(valid_mf_types),
                    )
                )
            fault_types.append(ft_str)
        if not fault_types:
            raise ProfileError(
                "fault_sweep.metadata_fault.fault_types: expected non-empty list"
            )
    return MetadataFaultConfig(enabled=enabled, fault_types=fault_types)


def _parse_metadata_delta(raw: Optional[Dict[str, Any]]) -> MetadataDeltaConfig:
    """Parse metadata_delta config from fault_sweep YAML block.

    Example YAML::

        metadata_delta:
          fields:
            - address: 0x000FC010
              name: boot_count
              min_delta: 1
              max_delta: 1
            - address: 0x000FC014
              name: rollback_min_version
              min_delta: 0
              when: "marker_written"
    """
    if raw is None:
        return MetadataDeltaConfig()
    if isinstance(raw, bool):
        return MetadataDeltaConfig(enabled=raw)
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.metadata_delta: expected mapping or bool")
    raw_fields = raw.get("fields")
    if raw_fields is None:
        return MetadataDeltaConfig(
            enabled=_parse_bool(
                raw.get("enabled", False), "fault_sweep.metadata_delta.enabled"
            )
        )
    if not isinstance(raw_fields, list):
        raise ProfileError("fault_sweep.metadata_delta.fields: expected list")
    fields: List[MetadataDeltaFieldConfig] = []
    for i, entry in enumerate(raw_fields):
        if not isinstance(entry, dict):
            raise ProfileError(
                "fault_sweep.metadata_delta.fields[{}]: expected mapping".format(i)
            )
        address_raw = entry.get("address")
        if address_raw is None:
            raise ProfileError(
                "fault_sweep.metadata_delta.fields[{}]: 'address' is required".format(i)
            )
        address = _parse_int(address_raw, "metadata_delta.fields[{}].address".format(i))
        name = str(entry.get("name", "field_{}".format(i))).strip()
        min_delta = entry.get("min_delta")
        max_delta = entry.get("max_delta")
        when = entry.get("when")
        if min_delta is not None:
            min_delta = int(min_delta)
        if max_delta is not None:
            max_delta = int(max_delta)
        if when is not None:
            when = str(when).strip()
            valid_when = {"always", "marker_written", "marker_not_written"}
            if when not in valid_when:
                raise ProfileError(
                    "fault_sweep.metadata_delta.fields[{}].when: expected one of {}, "
                    "got '{}'".format(i, sorted(valid_when), when)
                )
        fields.append(MetadataDeltaFieldConfig(
            address=address,
            name=name,
            min_delta=min_delta,
            max_delta=max_delta,
            when=when,
        ))
    enabled = _parse_bool(
        raw.get("enabled", len(fields) > 0),
        "fault_sweep.metadata_delta.enabled",
    )
    return MetadataDeltaConfig(enabled=enabled, fields=fields)


def _parse_config_checks(raw: Optional[List[Any]]) -> List[ConfigCheck]:
    """Parse config_checks from success_criteria YAML block."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("success_criteria.config_checks: expected list")
    checks: List[ConfigCheck] = []
    for i, entry in enumerate(raw):
        ctx = "success_criteria.config_checks[{}]".format(i)
        if not isinstance(entry, dict):
            raise ProfileError("{}: expected mapping".format(ctx))
        has_address = "address" in entry
        has_symbol = "symbol" in entry
        if has_address and has_symbol:
            raise ProfileError("{}: use either address or symbol, not both".format(ctx))
        symbol = _parse_check_symbol(entry, ctx)
        address = (
            _parse_uint32(_require(entry, "address", ctx), "{}.address".format(ctx))
            if not has_symbol
            else None
        )
        expected: Optional[int] = None
        if "expected" in entry:
            expected = _parse_int(entry["expected"], "{}.expected".format(ctx))
        nonzero = _parse_bool(
            entry.get("nonzero", False), "{}.nonzero".format(ctx)
        )
        mask: Optional[int] = None
        if "mask" in entry:
            mask = _parse_int(entry["mask"], "{}.mask".format(ctx))
        expected_masked: Optional[int] = None
        if "expected_masked" in entry:
            expected_masked = _parse_int(
                entry["expected_masked"], "{}.expected_masked".format(ctx)
            )
        range_min: Optional[int] = None
        range_max: Optional[int] = None
        if "range" in entry:
            rng = entry["range"]
            if isinstance(rng, dict):
                if "min" in rng:
                    range_min = _parse_int(rng["min"], "{}.range.min".format(ctx))
                if "max" in rng:
                    range_max = _parse_int(rng["max"], "{}.range.max".format(ctx))
            else:
                raise ProfileError("{}.range: expected mapping".format(ctx))
        if range_min is not None and range_max is not None and range_min > range_max:
            raise ProfileError("{}.range: min must be <= max".format(ctx))
        if (mask is None) != (expected_masked is None):
            raise ProfileError(
                "{}: mask and expected_masked must be configured together".format(ctx)
            )
        if expected is None and not nonzero and mask is None and range_min is None and range_max is None:
            raise ProfileError(
                "{}: must specify at least one of expected, nonzero, mask+expected_masked, or range".format(
                    ctx
                )
            )
        checks.append(ConfigCheck(
            address=address,
            expected=expected,
            nonzero=nonzero,
            mask=mask,
            expected_masked=expected_masked,
            range_min=range_min,
            range_max=range_max,
            image=_parse_check_image(entry, ctx),
            symbol=symbol,
        ))
    return checks


def _parse_boot_register_values(
    raw: Optional[Dict[str, Any]],
) -> Optional[Dict[str, int]]:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ProfileError("success_criteria.boot_register_values: expected mapping")
    result: Dict[str, int] = {}
    for name, val in raw.items():
        result[str(name)] = _parse_int(val, "boot_register_values.{}".format(name))
    return result


def _parse_boot_register_pre_writes_list(
    raw: Optional[List[Any]],
) -> List[BootRegisterPreWrite]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("boot_register_pre_writes: expected list")
    writes: List[BootRegisterPreWrite] = []
    for i, entry in enumerate(raw):
        ctx = "boot_register_pre_writes[{}]".format(i)
        if not isinstance(entry, dict):
            raise ProfileError("{}: expected mapping".format(ctx))
        address = _parse_int(
            _require(entry, "address", ctx), "{}.address".format(ctx)
        )
        value = _parse_int(
            _require(entry, "value", ctx), "{}.value".format(ctx)
        )
        writes.append(BootRegisterPreWrite(address=address, value=value))
    return writes


def _parse_boot_registers_list(
    raw: Optional[List[Any]],
) -> List[BootRegisterDef]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("boot_registers: expected list")
    regs: List[BootRegisterDef] = []
    for i, entry in enumerate(raw):
        ctx = "boot_registers[{}]".format(i)
        if not isinstance(entry, dict):
            raise ProfileError("{}: expected mapping".format(ctx))
        address = _parse_int(
            _require(entry, "address", ctx), "{}.address".format(ctx)
        )
        name = str(_require(entry, "name", ctx))
        regs.append(BootRegisterDef(address=address, name=name))
    return regs


def _parse_write_order_constraints_list(
    raw: Optional[List[Any]],
) -> List[WriteOrderConstraint]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("write_order_constraints: expected list")
    constraints: List[WriteOrderConstraint] = []
    for i, entry in enumerate(raw):
        ctx = "write_order_constraints[{}]".format(i)
        if not isinstance(entry, dict):
            raise ProfileError("{}: expected mapping".format(ctx))
        first = entry.get("first")
        then = entry.get("then")
        if not isinstance(first, dict) or not isinstance(then, dict):
            raise ProfileError("{}: 'first' and 'then' must be mappings".format(ctx))
        constraints.append(WriteOrderConstraint(
            first_start=_parse_int(
                _require(first, "start", ctx + ".first"), ctx + ".first.start"
            ),
            first_size=_parse_int(
                _require(first, "size", ctx + ".first"), ctx + ".first.size"
            ),
            then_start=_parse_int(
                _require(then, "start", ctx + ".then"), ctx + ".then.start"
            ),
            then_size=_parse_int(
                _require(then, "size", ctx + ".then"), ctx + ".then.size"
            ),
            label=str(entry.get("label", "")),
            bidirectional=_parse_bool(
                entry.get("bidirectional", False),
                "{}.bidirectional".format(ctx),
            ),
        ))
    return constraints


def _parse_nvs_region(raw: Optional[Dict[str, Any]]) -> Optional[NvsRegionConfig]:
    """Parse nvs_region from profile YAML."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ProfileError("nvs_region: expected mapping")
    address = _parse_uint32(
        _require(raw, "address", "nvs_region"), "nvs_region.address"
    )
    size = _parse_int(
        _require(raw, "size", "nvs_region"), "nvs_region.size"
    )
    if size <= 0:
        raise ProfileError("nvs_region.size: must be > 0, got {}".format(size))
    snapshot = raw.get("snapshot")
    if snapshot is not None:
        snapshot = str(snapshot)
    parent = raw.get("parent")
    if parent is not None:
        parent = str(parent).strip()
        if not parent:
            raise ProfileError("nvs_region.parent: expected non-empty ownership id")
    return NvsRegionConfig(
        address=address,
        size=size,
        snapshot=snapshot,
        parent=parent,
    )


def _parse_nvs_corruption(raw: Optional[Dict[str, Any]]) -> NvsCorruptionConfig:
    """Parse nvs_corruption config from fault_sweep YAML block."""
    if raw is None:
        return NvsCorruptionConfig()
    if isinstance(raw, bool):
        return NvsCorruptionConfig(enabled=raw)
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.nvs_corruption: expected mapping or bool")
    enabled = _parse_bool(raw.get("enabled", False), "fault_sweep.nvs_corruption.enabled")
    modes = raw.get("modes")
    if modes is not None:
        if isinstance(modes, str):
            modes = [modes]
        if not isinstance(modes, list):
            raise ProfileError("nvs_corruption.modes: expected list of strings")
        valid_modes = {"bit_flip", "partial_erase", "truncate", "truncation", "scramble"}
        normalized = []
        for m in modes:
            if m not in valid_modes:
                raise ProfileError(
                    "nvs_corruption.modes: unknown mode '{}', expected one of {}".format(
                        m, sorted(valid_modes)
                    )
                )
            # Normalize 'truncation' -> 'truncate' for consistency with fault_inject.py.
            normalized.append("truncate" if m == "truncation" else m)
        modes = normalized
    bit_flip_counts = raw.get("bit_flip_counts")
    if bit_flip_counts is not None:
        if not isinstance(bit_flip_counts, list):
            raise ProfileError(
                "nvs_corruption.bit_flip_counts: expected list of integers"
            )
        bit_flip_counts = [
            _parse_int(x, "fault_sweep.nvs_corruption.bit_flip_counts[{}]".format(idx))
            for idx, x in enumerate(bit_flip_counts)
        ]
        for c in bit_flip_counts:
            if c < 1:
                raise ProfileError(
                    "nvs_corruption.bit_flip_counts: values must be >= 1"
                )
    erase_fractions = raw.get("erase_fractions")
    if erase_fractions is not None:
        if not isinstance(erase_fractions, list):
            raise ProfileError(
                "nvs_corruption.erase_fractions: expected list of floats"
            )
        parsed_fractions = []
        for idx, x in enumerate(erase_fractions):
            f = _parse_positive_float(
                x, "fault_sweep.nvs_corruption.erase_fractions[{}]".format(idx)
            )
            if not (0.0 < f <= 1.0):
                raise ProfileError(
                    "nvs_corruption.erase_fractions: values must be in (0.0, 1.0]"
                )
            parsed_fractions.append(f)
        erase_fractions = parsed_fractions
    truncate_offsets = raw.get("truncate_offsets")
    if truncate_offsets is not None:
        if not isinstance(truncate_offsets, list):
            raise ProfileError(
                "nvs_corruption.truncate_offsets: expected list of integers or null"
            )
        truncate_offsets = [
            _parse_int(x, "fault_sweep.nvs_corruption.truncate_offsets[{}]".format(idx))
            if x is not None
            else None
            for idx, x in enumerate(truncate_offsets)
        ]
        for offset in truncate_offsets:
            if offset is not None and offset < 0:
                raise ProfileError(
                    "nvs_corruption.truncate_offsets: values must be "
                    "non-negative integers or null"
                )
    seed = (
        _parse_seed(raw["seed"], "fault_sweep.nvs_corruption.seed")
        if "seed" in raw
        else 0
    )
    return NvsCorruptionConfig(
        enabled=enabled,
        modes=modes,
        bit_flip_counts=bit_flip_counts,
        erase_fractions=erase_fractions,
        truncate_offsets=truncate_offsets,
        seed=seed,
    )


def _parse_security_policy(raw: Optional[Dict[str, Any]]) -> SecurityPolicyConfig:
    if raw is None:
        return SecurityPolicyConfig()
    if not isinstance(raw, dict):
        raise ProfileError("security_policy: expected mapping")
    anti_rollback = _parse_bool(
        raw.get("anti_rollback", False), "security_policy.anti_rollback"
    )
    minimum_version: Optional[int] = None
    if "minimum_version" in raw:
        minimum_version = _parse_int(
            raw["minimum_version"], "security_policy.minimum_version"
        )
        if minimum_version < 0:
            raise ProfileError(
                "security_policy.minimum_version: expected non-negative integer, got {}".format(
                    minimum_version
                )
            )
    toctou_protection = _parse_bool(
        raw.get("toctou_protection", False),
        "security_policy.toctou_protection",
    )
    return SecurityPolicyConfig(
        anti_rollback=anti_rollback,
        minimum_version=minimum_version,
        toctou_protection=toctou_protection,
    )

def _parse_residual_image(
    raw: Optional[Dict[str, Any]],
    slots: Dict[str, SlotConfig],
    images: Optional[Dict[str, str]] = None,
) -> Optional[ResidualImageConfig]:
    """Parse the optional residual_image section from profile YAML."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ProfileError("residual_image: expected mapping")
    slot = str(raw.get("slot", "")).strip()
    if not slot:
        raise ProfileError("residual_image.slot: required field")
    if slot not in slots:
        raise ProfileError(
            "residual_image.slot: '{}' not found in memory.slots. "
            "Available: {}".format(slot, sorted(slots.keys()))
        )
    prior_image = raw.get("prior_image")
    if prior_image:
        prior_image = str(prior_image)
    else:
        prior_image = None
    fill_pattern: Optional[int] = None
    if "fill_pattern" in raw:
        fill_pattern = _parse_int(raw["fill_pattern"], "residual_image.fill_pattern")
    # At least one of prior_image or fill_pattern is required.
    if not prior_image and fill_pattern is None:
        raise ProfileError(
            "residual_image: at least one of prior_image or fill_pattern is required"
        )
    actual_image = None
    if images is not None:
        actual_image = images.get(slot)
        if actual_image is not None:
            actual_image = str(actual_image).strip()
    if images is not None and not actual_image:
        raise ProfileError(
            "residual_image.slot: '{}' has no image configured in the images "
            "section. residual_image requires an actual image in the target "
            "slot to overwrite the residual data.".format(slot)
        )
    return ResidualImageConfig(
        slot=slot,
        prior_image=prior_image,
        fill_pattern=fill_pattern,
    )


def _parse_fault_distribution(raw: Optional[Dict[str, Any]]) -> Optional[FaultDistributionConfig]:
    """Parse fault_distribution config from fault_sweep YAML block."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.fault_distribution: expected mapping")
    raw_mode = raw["mode"] if "mode" in raw else "uniform"
    if not isinstance(raw_mode, str):
        raise ProfileError(
            "fault_sweep.fault_distribution.mode: must be 'uniform' or 'clustered', got {!r}".format(
                raw_mode
            )
        )
    mode = raw_mode.strip().lower()
    if mode not in ("uniform", "clustered"):
        raise ProfileError(
            "fault_sweep.fault_distribution.mode: must be 'uniform' or 'clustered', got {!r}".format(
                mode
            )
        )
    cluster_start = 0
    cluster_end = 0
    if "cluster_sectors" in raw:
        cluster_sectors = raw["cluster_sectors"]
        if not isinstance(cluster_sectors, list) or len(cluster_sectors) != 2:
            raise ProfileError(
                "fault_sweep.fault_distribution.cluster_sectors: expected [start, end] pair"
            )
        cluster_start = _parse_int(
            cluster_sectors[0], "fault_sweep.fault_distribution.cluster_sectors[0]"
        )
        cluster_end = _parse_int(
            cluster_sectors[1], "fault_sweep.fault_distribution.cluster_sectors[1]"
        )
    elif mode == "clustered" or "cluster_start" in raw or "cluster_end" in raw:
        cluster_start = _parse_int(
            raw["cluster_start"] if "cluster_start" in raw else 0,
            "fault_sweep.fault_distribution.cluster_start",
        )
        cluster_end = _parse_int(
            raw["cluster_end"] if "cluster_end" in raw else 0,
            "fault_sweep.fault_distribution.cluster_end",
        )
    if mode == "clustered" and cluster_end <= cluster_start:
        raise ProfileError(
            "fault_sweep.fault_distribution: cluster_end (0x{:X}) must be > cluster_start (0x{:X})".format(
                cluster_end, cluster_start
            )
        )
    flip_in = (
        _parse_probability(
            raw["flip_probability_in_cluster"],
            "fault_sweep.fault_distribution.flip_probability_in_cluster",
        )
        if "flip_probability_in_cluster" in raw
        else 0.1
    )
    flip_out = (
        _parse_probability(
            raw["flip_probability_outside"],
            "fault_sweep.fault_distribution.flip_probability_outside",
        )
        if "flip_probability_outside" in raw
        else 0.001
    )
    seed = (
        _parse_seed(raw["seed"], "fault_sweep.fault_distribution.seed")
        if "seed" in raw
        else 0
    )
    try:
        return FaultDistributionConfig(
            mode=mode,
            cluster_start=cluster_start,
            cluster_end=cluster_end,
            flip_probability_in_cluster=flip_in,
            flip_probability_outside=flip_out,
            seed=seed,
        )
    except ValueError as exc:
        raise ProfileError("fault_sweep.fault_distribution: {}".format(exc)) from exc


def _normalize_state_fuzzer_metadata_model(raw: Any) -> Any:
    if raw is None:
        return "ab_replica"
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ProfileError("state_fuzzer.metadata_model: expected non-empty string or mapping")
        return text
    if not isinstance(raw, dict):
        raise ProfileError("state_fuzzer.metadata_model: expected string or mapping")

    base_address = _parse_int(
        _require(raw, "base_address", "state_fuzzer.metadata_model"),
        "state_fuzzer.metadata_model.base_address",
    )
    fields_raw = raw.get("fields")
    if not isinstance(fields_raw, list) or not fields_raw:
        raise ProfileError("state_fuzzer.metadata_model.fields: expected non-empty list")

    normalized_fields: List[Dict[str, Any]] = []
    crc_fields = 0
    for i, entry in enumerate(fields_raw):
        if not isinstance(entry, dict):
            raise ProfileError(
                "state_fuzzer.metadata_model.fields[{}]: expected mapping".format(i)
            )
        name = str(_require(entry, "name", "state_fuzzer.metadata_model.fields[{}]".format(i))).strip()
        if not name:
            raise ProfileError(
                "state_fuzzer.metadata_model.fields[{}].name: expected non-empty string".format(i)
            )
        offset = _parse_int(
            _require(entry, "offset", "state_fuzzer.metadata_model.fields[{}]".format(i)),
            "state_fuzzer.metadata_model.fields[{}].offset".format(i),
        )
        size = _parse_int(
            _require(entry, "size", "state_fuzzer.metadata_model.fields[{}]".format(i)),
            "state_fuzzer.metadata_model.fields[{}].size".format(i),
        )
        if offset < 0:
            raise ProfileError(
                "state_fuzzer.metadata_model.fields[{}].offset: expected >= 0".format(i)
            )
        if size <= 0:
            raise ProfileError(
                "state_fuzzer.metadata_model.fields[{}].size: expected > 0".format(i)
            )

        normalized: Dict[str, Any] = {
            "name": name,
            "offset": offset,
            "size": size,
        }
        if "type" in entry:
            field_type = str(entry.get("type", "")).strip()
            if not field_type:
                raise ProfileError(
                    "state_fuzzer.metadata_model.fields[{}].type: expected non-empty string".format(i)
                )
            normalized["type"] = field_type
            if field_type == "computed_crc32":
                crc_fields += 1
        if "valid" in entry:
            valid_raw = entry.get("valid")
            if not isinstance(valid_raw, list) or not valid_raw:
                raise ProfileError(
                    "state_fuzzer.metadata_model.fields[{}].valid: expected non-empty list".format(i)
                )
            normalized["valid"] = [
                _parse_int(v, "state_fuzzer.metadata_model.fields[{}].valid".format(i))
                for v in valid_raw
            ]
        if "valid_range" in entry:
            range_raw = entry.get("valid_range")
            if not isinstance(range_raw, list) or len(range_raw) != 2:
                raise ProfileError(
                    "state_fuzzer.metadata_model.fields[{}].valid_range: expected [min, max]".format(i)
                )
            lo = _parse_int(
                range_raw[0],
                "state_fuzzer.metadata_model.fields[{}].valid_range[0]".format(i),
            )
            hi = _parse_int(
                range_raw[1],
                "state_fuzzer.metadata_model.fields[{}].valid_range[1]".format(i),
            )
            if hi < lo:
                raise ProfileError(
                    "state_fuzzer.metadata_model.fields[{}].valid_range: max must be >= min".format(i)
                )
            normalized["valid_range"] = [lo, hi]
        normalized_fields.append(normalized)

    # Check for overlapping fields.
    sorted_fields = sorted(normalized_fields, key=lambda f: f["offset"])
    for j in range(1, len(sorted_fields)):
        prev = sorted_fields[j - 1]
        curr = sorted_fields[j]
        if curr["offset"] < prev["offset"] + prev["size"]:
            raise ProfileError(
                "state_fuzzer.metadata_model: fields '{}' and '{}' overlap".format(
                    prev["name"], curr["name"]
                )
            )

    if crc_fields > 1:
        raise ProfileError("state_fuzzer.metadata_model: at most one computed_crc32 field is supported")
    if crc_fields == 1:
        model_size = max(
            field["offset"] + field["size"] for field in normalized_fields
        )
        crc_field = next(
            field for field in normalized_fields
            if field.get("type") == "computed_crc32"
        )
        if crc_field["offset"] + crc_field["size"] != model_size:
            raise ProfileError(
                "state_fuzzer.metadata_model: computed_crc32 field must be the final field"
            )

    normalized_model: Dict[str, Any] = {
        "base_address": base_address,
        "fields": normalized_fields,
    }
    if "fill" in raw:
        fill = _parse_int(raw.get("fill"), "state_fuzzer.metadata_model.fill")
        if not 0 <= fill <= 0xFF:
            raise ProfileError("state_fuzzer.metadata_model.fill: expected byte value 0..255")
        normalized_model["fill"] = fill
    return normalized_model


def _parse_state_fuzzer(raw: Optional[Dict[str, Any]]) -> StateFuzzerConfig:
    if raw is None:
        return StateFuzzerConfig()
    if not isinstance(raw, dict):
        raise ProfileError("state_fuzzer: expected mapping")
    iterations = _parse_int(raw.get("iterations", 100), "state_fuzzer.iterations")
    if iterations <= 0:
        raise ProfileError("state_fuzzer.iterations: expected integer > 0")
    return StateFuzzerConfig(
        enabled=_parse_bool(raw.get("enabled", False), "state_fuzzer.enabled"),
        metadata_model=_normalize_state_fuzzer_metadata_model(raw.get("metadata_model")),
        iterations=iterations,
        seed=_parse_seed(
            raw["seed"] if "seed" in raw else 0, "state_fuzzer.seed"
        ),
    )


def _parse_runtime_mapping(raw: Any, context: str) -> Dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ProfileError("{}: expected mapping".format(context))
    if any(not isinstance(key, str) or not key for key in raw):
        raise ProfileError("{}: keys must be non-empty strings".format(context))
    try:
        return json.loads(json.dumps(raw, sort_keys=True))
    except (TypeError, ValueError) as exc:
        raise ProfileError("{}: values must be JSON-compatible: {}".format(context, exc))


_MACHINE_PROPERTY_NAME_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$"
)
_BOOT_CYCLE_HOOK_MAPPING_KEYS = _schema_strict_keys("fault_sweep.boot_cycle_hook")


def _parse_machine_properties(raw: Any, context: str) -> Dict[str, Dict[str, Any]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ProfileError("{}: expected mapping of peripheral -> {{property: value}}".format(context))
    parsed: Dict[str, Dict[str, Any]] = {}
    for periph_raw, props_raw in raw.items():
        if not isinstance(periph_raw, str) or not periph_raw.strip():
            raise ProfileError("{}: peripheral names must be non-empty strings".format(context))
        periph = periph_raw.strip()
        if not isinstance(props_raw, dict) or not props_raw:
            raise ProfileError(
                "{}.{}: expected non-empty mapping of property -> scalar value".format(
                    context, periph
                )
            )
        periph_props: Dict[str, Any] = {}
        for prop_raw, val in props_raw.items():
            if not isinstance(prop_raw, str) or not _MACHINE_PROPERTY_NAME_RE.fullmatch(
                prop_raw.strip()
            ):
                raise ProfileError(
                    "{}.{}: invalid property name {!r}".format(context, periph, prop_raw)
                )
            prop = prop_raw.strip()
            if isinstance(val, bool):
                periph_props[prop] = val
            elif isinstance(val, int):
                periph_props[prop] = val
            elif isinstance(val, float):
                if not math.isfinite(val):
                    raise ProfileError(
                        "{}.{}.{}: float value must be finite".format(context, periph, prop)
                    )
                periph_props[prop] = val
            elif isinstance(val, str):
                periph_props[prop] = val
            else:
                raise ProfileError(
                    "{}.{}.{}: expected scalar (bool, int, float, or str), got {}".format(
                        context, periph, prop, type(val).__name__
                    )
                )
        parsed[periph] = periph_props
    return parsed


def _parse_boot_cycle_hook_spec(
    raw_hook: Any,
    *,
    raw_mutates: Any = None,
    raw_skip: Any = None,
    context: str,
    allow_empty_clear: bool = False,
) -> Tuple[Optional[str], bool, bool]:
    if raw_hook is None:
        if raw_mutates is not None:
            raise ProfileError(
                "{}_mutates_state requires {} to be configured".format(context, context)
            )
        if raw_skip is not None:
            raise ProfileError(
                "{}_skip_on_terminal_fault requires {} to be configured".format(context, context)
            )
        return None, True, False
    if isinstance(raw_hook, dict):
        unknown = sorted(set(raw_hook) - _BOOT_CYCLE_HOOK_MAPPING_KEYS)
        if unknown:
            raise ProfileError(
                "{}: unknown key(s): {}".format(context, ", ".join(unknown))
            )
        if "path" in raw_hook and "script" in raw_hook:
            raise ProfileError(
                "{}: specify either 'path' or 'script', not both".format(context)
            )
        path_raw = raw_hook.get("path") if "path" in raw_hook else raw_hook.get("script")
        if not isinstance(path_raw, str) or not path_raw.strip():
            raise ProfileError("{}: expected non-empty 'path' or 'script'".format(context))
        hook_path = path_raw.strip()
        dict_mutates = raw_hook.get("mutates_state")
        dict_skip = raw_hook.get("skip_on_terminal_fault")
        if dict_mutates is not None and raw_mutates is not None:
            raise ProfileError(
                "{}: cannot set both mutates_state and boot_cycle_hook_mutates_state".format(
                    context
                )
            )
        if dict_skip is not None and raw_skip is not None:
            raise ProfileError(
                "{}: cannot set both skip_on_terminal_fault and "
                "boot_cycle_hook_skip_on_terminal_fault".format(context)
            )
        eff_mutates_raw = dict_mutates if dict_mutates is not None else raw_mutates
        eff_skip_raw = dict_skip if dict_skip is not None else raw_skip
        eff_mutates = (
            _parse_bool(eff_mutates_raw, "{}.mutates_state".format(context))
            if eff_mutates_raw is not None
            else True
        )
        eff_skip = (
            _parse_bool(eff_skip_raw, "{}.skip_on_terminal_fault".format(context))
            if eff_skip_raw is not None
            else (not eff_mutates)
        )
        return hook_path, eff_mutates, eff_skip
    if not isinstance(raw_hook, str):
        raise ProfileError("{}: expected path string or mapping".format(context))
    hook_path = raw_hook.strip()
    if not hook_path:
        if allow_empty_clear:
            return None, True, False
        raise ProfileError("{}: expected non-empty path".format(context))
    eff_mutates = (
        _parse_bool(raw_mutates, "{}_mutates_state".format(context))
        if raw_mutates is not None
        else True
    )
    eff_skip = (
        _parse_bool(raw_skip, "{}_skip_on_terminal_fault".format(context))
        if raw_skip is not None
        else (not eff_mutates)
    )
    return hook_path, eff_mutates, eff_skip


def _parse_cut_rotation(raw: Any) -> Optional[Dict[str, int]]:
    """Parse ``fault_sweep.cut_rotation`` into ``{"count": M, "index": N}``."""
    context = "fault_sweep.cut_rotation"
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ProfileError("{}: expected mapping with count and index".format(context))
    unknown = sorted(str(key) for key in set(raw) - {"count", "index"})
    if unknown:
        raise ProfileError(
            "{}: unknown field(s): {}".format(context, ", ".join(unknown))
        )
    values = {}
    for key in ("count", "index"):
        value = _require(raw, key, context)
        if isinstance(value, bool) or not isinstance(value, int):
            raise ProfileError("{}.{}: expected integer".format(context, key))
        values[key] = int(value)
    if values["count"] < 1:
        raise ProfileError("{}.count: expected integer >= 1".format(context))
    if not 0 <= values["index"] < values["count"]:
        raise ProfileError(
            "{}.index: expected integer in [0, count), got {} of {}".format(
                context, values["index"], values["count"]
            )
        )
    return values


def _parse_stimulus_frames(raw: Any, context: str) -> List[Dict[str, Any]]:
    if raw is None:
        return []
    entries = raw if isinstance(raw, list) else [raw]
    if not entries:
        raise ProfileError("{}: expected non-empty list".format(context))
    allowed = {
        "peripheral", "boot_index", "frames", "idle_symbol", "quiet_gap",
        "not_before_tick", "handoff", "delivery", "operation_symbol",
        "after_operations",
    }
    parsed: List[Dict[str, Any]] = []
    for index, entry in enumerate(entries):
        item_context = "{}[{}]".format(context, index)
        if not isinstance(entry, dict):
            raise ProfileError("{}: expected mapping".format(item_context))
        unknown = sorted(set(entry) - allowed)
        if unknown:
            raise ProfileError(
                "{}: unknown field(s): {}".format(item_context, ", ".join(unknown))
            )
        peripheral = entry.get("peripheral")
        if not isinstance(peripheral, str) or not peripheral.strip():
            raise ProfileError("{}.peripheral: expected non-empty string".format(item_context))
        frames = entry.get("frames")
        if not isinstance(frames, list) or not frames:
            raise ProfileError("{}.frames: expected non-empty list".format(item_context))
        try:
            normalized_frames = json.loads(json.dumps(frames))
        except (TypeError, ValueError) as exc:
            raise ProfileError(
                "{}.frames: values must be JSON-compatible: {}".format(item_context, exc)
            )
        boot_index = _parse_int(entry.get("boot_index", 0), item_context + ".boot_index")
        quiet_gap = _parse_int(entry.get("quiet_gap", 1), item_context + ".quiet_gap")
        if boot_index < 0:
            raise ProfileError("{}.boot_index: expected non-negative integer".format(item_context))
        if quiet_gap < 0:
            raise ProfileError("{}.quiet_gap: expected non-negative integer".format(item_context))
        idle_symbol = entry.get("idle_symbol")
        if idle_symbol is not None:
            if not isinstance(idle_symbol, str) or not idle_symbol.strip():
                raise ProfileError("{}.idle_symbol: expected non-empty string".format(item_context))
            idle_symbol = idle_symbol.strip()
        not_before_tick = entry.get("not_before_tick")
        if not_before_tick is not None:
            not_before_tick = _parse_int(
                not_before_tick, item_context + ".not_before_tick"
            )
            if not_before_tick < 0:
                raise ProfileError(
                    "{}.not_before_tick: expected non-negative integer".format(item_context)
                )
            if not idle_symbol:
                raise ProfileError(
                    "{}.not_before_tick requires idle_symbol".format(item_context)
                )
        handoff = str(entry.get("handoff") or "").strip().lower() or None
        if handoff not in (None, "response"):
            raise ProfileError(
                "{}.handoff: expected 'response'".format(item_context)
            )
        parsed_item = {
            "peripheral": peripheral.strip(),
            "boot_index": boot_index,
            "frames": normalized_frames,
            "idle_symbol": idle_symbol,
            "quiet_gap": quiet_gap,
            "not_before_tick": not_before_tick,
        }
        if handoff is not None:
            parsed_item["handoff"] = handoff
        delivery = str(entry.get("delivery") or "").strip().lower() or None
        if delivery not in (None, "idle", "back_to_back", "during_operation"):
            raise ProfileError(
                "{}.delivery: expected idle, back_to_back, or during_operation".format(
                    item_context
                )
            )
        operation_symbol = entry.get("operation_symbol")
        if operation_symbol is not None:
            if not isinstance(operation_symbol, str) or not operation_symbol.strip():
                raise ProfileError(
                    "{}.operation_symbol: expected non-empty string".format(item_context)
                )
            operation_symbol = operation_symbol.strip()
        after_operations = entry.get("after_operations")
        if after_operations is not None:
            after_operations = _parse_int(
                after_operations, item_context + ".after_operations"
            )
            if after_operations < 0:
                raise ProfileError(
                    "{}.after_operations: expected non-negative integer".format(
                        item_context
                    )
                )
        if delivery != "during_operation":
            if operation_symbol is not None or after_operations:
                raise ProfileError(
                    "{}: operation_symbol and after_operations require "
                    "delivery: during_operation".format(item_context)
                )
        elif operation_symbol is None:
            if after_operations:
                raise ProfileError(
                    "{}.after_operations requires operation_symbol".format(item_context)
                )
            if not idle_symbol:
                raise ProfileError(
                    "{}: delivery: during_operation requires operation_symbol "
                    "or idle_symbol".format(item_context)
                )
        # Entries without the keys keep the payload they had before.
        if delivery not in (None, "idle"):
            parsed_item["delivery"] = delivery
        if operation_symbol is not None:
            parsed_item["operation_symbol"] = operation_symbol
        if after_operations:
            parsed_item["after_operations"] = after_operations
        parsed.append(parsed_item)
    return parsed


def _parse_state_probe(raw: Optional[Any]) -> Optional[StateProbeConfig]:
    if raw is None:
        return None
    if isinstance(raw, str):
        text = raw.strip()
        return StateProbeConfig(script=text) if text else None
    if not isinstance(raw, dict):
        raise ProfileError("state_probe: expected mapping or string path")
    script = str(_require(raw, "script", "state_probe")).strip()
    if not script:
        raise ProfileError("state_probe.script: expected non-empty path")
    required_paths_raw = raw.get("required_paths", [])
    if isinstance(required_paths_raw, str):
        required_paths = [required_paths_raw.strip()] if required_paths_raw.strip() else []
    elif isinstance(required_paths_raw, list):
        required_paths = []
        for i, entry in enumerate(required_paths_raw):
            value = str(entry).strip()
            if not value:
                raise ProfileError(
                    "state_probe.required_paths[{}]: expected non-empty string".format(i)
                )
            required_paths.append(value)
    else:
        raise ProfileError("state_probe.required_paths: expected string or list of strings")
    contract_version = int(raw.get("contract_version", 1))
    if contract_version < 1:
        raise ProfileError("state_probe.contract_version: expected integer >= 1")
    format_name = (
        _parse_non_empty_str(raw["format"], "state_probe.format")
        if raw.get("format") is not None
        else "tardigrade.semantic-state/v1"
    )
    return StateProbeConfig(
        script=script,
        format=format_name,
        contract_version=contract_version,
        required_paths=required_paths,
        config=_parse_runtime_mapping(raw.get("config"), "state_probe.config"),
    )


_TARGET_SOURCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+:/@-]{0,255}$")
_TARGET_SOURCE_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")


def _parse_target_source(raw: Optional[Any]) -> Optional[TargetSourceConfig]:
    """Parse explicit target-source provenance without inspecting runtime paths.

    ``revision`` is an opaque, bounded source identifier so this remains
    target-neutral (for example, a non-Git source can use its own immutable
    revision).  The ``commit`` spelling is accepted as a stricter Git
    convenience and requires a complete SHA-1 or SHA-256 object ID.  The two
    spellings cannot be supplied together and reports always use ``revision``.
    """
    if raw is None:
        return None
    if isinstance(raw, str):
        revision = raw.strip()
        name = repository = None
    elif isinstance(raw, dict):
        _reject_unknown_keys(raw, _schema_strict_keys("target_source"), "target_source")
        for extra_str_key in ("license", "license_spdx", "build_command"):
            if extra_str_key in raw and raw[extra_str_key] is not None:
                _parse_non_empty_str(raw[extra_str_key], "target_source.{}".format(extra_str_key))
        if "revision" in raw and "commit" in raw:
            raise ProfileError(
                "target_source: specify only one of 'revision' or 'commit'"
            )
        revision_key = "commit" if "commit" in raw else "revision"
        if revision_key not in raw:
            raise ProfileError(
                "target_source: required field 'revision' (or 'commit') is missing"
            )
        revision = raw.get(revision_key)
        if not isinstance(revision, str):
            raise ProfileError(
                "target_source.{}: expected non-empty string".format(revision_key)
            )
        revision = revision.strip()
        name = raw.get("name")
        repository = raw.get("repository")
        for field_name, value in (("name", name), ("repository", repository)):
            if value is None:
                continue
            if not isinstance(value, str) or not value.strip():
                raise ProfileError(
                    "target_source.{}: expected non-empty string".format(field_name)
                )
            value = value.strip()
            if len(value) > 256 or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
                raise ProfileError(
                    "target_source.{}: contains unsupported characters or is too long".format(
                        field_name
                    )
                )
            if field_name == "name":
                name = value
            else:
                repository = value
    else:
        raise ProfileError("target_source: expected string or mapping")

    if not revision or len(revision) > 256 or not _TARGET_SOURCE_ID_RE.fullmatch(revision):
        raise ProfileError(
            "target_source.revision: expected a non-empty bounded source identifier"
        )
    if isinstance(raw, dict) and "commit" in raw and not _TARGET_SOURCE_COMMIT_RE.fullmatch(revision):
        raise ProfileError(
            "target_source.commit: expected a complete 40- or 64-character hexadecimal commit"
        )
    return TargetSourceConfig(revision, name=name, repository=repository)


def _known_finding_string_list(value: Any, context: str) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item.strip() for item in value
    ):
        raise ProfileError(context + ": expected strings")
    return sorted(set(item.strip() for item in value))


def _known_finding_cut_ranges(value: Any, context: str) -> Dict[str, List[Dict[str, int]]]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ProfileError(context + ": expected operation-kind mapping")
    aliases = {"w": "program", "write": "program", "e": "erase"}
    parsed: Dict[str, List[Dict[str, int]]] = {}
    for raw_kind, raw_ranges in value.items():
        kind = aliases.get(str(raw_kind).strip().lower(), str(raw_kind).strip().lower())
        if kind not in {"program", "erase"}:
            raise ProfileError(context + ": operation kind must be program or erase")
        ranges = raw_ranges
        if isinstance(ranges, (int, dict)):
            ranges = [ranges]
        elif (
            isinstance(ranges, list) and len(ranges) == 2
            and all(isinstance(item, int) and not isinstance(item, bool) for item in ranges)
        ):
            ranges = [ranges]
        if not isinstance(ranges, list) or not ranges:
            raise ProfileError(context + "." + kind + ": expected a non-empty range list")
        normalized: List[Dict[str, int]] = []
        for item in ranges:
            if isinstance(item, bool):
                raise ProfileError(context + "." + kind + ": invalid boolean range")
            if isinstance(item, int):
                start = end = item
            elif isinstance(item, list) and len(item) == 2:
                start, end = item
            elif isinstance(item, dict):
                start = item.get("start", item.get("min"))
                end = item.get("end", item.get("max"))
            else:
                raise ProfileError(context + "." + kind + ": invalid cut-index range")
            if (
                isinstance(start, bool) or isinstance(end, bool)
                or not isinstance(start, int) or not isinstance(end, int)
                or start < 0 or end < start
            ):
                raise ProfileError(
                    context + "." + kind + ": range must be non-negative start <= end"
                )
            normalized.append({"start": start, "end": end})
        parsed[kind] = normalized
    return parsed


def _known_finding_path_values(value: Any, context: str) -> Any:
    """Parse either an exact path set or an exact path-to-actual-value map."""
    if isinstance(value, dict):
        parsed: Dict[str, Any] = {}
        for raw_path, actual in value.items():
            path = str(raw_path).strip()
            if not path:
                raise ProfileError(context + ": expected non-empty path names")
            parsed[path] = actual
        return parsed
    return _known_finding_string_list(value, context)


def _known_finding_paths(value: Any, context: str) -> Dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ProfileError(context + ": expected mapping")
    unknown = sorted(
        set(value) - {
            "unchanged", "lost", "changed",
            "unchanged_paths", "lost_paths", "changed_paths",
        }
    )
    if unknown:
        raise ProfileError(context + ": unknown field(s): " + ", ".join(unknown))
    parsed: Dict[str, Any] = {}
    for canonical, aliases in (
        ("unchanged", ("unchanged", "unchanged_paths")),
        ("lost", ("lost", "lost_paths")),
        ("changed", ("changed", "changed_paths")),
    ):
        supplied = [value[key] for key in aliases if key in value]
        if len(supplied) > 1:
            raise ProfileError(context + ": duplicate " + canonical + " matcher")
        if supplied:
            parsed[canonical] = _known_finding_path_values(
                supplied[0], context + "." + canonical
            )
    return parsed


def _known_finding_chain_lengths(value: Any, context: str) -> List[int]:
    if isinstance(value, int) and not isinstance(value, bool):
        value = [value]
    if not isinstance(value, list) or not value:
        raise ProfileError(context + ": expected a positive integer or list")
    parsed: List[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or item <= 0:
            raise ProfileError(context + ": expected positive integers")
        parsed.append(item)
    return sorted(set(parsed))


def _known_finding_position_integer(
    value: Any, context: str, allow_string: bool = False
) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
    ) and not (allow_string and isinstance(value, str)):
        raise ProfileError(context + ": expected a non-negative integer")
    try:
        parsed = int(value, 0) if isinstance(value, str) else value
    except ValueError:
        raise ProfileError(context + ": expected a non-negative integer")
    if parsed < 0:
        raise ProfileError(context + ": expected a non-negative integer")
    return parsed


def _known_finding_target_range(value: Any, context: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ProfileError(context + ": expected mapping")
    if "range" in value:
        allowed = {"range", "start_offset", "end_offset", "min_offset", "max_offset"}
        unknown = sorted(set(value) - allowed)
        if unknown:
            raise ProfileError(context + ": unknown field(s): " + ", ".join(unknown))
        name = value.get("range")
        if not isinstance(name, str) or not name.strip():
            raise ProfileError(context + ".range: expected non-empty string")
        starts = [value[key] for key in ("start_offset", "min_offset") if key in value]
        ends = [value[key] for key in ("end_offset", "max_offset") if key in value]
        if len(starts) != 1 or len(ends) != 1:
            raise ProfileError(
                context + ": requires exactly one start/min and one end/max offset"
            )
        start = _known_finding_position_integer(starts[0], context + ".start_offset")
        end = _known_finding_position_integer(ends[0], context + ".end_offset")
        if end < start:
            raise ProfileError(context + ": offset range requires start <= end")
        return {"range": name.strip(), "start_offset": start, "end_offset": end}
    if set(value) != {"start", "end"}:
        raise ProfileError(
            context + ": expected range with offset bounds or absolute start/end"
        )
    start = _known_finding_position_integer(value["start"], context + ".start")
    end = _known_finding_position_integer(value["end"], context + ".end")
    if end < start:
        raise ProfileError(context + ": address range requires start <= end")
    return {"start": start, "end": end}


def _known_finding_chain_position(
    value: Any,
    context: str,
    _depth: int = 0,
    _inherited_operation: Optional[str] = None,
) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ProfileError(context + ": expected mapping")
    if _depth > 16:
        raise ProfileError(context + ": any_of nesting is too deep")
    operation = value.get("operation_kind", value.get("operation", value.get("kind")))
    range_value = value.get(
        "cut_index_ranges",
        value.get("cut_ranges", value.get("ranges", value.get("indices"))),
    )
    operation_keys = set(value).intersection({"program", "write", "w", "erase", "e"})
    allowed = {
        "operation_kind", "operation", "kind", "cut_index_ranges",
        "cut_ranges", "ranges", "indices", "program", "write", "w",
        "erase", "e", "position", "index", "function",
        "call_chain", "call_chains", "call_chain_contains", "cut_ids", "keys",
        "target", "address", "target_range", "target_ranges", "occurrence",
        "occurrence_range", "any_of",
    }
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ProfileError(context + ": unknown field(s): " + ", ".join(unknown))
    if operation_keys:
        if operation is not None or range_value is not None or len(operation_keys) != 1:
            raise ProfileError(context + ": ambiguous operation/range matcher")
        operation = next(iter(operation_keys))
        range_value = value[operation]
    aliases = {"w": "program", "write": "program", "e": "erase"}
    operation = aliases.get(str(operation).strip().lower(), str(operation).strip().lower())
    parsed_mapped_ranges: Optional[Dict[str, List[Dict[str, int]]]] = None
    if isinstance(range_value, dict) and range_value and all(
        aliases.get(str(key).strip().lower(), str(key).strip().lower())
        in {"program", "erase"}
        for key in range_value
    ):
        parsed_mapped_ranges = _known_finding_cut_ranges(
            range_value, context + ".cut_index_ranges"
        )
        if operation == "none" and len(parsed_mapped_ranges) == 1:
            operation = next(iter(parsed_mapped_ranges))
        if set(parsed_mapped_ranges) != {operation}:
            raise ProfileError(context + ": operation kind and ranges disagree")
    if (
        _inherited_operation is not None
        and operation != "none"
        and operation != _inherited_operation
    ):
        raise ProfileError(context + ": operation kind conflicts with parent matcher")
    effective_operation = (
        operation if operation != "none" else _inherited_operation
    )
    evidence: Dict[str, Any] = {}
    identity_values = [value[key] for key in ("cut_ids", "keys") if key in value]
    if len(identity_values) > 1:
        raise ProfileError(context + ": duplicate cut identity matcher")
    if identity_values:
        cut_ids = _known_finding_string_list(
            identity_values[0], context + ".cut_ids"
        )
        if not cut_ids:
            raise ProfileError(context + ".cut_ids: expected non-empty strings")
        evidence["cut_ids"] = cut_ids
    if "function" in value:
        function = value["function"]
        if not isinstance(function, str) or not function.strip():
            raise ProfileError(context + ".function: expected non-empty string")
        evidence["function"] = function.strip()
    if "call_chain_contains" in value:
        members = _known_finding_string_list(
            value["call_chain_contains"], context + ".call_chain_contains"
        )
        if not members:
            raise ProfileError(
                context + ".call_chain_contains: expected non-empty strings"
            )
        evidence["call_chain_contains"] = members
    if "call_chain" in value and "call_chains" in value:
        raise ProfileError(context + ": specify call_chain or call_chains, not both")
    if "call_chain" in value:
        chain = value["call_chain"]
        if not isinstance(chain, list) or not all(
            isinstance(member, str) and member.strip() for member in chain
        ):
            raise ProfileError(context + ".call_chain: expected a list of strings")
        evidence["call_chain"] = [member.strip() for member in chain]
    if "call_chains" in value:
        chains = value["call_chains"]
        if not isinstance(chains, list) or not chains:
            raise ProfileError(context + ".call_chains: expected non-empty list")
        parsed_chains: List[List[str]] = []
        for index, chain in enumerate(chains):
            if not isinstance(chain, list) or not all(
                isinstance(member, str) and member.strip() for member in chain
            ):
                raise ProfileError(
                    context + ".call_chains[{}]: expected a list of strings".format(index)
                )
            parsed_chains.append([member.strip() for member in chain])
        evidence["call_chains"] = parsed_chains
    target_fields = [
        key for key in ("target", "address", "target_range", "target_ranges")
        if key in value
    ]
    if len(target_fields) > 1:
        raise ProfileError(
            context + ": specify only one target/address/range matcher"
        )
    if "address" in value:
        evidence["target"] = {
            "address": _known_finding_position_integer(
                value["address"], context + ".address", allow_string=True
            )
        }
    elif "target" in value:
        target = value["target"]
        if not isinstance(target, dict):
            raise ProfileError(context + ".target: expected mapping")
        if set(target) == {"address"}:
            evidence["target"] = {
                "address": _known_finding_position_integer(
                    target["address"], context + ".target.address", allow_string=True
                )
            }
        elif set(target) == {"range", "offset"}:
            range_name = target.get("range")
            offset = target.get("offset")
            if not isinstance(range_name, str) or not range_name.strip():
                raise ProfileError(context + ".target.range: expected non-empty string")
            evidence["target"] = {
                "range": range_name.strip(),
                "offset": _known_finding_position_integer(
                    offset, context + ".target.offset"
                ),
            }
        else:
            # Permit range bounds directly under target as a compact alias.
            evidence["target_ranges"] = [
                _known_finding_target_range(target, context + ".target")
            ]
    elif "target_range" in value or "target_ranges" in value:
        raw_ranges = value.get("target_range", value.get("target_ranges"))
        if "target_range" in value:
            raw_ranges = [raw_ranges]
        if not isinstance(raw_ranges, list) or not raw_ranges:
            raise ProfileError(context + ".target_ranges: expected non-empty list")
        evidence["target_ranges"] = [
            _known_finding_target_range(
                item, context + ".target_ranges[{}]".format(index)
            )
            for index, item in enumerate(raw_ranges)
        ]
    if "occurrence" in value and "occurrence_range" in value:
        raise ProfileError(
            context + ": specify occurrence or occurrence_range, not both"
        )
    if "occurrence" in value:
        occurrence = _known_finding_position_integer(
            value["occurrence"], context + ".occurrence"
        )
        if occurrence < 1:
            raise ProfileError(context + ".occurrence: expected positive integer")
        evidence["occurrence"] = occurrence
    elif "occurrence_range" in value:
        occurrence_range = value["occurrence_range"]
        if not isinstance(occurrence_range, dict):
            raise ProfileError(context + ".occurrence_range: expected mapping")
        unknown = sorted(set(occurrence_range) - {"min", "max"})
        if unknown or "min" not in occurrence_range:
            raise ProfileError(
                context + ".occurrence_range: requires min and optional max"
            )
        minimum = _known_finding_position_integer(
            occurrence_range["min"], context + ".occurrence_range.min"
        )
        maximum_raw = occurrence_range.get("max")
        maximum = (
            None
            if maximum_raw is None
            else _known_finding_position_integer(
                maximum_raw, context + ".occurrence_range.max"
            )
        )
        if minimum < 1 or (maximum is not None and maximum < minimum):
            raise ProfileError(
                context + ".occurrence_range: expected 1 <= min <= max"
            )
        evidence["occurrence_range"] = {"min": minimum, "max": maximum}
    if "any_of" in value:
        branches = value["any_of"]
        if not isinstance(branches, list) or not branches:
            raise ProfileError(context + ".any_of: expected non-empty list")
        evidence["any_of"] = [
            _known_finding_chain_position(
                branch,
                context + ".any_of[{}]".format(index),
                _depth + 1,
                effective_operation,
            )
            for index, branch in enumerate(branches)
        ]
    if parsed_mapped_ranges is not None:
        return {
            "operation_kind": operation,
            "ranges": parsed_mapped_ranges[operation],
            **evidence,
        }
    if operation not in {"program", "erase", "none"}:
        raise ProfileError(context + ": operation kind must be program or erase")
    if range_value is None:
        if not evidence:
            raise ProfileError(
                context + ": requires cut-index ranges or cut identity/site evidence"
            )
        return {
            **({"operation_kind": operation} if operation != "none" else {}),
            **evidence,
        }
    if effective_operation is None:
        raise ProfileError(context + ": cut-index ranges require an operation kind")
    range_kind = effective_operation
    ranges = _known_finding_cut_ranges(
        {range_kind: range_value}, context + ".cut_index_ranges"
    )
    return {
        **({"operation_kind": operation} if operation != "none" else {}),
        "ranges": ranges[range_kind],
        **evidence,
    }


def _known_finding_cut_chain(value: Any, context: str) -> Dict[str, Any]:
    """Normalize positional multi-cut and stable replay identity matchers."""
    if isinstance(value, list):
        value = {"positions": value}
    if not isinstance(value, dict):
        raise ProfileError(context + ": expected mapping or position list")
    allowed = {
        "length", "lengths", "chain_length", "positions", "cuts",
        "stable_chain_ids", "chain_ids", "entry_ids", "stable_chain_keys",
        "corpus_entry_ids", "replay_positions",
    }
    if value and all(str(key).isdigit() for key in value):
        value = {"positions": value}
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise ProfileError(context + ": unknown field(s): " + ", ".join(unknown))
    parsed: Dict[str, Any] = {}
    length_values = [
        value[key] for key in ("length", "lengths", "chain_length") if key in value
    ]
    if len(length_values) > 1:
        raise ProfileError(context + ": duplicate chain-length matcher")
    if length_values:
        parsed["lengths"] = _known_finding_chain_lengths(
            length_values[0], context + ".length"
        )
    positions_values = [value[key] for key in ("positions", "cuts") if key in value]
    if len(positions_values) > 1:
        raise ProfileError(context + ": duplicate position matcher")
    if positions_values:
        raw_positions = positions_values[0]
        normalized: Dict[str, Dict[str, Any]] = {}
        if isinstance(raw_positions, list):
            position_items = []
            for list_position, raw_matcher in enumerate(raw_positions):
                declared = raw_matcher.get(
                    "position", raw_matcher.get("index", list_position)
                ) if isinstance(raw_matcher, dict) else list_position
                position_items.append((declared, raw_matcher))
        elif isinstance(raw_positions, dict):
            position_items = list(raw_positions.items())
        else:
            raise ProfileError(context + ".positions: expected list or mapping")
        for raw_position, raw_matcher in position_items:
            try:
                position = int(raw_position)
            except (TypeError, ValueError):
                raise ProfileError(context + ".positions: invalid position")
            if position < 0 or str(position) in normalized:
                raise ProfileError(context + ".positions: invalid or duplicate position")
            normalized[str(position)] = _known_finding_chain_position(
                raw_matcher, context + ".positions." + str(position)
            )
        if normalized:
            parsed["positions"] = normalized
    identity_values = [
        value[key] for key in (
            "stable_chain_ids", "chain_ids", "entry_ids", "stable_chain_keys",
            "corpus_entry_ids",
        ) if key in value
    ]
    if len(identity_values) > 1:
        raise ProfileError(context + ": duplicate stable-chain identity matcher")
    if identity_values:
        parsed["stable_chain_ids"] = _known_finding_string_list(
            identity_values[0], context + ".stable_chain_ids"
        )
    if "replay_positions" in value:
        replay_positions = value["replay_positions"]
        if replay_positions not in ("recorded", "observed", "observed_or_recorded"):
            raise ProfileError(
                context
                + ".replay_positions: expected 'recorded', 'observed', or 'observed_or_recorded'"
            )
        if not parsed.get("positions"):
            raise ProfileError(
                context + ".replay_positions: {} requires positions".format(replay_positions)
            )
        parsed["replay_positions"] = replay_positions
    if not parsed:
        raise ProfileError(context + ": requires length, positions, or stable chain IDs")
    return parsed


def _known_finding_empty_matcher(context: str, name: str, key: str) -> ProfileError:
    """Refuse a matcher that is present but selects nothing.

    At match time an empty matcher places no constraint on a row, so a class
    whose only matcher is empty would claim every failing state.
    """
    return ProfileError(
        "{}.{}: class {!r} has an empty matcher; list at least one value "
        "or remove the key".format(context, key, name)
    )


def _parse_known_findings(raw: Any) -> List[Dict[str, Any]]:
    if raw is None:
        return []
    if isinstance(raw, dict):
        entries = []
        for name, value in raw.items():
            if value is None:
                value = {}
            if not isinstance(value, dict):
                raise ProfileError(
                    "known_findings.{}: expected mapping".format(name)
                )
            if "name" in value and value["name"] != name:
                # The mapping key is the class name; a different inner name
                # would be replaced by it without notice.
                raise ProfileError(
                    "known_findings.{}.name: expected the mapping key {!r}, "
                    "got {!r}".format(name, name, value["name"])
                )
            entries.append(dict(value, name=name))
    elif isinstance(raw, list):
        entries = raw
    else:
        raise ProfileError("known_findings: expected mapping or list")
    parsed: List[Dict[str, Any]] = []
    names: set[str] = set()
    for index, entry in enumerate(entries):
        context = "known_findings[{}]".format(index)
        if not isinstance(entry, dict):
            raise ProfileError(context + ": expected mapping")
        allowed = {
            "name", "finding_codes", "failed_checks",
            "exactly_finding_codes", "exact_finding_codes", "finding_codes_exact",
            "none_finding_codes", "excluded_finding_codes", "finding_codes_none",
            "fault_class", "fault_classes",
            "exactly_failed_checks", "exact_failed_checks", "failed_checks_exact",
            "failed_checks_exactly",
            "none_failed_checks", "excluded_failed_checks", "failed_checks_none",
            "failed_memory_checks",
            "exactly_failed_memory_checks", "exact_failed_memory_checks",
            "failed_memory_checks_exact", "failed_memory_checks_exactly",
            "none_failed_memory_checks", "excluded_failed_memory_checks",
            "failed_memory_checks_none",
            "cut_index_ranges", "cut_index_range", "cut_ranges", "cut_indices",
            "cut_chain", "cut_chain_matcher", "chain_matcher", "chain_cuts",
            "chain_length", "cut_chain_length", "stable_chain_ids", "chain_ids",
            "stable_chain_keys", "corpus_entry_ids",
            "paths_after_cut", "paths_after_repeat", "paths",
            "unchanged_paths", "lost_paths", "changed_paths", "written_values",
            "written_path_values", "stage_written_values",
            "boot_outcomes", "cycle_boot_outcomes", "cycle_outcomes",
        }
        unknown = sorted(set(entry) - allowed)
        if unknown:
            raise ProfileError(context + ": unknown field(s): " + ", ".join(unknown))
        if not isinstance(entry.get("name"), str) or not entry["name"].strip():
            raise ProfileError(
                context + ".name: expected non-empty string, got {!r}".format(
                    entry.get("name")
                )
            )
        name = entry["name"].strip()
        if name in names:
            raise ProfileError("known_findings: duplicate name {!r}".format(name))
        names.add(name)
        matchers: Dict[str, Any] = {}
        finding_codes_value = entry.get("finding_codes")
        structured_finding_codes: Dict[str, Any] = {}
        if isinstance(finding_codes_value, dict):
            finding_unknown = sorted(
                set(finding_codes_value) - {"any", "exact", "exactly", "none"}
            )
            if finding_unknown:
                raise ProfileError(
                    context + ".finding_codes: unknown field(s): "
                    + ", ".join(finding_unknown)
                )
            structured_finding_codes = finding_codes_value
            finding_codes_value = structured_finding_codes.get("any")
        matchers["finding_codes"] = _known_finding_string_list(
            finding_codes_value, context + ".finding_codes"
        )
        for canonical, aliases in (
            ("exactly_finding_codes", (
                "exactly_finding_codes", "exact_finding_codes", "finding_codes_exact",
            )),
            ("none_finding_codes", (
                "none_finding_codes", "excluded_finding_codes", "finding_codes_none",
            )),
        ):
            supplied = [entry[key] for key in aliases if key in entry]
            structured_keys = (
                ("exact", "exactly")
                if canonical == "exactly_finding_codes" else ("none",)
            )
            supplied.extend(
                structured_finding_codes[key]
                for key in structured_keys if key in structured_finding_codes
            )
            if len(supplied) > 1:
                raise ProfileError(context + ": duplicate " + canonical + " matcher")
            if supplied:
                matchers[canonical] = _known_finding_string_list(
                    supplied[0], context + "." + canonical
                )
        failed_memory_checks_value = entry.get("failed_memory_checks")
        structured_failed_memory_checks: Dict[str, Any] = {}
        if isinstance(failed_memory_checks_value, dict):
            mem_unknown = sorted(
                set(failed_memory_checks_value) - {"any", "exact", "exactly", "none"}
            )
            if mem_unknown:
                raise ProfileError(
                    context + ".failed_memory_checks: unknown field(s): "
                    + ", ".join(mem_unknown)
                )
            structured_failed_memory_checks = failed_memory_checks_value
            failed_memory_checks_value = structured_failed_memory_checks.get("any")
        matchers["failed_memory_checks"] = _known_finding_string_list(
            failed_memory_checks_value, context + ".failed_memory_checks"
        )
        for canonical, aliases in (
            ("exactly_failed_memory_checks", (
                "exactly_failed_memory_checks", "exact_failed_memory_checks",
                "failed_memory_checks_exact", "failed_memory_checks_exactly",
            )),
            ("none_failed_memory_checks", (
                "none_failed_memory_checks", "excluded_failed_memory_checks",
                "failed_memory_checks_none",
            )),
        ):
            structured_keys = (
                ("exact", "exactly")
                if canonical == "exactly_failed_memory_checks" else ("none",)
            )
            supplied = [entry[key] for key in aliases if key in entry]
            supplied.extend(
                structured_failed_memory_checks[key]
                for key in structured_keys if key in structured_failed_memory_checks
            )
            if len(supplied) > 1:
                raise ProfileError(context + ": duplicate " + canonical + " matcher")
            if supplied:
                matchers[canonical] = _known_finding_string_list(
                    supplied[0], context + "." + canonical
                )
        fault_class_keys = [
            key for key in ("fault_class", "fault_classes") if key in entry
        ]
        if len(fault_class_keys) > 1:
            raise ProfileError(context + ": duplicate fault-class matcher")
        if fault_class_keys:
            matchers["fault_classes"] = _known_finding_string_list(
                entry[fault_class_keys[0]], context + ".fault_class"
            )
            if not matchers["fault_classes"]:
                raise _known_finding_empty_matcher(
                    context, name, fault_class_keys[0]
                )
        failed_checks_value = entry.get("failed_checks")
        structured_failed_checks: Dict[str, Any] = {}
        if isinstance(failed_checks_value, dict):
            failed_unknown = sorted(
                set(failed_checks_value) - {"any", "exact", "exactly", "none"}
            )
            if failed_unknown:
                raise ProfileError(
                    context + ".failed_checks: unknown field(s): "
                    + ", ".join(failed_unknown)
                )
            structured_failed_checks = failed_checks_value
            failed_checks_value = structured_failed_checks.get("any")
        matchers["failed_checks"] = _known_finding_string_list(
            failed_checks_value, context + ".failed_checks"
        )
        for canonical, aliases in (
            ("exactly_failed_checks", (
                "exactly_failed_checks", "exact_failed_checks", "failed_checks_exact",
                "failed_checks_exactly",
            )),
            ("none_failed_checks", (
                "none_failed_checks", "excluded_failed_checks", "failed_checks_none"
            )),
        ):
            structured_keys = (
                ("exact", "exactly")
                if canonical == "exactly_failed_checks" else ("none",)
            )
            supplied = [entry[key] for key in aliases if key in entry]
            supplied.extend(
                structured_failed_checks[key]
                for key in structured_keys if key in structured_failed_checks
            )
            if len(supplied) > 1:
                raise ProfileError(context + ": duplicate " + canonical + " matcher")
            if supplied:
                matchers[canonical] = _known_finding_string_list(
                    supplied[0], context + "." + canonical
                )
        range_keys = [
            key for key in (
                "cut_index_ranges", "cut_index_range", "cut_ranges", "cut_indices"
            )
            if key in entry
        ]
        if len(range_keys) > 1:
            raise ProfileError(context + ": duplicate cut-index range matcher")
        if range_keys:
            raw_ranges = entry[range_keys[0]]
            if isinstance(raw_ranges, dict) and raw_ranges and all(
                str(key).isdigit() for key in raw_ranges
            ):
                matchers["cut_chain"] = _known_finding_cut_chain(
                    raw_ranges, context + ".cut_index_ranges"
                )
            else:
                matchers["cut_index_ranges"] = _known_finding_cut_ranges(
                    raw_ranges, context + ".cut_index_ranges"
                )
                if not matchers["cut_index_ranges"]:
                    raise _known_finding_empty_matcher(
                        context, name, range_keys[0]
                    )
        chain_values = [
            entry[key] for key in (
                "cut_chain", "cut_chain_matcher", "chain_matcher", "chain_cuts"
            ) if key in entry
        ]
        chain_parts = any(
            key in entry for key in (
                "chain_length", "cut_chain_length", "stable_chain_ids", "chain_ids",
                "stable_chain_keys", "corpus_entry_ids",
            )
        )
        if len(chain_values) > 1 or (chain_values and "cut_chain" in matchers):
            raise ProfileError(context + ": duplicate cut-chain matcher")
        parsed_chain = dict(matchers.get("cut_chain") or {})
        if chain_values:
            parsed_chain = _known_finding_cut_chain(
                chain_values[0], context + ".cut_chain"
            )
        if chain_parts:
            raw_chain: Dict[str, Any] = {}
            length_parts = [
                entry[key] for key in ("chain_length", "cut_chain_length") if key in entry
            ]
            identity_parts = [
                entry[key] for key in (
                    "stable_chain_ids", "chain_ids", "stable_chain_keys",
                    "corpus_entry_ids",
                ) if key in entry
            ]
            if len(length_parts) > 1 or len(identity_parts) > 1:
                raise ProfileError(context + ": duplicate cut-chain matcher")
            if length_parts:
                raw_chain["length"] = length_parts[0]
            if identity_parts:
                raw_chain["stable_chain_ids"] = identity_parts[0]
            parsed_parts = _known_finding_cut_chain(
                raw_chain, context + ".cut_chain"
            )
            duplicates = sorted(set(parsed_chain).intersection(parsed_parts))
            if duplicates:
                raise ProfileError(
                    context + ": duplicate cut-chain " + ", ".join(duplicates)
                    + " matcher"
                )
            parsed_chain.update(parsed_parts)
        if parsed_chain:
            matchers["cut_chain"] = parsed_chain
        path_matchers: Dict[str, Dict[str, Any]] = {}
        paths = entry.get("paths")
        if paths is not None:
            if not isinstance(paths, dict):
                raise ProfileError(context + ".paths: expected mapping")
            path_unknown = sorted(set(paths) - {"after_cut", "after_repeat"})
            if path_unknown:
                raise ProfileError(
                    context + ".paths: unknown field(s): " + ", ".join(path_unknown)
                )
            for stage in ("after_cut", "after_repeat"):
                if stage in paths:
                    path_matchers[stage] = _known_finding_paths(
                        paths[stage], context + ".paths." + stage
                    )
        for stage in ("after_cut", "after_repeat"):
            key = "paths_" + stage
            if key in entry:
                if stage in path_matchers:
                    raise ProfileError(context + ": duplicate " + key + " matcher")
                path_matchers[stage] = _known_finding_paths(
                    entry[key], context + "." + key
                )
        for disposition in ("unchanged", "lost", "changed"):
            key = disposition + "_paths"
            if key not in entry:
                continue
            value = entry[key]
            if isinstance(value, dict):
                for stage, stage_values in value.items():
                    if stage not in {"after_cut", "after_repeat"}:
                        raise ProfileError(context + "." + key + ": invalid stage")
                    stage_matcher = path_matchers.setdefault(stage, {})
                    if disposition in stage_matcher:
                        raise ProfileError(context + ": duplicate path matcher")
                    stage_matcher[disposition] = _known_finding_path_values(
                        stage_values, context + "." + key + "." + stage
                    )
            else:
                stage_matcher = path_matchers.setdefault("after_cut", {})
                if disposition in stage_matcher:
                    raise ProfileError(context + ": duplicate path matcher")
                stage_matcher[disposition] = _known_finding_path_values(
                    value, context + "." + key
                )
        for stage, values in path_matchers.items():
            if values:
                matchers["paths_" + stage] = values
        written_values = [
            (key, entry[key]) for key in (
                "written_values", "written_path_values", "stage_written_values"
            ) if key in entry
        ]
        if len(written_values) > 1:
            raise ProfileError(context + ": duplicate written-value matcher")
        if written_values:
            written_key, values = written_values[0]
            stage_qualified = (
                isinstance(values, dict)
                and bool(values)
                and set(values).issubset({"after_cut", "after_repeat"})
            )
            if written_key != "written_values" and not stage_qualified:
                raise ProfileError(
                    context + "." + written_key
                    + ": expected after_cut/after_repeat mapping"
                )
            if stage_qualified:
                parsed_stage_values: Dict[str, Dict[str, Any]] = {}
                for stage, stage_values in values.items():
                    if not isinstance(stage_values, dict):
                        raise ProfileError(
                            context + ".written_values." + stage
                            + ": expected path-to-value mapping"
                        )
                    parsed_stage_values[stage] = _known_finding_path_values(
                        stage_values, context + ".written_values." + stage
                    )
                matchers["written_path_values"] = parsed_stage_values
            else:
                if not isinstance(values, list):
                    values = [values]
                matchers["written_values"] = values
        outcome_keys = [
            key for key in (
                "boot_outcomes", "cycle_boot_outcomes", "cycle_outcomes"
            ) if key in entry
        ]
        if len(outcome_keys) > 1:
            raise ProfileError(context + ": duplicate boot-outcome matcher")
        if outcome_keys:
            values = entry[outcome_keys[0]]
            if isinstance(values, (list, dict)) and not values:
                raise _known_finding_empty_matcher(
                    context, name, outcome_keys[0]
                )
            if isinstance(values, list):
                if not all(isinstance(value, str) and value.strip() for value in values):
                    raise ProfileError(context + ".boot_outcomes: expected strings")
                matchers["boot_outcomes"] = [value.strip() for value in values]
            elif isinstance(values, dict):
                normalized_outcomes: Dict[str, str] = {}
                for cycle, outcome in values.items():
                    try:
                        cycle_index = int(cycle)
                    except (TypeError, ValueError):
                        raise ProfileError(context + ".boot_outcomes: invalid cycle")
                    if cycle_index < 0 or not isinstance(outcome, str) or not outcome.strip():
                        raise ProfileError(context + ".boot_outcomes: invalid cycle outcome")
                    normalized_outcomes[str(cycle_index)] = outcome.strip()
                matchers["boot_outcomes"] = normalized_outcomes
            else:
                raise ProfileError(context + ".boot_outcomes: expected list or mapping")
        # An ``exactly_*`` list selects by presence (an empty list means
        # "exactly none").  A ``none_*`` list only excludes, so an empty one
        # selects nothing and is not a matcher.
        precise_matcher_keys = {
            "exactly_finding_codes", "fault_classes",
            "exactly_failed_checks",
            "exactly_failed_memory_checks",
            "cut_index_ranges",
            "cut_chain",
            "paths_after_cut", "paths_after_repeat", "written_values",
            "written_path_values", "boot_outcomes",
        }
        exclusion_keys = (
            "none_finding_codes", "none_failed_checks",
            "none_failed_memory_checks",
        )
        if not (
            matchers["finding_codes"] or matchers["failed_checks"]
            or matchers["failed_memory_checks"]
            or precise_matcher_keys.intersection(matchers)
            or any(matchers.get(key) for key in exclusion_keys)
        ):
            empty_exclusions = [
                key for key in exclusion_keys
                if key in matchers and not matchers[key]
            ]
            detail = (
                " ({} is empty and excludes nothing)".format(
                    ", ".join(empty_exclusions)
                )
                if empty_exclusions
                else ""
            )
            raise ProfileError(
                "{}: class {!r} requires at least one matcher{}".format(
                    context, name, detail
                )
            )
        parsed.append({"name": name, **matchers})
    return parsed


_KNOWN_FINDING_POSITION_KEY_FIELDS = frozenset({
    "function", "call_chain", "call_chains", "call_chain_contains",
    "cut_ids", "target", "target_ranges", "occurrence",
    "occurrence_range",
})


def _known_finding_position_uses_keys(position: Any) -> bool:
    if not isinstance(position, dict):
        return False
    if _KNOWN_FINDING_POSITION_KEY_FIELDS.intersection(position):
        return True
    return any(
        _known_finding_position_uses_keys(branch)
        for branch in position.get("any_of") or ()
    )


def _known_finding_key_position_classes(
    known_findings: Sequence[Mapping[str, Any]],
) -> List[str]:
    classes = []
    for finding in known_findings:
        positions = (finding.get("cut_chain") or {}).get("positions") or {}
        if any(
            _known_finding_position_uses_keys(position)
            for position in positions.values()
        ):
            classes.append(str(finding.get("name") or ""))
    return sorted(set(classes))


_EXPECT_BOOLEAN_FIELDS = frozenset(
    {
        "should_find_issues",
        "allow_semantic_only_issues",
        "allow_control_only_issues",
        "allow_followup_timeout",
    }
)
_EXPECT_STRING_FIELDS = frozenset({"mode"})
_EXPECT_LIST_FIELDS = frozenset(
    {"required_issue_reasons", "ignored_issue_fault_types"}
)
_EXPECT_KEYS = _schema_strict_keys("expect")


def _parse_expect_values(
    raw: Any,
    *,
    context: str,
    partial: bool,
) -> Dict[str, Any]:
    """Validate and normalize an expect mapping.

    ``partial`` preserves omission for initial-state overrides; the top-level
    mapping instead receives the documented defaults.
    """
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ProfileError("{}: expected mapping".format(context))

    parsed: Dict[str, Any] = {}
    if "mode" in raw:
        mode = raw["mode"]
        if not isinstance(mode, str) or mode.strip().lower() not in EXPECTATION_MODES:
            raise ProfileError(
                "{}.mode: expected 'regression', 'exploratory', or 'hunt', got {!r}".format(
                    context, mode
                )
            )
        parsed["mode"] = expectation_mode({"mode": mode})
    elif not partial:
        parsed["mode"] = "regression"
    for field_name in sorted(_EXPECT_BOOLEAN_FIELDS):
        if field_name not in raw:
            if not partial:
                parsed[field_name] = False
            continue
        value = raw[field_name]
        if type(value) is not bool:
            raise ProfileError(
                "{}.{}: expected boolean, got {}".format(
                    context, field_name, type(value).__name__
                )
            )
        parsed[field_name] = value

    if "control_outcome" in raw:
        control_outcome = raw["control_outcome"]
        if not isinstance(control_outcome, str) or control_outcome not in DEVICE_BOOT_OUTCOMES:
            raise ProfileError(
                "{}.control_outcome: expected one of {}, got {!r}".format(
                    context,
                    ", ".join(sorted(DEVICE_BOOT_OUTCOMES)),
                    control_outcome,
                )
            )
        parsed["control_outcome"] = control_outcome
    elif not partial:
        parsed["control_outcome"] = "success"

    for field_name in sorted(_EXPECT_LIST_FIELDS):
        if field_name not in raw:
            if not partial:
                parsed[field_name] = []
            continue
        values = raw[field_name]
        if not isinstance(values, list):
            raise ProfileError(
                "{}.{}: expected list of non-empty strings".format(
                    context, field_name
                )
            )
        normalized: List[str] = []
        for index, value in enumerate(values):
            if not isinstance(value, str) or not value.strip():
                raise ProfileError(
                    "{}.{}[{}]: expected non-empty string".format(
                        context, field_name, index
                    )
                )
            normalized.append(value.strip())
        parsed[field_name] = normalized

    if "findings_per_mode" in raw:
        value = raw["findings_per_mode"]
        if type(value) is bool:
            parsed["findings_per_mode"] = value
        elif isinstance(value, list):
            modes: List[str] = []
            for index, mode in enumerate(value):
                if not isinstance(mode, str) or not mode.strip():
                    raise ProfileError(
                        "{}.findings_per_mode[{}]: expected non-empty string".format(
                            context, index
                        )
                    )
                normalized_mode = mode.strip().lower()
                if normalized_mode in modes:
                    raise ProfileError(
                        "{}.findings_per_mode lists {!r} more than once".format(
                            context, normalized_mode
                        )
                    )
                modes.append(normalized_mode)
            parsed["findings_per_mode"] = modes
        else:
            raise ProfileError(
                "{}.findings_per_mode: expected boolean or list".format(context)
            )
    elif not partial:
        parsed["findings_per_mode"] = False

    if "points" in raw:
        point_expectations = raw["points"]
        if not isinstance(point_expectations, dict) or not point_expectations:
            raise ProfileError("{}.points: expected non-empty mapping".format(context))
        parsed_points: Dict[str, Dict[str, Any]] = {}
        allowed_fields = {
            "status",
            "effective_outcome",
            "initial_boot_outcome",
            "fault_injected",
            "torn_word_mode",
            "matched_allowed_image",
            "memory_checks_ok",
        }
        for point_id, requirements in point_expectations.items():
            point_text = str(point_id).strip().lower()
            if not re.fullmatch(r"[we]\[(?:0|[1-9][0-9]*)\]", point_text):
                raise ProfileError(
                    "{}.points: invalid exact cut {!r}; expected w[index] or e[index]".format(
                        context, point_id
                    )
                )
            if not isinstance(requirements, dict) or not requirements:
                raise ProfileError(
                    "{}.points.{}: expected non-empty field mapping".format(
                        context, point_text
                    )
                )
            unknown = sorted(set(requirements) - allowed_fields)
            if unknown:
                raise ProfileError(
                    "{}.points.{}: unknown field(s): {}".format(
                        context, point_text, ", ".join(unknown)
                    )
                )
            normalized: Dict[str, Any] = {}
            for field_name, expected in requirements.items():
                field_context = "{}.points.{}.{}".format(
                    context, point_text, field_name
                )
                if field_name in ("memory_checks_ok", "fault_injected"):
                    if type(expected) is not bool:
                        raise ProfileError(
                            "{}: expected boolean".format(field_context)
                        )
                elif not isinstance(expected, str) or not expected.strip():
                    raise ProfileError(
                        "{}: expected non-empty string".format(field_context)
                    )
                normalized[str(field_name)] = (
                    expected.strip() if isinstance(expected, str) else expected
                )
            parsed_points[point_text] = normalized
        parsed["points"] = parsed_points
    elif not partial:
        parsed["points"] = {}

    return parsed


def _parse_expect(raw: Optional[Dict[str, Any]]) -> ExpectConfig:
    parsed = _parse_expect_values(raw, context="expect", partial=False)
    return ExpectConfig(**parsed)


# Inclusive bounds of the integer trailer fields of an update_trigger mapping:
# single trailer bytes, the 4-bit image index, and 32-bit trailer words.
_UPDATE_TRIGGER_INT_FIELDS = {
    "image_ok": (0, 0xFF),
    "copy_done": (0, 0xFF),
    "swap_info": (0, 0xFF),
    "image_num": (0, 0xF),
    "swap_size": (0, 0xFFFFFFFF),
    "unprotected_tlv_sizes": (0, 0xFFFFFFFF),
    "hdr_len": (0, 0xFFFFFFFF),
}


def _parse_update_trigger_config(raw: Optional[Any]) -> Tuple[Optional[UpdateTrigger], bool]:
    if raw is None:
        return None, False
    if isinstance(raw, str):
        value = raw.strip().lower()
        if value == "auto":
            return None, True
        raise ProfileError(
            "update_trigger: expected mapping or 'auto', got {!r}".format(raw)
        )
    if not isinstance(raw, dict):
        raise ProfileError(
            "update_trigger: expected mapping or 'auto', got {}".format(
                type(raw).__name__
            )
        )
    trigger_type = str(_require(raw, "type", "update_trigger"))
    slot = str(_require(raw, "slot", "update_trigger"))
    fields: Dict[str, Any] = {}
    for k, v in raw.items():
        if k not in ("type", "slot"):
            fields[k] = v
    # The trailer fields are typed here, at load, because the trigger is only
    # expanded into writes when the profile has no pre_boot_state of its own.
    for key, (low, high) in _UPDATE_TRIGGER_INT_FIELDS.items():
        if fields.get(key) is None:
            continue
        parsed = _parse_int(fields[key], "update_trigger.{}".format(key))
        if parsed < low or parsed > high:
            raise ProfileError(
                "update_trigger.{} must be between 0 and 0x{:X}, got {}".format(
                    key, high, parsed
                )
            )
    version = fields.get("version")
    if version is not None and (
        isinstance(version, bool) or not isinstance(version, (str, int, float))
    ):
        raise ProfileError(
            "update_trigger.version: expected a version tag, got {!r}".format(version)
        )
    return UpdateTrigger(type=trigger_type, slot=slot, fields=fields), False


def _parse_update_trigger(raw: Optional[Any]) -> Optional[UpdateTrigger]:
    trigger, _auto = _parse_update_trigger_config(raw)
    return trigger


def _normalize_fault_types(
    raw: Any,
    field_name: str,
    *,
    allow_empty: bool = False,
) -> List[str]:
    if raw is None:
        fault_types = ["power_loss"]
    elif isinstance(raw, list):
        if not raw and not allow_empty:
            raise ProfileError("{}: expected non-empty list".format(field_name))
        fault_types = [str(ft) for ft in raw]
    else:
        fault_types = [str(raw)]

    normalized: List[str] = []
    for ft in fault_types:
        if ft not in KNOWN_FAULT_TYPES:
            raise ProfileError(
                "{}: unknown fault type '{}'. Known injectable types: {}".format(
                    field_name,
                    ft,
                    sorted(IMPLEMENTED_FAULT_TYPES),
                )
            )
        if ft in CLASSIFICATION_ONLY_FAULT_TYPES:
            raise ProfileError(
                "{}: fault type '{}' is a classification label, not an "
                "injectable mechanism".format(field_name, ft)
            )
        if ft not in IMPLEMENTED_FAULT_TYPES:
            raise ProfileError(
                "{}: fault type '{}' is not implemented".format(field_name, ft)
            )
        if ft in normalized:
            raise ProfileError(
                "{}: duplicate fault type '{}'".format(field_name, ft)
            )
        normalized.append(ft)

    return normalized


def _parse_rc_injection_config(raw: Optional[Any]) -> RcInjectionConfig:
    """Parse the target-configurable return-code injection block."""
    if raw is None:
        return RcInjectionConfig()
    if not isinstance(raw, dict):
        raise ProfileError("fault_sweep.rc_injection_config: expected mapping")
    unknown = sorted(
        set(raw)
        - {
            "symbols",
            "return_value",
            "return_register",
            "require_applied",
            "severity_model",
        }
    )
    if unknown:
        raise ProfileError(
            "fault_sweep.rc_injection_config: unknown field(s): {}".format(
                ", ".join(str(key) for key in unknown)
            )
        )
    symbols = raw.get("symbols", ["flash_area_write"])
    if not isinstance(symbols, list):
        raise ProfileError(
            "fault_sweep.rc_injection_config.symbols: expected non-empty list"
        )
    parsed_symbols = []
    for index, symbol in enumerate(symbols):
        if not isinstance(symbol, str) or not symbol.strip():
            raise ProfileError(
                "fault_sweep.rc_injection_config.symbols[{}]: expected non-empty string".format(index)
            )
        parsed_symbols.append(symbol.strip())
    value = raw.get("return_value", -5)
    if isinstance(value, str):
        try:
            value = int(value, 0)
        except ValueError as exc:
            raise ProfileError(
                "fault_sweep.rc_injection_config.return_value: expected 32-bit integer"
            ) from exc
    register = raw.get("return_register", 0)
    if isinstance(register, str):
        try:
            register = int(register, 0)
        except ValueError as exc:
            raise ProfileError(
                "fault_sweep.rc_injection_config.return_register: expected integer 0..15"
            ) from exc
    return RcInjectionConfig(
        symbols=parsed_symbols,
        return_value=value,
        return_register=register,
        require_applied=_parse_bool(
            raw.get("require_applied", True),
            "fault_sweep.rc_injection_config.require_applied",
        ),
        severity_model=raw.get("severity_model", "security"),
    )


def _parse_setup_script_spec(
    raw_script: Any,
    raw_phases: Any,
    raw_on_recovery: Any,
    ctx: str,
) -> Tuple[Optional[str], Tuple[str, ...], bool]:
    """Parse setup_script (string or {path, phases, on_recovery}) plus sibling filters."""
    script_path: Optional[str] = None
    inline_phases: Any = None
    inline_on_recovery: Any = None
    if isinstance(raw_script, dict):
        allowed = frozenset(("path", "phases", "on_recovery"))
        unknown = sorted(str(k) for k in set(raw_script) - allowed)
        if unknown:
            raise ProfileError(
                "{}: unknown field(s): {}".format(ctx, ", ".join(unknown))
            )
        path_val = raw_script.get("path")
        if not isinstance(path_val, str) or not path_val.strip():
            raise ProfileError(
                "{}.path: expected non-empty path".format(ctx)
            )
        script_path = path_val.strip()
        if "phases" in raw_script:
            inline_phases = raw_script.get("phases")
        if "on_recovery" in raw_script:
            inline_on_recovery = raw_script.get("on_recovery")
    elif raw_script is not None:
        script_path = str(raw_script).strip()
        if not script_path:
            raise ProfileError("{}: expected non-empty path".format(ctx))

    if inline_phases is not None and raw_phases is not None:
        raise ProfileError(
            "{}: specify phases either inside setup_script.phases or via setup_phases, not both".format(
                ctx
            )
        )
    if inline_on_recovery is not None and raw_on_recovery is not None:
        raise ProfileError(
            "{}: specify on_recovery either inside setup_script.on_recovery or via setup_on_recovery, not both".format(
                ctx
            )
        )

    effective_phases_raw = inline_phases if inline_phases is not None else raw_phases
    phases_out: List[str] = []
    if effective_phases_raw is not None:
        if isinstance(effective_phases_raw, str):
            effective_phases_raw = [effective_phases_raw]
        if not isinstance(effective_phases_raw, list):
            raise ProfileError(
                "{}.phases: expected list of phase names".format(ctx)
            )
        for p_idx, p_val in enumerate(effective_phases_raw):
            p_str = str(p_val or "").strip()
            if not p_str:
                raise ProfileError(
                    "{}.phases[{}]: expected non-empty phase name".format(ctx, p_idx)
                )
            if p_str not in phases_out:
                phases_out.append(p_str)

    effective_on_recovery_raw = (
        inline_on_recovery if inline_on_recovery is not None else raw_on_recovery
    )
    on_recovery = True
    if effective_on_recovery_raw is not None:
        on_recovery = _parse_bool(
            effective_on_recovery_raw,
            "{}.on_recovery".format(ctx),
        )
    return script_path, tuple(phases_out), on_recovery


_STIMULUS_COMPLETION_SCOPES = frozenset((
    "clean_phases",
    "control_cycle_0",
    "control_repeat_cycles",
    "faulted_cycle_0",
    "faulted_repeat_cycles",
    "control",
    "faulted",
    "cycle_0",
    "repeat_cycles",
    "all",
))


def _parse_stimulus_exchange_list(raw: Any, ctx: str) -> List[str]:
    if not isinstance(raw, list):
        raise ProfileError("{}: expected list of exchange label strings".format(ctx))
    labels: List[str] = []
    for idx, entry in enumerate(raw):
        if not isinstance(entry, str) or not entry.strip():
            raise ProfileError(
                "{}[{}]: expected non-empty string".format(ctx, idx)
            )
        norm = entry.strip()
        if norm not in labels:
            labels.append(norm)
    return labels


def _parse_stimulus_config(
    raw: Any,
    ctx: str,
    *,
    allow_require_completion: bool = True,
) -> Dict[str, Any]:
    """Parse ``stimulus:``, ``fault_sweep.stimulus:``, or ``invariant_config.stimulus_completion:``."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ProfileError("{}: expected mapping".format(ctx))
    allowed_fields = {
        "require_on_control",
        "require_on_clean_phases",
        "require_on_faulted",
        "require_stimulus_present",
        "require_exchanges",
        "scopes",
        "only_on_success_boots",
        "ignore_boot_outcomes",
    }
    if allow_require_completion:
        allowed_fields.add("require_completion")
    allowed = frozenset(allowed_fields)
    unknown = sorted(str(k) for k in set(raw) - allowed)
    if unknown:
        raise ProfileError(
            "{}: unknown field(s): {}".format(ctx, ", ".join(unknown))
        )
    out: Dict[str, Any] = {}
    bool_keys = (
        (
            "require_completion",
            "require_on_control",
            "require_on_clean_phases",
            "require_on_faulted",
            "only_on_success_boots",
        )
        if allow_require_completion
        else (
            "require_on_control",
            "require_on_clean_phases",
            "require_on_faulted",
            "only_on_success_boots",
        )
    )
    for key in bool_keys:
        if key in raw and raw[key] is not None:
            out[key] = _parse_bool(raw[key], "{}.{}".format(ctx, key))

    if "require_stimulus_present" in raw and raw["require_stimulus_present"] is not None:
        raw_present = raw["require_stimulus_present"]
        if isinstance(raw_present, dict):
            unknown_scopes = sorted(
                str(k) for k in set(raw_present) - _STIMULUS_COMPLETION_SCOPES
            )
            if unknown_scopes:
                raise ProfileError(
                    "{}.require_stimulus_present: unknown scope(s): {}".format(
                        ctx, ", ".join(unknown_scopes)
                    )
                )
            parsed_present: Dict[str, bool] = {}
            for scope_name, scope_val in raw_present.items():
                if scope_val is None:
                    continue
                parsed_present[str(scope_name)] = _parse_bool(
                    scope_val,
                    "{}.require_stimulus_present.{}".format(ctx, scope_name),
                )
            out["require_stimulus_present"] = parsed_present
        else:
            out["require_stimulus_present"] = _parse_bool(
                raw_present, "{}.require_stimulus_present".format(ctx)
            )

    if "require_exchanges" in raw and raw["require_exchanges"] is not None:
        raw_exchanges = raw["require_exchanges"]
        if isinstance(raw_exchanges, dict):
            unknown_scopes = sorted(
                str(k) for k in set(raw_exchanges) - _STIMULUS_COMPLETION_SCOPES
            )
            if unknown_scopes:
                raise ProfileError(
                    "{}.require_exchanges: unknown scope(s): {}".format(
                        ctx, ", ".join(unknown_scopes)
                    )
                )
            parsed_exchanges: Dict[str, List[str]] = {}
            for scope_name, scope_val in raw_exchanges.items():
                if scope_val is None:
                    continue
                parsed_exchanges[str(scope_name)] = _parse_stimulus_exchange_list(
                    scope_val,
                    "{}.require_exchanges.{}".format(ctx, scope_name),
                )
            out["require_exchanges"] = parsed_exchanges
        else:
            out["require_exchanges"] = _parse_stimulus_exchange_list(
                raw_exchanges, "{}.require_exchanges".format(ctx)
            )

    if "scopes" in raw and raw["scopes"] is not None:
        raw_scopes = raw["scopes"]
        if not isinstance(raw_scopes, dict):
            raise ProfileError("{}.scopes: expected mapping".format(ctx))
        unknown_scopes = sorted(
            str(k) for k in set(raw_scopes) - _STIMULUS_COMPLETION_SCOPES
        )
        if unknown_scopes:
            raise ProfileError(
                "{}.scopes: unknown scope(s): {}".format(
                    ctx, ", ".join(unknown_scopes)
                )
            )
        scope_allowed = frozenset(("require_stimulus_present", "require_exchanges"))
        parsed_scopes: Dict[str, Dict[str, Any]] = {}
        for scope_name, scope_cfg in raw_scopes.items():
            scope_ctx = "{}.scopes.{}".format(ctx, scope_name)
            if scope_cfg is None:
                continue
            if not isinstance(scope_cfg, dict):
                raise ProfileError("{}: expected mapping".format(scope_ctx))
            unknown_scope_fields = sorted(
                str(k) for k in set(scope_cfg) - scope_allowed
            )
            if unknown_scope_fields:
                raise ProfileError(
                    "{}: unknown field(s): {}".format(
                        scope_ctx, ", ".join(unknown_scope_fields)
                    )
                )
            parsed_entry: Dict[str, Any] = {}
            if (
                "require_stimulus_present" in scope_cfg
                and scope_cfg["require_stimulus_present"] is not None
            ):
                parsed_entry["require_stimulus_present"] = _parse_bool(
                    scope_cfg["require_stimulus_present"],
                    "{}.require_stimulus_present".format(scope_ctx),
                )
            if (
                "require_exchanges" in scope_cfg
                and scope_cfg["require_exchanges"] is not None
            ):
                parsed_entry["require_exchanges"] = _parse_stimulus_exchange_list(
                    scope_cfg["require_exchanges"],
                    "{}.require_exchanges".format(scope_ctx),
                )
            if parsed_entry:
                parsed_scopes[str(scope_name)] = parsed_entry
        out["scopes"] = parsed_scopes

    if "ignore_boot_outcomes" in raw and raw["ignore_boot_outcomes"] is not None:
        raw_ignored = raw["ignore_boot_outcomes"]
        if not isinstance(raw_ignored, list):
            raise ProfileError(
                "{}.ignore_boot_outcomes: expected list of outcome strings".format(ctx)
            )
        normalized_ignored: List[str] = []
        for idx, entry in enumerate(raw_ignored):
            if not isinstance(entry, str) or not entry.strip():
                raise ProfileError(
                    "{}.ignore_boot_outcomes[{}]: expected non-empty string".format(
                        ctx, idx
                    )
                )
            normalized_ignored.append(entry.strip().lower())
        out["ignore_boot_outcomes"] = normalized_ignored
    return out


def _parse_update_sequence(
    raw: Optional[Any],
    *,
    images: Dict[str, str],
    slots: Dict[str, SlotConfig],
    success_criteria: SuccessCriteria,
    fault_sweep: FaultSweepConfig,
    profile_path: Optional[Path] = None,
) -> List[UpdatePhase]:
    if raw is None:
        return []
    if not isinstance(raw, list) or not raw:
        raise ProfileError("update_sequence: expected non-empty list of phase mappings")

    phases: List[UpdatePhase] = []
    seen_names: set[str] = set()
    for idx, entry in enumerate(raw):
        ctx = "update_sequence[{}]".format(idx)
        if not isinstance(entry, dict):
            raise ProfileError("{}: expected mapping".format(ctx))
        name = str(_require(entry, "name", ctx)).strip()
        if not name:
            raise ProfileError("{}.name: expected non-empty string".format(ctx))
        if name in seen_names:
            raise ProfileError("update_sequence: duplicate phase name '{}'".format(name))
        seen_names.add(name)

        phase_images = _parse_images(entry.get("images"), "{}.images".format(ctx), slots)

        phase_success = (
            _parse_success_criteria(entry.get("success_criteria"))
            if "success_criteria" in entry
            else success_criteria
        )
        phase_boot_cycles = int(entry.get("boot_cycles", fault_sweep.boot_cycles))
        if phase_boot_cycles < 1:
            raise ProfileError("{}.boot_cycles: expected integer >= 1".format(ctx))
        if "boot_cycle_hook" in entry:
            phase_hook, phase_hook_mutates, phase_hook_skip = (
                _parse_boot_cycle_hook_spec(
                    entry.get("boot_cycle_hook"),
                    raw_mutates=entry.get("boot_cycle_hook_mutates_state"),
                    raw_skip=entry.get("boot_cycle_hook_skip_on_terminal_fault"),
                    context="{}.boot_cycle_hook".format(ctx),
                    allow_empty_clear=True,
                )
            )
            raw_phase_hook = phase_hook
        else:
            phase_hook = fault_sweep.boot_cycle_hook
            phase_hook_mutates = bool(
                getattr(fault_sweep, "boot_cycle_hook_mutates_state", True)
            )
            phase_hook_skip = bool(
                getattr(fault_sweep, "boot_cycle_hook_skip_on_terminal_fault", False)
            )
            raw_phase_hook = (
                getattr(fault_sweep, "_raw_boot_cycle_hook", None) or phase_hook
            )
        expected_rollback_at_cycle = entry.get(
            "expected_rollback_at_cycle",
            fault_sweep.expected_rollback_at_cycle,
        )
        if expected_rollback_at_cycle is not None:
            expected_rollback_at_cycle = int(expected_rollback_at_cycle)
            if expected_rollback_at_cycle < 1:
                raise ProfileError(
                    "{}.expected_rollback_at_cycle: expected integer >= 1".format(ctx)
                )
        phase_fault_types = _normalize_fault_types(
            entry.get("fault_types", list(fault_sweep.fault_types)),
            "{}.fault_types".format(ctx),
        )
        phase_setup_script, phase_setup_phases, phase_setup_on_recovery = (
            _parse_setup_script_spec(
                entry.get("setup_script"),
                entry.get("setup_phases"),
                entry.get("setup_on_recovery"),
                "{}.setup_script".format(ctx),
            )
        )
        phase_obj = UpdatePhase(
            name=name,
            description=str(entry.get("description", "")),
            images=phase_images,
            setup_script=phase_setup_script,
            setup_phases=phase_setup_phases,
            setup_on_recovery=phase_setup_on_recovery,
            setup_args=_parse_runtime_mapping(
                entry.get("setup_args"), ctx + ".setup_args"
            ),
            stimulus_frames=_parse_stimulus_frames(
                entry.get("stimulus_frames"), ctx + ".stimulus_frames"
            ),
            pre_boot_state=_parse_pre_boot_state(entry.get("pre_boot_state")),
            success_criteria=phase_success,
            boot_cycles=phase_boot_cycles,
            boot_cycle_hook=phase_hook,
            boot_cycle_hook_mutates_state=phase_hook_mutates,
            boot_cycle_hook_skip_on_terminal_fault=phase_hook_skip,
            expected_rollback_at_cycle=expected_rollback_at_cycle,
            fault_injection=_parse_bool(
                entry.get("fault_injection", False),
                "{}.fault_injection".format(ctx),
            ),
            fault_types=phase_fault_types,
        )
        phase_obj._raw_boot_cycle_hook = raw_phase_hook
        phases.append(phase_obj)

    faulted_indices = [idx for idx, phase in enumerate(phases) if phase.fault_injection]
    if len(faulted_indices) != 1:
        raise ProfileError(
            "update_sequence: expected exactly one phase with fault_injection=true, got {}".format(
                len(faulted_indices)
            )
        )
    faulted_idx = faulted_indices[0]
    if faulted_idx != len(phases) - 1:
        raise ProfileError(
            "update_sequence: the fault_injection phase must currently be the last phase"
        )

    current_images = dict(images)
    # Preserve the declaration even when a clean phase moves an image to exec.
    image_keys = {name: "images.{}".format(name) for name in images}
    if not current_images and not phases[0].images:
        raise ProfileError(
            "update_sequence[0]: no initial images available; add top-level images or phase images"
        )
    for idx, phase in enumerate(phases):
        start_images = dict(current_images)
        start_images.update(phase.images)
        if not start_images:
            raise ProfileError(
                "update_sequence[{}]: phase has no effective start images".format(idx)
            )
        phase.start_images = start_images
        for name in phase.images:
            image_keys[name] = "update_sequence[{}].images.{}".format(idx, name)
        phase.image_keys = dict(image_keys)
        _validate_success_image_names(
            phase.success_criteria,
            start_images,
            "update_sequence[{}].success_criteria".format(idx),
        )
        _validate_approved_image_running_slot(
            phase.success_criteria,
            slots,
            "update_sequence[{}].success_criteria".format(idx),
        )
        current_images = dict(start_images)
        expected_name = phase.success_criteria.expected_image
        allowed_names = phase.success_criteria.allowed_images
        approved_running = phase.success_criteria.approved_image_running
        is_last = idx == len(phases) - 1
        if expected_name:
            if expected_name not in start_images:
                raise ProfileError(
                    "update_sequence[{}].success_criteria.expected_image='{}' "
                    "is not present in the phase images".format(idx, expected_name)
                )
            current_images["exec"] = start_images[expected_name]
            image_keys["exec"] = image_keys[expected_name]
        elif (
            approved_running is not None
            and len(approved_running.images) == 1
            and not is_last
            and not phase.fault_injection
        ):
            image_keys[approved_running.slot] = image_keys[approved_running.images[0]]
            current_images[approved_running.slot] = start_images[
                approved_running.images[0]
            ]
        elif (
            approved_running is not None
            and len(approved_running.images) > 1
            and not is_last
            and not phase.fault_injection
        ):
            raise ProfileError(
                "update_sequence[{}] ('{}'): clean phases that precede another phase "
                "must use a single approved image or scalar success_criteria.expected_image; "
                "multi-image approved_image_running cannot determine the next phase's "
                "slot image".format(idx, phase.name)
            )
        elif allowed_names and not is_last and not phase.fault_injection:
            raise ProfileError(
                "update_sequence[{}] ('{}'): clean phases that precede another phase "
                "must use scalar success_criteria.expected_image; allowed_images cannot "
                "determine the next phase's exec image".format(idx, phase.name)
            )
        elif not is_last and not phase.fault_injection:
            # Clean phases that feed into subsequent phases MUST declare
            # expected_image so the next phase knows which image ended up
            # in the exec slot.  Without it, phase N+1 hashes against
            # stale images.
            raise ProfileError(
                "update_sequence[{}] ('{}'): clean phases that precede another phase "
                "must set success_criteria.expected_image so the next phase can "
                "infer the post-swap exec image".format(idx, phase.name)
            )

        # Validate image paths exist at parse time.
        for slot_name, img_path in phase.images.items():
            resolved_img = _resolve_profile_input_path(
                img_path,
                profile_path=profile_path,
            )
            if not resolved_img.is_file():
                raise ProfileError(
                    "update_sequence[{}].images.{}: file not found: {}".format(
                        idx, slot_name, img_path
                    )
                )
        if phase.boot_cycle_hook:
            raw_hook = (
                getattr(phase, "_raw_boot_cycle_hook", None)
                or phase.boot_cycle_hook
            )
            resolved_hook = str(
                _resolve_existing_profile_path(
                    raw_hook,
                    profile_path=profile_path,
                    ctx="update_sequence[{}].boot_cycle_hook".format(idx),
                )
            )
            phase.boot_cycle_hook = resolved_hook
            phase._resolved_boot_cycle_hook = resolved_hook

    return phases


def _parse_pre_boot_state(raw: Optional[list]) -> List[PreBootWrite]:
    if raw is None:
        return []
    writes: List[PreBootWrite] = []
    for i, entry in enumerate(raw):
        addr = _parse_uint32(_require(entry, "address", "pre_boot_state[{}]".format(i)), "pre_boot_state[{}].address".format(i))
        val = _parse_uint32(_require(entry, "u32", "pre_boot_state[{}]".format(i)), "pre_boot_state[{}].u32".format(i))
        writes.append(PreBootWrite(address=addr, u32=val))
    return writes


def _parse_allowed_keys_under(
    raw: Any, context: str
) -> Dict[str, List[str]]:
    if not isinstance(raw, dict):
        raise ProfileError(
            "{}: expected mapping of prefix -> list of allowed key suffixes".format(
                context
            )
        )
    parsed: Dict[str, List[str]] = {}
    for raw_prefix, raw_allowed in raw.items():
        if not isinstance(raw_prefix, str) or not raw_prefix.strip():
            raise ProfileError(
                "{}: prefixes must be non-empty strings".format(context)
            )
        prefix = raw_prefix.strip()
        if not isinstance(raw_allowed, list):
            raise ProfileError(
                "{}.{}: expected list of allowed key suffixes".format(
                    context, prefix
                )
            )
        allowed_items: List[str] = []
        for idx, item in enumerate(raw_allowed):
            if not isinstance(item, str) or not item.strip():
                raise ProfileError(
                    "{}.{}[{}]: expected non-empty string".format(
                        context, prefix, idx
                    )
                )
            allowed_items.append(item.strip())
        parsed[prefix] = allowed_items
    return parsed


def _merge_allowed_keys_rules(
    target: Dict[str, List[str]],
    incoming: Dict[str, List[str]],
    context: str,
) -> None:
    for prefix, allowed in incoming.items():
        if prefix in target and target[prefix] != allowed:
            raise ProfileError(
                "{}: conflicting allowed_keys_under / forbidden_prefix_except "
                "rules for prefix {!r}".format(context, prefix)
            )
        target[prefix] = list(allowed)


def _parse_semantic_assertion_scope(
    scope_raw: Any, context: str
) -> Dict[str, Any]:
    if not isinstance(scope_raw, dict):
        raise ProfileError(
            "{}: expected mapping of path -> expected value".format(context)
        )
    parsed_scope: Dict[str, Any] = {}
    merged_allowed: Dict[str, List[str]] = {}
    for key, value in scope_raw.items():
        path = str(key).strip()
        if not path:
            raise ProfileError(
                "{}: expected non-empty assertion path".format(context)
            )
        if path in {"allowed_keys_under", "forbidden_prefix_except"}:
            rules = _parse_allowed_keys_under(
                value, "{}.{}".format(context, path)
            )
            _merge_allowed_keys_rules(merged_allowed, rules, context)
            continue
        if context == "semantic_assertions.all_cycles" and path == "min_cycles":
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ProfileError(
                    "{}.min_cycles: expected positive integer".format(context)
                )
            parsed_scope["min_cycles"] = int(value)
            continue
        parsed_scope[path] = value
    if merged_allowed:
        parsed_scope["allowed_keys_under"] = merged_allowed
    return parsed_scope


def _parse_semantic_assertions(raw: Optional[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ProfileError("semantic_assertions: expected mapping")
    parsed: Dict[str, Dict[str, Any]] = {}
    allowed_scopes = (
        "always",
        "control",
        "faulted",
        "all_cycles",
        "clean_phases",
    )
    for scope in allowed_scopes:
        scope_raw = raw.get(scope)
        if scope_raw is None:
            continue
        parsed_scope = _parse_semantic_assertion_scope(
            scope_raw, "semantic_assertions.{}".format(scope)
        )
        if parsed_scope:
            parsed[scope] = parsed_scope
    top_allowed: Dict[str, List[str]] = {}
    for alias in ("allowed_keys_under", "forbidden_prefix_except"):
        if alias in raw and raw[alias] is not None:
            rules = _parse_allowed_keys_under(
                raw[alias], "semantic_assertions.{}".format(alias)
            )
            _merge_allowed_keys_rules(top_allowed, rules, "semantic_assertions")
    if top_allowed:
        always_scope = dict(parsed.get("always", {}))
        existing_always = dict(always_scope.get("allowed_keys_under") or {})
        _merge_allowed_keys_rules(
            existing_always, top_allowed, "semantic_assertions.always"
        )
        always_scope["allowed_keys_under"] = existing_always
        parsed["always"] = always_scope
    phases_raw = raw.get("phases")
    if phases_raw is not None:
        if not isinstance(phases_raw, dict):
            raise ProfileError(
                "semantic_assertions.phases: expected mapping of phase_name -> assertions"
            )
        parsed_phases: Dict[str, Dict[str, Any]] = {}
        for raw_phase, phase_assertions in phases_raw.items():
            if not isinstance(raw_phase, str) or not raw_phase.strip():
                raise ProfileError(
                    "semantic_assertions.phases: phase names must be non-empty strings"
                )
            phase_name = raw_phase.strip()
            parsed_phase = _parse_semantic_assertion_scope(
                phase_assertions,
                "semantic_assertions.phases.{}".format(phase_name),
            )
            if parsed_phase:
                parsed_phases[phase_name] = parsed_phase
        if parsed_phases:
            parsed["phases"] = parsed_phases
    unknown_scopes = sorted(
        set(raw.keys())
        - set(allowed_scopes)
        - {"allowed_keys_under", "forbidden_prefix_except", "phases"}
    )
    if unknown_scopes:
        raise ProfileError(
            "semantic_assertions: unknown scope(s): {}".format(", ".join(unknown_scopes))
        )
    return parsed


def _parse_invariants(raw: Optional[Any]) -> List[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        value = raw.strip()
        return [value] if value else []
    if isinstance(raw, list):
        parsed: List[str] = []
        for i, entry in enumerate(raw):
            value = str(entry).strip()
            if not value:
                raise ProfileError("invariants[{}]: expected non-empty string".format(i))
            parsed.append(value)
        return parsed
    raise ProfileError("invariants: expected string or list of strings")


def _parse_initial_states(raw: Optional[List[Any]]) -> List[InitialStateConfig]:
    """Parse the initial_states list from a profile YAML."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("initial_states: expected list of state definitions")
    states: List[InitialStateConfig] = []
    seen_names: set = set()
    for idx, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise ProfileError("initial_states[{}]: expected mapping".format(idx))
        name = _parse_profile_identifier(
            entry.get("name"),
            "initial_states[{}].name".format(idx),
        )
        if name in seen_names:
            raise ProfileError("initial_states: duplicate name '{}'".format(name))
        seen_names.add(name)
        description = entry.get("description")
        if description is None:
            description = ""
        if not isinstance(description, str):
            raise ProfileError(
                "initial_states[{}].description: expected string, got {!r}".format(
                    idx, description
                )
            )
        pre_boot = _parse_pre_boot_state(entry.get("pre_boot_state"))
        setup_script = entry.get("setup_script")
        if setup_script is not None:
            setup_script = str(setup_script)
        trigger = _parse_update_trigger(entry.get("update_trigger"))
        expect_overrides = _parse_expect_values(
            entry.get("expect"),
            context="initial_states[{}].expect".format(idx),
            partial=True,
        )
        parsed_pre_boot: Optional[List[PreBootWrite]] = None
        if "pre_boot_state" in entry:
            parsed_pre_boot = pre_boot
        states.append(InitialStateConfig(name=name, description=description,
            pre_boot_state=parsed_pre_boot, setup_script=setup_script,
            update_trigger=trigger, expect_overrides=expect_overrides))
    return states


def _parse_boundary_campaigns(raw: Optional[List[Any]]) -> List[BoundaryCampaign]:
    """Parse top-level deterministic counter boundary campaigns."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("boundary_campaigns: expected list of campaign definitions")
    campaigns: List[BoundaryCampaign] = []
    names: set[str] = set()
    for index, entry in enumerate(raw):
        try:
            campaign = parse_boundary_campaign(entry, index)
        except BoundaryCampaignError as exc:
            raise ProfileError(str(exc)) from exc
        if campaign.name in names:
            raise ProfileError("boundary_campaigns: duplicate name '{}'".format(campaign.name))
        names.add(campaign.name)
        campaigns.append(campaign)
    return campaigns


def _boundary_initial_states(
    campaigns: List[BoundaryCampaign],
    existing: List[InitialStateConfig],
) -> List[InitialStateConfig]:
    """Materialize campaigns as ordinary named initial-state runs."""
    names = {state.name for state in existing}
    generated: List[InitialStateConfig] = []
    for campaign in campaigns:
        for value in resolve_boundary_values(campaign):
            name = "{}__{}".format(campaign.name, value)
            if name in names:
                raise ProfileError(
                    "boundary campaign run name '{}' conflicts with an initial state".format(name)
                )
            names.add(name)
            generated.append(
                InitialStateConfig(
                    name=name,
                    description="{}={} (logical capacity {})".format(
                        campaign.parameter, value, campaign.logical_capacity
                    ),
                    boundary_campaign=campaign,
                    boundary_value=value,
                    boundary_previous_value=(value - 1 if value > 0 else None),
                )
            )
    return generated


def _parse_component(
    raw: Dict[str, Any],
    idx: int,
    *,
    profile_path: Optional[Path] = None,
) -> ComponentConfig:
    """Parse a single component definition from the components list."""
    ctx = "multi_component.components[{}]".format(idx)
    name = _parse_profile_identifier(
        _require(raw, "name", ctx),
        "{}.name".format(ctx),
    )

    platform = str(_require(raw, "platform", ctx))

    bootloader = _require(raw, "bootloader", ctx)
    bootloader_elf = _image_path(
        _require(bootloader, "elf", "{}.bootloader".format(ctx)), "{}.bootloader.elf".format(ctx)
    )
    bootloader_entry = _parse_uint32(
        _require(bootloader, "entry", "{}.bootloader".format(ctx)),
        "{}.bootloader.entry".format(ctx),
    )
    bootloader_algorithm = _parse_bootloader_algorithm(
        bootloader.get("algorithm") if isinstance(bootloader, dict) else None,
        "{}.bootloader.algorithm".format(ctx),
    )
    component_drivers = _parse_driver_functions(
        bootloader.get("driver_functions") if isinstance(bootloader, dict) else None,
        "{}.bootloader.driver_functions".format(ctx),
    )

    memory = _parse_memory(_require(raw, "memory", ctx))

    images = _parse_images(raw.get("images"), "{}.images".format(ctx), memory.slots)

    pre_boot_state = _parse_pre_boot_state(raw.get("pre_boot_state"))
    setup_script = raw.get("setup_script")
    if setup_script is not None:
        setup_script = str(setup_script)

    extra_peripherals_raw = raw.get("extra_peripherals")
    extra_peripherals: Optional[List[str]] = None
    if extra_peripherals_raw is not None:
        extra_peripherals = _parse_path_list(
            extra_peripherals_raw, "{}.extra_peripherals".format(ctx)
        )

    success_criteria = _parse_success_criteria(raw.get("success_criteria"))
    _validate_success_image_names(success_criteria, images, ctx + ".success_criteria")
    _validate_approved_image_running_slot(
        success_criteria, memory.slots, ctx + ".success_criteria"
    )
    resolve_image_header_vector_offset(
        success_criteria,
        images,
        profile_path=profile_path,
        ctx=ctx + ".success_criteria",
    )
    component_default_eval_mode = (
        "state" if _is_non_executable_nvm_platform(platform) else "execute"
    )
    fault_sweep = (
        _parse_fault_sweep(
            raw.get("fault_sweep"),
            bootloader_elf=bootloader_elf,
            profile_path=profile_path,
            default_evaluation_mode=component_default_eval_mode,
        )
        if "fault_sweep" in raw
        else None
    )
    if (
        success_criteria.approved_image_running is not None
        and fault_sweep is not None
        and fault_sweep.evaluation_mode != "execute"
    ):
        raise ProfileError(
            "{}.success_criteria.approved_image_running requires bounded CPU "
            "execution; use fault_sweep.evaluation_mode 'execute'".format(ctx)
        )

    flash_backend_raw = raw.get("flash_backend")
    flash_backend: Optional[str] = (
        _parse_non_empty_str(flash_backend_raw, "{}.flash_backend".format(ctx))
        if flash_backend_raw is not None
        else None
    )

    return ComponentConfig(
        name=name,
        platform=platform,
        bootloader_elf=bootloader_elf,
        bootloader_entry=bootloader_entry,
        memory=memory,
        images=images,
        pre_boot_state=pre_boot_state,
        setup_script=setup_script,
        extra_peripherals=extra_peripherals,
        success_criteria=success_criteria,
        fault_sweep=fault_sweep,
        flash_backend=flash_backend,
        bootloader_algorithm=bootloader_algorithm,
        driver_functions=component_drivers,
    )


def _parse_components(
    raw: Optional[Any],
    *,
    profile_path: Optional[Path] = None,
) -> Optional[MultiComponentConfig]:
    """Parse the components list from a multi-component profile."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ProfileError("multi_component: expected mapping with 'components' list")
    components_raw = raw.get("components")
    if components_raw is None or not isinstance(components_raw, list):
        raise ProfileError("multi_component.components: expected non-empty list")
    if len(components_raw) < 2:
        raise ProfileError(
            "multi_component.components: need at least 2 components, got {}".format(
                len(components_raw)
            )
        )
    components: List[ComponentConfig] = []
    seen_names: set = set()
    for idx, entry in enumerate(components_raw):
        if not isinstance(entry, dict):
            raise ProfileError("multi_component.components[{}]: expected mapping".format(idx))
        comp = _parse_component(entry, idx, profile_path=profile_path)
        if comp.name in seen_names:
            raise ProfileError(
                "multi_component.components: duplicate name '{}'".format(comp.name)
            )
        seen_names.add(comp.name)
        components.append(comp)
    fault_matrix = str(raw.get("fault_matrix", "cross_product"))
    valid_matrices = {"cross_product"}
    if fault_matrix not in valid_matrices:
        raise ProfileError(
            "multi_component.fault_matrix: must be one of {}, got {!r}".format(
                sorted(valid_matrices), fault_matrix
            )
        )
    return MultiComponentConfig(
        components=components,
        fault_matrix=fault_matrix,
    )


def _parse_invariant_providers(raw: Optional[Any]) -> List[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        value = raw.strip()
        return [value] if value else []
    if isinstance(raw, list):
        parsed: List[str] = []
        for i, entry in enumerate(raw):
            value = str(entry).strip()
            if not value:
                raise ProfileError(
                    "invariant_providers[{}]: expected non-empty string".format(i)
                )
            parsed.append(value)
        return parsed
    raise ProfileError("invariant_providers: expected string or list of strings")


_STRICT_INVARIANT_CONFIG_KEYS = _schema_strict_keys("invariant_config")


def _validate_atomic_state_groups_config(raw: Any) -> None:
    """Validate invariant_config.atomic_state_groups at profile load time."""
    if not isinstance(raw, list) or not raw:
        raise ProfileError(
            "invariant_config.atomic_state_groups: expected non-empty list of group mappings"
        )
    for group_index, group in enumerate(raw):
        gctx = "invariant_config.atomic_state_groups[{}]".format(group_index)
        if not isinstance(group, dict):
            raise ProfileError("{}: expected mapping".format(gctx))
        _reject_unknown_keys(group, _schema_strict_keys("invariant_config.atomic_state_groups[]"), gctx)
        if "name" in group and (
            not isinstance(group["name"], str) or not group["name"].strip()
        ):
            raise ProfileError("{}.name: expected non-empty string".format(gctx))
        members = group.get("members")
        if not isinstance(members, list) or len(members) < 2:
            raise ProfileError(
                "{}.members: expected list of at least two member mappings".format(gctx)
            )
        for member_index, member in enumerate(members):
            mctx = "{}.members[{}]".format(gctx, member_index)
            if not isinstance(member, dict):
                raise ProfileError("{}: expected mapping".format(mctx))
            _reject_unknown_keys(
                member, _schema_strict_keys("invariant_config.atomic_state_groups[].members[]"), mctx
            )
            path = member.get("path")
            if not isinstance(path, str) or not path.strip():
                raise ProfileError("{}.path: expected non-empty string".format(mctx))
            if "before" not in member or "after" not in member:
                raise ProfileError(
                    "{}: requires 'before' and 'after'".format(mctx)
                )
            if member["before"] == member["after"]:
                raise ProfileError(
                    "{}: 'before' and 'after' must differ".format(mctx)
                )


def _validate_monotonic_state_fields_config(raw: Any) -> None:
    """Validate invariant_config.monotonic_state_fields at profile load time."""
    valid_dirs = ("nondecreasing", "nonincreasing")
    if isinstance(raw, dict):
        has_paths_key = "paths" in raw or "fields" in raw
        if has_paths_key:
            _reject_unknown_keys(
                raw,
                _schema_strict_keys("invariant_config.monotonic_state_fields"),
                "invariant_config.monotonic_state_fields",
            )
            if "paths" in raw and "fields" in raw:
                raise ProfileError(
                    "invariant_config.monotonic_state_fields: specify either 'paths' or 'fields', not both"
                )
            direction = raw.get("direction", "nondecreasing")
            if not isinstance(direction, str) or direction not in valid_dirs:
                raise ProfileError(
                    "invariant_config.monotonic_state_fields.direction: expected 'nondecreasing' or 'nonincreasing'"
                )
            paths = raw.get("paths") if "paths" in raw else raw.get("fields")
        else:
            if not raw:
                raise ProfileError(
                    "invariant_config.monotonic_state_fields: expected non-empty mapping or list"
                )
            if set(raw) == {"direction"}:
                raise ProfileError(
                    "invariant_config.monotonic_state_fields: requires 'paths' or 'fields'"
                )
            for field_path, field_dir in raw.items():
                if field_path == "direction":
                    if not isinstance(field_dir, str) or field_dir not in valid_dirs:
                        raise ProfileError(
                            "invariant_config.monotonic_state_fields.direction: expected 'nondecreasing' or 'nonincreasing'"
                        )
                    continue
                if not isinstance(field_path, str) or not field_path.strip():
                    raise ProfileError(
                        "invariant_config.monotonic_state_fields: path key must be a non-empty string"
                    )
                if not isinstance(field_dir, str) or field_dir not in valid_dirs:
                    raise ProfileError(
                        "invariant_config.monotonic_state_fields.{}: expected 'nondecreasing' or 'nonincreasing', got {!r}".format(
                            field_path, field_dir
                        )
                    )
            return
    elif isinstance(raw, list):
        paths = raw
    else:
        raise ProfileError(
            "invariant_config.monotonic_state_fields: expected mapping or list"
        )

    if not isinstance(paths, list) or not paths:
        raise ProfileError(
            "invariant_config.monotonic_state_fields: paths must be a non-empty list"
        )
    for index, entry in enumerate(paths):
        ectx = "invariant_config.monotonic_state_fields.paths[{}]".format(index)
        if isinstance(entry, dict):
            _reject_unknown_keys(
                entry, _schema_strict_keys("invariant_config.monotonic_state_fields.paths[]"), ectx
            )
            path = entry.get("path")
            if not isinstance(path, str) or not path.strip():
                raise ProfileError("{}.path: expected non-empty string".format(ectx))
            if "direction" in entry:
                edir = entry["direction"]
                if not isinstance(edir, str) or edir not in valid_dirs:
                    raise ProfileError(
                        "{}.direction: expected 'nondecreasing' or 'nonincreasing'".format(
                            ectx
                        )
                    )
        elif not isinstance(entry, str) or not entry.strip():
            raise ProfileError(
                "{}: expected non-empty string or mapping with 'path'".format(ectx)
            )


def _parse_invariant_config(raw: Optional[Any]) -> Dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ProfileError("invariant_config: expected mapping")
    parsed = dict(raw)
    stage = parsed.get("semantic_state_stage")
    if stage is not None and stage not in ("final", "fault_snapshot"):
        raise ProfileError(
            "invariant_config.semantic_state_stage: expected 'final' or "
            "'fault_snapshot'"
        )
    contracts = parsed.get("success_implies_effect")
    if contracts is not None:
        _validate_success_implies_effect_config(contracts)
        names = set()
        for index, contract in enumerate(contracts):
            if isinstance(contract, dict):
                name = str(contract.get("name") or "").strip()
                if name in names:
                    raise ProfileError(
                        "invariant_config.success_implies_effect[{}].name: duplicate contract name {!r}".format(
                            index, name
                        )
                    )
                names.add(name)
    if "state_relations" in parsed:
        _validate_state_relations_config(parsed["state_relations"])
    if "transaction_state_isolation" in parsed:
        _validate_transaction_state_isolation_config(
            parsed["transaction_state_isolation"]
        )
    if "reference_state_atomicity" in parsed:
        _validate_reference_state_atomicity_config(
            parsed["reference_state_atomicity"]
        )
    if "persistent_state_fail_closed" in parsed:
        _validate_persistent_state_fail_closed_config(
            parsed["persistent_state_fail_closed"]
        )
    if "atomic_state_groups" in parsed and parsed["atomic_state_groups"] is not None:
        _validate_atomic_state_groups_config(parsed["atomic_state_groups"])
    if "monotonic_state_fields" in parsed and parsed["monotonic_state_fields"] is not None:
        _validate_monotonic_state_fields_config(parsed["monotonic_state_fields"])
    if (
        "zephyr_fcb_durability" in parsed
        and parsed["zephyr_fcb_durability"] is not None
        and not isinstance(parsed["zephyr_fcb_durability"], dict)
    ):
        raise ProfileError(
            "invariant_config.zephyr_fcb_durability: expected mapping, got {!r}".format(
                parsed["zephyr_fcb_durability"]
            )
        )
    if "stimulus_completion" in parsed and parsed["stimulus_completion"] is not None:
        parsed["stimulus_completion"] = _parse_stimulus_config(
            parsed["stimulus_completion"],
            "invariant_config.stimulus_completion",
            allow_require_completion=False,
        )
    return parsed


def _validate_persistent_state_fail_closed_config(raw: Any) -> None:
    """Validate the opt-in generic persistent-state fail-closed contract."""
    if not isinstance(raw, dict):
        raise ProfileError(
            "invariant_config.persistent_state_fail_closed: expected mapping"
        )
    if raw:
        raise ProfileError(
            "invariant_config.persistent_state_fail_closed: mapping must be empty"
        )


def _reference_atomicity_path_list(raw: Any, context: str) -> List[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("{}: expected list".format(context))
    paths: List[str] = []
    for index, path in enumerate(raw):
        if not isinstance(path, str) or not path.strip():
            raise ProfileError(
                "{}[{}]: expected non-empty string".format(context, index)
            )
        normalized = path.strip()
        if normalized in paths:
            raise ProfileError(
                "{}[{}]: duplicate path {!r}".format(context, index, normalized)
            )
        paths.append(normalized)
    return paths


def _validate_reference_atomicity_expected_value(value: Any, context: str) -> None:
    try:
        validate_expected_value(value, context, profile=True)
    except ValueError as exc:
        raise ProfileError(str(exc)) from exc


def _validate_reference_atomicity_control_ignore_fields(
    raw: Any, context: str
) -> None:
    if raw is None:
        return
    if not isinstance(raw, dict):
        raise ProfileError("{}: expected mapping".format(context))
    for path, fields in raw.items():
        if not isinstance(path, str) or not path.strip():
            raise ProfileError(
                "{}: paths must be non-empty strings".format(context)
            )
        if not isinstance(fields, list) or not fields:
            raise ProfileError(
                "{}.{}: expected non-empty list of field names".format(
                    context, path.strip()
                )
            )
        seen: List[str] = []
        for idx, field in enumerate(fields):
            if not isinstance(field, str) or not field.strip():
                raise ProfileError(
                    "{}.{}[{}]: expected non-empty string".format(
                        context, path.strip(), idx
                    )
                )
            norm = field.strip()
            if norm in seen:
                raise ProfileError(
                    "{}.{}[{}]: duplicate field {!r}".format(
                        context, path.strip(), idx, norm
                    )
                )
            seen.append(norm)


def _reference_atomicity_mapping_has_leaf(value: Any) -> bool:
    """Return whether a declared state mapping contains a leaf or predicate."""
    if not isinstance(value, dict):
        return True
    if is_predicate_dict(value):
        return True
    return any(
        _reference_atomicity_mapping_has_leaf(child)
        for child in value.values()
    )


def _validate_reference_state_atomicity_config(raw: Any) -> None:
    """Validate reference-derived cut/repeat atomicity configuration."""
    context = "invariant_config.reference_state_atomicity"
    if not isinstance(raw, dict):
        raise ProfileError("{}: expected mapping".format(context))
    unknown = sorted(
        set(raw) - {
            "must_change", "tolerated", "tolerated_states", "ignore",
            "finding_code", "finding_codes", "repeat", "accept", "verify_only",
            "check_names", "extra_path_categories", "first_boot_fault", "control",
            "forbidden_reference_paths", "failed_boots",
        }
    )
    if unknown:
        raise ProfileError(
            "{}: unknown field(s): {}".format(context, ", ".join(unknown))
        )
    must_change = _reference_atomicity_path_list(
        raw.get("must_change"), context + ".must_change"
    )
    ignored = _reference_atomicity_path_list(
        raw.get("ignore"), context + ".ignore"
    )
    _reference_atomicity_path_list(
        raw.get("forbidden_reference_paths"),
        context + ".forbidden_reference_paths",
    )
    overlap = sorted(set(must_change) & set(ignored))
    if overlap:
        raise ProfileError(
            "{}: must_change path(s) also ignored: {}".format(
                context, ", ".join(overlap)
            )
        )
    finding_code = raw.get("finding_code")
    if finding_code is not None and (
        not isinstance(finding_code, str) or not finding_code.strip()
    ):
        raise ProfileError("{}.finding_code: expected non-empty string".format(context))
    finding_codes = raw.get("finding_codes", {})
    if not isinstance(finding_codes, dict):
        raise ProfileError("{}.finding_codes: expected mapping".format(context))
    unknown_categories = [
        category for category in finding_codes
        if not isinstance(category, str)
        or category not in {"rewritten", "untouched"}
    ]
    if unknown_categories:
        raise ProfileError(
            "{}.finding_codes: unknown category or categories: {}".format(
                context, ", ".join(sorted(map(str, unknown_categories)))
            )
        )
    for category, code in finding_codes.items():
        if not isinstance(code, str) or not code.strip():
            raise ProfileError(
                "{}.finding_codes.{}: expected non-empty string".format(
                    context, category
                )
            )
    check_names = raw.get("check_names", {})
    if not isinstance(check_names, dict):
        raise ProfileError("{}.check_names: expected mapping".format(context))
    unknown_check_categories = sorted(
        str(category) for category in check_names
        if category not in {
            "untouched", "rewritten_cut", "rewritten_repeat",
        }
    )
    if unknown_check_categories:
        raise ProfileError(
            "{}.check_names: unknown category or categories: {}".format(
                context, ", ".join(unknown_check_categories)
            )
        )
    for category, name in check_names.items():
        if not isinstance(name, str) or not name.strip():
            raise ProfileError(
                "{}.check_names.{}: expected non-empty string".format(
                    context, category
                )
            )
    extra_categories = raw.get("extra_path_categories", {})
    if not isinstance(extra_categories, dict):
        raise ProfileError(
            "{}.extra_path_categories: expected mapping".format(context)
        )
    for pattern, category in extra_categories.items():
        if not isinstance(pattern, str) or not pattern.strip():
            raise ProfileError(
                "{}.extra_path_categories: patterns must be non-empty strings".format(
                    context
                )
            )
        if not isinstance(category, str) or category.strip().lower() not in {
            "rewritten", "untouched",
        }:
            raise ProfileError(
                "{}.extra_path_categories.{}: expected rewritten or untouched".format(
                    context, pattern
                )
            )
    accept = raw.get("accept", {})
    if not isinstance(accept, dict):
        raise ProfileError("{}.accept: expected mapping".format(context))
    for path, rule in accept.items():
        if not isinstance(path, str) or not path.strip():
            raise ProfileError("{}.accept: paths must be non-empty strings".format(context))
        if not isinstance(rule, str) or rule.strip().lower() != "written":
            raise ProfileError(
                "{}.accept.{}: expected written".format(context, path)
            )
    repeat = raw.get("repeat", {})
    if not isinstance(repeat, dict):
        raise ProfileError("{}.repeat: expected mapping".format(context))
    repeat_modes: Dict[str, str] = {}
    for path, rule in repeat.items():
        if not isinstance(path, str) or not path.strip():
            raise ProfileError("{}.repeat: paths must be non-empty strings".format(context))
        if isinstance(rule, str):
            mode = rule.strip().lower()
            if mode not in {"exact", "append_only", "append_once", "any"}:
                raise ProfileError(
                    "{}.repeat.{}: expected exact, append_only, append_once, or any".format(
                        context, path
                    )
                )
        elif isinstance(rule, dict):
            unknown_repeat_keys = sorted(
                set(rule)
                - {
                    "mode",
                    "delta_len",
                    "expected_delta_len",
                    "expected_delta",
                    "expected_cycle_deltas",
                    "compare_fields",
                    "ignore_fields",
                }
            )
            if unknown_repeat_keys:
                raise ProfileError(
                    "{}.repeat.{}: unknown field(s): {}".format(
                        context, path, ", ".join(unknown_repeat_keys)
                    )
                )
            raw_mode = rule.get("mode")
            if not isinstance(raw_mode, str) or raw_mode.strip().lower() not in {
                "exact", "append_only", "append_once", "any",
            }:
                raise ProfileError(
                    "{}.repeat.{}.mode: expected exact, append_only, append_once, or any".format(
                        context, path
                    )
                )
            mode = raw_mode.strip().lower()
            has_delta_len = "delta_len" in rule and rule["delta_len"] is not None
            has_expected_len = (
                "expected_delta_len" in rule and rule["expected_delta_len"] is not None
            )
            has_expected_delta = (
                "expected_delta" in rule and rule["expected_delta"] is not None
            )
            has_expected_cycle_deltas = (
                "expected_cycle_deltas" in rule
                and rule["expected_cycle_deltas"] is not None
            )
            has_compare_fields = (
                "compare_fields" in rule and rule["compare_fields"] is not None
            )
            has_ignore_fields = (
                "ignore_fields" in rule and rule["ignore_fields"] is not None
            )
            if (has_delta_len or has_expected_len) and mode != "append_once":
                raise ProfileError(
                    "{}.repeat.{}: delta_len is only valid for append_once".format(
                        context, path
                    )
                )
            if (has_expected_delta or has_expected_cycle_deltas) and mode != "append_once":
                raise ProfileError(
                    "{}.repeat.{}: expected_delta/expected_cycle_deltas are only valid for append_once".format(
                        context, path
                    )
                )
            if has_expected_delta and has_expected_cycle_deltas:
                raise ProfileError(
                    "{}.repeat.{}: expected_delta and expected_cycle_deltas are mutually exclusive".format(
                        context, path
                    )
                )
            if (has_compare_fields or has_ignore_fields) and mode != "append_once":
                raise ProfileError(
                    "{}.repeat.{}: compare_fields/ignore_fields are only valid for append_once".format(
                        context, path
                    )
                )
            if has_compare_fields and has_ignore_fields:
                raise ProfileError(
                    "{}.repeat.{}: compare_fields and ignore_fields are mutually exclusive".format(
                        context, path
                    )
                )
            for field_opt_name in ("compare_fields", "ignore_fields"):
                if field_opt_name in rule and rule[field_opt_name] is not None:
                    raw_flist = rule[field_opt_name]
                    if not isinstance(raw_flist, list) or not raw_flist:
                        raise ProfileError(
                            "{}.repeat.{}.{}: expected non-empty list of field names".format(
                                context, path, field_opt_name
                            )
                        )
                    seen_fields: List[str] = []
                    for f_idx, f_item in enumerate(raw_flist):
                        if not isinstance(f_item, str) or not f_item.strip():
                            raise ProfileError(
                                "{}.repeat.{}.{}[{}]: expected non-empty string".format(
                                    context, path, field_opt_name, f_idx
                                )
                            )
                        norm_f = f_item.strip()
                        if norm_f in seen_fields:
                            raise ProfileError(
                                "{}.repeat.{}.{}[{}]: duplicate field {!r}".format(
                                    context, path, field_opt_name, f_idx, norm_f
                                )
                            )
                        seen_fields.append(norm_f)
            parsed_lens = []
            for key_name in ("delta_len", "expected_delta_len"):
                if key_name in rule and rule[key_name] is not None:
                    val = rule[key_name]
                    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
                        raise ProfileError(
                            "{}.repeat.{}.{}: expected positive integer".format(
                                context, path, key_name
                            )
                        )
                    parsed_lens.append(val)
            if len(parsed_lens) == 2 and parsed_lens[0] != parsed_lens[1]:
                raise ProfileError(
                    "{}.repeat.{}: delta_len ({}) and expected_delta_len ({}) disagree".format(
                        context, path, parsed_lens[0], parsed_lens[1]
                    )
                )
            if has_expected_delta:
                exp_delta = rule["expected_delta"]
                if not isinstance(exp_delta, list) or not exp_delta:
                    raise ProfileError(
                        "{}.repeat.{}.expected_delta: expected non-empty list".format(
                            context, path
                        )
                    )
                if parsed_lens and len(exp_delta) != parsed_lens[0]:
                    raise ProfileError(
                        "{}.repeat.{}: expected_delta length ({}) disagrees with delta_len ({})".format(
                            context, path, len(exp_delta), parsed_lens[0]
                        )
                    )
            if has_expected_cycle_deltas:
                exp_cycles = rule["expected_cycle_deltas"]
                if not isinstance(exp_cycles, dict) or not exp_cycles:
                    raise ProfileError(
                        "{}.repeat.{}.expected_cycle_deltas: expected non-empty mapping of cycle index -> list".format(
                            context, path
                        )
                    )
                seen_cycles = set()
                for raw_cycle_key, cycle_delta in exp_cycles.items():
                    if isinstance(raw_cycle_key, bool):
                        raise ProfileError(
                            "{}.repeat.{}.expected_cycle_deltas: cycle key {!r} must be a non-negative integer".format(
                                context, path, raw_cycle_key
                            )
                        )
                    try:
                        cycle_idx = int(raw_cycle_key)
                    except (TypeError, ValueError):
                        raise ProfileError(
                            "{}.repeat.{}.expected_cycle_deltas: cycle key {!r} must be a non-negative integer".format(
                                context, path, raw_cycle_key
                            )
                        )
                    if cycle_idx < 0 or (
                        isinstance(raw_cycle_key, str)
                        and str(cycle_idx) != raw_cycle_key.strip()
                    ):
                        raise ProfileError(
                            "{}.repeat.{}.expected_cycle_deltas: cycle key {!r} must be a non-negative integer".format(
                                context, path, raw_cycle_key
                            )
                        )
                    if cycle_idx in seen_cycles:
                        raise ProfileError(
                            "{}.repeat.{}.expected_cycle_deltas: duplicate cycle index {}".format(
                                context, path, cycle_idx
                            )
                        )
                    seen_cycles.add(cycle_idx)
                    if not isinstance(cycle_delta, list) or not cycle_delta:
                        raise ProfileError(
                            "{}.repeat.{}.expected_cycle_deltas.{}: expected non-empty list".format(
                                context, path, cycle_idx
                            )
                        )
                    if parsed_lens and len(cycle_delta) != parsed_lens[0]:
                        raise ProfileError(
                            "{}.repeat.{}.expected_cycle_deltas.{}: length ({}) disagrees with delta_len ({})".format(
                                context, path, cycle_idx, len(cycle_delta), parsed_lens[0]
                            )
                        )
        else:
            raise ProfileError(
                "{}.repeat.{}: expected exact, append_only, append_once, any, or mapping".format(
                    context, path
                )
            )
        repeat_modes[path.strip()] = mode
    failed_boots = raw.get("failed_boots")
    if failed_boots is not None:
        failed_context = context + ".failed_boots"
        if not isinstance(failed_boots, dict):
            raise ProfileError("{}: expected mapping".format(failed_context))
        unknown = sorted(
            str(key) for key in set(failed_boots) - {"check_untouched", "paths"}
        )
        if unknown:
            raise ProfileError(
                "{}: unknown field(s): {}".format(failed_context, ", ".join(unknown))
            )
        if not isinstance(failed_boots.get("check_untouched", False), bool):
            raise ProfileError(
                "{}.check_untouched: expected boolean".format(failed_context)
            )
        failed_paths = _reference_atomicity_path_list(
            failed_boots.get("paths"), failed_context + ".paths"
        )
        if failed_paths and not failed_boots.get("check_untouched", False):
            raise ProfileError(
                "{}.paths: requires check_untouched: true".format(failed_context)
            )
        overlap_ignored = sorted(
            path for path in failed_paths
            if any(path == item or path.startswith(item + ".") for item in ignored)
        )
        if overlap_ignored:
            raise ProfileError(
                "{}.paths: path(s) also ignored: {}".format(
                    failed_context, ", ".join(overlap_ignored)
                )
            )
    first_boot_fault = raw.get("first_boot_fault")
    if first_boot_fault is not None:
        first_context = context + ".first_boot_fault"
        if not isinstance(first_boot_fault, dict):
            raise ProfileError("{}: expected mapping".format(first_context))
        unknown = sorted(
            set(first_boot_fault) - {
                "skip_untouched", "fault_record_paths", "fault_record_patterns",
            }
        )
        if unknown:
            raise ProfileError(
                "{}: unknown field(s): {}".format(
                    first_context, ", ".join(unknown)
                )
            )
        if not isinstance(first_boot_fault.get("skip_untouched", False), bool):
            raise ProfileError(
                "{}.skip_untouched: expected boolean".format(first_context)
            )
        fault_record_paths = _reference_atomicity_path_list(
            first_boot_fault.get("fault_record_paths"),
            first_context + ".fault_record_paths",
        )
        fault_record_patterns = first_boot_fault.get(
            "fault_record_patterns", {}
        )
        if not isinstance(fault_record_patterns, dict):
            raise ProfileError(
                "{}.fault_record_patterns: expected mapping".format(first_context)
            )
        seen_pattern_paths = set()
        for path, pattern in fault_record_patterns.items():
            if not isinstance(path, str) or path.strip() not in fault_record_paths:
                raise ProfileError(
                    "{}.fault_record_patterns: keys must appear in "
                    "fault_record_paths".format(first_context)
                )
            normalized_path = path.strip()
            if normalized_path in seen_pattern_paths:
                raise ProfileError(
                    "{}.fault_record_patterns: duplicate path {!r}".format(
                        first_context, normalized_path
                    )
                )
            seen_pattern_paths.add(normalized_path)
            if not isinstance(pattern, str) or not pattern:
                raise ProfileError(
                    "{}.fault_record_patterns.{}: expected non-empty regex".format(
                        first_context, path
                    )
                )
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ProfileError(
                    "{}.fault_record_patterns.{}: invalid regex: {}".format(
                        first_context, path, exc
                    )
                )
    control = raw.get("control")
    if control is not None:
        control_context = context + ".control"
        if not isinstance(control, dict) or not control:
            raise ProfileError("{}: expected non-empty mapping".format(control_context))
        unknown = sorted(
            set(control) - {
                "baseline",
                "clean_state",
                "fault_site",
                "require_initial_cycle_change",
                "cycle_states",
                "ignore_fields",
            }
        )
        if unknown:
            raise ProfileError(
                "{}: unknown field(s): {}".format(
                    control_context, ", ".join(unknown)
                )
            )
        _validate_reference_atomicity_control_ignore_fields(
            control.get("ignore_fields"), control_context + ".ignore_fields"
        )
        req_initial = control.get("require_initial_cycle_change")
        if req_initial is not None and not isinstance(req_initial, bool):
            raise ProfileError(
                "{}.require_initial_cycle_change: expected boolean".format(
                    control_context
                )
            )
        cycle_states = control.get("cycle_states")
        if cycle_states is not None:
            if not isinstance(cycle_states, list) or not cycle_states:
                raise ProfileError(
                    "{}.cycle_states: expected non-empty list".format(control_context)
                )
            seen_cycles = set()
            for index, item in enumerate(cycle_states):
                cs_context = "{}.cycle_states[{}]".format(control_context, index)
                if (
                    not isinstance(item, dict)
                    or "cycle" not in item
                    or "state" not in item
                    or not (set(item) <= {"cycle", "state", "ignore_fields"})
                ):
                    raise ProfileError(
                        "{}: expected cycle and state (optional ignore_fields)".format(
                            cs_context
                        )
                    )
                cyc_val = item.get("cycle")
                if isinstance(cyc_val, bool) or not isinstance(cyc_val, int) or cyc_val < 0:
                    raise ProfileError(
                        "{}.cycle: expected non-negative integer".format(cs_context)
                    )
                if cyc_val in seen_cycles:
                    raise ProfileError(
                        "{}.cycle: duplicate cycle {}".format(cs_context, cyc_val)
                    )
                seen_cycles.add(cyc_val)
                _validate_reference_atomicity_control_ignore_fields(
                    item.get("ignore_fields"), cs_context + ".ignore_fields"
                )
                if (
                    not isinstance(item.get("state"), dict)
                    or is_predicate_dict(item["state"])
                    or not _reference_atomicity_mapping_has_leaf(item["state"])
                ):
                    raise ProfileError(
                        "{}.state: expected mapping with at least one leaf".format(
                            cs_context
                        )
                    )
                _validate_reference_atomicity_expected_value(
                    item["state"], cs_context + ".state"
                )
        baseline = control.get("baseline")
        if baseline is not None:
            baselines = baseline if isinstance(baseline, list) else [baseline]
            if not baselines:
                raise ProfileError(
                    "{}.baseline: expected non-empty mapping or list".format(
                        control_context
                    )
                )
            phases = set()
            for index, item in enumerate(baselines):
                baseline_context = (
                    control_context + ".baseline"
                    if len(baselines) == 1
                    else "{}.baseline[{}]".format(control_context, index)
                )
                if (
                    not isinstance(item, dict)
                    or "phase" not in item
                    or "state" not in item
                    or not (set(item) <= {"phase", "state", "ignore_fields"})
                ):
                    raise ProfileError(
                        "{}: expected phase and state (optional ignore_fields)".format(
                            baseline_context
                        )
                    )
                if not isinstance(item.get("phase"), str) or not item["phase"].strip():
                    raise ProfileError(
                        "{}.phase: expected non-empty string".format(baseline_context)
                    )
                phase = item["phase"].strip()
                if phase in phases:
                    raise ProfileError(
                        "{}.phase: duplicate phase {!r}".format(
                            baseline_context, phase
                        )
                    )
                phases.add(phase)
                _validate_reference_atomicity_control_ignore_fields(
                    item.get("ignore_fields"), baseline_context + ".ignore_fields"
                )
                if (
                    not isinstance(item.get("state"), dict)
                    or is_predicate_dict(item["state"])
                    or not _reference_atomicity_mapping_has_leaf(item["state"])
                ):
                    raise ProfileError(
                        "{}.state: expected mapping with at least one leaf".format(
                            baseline_context
                        )
                    )
                _validate_reference_atomicity_expected_value(
                    item["state"], baseline_context + ".state"
                )
        clean_state = control.get("clean_state")
        if clean_state is not None:
            if (
                not isinstance(clean_state, dict)
                or is_predicate_dict(clean_state)
                or not _reference_atomicity_mapping_has_leaf(clean_state)
            ):
                raise ProfileError(
                    "{}.clean_state: expected mapping with at least one leaf".format(
                        control_context
                    )
                )
            _validate_reference_atomicity_expected_value(
                clean_state, control_context + ".clean_state"
            )
        fault_site = control.get("fault_site")
        if fault_site is not None:
            fault_context = control_context + ".fault_site"
            if not isinstance(fault_site, dict):
                raise ProfileError("{}: expected mapping".format(fault_context))
            unknown = sorted(
                set(fault_site) - {
                    "phase",
                    "outcomes",
                    "ranges",
                    "address_path",
                    "address_pattern",
                    "symbol",
                    "file",
                    "line",
                }
            )
            if unknown:
                raise ProfileError(
                    "{}: unknown field(s): {}".format(
                        fault_context, ", ".join(unknown)
                    )
                )
            phase = fault_site.get("phase")
            if phase is not None and (
                not isinstance(phase, str) or not phase.strip()
            ):
                raise ProfileError(
                    "{}.phase: expected non-empty string".format(fault_context)
                )
            address_path = fault_site.get("address_path")
            if address_path is not None and (
                not isinstance(address_path, str) or not address_path.strip()
            ):
                raise ProfileError(
                    "{}.address_path: expected non-empty string".format(
                        fault_context
                    )
                )
            address_pattern = fault_site.get("address_pattern")
            if address_pattern is not None:
                if address_path is None:
                    raise ProfileError(
                        "{}.address_pattern: requires address_path".format(
                            fault_context
                        )
                    )
                if not isinstance(address_pattern, str) or not address_pattern:
                    raise ProfileError(
                        "{}.address_pattern: expected non-empty regex".format(
                            fault_context
                        )
                    )
                try:
                    compiled_pattern = re.compile(address_pattern)
                except re.error as exc:
                    raise ProfileError(
                        "{}.address_pattern: invalid regex: {}".format(
                            fault_context, exc
                        )
                    )
                if compiled_pattern.groups > 1:
                    raise ProfileError(
                        "{}.address_pattern: expected at most one capture group".format(
                            fault_context
                        )
                    )
            has_symbol = "symbol" in fault_site and fault_site["symbol"] is not None
            has_file = "file" in fault_site and fault_site["file"] is not None
            has_line = "line" in fault_site and fault_site["line"] is not None
            if has_symbol:
                if not isinstance(fault_site["symbol"], str) or not fault_site["symbol"].strip():
                    raise ProfileError(
                        "{}.symbol: expected non-empty string".format(fault_context)
                    )
            if has_file != has_line:
                raise ProfileError(
                    "{}: file and line must be specified together".format(fault_context)
                )
            if has_file:
                if not isinstance(fault_site["file"], str) or not fault_site["file"].strip():
                    raise ProfileError(
                        "{}.file: expected non-empty string".format(fault_context)
                    )
                line_val = fault_site["line"]
                if isinstance(line_val, bool) or not isinstance(line_val, int) or line_val < 1:
                    raise ProfileError(
                        "{}.line: expected positive integer".format(fault_context)
                    )
            has_symbolic_target = has_symbol or has_file
            outcomes = fault_site.get("outcomes")
            if outcomes is not None:
                if not isinstance(outcomes, list) or not outcomes or not all(
                    isinstance(value, str) and value.strip() for value in outcomes
                ):
                    raise ProfileError(
                        "{}.outcomes: expected non-empty string list".format(fault_context)
                    )
            elif not has_symbolic_target:
                raise ProfileError(
                    "{}.outcomes: expected non-empty string list".format(fault_context)
                )
            ranges = fault_site.get("ranges")
            if ranges is None:
                if not has_symbolic_target:
                    raise ProfileError(
                        "{}.ranges: expected non-empty list".format(fault_context)
                    )
            else:
                if not isinstance(ranges, list) or not ranges:
                    raise ProfileError(
                        "{}.ranges: expected non-empty list".format(fault_context)
                    )
                for index, bounds in enumerate(ranges):
                    range_context = "{}.ranges[{}]".format(fault_context, index)
                    if not isinstance(bounds, dict) or set(bounds) != {"start", "end"}:
                        raise ProfileError(
                            "{}: expected exactly start and end".format(range_context)
                        )
                    if isinstance(bounds["start"], bool) or isinstance(
                        bounds["end"], bool
                    ):
                        raise ProfileError(
                            "{}: range endpoints must be integers".format(range_context)
                        )
                    start = _parse_int(bounds["start"], range_context + ".start")
                    end = _parse_int(bounds["end"], range_context + ".end")
                    if not (0 <= start <= 0xFFFFFFFF):
                        raise ProfileError(
                            "{}.start: expected unsigned 32-bit address".format(
                                range_context
                            )
                        )
                    if not (0 <= end <= 0xFFFFFFFF):
                        raise ProfileError(
                            "{}.end: expected unsigned 32-bit address".format(
                                range_context
                            )
                        )
                    if end < start:
                        raise ProfileError(
                            "{}.end: must be at least start".format(range_context)
                        )
    tolerated = raw.get("tolerated", {})
    if not isinstance(tolerated, dict):
        raise ProfileError("{}.tolerated: expected mapping".format(context))
    for path, values in tolerated.items():
        if not isinstance(path, str) or not path.strip():
            raise ProfileError("{}.tolerated: paths must be non-empty strings".format(context))
        if not isinstance(values, list) or not values:
            raise ProfileError(
                "{}.tolerated.{}: expected non-empty list".format(context, path)
            )
    verify_only = raw.get("verify_only", {})
    verify_only_items: List[Tuple[str, Any]] = []
    if isinstance(verify_only, dict):
        for raw_path, spec in verify_only.items():
            if not isinstance(raw_path, str) or not raw_path.strip():
                raise ProfileError(
                    "{}.verify_only: paths must be non-empty strings".format(context)
                )
            verify_only_items.append((raw_path.strip(), spec))
    elif isinstance(verify_only, list):
        seen_verify_paths = set()
        for idx, entry in enumerate(verify_only):
            if not isinstance(entry, dict):
                raise ProfileError(
                    "{}.verify_only[{}]: expected mapping with 'path'".format(
                        context, idx
                    )
                )
            raw_path = entry.get("path")
            if not isinstance(raw_path, str) or not raw_path.strip():
                raise ProfileError(
                    "{}.verify_only[{}].path: expected non-empty string".format(
                        context, idx
                    )
                )
            norm_path = raw_path.strip()
            if norm_path in seen_verify_paths:
                raise ProfileError(
                    "{}.verify_only: duplicate path {!r}".format(context, norm_path)
                )
            seen_verify_paths.add(norm_path)
            spec_copy = {k: v for k, v in entry.items() if k != "path"}
            verify_only_items.append((norm_path, spec_copy))
    else:
        raise ProfileError(
            "{}.verify_only: expected mapping or list of mappings".format(context)
        )
    for path, spec in verify_only_items:
        if isinstance(spec, str):
            check = spec
        elif isinstance(spec, dict):
            unknown = sorted(
                set(spec)
                - {"check", "category", "valid_values", "valid_pattern", "invalid_values"}
            )
            if unknown:
                raise ProfileError(
                    "{}.verify_only.{}: unknown field(s): {}".format(
                        context, path, ", ".join(unknown)
                    )
                )
            raw_check = spec.get("check")
            category = spec.get("category")
            if category is not None and (
                not isinstance(category, str)
                or category.strip().lower() not in {"rewritten", "untouched"}
            ):
                raise ProfileError(
                    "{}.verify_only.{}.category: expected rewritten or "
                    "untouched".format(context, path)
                )
            has_valid_values = "valid_values" in spec and spec["valid_values"] is not None
            has_valid_pattern = "valid_pattern" in spec and spec["valid_pattern"] is not None
            has_invalid_values = "invalid_values" in spec and spec["invalid_values"] is not None
            if has_valid_values:
                valid_values = spec["valid_values"]
                if not isinstance(valid_values, list) or not valid_values:
                    raise ProfileError(
                        "{}.verify_only.{}.valid_values: expected non-empty list".format(
                            context, path
                        )
                    )
            if has_invalid_values:
                invalid_values = spec["invalid_values"]
                if not isinstance(invalid_values, list) or not invalid_values:
                    raise ProfileError(
                        "{}.verify_only.{}.invalid_values: expected non-empty list".format(
                            context, path
                        )
                    )
            if has_valid_pattern:
                valid_pattern = spec["valid_pattern"]
                if not isinstance(valid_pattern, str) or not valid_pattern:
                    raise ProfileError(
                        "{}.verify_only.{}.valid_pattern: expected non-empty regex string".format(
                            context, path
                        )
                    )
                try:
                    re.compile(valid_pattern)
                except re.error as exc:
                    raise ProfileError(
                        "{}.verify_only.{}.valid_pattern: invalid regex {!r}: {}".format(
                            context, path, valid_pattern, exc
                        )
                    )
            if raw_check is not None:
                check = raw_check
            elif has_valid_values or has_valid_pattern or has_invalid_values:
                check = path
            else:
                check = None
        else:
            check = None
        if not isinstance(check, str) or not check.strip():
            raise ProfileError(
                "{}.verify_only.{}: expected verification path or mapping".format(
                    context, path
                )
            )
        normalized_check = check.strip()
        if any(
            normalized_check == prefix
            or normalized_check.startswith(prefix + ".")
            for prefix in ignored
        ):
            raise ProfileError(
                "{}.verify_only.{}: verification path is ignored".format(
                    context, path
                )
            )
        repeat_matches = [
            (prefix, mode)
            for prefix, mode in repeat_modes.items()
            if (
                normalized_check == prefix
                or normalized_check.startswith(prefix + ".")
            )
        ]
        if repeat_matches and max(
            repeat_matches, key=lambda item: len(item[0])
        )[1] != "exact":
            raise ProfileError(
                "{}.verify_only.{}: verification path must use exact repeat "
                "verification".format(context, path)
            )
    tolerated_states = raw.get("tolerated_states", [])
    if not isinstance(tolerated_states, list):
        raise ProfileError("{}.tolerated_states: expected list".format(context))
    for index, state in enumerate(tolerated_states):
        state_context = "{}.tolerated_states[{}]".format(context, index)
        if not isinstance(state, dict) or not state:
            raise ProfileError("{}: expected non-empty mapping".format(state_context))
        for path, value in state.items():
            if not isinstance(path, str) or not path.strip():
                raise ProfileError("{}: paths must be non-empty strings".format(state_context))
            if isinstance(value, str) and value.startswith("$") and value not in {
                "$before", "$after",
            }:
                raise ProfileError(
                    "{}.{}: expected $before, $after, or a literal value".format(
                        state_context, path
                    )
                )


_SUCCESS_EFFECT_OPS = {
    "eq", "ne", "lt", "le", "gt", "ge", "gt_pre", "ge_pre",
    "lt_pre", "le_pre", "changed", "unchanged",
}

_STATE_RELATION_OPS = {"eq", "ne", "lt", "le", "gt", "ge"}


def _relation_value_type(value: Any) -> str:
    """Return the strict YAML value category used by tuple validation."""
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (int, float)):
        return "number"
    if value is None:
        return "null"
    return type(value).__name__


def _validate_state_relation_operand(raw: Any, context: str) -> None:
    if not isinstance(raw, dict):
        raise ProfileError("{}: expected operand mapping".format(context))
    has_path = "path" in raw
    has_value = "value" in raw
    if has_path == has_value:
        raise ProfileError(
            "{}: operand must contain exactly one of path or value".format(context)
        )
    if has_path:
        unknown = sorted(set(raw) - {"source", "path"})
        if unknown:
            raise ProfileError(
                "{}: path operand has unknown field(s): {}".format(
                    context, ", ".join(map(str, unknown))
                )
            )
        if raw.get("source") not in {"pre", "post"}:
            raise ProfileError("{}.source: expected pre or post".format(context))
        if not isinstance(raw.get("path"), str) or not raw.get("path", "").strip():
            raise ProfileError("{}.path: expected non-empty string".format(context))
    else:
        unknown = sorted(set(raw) - {"value"})
        if unknown:
            raise ProfileError(
                "{}: literal operand has unknown field(s): {}".format(
                    context, ", ".join(map(str, unknown))
                )
            )


def _validate_state_relation_comparison(raw: Any, context: str) -> None:
    if not isinstance(raw, dict) or set(raw) != {"left", "op", "right"}:
        raise ProfileError("{}: expected exactly left, op, and right".format(context))
    _validate_state_relation_operand(raw["left"], context + ".left")
    _validate_state_relation_operand(raw["right"], context + ".right")
    op = str(raw.get("op") or "").strip().lower()
    if op not in _STATE_RELATION_OPS:
        raise ProfileError("{}.op: unsupported operator {!r}".format(context, op))


def _validate_state_relations_config(raw: Any) -> None:
    if not isinstance(raw, list) or not raw:
        raise ProfileError("invariant_config.state_relations: expected non-empty list")
    names = set()
    for index, relation in enumerate(raw):
        context = "invariant_config.state_relations[{}]".format(index)
        if not isinstance(relation, dict):
            raise ProfileError("{}: expected mapping".format(context))
        unknown = sorted(set(relation) - {"name", "compare", "allowed_tuples", "when"})
        if unknown:
            raise ProfileError(
                "{}: unknown field(s): {}".format(context, ", ".join(map(str, unknown)))
            )
        name = str(relation.get("name") or "").strip()
        if not name:
            raise ProfileError("{}.name: expected non-empty string".format(context))
        if name in names:
            raise ProfileError("{}.name: duplicate relation name {!r}".format(context, name))
        names.add(name)
        has_compare = "compare" in relation
        has_tuples = "allowed_tuples" in relation
        if has_compare == has_tuples:
            raise ProfileError(
                "{}: expected exactly one of compare or allowed_tuples".format(context)
            )
        if "when" in relation:
            _validate_state_relation_comparison(relation["when"], context + ".when")
        if has_compare:
            _validate_state_relation_comparison(relation["compare"], context + ".compare")
            continue

        tuples = relation["allowed_tuples"]
        if not isinstance(tuples, dict) or set(tuples) != {"fields", "values"}:
            raise ProfileError(
                "{}.allowed_tuples: expected exactly fields and values".format(context)
            )
        fields = tuples["fields"]
        values = tuples["values"]
        if not isinstance(fields, list) or len(fields) < 2:
            raise ProfileError(
                "{}.allowed_tuples.fields: expected at least two fields".format(context)
            )
        if not isinstance(values, list) or not values:
            raise ProfileError(
                "{}.allowed_tuples.values: expected at least one tuple".format(context)
            )
        for field_index, field in enumerate(fields):
            _validate_state_relation_operand(
                field, "{}.allowed_tuples.fields[{}]".format(context, field_index)
            )
        expected_types: Optional[List[str]] = None
        seen_tuples = set()
        for tuple_index, item in enumerate(values):
            tuple_context = "{}.allowed_tuples.values[{}]".format(context, tuple_index)
            if not isinstance(item, (list, tuple)) or len(item) != len(fields):
                raise ProfileError(
                    "{}: expected tuple with {} values".format(tuple_context, len(fields))
                )
            item_types = [_relation_value_type(value) for value in item]
            if expected_types is None:
                expected_types = item_types
            elif item_types != expected_types:
                raise ProfileError(
                    "{}: value types must match other allowed tuples".format(tuple_context)
                )
            # Include type tags so Python's bool/int equivalence cannot hide a duplicate.
            duplicate_key = tuple((item_types[i], item[i]) for i in range(len(item)))
            try:
                duplicate = duplicate_key in seen_tuples
                seen_tuples.add(duplicate_key)
            except TypeError as exc:
                raise ProfileError("{}: values must be scalar".format(tuple_context)) from exc
            if duplicate:
                raise ProfileError("{}: duplicate allowed tuple".format(tuple_context))


def _validate_transaction_state_isolation_config(raw: Any) -> None:
    """Validate the cross-transaction state isolation invariant contract."""
    context = "invariant_config.transaction_state_isolation"
    if not isinstance(raw, dict):
        raise ProfileError("{}: expected mapping".format(context))
    unknown = sorted(set(raw) - {"paths", "fields", "reset_phases", "clear_phases"})
    if unknown:
        raise ProfileError(
            "{}: unknown field(s): {}".format(context, ", ".join(map(str, unknown)))
        )
    if "paths" in raw and "fields" in raw:
        raise ProfileError("{}: use only one of paths or fields".format(context))
    paths = raw.get("paths", raw.get("fields"))
    if not isinstance(paths, list) or not paths:
        raise ProfileError("{}.paths: expected a non-empty list".format(context))
    for index, path in enumerate(paths):
        if isinstance(path, dict):
            if set(path) != {"path"}:
                raise ProfileError(
                    "{}.paths[{}]: mapping must contain only path".format(context, index)
                )
            path = path.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ProfileError(
                "{}.paths[{}]: expected a non-empty string".format(context, index)
            )
    if "reset_phases" in raw and "clear_phases" in raw:
        raise ProfileError("{}: use only one of reset_phases or clear_phases".format(context))
    reset_phases = raw.get("reset_phases", raw.get("clear_phases"))
    if not isinstance(reset_phases, list) or not reset_phases:
        raise ProfileError(
            "{}.reset_phases: expected a non-empty list".format(context)
        )
    for index, phase in enumerate(reset_phases):
        if not isinstance(phase, str) or not phase.strip():
            raise ProfileError(
                "{}.reset_phases[{}]: expected a non-empty string".format(context, index)
            )


def _validate_success_implies_effect_config(raw: Any) -> None:
    if not isinstance(raw, list):
        raise ProfileError("invariant_config.success_implies_effect: expected list")
    for index, contract in enumerate(raw):
        ctx = "invariant_config.success_implies_effect[{}]".format(index)
        if not isinstance(contract, dict):
            raise ProfileError("{}: expected mapping".format(ctx))
        allowed = {"name", "probe", "success_values", "call", "evaluate_control", "require"}
        unknown = sorted(set(contract) - allowed)
        if unknown:
            raise ProfileError("{}: unknown field(s): {}".format(ctx, ", ".join(map(str, unknown))))
        for key in ("name", "probe"):
            if not str(contract.get(key) or "").strip():
                raise ProfileError("{}.{}: expected non-empty string".format(ctx, key))
        values = contract.get("success_values")
        if not isinstance(values, list) or not values:
            raise ProfileError("{}.success_values: expected non-empty list".format(ctx))
        for value_index, value in enumerate(values):
            if isinstance(value, bool):
                raise ProfileError("{}.success_values[{}]: expected integer, got boolean".format(ctx, value_index))
            try:
                _parse_int(value, "{}.success_values[{}]".format(ctx, value_index))
            except (TypeError, ValueError, ProfileError) as exc:
                raise ProfileError(str(exc)) from exc
        if "evaluate_control" in contract and type(contract["evaluate_control"]) is not bool:
            raise ProfileError("{}.evaluate_control: expected boolean".format(ctx))
        if "call" in contract:
            call = contract["call"]
            if isinstance(call, bool):
                raise ProfileError("{}.call: expected first, last, or non-negative integer".format(ctx))
            if isinstance(call, str) and call.strip().lower() in {"first", "last"}:
                pass
            else:
                try:
                    parsed_call = int(call, 0) if isinstance(call, str) else int(call)
                except (TypeError, ValueError) as exc:
                    raise ProfileError("{}.call: expected first, last, or non-negative integer".format(ctx)) from exc
                if parsed_call < 0:
                    raise ProfileError("{}.call: expected non-negative integer".format(ctx))
        require = contract.get("require")
        if not isinstance(require, dict) or set(require) not in ({"all"}, {"any"}):
            raise ProfileError("{}.require: expected exactly one of all or any".format(ctx))
        conditions = next(iter(require.values()))
        if not isinstance(conditions, list) or not conditions:
            raise ProfileError("{}.require: condition group must be a non-empty list".format(ctx))
        for condition_index, condition in enumerate(conditions):
            cctx = "{}.require[{}]".format(ctx, condition_index)
            if not isinstance(condition, dict):
                raise ProfileError("{}: expected condition mapping".format(cctx))
            unknown_condition = sorted(set(condition) - {"source", "path", "op", "value"})
            if unknown_condition:
                raise ProfileError("{}: unknown field(s): {}".format(cctx, ", ".join(map(str, unknown_condition))))
            if condition.get("source") not in {"pre", "post"}:
                raise ProfileError("{}.source: expected pre or post".format(cctx))
            if not str(condition.get("path") or "").strip():
                raise ProfileError("{}.path: expected non-empty string".format(cctx))
            op = str(condition.get("op") or "").strip().lower()
            if op not in _SUCCESS_EFFECT_OPS:
                raise ProfileError("{}.op: unsupported operator {!r}".format(cctx, op))
            if op not in {"changed", "unchanged", "gt_pre", "ge_pre", "lt_pre", "le_pre"} and "value" not in condition:
                raise ProfileError("{}.value: required for {}".format(cctx, op))
            if "value" in condition and op not in {"changed", "unchanged"}:
                try:
                    _parse_int(condition["value"], "{}.value".format(cctx))
                except (TypeError, ValueError, ProfileError) as exc:
                    raise ProfileError(str(exc)) from exc


def _validate_success_effect_runtime_compatibility(
    fault_sweep: FaultSweepConfig,
    invariants: List[str],
    effect_contracts: List[Any],
) -> None:
    """Reject effect telemetry configurations that cannot run in execute mode."""
    features = []
    if fault_sweep.function_return_probes:
        features.append("function_return_probes")
    if "success_implies_effect" in invariants or effect_contracts:
        features.append("success_implies_effect")
    if not features:
        return
    feature_text = " and ".join(features)
    if str(fault_sweep.mode).strip().lower() != "runtime":
        raise ProfileError(
            "{} requires fault_sweep.mode 'runtime'".format(feature_text)
        )
    if str(fault_sweep.evaluation_mode).strip().lower() != "execute":
        raise ProfileError(
            "{} requires fault_sweep.evaluation_mode 'execute'; selected mode is {!r}".format(
                feature_text, fault_sweep.evaluation_mode
            )
        )


def _validate_success_effect_selectors(
    effect_contracts: List[Any],
    probe_captures: Dict[str, str],
) -> None:
    """Validate contract call selectors against their probe capture policy."""
    for index, contract in enumerate(effect_contracts):
        if not isinstance(contract, dict):
            continue
        probe_name = str(contract.get("probe") or "").strip()
        capture = probe_captures.get(probe_name)
        if capture is None:
            continue  # The undefined-probe error is reported by the caller.
        call = contract.get("call")
        ctx = "invariant_config.success_implies_effect[{}]".format(index)
        if capture == "all":
            if call is None:
                raise ProfileError(
                    "{}.call is required when probe capture is 'all'".format(ctx)
                )
            continue
        if call is None:
            continue
        if isinstance(call, str) and call.strip().lower() in {"first", "last"}:
            selector = call.strip().lower()
        else:
            selector = int(call, 0) if isinstance(call, str) else int(call)
        if capture == "first" and selector not in {"first", 0}:
            raise ProfileError(
                "{}.call={!r} is incompatible with probe capture='first'; "
                "use omitted, 'first', or 0".format(ctx, call)
            )
        if capture == "last" and selector != "last":
            raise ProfileError(
                "{}.call={!r} is incompatible with probe capture='last'; "
                "use omitted or 'last'".format(ctx, call)
            )


def _resolve_atomicity_control_fault_site(
    invariant_config: Dict[str, Any],
    *,
    symbol_elf: Optional[str],
    profile_path: Optional[Path],
) -> None:
    """Resolve symbolic {symbol} / {file, line} control.fault_site into inclusive ranges."""
    atomicity = invariant_config.get("reference_state_atomicity")
    if not isinstance(atomicity, dict):
        return
    control = atomicity.get("control")
    if not isinstance(control, dict):
        return
    fault_site = control.get("fault_site")
    if not isinstance(fault_site, dict):
        return
    symbol_name = fault_site.get("symbol")
    file_spec = fault_site.get("file")
    line_val = fault_site.get("line")
    if symbol_name is None and file_spec is None:
        return
    ctx = "invariant_config.reference_state_atomicity.control.fault_site"
    if not symbol_elf:
        raise ProfileError(
            "{}: symbolic resolution requires symbols_elf or bootloader.elf".format(ctx)
        )
    elf_path = _resolve_existing_profile_path(
        symbol_elf, profile_path=profile_path, ctx=ctx
    )
    from source_locations import SourceLocations

    root = (
        _LOAD_REPO_ROOT
        if _LOAD_REPO_ROOT is not None
        else (profile_path.parent if profile_path is not None else Path.cwd())
    )
    _check_load_input(elf_path)
    locator = SourceLocations(elf_path, root)
    resolved_spans: List[Tuple[int, int]] = []
    if symbol_name is not None:
        sym_spans = locator.resolve_symbol_ranges(str(symbol_name).strip())
        if not sym_spans:
            raise ProfileError(
                "{}.symbol: symbol {!r} not found in {}".format(
                    ctx, str(symbol_name).strip(), elf_path
                )
            )
        resolved_spans.extend(sym_spans)
    if file_spec is not None and line_val is not None:
        fl_spans = locator.resolve_file_line_ranges(str(file_spec).strip(), int(line_val))
        if not fl_spans:
            raise ProfileError(
                "{}: no DWARF code range found for {}:{} in {}".format(
                    ctx, str(file_spec).strip(), int(line_val), elf_path
                )
            )
        resolved_spans.extend(fl_spans)
    existing_ranges = list(fault_site.get("ranges") or ())
    merged_spans = SourceLocations._merge_inclusive_ranges(resolved_spans)
    fault_site["ranges"] = existing_ranges + [
        {"start": int(start), "end": int(end)}
        for start, end in merged_spans
    ]


def _parse_metadata_fault_regions(raw, slots=None, persistent_ranges=None):
    # type: (Optional[List[Any]], Optional[Dict[str, SlotConfig]], Optional[Sequence[PersistentRangeConfig]]) -> List[MetadataFaultRegion]
    """Parse metadata_fault_regions from profile YAML."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProfileError("metadata_fault_regions: expected list of region definitions")
    pr_by_name = {
        str(pr.name).strip(): pr
        for pr in (persistent_ranges or ())
        if getattr(pr, "name", None) and str(pr.name).strip()
    }
    regions = []  # type: List[MetadataFaultRegion]
    seen_names = set()  # type: set
    for idx, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise ProfileError(
                "metadata_fault_regions[{}]: expected mapping".format(idx)
            )
        has_range_ref = "range" in entry and entry["range"] is not None
        if entry.get("name") is not None and not isinstance(entry["name"], str):
            raise ProfileError(
                "metadata_fault_regions[{}].name: expected non-empty string, "
                "got {!r}".format(idx, entry["name"])
            )
        raw_name = str(entry.get("name") or "").strip()
        if not raw_name and has_range_ref and isinstance(entry.get("range"), str):
            raw_name = entry["range"].strip()
        name = raw_name
        if not name:
            raise ProfileError(
                "metadata_fault_regions[{}].name: expected non-empty string".format(idx)
            )
        if name in seen_names:
            raise ProfileError(
                "metadata_fault_regions: duplicate name '{}'".format(name)
            )
        seen_names.add(name)

        has_absolute = "start" in entry or "end" in entry
        has_base_size = "base" in entry
        has_relative = (
            "slot" in entry
            or "offset" in entry
            or "end_offset" in entry
            or ("size" in entry and not has_base_size)
        )
        active_forms = int(has_absolute) + int(has_relative) + int(has_base_size) + int(has_range_ref)
        if active_forms > 1:
            raise ProfileError(
                "metadata_fault_regions[{}]: choose only one form: absolute (start/end), base/size, range reference, or relative (slot/offset/size)".format(
                    idx
                )
            )

        if has_range_ref:
            ref_name = str(entry.get("range", "")).strip()
            if not ref_name or ref_name not in pr_by_name:
                raise ProfileError(
                    "metadata_fault_regions[{}].range: unknown persistent range {!r}".format(
                        idx, ref_name
                    )
                )
            pr_match = pr_by_name[ref_name]
            parent = entry.get("parent")
            if parent is not None:
                parent = str(parent).strip()
                if not parent:
                    raise ProfileError(
                        "metadata_fault_regions[{}].parent: expected non-empty ownership id".format(
                            idx
                        )
                    )
            start = int(pr_match.base)
            end = int(pr_match.base + pr_match.size)
        elif has_base_size:
            parent = entry.get("parent")
            if parent is not None:
                parent = str(parent).strip()
                if not parent:
                    raise ProfileError(
                        "metadata_fault_regions[{}].parent: expected non-empty ownership id".format(
                            idx
                        )
                    )
            start = _parse_int(
                _require(entry, "base", "metadata_fault_regions[{}]".format(idx)),
                "metadata_fault_regions[{}].base".format(idx),
            )
            size = _parse_int(
                _require(entry, "size", "metadata_fault_regions[{}]".format(idx)),
                "metadata_fault_regions[{}].size".format(idx),
            )
            if size <= 0:
                raise ProfileError(
                    "metadata_fault_regions[{}].size: expected positive integer".format(idx)
                )
            end = start + size
        elif has_relative:
            slot_name = str(_require(entry, "slot", "metadata_fault_regions[{}]".format(idx))).strip()
            if not slot_name:
                raise ProfileError(
                    "metadata_fault_regions[{}].slot: expected non-empty string".format(idx)
                )
            if slots is None or slot_name not in slots:
                raise ProfileError(
                    "metadata_fault_regions[{}].slot: unknown slot '{}'".format(idx, slot_name)
                )
            slot = slots[slot_name]
            parent = "slot:{}".format(slot_name)
            explicit_parent = entry.get("parent")
            if (
                explicit_parent is not None
                and str(explicit_parent).strip() != parent
            ):
                raise ProfileError(
                    "metadata_fault_regions[{}].parent must be {!r} for the relative slot form".format(
                        idx, parent
                    )
                )
            offset = _parse_int(
                _require(entry, "offset", "metadata_fault_regions[{}]".format(idx)),
                "metadata_fault_regions[{}].offset".format(idx),
            )
            if "size" in entry and "end_offset" in entry:
                raise ProfileError(
                    "metadata_fault_regions[{}]: specify only one of size or end_offset".format(idx)
                )
            if "size" in entry:
                size = _parse_int(
                    entry["size"],
                    "metadata_fault_regions[{}].size".format(idx),
                )
                start = slot.base + offset
                end = start + size
            elif "end_offset" in entry:
                start = slot.base + offset
                end = slot.base + _parse_int(
                    entry["end_offset"],
                    "metadata_fault_regions[{}].end_offset".format(idx),
                )
            else:
                raise ProfileError(
                    "metadata_fault_regions[{}]: relative form requires size or end_offset".format(idx)
                )
        else:
            parent = entry.get("parent")
            if parent is not None:
                parent = str(parent).strip()
                if not parent:
                    raise ProfileError(
                        "metadata_fault_regions[{}].parent: expected non-empty ownership id".format(
                            idx
                        )
                    )
            start = _parse_int(
                _require(entry, "start", "metadata_fault_regions[{}]".format(idx)),
                "metadata_fault_regions[{}].start".format(idx),
            )
            end = _parse_int(
                _require(entry, "end", "metadata_fault_regions[{}]".format(idx)),
                "metadata_fault_regions[{}].end".format(idx),
            )
        if end <= start:
            raise ProfileError(
                "metadata_fault_regions[{}]: end (0x{:X}) must be greater than start (0x{:X})".format(
                    idx, end, start
                )
            )
        regions.append(
            MetadataFaultRegion(name=name, start=start, end=end, parent=parent)
        )
    return regions


# ---------------------------------------------------------------------------
# Main loader
# ---------------------------------------------------------------------------

_STRICT_TOP_LEVEL_KEYS = _schema_strict_keys("profile")

_STRICT_SUCCESS_CRITERIA_KEYS = _schema_strict_keys("success_criteria")

_STRICT_FAULT_SWEEP_KEYS = _schema_strict_keys("fault_sweep")

_STRICT_UPDATE_TRIGGER_KEYS = _schema_strict_keys("update_trigger")

_STRICT_UPDATE_PHASE_KEYS = _schema_strict_keys("update_sequence[]")

_STRICT_COMPONENT_KEYS = _schema_strict_keys("multi_component.components[]")


def _unknown_key_suggestion(
    key: str,
    allowed_sorted: Sequence[str],
    key_hints: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    if key_hints and key in key_hints:
        return str(key_hints[key])
    matches = difflib.get_close_matches(key, allowed_sorted, n=1, cutoff=0.6)
    return matches[0] if matches else None


def _reject_unknown_keys(
    value: Any,
    allowed: frozenset[str],
    context: str,
    *,
    key_hints: Optional[Mapping[str, str]] = None,
) -> None:
    if not isinstance(value, dict):
        raise ProfileError("{}: expected mapping".format(context))
    unknown = sorted(str(key) for key in set(value) - allowed)
    if not unknown:
        return
    allowed_sorted = sorted(allowed)
    suggestions: List[Tuple[str, str]] = []
    for key in unknown:
        suggestion = _unknown_key_suggestion(key, allowed_sorted, key_hints)
        if suggestion is not None:
            suggestions.append((key, suggestion))
    msg = "{}: unknown field(s): {}".format(context, ", ".join(unknown))
    if len(unknown) == 1 and len(suggestions) == 1:
        msg += "; did you mean '{}'?".format(suggestions[0][1])
    elif suggestions:
        hints = "; ".join(
            "did you mean '{}' for '{}'?".format(match, key)
            for key, match in suggestions
        )
        msg += " ({})".format(hints)
    raise ProfileError(msg)


def _validate_strict_bootloader(raw: Any, context: str) -> None:
    _reject_unknown_keys(raw, _schema_strict_keys("bootloader"), context)
    if "algorithm" in raw:
        _parse_bootloader_algorithm(raw.get("algorithm"), "{}.algorithm".format(context))
    if "driver_functions" in raw:
        _parse_driver_functions(raw.get("driver_functions"), "{}.driver_functions".format(context))
    for lic_key in ("license", "license_spdx"):
        if lic_key in raw and raw[lic_key] is not None:
            _parse_non_empty_str(raw[lic_key], "{}.{}".format(context, lic_key))


def _validate_strict_memory(
    raw: Any,
    context: str,
    *,
    enforce_strict_rules: bool = True,
) -> None:
    _reject_unknown_keys(
        raw,
        _schema_strict_keys("memory"),
        context,
    )
    if enforce_strict_rules or raw.get("sram") is not None:
        _reject_unknown_keys(
            raw.get("sram"),
            _schema_strict_keys("memory.sram"),
            "{}.sram".format(context),
        )
    slots = raw.get("slots")
    if slots is None:
        if enforce_strict_rules:
            raise ProfileError("{}.slots: expected mapping".format(context))
    else:
        if not isinstance(slots, dict):
            raise ProfileError("{}.slots: expected mapping".format(context))
        for slot_name, slot in slots.items():
            _reject_unknown_keys(
                slot,
                _schema_strict_keys("memory.slots.*"),
                "{}.slots.{}".format(context, slot_name),
            )
    for field_name in ("erase_regions", "postmortem_partitions", "volatile_regions", "retained_regions"):
        regions = raw.get(field_name)
        if regions is None:
            continue
        if field_name == "volatile_regions" and regions == "auto":
            continue
        if not isinstance(regions, list):
            expected = "list or auto" if field_name == "volatile_regions" else "list"
            raise ProfileError("{}.{}: expected {}".format(context, field_name, expected))
        for index, region in enumerate(regions):
            if field_name == "volatile_regions" and region == "auto":
                continue
            if field_name == "volatile_regions" and not isinstance(region, dict):
                raise ProfileError(
                    "{}.{}[{}]: expected mapping or auto".format(
                        context, field_name, index
                    )
                )
            _reject_unknown_keys(
                region,
                _schema_strict_keys("memory.{}[]".format(field_name)),
                "{}.{}[{}]".format(context, field_name, index),
            )
    if "persistent_ranges" in raw:
        pranges = raw.get("persistent_ranges")
        if pranges is not None:
            if not isinstance(pranges, list):
                raise ProfileError("{}.persistent_ranges: expected list".format(context))
            for index, prange in enumerate(pranges):
                _reject_unknown_keys(
                    prange,
                    _schema_strict_keys("memory.persistent_ranges[]"),
                    "{}.persistent_ranges[{}]".format(context, index),
                )
    if "bootloader_region" in raw:
        _reject_unknown_keys(
            raw.get("bootloader_region"),
            _schema_strict_keys("memory.bootloader_region"),
            "{}.bootloader_region".format(context),
        )
    trace_address_map = raw.get("trace_address_map", [])
    if not isinstance(trace_address_map, list):
        raise ProfileError("{}.trace_address_map: expected list".format(context))
    for index, entry in enumerate(trace_address_map):
        _reject_unknown_keys(
            entry,
            _schema_strict_keys("memory.trace_address_map[]"),
            "{}.trace_address_map[{}]".format(context, index),
        )


def _validate_strict_pre_boot_state(raw: Any, context: str) -> None:
    if raw is None:
        return
    if not isinstance(raw, list):
        raise ProfileError("{}: expected list".format(context))
    for index, write in enumerate(raw):
        _reject_unknown_keys(
            write,
            _schema_strict_keys("pre_boot_state[]"),
            "{}[{}]".format(context, index),
        )


def _validate_strict_update_trigger(raw: Any, context: str) -> None:
    if raw is None or isinstance(raw, str):
        return
    _reject_unknown_keys(raw, _STRICT_UPDATE_TRIGGER_KEYS, context)


def _validate_strict_success_criteria(
    raw: Any,
    context: str,
    *,
    require_meaningful: bool = True,
) -> None:
    _reject_unknown_keys(raw, _STRICT_SUCCESS_CRITERIA_KEYS, context)
    if raw.get("approved_image_running") is not None:
        _reject_unknown_keys(
            raw.get("approved_image_running"),
            _schema_strict_keys("success_criteria.approved_image_running"),
            context + ".approved_image_running",
        )
    if require_meaningful and not _strict_success_criteria_is_meaningful(raw):
        raise ProfileError(
            "{}: strict validation requires at least one observable success "
            "check".format(context)
        )

    for check_name, section_id in (
        ("memory_checks", "success_criteria.memory_checks[]"),
        ("config_checks", "success_criteria.config_checks[]"),
    ):
        checks = raw.get(check_name) or []
        if not isinstance(checks, list):
            raise ProfileError("{}.{}: expected list".format(context, check_name))
        for index, check in enumerate(checks):
            config_key_hints = (
                {
                    "range_min": "range: { min: ..., max: ... }",
                    "range_max": "range: { min: ..., max: ... }",
                }
                if check_name == "config_checks"
                else None
            )
            _reject_unknown_keys(
                check,
                _schema_strict_keys(section_id),
                "{}.{}[{}]".format(context, check_name, index),
                key_hints=config_key_hints,
            )
            if check_name == "config_checks" and "range" in check:
                _reject_unknown_keys(
                    check.get("range"),
                    _schema_strict_keys("success_criteria.config_checks[].range"),
                    "{}.config_checks[{}].range".format(context, index),
                )


def _validate_strict_terminal_error_paths(raw: Any, context: str) -> None:
    if raw is None:
        return
    if not isinstance(raw, list):
        raise ProfileError("{}: expected list".format(context))
    allowed = _schema_strict_keys("terminal_error_paths[]")
    marker_allowed = _schema_strict_keys("terminal_error_paths[].required_failure_marker")
    for index, entry in enumerate(raw):
        item_context = "{}[{}]".format(context, index)
        _reject_unknown_keys(entry, allowed, item_context)
        marker = entry.get("required_failure_marker")
        if marker is not None:
            _reject_unknown_keys(marker, marker_allowed, item_context + ".required_failure_marker")


def _validate_strict_relative_path(
    value: Any,
    context: str,
    *,
    allow_parent_segments: bool = False,
) -> None:
    text = str(value or "").strip()
    normalized = text.replace("\\", "/")
    allow_parent = allow_parent_segments
    if (
        not text
        or normalized.startswith("/")
        or re.match(r"^[A-Za-z]:/", normalized)
        or (not allow_parent and ".." in normalized.split("/"))
    ):
        if allow_parent:
            raise ProfileError(
                "{}: strict validation requires a non-empty relative path; "
                "got {!r}".format(context, text)
            )
        raise ProfileError(
            "{}: strict validation requires a non-empty relative path "
            "without '..'; got {!r}".format(context, text)
        )


def _validate_strict_path_list(raw: Any, context: str) -> None:
    if raw is None:
        return
    values = raw if isinstance(raw, list) else [raw]
    for index, value in enumerate(values):
        _validate_strict_relative_path(
            value,
            "{}[{}]".format(context, index),
        )


def _strict_success_criteria_is_meaningful(raw: Dict[str, Any]) -> bool:
    marker_pair = "marker_address" in raw and "marker_value" in raw
    return bool(
        raw.get("vtor_in_slot")
        or raw.get("pc_in_slot")
        or marker_pair
        or raw.get("image_hash")
        or raw.get("otadata_expect")
        or raw.get("bootloader_integrity")
        or raw.get("config_checks")
        or raw.get("boot_register_values")
        or raw.get("memory_checks")
        or raw.get("max_reset_vector_offset") is not None
        or raw.get("approved_image_running")
    )


def _validate_strict_profile_data(
    data: Dict[str, Any],
    *,
    enforce_strict_rules: bool = True,
) -> List[str]:
    """Reject unknown fields with suggestions and enforce strict rules."""
    if "state_probe_script" in data:
        raise ProfileError(
            "state_probe_script is no longer supported; use state_probe.script"
        )
    raw_fs_for_rename = data.get("fault_sweep")
    if isinstance(raw_fs_for_rename, dict) and "hash_bypass_symbols" in raw_fs_for_rename:
        raise ProfileError(
            "fault_sweep.hash_bypass_symbols was renamed to "
            "fault_sweep.sweep_hash_bypass_symbols"
        )
    _reject_unknown_keys(data, _STRICT_TOP_LEVEL_KEYS, "profile")
    if enforce_strict_rules or data.get("bootloader") is not None:
        _validate_strict_bootloader(data.get("bootloader"), "bootloader")

    memory = data.get("memory")
    if enforce_strict_rules or memory is not None:
        _validate_strict_memory(memory, "memory", enforce_strict_rules=enforce_strict_rules)

    criteria = data.get("success_criteria")
    if enforce_strict_rules or criteria is not None:
        _validate_strict_success_criteria(
            criteria,
            "success_criteria",
            require_meaningful=enforce_strict_rules,
        )
    _validate_strict_terminal_error_paths(
        data.get("terminal_error_paths"), "terminal_error_paths"
    )
    target_source = data.get("target_source")
    if isinstance(target_source, dict):
        _reject_unknown_keys(
            target_source,
            _schema_strict_keys("target_source"),
            "target_source",
        )
    emulation_raw = data.get("emulation")
    if emulation_raw is not None:
        if not isinstance(emulation_raw, dict):
            raise ProfileError("emulation: expected mapping")
        _reject_unknown_keys(
            emulation_raw,
            _schema_strict_keys("emulation"),
            "emulation",
        )

    if "fault_sweep" in data and (enforce_strict_rules or data.get("fault_sweep") is not None):
        _reject_unknown_keys(
            data.get("fault_sweep"),
            _STRICT_FAULT_SWEEP_KEYS,
            "fault_sweep",
        )
        fault_sweep = data.get("fault_sweep")
        if enforce_strict_rules:
            if (
                "max_distinct_states" in fault_sweep
                and str(fault_sweep.get("sweep_strategy", "heuristic")) != "distinct_states"
            ):
                raise ProfileError(
                    "fault_sweep.max_distinct_states is only valid when "
                    "fault_sweep.sweep_strategy is 'distinct_states'"
                )
        nested_fault_fields = (
            "phase2_fault",
            "hook_fault",
            "confirm_cycle",
            "multi_fault",
            "read_fault_config",
            "instruction_skip_config",
            "timed_bit_corruption_config",
            "calibration_stop",
            "verification_bypass_probe",
            "metadata_fault",
            "metadata_delta",
            "partial_staging",
            "nvs_corruption",
            "fault_distribution",
            "heuristic",
            "i2c_fault_config",
            "writeback",
            "rc_injection_config",
            "recovery_coverage",
            "marginal_operations",
        )
        for field_name in nested_fault_fields:
            nested = fault_sweep.get(field_name)
            if nested is None or isinstance(nested, bool):
                continue
            _reject_unknown_keys(
                nested,
                _schema_strict_keys("fault_sweep.{}".format(field_name)),
                "fault_sweep.{}".format(field_name),
            )

        phase2 = fault_sweep.get("phase2_fault")
        state_search = phase2.get("state_search") if isinstance(phase2, dict) else None
        if isinstance(state_search, dict):
            _reject_unknown_keys(
                state_search,
                _schema_strict_keys("fault_sweep.phase2_fault.state_search"),
                "fault_sweep.phase2_fault.state_search",
            )
            read_set_reuse_raw = state_search.get("read_set_reuse")
            if isinstance(read_set_reuse_raw, dict):
                _reject_unknown_keys(
                    read_set_reuse_raw,
                    _schema_strict_keys("fault_sweep.phase2_fault.state_search.read_set_reuse"),
                    "fault_sweep.phase2_fault.state_search.read_set_reuse",
                )
            snapshot_start_raw = state_search.get("snapshot_start")
            if isinstance(snapshot_start_raw, dict):
                _reject_unknown_keys(
                    snapshot_start_raw,
                    _schema_strict_keys("fault_sweep.phase2_fault.state_search.snapshot_start"),
                    "fault_sweep.phase2_fault.state_search.snapshot_start",
                )
            first_cuts = state_search.get("first_cuts")
            if isinstance(first_cuts, dict):
                _reject_unknown_keys(
                    first_cuts,
                    _schema_strict_keys("fault_sweep.phase2_fault.state_search.first_cuts"),
                    "fault_sweep.phase2_fault.state_search.first_cuts",
                )
            nested_cov = state_search.get("recovery_coverage")
            if nested_cov is not None:
                _reject_unknown_keys(
                    nested_cov,
                    _schema_strict_keys("fault_sweep.recovery_coverage"),
                    "fault_sweep.phase2_fault.state_search.recovery_coverage",
                )
            corpus = state_search.get("corpus")
            if isinstance(corpus, dict):
                _reject_unknown_keys(
                    corpus,
                    _schema_strict_keys("fault_sweep.phase2_fault.state_search.corpus"),
                    "fault_sweep.phase2_fault.state_search.corpus",
                )

        probes = fault_sweep.get("verification_probes") or []
        if not isinstance(probes, list):
            raise ProfileError("fault_sweep.verification_probes: expected list")
        for index, probe in enumerate(probes):
            _reject_unknown_keys(
                probe,
                _schema_strict_keys("fault_sweep.verification_probes[]"),
                "fault_sweep.verification_probes[{}]".format(index),
            )

        function_probes = fault_sweep.get("function_return_probes") or []
        if not isinstance(function_probes, list):
            raise ProfileError("fault_sweep.function_return_probes: expected list")
        for index, probe in enumerate(function_probes):
            _reject_unknown_keys(
                probe,
                _schema_strict_keys("fault_sweep.function_return_probes[]"),
                "fault_sweep.function_return_probes[{}]".format(index),
            )

        bypass_probe = fault_sweep.get("verification_bypass_probe")
        if isinstance(bypass_probe, dict):
            probe_functions = bypass_probe.get("probe_functions") or []
            if not isinstance(probe_functions, list):
                raise ProfileError(
                    "fault_sweep.verification_bypass_probe.probe_functions: "
                    "expected list"
                )
            for index, probe in enumerate(probe_functions):
                _reject_unknown_keys(
                    probe,
                    _schema_strict_keys("fault_sweep.verification_bypass_probe.probe_functions[]"),
                    "fault_sweep.verification_bypass_probe.probe_functions[{}]".format(
                        index
                    ),
                )

        confirm_cycle = fault_sweep.get("confirm_cycle")
        if isinstance(confirm_cycle, dict):
            assertions = confirm_cycle.get("post_confirm_assertions") or []
            if not isinstance(assertions, list):
                raise ProfileError(
                    "fault_sweep.confirm_cycle.post_confirm_assertions: expected list"
                )
            for index, assertion in enumerate(assertions):
                _reject_unknown_keys(
                    assertion,
                    _schema_strict_keys("fault_sweep.confirm_cycle.post_confirm_assertions[]"),
                    "fault_sweep.confirm_cycle.post_confirm_assertions[{}]".format(
                        index
                    ),
                )

        timed_config = fault_sweep.get("timed_bit_corruption_config")
        if isinstance(timed_config, dict):
            pairs = timed_config.get("pairs") or []
            if not isinstance(pairs, list):
                raise ProfileError(
                    "fault_sweep.timed_bit_corruption_config.pairs: expected list"
                )
            for index, pair in enumerate(pairs):
                context = "fault_sweep.timed_bit_corruption_config.pairs[{}]".format(
                    index
                )
                _reject_unknown_keys(
                    pair,
                    _schema_strict_keys("fault_sweep.timed_bit_corruption_config.pairs[]"),
                    context,
                )
                trigger = pair.get("trigger")
                if isinstance(trigger, dict):
                    if "symbol" in trigger:
                        raise ProfileError(
                            "{}.trigger.symbol is not supported; use an explicit address".format(
                                context
                            )
                        )
                    _reject_unknown_keys(
                        trigger,
                        _schema_strict_keys("fault_sweep.timed_bit_corruption_config.pairs[].trigger"),
                        "{}.trigger".format(context),
                    )

        for config_name, region_key, region_section_id in (
            ("read_fault_config", "target_regions", "fault_sweep.read_fault_config.target_regions[]"),
            ("instruction_skip_config", "target_addresses", "fault_sweep.instruction_skip_config.target_addresses[]"),
            ("heuristic", "critical_regions", "fault_sweep.instruction_skip_config.target_addresses[]"),
        ):
            nested = fault_sweep.get(config_name)
            if not isinstance(nested, dict):
                continue
            regions = nested.get(region_key) or []
            if not isinstance(regions, list):
                raise ProfileError(
                    "fault_sweep.{}.{}: expected list".format(config_name, region_key)
                )
            for index, region in enumerate(regions):
                _reject_unknown_keys(
                    region,
                    _schema_strict_keys(region_section_id),
                    "fault_sweep.{}.{}[{}]".format(config_name, region_key, index),
                )

        metadata_delta = fault_sweep.get("metadata_delta")
        if isinstance(metadata_delta, dict):
            fields = metadata_delta.get("fields") or []
            if not isinstance(fields, list):
                raise ProfileError("fault_sweep.metadata_delta.fields: expected list")
            for index, field in enumerate(fields):
                _reject_unknown_keys(
                    field,
                    _schema_strict_keys("fault_sweep.metadata_delta.fields[]"),
                    "fault_sweep.metadata_delta.fields[{}]".format(index),
                )

    if "bootloader_region" in data:
        if data.get("bootloader_region") is not None:
            _reject_unknown_keys(
                data.get("bootloader_region"),
                _schema_strict_keys("memory.bootloader_region"),
                "bootloader_region",
            )
    if "nvs_region" in data and data.get("nvs_region") is not None:
        _reject_unknown_keys(
            data.get("nvs_region"),
            _schema_strict_keys("nvs_region"),
            "nvs_region",
        )

    for field_name in ("expect", "security_policy", "state_fuzzer", "residual_image"):
        nested = data.get(field_name)
        if nested is not None:
            _reject_unknown_keys(nested, _schema_strict_keys(field_name), field_name)

    state_fuzzer = data.get("state_fuzzer")
    if isinstance(state_fuzzer, dict) and isinstance(
        state_fuzzer.get("metadata_model"), dict
    ):
        metadata_model = state_fuzzer.get("metadata_model")
        _reject_unknown_keys(
            metadata_model,
            _schema_strict_keys("state_fuzzer.metadata_model"),
            "state_fuzzer.metadata_model",
        )
        fields = metadata_model.get("fields") or []
        if not isinstance(fields, list):
            raise ProfileError("state_fuzzer.metadata_model.fields: expected list")
        for index, field in enumerate(fields):
            _reject_unknown_keys(
                field,
                _schema_strict_keys("state_fuzzer.metadata_model.fields[]"),
                "state_fuzzer.metadata_model.fields[{}]".format(index),
            )

    criteria_overrides = data.get("success_criteria_overrides") or {}
    if not isinstance(criteria_overrides, dict):
        raise ProfileError("success_criteria_overrides: expected mapping")
    for fault_type, overrides in criteria_overrides.items():
        _reject_unknown_keys(
            overrides,
            _schema_strict_keys("success_criteria_overrides.*"),
            "success_criteria_overrides.{}".format(fault_type),
        )

    metadata_regions = data.get("metadata_fault_regions") or []
    if not isinstance(metadata_regions, list):
        raise ProfileError("metadata_fault_regions: expected list")
    for index, region in enumerate(metadata_regions):
        _reject_unknown_keys(
            region,
            _schema_strict_keys("metadata_fault_regions[]"),
            "metadata_fault_regions[{}]".format(index),
        )

    _validate_strict_pre_boot_state(data.get("pre_boot_state"), "pre_boot_state")
    _validate_strict_update_trigger(data.get("update_trigger"), "update_trigger")

    for field_name in ("boot_register_pre_writes", "boot_registers"):
        entries = data.get(field_name) or []
        if not isinstance(entries, list):
            raise ProfileError("{}: expected list".format(field_name))
        for index, entry in enumerate(entries):
            _reject_unknown_keys(
                entry,
                _schema_strict_keys("{}[]".format(field_name)),
                "{}[{}]".format(field_name, index),
            )

    write_constraints = data.get("write_order_constraints") or []
    if not isinstance(write_constraints, list):
        raise ProfileError("write_order_constraints: expected list")
    for index, constraint in enumerate(write_constraints):
        context = "write_order_constraints[{}]".format(index)
        _reject_unknown_keys(
            constraint,
            _schema_strict_keys("write_order_constraints[]"),
            context,
        )
        for relation in ("first", "then"):
            _reject_unknown_keys(
                constraint.get(relation),
                _schema_strict_keys("write_order_constraints[].endpoint"),
                "{}.{}".format(context, relation),
            )

    state_probe_value = data.get("state_probe")
    if isinstance(state_probe_value, dict):
        _reject_unknown_keys(
            state_probe_value,
            _schema_strict_keys("state_probe"),
            "state_probe",
        )

    if enforce_strict_rules:
        _validate_strict_relative_path(data.get("platform"), "platform")
        _validate_strict_relative_path(data.get("bootloader", {}).get("elf"), "bootloader.elf")
    images = data.get("images") or {}
    if not isinstance(images, dict):
        raise ProfileError("images: expected mapping")
    if enforce_strict_rules:
        for slot_name, image_path in images.items():
            _validate_strict_relative_path(
                image_path,
                "images.{}".format(slot_name),
            )
    raw_setup_script = data.get("setup_script")
    if isinstance(raw_setup_script, dict):
        _reject_unknown_keys(
            raw_setup_script,
            _schema_strict_keys("setup_script"),
            "setup_script",
        )
        if enforce_strict_rules and raw_setup_script.get("path"):
            _validate_strict_relative_path(
                raw_setup_script.get("path"), "setup_script.path"
            )
    elif enforce_strict_rules and raw_setup_script:
        _validate_strict_relative_path(raw_setup_script, "setup_script")
    if enforce_strict_rules:
        for field_name in ("firmware_elf", "symbols_elf", "fuzz_corpus"):
            if data.get(field_name):
                _validate_strict_relative_path(data.get(field_name), field_name)
        _validate_strict_path_list(data.get("extra_peripherals"), "extra_peripherals")
        _validate_strict_path_list(data.get("invariant_providers"), "invariant_providers")
        _validate_strict_path_list(data.get("bundle_support_files"), "bundle_support_files")
    if "invariant_config" in data and data.get("invariant_config") is not None:
        inv_cfg = data["invariant_config"]
        if not isinstance(inv_cfg, dict):
            raise ProfileError("invariant_config: expected mapping")
        if not data.get("invariant_providers"):
            _reject_unknown_keys(
                inv_cfg,
                _STRICT_INVARIANT_CONFIG_KEYS,
                "invariant_config",
            )
        if "success_implies_effect" in inv_cfg and (
            enforce_strict_rules or inv_cfg.get("success_implies_effect") is not None
        ):
            _validate_success_implies_effect_config(
                inv_cfg.get("success_implies_effect")
            )

    if enforce_strict_rules:
        state_probe = data.get("state_probe")
        if isinstance(state_probe, dict) and state_probe.get("script"):
            _validate_strict_relative_path(state_probe.get("script"), "state_probe.script")
        nvs_region = data.get("nvs_region")
        if isinstance(nvs_region, dict) and nvs_region.get("snapshot"):
            _validate_strict_relative_path(nvs_region.get("snapshot"), "nvs_region.snapshot")
        strict_memory = data.get("memory")
        strict_volatile = (
            strict_memory.get("volatile_regions")
            if isinstance(strict_memory, dict) else None
        )
        if isinstance(strict_volatile, list):
            for index, region in enumerate(strict_volatile):
                if isinstance(region, dict) and region.get("fill_file"):
                    _validate_strict_relative_path(
                        region.get("fill_file"),
                        "memory.volatile_regions[{}].fill_file".format(index),
                    )
        residual = data.get("residual_image")
        if isinstance(residual, dict) and residual.get("prior_image"):
            _validate_strict_relative_path(
                residual.get("prior_image"),
                "residual_image.prior_image",
            )

    fault_sweep = data.get("fault_sweep") or {}
    if isinstance(fault_sweep, dict) and fault_sweep.get("boot_cycle_hook") is not None:
        raw_bch = fault_sweep.get("boot_cycle_hook")
        if isinstance(raw_bch, dict):
            _reject_unknown_keys(
                raw_bch, _BOOT_CYCLE_HOOK_MAPPING_KEYS, "fault_sweep.boot_cycle_hook"
            )
            bch_path = raw_bch.get("path") if "path" in raw_bch else raw_bch.get("script")
            if enforce_strict_rules and bch_path:
                _validate_strict_relative_path(
                    bch_path,
                    "fault_sweep.boot_cycle_hook",
                )
        elif enforce_strict_rules and raw_bch:
            _validate_strict_relative_path(
                raw_bch,
                "fault_sweep.boot_cycle_hook",
            )
    partial_staging = fault_sweep.get("partial_staging") if isinstance(fault_sweep, dict) else None
    partial_staging_enabled = True
    if isinstance(partial_staging, dict):
        partial_staging_enabled = _parse_bool(
            partial_staging.get("enabled", True),
            "fault_sweep.partial_staging.enabled",
        )
    if (
        enforce_strict_rules
        and partial_staging_enabled
        and isinstance(partial_staging, dict)
        and partial_staging.get("staging_image")
    ):
        _validate_strict_relative_path(
            partial_staging.get("staging_image"),
            "fault_sweep.partial_staging.staging_image",
        )

    initial_states = data.get("initial_states") or []
    if not isinstance(initial_states, list):
        raise ProfileError("initial_states: expected list")
    for index, state in enumerate(initial_states):
        context = "initial_states[{}]".format(index)
        _reject_unknown_keys(
            state,
            _schema_strict_keys("initial_states[]"),
            context,
        )
        _validate_strict_pre_boot_state(
            state.get("pre_boot_state"),
            "{}.pre_boot_state".format(context),
        )
        _validate_strict_update_trigger(
            state.get("update_trigger"),
            "{}.update_trigger".format(context),
        )
        if state.get("expect") is not None:
            _reject_unknown_keys(
                state.get("expect"),
                _EXPECT_KEYS,
                "{}.expect".format(context),
            )
        if enforce_strict_rules and state.get("setup_script"):
            _validate_strict_relative_path(
                state.get("setup_script"),
                "{}.setup_script".format(context),
            )

    update_sequence = data.get("update_sequence") or []
    if not isinstance(update_sequence, list):
        raise ProfileError("update_sequence: expected list")
    for index, phase in enumerate(update_sequence):
        context = "update_sequence[{}]".format(index)
        _reject_unknown_keys(phase, _STRICT_UPDATE_PHASE_KEYS, context)
        phase_images = phase.get("images") or {}
        if not isinstance(phase_images, dict):
            raise ProfileError("{}.images: expected mapping".format(context))
        if enforce_strict_rules:
            for slot_name, image_path in phase_images.items():
                _validate_strict_relative_path(
                    image_path,
                    "{}.images.{}".format(context, slot_name),
                )
        _validate_strict_pre_boot_state(
            phase.get("pre_boot_state"),
            "{}.pre_boot_state".format(context),
        )
        if phase.get("success_criteria") is not None:
            _validate_strict_success_criteria(
                phase.get("success_criteria"),
                "{}.success_criteria".format(context),
                require_meaningful=enforce_strict_rules,
            )
        phase_ss = phase.get("setup_script")
        if isinstance(phase_ss, dict):
            _reject_unknown_keys(
                phase_ss,
                _schema_strict_keys("setup_script"),
                "{}.setup_script".format(context),
            )
            if enforce_strict_rules and phase_ss.get("path"):
                _validate_strict_relative_path(
                    phase_ss.get("path"),
                    "{}.setup_script.path".format(context),
                )
        elif enforce_strict_rules and phase_ss:
            _validate_strict_relative_path(
                phase_ss,
                "{}.setup_script".format(context),
            )
        phase_bch = phase.get("boot_cycle_hook")
        if isinstance(phase_bch, dict):
            _reject_unknown_keys(
                phase_bch,
                _BOOT_CYCLE_HOOK_MAPPING_KEYS,
                "{}.boot_cycle_hook".format(context),
            )
            phase_bch_path = (
                phase_bch.get("path") if "path" in phase_bch else phase_bch.get("script")
            )
            if enforce_strict_rules and phase_bch_path:
                _validate_strict_relative_path(
                    phase_bch_path,
                    "{}.boot_cycle_hook".format(context),
                )
        elif enforce_strict_rules and phase_bch:
            _validate_strict_relative_path(
                phase_bch,
                "{}.boot_cycle_hook".format(context),
            )

    boundary_campaigns = data.get("boundary_campaigns") or []
    if not isinstance(boundary_campaigns, list):
        raise ProfileError("boundary_campaigns: expected list")
    for index, campaign in enumerate(boundary_campaigns):
        context = "boundary_campaigns[{}]".format(index)
        _reject_unknown_keys(
            campaign,
            _schema_strict_keys("boundary_campaigns[]"),
            context,
        )
        follow_up = campaign.get("follow_up")
        if follow_up is not None:
            _reject_unknown_keys(
                follow_up,
                _schema_strict_keys("boundary_campaigns[].follow_up"),
                context + ".follow_up",
            )

    multi_component = data.get("multi_component") or {}
    if not isinstance(multi_component, dict):
        raise ProfileError("multi_component: expected mapping")
    if multi_component:
        _reject_unknown_keys(
            multi_component,
            _schema_strict_keys("multi_component"),
            "multi_component",
        )
    components = multi_component.get("components", []) or []
    if not isinstance(components, list):
        raise ProfileError("multi_component.components: expected list")
    for index, component in enumerate(components):
        context = "multi_component.components[{}]".format(index)
        _reject_unknown_keys(component, _STRICT_COMPONENT_KEYS, context)
        if enforce_strict_rules or component.get("bootloader") is not None:
            _validate_strict_bootloader(
                component.get("bootloader"),
                "{}.bootloader".format(context),
            )
        if enforce_strict_rules or component.get("memory") is not None:
            _validate_strict_memory(
                component.get("memory"),
                "{}.memory".format(context),
                enforce_strict_rules=enforce_strict_rules,
            )
        component_criteria = component.get("success_criteria")
        if enforce_strict_rules or component_criteria is not None:
            _validate_strict_success_criteria(
                component_criteria,
                "{}.success_criteria".format(context),
                require_meaningful=enforce_strict_rules,
            )
        _validate_strict_pre_boot_state(
            component.get("pre_boot_state"),
            "{}.pre_boot_state".format(context),
        )
        if component.get("fault_sweep") is not None:
            # Reuse the complete strict validator on a standalone component
            # view so every nested fault block receives the same recursive
            # checks as the parent profile.
            component_view = {
                "schema_version": data.get("schema_version", 1),
                "name": component.get("name"),
                "platform": component.get("platform"),
                "bootloader": component.get("bootloader"),
                "memory": component.get("memory"),
                "images": component.get("images", {}),
                "pre_boot_state": component.get("pre_boot_state"),
                "setup_script": component.get("setup_script"),
                "extra_peripherals": component.get("extra_peripherals"),
                "success_criteria": component.get("success_criteria"),
                "fault_sweep": component.get("fault_sweep"),
            }
            try:
                _validate_strict_profile_data(
                    component_view,
                    enforce_strict_rules=enforce_strict_rules,
                )
            except ProfileError as exc:
                raise ProfileError("{}: {}".format(context, exc)) from exc
        component_images = component.get("images") or {}
        if not isinstance(component_images, dict):
            raise ProfileError("{}.images: expected mapping".format(context))
        if enforce_strict_rules:
            _validate_strict_relative_path(
                component.get("platform"),
                "{}.platform".format(context),
            )
            _validate_strict_relative_path(
                (component.get("bootloader") or {}).get("elf"),
                "{}.bootloader.elf".format(context),
            )
            for slot_name, image_path in component_images.items():
                _validate_strict_relative_path(
                    image_path,
                    "{}.images.{}".format(context, slot_name),
                )
            if component.get("setup_script"):
                _validate_strict_relative_path(
                    component.get("setup_script"),
                    "{}.setup_script".format(context),
                )
            _validate_strict_path_list(
                component.get("extra_peripherals"),
                "{}.extra_peripherals".format(context),
            )
    return []


def storage_geometry_profile(profile_path, repo_root):
    """Resolve saved profile geometry without opening unrelated firmware inputs."""
    path = Path(profile_path)
    with path.open(encoding="utf-8") as stream:
        source = _load_yaml_document(stream, path)
    field_sources, value_sources = {}, {}
    raw = _resolve_base_profile(source, path, _repo_root=Path(repo_root),
                                _field_sources=field_sources, _value_sources=value_sources)
    if not raw.get("platform"):
        return None
    profile = ProfileConfig(
        schema_version=1, name=str(raw.get("name", "saved")), description="",
        platform=raw["platform"], bootloader_elf="",
        bootloader_entry=_parse_int(raw.get("bootloader", {}).get("entry", 0), "bootloader.entry"),
        memory=_parse_memory(raw["memory"]), images={}, pre_boot_state=[],
        setup_script=None, extra_peripherals=[], success_criteria=SuccessCriteria(),
        fault_sweep=FaultSweepConfig(evaluation_mode="execute"),
        state_fuzzer=StateFuzzerConfig(), expect=ExpectConfig(),
        profile_path=Path(profile_path), flash_backend=raw.get("flash_backend"),
        machine_properties=_parse_machine_properties(raw.get("machine_properties"), "machine_properties"),
        persistent_state_layout=parse_persistent_state_layout(raw.get("persistent_state_layout")),
    )
    profile._input_field_sources = field_sources
    profile._input_value_sources = value_sources
    platform = Path(profile.resolve_path(repo_root, profile.platform))
    if not platform.is_file():
        raise ProfileError("platform {!r}: cannot resolve platform description (file not found)".format(profile.platform))
    profile._resolve_page_size(Path(repo_root), parse_platform_repl(platform, Path(repo_root)))
    return profile


def load_profile(
    path: str | Path,
    *,
    strict: bool = False,
    strict_root: Optional[str | Path] = None,
    repo_root: Optional[str | Path] = None,
    validate_runtime: bool = False,
    evaluation_mode: Optional[str] = None,
) -> ProfileConfig:
    """Load and validate a YAML profile; see _load_profile for arguments.

    ``repo_root`` is the root that relative profile inputs resolve against
    first, as ``ProfileConfig.resolve_path`` does at run time.  It defaults
    to this checkout.
    """
    global _LOAD_REPO_ROOT
    previous = _LOAD_REPO_ROOT
    _LOAD_REPO_ROOT = Path(repo_root) if repo_root is not None else None
    try:
        return _load_profile(
            path,
            strict=strict,
            strict_root=strict_root,
            validate_runtime=validate_runtime,
            evaluation_mode=evaluation_mode,
        )
    finally:
        _LOAD_REPO_ROOT = previous


def _load_profile(
    path: str | Path,
    *,
    strict: bool = False,
    strict_root: Optional[str | Path] = None,
    validate_runtime: bool = False,
    evaluation_mode: Optional[str] = None,
) -> ProfileConfig:
    """Load and validate a YAML profile.

    Args:
        path: Path to the .yaml profile file.
        strict: Reject unknown fields and profiles without an observable
            success check. A profile may also opt in with
            ``strict_validation: true``.
        strict_root: Optional directory boundary for strict ``base_profile``
            resolution. Defaults to ``path.parent.resolve()``.

    Returns:
        A validated ProfileConfig.

    Raises:
        ProfileError: If the profile is invalid.
        FileNotFoundError: If the profile doesn't exist.
    """
    if yaml is None:
        raise ProfileError(
            "PyYAML is required for profile loading. Install it: pip install pyyaml"
        )

    path = Path(path)
    if not path.exists():
        raise FileNotFoundError("Profile not found: {}".format(path))

    with open(path, "r", encoding="utf-8") as f:
        data = _load_yaml_document(f, path)

    if not isinstance(data, dict):
        raise ProfileError("Profile must be a YAML mapping, got {}".format(type(data).__name__))

    raw_strict_value = data.get("strict_validation", False)
    if not isinstance(raw_strict_value, bool):
        raise ProfileError("strict_validation: expected boolean")
    strict_requested = strict or raw_strict_value
    resolved_strict_root = (
        Path(strict_root).resolve()
        if strict_root is not None
        else path.parent.resolve()
    )

    # Resolve base_profile inheritance before parsing fields.
    base_chain: List[Tuple[str, Path]] = []
    resolved_bases: List[Dict[str, str]] = []
    field_sources: Dict[str, Path] = {}
    value_sources: Dict[str, Path] = {}
    data = _resolve_base_profile(
        data,
        path,
        _strict_root=resolved_strict_root if strict_requested else None,
        _base_chain=base_chain,
        _resolved_bases=resolved_bases,
        _repo_root=_LOAD_REPO_ROOT,
        _field_sources=field_sources,
        _value_sources=value_sources,
    )
    if evaluation_mode is not None:
        raw_sweep = data.get("fault_sweep")
        if raw_sweep is None or isinstance(raw_sweep, dict):
            data = dict(data)
            data["fault_sweep"] = dict(raw_sweep or {}, evaluation_mode=evaluation_mode)

    global _LOAD_FIELD_SOURCES, _LOAD_VALUE_SOURCES, _LOAD_PINS
    prev_pins = _LOAD_PINS
    prev_field_sources = _LOAD_FIELD_SOURCES
    prev_value_sources = _LOAD_VALUE_SOURCES
    _LOAD_FIELD_SOURCES = field_sources
    _LOAD_VALUE_SOURCES = value_sources
    try:
        pins = InputPins(data, path, _LOAD_REPO_ROOT)
        _LOAD_PINS = pins if pins.expected else None
        profile = _load_profile_body(
            data,
            path=path,
            strict=strict,
            resolved_strict_root=resolved_strict_root,
            base_chain=base_chain,
            resolved_bases=resolved_bases,
            field_sources=field_sources,
            value_sources=value_sources,
            validate_runtime=validate_runtime,
        )
        pins.finish(profile, _LOAD_REPO_ROOT or Path(__file__).resolve().parents[1])
        return profile
    finally:
        _LOAD_PINS = prev_pins
        _LOAD_FIELD_SOURCES = prev_field_sources
        _LOAD_VALUE_SOURCES = prev_value_sources


def _load_profile_body(
    data: Dict[str, Any],
    *,
    path: Path,
    strict: bool,
    resolved_strict_root: Path,
    base_chain: List[Tuple[str, Path]],
    resolved_bases: List[Dict[str, str]],
    field_sources: Dict[str, Path],
    value_sources: Dict[str, Path],
    validate_runtime: bool,
) -> ProfileConfig:

    strict_value = data.get("strict_validation", False)
    if not isinstance(strict_value, bool):
        raise ProfileError("strict_validation: expected boolean")
    if strict or strict_value:
        # A profile can inherit strict_validation from a base.  Recheck the
        # complete resolved chain here so inherited strict mode cannot use a
        # symlink or an earlier reference to leave the caller's profile tree.
        for base_rel, base_path in base_chain:
            _validate_strict_relative_path(
                base_rel,
                "base_profile",
                allow_parent_segments=True,
            )
            try:
                base_path.relative_to(resolved_strict_root)
            except ValueError as exc:
                raise ProfileError(
                    "base_profile {!r} escapes strict profile boundary {} "
                    "(resolved to {})".format(
                        base_rel, resolved_strict_root, base_path
                    )
                ) from exc
        _validate_strict_profile_data(data, enforce_strict_rules=True)
    else:
        _validate_strict_profile_data(data, enforce_strict_rules=False)

    # Schema version validation.
    schema_version = _parse_int(
        _require(data, "schema_version"), "schema_version"
    )
    if schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise ProfileError(
            "Unsupported schema_version {}. Supported: {}".format(
                schema_version, sorted(SUPPORTED_SCHEMA_VERSIONS)
            )
        )

    # Required fields.
    name = _parse_profile_identifier(_require(data, "name"), "name")
    if "description" in data:
        description = _parse_non_empty_str(data["description"], "description")
    else:
        description = ""
    if "skip_self_test" in data:
        _parse_bool(data["skip_self_test"], "skip_self_test")
    requires_build: Optional[str] = None
    if "requires_build" in data and data["requires_build"] is not None:
        requires_build = _parse_non_empty_str(data["requires_build"], "requires_build")
    global _ACTIVE_REQUIRES_BUILD
    prev_requires_build = _ACTIVE_REQUIRES_BUILD
    _ACTIVE_REQUIRES_BUILD = requires_build
    try:
        return _load_profile_after_header(
            data=data,
            path=path,
            strict=strict,
            strict_value=strict_value,
            resolved_bases=resolved_bases,
            schema_version=schema_version,
            name=name,
            description=description,
            requires_build=requires_build,
            validate_runtime=validate_runtime,
            field_sources=field_sources,
            value_sources=value_sources,
        )
    finally:
        _ACTIVE_REQUIRES_BUILD = prev_requires_build


def _load_profile_after_header(
    *,
    data: Dict[str, Any],
    path: Path,
    strict: bool,
    strict_value: bool,
    resolved_bases: List[Dict[str, str]],
    schema_version: int,
    name: str,
    description: str,
    requires_build: Optional[str],
    validate_runtime: bool,
    field_sources: Optional[Mapping[str, Path]] = None,
    value_sources: Optional[Mapping[str, Path]] = None,
) -> ProfileConfig:
    for lic_key in ("license", "license_spdx"):
        if lic_key in data and data[lic_key] is not None:
            _parse_non_empty_str(data[lic_key], lic_key)
    platform = _parse_non_empty_str(_require(data, "platform"), "platform")

    known_findings = _parse_known_findings(data.get("known_findings"))
    key_position_classes = _known_finding_key_position_classes(known_findings)
    fault_sweep_raw = data.get("fault_sweep") or {}
    phase2_raw = (
        fault_sweep_raw.get("phase2_fault") or {}
        if isinstance(fault_sweep_raw, dict) else {}
    )
    state_search_raw = (
        phase2_raw.get("state_search") or {}
        if isinstance(phase2_raw, dict) else {}
    )
    state_search_enabled = (
        isinstance(state_search_raw, dict)
        and state_search_raw.get("enabled") is True
    )
    bootloader_raw = data.get("bootloader")
    symbol_source = (
        bootloader_raw.get("elf")
        if isinstance(bootloader_raw, dict) else None
    )
    if (
        key_position_classes
        and state_search_enabled
        and (not isinstance(symbol_source, str) or not symbol_source.strip())
    ):
        raise ProfileError(
            "known_findings class(es) {} use write-site key fields, but "
            "the state search has no bootloader.elf symbol source".format(
                ", ".join(repr(class_name) for class_name in key_position_classes)
            )
        )

    bootloader = _require(data, "bootloader")
    bootloader_elf = _image_path(_require(bootloader, "elf", "bootloader"), "bootloader.elf")
    bootloader_entry = _parse_uint32(
        _require(bootloader, "entry", "bootloader"), "bootloader.entry"
    )
    bootloader_algorithm = _parse_bootloader_algorithm(
        bootloader.get("algorithm") if isinstance(bootloader, dict) else None,
        "bootloader.algorithm",
    )
    driver_functions = []
    for item in (
        _parse_driver_functions(
            bootloader.get("driver_functions") if isinstance(bootloader, dict) else None,
            "bootloader.driver_functions",
        )
        + _parse_driver_functions(
            data.get("driver_functions"),
            "driver_functions",
        )
    ):
        if item not in driver_functions:
            driver_functions.append(item)

    ownership_manifest_complete = data.get("ownership_manifest_complete", False)
    if not isinstance(ownership_manifest_complete, bool):
        raise ProfileError("ownership_manifest_complete: expected boolean")
    if ownership_manifest_complete:
        # A completeness assertion is fail-closed for every declaration that
        # contributes to byte ownership, even when general strict validation
        # is not enabled for the rest of the profile.
        _reject_unknown_keys(data, _STRICT_TOP_LEVEL_KEYS, "profile")
        _validate_strict_memory(data.get("memory"), "memory")
        if data.get("bootloader_region") is not None:
            _reject_unknown_keys(
                data.get("bootloader_region"),
                _schema_strict_keys("memory.bootloader_region"),
                "bootloader_region",
            )
        if data.get("nvs_region") is not None:
            _reject_unknown_keys(
                data.get("nvs_region"),
                _schema_strict_keys("nvs_region"),
                "nvs_region",
            )
        for index, region in enumerate(data.get("metadata_fault_regions") or []):
            _reject_unknown_keys(
                region,
                _schema_strict_keys("metadata_fault_regions[]"),
                "metadata_fault_regions[{}]".format(index),
            )
        raw_multi_component = data.get("multi_component")
        if raw_multi_component is not None:
            if not isinstance(raw_multi_component, dict):
                raise ProfileError("multi_component: expected mapping")
            _reject_unknown_keys(
                raw_multi_component,
                _schema_strict_keys("multi_component"),
                "multi_component",
            )
            raw_components = raw_multi_component.get("components")
            if not isinstance(raw_components, list):
                raise ProfileError("multi_component.components: expected list")
            for index, component in enumerate(raw_components):
                if not isinstance(component, dict):
                    raise ProfileError(
                        "multi_component.components[{}]: expected mapping".format(index)
                    )
                component_context = "multi_component.components[{}]".format(index)
                _reject_unknown_keys(
                    component, _STRICT_COMPONENT_KEYS, component_context
                )
                _validate_strict_bootloader(
                    component.get("bootloader"), component_context + ".bootloader"
                )
                _validate_strict_memory(
                    component.get("memory"),
                    component_context + ".memory",
                )
    memory = _parse_memory(_require(data, "memory"))
    try:
        persistent_state_layout = parse_persistent_state_layout(
            data.get("persistent_state_layout")
        )
    except SecurityStateLayoutError as exc:
        raise ProfileError(str(exc)) from exc
    terminal_error_paths = _parse_terminal_error_paths(data.get("terminal_error_paths"))
    target_source = _parse_target_source(data.get("target_source"))
    images = _parse_images(data.get("images"), "images", memory.slots)

    pre_boot_state = _parse_pre_boot_state(data.get("pre_boot_state"))
    update_trigger, auto_update_trigger = _parse_update_trigger_config(
        data.get("update_trigger")
    )
    setup_script, setup_phases, setup_on_recovery = _parse_setup_script_spec(
        data.get("setup_script"),
        data.get("setup_phases"),
        data.get("setup_on_recovery"),
        "setup_script",
    )
    setup_args = _parse_runtime_mapping(data.get("setup_args"), "setup_args")
    stimulus_frames = _parse_stimulus_frames(
        data.get("stimulus_frames"), "stimulus_frames"
    )
    top_stimulus_raw = data.get("stimulus")
    fs_stimulus_raw = (
        data.get("fault_sweep", {}).get("stimulus")
        if isinstance(data.get("fault_sweep"), dict)
        else None
    )
    if top_stimulus_raw is not None and fs_stimulus_raw is not None:
        raise ProfileError(
            "profile: specify either top-level 'stimulus' or 'fault_sweep.stimulus', not both"
        )
    stimulus_config = _parse_stimulus_config(
        top_stimulus_raw if top_stimulus_raw is not None else fs_stimulus_raw,
        "stimulus" if top_stimulus_raw is not None else "fault_sweep.stimulus",
    )
    bundle_support_files = _parse_string_list_field(
        data.get("bundle_support_files"), "bundle_support_files"
    )
    if (
        data.get("machine_properties") is not None
        and data.get("peripheral_properties") is not None
    ):
        raise ProfileError(
            "profile: specify either 'machine_properties' or 'peripheral_properties', not both"
        )
    if data.get("machine_properties") is not None:
        machine_properties = _parse_machine_properties(
            data.get("machine_properties"), "machine_properties"
        )
    else:
        machine_properties = _parse_machine_properties(
            data.get("peripheral_properties"), "peripheral_properties"
        )
    flash_backend: Optional[str] = (
        _parse_non_empty_str(data["flash_backend"], "flash_backend")
        if "flash_backend" in data
        else None
    )

    nvm_controller: Optional[str] = (
        _parse_non_empty_str(data["nvm_controller"], "nvm_controller")
        if "nvm_controller" in data
        else None
    )

    otp_peripheral: Optional[str] = (
        _parse_non_empty_str(data["otp_peripheral"], "otp_peripheral")
        if "otp_peripheral" in data
        else None
    )

    extra_peripherals_raw = data.get("extra_peripherals")
    extra_peripherals: Optional[List[str]] = None
    if extra_peripherals_raw is not None:
        extra_peripherals = _parse_path_list(extra_peripherals_raw, "extra_peripherals")
    if "state_probe_script" in data:
        raise ProfileError(
            "state_probe_script is no longer supported; use state_probe.script"
        )
    state_probe = _parse_state_probe(data.get("state_probe"))

    symbols_elf: Optional[str] = (
        _parse_non_empty_str(data["symbols_elf"], "symbols_elf")
        if "symbols_elf" in data
        else None
    )
    symbol_source = symbols_elf or bootloader_elf

    success_criteria = _parse_success_criteria(data.get("success_criteria"))
    # Preserve scalar expected_image compatibility for update sequences that
    # introduce the named image in a later phase. The new allowed_images list
    # and approved_image_running list are unambiguous only when every member
    # exists in the current declaration.
    if (
        success_criteria.allowed_images
        or success_criteria.previous_image is not None
        or success_criteria.approved_image_running is not None
    ):
        _validate_success_image_names(
            success_criteria,
            images,
            "success_criteria",
        )
    _validate_approved_image_running_slot(
        success_criteria, memory.slots, "success_criteria"
    )
    resolve_image_header_vector_offset(
        success_criteria, images, profile_path=path, ctx="success_criteria"
    )
    success_criteria_overrides = _parse_success_criteria_overrides(
        data.get("success_criteria_overrides")
    )
    _validate_success_criteria_slot_names(
        success_criteria,
        memory.slots,
        "success_criteria",
        overrides=success_criteria_overrides,
    )
    resolve_override_check_symbols(
        success_criteria_overrides,
        symbol_source=symbol_source,
        profile_path=path,
        allowed_images=bool(success_criteria.allowed_images),
    )
    is_non_executable_nvm_platform = _is_non_executable_nvm_platform(platform)
    default_eval_mode = "state" if is_non_executable_nvm_platform else "execute"
    fault_sweep = _parse_fault_sweep(
        data.get("fault_sweep"),
        bootloader_elf=bootloader_elf,
        symbols_elf=symbols_elf,
        profile_path=path,
        persistent_ranges=memory.persistent_ranges,
        default_evaluation_mode=default_eval_mode,
    )
    if fault_sweep.evaluation_mode == "state" and len(memory.slots) > 2:
        raise ProfileError(
            "fault_sweep.evaluation_mode 'state' models a two-slot direct "
            "staging-to-exec copy and is not supported for multi-slot layouts "
            "({} slots: {}); use evaluation_mode 'execute' on an executable "
            "platform.".format(len(memory.slots), ", ".join(sorted(memory.slots)))
        )
    if (
        fault_sweep.calibration_stop.enabled
        and fault_sweep.evaluation_mode != "execute"
    ):
        raise ProfileError(
            "fault_sweep.calibration_stop requires execute evaluation mode"
        )
    if (
        success_criteria.approved_image_running is not None
        and fault_sweep.evaluation_mode != "execute"
    ):
        raise ProfileError(
            "success_criteria.approved_image_running requires bounded CPU "
            "execution; use fault_sweep.evaluation_mode 'execute'"
        )
    if (
        success_criteria.terminal_after_reset
        and fault_sweep.evaluation_mode != "execute"
    ):
        raise ProfileError(
            "success_criteria.terminal_after_reset requires execute evaluation mode"
        )
    if success_criteria.terminal_after_reset and not any(
        (
            success_criteria.vtor_in_slot,
            success_criteria.pc_in_slot,
            success_criteria.marker_address is not None,
            success_criteria.image_hash,
            success_criteria.otadata_expect,
            success_criteria.bootloader_integrity,
            success_criteria.config_checks,
            success_criteria.memory_checks,
            success_criteria.max_reset_vector_offset is not None,
            success_criteria.approved_image_running is not None,
        )
    ):
        raise ProfileError(
            "success_criteria.terminal_after_reset requires an observable "
            "success_criteria check"
        )
    if (
        success_criteria.allow_fault_after_success
        and fault_sweep.evaluation_mode != "execute"
    ):
        raise ProfileError(
            "success_criteria.allow_fault_after_success requires execute evaluation mode"
        )
    if success_criteria.allow_fault_after_success and not any(
        (
            success_criteria.vtor_in_slot,
            success_criteria.pc_in_slot,
            success_criteria.marker_address is not None,
            success_criteria.image_hash,
            success_criteria.otadata_expect,
            success_criteria.bootloader_integrity,
            success_criteria.config_checks,
            success_criteria.memory_checks,
            success_criteria.max_reset_vector_offset is not None,
            success_criteria.approved_image_running is not None,
        )
    ):
        raise ProfileError(
            "success_criteria.allow_fault_after_success requires an observable "
            "success_criteria check"
        )
    update_sequence = _parse_update_sequence(
        data.get("update_sequence"),
        images=images,
        slots=memory.slots,
        success_criteria=success_criteria,
        fault_sweep=fault_sweep,
        profile_path=path,
    )
    if success_criteria.expected_image is not None:
        all_known_images: Dict[str, str] = dict(images)
        for phase in update_sequence:
            all_known_images.update(phase.images)
            all_known_images.update(phase.start_images)
        if success_criteria.expected_image not in all_known_images:
            raise ProfileError(
                "success_criteria.expected_image={!r} is not present in the effective images mapping".format(
                    success_criteria.expected_image
                )
            )
    resolve_image_check_symbols(
        success_criteria,
        images,
        profile_path=path,
        ctx="success_criteria",
        symbol_source=symbol_source,
    )
    _validate_image_scoped_checks(
        success_criteria, memory.slots, fault_sweep, success_criteria_overrides,
        "success_criteria",
    )
    for index, phase in enumerate(update_sequence):
        _validate_success_criteria_slot_names(
            phase.success_criteria,
            memory.slots,
            "update_sequence[{}].success_criteria".format(index),
        )
        resolve_image_check_symbols(
            phase.success_criteria,
            phase.start_images,
            profile_path=path,
            ctx="update_sequence[{}].success_criteria".format(index),
            symbol_source=symbol_source,
            image_keys=phase.image_keys,
        )
        _validate_image_scoped_checks(
            phase.success_criteria, memory.slots, fault_sweep, success_criteria_overrides,
            "update_sequence[{}].success_criteria".format(index),
        )
    if (
        any(
            phase.success_criteria.approved_image_running is not None
            for phase in update_sequence
        )
        and fault_sweep.evaluation_mode != "execute"
    ):
        raise ProfileError(
            "success_criteria.approved_image_running requires bounded CPU "
            "execution; use fault_sweep.evaluation_mode 'execute'"
        )
    if fault_sweep.calibration_stop.success_criteria:
        stop_criteria = (
            update_sequence[-1].success_criteria
            if update_sequence
            else success_criteria
        )
        if not any(
            (
                stop_criteria.vtor_in_slot,
                stop_criteria.pc_in_slot,
                stop_criteria.marker_address is not None,
                stop_criteria.image_hash,
                stop_criteria.otadata_expect,
                stop_criteria.bootloader_integrity,
                stop_criteria.config_checks,
                stop_criteria.memory_checks,
                stop_criteria.max_reset_vector_offset is not None,
                stop_criteria.approved_image_running is not None,
            )
        ):
            raise ProfileError(
                "fault_sweep.calibration_stop.success_criteria requires an observable "
                "success_criteria check"
            )
    if update_sequence and setup_script:
        raise ProfileError(
            "setup_script is not supported with update_sequence — "
            "per-phase state preparation does not run the setup script"
        )
    state_fuzzer = _parse_state_fuzzer(data.get("state_fuzzer"))
    security_policy = _parse_security_policy(data.get("security_policy"))
    try:
        update_protocol = parse_update_protocol(data.get("update_protocol"))
    except UpdateProtocolError as exc:
        raise ProfileError(str(exc)) from exc
    try:
        authorization_review = parse_authorization_review(data.get("authorization_review"))
    except AuthorizationReviewError as exc:
        raise ProfileError(str(exc)) from exc

    firmware_elf: Optional[str] = (
        _parse_non_empty_str(data["firmware_elf"], "firmware_elf")
        if "firmware_elf" in data
        else None
    )

    fuzz_corpus: Optional[str] = (
        _parse_non_empty_str(data["fuzz_corpus"], "fuzz_corpus")
        if "fuzz_corpus" in data
        else None
    )
    expect = _parse_expect(data.get("expect"))
    semantic_assertions = _parse_semantic_assertions(data.get("semantic_assertions"))
    invariants = _parse_invariants(data.get("invariants"))
    invariant_providers = _parse_invariant_providers(data.get("invariant_providers"))
    invariant_config = _parse_invariant_config(data.get("invariant_config"))
    _resolve_atomicity_control_fault_site(
        invariant_config,
        symbol_elf=symbol_source,
        profile_path=path,
    )
    atomicity_config = invariant_config.get("reference_state_atomicity", {})
    atomicity_control = (
        atomicity_config.get("control", {})
        if isinstance(atomicity_config, dict)
        else {}
    )
    atomicity_baseline = (
        atomicity_control.get("baseline")
        if isinstance(atomicity_control, dict)
        else None
    )
    if atomicity_baseline is not None:
        if "reference_state_atomicity" not in invariants:
            raise ProfileError(
                "invariant_config.reference_state_atomicity.control.baseline "
                "requires reference_state_atomicity in invariants"
            )
        baseline_entries = (
            atomicity_baseline
            if isinstance(atomicity_baseline, list)
            else [atomicity_baseline]
        )
        phase_names = {phase.name for phase in update_sequence}
        for entry in baseline_entries:
            if isinstance(entry, dict) and isinstance(entry.get("phase"), str):
                baseline_phase = entry["phase"].strip()
                if baseline_phase not in phase_names:
                    raise ProfileError(
                        "invariant_config.reference_state_atomicity.control.baseline "
                        "phase {!r} must name an update_sequence phase".format(
                            baseline_phase
                        )
                    )
    atomicity_fault_site = (
        atomicity_control.get("fault_site")
        if isinstance(atomicity_control, dict)
        else None
    )
    fault_site_phase = (
        atomicity_fault_site.get("phase")
        if isinstance(atomicity_fault_site, dict)
        else None
    )
    if fault_site_phase is not None:
        fault_site_phase = fault_site_phase.strip()
        if "reference_state_atomicity" not in invariants:
            raise ProfileError(
                "invariant_config.reference_state_atomicity.control.fault_site.phase "
                "requires reference_state_atomicity in invariants"
            )
        matching_phases = [
            phase for phase in update_sequence
            if phase.name == fault_site_phase
        ]
        if not matching_phases:
            raise ProfileError(
                "invariant_config.reference_state_atomicity.control.fault_site.phase "
                "must name an update_sequence phase"
            )
    effect_contracts = invariant_config.get("success_implies_effect") or []
    probe_captures = {
        probe.label: probe.capture for probe in fault_sweep.function_return_probes
    }
    verification_labels = {probe.label for probe in fault_sweep.verification_probes}
    function_labels = set(probe_captures)
    collisions = sorted(verification_labels & function_labels)
    if collisions:
        raise ProfileError(
            "fault_sweep: verification_probes and function_return_probes label collision(s): {}".format(
                ", ".join(collisions)
            )
        )
    if "success_implies_effect" in invariants and not effect_contracts:
        raise ProfileError(
            "invariants includes success_implies_effect but invariant_config.success_implies_effect is missing"
        )
    state_relations = invariant_config.get("state_relations")
    if "state_relations" in invariants and not state_relations:
        raise ProfileError(
            "invariants includes state_relations but invariant_config.state_relations is missing"
        )
    transaction_isolation = invariant_config.get("transaction_state_isolation")
    if "transaction_state_isolation" in invariants and not transaction_isolation:
        raise ProfileError(
            "invariants includes transaction_state_isolation but "
            "invariant_config.transaction_state_isolation is missing"
        )
    if (
        "reference_state_atomicity" in invariants
        and "reference_state_atomicity" not in invariant_config
    ):
        raise ProfileError(
            "invariants includes reference_state_atomicity but "
            "invariant_config.reference_state_atomicity is missing"
        )
    if (
        "persistent_state_fail_closed" in invariants
        and "persistent_state_fail_closed" not in invariant_config
    ):
        raise ProfileError(
            "invariants includes persistent_state_fail_closed but "
            "invariant_config.persistent_state_fail_closed is missing"
        )
    if (
        "atomic_state_groups" in invariants
        and not invariant_config.get("atomic_state_groups")
    ):
        raise ProfileError(
            "invariants includes atomic_state_groups but "
            "invariant_config.atomic_state_groups is missing"
        )
    if (
        "monotonic_state_fields" in invariants
        and not invariant_config.get("monotonic_state_fields")
    ):
        raise ProfileError(
            "invariants includes monotonic_state_fields but "
            "invariant_config.monotonic_state_fields is missing"
        )
    _validate_success_effect_runtime_compatibility(
        fault_sweep, invariants, effect_contracts
    )
    contract_names = set()
    for index, contract in enumerate(effect_contracts):
        if isinstance(contract, dict):
            contract_name = str(contract.get("name") or "").strip()
            if contract_name in contract_names:
                raise ProfileError(
                    "invariant_config.success_implies_effect[{}].name: duplicate contract name {!r}".format(
                        index, contract_name
                    )
                )
            contract_names.add(contract_name)
            probe_name = str(contract.get("probe") or "").strip()
            if probe_name not in function_labels:
                raise ProfileError(
                    "invariant_config.success_implies_effect[{}].probe references undefined function_return_probe {!r}".format(
                        index, probe_name
                    )
                )
        if (
            isinstance(contract, dict)
            and contract.get("call") is None
            and probe_captures.get(str(contract.get("probe") or "").strip()) == "all"
        ):
            raise ProfileError(
                "invariant_config.success_implies_effect[{}].call is required "
                "when probe capture is 'all'".format(index)
            )
    _validate_success_effect_selectors(effect_contracts, probe_captures)
    initial_states = _parse_initial_states(data.get("initial_states"))
    boundary_campaigns = _parse_boundary_campaigns(data.get("boundary_campaigns"))
    if any(campaign.follow_up is not None for campaign in boundary_campaigns):
        if not update_sequence:
            raise ProfileError(
                "boundary campaign follow_up requires a real update_sequence"
            )
        if fault_sweep.evaluation_mode != "execute":
            raise ProfileError(
                "boundary campaign follow_up requires fault_sweep.evaluation_mode: execute"
            )
    initial_states = initial_states + _boundary_initial_states(
        boundary_campaigns, initial_states
    )
    metadata_fault_regions = _parse_metadata_fault_regions(
        data.get("metadata_fault_regions"),
        slots=memory.slots,
        persistent_ranges=memory.persistent_ranges,
    )
    multi_component = _parse_components(
        data.get("multi_component"),
        profile_path=path,
    )
    if multi_component is not None:
        for index, component in enumerate(multi_component.components):
            _validate_success_criteria_slot_names(
                component.success_criteria,
                component.memory.slots,
                "multi_component.{}.success_criteria".format(component.name),
            )
            resolve_image_check_symbols(
                component.success_criteria,
                component.images,
                profile_path=path,
                ctx="multi_component.{}.success_criteria".format(component.name),
                symbol_source=symbol_source,
                image_keys={
                    name: "multi_component.components[{}].images.{}".format(index, name)
                    for name in component.images
                },
            )
            _validate_image_scoped_checks(
                component.success_criteria, component.memory.slots,
                component.fault_sweep or fault_sweep, success_criteria_overrides,
                "multi_component.{}.success_criteria".format(component.name),
            )
    if boundary_campaigns and multi_component is not None:
        raise ProfileError(
            "boundary_campaigns cannot be combined with multi_component profiles"
        )
    nvs_region = _parse_nvs_region(data.get("nvs_region"))
    bootloader_region = _parse_bootloader_region(data.get("bootloader_region"))
    boot_register_pre_writes = _parse_boot_register_pre_writes_list(
        data.get("boot_register_pre_writes")
    )
    boot_registers = _parse_boot_registers_list(data.get("boot_registers"))
    write_order_constraints = _parse_write_order_constraints_list(
        data.get("write_order_constraints")
    )
    residual_image = _parse_residual_image(
        data.get("residual_image"), memory.slots, images=images
    )

    scenario = str(data.get("scenario", "runtime"))
    if scenario not in VALID_SCENARIOS:
        raise ProfileError(
            "Invalid scenario '{}'. Valid: {}".format(scenario, sorted(VALID_SCENARIOS))
        )

    # Renode 1.17.1 faults before executing the first instruction fetched
    # from the dynamically compiled NVMemory peripheral. Hybrid platforms
    # (MappedMemory for code, NVMemory only for persistent data) are fine.
    if (
        fault_sweep.evaluation_mode == "execute"
        and is_non_executable_nvm_platform
    ):
        if len(memory.slots) <= 2:
            suggestion = (
                "Use evaluation_mode 'state' or switch to an execute-mode "
                "MappedMemory/hybrid platform (for example "
                "'platforms/cortex_m0_hybrid_nvm.repl' or "
                "'platforms/cortex_m4_flash_fast.repl'; see "
                "docs/writing-profiles.md#choosing-a-platform)."
            )
        else:
            suggestion = (
                "Switch to an execute-mode MappedMemory/hybrid platform "
                "(for example 'platforms/cortex_m0_hybrid_nvm.repl' or "
                "'platforms/cortex_m4_flash_fast.repl'; see "
                "docs/writing-profiles.md#choosing-a-platform)."
            )
        raise ProfileError(
            "evaluation_mode 'execute' is incompatible with NVMemory platform '{}'. "
            "NVMemory is not executable by the supported Renode runtime. {}".format(
                platform, suggestion
            )
        )

    effective_load_root = (
        _LOAD_REPO_ROOT if _LOAD_REPO_ROOT is not None
        else Path(__file__).resolve().parent.parent
    )
    dropped_fault_types: List[Dict[str, str]] = []


    if stimulus_config.get("require_completion") or (
        "stimulus_completion" in invariants and stimulus_config
    ):
        if (
            stimulus_config.get("require_completion")
            and "stimulus_completion" not in invariants
        ):
            invariants = list(invariants) + ["stimulus_completion"]
        existing_sc = invariant_config.get("stimulus_completion")
        merged_sc = dict(existing_sc) if isinstance(existing_sc, dict) else {}
        for sc_key in (
            "require_on_control",
            "require_on_clean_phases",
            "require_on_faulted",
            "only_on_success_boots",
            "ignore_boot_outcomes",
        ):
            if sc_key in stimulus_config and sc_key not in merged_sc:
                merged_sc[sc_key] = stimulus_config[sc_key]
        for map_or_scalar_key in ("require_stimulus_present", "require_exchanges"):
            if map_or_scalar_key not in stimulus_config:
                continue
            src_val = stimulus_config[map_or_scalar_key]
            if map_or_scalar_key not in merged_sc:
                merged_sc[map_or_scalar_key] = (
                    dict(src_val)
                    if isinstance(src_val, dict)
                    else list(src_val)
                    if isinstance(src_val, list)
                    else src_val
                )
            elif isinstance(src_val, dict) and isinstance(
                merged_sc[map_or_scalar_key], dict
            ):
                merged_map = dict(src_val)
                merged_map.update(merged_sc[map_or_scalar_key])
                merged_sc[map_or_scalar_key] = merged_map
        if "scopes" in stimulus_config:
            src_scopes = stimulus_config["scopes"]
            if "scopes" not in merged_sc:
                merged_sc["scopes"] = {
                    scope_k: dict(scope_v)
                    for scope_k, scope_v in src_scopes.items()
                }
            elif isinstance(merged_sc["scopes"], dict):
                merged_scopes = {
                    scope_k: dict(scope_v)
                    for scope_k, scope_v in src_scopes.items()
                }
                for scope_k, scope_v in merged_sc["scopes"].items():
                    if scope_k in merged_scopes and isinstance(scope_v, dict):
                        merged_scopes[scope_k].update(scope_v)
                    else:
                        merged_scopes[scope_k] = (
                            dict(scope_v) if isinstance(scope_v, dict) else scope_v
                        )
                merged_sc["scopes"] = merged_scopes
        invariant_config = dict(invariant_config)
        invariant_config["stimulus_completion"] = merged_sc

    emulation_raw = data.get("emulation")
    emulation_advance_immediately = True
    if emulation_raw is not None:
        if not isinstance(emulation_raw, dict):
            raise ProfileError("emulation: expected mapping")
        if "advance_immediately" in emulation_raw and emulation_raw["advance_immediately"] is not None:
            emulation_advance_immediately = _parse_bool(
                emulation_raw["advance_immediately"],
                "emulation.advance_immediately",
            )

    profile = ProfileConfig(
        schema_version=schema_version,
        name=name,
        description=description,
        platform=platform,
        bootloader_elf=bootloader_elf,
        bootloader_entry=bootloader_entry,
        bootloader_algorithm=bootloader_algorithm,
        memory=memory,
        images=images,
        pre_boot_state=pre_boot_state,
        setup_script=setup_script,
        extra_peripherals=extra_peripherals,
        success_criteria=success_criteria,
        fault_sweep=fault_sweep,
        state_fuzzer=state_fuzzer,
        expect=expect,
        profile_path=path,
        scenario=scenario,
        update_trigger=update_trigger,
        update_sequence=update_sequence,
        state_probe=state_probe,
        semantic_assertions=semantic_assertions,
        invariants=invariants,
        invariant_providers=invariant_providers,
        invariant_config=invariant_config,
        flash_backend=flash_backend,
        nvm_controller=nvm_controller,
        otp_peripheral=otp_peripheral,
        initial_states=initial_states,
        metadata_fault_regions=metadata_fault_regions,
        multi_component=multi_component,
        nvs_region=nvs_region,
        security_policy=security_policy,
        update_protocol=update_protocol,
        authorization_review=authorization_review,
        bootloader_region=bootloader_region,
        success_criteria_overrides=success_criteria_overrides,
        boot_register_pre_writes=boot_register_pre_writes,
        boot_registers=boot_registers,
        write_order_constraints=write_order_constraints,
        fuzz_corpus=fuzz_corpus,

        residual_image=residual_image,

        firmware_elf=firmware_elf,
        symbols_elf=symbols_elf,
        persistent_state_layout=persistent_state_layout,
        terminal_error_paths=terminal_error_paths,
        boundary_campaigns=boundary_campaigns,
        target_source=target_source,
        known_findings=known_findings,
        ownership_manifest_complete=ownership_manifest_complete,
        driver_functions=driver_functions,
        setup_args=setup_args,
        setup_phases=setup_phases,
        setup_on_recovery=setup_on_recovery,
        stimulus_frames=stimulus_frames,
        stimulus_config=stimulus_config,
        bundle_support_files=bundle_support_files,
        emulation_advance_immediately=emulation_advance_immediately,
        machine_properties=machine_properties,
        resolved_base_profiles=resolved_bases,

    )
    profile.auto_update_trigger = auto_update_trigger
    profile.requires_build = requires_build
    profile._input_field_sources = dict(field_sources or {})
    profile._input_value_sources = dict(value_sources or {})

    # If update_trigger is set and pre_boot_state is empty, expand the trigger.
    if update_trigger and not profile.pre_boot_state:
        profile.pre_boot_state = profile.expand_update_trigger()

    if memory.flash_wear:
        _validate_flash_wear_campaign(profile)

    if profile.has_update_sequence:
        faulted_phase = profile.faulted_update_phase
        if faulted_phase is None:
            raise ProfileError(
                "update_sequence: missing phase with fault_injection=true after parsing"
            )
        profile.images = dict(faulted_phase.start_images)
        profile.pre_boot_state = list(faulted_phase.pre_boot_state)
        profile.success_criteria = faulted_phase.success_criteria
        profile.fault_sweep.boot_cycles = int(faulted_phase.boot_cycles)
        profile.fault_sweep.boot_cycle_hook = faulted_phase.boot_cycle_hook
        profile.fault_sweep.boot_cycle_hook_mutates_state = bool(
            getattr(faulted_phase, "boot_cycle_hook_mutates_state", True)
        )
        profile.fault_sweep.boot_cycle_hook_skip_on_terminal_fault = bool(
            getattr(faulted_phase, "boot_cycle_hook_skip_on_terminal_fault", False)
        )
        profile.fault_sweep._raw_boot_cycle_hook = getattr(
            faulted_phase, "_raw_boot_cycle_hook", faulted_phase.boot_cycle_hook
        )
        profile.fault_sweep._resolved_boot_cycle_hook = getattr(
            faulted_phase,
            "_resolved_boot_cycle_hook",
            faulted_phase.boot_cycle_hook,
        )
        profile.fault_sweep.expected_rollback_at_cycle = (
            faulted_phase.expected_rollback_at_cycle
        )
        profile.fault_sweep.fault_types = list(faulted_phase.fault_types)

    validate_word_wear_campaign(profile)
    _validate_boot_register_values(profile, success_criteria)

    if "nvs_corruption" in profile.fault_sweep.fault_types:
        if profile.nvs_region is None:
            raise ProfileError(
                "fault_sweep.fault_types includes nvs_corruption but no "
                "top-level nvs_region is configured"
            )
        if not profile.fault_sweep.nvs_corruption.enabled:
            raise ProfileError(
                "fault_sweep.fault_types includes nvs_corruption but "
                "fault_sweep.nvs_corruption.enabled is not true"
            )

    if (
        profile.success_criteria.bootloader_integrity
        and profile.bootloader_region is None
    ):
        raise ProfileError(
            "success_criteria.bootloader_integrity requires bootloader_region"
        )

    recovery_symbol_table(profile, effective_load_root)
    _validate_runtime_symbol_sources(profile, effective_load_root)

    _refuse_known_findings_memory_check_mismatch(profile.known_findings, profile.success_criteria)
    validate_effective_fault_settings(profile, effective_load_root)
    profile.dropped_fault_types = dropped_fault_types
    if validate_runtime:
        validate_profile_runtime_inputs(profile, effective_load_root)

    return profile


def recovery_symbol_table(profile, repo_root, *, corpus_setting=None):
    """Validate configured recovery naming and prepare its host-only inputs."""
    from chain_corpus_symbols import prepare_recovery_symbols
    from elftools.common.exceptions import ELFError

    search = profile.fault_sweep.phase2_fault.state_search
    if not search.enabled:
        return None
    settings = []
    if search.first_cut_mode == "keys":
        settings.append("state_search.first_cuts.mode: keys")
    if search.shard_partition == "call_context":
        settings.append("state_search.shard_partition: call_context")
    if _known_finding_key_position_classes(profile.known_findings):
        settings.append("known_findings.cut_chain")
    if search.corpus.enabled or corpus_setting:
        settings.append(corpus_setting or "state_search.corpus")
    require_dwarf = bool(settings)
    if search.order == "write_site":
        settings.append("state_search.order: write_site")
    if not settings:
        return None
    path = profile.symbol_source_path(repo_root)
    try:
        if not path:
            raise ValueError("a symbol ELF is required")
        return prepare_recovery_symbols(path, require_dwarf=require_dwarf,
                                        require_sites=search.order == "write_site")
    except (OSError, ValueError, ELFError) as exc:
        build_hint = ("; build required artifacts first: {}".format(profile.requires_build)
                      if profile.requires_build else "")
        raise ProfileError("{} requires function data from ELF '{}': {}{}".format(
            ", ".join(settings), path, exc, build_hint)) from exc


def _validate_runtime_symbol_sources(profile, repo_root):
    from elf_symbols import read_elf_symbols, symbol_addresses, SymbolError

    fs = profile.fault_sweep
    queries = list(fs.sweep_hash_bypass_symbols or [])
    queries.extend(value for value in (fs.firmware_reset_symbol,
                   fs.stimulus_tick_counter_symbol, fs.stimulus_scheduler_state_symbol) if value)
    queries.extend(probe.symbol for probe in fs.verification_probes + fs.function_return_probes)
    if 'rc_injection' in fs.fault_types:
        queries.extend(fs.rc_injection_config.symbols)
    for terminal in profile.terminal_error_paths:
        queries.extend(terminal.handler_symbols + terminal.containing_symbols + terminal.forbidden_sink_symbols)

    for frame in profile.stimulus_frames:
        queries.extend(frame[key] for key in ('idle_symbol', 'operation_symbol') if frame.get(key))
    early_stop = fs.fault_handler_early_stop
    if early_stop.get('mode', 'off') != 'off':
        queries.extend(early_stop.get('symbols', []))
    search = fs.phase2_fault.state_search
    if search.snapshot_start_enabled and isinstance(search.snapshot_start_address, str):
        try:
            int(search.snapshot_start_address, 0)
        except ValueError:
            queries.append(search.snapshot_start_address)

    sources = {}

    def lookup(value, query):
        try:
            path = Path(profile.resolve_path(repo_root, value))
            if path not in sources:
                with _open_symbol_elf(path) as stream:
                    sources[path] = read_elf_symbols(path, contents=stream.read())
            return symbol_addresses(sources[path], query)
        except (OSError, SymbolError, ProfileError) as exc:
            raise ProfileError('symbol {!r}: {}'.format(query, exc)) from exc

    if profile.symbols_elf:
        lookup(profile.symbols_elf, queries[0] if queries else 'symbols_elf')
    for query in fs.sweep_hash_bypass_symbols or []:
        searched = []
        for value in (profile.symbols_elf, profile.bootloader_elf):
            if value:
                searched.append(str(profile.resolve_path(repo_root, value)))
                if lookup(value, query):
                    break
        else:
            raise ProfileError("symbol {!r} was not found in ELF sources: {}".format(
                query, ', '.join(searched)))

    confirm = fs.confirm_cycle.confirm_function if fs.confirm_cycle.enabled else None
    if confirm:
        try:
            int(confirm, 0)
        except ValueError:
            if not profile.firmware_elf or not lookup(profile.firmware_elf, confirm):
                queries.append(confirm)
    for query in queries:
        for value in (profile.symbols_elf, profile.bootloader_elf):
            if value and lookup(value, query):
                break


def expand_initial_states(profile: ProfileConfig) -> List[ProfileConfig]:
    """Expand a profile into per-state profiles for sweep matrix."""
    if not profile.initial_states:
        return [profile]
    return [profile.resolve_initial_state(s) for s in profile.initial_states]


def expand_boundary_campaigns(profile: ProfileConfig) -> List[ProfileConfig]:
    """Return one ordinary resolved profile per boundary value.

    This helper is useful to scenario runners that want campaign children
    without also selecting manually enumerated initial states.
    """
    states = [
        state for state in profile.initial_states
        if getattr(state, "boundary_campaign", None) is not None
    ]
    return [profile.resolve_initial_state(state) for state in states]


def resolve_base_profiles(
    path: str | Path,
    *,
    repo_root: Optional[Path] = None,
) -> List[Dict[str, str]]:
    """Return the resolved ``base_profile`` chain as ``[{path, sha256}]`` records."""
    if yaml is None:
        raise ProfileError("PyYAML is required.")
    profile_path = Path(path)
    with open(profile_path, "r", encoding="utf-8") as f:
        data = _load_yaml_document(f, profile_path)
    resolved_bases: List[Dict[str, str]] = []
    if isinstance(data, dict):
        _resolve_base_profile(
            data,
            profile_path,
            _resolved_bases=resolved_bases,
            _repo_root=repo_root,
        )
    return resolved_bases


def load_profile_raw(path: str | Path) -> Dict[str, Any]:
    """Load a profile as raw dict (for self_test.py to read expect section).

    Resolves ``base_profile`` inheritance so that the returned dict contains
    all inherited fields.
    """
    if yaml is None:
        raise ProfileError("PyYAML is required.")
    path = Path(path)
    with open(path, "r", encoding="utf-8") as f:
        data = _load_yaml_document(f, path)
    if isinstance(data, dict):
        data = _resolve_base_profile(data, path)
    return data


# ---------------------------------------------------------------------------
# CLI for debugging
# ---------------------------------------------------------------------------

def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python3 scripts/profile_loader.py <profile.yaml>", file=sys.stderr)
        return 1

    profile = load_profile(sys.argv[1])
    info = {
        "name": profile.name,
        "description": profile.description,
        "platform": profile.platform,
        "bootloader_elf": profile.bootloader_elf,
        "symbols_elf": profile.symbols_elf,
        "bootloader_entry": "0x{:08X}".format(profile.bootloader_entry),
        "bootloader_algorithm": profile.bootloader_algorithm,
        "slots": {
            name: {"base": "0x{:08X}".format(s.base), "size": "0x{:08X}".format(s.size)}
            for name, s in profile.memory.slots.items()
        },
        "images": profile.images,
        "fault_sweep_mode": profile.fault_sweep.mode,
        "fault_types": profile.fault_sweep.fault_types,
        "rc_injection_config": profile.fault_sweep.rc_injection_config.to_dict(),
        "function_return_probes": [
            probe.to_runtime_dict()
            for probe in profile.fault_sweep.function_return_probes
        ],
        "max_writes": profile.fault_sweep.max_writes,
        "max_step_limit": profile.fault_sweep.max_step_limit,
        "boot_cycles": profile.fault_sweep.boot_cycles,
        "firmware_reset_symbol": profile.fault_sweep.firmware_reset_symbol,
        "stimulus_tick_counter_symbol": (
            profile.fault_sweep.stimulus_tick_counter_symbol
        ),
        "stimulus_scheduler_state_symbol": (
            profile.fault_sweep.stimulus_scheduler_state_symbol
        ),
        "setup_once_per_machine": profile.fault_sweep.setup_once_per_machine,
        "fault_handler_early_stop": dict(profile.fault_sweep.fault_handler_early_stop),
        "skip_followup_on_terminal_fault": profile.fault_sweep.skip_followup_on_terminal_fault,
        "stimulus_early_stop": dict(profile.fault_sweep.stimulus_early_stop),
        "tracking_start_symbol": profile.fault_sweep.tracking_start_symbol,
        "tracking_start_address": profile.fault_sweep.tracking_start_address,
        "recovery_tracking_start_symbol": (
            profile.fault_sweep.recovery_tracking_start_symbol
        ),
        "recovery_tracking_start_address": (
            profile.fault_sweep.recovery_tracking_start_address
        ),
        "calibration_time_slice": profile.fault_sweep.calibration_time_slice,
        "phase1_time_slice": profile.fault_sweep.phase1_time_slice,
        "phase2_time_slice": profile.fault_sweep.phase2_time_slice,
        "phase1_wall_timeout_s": profile.fault_sweep.phase1_wall_timeout_s,
        "phase2_wall_timeout_s": profile.fault_sweep.phase2_wall_timeout_s,
        "runfor_watchdog_timeout_s": (
            profile.fault_sweep.runfor_watchdog_timeout_s
        ),
        "boot_cycle_hook": profile.fault_sweep.boot_cycle_hook,
        "boot_cycle_hook_mutates_state": profile.fault_sweep.boot_cycle_hook_mutates_state,
        "boot_cycle_hook_skip_on_terminal_fault": (
            profile.fault_sweep.boot_cycle_hook_skip_on_terminal_fault
        ),
        "machine_properties": profile.machine_properties,
        "expected_rollback_at_cycle": profile.fault_sweep.expected_rollback_at_cycle,
        "phase2_fault_enabled": profile.fault_sweep.phase2_fault.enabled,
        "phase2_fault_max_points": profile.fault_sweep.phase2_fault.max_points,
        "phase2_first_fault_types": (
            profile.fault_sweep.phase2_fault.first_fault_types
        ),
        "phase2_fault_types": profile.fault_sweep.phase2_fault.fault_types,
        "phase2_fault_pairs": profile.fault_sweep.phase2_fault.pairs,
        "phase2_fault_chains": profile.fault_sweep.phase2_fault.chains,
        "phase2_state_search": (
            profile.fault_sweep.phase2_fault.state_search.to_runtime_dict()
        ),
        "sweep_hash_bypass_symbols": profile.fault_sweep.sweep_hash_bypass_symbols,
        "hook_fault_enabled": profile.fault_sweep.hook_fault.enabled,
        "hook_fault_max_points": profile.fault_sweep.hook_fault.max_points,
        "hook_fault_types": profile.fault_sweep.hook_fault.fault_types,
        "confirm_cycle_enabled": profile.fault_sweep.confirm_cycle.enabled,
        "confirm_cycle_function": profile.fault_sweep.confirm_cycle.confirm_function,
        "confirm_cycle_max_points": profile.fault_sweep.confirm_cycle.max_points,
        "confirm_cycle_fault_types": profile.fault_sweep.confirm_cycle.fault_types,
        "confirm_cycle_expected_ratchet_version": profile.fault_sweep.confirm_cycle.expected_ratchet_version,
        "firmware_elf": profile.firmware_elf,
        "state_fuzzer_enabled": profile.state_fuzzer.enabled,
        "state_fuzzer_iterations": profile.state_fuzzer.iterations,
        "state_fuzzer_metadata_model": profile.state_fuzzer.metadata_model,
        "expect_should_find_issues": profile.expect.should_find_issues,
        "expect_mode": profile.expect.mode,
        "expect_control_outcome": profile.expect.control_outcome,
        "expect_allow_semantic_only_issues": profile.expect.allow_semantic_only_issues,
        "expect_allow_control_only_issues": profile.expect.allow_control_only_issues,
        "expect_required_issue_reasons": profile.expect.required_issue_reasons,
        "expect_ignored_issue_fault_types": profile.expect.ignored_issue_fault_types,
        "image_hash": profile.success_criteria.image_hash,
        "expected_image": profile.success_criteria.expected_image,
        "allowed_images": profile.success_criteria.allowed_images,
        "previous_image": profile.success_criteria.previous_image or "exec",
        "image_hash_slot": profile.success_criteria.image_hash_slot,
        "image_hash_extent": profile.success_criteria.image_hash_extent,
        "terminal_after_reset": profile.success_criteria.terminal_after_reset,
        "allow_fault_after_success": profile.success_criteria.allow_fault_after_success,
        "approved_image_running": (
            {
                "slot": profile.success_criteria.approved_image_running.slot,
                "images": list(profile.success_criteria.approved_image_running.images),
                "dwell_s": profile.success_criteria.approved_image_running.dwell_s,
            }
            if profile.success_criteria.approved_image_running is not None
            else None
        ),
        "calibration_stop": {
            "address": profile.fault_sweep.calibration_stop.address,
            "symbol": profile.fault_sweep.calibration_stop.symbol,
            "success_criteria": profile.fault_sweep.calibration_stop.success_criteria,
        },
        "otadata_expect": profile.success_criteria.otadata_expect,
        "otadata_expect_scope": profile.success_criteria.otadata_expect_scope,
        "state_probe": (
            {
                "script": profile.state_probe.script,
                "format": profile.state_probe.format,
                "contract_version": profile.state_probe.contract_version,
                "required_paths": profile.state_probe.required_paths,
                **(
                    {"config": profile.state_probe.config}
                    if profile.state_probe.config
                    else {}
                ),
            }
            if profile.state_probe is not None
            else None
        ),
        "semantic_assertions": profile.semantic_assertions,
        "invariants": profile.invariants,
        "invariant_providers": profile.invariant_providers,
        "invariant_config": profile.invariant_config,
        "update_trigger": profile.update_trigger.type if profile.update_trigger else None,
        "update_sequence": [
            {
                "name": phase.name,
                "fault_injection": phase.fault_injection,
                "boot_cycles": phase.boot_cycles,
                "boot_cycle_hook": phase.boot_cycle_hook,
                "fault_types": phase.fault_types,
                **(
                    {"setup_args": {**profile.setup_args, **phase.setup_args}}
                    if profile.setup_args or phase.setup_args
                    else {}
                ),
                **(
                    {
                        "stimulus_frames": (
                            list(profile.stimulus_frames)
                            + list(phase.stimulus_frames)
                        )
                    }
                    if profile.stimulus_frames or phase.stimulus_frames
                    else {}
                ),
            }
            for phase in profile.update_sequence
        ],
        "pre_boot_state_count": len(profile.pre_boot_state),
        "initial_states": [{"name": s.name, "description": s.description}
                           for s in profile.initial_states],
        "boundary_campaigns": [boundary_campaign_dict(campaign)
                               for campaign in profile.boundary_campaigns],
        "multi_fault": {
            "enabled": profile.fault_sweep.multi_fault.enabled,
            "strategy": profile.fault_sweep.multi_fault.strategy,
            "fallback_strategy": profile.fault_sweep.multi_fault.fallback_strategy,
            "max_faults_per_run": profile.fault_sweep.multi_fault.max_faults_per_run,
            "max_pairs": profile.fault_sweep.multi_fault.max_pairs,
            "seed": profile.fault_sweep.multi_fault.seed,
            "sequences_count": len(profile.fault_sweep.multi_fault.sequences),
        },
        "read_fault_config": (
            {
                "target_regions": [
                    {"start": "0x{:08X}".format(s), "end": "0x{:08X}".format(e)}
                    for s, e in profile.fault_sweep.read_fault_config.target_regions
                ],
                "bit_flip_count": profile.fault_sweep.read_fault_config.bit_flip_count,
                "fault_probability": profile.fault_sweep.read_fault_config.fault_probability,
                "seed": profile.fault_sweep.read_fault_config.seed,
            }
            if profile.fault_sweep.read_fault_config is not None
            else None
        ),
        "metadata_fault_regions": [
            {
                "name": r.name,
                "start": "0x{:X}".format(r.start),
                "end": "0x{:X}".format(r.end),
                "parent": r.parent,
            }
            for r in profile.metadata_fault_regions
        ],
        "multi_component": (
            {
                "fault_matrix": profile.multi_component.fault_matrix,
                "components": [
                    {"name": c.name, "platform": c.platform}
                    for c in profile.multi_component.components
                ],
            }
            if profile.multi_component is not None
            else None
        ),
        "partial_staging": profile.fault_sweep.partial_staging is not None,
        "security_policy": {
            "anti_rollback": profile.security_policy.anti_rollback,
            "minimum_version": profile.security_policy.minimum_version,
            "toctou_protection": profile.security_policy.toctou_protection,
        },
        "persistent_state_layout": (
            analyze_persistent_state_layout(profile.persistent_state_layout)
            if profile.persistent_state_layout is not None
            else None
        ),
        "ownership_layout": profile.ownership_plan,
        "update_protocol_analysis": (
            analyze_update_protocol(profile.update_protocol, profile.security_policy)
            if profile.update_protocol is not None
            else None
        ),
        "authorization_review_analysis": (
            analyze_authorization_review(profile.authorization_review)
            if getattr(profile, "authorization_review", None) is not None
            else None
        ),
        "residual_image": (
            {
                "slot": profile.residual_image.slot,
                "prior_image": profile.residual_image.prior_image,
                "fill_pattern": (
                    "0x{:02X}".format(profile.residual_image.fill_pattern)
                    if profile.residual_image.fill_pattern is not None
                    else None
                ),
            }
            if profile.residual_image is not None
            else None
        ),
        "max_reset_vector_offset": (
            "0x{:X}".format(profile.success_criteria.max_reset_vector_offset)
            if profile.success_criteria.max_reset_vector_offset is not None
            else None
        ),
    }
    if profile.setup_args:
        info["setup_args"] = profile.setup_args
    if profile.stimulus_frames:
        info["stimulus_frames"] = profile.stimulus_frames
    print(json.dumps(info, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Acceptance tests for profile scalar typing, value validation, defaults, and conditional blocks (Items 283, 284, 286, 287)."""

from __future__ import annotations

import copy
from pathlib import Path
import sys
import warnings

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from profile_loader import (  # noqa: E402
    FaultSweepConfig,
    HeuristicConfig,
    ProfileError,
    load_profile,
)
import self_test  # noqa: E402


def _base_profile(tmp_path: Path) -> dict:
    """Return a minimal valid execute-mode profile backed by real files under tmp_path."""
    (tmp_path / "boot.elf").write_bytes(b"\x7fELF" + b"\x00" * 60)
    (tmp_path / "app.bin").write_bytes(b"\x11" * 256)
    (tmp_path / "hook.py").write_text("# hook\n", encoding="utf-8")
    return {
        "schema_version": 1,
        "name": "validation_test",
        "description": "Validation probe base profile",
        "platform": "platforms/cortex_m4_flash_fast.repl",
        "flash_backend": "faultFlash",
        "bootloader": {"elf": "boot.elf", "entry": 0x00000000},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20020000},
            "write_granularity": 4,
            "page_size": 4096,
            "slots": {
                "exec": {"base": 0x0000C000, "size": 0x10000},
                "staging": {"base": 0x0001C000, "size": 0x10000},
            },
        },
        "images": {"exec": "app.bin", "staging": "app.bin"},
        "success_criteria": {"vtor_in_slot": "exec"},
        "fault_sweep": {
            "mode": "runtime",
            "evaluation_mode": "execute",
            "fault_types": ["power_loss"],
            "max_writes": "auto",
            "run_duration": "0.5",
        },
        "expect": {"should_find_issues": False},
    }


def _deep_merge(base: dict, overlay: dict) -> dict:
    result = copy.deepcopy(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _load_overlay(
    tmp_path: Path,
    overlay: dict,
    *,
    strict: bool = False,
    allow_unknown_keys: bool = False,
    validate_runtime: bool = False,
    remove_keys: tuple[str, ...] = (),
):
    raw = _deep_merge(_base_profile(tmp_path), overlay)
    for dotted in remove_keys:
        cur = raw
        parts = dotted.split(".")
        for part in parts[:-1]:
            cur = cur[part]
        cur.pop(parts[-1], None)
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    return load_profile(
        profile_path,
        strict=strict,
        allow_unknown_keys=allow_unknown_keys,
        validate_runtime=validate_runtime,
        repo_root=ROOT,
    )


def _set_dotted(overlay: dict, dotted: str, value) -> dict:
    root = copy.deepcopy(overlay)
    cur = root
    parts = dotted.split(".")
    for part in parts[:-1]:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[parts[-1]] = value
    return root


# ---------------------------------------------------------------------------
# Item 283: Wrong-typed scalars always raise ProfileError (never TypeError/ValueError)
# ---------------------------------------------------------------------------

_SCALAR_PROBE_CASES = [
    ("fault_sweep.boot_cycles", {}),
    ("fault_sweep.max_writes_cap", {}),
    ("fault_sweep.max_otp_blows", {}),
    ("fault_sweep.max_step_limit", {}),
    ("fault_sweep.vtor_settle_iters", {}),
    ("fault_sweep.expected_rollback_at_cycle", {"fault_sweep": {"boot_cycles": 3}}),
    ("fault_sweep.max_heuristic_points", {"fault_sweep": {"sweep_strategy": "heuristic"}}),
    ("fault_sweep.phase2_fault.max_points", {"fault_sweep": {"phase2_fault": {"enabled": True}}}),
    (
        "fault_sweep.hook_fault.max_points",
        {"fault_sweep": {"boot_cycles": 2, "boot_cycle_hook": "hook.py", "hook_fault": {"enabled": True}}},
    ),
    (
        "fault_sweep.confirm_cycle.expected_ratchet_version",
        {
            "fault_sweep": {
                "boot_cycles": 2,
                "boot_cycle_hook": "hook.py",
                "confirm_cycle": {"enabled": True, "confirm_function": "confirm_fn"},
            }
        },
    ),
    (
        "fault_sweep.confirm_cycle.max_points",
        {
            "fault_sweep": {
                "boot_cycles": 2,
                "boot_cycle_hook": "hook.py",
                "confirm_cycle": {"enabled": True, "confirm_function": "confirm_fn"},
            }
        },
    ),
    ("fault_sweep.multi_fault.max_faults_per_run", {"fault_sweep": {"multi_fault": {"enabled": True}}}),
    ("fault_sweep.multi_fault.max_pairs", {"fault_sweep": {"multi_fault": {"enabled": True}}}),
    ("fault_sweep.multi_fault.seed", {"fault_sweep": {"multi_fault": {"enabled": True}}}),
    (
        "fault_sweep.read_fault_config.bit_flip_count",
        {
            "fault_sweep": {
                "fault_types": ["read_bit_flip"],
                "read_fault_config": {"target_regions": [{"start": 0xC000, "end": 0xD000}]},
            }
        },
    ),
    (
        "fault_sweep.read_fault_config.fault_probability",
        {
            "fault_sweep": {
                "fault_types": ["read_bit_flip"],
                "read_fault_config": {"target_regions": [{"start": 0xC000, "end": 0xD000}]},
            }
        },
    ),
    (
        "fault_sweep.read_fault_config.seed",
        {
            "fault_sweep": {
                "fault_types": ["read_bit_flip"],
                "read_fault_config": {"target_regions": [{"start": 0xC000, "end": 0xD000}]},
            }
        },
    ),
    (
        "fault_sweep.nvs_corruption.seed",
        {"fault_sweep": {"fault_types": ["nvs_corruption"], "nvs_corruption": {"enabled": True}}},
    ),
    (
        "fault_sweep.fault_distribution.flip_probability_in_cluster",
        {"fault_sweep": {"fault_types": ["bit_corruption"], "fault_distribution": {"mode": "uniform"}}},
    ),
    (
        "fault_sweep.fault_distribution.flip_probability_outside",
        {"fault_sweep": {"fault_types": ["bit_corruption"], "fault_distribution": {"mode": "uniform"}}},
    ),
    (
        "fault_sweep.fault_distribution.seed",
        {"fault_sweep": {"fault_types": ["bit_corruption"], "fault_distribution": {"mode": "uniform"}}},
    ),
    ("fault_sweep.heuristic.tier2_step", {"fault_sweep": {"heuristic": {}}}),
    ("fault_sweep.heuristic.tier3_step", {"fault_sweep": {"heuristic": {}}}),
    ("fault_sweep.heuristic.discontinuity_window", {"fault_sweep": {"heuristic": {}}}),
    ("fault_sweep.heuristic.target_points", {"fault_sweep": {"heuristic": {}}}),
    ("fault_sweep.heuristic.shard_count", {"fault_sweep": {"heuristic": {}}}),
    ("fault_sweep.heuristic.shard_index", {"fault_sweep": {"heuristic": {}}}),
    ("fault_sweep.heuristic.random_tail_budget", {"fault_sweep": {"heuristic": {}}}),
    (
        "fault_sweep.phase2_fault.state_search.max_cuts",
        {"fault_sweep": {"phase2_fault": {"enabled": True, "state_search": {"enabled": True}}}},
    ),
    (
        "fault_sweep.phase2_fault.state_search.max_new_states",
        {"fault_sweep": {"phase2_fault": {"enabled": True, "state_search": {"enabled": True}}}},
    ),
    (
        "fault_sweep.phase2_fault.state_search.max_wall_time_s",
        {"fault_sweep": {"phase2_fault": {"enabled": True, "state_search": {"enabled": True}}}},
    ),
    (
        "fault_sweep.phase2_fault.state_search.cross_check_every",
        {"fault_sweep": {"phase2_fault": {"enabled": True, "state_search": {"enabled": True}}}},
    ),
    (
        "fault_sweep.i2c_fault_config.target_address",
        {"fault_sweep": {"fault_types": ["power_loss"], "i2c_fault_config": {}}},
    ),
    (
        "fault_sweep.i2c_fault_config.fault_at_transaction",
        {"fault_sweep": {"fault_types": ["power_loss"], "i2c_fault_config": {}}},
    ),
    (
        "fault_sweep.i2c_fault_config.fault_seed",
        {"fault_sweep": {"fault_types": ["power_loss"], "i2c_fault_config": {}}},
    ),
    (
        "fault_sweep.instruction_skip_config.skip_count",
        {
            "fault_sweep": {
                "fault_types": ["instruction_skip"],
                "instruction_skip_config": {"target_addresses": [{"start": 0x1000, "end": 0x1010}]},
            }
        },
    ),
    ("security_policy.minimum_version", {"security_policy": {"anti_rollback": True}}),
    ("success_criteria.image_hash_slot", {"success_criteria": {"image_hash": True}}),
    ("success_criteria.pc_in_slot", {}),
    ("success_criteria.vtor_in_slot", {}),
    ("success_criteria.expected_image", {}),
    ("description", {}),
    ("flash_backend", {}),
    ("nvm_controller", {}),
    ("otp_peripheral", {}),
    ("skip_self_test", {}),
]


@pytest.mark.parametrize("dotted_key,enabling", _SCALAR_PROBE_CASES)
@pytest.mark.parametrize("bad_value", [None, "", "abc", [1], {}])
@pytest.mark.parametrize(
    "mode_kwargs",
    [
        {"strict": True},
        {"strict": False},
        {"strict": False, "allow_unknown_keys": True},
    ],
)
def test_wrong_typed_scalars_raise_profile_error_in_every_mode(
    tmp_path: Path, dotted_key: str, enabling: dict, bad_value, mode_kwargs: dict
) -> None:
    if dotted_key == "fault_sweep.max_heuristic_points" and bad_value is None:
        # max_heuristic_points: null is explicitly documented as disabling the cap.
        loaded = _load_overlay(tmp_path, _set_dotted(enabling, dotted_key, None), **mode_kwargs)
        assert loaded.fault_sweep.max_heuristic_points is None
        return
    if dotted_key in {"description", "flash_backend", "nvm_controller", "otp_peripheral"} and bad_value == "abc":
        loaded = _load_overlay(tmp_path, _set_dotted(enabling, dotted_key, "abc"), **mode_kwargs)
        assert getattr(loaded, dotted_key) == "abc"
        return

    overlay = _set_dotted(enabling, dotted_key, bad_value)
    with pytest.raises(ProfileError):
        _load_overlay(tmp_path, overlay, **mode_kwargs)


def test_constructor_range_errors_are_profile_error_via_loader_and_value_error_directly(
    tmp_path: Path,
) -> None:
    # Direct constructor callers preserve ValueError.
    with pytest.raises(ValueError, match="tier2_step"):
        HeuristicConfig(tier2_step=0)
    with pytest.raises(ValueError, match="max_heuristic_points"):
        FaultSweepConfig(max_heuristic_points=0)

    # Loading via load_profile always raises ProfileError.
    for overlay in (
        {"fault_sweep": {"heuristic": {"tier2_step": 0}}},
        {"fault_sweep": {"heuristic": {"tier3_step": 0}}},
        {"fault_sweep": {"heuristic": {"discontinuity_window": -1}}},
        {"fault_sweep": {"heuristic": {"target_points": 0}}},
        {"fault_sweep": {"heuristic": {"shard_count": 0}}},
        {"fault_sweep": {"heuristic": {"shard_index": 1}}},
        {"fault_sweep": {"heuristic": {"random_tail_budget": -1}}},
        {"fault_sweep": {"max_heuristic_points": 0}},
        {"fault_sweep": {"max_heuristic_points": -1}},
        {
            "fault_sweep": {
                "fault_types": ["bit_corruption"],
                "fault_distribution": {"mode": "uniform", "flip_probability_in_cluster": 1.5},
            }
        },
        {
            "fault_sweep": {
                "fault_types": ["bit_corruption"],
                "fault_distribution": {"mode": "uniform", "flip_probability_outside": -0.1},
            }
        },
    ):
        with pytest.raises(ProfileError):
            _load_overlay(tmp_path, overlay, strict=True)
        with pytest.raises(ProfileError):
            _load_overlay(tmp_path, overlay, strict=False)


# ---------------------------------------------------------------------------
# Item 284: Table-driven matrix of values previously silently replaced/coerced
# ---------------------------------------------------------------------------

_ITEM_284_REFUSE_CASES = [
    # reset_mode
    ("fault_sweep.reset_mode", {}, "Cold"),
    ("fault_sweep.reset_mode", {}, None),
    ("fault_sweep.reset_mode", {}, ""),
    ("fault_sweep.reset_mode", {}, 0),
    ("fault_sweep.reset_mode", {}, True),
    # time slices & run_duration
    ("fault_sweep.calibration_time_slice", {}, 0),
    ("fault_sweep.calibration_time_slice", {}, ""),
    ("fault_sweep.calibration_time_slice", {}, {}),
    ("fault_sweep.calibration_time_slice", {}, "abc"),
    ("fault_sweep.calibration_time_slice", {}, -1),
    ("fault_sweep.calibration_time_slice", {}, True),
    ("fault_sweep.phase1_time_slice", {}, 0),
    ("fault_sweep.phase1_time_slice", {}, "abc"),
    ("fault_sweep.phase2_time_slice", {}, -1),
    ("fault_sweep.phase2_time_slice", {}, True),
    ("fault_sweep.run_duration", {}, None),
    ("fault_sweep.run_duration", {}, ""),
    ("fault_sweep.run_duration", {}, 0),
    ("fault_sweep.run_duration", {}, -1),
    ("fault_sweep.run_duration", {}, True),
    ("fault_sweep.run_duration", {}, "abc"),
    # fault_sweep.mode
    ("fault_sweep.mode", {}, "state"),
    ("fault_sweep.mode", {}, None),
    ("fault_sweep.mode", {}, ""),
    ("fault_sweep.mode", {}, 0),
    # description and backend-name keys
    ("description", {}, None),
    ("description", {}, 0),
    ("flash_backend", {}, None),
    ("flash_backend", {}, ""),
    ("flash_backend", {}, 42),
    ("nvm_controller", {}, None),
    ("nvm_controller", {}, ""),
    ("nvm_controller", {}, 42),
    ("otp_peripheral", {}, None),
    ("otp_peripheral", {}, ""),
    ("otp_peripheral", {}, 42),
    # expected_image & slot names
    ("success_criteria.expected_image", {}, 7),
    ("success_criteria.expected_image", {}, "undeclared_image"),
    ("success_criteria.image_hash_slot", {"success_criteria": {"image_hash": True}}, 0),
    ("success_criteria.image_hash_slot", {"success_criteria": {"image_hash": True}}, ""),
    ("success_criteria.image_hash_slot", {"success_criteria": {"image_hash": True}}, {}),
    ("success_criteria.image_hash_slot", {"success_criteria": {"image_hash": True}}, ["staging"]),
    ("success_criteria.pc_in_slot", {}, 0),
    ("success_criteria.pc_in_slot", {}, ""),
    ("success_criteria.pc_in_slot", {}, ["exec"]),
    # memory.write_granularity
    ("memory.write_granularity", {}, 0),
    ("memory.write_granularity", {}, -1),
    ("memory.write_granularity", {}, True),
    ("memory.write_granularity", {}, 2.5),
    # integer keys rejecting bool & non-integral floats
    ("fault_sweep.boot_cycles", {}, 2.5),
    ("fault_sweep.boot_cycles", {}, True),
    ("fault_sweep.max_writes", {}, 2.5),
    ("fault_sweep.max_writes", {}, True),
    ("fault_sweep.max_writes_cap", {}, 2.5),
    ("fault_sweep.max_writes_cap", {}, True),
    ("fault_sweep.max_step_limit", {}, True),
    ("fault_sweep.vtor_settle_iters", {}, -1),
    ("fault_sweep.vtor_settle_iters", {}, 2.5),
    ("fault_sweep.vtor_settle_iters", {}, True),
    ("fault_sweep.trace_replay_cross_check_every", {}, 2.5),
    ("fault_sweep.trace_replay_cross_check_every", {}, True),
    (
        "fault_sweep.phase2_fault.state_search.max_cuts",
        {"fault_sweep": {"phase2_fault": {"enabled": True, "state_search": {"enabled": True}}}},
        2.5,
    ),
    (
        "fault_sweep.phase2_fault.state_search.max_wall_time_s",
        {"fault_sweep": {"phase2_fault": {"enabled": True, "state_search": {"enabled": True}}}},
        True,
    ),
    ("memory.page_size", {}, True),
    ("state_fuzzer.iterations", {"state_fuzzer": {"enabled": True}}, True),
    # unified 0..0xFFFFFFFF seeds
    ("fault_sweep.multi_fault.seed", {"fault_sweep": {"multi_fault": {"enabled": True}}}, -1),
    ("fault_sweep.multi_fault.seed", {"fault_sweep": {"multi_fault": {"enabled": True}}}, 0x100000000),
    ("fault_sweep.multi_fault.seed", {"fault_sweep": {"multi_fault": {"enabled": True}}}, 2.5),
    ("fault_sweep.multi_fault.seed", {"fault_sweep": {"multi_fault": {"enabled": True}}}, True),
    (
        "fault_sweep.read_fault_config.seed",
        {
            "fault_sweep": {
                "fault_types": ["read_bit_flip"],
                "read_fault_config": {"target_regions": [{"start": 0xC000, "end": 0xD000}]},
            }
        },
        -1,
    ),
    (
        "fault_sweep.nvs_corruption.seed",
        {"fault_sweep": {"fault_types": ["nvs_corruption"], "nvs_corruption": {"enabled": True}}},
        -1,
    ),
    (
        "fault_sweep.fault_distribution.seed",
        {"fault_sweep": {"fault_types": ["bit_corruption"], "fault_distribution": {"mode": "uniform"}}},
        -1,
    ),
    ("state_fuzzer.seed", {"state_fuzzer": {"enabled": True}}, -1),
    (
        "fault_sweep.i2c_fault_config.fault_seed",
        {"fault_sweep": {"fault_types": ["power_loss"], "i2c_fault_config": {}}},
        -1,
    ),
    (
        "fault_sweep.marginal_operations.seed",
        {
            "fault_sweep": {
                "marginal_operations": {"enabled": True, "window_us": 50.0, "bit_fraction": 0.1}
            }
        },
        2.5,
    ),
    # empty {} mappings refused
    ("fault_sweep.fault_handler_early_stop", {}, {}),
    ("fault_sweep.stimulus_early_stop", {}, {}),
    ("fault_sweep.workers", {}, {}),
    (
        "fault_sweep.phase2_fault.state_search.workers",
        {"fault_sweep": {"phase2_fault": {"enabled": True, "state_search": {"enabled": True}}}},
        {},
    ),
    # marginal_operations.direction & state_search.order
    (
        "fault_sweep.marginal_operations.direction",
        {
            "fault_sweep": {
                "marginal_operations": {"enabled": True, "window_us": 50.0, "bit_fraction": 0.1}
            }
        },
        0,
    ),
    (
        "fault_sweep.marginal_operations.direction",
        {
            "fault_sweep": {
                "marginal_operations": {"enabled": True, "window_us": 50.0, "bit_fraction": 0.1}
            }
        },
        "",
    ),
    (
        "fault_sweep.marginal_operations.direction",
        {
            "fault_sweep": {
                "marginal_operations": {"enabled": True, "window_us": 50.0, "bit_fraction": 0.1}
            }
        },
        {},
    ),
    (
        "fault_sweep.phase2_fault.state_search.order",
        {"fault_sweep": {"phase2_fault": {"enabled": True, "state_search": {"enabled": True}}}},
        "",
    ),
    (
        "fault_sweep.phase2_fault.state_search.order",
        {"fault_sweep": {"phase2_fault": {"enabled": True, "state_search": {"enabled": True}}}},
        None,
    ),
    # partial_staging validated at load time
    ("fault_sweep.partial_staging.header_size", {"fault_sweep": {"partial_staging": {"enabled": True}}}, "big"),
    (
        "fault_sweep.partial_staging.truncation_points",
        {"fault_sweep": {"partial_staging": {"enabled": True}}},
        "many",
    ),
    # skip_self_test
    ("skip_self_test", {}, "false"),
]


@pytest.mark.parametrize("dotted_key,enabling,bad_value", _ITEM_284_REFUSE_CASES)
def test_item_284_invalid_values_refused_in_default_and_strict(
    tmp_path: Path, dotted_key: str, enabling: dict, bad_value
) -> None:
    overlay = _set_dotted(enabling, dotted_key, bad_value)
    with pytest.raises(ProfileError):
        _load_overlay(tmp_path, overlay, strict=False)
    with pytest.raises(ProfileError):
        _load_overlay(tmp_path, overlay, strict=True)


def test_image_hash_slot_any_resolves_extents_for_all_declared_slots(tmp_path: Path) -> None:
    profile = _load_overlay(
        tmp_path,
        {"success_criteria": {"image_hash": True, "image_hash_slot": "any"}},
        strict=True,
    )
    assert profile.success_criteria.image_hash_slot == "any"
    assert profile._image_hash_target_slots(profile.success_criteria) == ["exec", "staging"]
    extents = profile.image_hash_extents(ROOT)
    assert set(extents) >= {"exec", "staging"}


def test_skip_self_test_string_false_never_silently_skips(tmp_path: Path) -> None:
    prof_dir = tmp_path / "profiles"
    prof_dir.mkdir()
    profile_path = prof_dir / "sample.yaml"
    profile_path.write_text("schema_version: 1\nskip_self_test: 'false'\n", encoding="utf-8")
    discovered = self_test.discover_profiles(tmp_path)
    assert profile_path in discovered


# ---------------------------------------------------------------------------
# Item 286: Documented defaults, derived defaults, explicit-false refusal, flash_backend
# ---------------------------------------------------------------------------


def test_documented_and_derived_defaults_table(tmp_path: Path) -> None:
    minimal = _load_overlay(tmp_path, {}, strict=True)
    assert minimal.fault_sweep.tracking_start_address == 0
    assert minimal.fault_sweep.max_writes == "auto"
    assert minimal.fault_sweep.max_writes_cap == 100000
    assert minimal.fault_sweep.fault_types == ["power_loss"]
    assert minimal.fault_sweep.sweep_strategy == "heuristic"
    assert minimal.fault_sweep.reset_mode == "warm"
    assert minimal.fault_sweep.durability_model == "direct"
    assert minimal.fault_sweep.max_heuristic_points == 2000
    assert minimal.fault_sweep.phase2_wall_timeout_s == 30.0
    assert minimal.fault_sweep.runfor_watchdog_timeout_s == 300.0
    assert minimal.fault_sweep.trace_replay_cross_check_every == 100
    assert minimal.fault_sweep.include_erase_fault_points is False
    assert minimal.fault_sweep.phase2_fault.first_fault_types == ["power_loss"]
    assert minimal.fault_sweep.phase2_fault.state_search.max_cuts == 2
    assert minimal.fault_sweep.phase2_fault.state_search.max_new_states == 1000
    assert minimal.fault_sweep.phase2_fault.state_search.max_wall_time_s == 900.0
    assert minimal.fault_sweep.phase2_fault.state_search.order == "breadth_first"
    assert minimal.fault_sweep.phase2_fault.state_search.shard_partition == "state_identity"
    assert minimal.success_criteria.image_hash_extent == "auto"
    assert minimal.success_criteria.otadata_expect_scope == "always"

    # Derived include_erase_fault_points and phase2_fault.first_fault_types
    with_erase = _load_overlay(
        tmp_path,
        {
            "fault_sweep": {
                "fault_types": ["power_loss", "interrupted_erase"],
                "phase2_fault": {"enabled": True},
            }
        },
        strict=True,
    )
    assert with_erase.fault_sweep.include_erase_fault_points is True
    assert with_erase.fault_sweep.phase2_fault.first_fault_types == [
        "power_loss",
        "interrupted_erase",
    ]


@pytest.mark.parametrize(
    "overlay",
    [
        {
            "fault_sweep": {
                "include_erase_fault_points": False,
                "phase2_fault": {
                    "enabled": True,
                    "chains": [[[20, "interrupted_erase"], [3, "power_loss"], [1, "power_loss"]]],
                },
            }
        },
        {
            "fault_sweep": {
                "include_erase_fault_points": False,
                "phase2_fault": {
                    "enabled": True,
                    "pairs": [["e[2]", "w[1]"]],
                },
            }
        },
        {
            "fault_sweep": {
                "include_erase_fault_points": False,
                "points": ["e[0]"],
            }
        },
    ],
)
def test_explicit_include_erase_fault_points_false_contradicting_erase_cut_raises(
    tmp_path: Path, overlay: dict
) -> None:
    with pytest.raises(ProfileError, match="include_erase_fault_points"):
        _load_overlay(tmp_path, overlay, strict=False)
    with pytest.raises(ProfileError, match="include_erase_fault_points"):
        _load_overlay(tmp_path, overlay, strict=True)


def test_flash_backend_omitted_refused_by_pre_run_validation(tmp_path: Path) -> None:
    with pytest.raises(ProfileError, match="flash_backend: required on platform"):
        _load_overlay(
            tmp_path,
            {},
            strict=False,
            validate_runtime=True,
            remove_keys=("flash_backend",),
        )


# ---------------------------------------------------------------------------
# Item 287: Conditional blocks warn on default / fail on strict; repl compat over all lists
# ---------------------------------------------------------------------------

_CONDITIONAL_BLOCK_CASES = [
    (
        "read_fault_config",
        {
            "fault_sweep": {
                "read_fault_config": {
                    "target_regions": [{"start": 0xC000, "end": 0xD000}],
                    "fault_probability": 0.5,
                }
            }
        },
        {"fault_sweep": {"fault_types": ["power_loss", "read_bit_flip"]}},
    ),
    (
        "instruction_skip_config",
        {
            "fault_sweep": {
                "instruction_skip_config": {
                    "target_addresses": [{"start": 0x1000, "end": 0x1010}],
                }
            }
        },
        {"fault_sweep": {"fault_types": ["power_loss", "instruction_skip"]}},
    ),
    (
        "i2c_fault_config",
        {
            "fault_sweep": {
                "i2c_fault_config": {
                    "peripheral_name": "i2cProxy",
                    "target_address": 0x21,
                }
            }
        },
        None,  # tested separately with I2C platform below
    ),
    (
        "rc_injection_config",
        {
            "fault_sweep": {
                "rc_injection_config": {"symbols": ["flash_area_write"], "return_value": -5}
            }
        },
        {"fault_sweep": {"fault_types": ["power_loss", "driver_error"]}},
    ),
    (
        "timed_bit_corruption_config",
        {
            "fault_sweep": {
                "timed_bit_corruption_config": {
                    "pairs": [{"trigger": {"address": 0x1000}, "corrupt_address": 0xC000}]
                }
            }
        },
        {"fault_sweep": {"fault_types": ["power_loss", "timed_bit_corruption"]}},
    ),
    (
        "nvs_corruption",
        {
            "fault_sweep": {
                "nvs_corruption": {"enabled": True, "modes": ["bit_flip"]}
            }
        },
        {
            "nvs_region": {"address": 0x0002C000, "size": 0x1000},
            "fault_sweep": {"fault_types": ["power_loss", "nvs_corruption"]},
        },
    ),
    (
        "fault_distribution",
        {
            "fault_sweep": {
                "fault_distribution": {
                    "mode": "clustered",
                    "cluster_sectors": [0xC000, 0xD000],
                }
            }
        },
        {"fault_sweep": {"fault_types": ["power_loss", "bit_corruption"]}},
    ),
    (
        "max_heuristic_points",
        {
            "fault_sweep": {
                "sweep_strategy": "exhaustive",
                "max_heuristic_points": 50,
            }
        },
        {"fault_sweep": {"sweep_strategy": "heuristic", "max_heuristic_points": 50}},
    ),
]


@pytest.mark.parametrize("block_name,inactive_overlay,active_overlay", _CONDITIONAL_BLOCK_CASES)
def test_conditional_block_warns_once_on_default_and_raises_on_strict(
    tmp_path: Path, block_name: str, inactive_overlay: dict, active_overlay: dict | None
) -> None:
    # Default load emits exactly one warning naming the block.
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        _load_overlay(tmp_path, inactive_overlay, strict=False)
    matching = [w for w in caught if block_name in str(w.message)]
    assert len(matching) == 1, [str(w.message) for w in caught]

    # Strict load raises ProfileError naming the block.
    with pytest.raises(ProfileError, match=block_name):
        _load_overlay(tmp_path, inactive_overlay, strict=True)

    # When the enabling fault type/strategy is present, no warning for that block in either mode.
    if active_overlay is not None:
        combined = _deep_merge(inactive_overlay, active_overlay)
        with warnings.catch_warnings(record=True) as active_caught:
            warnings.simplefilter("always")
            _load_overlay(tmp_path, combined, strict=True)
        assert not [w for w in active_caught if block_name in str(w.message)]


def test_nvs_corruption_explicitly_disabled_does_not_warn(tmp_path: Path) -> None:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        _load_overlay(
            tmp_path,
            {"fault_sweep": {"nvs_corruption": {"enabled": False}}},
            strict=True,
        )
    assert not [w for w in caught if "nvs_corruption" in str(w.message)]


def test_phase2_and_metadata_fault_platform_compatibility_and_accurate_erase_reason(
    tmp_path: Path,
) -> None:
    mram_base = {
        "platform": "platforms/cortex_m0_mram.repl",
        "flash_backend": "mram",
        "memory": {
            "slots": {
                "exec": {"base": 0x10100000, "size": 0x10000},
                "staging": {"base": 0x10110000, "size": 0x10000},
            }
        },
    }

    # Erase fault type ONLY in phase2_fault.fault_types on erase-less MRAM -> refused.
    with pytest.raises(ProfileError) as exc_info:
        _load_overlay(
            tmp_path,
            _deep_merge(
                mram_base,
                {
                    "fault_sweep": {
                        "fault_types": ["power_loss"],
                        "phase2_fault": {
                            "enabled": True,
                            "first_fault_types": ["power_loss"],
                            "fault_types": ["interrupted_erase"],
                            "pairs": [[1, 1]],
                        },
                    }
                },
            ),
            strict=False,
        )
    msg = str(exc_info.value)
    assert "fault_sweep.phase2_fault.fault_types" in msg
    assert "erase-capable" in msg
    assert "NVMemory" in msg

    # Mixed phase2_fault.fault_types -> warns naming actual peripheral type, not hardcoded prose.
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        _load_overlay(
            tmp_path,
            _deep_merge(
                mram_base,
                {
                    "fault_sweep": {
                        "fault_types": ["power_loss"],
                        "phase2_fault": {
                            "enabled": True,
                            "first_fault_types": ["power_loss"],
                            "fault_types": ["power_loss", "interrupted_erase"],
                            "pairs": [[1, 1]],
                        },
                    }
                },
            ),
            strict=False,
        )
    phase2_warnings = [
        str(w.message)
        for w in caught
        if "fault_sweep.phase2_fault.fault_types" in str(w.message)
    ]
    assert len(phase2_warnings) == 1
    assert "NVMemory" in phase2_warnings[0]
    assert "erase-less MRAM backend" not in phase2_warnings[0]

    # metadata_fault with command_drop on platform without GenericNvmController -> refused.
    with pytest.raises(ProfileError, match="fault_sweep.metadata_fault.fault_types"):
        _load_overlay(
            tmp_path,
            {
                "fault_sweep": {
                    "fault_types": ["power_loss"],
                    "metadata_fault": {"enabled": True, "fault_types": ["command_drop"]},
                }
            },
            strict=False,
        )

    # hook_fault with command_drop operates on the hook bus -> still allowed on non-GFC platforms.
    loaded = _load_overlay(
        tmp_path,
        {
            "fault_sweep": {
                "boot_cycles": 2,
                "boot_cycle_hook": "hook.py",
                "fault_types": ["power_loss"],
                "hook_fault": {"enabled": True, "fault_types": ["command_drop"]},
            }
        },
        strict=True,
    )
    assert loaded.fault_sweep.hook_fault.fault_types == ["command_drop"]


# ---------------------------------------------------------------------------
# Wrong-typed and out-of-range values in nested sections of tracked profiles
# ---------------------------------------------------------------------------

_NAN = float("nan")
_INF = float("inf")
_NOT_A_STRING = [5, ["a"], True, {"a": 1}]
_NOT_AN_INT = [True, 1.5, _NAN, _INF, [1]]

# (tracked profile, section path, key, wrong values).  A section path uses
# "[]" for the first item of a list and "<name>" for the first mapping value.
_TRACKED_PROFILE_FIELD_CASES = [
    ("examples/mram_ecc_record_recovery/profile_handled.yaml", "bootloader", "entry", [-1, 2**32]),
    ("examples/mram_ecc_record_recovery/profile_handled.yaml", "success_criteria", "marker_value", [-1, 2**32]),
    ("examples/bootloader_self_update/profile.yaml", "memory.sram", "start", [-1, 2**32]),
    ("examples/bootloader_self_update/profile.yaml", "memory.sram", "end", [-1, 2**32 + 1]),
    ("examples/bootloader_self_update/profile.yaml", "memory.slots.<name>", "base", [2**32]),
    (
        "profiles/mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_candidates.yaml",
        "memory.erase_regions[]", "name", _NOT_A_STRING,
    ),
    ("profiles/mcuboot_head_scratch_stm32f4_fast_upgrade.yaml", "memory.postmortem_partitions[]", "name", _NOT_A_STRING),
    ("examples/deliberate_crash_report/profile.yaml", "memory.volatile_regions[]", "name", _NOT_A_STRING),
    ("examples/reset_cause/nrf52840.yaml", "memory.retained_regions[]", "name", _NOT_A_STRING),
    ("examples/deliberate_crash_report/profile.yaml", "pre_boot_state[]", "address", [-1, 2**32]),
    ("examples/deliberate_crash_report/profile.yaml", "pre_boot_state[]", "u32", [-1, 2**32]),
    ("examples/marginal_verify/stm32l4.yaml", "update_trigger", "image_ok", [-1, 256] + _NOT_AN_INT),
    ("examples/marginal_verify/stm32l4.yaml", "update_trigger", "copy_done", [-1, 256]),
    ("examples/marginal_verify/stm32l4.yaml", "update_trigger", "swap_info", [-1, 256]),
    ("examples/marginal_verify/stm32l4.yaml", "update_trigger", "image_num", [-1, 16] + _NOT_AN_INT),
    ("examples/marginal_verify/stm32l4.yaml", "update_trigger", "swap_size", [-1, 2**32]),
    ("examples/marginal_verify/stm32l4.yaml", "update_trigger", "unprotected_tlv_sizes", [-1, {"exec": 1}]),
    ("examples/marginal_verify/stm32l4.yaml", "update_trigger", "hdr_len", [-1] + _NOT_AN_INT),
    ("examples/marginal_verify/stm32l4.yaml", "update_trigger", "version", [["a"], True, {"a": 1}]),
    ("examples/log_kv_recovery/profile.yaml", "state_probe", "format", _NOT_A_STRING),
    ("examples/deliberate_crash_report/profile.yaml", "success_criteria.memory_checks[]", "address", [-1, 2**32]),
    ("examples/nvs_config_migration/profile.yaml", "success_criteria.config_checks[]", "address", [-1, 2**32]),
    (
        "profiles/mcuboot_head_move_nrf52_revert_best_first.yaml",
        "fault_sweep.phase2_fault.state_search.corpus", "replay_max_wall_time_s", [True, _NAN, _INF, 0, -1.0],
    ),
    ("profiles/esp_idf_ota_upgrade_confirm_cycle.yaml", "fault_sweep.confirm_cycle", "confirm_function", [["a"], True, {"a": 1}]),
    (
        "profiles/esp_idf_ota_upgrade_confirm_cycle.yaml",
        "fault_sweep.confirm_cycle.post_confirm_assertions[]", "address", [-1, 2**32] + _NOT_AN_INT,
    ),
    (
        "profiles/esp_idf_ota_upgrade_confirm_cycle.yaml",
        "fault_sweep.confirm_cycle.post_confirm_assertions[]", "expected",
        [True, 1.5, _NAN, _INF, -1, 2**32, [], [True], [1, -1], {"a": 1}],
    ),
    (
        "profiles/esp_idf_ota_upgrade_confirm_cycle.yaml",
        "fault_sweep.confirm_cycle.post_confirm_assertions[]", "label", _NOT_A_STRING,
    ),
    (
        "profiles/mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_candidates.yaml",
        "fault_sweep.verification_probes[]", "symbol", _NOT_A_STRING,
    ),
    (
        "profiles/mcuboot_head_move_nrf52_upgrade_verify_corrupt_staging_candidates.yaml",
        "fault_sweep.verification_probes[]", "label", _NOT_A_STRING,
    ),
    (
        "profiles/mcuboot_head_move_nrf52_verify_instruction_skip_probe.yaml",
        "fault_sweep.verification_bypass_probe.probe_functions[]", "symbol", _NOT_A_STRING,
    ),
    (
        "profiles/mcuboot_head_move_nrf52_verify_instruction_skip_probe.yaml",
        "fault_sweep.verification_bypass_probe.probe_functions[]", "layer", _NOT_A_STRING,
    ),
    ("profiles/mcuboot_partial_staging.yaml", "fault_sweep.partial_staging", "offsets", ["x", 3, {"a": 1}, [True]]),
    ("examples/nvs_config_migration/profile.yaml", "nvs_region", "address", [-1, 2**32]),
    ("profiles/esp_idf_fault_crc_covers_state.yaml", "metadata_fault_regions[]", "name", _NOT_A_STRING),
    ("examples/seeded_initial_states.yaml", "initial_states[]", "description", _NOT_A_STRING),
    ("profiles/examples/multi_component_app_radio.yaml", "multi_component.components[]", "flash_backend", _NOT_A_STRING),
    ("profiles/examples/multi_component_app_radio.yaml", "multi_component.components[]", "extra_peripherals", [3, {"a": 1}, [3]]),
    ("examples/log_kv_recovery/profile.yaml", "invariant_config", "zephyr_fcb_durability", ["x", [1], 3]),
    (
        "profiles/zephyr_settings_fcb_spi_nor_head_write_site_hunt.yaml",
        "known_findings.<name>", "name", _NOT_A_STRING,
    ),
]


def _first_section_node(config: dict, section_path: str) -> dict:
    node = config
    for part in section_path.split("."):
        if part == "<name>":
            node = next(value for value in node.values() if isinstance(value, dict))
        elif part.endswith("[]"):
            node = node[part[:-2]][0]
        else:
            node = node[part]
        assert isinstance(node, dict), (section_path, part)
    return node


def _load_tracked_profile_with(tmp_path: Path, tracked: str, section_path: str, key: str, value):
    from profile_loader import load_profile_raw

    raw = load_profile_raw(ROOT / tracked)
    if tracked == "profiles/zephyr_settings_fcb_spi_nor_head_write_site_hunt.yaml":
        raw["symbols_elf"] = str(ROOT / "examples/recovery_coverage_parity/firmware.elf")
    _first_section_node(raw, section_path)[key] = value
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return load_profile(profile_path, repo_root=ROOT)


@pytest.mark.parametrize(
    "tracked,section_path,key,wrong_values",
    _TRACKED_PROFILE_FIELD_CASES,
    ids=["{}.{}".format(case[1], case[2]) for case in _TRACKED_PROFILE_FIELD_CASES],
)
def test_wrong_typed_or_out_of_range_nested_values_raise_profile_error_naming_the_key(
    tmp_path: Path, tracked: str, section_path: str, key: str, wrong_values: list
) -> None:
    from profile_loader import load_profile_raw

    # The tracked profile itself loads, so each refusal below is caused by the one value.
    untouched = load_profile_raw(ROOT / tracked)
    if tracked == "profiles/zephyr_settings_fcb_spi_nor_head_write_site_hunt.yaml":
        untouched["symbols_elf"] = str(ROOT / "examples/recovery_coverage_parity/firmware.elf")
    profile_path = tmp_path / "untouched.yaml"
    profile_path.write_text(yaml.safe_dump(untouched, sort_keys=False), encoding="utf-8")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        load_profile(profile_path, repo_root=ROOT)

    for wrong in wrong_values:
        with pytest.raises(ProfileError) as exc_info:
            _load_tracked_profile_with(tmp_path, tracked, section_path, key, wrong)
        assert key in str(exc_info.value), (wrong, str(exc_info.value))


def test_values_at_the_edge_of_each_typed_range_still_load(tmp_path: Path) -> None:
    confirm = "profiles/esp_idf_ota_upgrade_confirm_cycle.yaml"
    assertions = "fault_sweep.confirm_cycle.post_confirm_assertions[]"
    # A list of accepted words, numeric strings, and the top of the 32-bit range.
    loaded = _load_tracked_profile_with(tmp_path, confirm, assertions, "expected", [0, "0x2", 0xFFFFFFFF])
    assert loaded.fault_sweep.confirm_cycle.post_confirm_assertions[0]["expected"] == [0, "0x2", 0xFFFFFFFF]
    loaded = _load_tracked_profile_with(tmp_path, confirm, assertions, "address", 0xFFFFFFFF)
    assert loaded.fault_sweep.confirm_cycle.post_confirm_assertions[0]["address"] == 0xFFFFFFFF
    # An address may be written as a YAML integer as well as a string.
    loaded = _load_tracked_profile_with(tmp_path, confirm, "fault_sweep.confirm_cycle", "confirm_function", 0x1000)
    assert loaded.fault_sweep.confirm_cycle.confirm_function == "4096"

    trigger = "examples/marginal_verify/stm32l4.yaml"
    for key, value in (("image_ok", 0xFF), ("copy_done", 0), ("image_num", 0xF), ("swap_size", 0xFFFFFFFF)):
        loaded = _load_tracked_profile_with(tmp_path, trigger, "update_trigger", key, value)
        assert loaded.update_trigger.fields[key] == value

    # memory.sram.end is exclusive, so it may sit one past the last 32-bit address.
    loaded = _load_overlay(
        tmp_path,
        {
            "bootloader": {"entry": 0xFFFFFFFF},
            "memory": {"sram": {"start": 0xFFFF0000, "end": 0x100000000}},
            "extra_peripherals": "peripherals/FaultTracker.cs",
        },
    )
    assert loaded.bootloader_entry == 0xFFFFFFFF
    assert loaded.memory.sram_end == 0x100000000
    assert loaded.extra_peripherals == ["peripherals/FaultTracker.cs"]


def test_keys_left_empty_keep_their_defaults() -> None:
    from profile_loader import _parse_confirm_cycle, _parse_initial_states, _parse_state_probe

    # A key with no value loads as None; it is not turned into the string "None".
    assert _parse_initial_states([{"name": "seeded", "description": None}])[0].description == ""
    assert _parse_state_probe({"script": "probe.py", "format": None}).format == (
        "tardigrade.semantic-state/v1"
    )
    cycle = _parse_confirm_cycle(
        {
            "enabled": True,
            "confirm_function": "confirm_image",
            "post_confirm_assertions": [{"address": "0x10", "expected": 1, "label": None}],
        }
    )
    assert cycle.post_confirm_assertions[0]["label"] is None


@pytest.mark.parametrize("wrong", [3, {"a": 1}, [3], [""], True])
def test_top_level_extra_peripherals_must_be_paths(tmp_path: Path, wrong) -> None:
    with pytest.raises(ProfileError, match="extra_peripherals"):
        _load_overlay(tmp_path, {"extra_peripherals": wrong})


def test_update_trigger_fields_are_typed_when_pre_boot_state_replaces_the_trigger_writes(
    tmp_path: Path,
) -> None:
    overlay = {
        "pre_boot_state": [{"address": 0x0002BFF0, "u32": 0x12345678}],
        "update_trigger": {"type": "mcuboot_trailer_magic", "slot": "staging", "image_ok": 256},
    }
    with pytest.raises(ProfileError, match="update_trigger.image_ok"):
        _load_overlay(tmp_path, overlay)


def test_known_finding_names_are_strings_in_both_forms() -> None:
    from profile_loader import _parse_known_findings

    for wrong in _NOT_A_STRING:
        with pytest.raises(ProfileError, match=r"known_findings\[0\]\.name"):
            _parse_known_findings([{"name": wrong, "finding_codes": ["code"]}])
    with pytest.raises(ProfileError, match="known_findings.lost_record.name"):
        _parse_known_findings({"lost_record": {"name": "other", "finding_codes": ["code"]}})

    parsed = _parse_known_findings({"lost_record": {"name": "lost_record", "finding_codes": ["code"]}})
    assert [entry["name"] for entry in parsed] == ["lost_record"]


def test_persistent_range_names_are_strings() -> None:
    from profile_loader import _parse_persistent_ranges

    for wrong in _NOT_A_STRING:
        with pytest.raises(ProfileError, match=r"memory.persistent_ranges\[0\]\.name"):
            _parse_persistent_ranges([{"base": 0x1000, "size": 0x100, "name": wrong}])
    assert _parse_persistent_ranges([{"base": 0x1000, "size": 0x100, "name": "log"}])[0].name == "log"

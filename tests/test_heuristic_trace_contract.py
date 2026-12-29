from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from fault_plan import CalibrationInputs, build_fault_plan
from profile_loader import ProfileError, load_profile


FIXTURE = ROOT / "examples" / "heuristic_mram_trace"


@pytest.mark.parametrize("filename", ["profile.yaml", "profile_traceless.yaml"])
def test_shipped_mram_trace_control_expects_synthetic_handoff_fault(filename: str) -> None:
    profile = load_profile(FIXTURE / filename, strict=True)

    assert profile.expect.control_outcome == "hard_fault"


def test_store_entries_do_not_add_heuristic_or_plan_operations(tmp_path):
    import io
    from writeback_reconstruction import PersistentStore, export_write_trace
    from write_trace_heuristic import load_trace
    from fault_plan import _cut_rotation_operation_digests
    stream = io.StringIO()
    export_write_trace(stream, [PersistentStore(0,4,0x10000013,4), (1,4,0x10000015,4)])
    path = tmp_path / 'trace.csv'
    path.write_text(stream.getvalue())
    assert load_trace(str(path)) == [(1, 4)]
    cal = CalibrationInputs(max_writes=1, trace_file=str(path), total_erases=0)
    digests, counts, _ = _cut_rotation_operation_digests(cal)
    assert counts['program'] == 1
    profile = load_profile(ROOT / 'examples/recovery_vector_fault/profile.yaml')
    assert build_fault_plan(profile, cal, quick=True).fault_points == [0]


def test_shipped_traceless_example_plans_without_cli_bounds() -> None:
    profile = load_profile(FIXTURE / "profile_traceless.yaml", strict=True)
    calibration = CalibrationInputs(max_writes=64, backend_name="nvm_ctrl")

    assert build_fault_plan(profile, calibration, quick=True).fault_points == [0, 32, 63]
    plan = build_fault_plan(profile, calibration)
    assert plan.fault_points == list(range(64))
    assert plan.heuristic_summary is None


def test_traceless_heuristic_fails_before_exhaustive_planning() -> None:
    profile = load_profile(FIXTURE / "profile_traceless.yaml")
    profile.fault_sweep.sweep_strategy = "heuristic"

    with pytest.raises(ProfileError) as exc_info:
        build_fault_plan(
            profile,
            CalibrationInputs(max_writes=86_920, backend_name="nvm_ctrl"),
        )

    message = str(exc_info.value)
    assert "nvm_ctrl" in message
    assert "address-bearing calibration write trace" in message
    assert "--fault-step" in message


def test_fault_step_is_the_bounded_traceless_alternative() -> None:
    profile = load_profile(FIXTURE / "profile_traceless.yaml")
    profile.fault_sweep.sweep_strategy = "heuristic"

    plan = build_fault_plan(
        profile,
        CalibrationInputs(max_writes=21, backend_name="nvm_ctrl"),
        fault_step=10,
    )

    assert plan.fault_points == [0, 10, 20]
    assert plan.heuristic_summary is None


def test_direct_mram_trace_plans_and_reports_tiers(tmp_path: Path) -> None:
    trace = tmp_path / "trace.csv"
    trace.write_text(
        "write_index,flash_offset,value,width\n"
        + "".join(
            f"{index + 1},{index * 8},{index},8\n"
            for index in range(32)
        ),
        encoding="utf-8",
    )
    profile = load_profile(FIXTURE / "profile.yaml")

    plan = build_fault_plan(
        profile,
        CalibrationInputs(
            max_writes=32,
            trace_file=str(trace),
            backend_name="mram",
        ),
        quick=True,
    )

    assert 0 < len(plan.fault_points) < 32
    assert len(plan.fault_points) <= 8
    assert plan.heuristic_summary is not None
    assert plan.heuristic_summary["selected_fault_points"] == len(plan.fault_points)
    assert plan.heuristic_summary["tier2_total"] > 0
    assert sum(
        plan.heuristic_summary[key]
        for key in ("tier0_count", "tier1_count", "tier2_count", "tier3_count")
    ) >= len(plan.fault_points)


def test_strict_profile_rejects_inert_max_heuristic_points(tmp_path: Path) -> None:
    profile = tmp_path / "profile.yaml"
    profile.write_text(
        """
schema_version: 1
name: inert_heuristic_limit
platform: platform.repl
flash_backend: mram
bootloader: { elf: firmware.elf, entry: 0x10000000 }
memory:
  sram: { start: 0x20000000, end: 0x20001000 }
  slots:
    exec: { base: 0x10000000, size: 0x1000 }
    staging: { base: 0x10001000, size: 0x1000 }
images: { staging: firmware.bin }
success_criteria: { vtor_in_slot: exec }
fault_sweep:
  sweep_strategy: exhaustive
  max_heuristic_points: 4
""",
        encoding="utf-8",
    )

    (tmp_path / "platform.repl").write_text(
        "mram: Memory.MappedMRAMTracker @ sysbus 0x10000000\n    size: 0x2000\n"
    )
    with pytest.raises(ProfileError, match="max_heuristic_points.*heuristic"):
        load_profile(profile, strict=True)


def test_direct_mram_fixture_is_small_and_trace_capable() -> None:
    assert (FIXTURE / "firmware.bin").stat().st_size <= 512
    platform = (ROOT / "platforms" / "cortex_m0_mram.repl").read_text(
        encoding="utf-8"
    )
    peripheral = (ROOT / "peripherals" / "NVMemoryController.cs").read_text(
        encoding="utf-8"
    )
    runtime = (ROOT / "scripts" / "run_runtime_fault_sweep.py").read_text(
        encoding="utf-8"
    )
    assert "mram: Memory.NVMemory" in platform
    assert "public bool WriteTraceWidthExplicit => true;" in peripheral
    assert "RecordWriteTrace(wordStart);" in peripheral
    assert "backend['kind'] in ('fast', 'mram')" in runtime


def test_explicit_heuristic_is_sent_to_calibration_runtime() -> None:
    profile = load_profile(FIXTURE / "profile.yaml")
    robot_vars = profile.robot_vars(ROOT)

    assert "HEURISTIC_TRACE_REQUIRED:true" in robot_vars


def test_calibration_coverage_selectors_request_address_trace() -> None:
    profile = load_profile(ROOT / "profiles" / "mcuboot_pr2100_fixed_discovery.yaml")
    assert "CALIBRATION_TRACE_REQUIRED:true" in profile.robot_vars(ROOT)


def test_unrelated_selector_keeps_address_trace_optional(tmp_path: Path) -> None:
    (tmp_path / "platform.repl").write_text(
        "mram: Memory.MappedMRAMTracker @ sysbus 0x10000000\n    size: 0x2000\n"
    )
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        """
schema_version: 1
name: unrelated_trace_contract
platform: platform.repl
flash_backend: mram
bootloader: { elf: firmware.elf, entry: 0x10000000 }
memory:
  sram: { start: 0x20000000, end: 0x20001000 }
  slots:
    exec: { base: 0x10000000, size: 0x1000 }
    staging: { base: 0x10001000, size: 0x1000 }
images: { staging: firmware.bin }
success_criteria: { vtor_in_slot: exec }
fault_sweep:
  fault_types: [bit_corruption]
""",
        encoding="utf-8",
    )

    profile = load_profile(profile_path)
    assert "CALIBRATION_TRACE_REQUIRED:false" in profile.robot_vars(tmp_path)


def test_self_update_example_uses_trace_capable_direct_nvm() -> None:
    profile = load_profile(ROOT / "examples" / "bootloader_self_update" / "profile.yaml")

    assert profile.flash_backend == "nvm"
    assert profile.fault_sweep.sweep_strategy == "heuristic"
    assert profile.fault_sweep.sweep_strategy_explicit is True


def test_mram_power_loss_replay_matches_half_word_programming() -> None:
    runtime_path = ROOT / "scripts" / "run_runtime_fault_sweep.py"
    tree = ast.parse(runtime_path.read_text(encoding="utf-8"))
    function = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_trace_replay_mram_torn_value"
    )
    namespace: dict = {}
    exec(
        compile(ast.Module(body=[function], type_ignores=[]), str(runtime_path), "exec"),
        namespace,
    )

    torn = namespace["_trace_replay_mram_torn_value"](
        0x8877665544332211, 8, 0x00
    )
    assert torn == 0x0000000044332211


@pytest.mark.parametrize(
    (
        "width",
        "value",
        "previous",
        "expected_half_zero",
        "expected_half_ff",
        "expected_half_retain",
        "expected_erased_ff",
    ),
    [
        (1, 0xAB, 0x55, 0x00, 0xFF, 0x55, 0xFF),
        (2, 0xBEEF, 0x1234, 0x00EF, 0xFFEF, 0x12EF, 0xFFFF),
        (
            4,
            0xDEADBEEF,
            0xCAFEBABE,
            0x0000BEEF,
            0xFFFFBEEF,
            0xCAFEBEEF,
            0xFFFFFFFF,
        ),
        (
            8,
            0x8877665544332211,
            0xFEDCBA9876543210,
            0x0000000044332211,
            0xFFFFFFFF44332211,
            0xFEDCBA9844332211,
            0xFFFFFFFFFFFFFFFF,
        ),
    ],
)
def test_mram_torn_word_replay_modes_across_widths(
    width: int,
    value: int,
    previous: int,
    expected_half_zero: int,
    expected_half_ff: int,
    expected_half_retain: int,
    expected_erased_ff: int,
) -> None:
    runtime_path = ROOT / "scripts" / "run_runtime_fault_sweep.py"
    tree = ast.parse(runtime_path.read_text(encoding="utf-8"))
    wanted = {"_trace_replay_mram_torn_value"}
    functions = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    namespace: dict = {}
    exec(
        compile(ast.Module(body=functions, type_ignores=[]), str(runtime_path), "exec"),
        namespace,
    )
    fn = namespace["_trace_replay_mram_torn_value"]

    assert fn(value, width, 0x00, "half", previous) == expected_half_zero
    assert fn(value, width, 0xFF, "half", previous) == expected_half_ff
    assert fn(value, width, 0x00, "half_retain", previous) == expected_half_retain
    assert fn(value, width, 0xFF, "half_retain", previous) == expected_half_retain
    assert fn(value, width, 0x00, "half_retain", None) == expected_half_zero
    assert fn(value, width, 0xFF, "half_retain", None) == expected_half_ff
    assert fn(value, width, 0x00, "untouched", previous) == previous
    assert fn(value, width, 0xFF, "untouched", None) == expected_erased_ff
    assert fn(value, width, 0x00, "uncorrectable", previous) == previous
    assert fn(value, width, 0xFF, "uncorrectable", None) == expected_erased_ff
    assert fn(value, width, 0x00, "erased", previous) == 0
    assert fn(value, width, 0xFF, "erased", previous) == expected_erased_ff
    assert fn(value, width, 0x00, "programmed", previous) == value
    assert fn(value, width, 0xFF, "programmed", previous) == value
    corrupted_a = fn(
        value, width, 0x00, "corrupted", previous, seed=0x12345678, write_index=1, offset=0
    )
    corrupted_b = fn(
        value, width, 0x00, "corrupted", previous, seed=0x12345678, write_index=1, offset=0
    )
    assert corrupted_a == corrupted_b
    flipped_bits = bin(corrupted_a ^ value).count("1")
    assert 3 <= flipped_bits <= 5
    with pytest.raises(ValueError, match="uncorrectable"):
        fn(value, width, 0x00, "invalid_mode", previous)


@pytest.mark.parametrize(
    "mode",
    [
        "half",
        "half_retain",
        "untouched",
        "erased",
        "programmed",
        "uncorrectable",
        "corrupted",
    ],
)
def test_mram_torn_word_loader_accepts_valid_modes_on_mram_backend(
    tmp_path: Path, mode: str
) -> None:
    (tmp_path / "platform.repl").write_text(
        "mram: Memory.MappedMRAMTracker @ sysbus 0x10000000\n    size: 0x2000\n",
        encoding="utf-8",
    )
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        f"""
schema_version: 1
name: mram_torn_word_{mode}
platform: platform.repl
flash_backend: mram
bootloader: {{ elf: firmware.elf, entry: 0x10000000 }}
memory:
  sram: {{ start: 0x20000000, end: 0x20001000 }}
  slots:
    exec: {{ base: 0x10000000, size: 0x1000 }}
    staging: {{ base: 0x10001000, size: 0x1000 }}
images: {{ staging: firmware.bin }}
success_criteria: {{ vtor_in_slot: exec }}
fault_sweep:
  evaluation_mode: execute
  mram_torn_word: {mode}
  mram_torn_word_seed: 42
""",
        encoding="utf-8",
    )

    profile = load_profile(profile_path, strict=True)
    assert profile.fault_sweep.mram_torn_word == mode
    assert profile.fault_sweep.mram_torn_word_explicit is True
    assert profile.fault_sweep.mram_torn_word_seed == 42
    robot_vars = profile.robot_vars(tmp_path)
    assert f"MRAM_TORN_WORD:{mode}" in robot_vars
    assert "MRAM_TORN_WORD_SEED:42" in robot_vars


def test_mram_torn_word_uncorrectable_rejected_in_state_and_writeback_modes(
    tmp_path: Path,
) -> None:
    (tmp_path / "platform.repl").write_text(
        "mram: Memory.NVMemory @ sysbus 0x10100000\n    Size: 0x2000\n",
        encoding="utf-8",
    )
    state_profile = tmp_path / "state.yaml"
    state_profile.write_text(
        """
schema_version: 1
name: mram_uncorrectable_state
platform: platform.repl
flash_backend: mram
bootloader: { elf: firmware.elf, entry: 0x10000000 }
memory:
  sram: { start: 0x20000000, end: 0x20001000 }
  slots:
    exec: { base: 0x10100000, size: 0x1000 }
    staging: { base: 0x10101000, size: 0x1000 }
images: { staging: firmware.bin }
success_criteria: { vtor_in_slot: exec }
fault_sweep:
  evaluation_mode: state
  mram_torn_word: uncorrectable
""",
        encoding="utf-8",
    )
    with pytest.raises(ProfileError, match="uncorrectable.*execute"):
        load_profile(state_profile)

    wb_profile = tmp_path / "writeback.yaml"
    wb_profile.write_text(
        """
schema_version: 1
name: mram_uncorrectable_wb
platform: platform.repl
flash_backend: mram
bootloader: { elf: firmware.elf, entry: 0x10000000 }
memory:
  sram: { start: 0x20000000, end: 0x20001000 }
  slots:
    exec: { base: 0x10100000, size: 0x1000 }
    staging: { base: 0x10101000, size: 0x1000 }
images: { staging: firmware.bin }
success_criteria: { vtor_in_slot: exec }
fault_sweep:
  evaluation_mode: execute
  durability_model: writeback
  mram_torn_word: uncorrectable
""",
        encoding="utf-8",
    )
    with pytest.raises(ProfileError, match="uncorrectable.*writeback"):
        load_profile(wb_profile)


def test_mram_torn_word_loader_rejects_unknown_mode(tmp_path: Path) -> None:
    (tmp_path / "platform.repl").write_text(
        "mram: Memory.MappedMRAMTracker @ sysbus 0x10000000\n    size: 0x2000\n",
        encoding="utf-8",
    )
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        """
schema_version: 1
name: mram_torn_word_invalid
platform: platform.repl
flash_backend: mram
bootloader: { elf: firmware.elf, entry: 0x10000000 }
memory:
  sram: { start: 0x20000000, end: 0x20001000 }
  slots:
    exec: { base: 0x10000000, size: 0x1000 }
    staging: { base: 0x10001000, size: 0x1000 }
images: { staging: firmware.bin }
success_criteria: { vtor_in_slot: exec }
fault_sweep:
  mram_torn_word: invalid_mode
""",
        encoding="utf-8",
    )

    with pytest.raises(ProfileError, match="fault_sweep.mram_torn_word"):
        load_profile(profile_path)


def test_mram_torn_word_loader_rejects_non_mram_backend(tmp_path: Path) -> None:
    (tmp_path / "platform.repl").write_text(
        "flash: Memory.STM32F4FastFlash @ sysbus 0x08000000\n    size: 0x100000\n",
        encoding="utf-8",
    )
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        """
schema_version: 1
name: mram_torn_word_non_mram
platform: platform.repl
flash_backend: fast
bootloader: { elf: firmware.elf, entry: 0x08000000 }
memory:
  sram: { start: 0x20000000, end: 0x20020000 }
  slots:
    exec: { base: 0x08020000, size: 0x20000 }
    staging: { base: 0x08060000, size: 0x20000 }
images: { staging: firmware.bin }
success_criteria: { vtor_in_slot: exec }
fault_sweep:
  mram_torn_word: erased
""",
        encoding="utf-8",
    )

    with pytest.raises(ProfileError, match="fault_sweep.mram_torn_word.*MRAM"):
        load_profile(profile_path)


def test_explicit_bounded_mode_caps_structural_overwrite_tier() -> None:
    from write_trace_heuristic import classify_trace

    trace = [(index + 1, (index // 2) * 8) for index in range(64)]
    result = classify_trace(
        trace,
        {"exec": (0x10100000, 0x10102000)},
        flash_base=0,
        page_size=0x1000,
        target_points=8,
        preserve_critical_tiers=False,
        return_details=True,
    )

    assert len(result["fault_points"]) == 8
    assert result["fault_points"][0] == 0
    assert result["fault_points"][-1] == 63


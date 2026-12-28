from __future__ import annotations

import ast
import base64
import json
import sys
from collections import Counter
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RUNTIME = SCRIPTS / "run_runtime_fault_sweep.py"
AUDIT = SCRIPTS / "audit_bootloader.py"
SWEEP = SCRIPTS / "sweep.py"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from fault_plan import (  # noqa: E402
    CalibrationInputs,
    assign_operation_cut_modes,
    build_fault_plan,
)
from profile_loader import ProfileError, load_profile  # noqa: E402
from sweep import (  # noqa: E402
    _configured_torn_word_point_modes,
    _planned_torn_word_point_modes,
    _torn_word_point_modes_robot_var,
)


def test_mode_plan_balances_each_operation_kind_independently() -> None:
    entries = [(index, "w") for index in range(12)] + [
        (index, "e") for index in range(12)
    ]
    choices = [("half", 1), ("untouched", 1), ("programmed", 1)]

    modes = assign_operation_cut_modes(entries, choices=choices, seed=17)

    program = Counter(modes[:12])
    erase = Counter(modes[12:])
    assert program == {"half": 4, "untouched": 4, "programmed": 4}
    assert erase == {"half": 4, "untouched": 4, "programmed": 4}
    assert any(left != right for left, right in zip(modes[:12], modes[12:]))


def test_mode_plan_applies_kind_qualified_overrides_and_duplicate_identity() -> None:
    entries = [(0, "w"), (0, "e"), (1, "w"), (1, "w"), (1, "e")]
    choices = [("half", 1), ("untouched", 1)]

    modes = assign_operation_cut_modes(
        entries,
        choices=choices,
        seed=3,
        overrides={("program", 0): "half", ("erase", 0): "untouched"},
    )

    assert modes[0] == "half"
    assert modes[1] == "untouched"
    assert modes[2] == modes[3]


def test_lopsided_weights_are_spread_through_each_operation_kind() -> None:
    entries = [(index, "w") for index in range(30)]
    modes = assign_operation_cut_modes(
        entries,
        choices=[("half", 8), ("untouched", 1), ("programmed", 1)],
        seed=9,
    )

    counts = Counter(modes)
    assert counts == {"half": 22, "untouched": 4, "programmed": 4}
    longest_run = max(
        end - start
        for start in range(len(modes))
        for end in range(start + 1, len(modes) + 1)
        if len(set(modes[start:end])) == 1
    )
    assert longest_run <= 5


def test_assignments_do_not_depend_on_plan_entry_or_batch_order() -> None:
    entries = [(index, kind) for kind in ("w", "e") for index in range(9)]
    choices = [("half", 2), ("untouched", 1), ("programmed", 1)]

    forward = dict(
        zip(entries, assign_operation_cut_modes(entries, choices=choices, seed=41))
    )
    reversed_entries = list(reversed(entries))
    backward = dict(
        zip(
            reversed_entries,
            assign_operation_cut_modes(
                reversed_entries, choices=choices, seed=41
            ),
        )
    )

    assert backward == forward


def _write_profile(tmp_path: Path, override_mode: str = "untouched") -> Path:
    (tmp_path / "platform.repl").write_text(
        "mram: Memory.MappedMRAMTracker @ sysbus 0x10000000\n    size: 0x2000\n",
        encoding="utf-8",
    )
    path = tmp_path / "profile.yaml"
    path.write_text(
        """
schema_version: 1
name: torn_override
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
  evaluation_mode: execute
  include_erase_fault_points: true
  mram_torn_word: [half, untouched]
  mram_torn_word_overrides:
    e[0]: %s
    program[7]: half
"""
        % override_mode,
        encoding="utf-8",
    )
    return path


def test_profile_parses_kind_qualified_mode_overrides(tmp_path: Path) -> None:
    profile = load_profile(_write_profile(tmp_path), strict=True)

    assert profile.fault_sweep.mram_torn_word_overrides == {
        ("erase", 0): "untouched",
        ("program", 7): "half",
    }


@pytest.mark.parametrize("supply_plan", [False, True])
def test_secondary_measurements_receive_the_prefix_modes(tmp_path, monkeypatch, supply_plan):
    from sweep import secondary_stage_measurer
    from test_phase2_fault_parity import _Phase2Runtime
    profile = load_profile(_write_profile(tmp_path))
    candidate = build_fault_plan(profile, CalibrationInputs(max_writes=12, total_erases=6))
    captured = []

    def run_emulator(**kwargs):
        assert kwargs["profile_component_name"] == "storage"
        assert kwargs["profile_strict"] is True
        captured.extend(kwargs["robot_vars"])
        runtime = _Phase2Runtime()
        return [runtime.ns["run_phase2_fault"](0, 0, measure_only=True)]

    monkeypatch.setattr("sweep.run_runtime_sweep", run_emulator)
    measure = secondary_stage_measurer(
        planned_fault_plan=candidate if supply_plan else None, profile=profile,
        robot_vars=[_torn_word_point_modes_robot_var(_planned_torn_word_point_modes(
            candidate.fault_points, candidate.fault_types_list, candidate.torn_word_modes,
        ))], work_dir=tmp_path, profile_component_name="storage", profile_strict=True,
    )
    assert measure("p2:0:w")["program"] == 2
    encoded = next(value.split(":", 1)[1] for value in captured
                   if value.startswith("TORN_WORD_POINT_MODES_B64:"))
    modes = json.loads(base64.b64decode(encoded))
    assert modes["program:7"] == "half"
    assert modes["erase:0"] == "untouched"
    assert modes["program:0"] == candidate.torn_word_modes[0]


def test_secondary_measurement_reuses_only_completed_probes_in_the_same_context(tmp_path, monkeypatch):
    from sweep import secondary_stage_measurer
    from test_phase2_fault_parity import _Phase2Runtime
    cache = {}
    session = object()
    profile = load_profile(_write_profile(tmp_path))
    calls = []
    starts = []
    def session_factory():
        starts.append(True)
        return session
    def emulator(**kwargs):
        assert kwargs["audit_session"] is session
        request = kwargs["fault_types_list"][0][8:]
        calls.append(request)
        return [_Phase2Runtime().ns["run_phase2_fault"](1, 0, measure_only=True)]
    monkeypatch.setattr("sweep.run_runtime_sweep", emulator)
    for _ in range(2):
        measure = secondary_stage_measurer(
            cache=cache, robot_vars=[], profile=profile,
            work_dir=tmp_path, session_factory=session_factory,
        )
        for prefix in ("p2:0:w", "p2:1:w"):
            assert measure(prefix) == {"program": 2, "erase": 1}
    assert calls == ["p2:0:w", "p2:1:w"]
    assert starts == [True, True]


@pytest.mark.parametrize("changed", [
    "source", "completed", "bounded", "prefix", "evaluation_mode", "phase", "baseline", "outcomes",
])
def test_secondary_measurement_rejects_a_probe_with_different_provenance(tmp_path, monkeypatch, changed):
    from sweep import secondary_stage_measurer
    from test_phase2_fault_parity import _Phase2Runtime
    calls = []
    def emulator(**kwargs):
        calls.append(kwargs["fault_types_list"])
        return [_Phase2Runtime().ns["run_phase2_fault"](0, 0, measure_only=True)]
    monkeypatch.setattr("sweep.run_runtime_sweep", emulator)
    cache = {}
    measure = secondary_stage_measurer(
        cache=cache, robot_vars=[], profile=load_profile(_write_profile(tmp_path)), work_dir=tmp_path,
    )
    assert measure("p2:0:w")["program"] == 2
    entry = cache["p2:0:w"]
    if changed in ("source", "completed", "bounded"):
        entry[changed] = "different"
    else:
        entry["context"][changed] = "different"
    assert measure("p2:0:w")["program"] == 2
    assert len(calls) == 2


@pytest.mark.parametrize("absent", [None, [None], []])
def test_absent_secondary_measurement_is_refused_with_its_prefix(tmp_path, monkeypatch, absent):
    from profile_loader import ProfileError
    from sweep import secondary_stage_measurer
    monkeypatch.setattr("sweep.run_runtime_sweep", lambda **kwargs: absent)
    measure = secondary_stage_measurer(
        robot_vars=[], profile=load_profile(_write_profile(tmp_path)), work_dir=tmp_path,
    )
    with pytest.raises(ProfileError, match="mf:0@w: secondary-stage measurement is missing"):
        measure("mf:0@w")


def test_multi_fault_measurement_uses_its_first_cut_for_the_point_mode(tmp_path, monkeypatch):
    from sweep import secondary_stage_measurer
    from test_multi_fault_stage_types import _FakeRuntime
    calls = []
    def emulator(**kwargs):
        calls.append(kwargs["fault_points"])
        return [_FakeRuntime().ns["_dispatch_fault_point"](
            kwargs["fault_points"][0], kwargs["fault_types_list"][0], None,
        )]
    monkeypatch.setattr("sweep.run_runtime_sweep", emulator)
    measure = secondary_stage_measurer(
        profile=load_profile(_write_profile(tmp_path)), robot_vars=[], work_dir=tmp_path,
    )
    measure("mf:7@w")
    assert calls == [[7]]


def test_measured_recovery_ranges_preserve_the_prefix_mode_assignment(tmp_path):
    from test_phase2_fault_parity import _Phase2Runtime
    profile = load_profile(_write_profile(tmp_path))
    profile.fault_sweep.mram_torn_word_overrides = {}
    config = profile.fault_sweep.phase2_fault
    config.enabled = True
    config.first_fault_types = ["interrupted_erase"]
    config.max_points = 5
    calibration = CalibrationInputs(max_writes=4, total_erases=8)
    candidate = build_fault_plan(profile, calibration)

    def measure(request):
        runtime = _Phase2Runtime()
        runtime.measurement_writes = 0
        return runtime.ns["run_phase2_fault"](int(request.split(":")[1]), 0, "e", measure_only=True)["stage_measurement"]

    bounded = build_fault_plan(profile, calibration, measure_stage=measure, reuse_plan=candidate)
    before = _planned_torn_word_point_modes(candidate.fault_points, candidate.fault_types_list, candidate.torn_word_modes)
    after = _planned_torn_word_point_modes(bounded.fault_points, bounded.fault_types_list, bounded.torn_word_modes)
    assert after
    assert all(mode == before[key] for key, mode in after.items())


def test_build_plan_keeps_interior_mode_override_with_max_cuts(
    tmp_path: Path,
) -> None:
    profile = load_profile(_write_profile(tmp_path), strict=True)

    plan = build_fault_plan(
        profile,
        CalibrationInputs(max_writes=12, total_erases=6),
        max_cuts=8,
    )
    planned_types = plan.fault_types_list or ["w"] * len(plan.fault_points)
    entries = list(zip(plan.fault_points, planned_types))

    assert (7, "w") in entries
    assert (0, "e") in entries
    assert plan.torn_word_modes[entries.index((7, "w"))] == "half"
    assert plan.torn_word_modes[entries.index((0, "e"))] == "untouched"


def test_quick_plan_keeps_interior_mode_override_when_budget_can_fit_it(
    tmp_path: Path,
) -> None:
    profile = load_profile(_write_profile(tmp_path), strict=True)

    plan = build_fault_plan(
        profile,
        CalibrationInputs(max_writes=12, total_erases=6),
        quick=True,
        max_cuts=8,
    )
    planned_types = plan.fault_types_list or ["w"] * len(plan.fault_points)
    entries = list(zip(plan.fault_points, planned_types))

    assert (7, "w") in entries
    assert (0, "e") in entries
    assert plan.torn_word_modes[entries.index((7, "w"))] == "half"


def test_multi_component_runtime_variable_carries_operation_qualified_modes() -> None:
    point_modes = _planned_torn_word_point_modes(
        [0, 0, 7],
        ["w", "e", "w"],
        ["half", "untouched", "programmed"],
    )

    variable = _torn_word_point_modes_robot_var(point_modes)
    encoded = variable.split(":", 1)[1]

    assert json.loads(base64.b64decode(encoded).decode("utf-8")) == {
        "erase:0": "untouched",
        "program:0": "half",
        "program:7": "programmed",
    }


def test_multi_component_state_search_forwards_profile_overrides(tmp_path: Path) -> None:
    profile = load_profile(_write_profile(tmp_path), strict=True)

    assert _configured_torn_word_point_modes(profile) == {
        "erase:0": "untouched",
        "program:7": "half",
    }


def test_multi_component_sweep_merges_profile_pins_before_runtime_encoding() -> None:
    source = SWEEP.read_text(encoding="utf-8")
    block = source.split("def run_multi_component_sweep(", 1)[1]
    merge = block.index(
        "point_mode_map.update(_configured_torn_word_point_modes(comp_profile))"
    )
    encode = block.index("_torn_word_point_modes_robot_var(point_mode_map)", merge)

    assert merge < encode


def test_override_mode_must_be_in_the_campaign_mode_list(tmp_path: Path) -> None:
    with pytest.raises(ProfileError, match="not present"):
        load_profile(_write_profile(tmp_path, "programmed"), strict=True)


def test_override_requires_a_multi_mode_campaign(tmp_path: Path) -> None:
    path = _write_profile(tmp_path)
    source = path.read_text(encoding="utf-8").replace(
        "mram_torn_word: [half, untouched]", "mram_torn_word: half"
    ).replace("e[0]: untouched", "e[0]: half")
    path.write_text(source, encoding="utf-8")

    with pytest.raises(ProfileError, match="requires the list form"):
        load_profile(path, strict=True)


def _runtime_functions(*names: str) -> dict[str, object]:
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in names
    ]
    assert {node.name for node in selected} == set(names)
    namespace = {"base64": base64, "json": json}
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"),
        namespace,
        namespace,
    )
    return namespace


def test_runtime_decodes_kind_qualified_plan_and_keeps_fallback_kind_aware() -> None:
    functions = _runtime_functions(
        "_parse_torn_word_point_modes", "_mram_torn_word_for_point"
    )
    encoded = base64.b64encode(
        json.dumps(
            {"program:7": "half", "erase:7": "untouched"},
            sort_keys=True,
        ).encode("utf-8")
    ).decode("ascii")
    assert functions["_parse_torn_word_point_modes"](encoded) == {
        ("program", 7): "half",
        ("erase", 7): "untouched",
    }

    draw = functions["_mram_torn_word_for_point"]
    choices = [("half", 1), ("untouched", 1), ("programmed", 1)]
    program = [draw(point, choices, 11, "program") for point in range(32)]
    erase = [draw(point, choices, 11, "erase") for point in range(32)]
    assert program == [draw(point, choices, 11, "program") for point in range(32)]
    assert any(left != right for left, right in zip(program, erase))


def test_state_search_uses_pinned_mode_instead_of_weighted_draw() -> None:
    functions = _runtime_functions(
        "_mram_torn_word_for_point", "_state_search_torn_word_mode"
    )
    select = functions["_state_search_torn_word_mode"]
    draw = functions["_mram_torn_word_for_point"]
    choices = [("half", 1), ("untouched", 1)]
    operation = {"kind": "write", "operation_index": 7}
    drawn = draw(7, choices, 3, "write")
    pinned = "untouched" if drawn == "half" else "half"

    assert select(
        operation,
        "half",
        choices,
        3,
        {("program", 7): pinned},
    ) == pinned


def test_state_search_limits_first_cut_pin_to_generation_one() -> None:
    functions = _runtime_functions(
        "_mram_torn_word_for_point",
        "_state_search_torn_word_mode",
        "_state_search_generation_torn_word_mode",
    )
    select = functions["_state_search_generation_torn_word_mode"]
    draw = functions["_mram_torn_word_for_point"]
    operation = {"kind": "write", "operation_index": 7}
    choices = [("half", 1), ("untouched", 1)]
    drawn = draw(7, choices, 3, "write")
    pinned = "untouched" if drawn == "half" else "half"

    assert select(
        operation, 1, "half", choices, 3, {("program", 7): pinned}
    ) == pinned
    assert select(
        operation, 2, "half", choices, 3, {("program", 7): pinned}
    ) == drawn


def test_robot_suite_forwards_the_complete_mode_plan_to_embedded_python() -> None:
    robot = (ROOT / "tests" / "ota_fault_point.robot").read_text(encoding="utf-8")
    assert "${TORN_WORD_POINT_MODES_B64}" in robot
    assert (
        '$torn_word_point_modes_b64="${TORN_WORD_POINT_MODES_B64}"' in robot
    )


def test_audit_main_does_not_shadow_the_module_base64_encoder() -> None:
    tree = ast.parse(AUDIT.read_text(encoding="utf-8"), filename=str(AUDIT))
    main = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_main_single"
    )
    local_base64_imports = [
        node
        for node in ast.walk(main)
        if isinstance(node, ast.Import)
        and any(alias.name == "base64" for alias in node.names)
    ]

    assert local_base64_imports == []

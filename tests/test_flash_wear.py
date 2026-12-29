# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import base64
import json
from pathlib import Path
import sys
import types
import xml.etree.ElementTree as ET

import pytest
import yaml

from test_runtime_fault_sweep_loader import with_provisioning

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from profile_loader import ProfileError, load_profile


def wear_profile(tmp_path, wear, *, execute=True, control_only=True, transient=True):
    source = ROOT / "profiles" / "mcuboot_head_scratch_nrf52_upgrade.yaml"
    data = yaml.safe_load(source.read_text())
    data["memory"]["flash_wear"] = wear
    data["update_trigger"] = {"type": "mcuboot_trailer_magic", "slot": "staging"}
    if not transient:
        data["update_trigger"]["image_ok"] = 1
    if not execute:
        data["fault_sweep"]["evaluation_mode"] = "state"
    if control_only:
        data["fault_sweep"].update(max_writes=0, fault_types=[])
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def test_wear_profile_opt_in_and_robot_transport(tmp_path):
    off = load_profile(wear_profile(tmp_path, "off"), strict=True, repo_root=ROOT)
    assert off.memory.flash_wear is None
    assert not any(var.startswith("FLASH_WEAR_B64:") for var in off.robot_vars(ROOT))
    on = load_profile(
        wear_profile(tmp_path, {"mode": "fail", "endurance_cycles": 6, "cycles": 9}),
        strict=True, repo_root=ROOT,
    )
    wire, = [var.split(":", 1)[1] for var in on.robot_vars(ROOT) if var.startswith("FLASH_WEAR_B64:")]
    assert json.loads(base64.b64decode(wire)) == {
        "mode": "fail", "seed": 0, "endurance_cycles": 6, "cycles": 9,
    }


@pytest.mark.parametrize(
    ("wear", "options", "error"),
    [
        ({"endurance_cycles": True}, {}, "endurance_cycles must be a uint32"),
        ({"mode": "fail"}, {"control_only": False}, "require an independent control"),
        ({"cycles": 2}, {"transient": False}, "test-upgrade trigger"),
        ({"mode": "count"}, {"execute": False}, "requires a runtime execute profile"),
    ],
)
def test_wear_profile_refuses_incompatible_values(tmp_path, wear, options, error):
    with pytest.raises(ProfileError, match=error):
        load_profile(wear_profile(tmp_path, wear, **options), repo_root=ROOT)


def test_wear_aggregates_erase_units_projects_cycles_and_resolves_thumb_pc():
    from flash_wear import resolve_wear_issuers, wear_counts, wear_failure

    report = {
        "sectors": wear_counts("4096,4096,11,2\n0,4096,0,1\n4096,4096,12,1\n", 0x8000, 10),
        "first_failure": wear_failure("erase,4096,4096,11,4096,11", 0x8000),
    }
    assert [(s["address"], s["erases"], s["updates_to_endurance"]) for s in report["sectors"]] == [
        (0x9000, 3, 4), (0x8000, 1, 10),
    ]
    assert report["sectors"][1]["issuers"] == [{"pc": None, "erases": 1}]
    resolve_wear_issuers(report, lambda pc: {"function": "erase_page"} if pc == 10 else {})
    assert report["sectors"][0]["issuers"] == [
        {"pc": 11, "erases": 2, "function": "erase_page"}, {"pc": 12, "erases": 1},
    ]
    assert report["first_failure"]["function"] == "erase_page"
    assert report["first_failure"]["erase_count"] == 11


def test_wear_run_evidence_in_all_optional_formats():
    from render_results_html import render_flash_wear_panel
    from report_junit import junit_report
    from report_points import ReportRun
    from report_sarif import sarif_report

    evidence = {
        "total_erases": 2, "emulated_cycles": 1, "requested_cycles": 3,
        "sectors": [{"address": 4096, "offset": 4096, "size": 4096, "erases": 2,
                     "updates_to_endurance": 3, "issuers": [{"pc": 42, "erases": 2, "function": "erase_page"}]}],
        "first_failure": {"cycle": 1, "phase": "upgrade", "offset": 4096},
    }
    payload = {"flash_wear": evidence}
    run = ReportRun(payload, "wear", ROOT / "profiles" / "example.yaml", None)
    junit = ET.fromstring(junit_report([run]))
    assert json.loads(junit.find("./testsuite/properties/property[@name='flash_wear']").attrib["value"]) == evidence
    assert sarif_report([run], ROOT)["runs"][0]["properties"]["flash_wear"] == evidence
    html = render_flash_wear_panel(payload)
    assert "First failure in cycle 1" in html and "erase_page (0x2a, 2)" in html


# --- memory.word_wear ---------------------------------------------------------

RUNTIME = ROOT / "scripts" / "run_runtime_fault_sweep.py"
MRAM_PROFILE = ROOT / "examples" / "mram_ecc_record_recovery" / "profile_handled.yaml"


def word_wear_profile(tmp_path, wear, *, fault_sweep=None, memory=None, top=None):
    data = yaml.safe_load(MRAM_PROFILE.read_text())
    if wear is not None:
        data["memory"]["word_wear"] = wear
    data["memory"].update(memory or {})
    data["fault_sweep"].update(fault_sweep or {})
    data.update(top or {})
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def test_word_wear_is_off_by_default_and_reaches_the_runtime_when_set(tmp_path):
    off = load_profile(word_wear_profile(tmp_path, None), repo_root=ROOT)
    assert off.memory.word_wear is None
    assert not any(var.startswith("WORD_WEAR:") for var in off.robot_vars(ROOT))
    assert load_profile(word_wear_profile(tmp_path, "off"), repo_root=ROOT).memory.word_wear is None

    on = load_profile(
        word_wear_profile(tmp_path, {"correctable_after": 3, "uncorrectable_after": 5}),
        strict=True, repo_root=ROOT,
    )
    assert on.memory.word_wear == {"correctable_after": 3, "uncorrectable_after": 5}
    assert [var for var in on.robot_vars(ROOT) if var.startswith("WORD_WEAR:")] == [
        "WORD_WEAR:3,5"
    ]


@pytest.mark.parametrize(
    ("wear", "options", "error"),
    [
        (True, {}, "expected off or a mapping"),
        ({"correctable_after": 3}, {}, "uncorrectable_after"),
        ({"correctable_after": 0, "uncorrectable_after": 2}, {}, "correctable_after: expected integer in 1"),
        ({"correctable_after": 5, "uncorrectable_after": 2}, {}, "must not exceed uncorrectable_after"),
        ({"correctable_after": True, "uncorrectable_after": 2}, {}, "correctable_after: expected integer"),
        ({"correctable_after": 1, "uncorrectable_after": 2, "seed": 1}, {}, "unknown field"),
        (
            {"correctable_after": 1, "uncorrectable_after": 2},
            {"fault_sweep": {"evaluation_mode": "state", "mram_torn_word": "untouched"}},
            "requires a runtime execute profile",
        ),
        (
            # A bit-corruption program completes, with flipped bits, and the
            # models would not count it.
            {"correctable_after": 1, "uncorrectable_after": 1},
            {"fault_sweep": {"fault_types": ["bit_corruption"], "mram_torn_word": "untouched"}},
            "power_loss and interrupted_erase fault types only .got bit_corruption.",
        ),
        (
            {"correctable_after": 1, "uncorrectable_after": 1},
            {"fault_sweep": {"fault_types": ["power_loss", "bit_corruption"]}},
            "fault types only .got bit_corruption.",
        ),
    ],
)
def test_word_wear_refuses_malformed_or_unsupported_settings(tmp_path, wear, options, error):
    with pytest.raises(ProfileError, match=error):
        load_profile(word_wear_profile(tmp_path, wear, **options), repo_root=ROOT)


class _WearModel:
    """Stands in for a memory model's word-wear surface (see WordWear in C#)."""

    def __init__(self):
        self.configured = []
        self.worn = ""
        self.WordWearCorrectableReads = 0

    def ConfigureWordWear(self, correctable_after, uncorrectable_after):
        self.configured.append((correctable_after, uncorrectable_after))

    def WordWearToString(self):
        return self.worn


def _wear_runtime(backend, config):
    import ast

    wanted = {
        "_word_wear_target",
        "_word_wear_operation_timing",
        "_require_word_wear_supported_run",
        "_begin_word_wear_device_life",
        "_word_wear_evidence",
        "annotate_boot_span_result",
    }
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    body = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in body} == wanted
    namespace = {
        "backend": backend,
        "word_wear_config": config,
        "get_optional_var": lambda _name, default="": default,
        "fmt_u32": lambda value: "0x{:08X}".format(value),
    }
    exec(compile(ast.Module(body=with_provisioning(body), type_ignores=[]), str(RUNTIME), "exec"), namespace)
    return namespace


def test_runtime_arms_word_wear_per_device_life_and_reports_worn_units():
    model = _WearModel()
    backend = {
        "data": type("Controller", (), {"Nvm": model})(),
        "bus_base": 0x10100000,
        "backend_sysbus_name": "sysbus.nvm_ctrl",
    }
    runtime = _wear_runtime(backend, (3, 5))

    assert runtime["_begin_word_wear_device_life"]() is True
    assert runtime["_begin_word_wear_device_life"]() is True
    assert model.configured == [(3, 5), (3, 5)]

    model.worn = "512:4:correctable\n528:9:uncorrectable\n"
    model.WordWearCorrectableReads = 7
    row = runtime["annotate_boot_span_result"]({"skipped": True})
    assert row["word_wear"] == {
        "correctable_after": 3,
        "uncorrectable_after": 5,
        "corrected_reads": 7,
        "worn_units": [
            {"address": "0x10100200", "programs": 4, "state": "correctable"},
            {"address": "0x10100210", "programs": 9, "state": "uncorrectable"},
        ],
    }


def test_runtime_without_word_wear_touches_nothing_and_adds_no_row_field():
    model = _WearModel()
    runtime = _wear_runtime({"data": model, "bus_base": 0}, None)

    assert runtime["_begin_word_wear_device_life"]() is False
    assert model.configured == []
    assert "word_wear" not in runtime["annotate_boot_span_result"]({"skipped": True})


def test_runtime_refuses_word_wear_on_a_model_that_cannot_count_programs():
    runtime = _wear_runtime(
        {"data": object(), "bus_base": 0, "backend_sysbus_name": "sysbus.flash"}, (1, 2)
    )
    with pytest.raises(RuntimeError, match="counts programs per word"):
        runtime["_begin_word_wear_device_life"]()


@pytest.mark.parametrize(
    "source",
    ["NVMemoryController.cs", "MappedMRAMTracker.cs", "CustomMemoryFaultTracker.cs"],
)
def test_word_granular_models_expose_the_wear_surface_the_runtime_calls(source):
    text = (ROOT / "peripherals" / source).read_text(encoding="utf-8")
    for member in (
        "public void ConfigureWordWear(uint correctableAfter, uint uncorrectableAfter)",
        "public void ClearWordWear()",
        "public ulong WordWearCorrectableReads",
        "public string WordWearToString()",
    ):
        assert member in text, (source, member)


class _CountingWearModel:
    """A memory model double that keeps per-unit program counts as WordWear does."""

    def __init__(self):
        self.counts = {}
        self.thresholds = None
        self.WordWearCorrectableReads = 0
        self.written = []
        self.memory = bytearray(16)

    def ConfigureWordWear(self, correctable_after, uncorrectable_after):
        self.thresholds = (correctable_after, uncorrectable_after)
        self.counts = {}
        self.WordWearCorrectableReads = 0

    def program(self, offset):
        self.counts[offset] = self.counts.get(offset, 0) + 1

    def WordWearToString(self):
        correctable, uncorrectable = self.thresholds
        return "".join(
            "{}:{}:{}\n".format(
                offset, count, "uncorrectable" if count > uncorrectable else "correctable"
            )
            for offset, count in sorted(self.counts.items())
            if count > correctable
        )

    def WriteBytes(self, *args):
        self.written.append(args)
        offset, data, start, count = args
        self.memory[offset:offset + count] = data[start:start + count]

    def ReadBytes(self, offset, count):
        return self.memory[offset:offset + count]


@pytest.mark.parametrize("update_sequence", [False, True])
def test_restoring_a_fault_point_baseline_starts_a_new_wear_life(update_sequence):
    import ast

    wanted = {
        "_word_wear_target",
        "_word_wear_operation_timing",
        "_require_word_wear_supported_run",
        "_begin_word_wear_device_life",
        "_word_wear_evidence",
        "reload_images_cached",
    }
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    body = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in body} == wanted
    model = _CountingWearModel()
    namespace = {
        "backend": {"kind": "mram", "data": model, "bus_base": 0x10100000},
        "word_wear_config": (1, 3),
        "get_optional_var": lambda _name, default="": default,
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "monitor": type("Monitor", (), {"Parse": staticmethod(lambda _command: None)})(),
        "update_sequence_enabled": update_sequence,
        "ensure_update_sequence_fault_baseline": lambda: None,
        "update_sequence_fault_phase": 1,
        "_apply_phase_context": lambda _phase: None,
        "_clear_mram_uncorrectable_words": lambda: None,
        "_cached_initial_flash": b"\xff" * 16,
        "_cached_update_sequence_fault_flash": b"\xff" * 16,
    }
    exec(compile(ast.Module(body=with_provisioning(body), type_ignores=[]), str(RUNTIME), "exec"), namespace)

    # A fault point wears a unit and reads it; the next point starts clean.
    namespace["_begin_word_wear_device_life"]()
    model.program(512)
    model.program(512)
    model.WordWearCorrectableReads = 4
    assert namespace["_word_wear_evidence"]()["worn_units"] == [
        {"address": "0x10100200", "programs": 2, "state": "correctable"}
    ]

    namespace["reload_images_cached"]()

    assert model.written, "the baseline image was restored"
    evidence = namespace["_word_wear_evidence"]()
    assert evidence["worn_units"] == [] and evidence["corrected_reads"] == 0


def test_word_wear_turns_the_cached_machine_shell_off():
    source = RUNTIME.read_text(encoding="utf-8")
    start = source.index("if retained_regions or vbat_present_config is not None:\n")
    end = source.index("bootloader_entry = int(", start)

    def snapshots_enabled(word_wear_config):
        namespace = {
            "retained_regions": [],
            "vbat_present_config": None,
            "word_wear_config": word_wear_config,
            "enable_machine_snapshots": True,  # ENABLE_MACHINE_SNAPSHOTS:true
        }
        exec(compile(source[start:end], str(RUNTIME), "exec"), namespace)
        return namespace["enable_machine_snapshots"]

    assert snapshots_enabled(None) is True
    assert snapshots_enabled((1, 3)) is False


def test_word_wear_is_checked_against_the_effective_evaluation_mode(tmp_path):
    import argparse

    sys.path.insert(0, str(ROOT))
    from audit_bootloader import _validate_pre_calibration_profile

    profile = load_profile(
        word_wear_profile(tmp_path, {"correctable_after": 1, "uncorrectable_after": 3}),
        repo_root=ROOT,
    )
    args = argparse.Namespace(evaluation_mode="state", robot_var=[], no_trace_replay=False)
    with pytest.raises(ProfileError, match="memory.word_wear requires evaluation mode 'execute'"):
        _validate_pre_calibration_profile(
            profile, ROOT, eval_mode="state", strict=False, args=args
        )


def test_word_wear_refuses_distinct_state_selection_and_state_claims(tmp_path):
    from fault_plan import CalibrationInputs, build_fault_plan

    trace = tmp_path / "writes.csv"
    trace.write_text(
        "write_index,flash_offset,value\n1,512,0x0\n2,512,0x0\n3,520,0x0\n",
        encoding="utf-8",
    )
    calibration = CalibrationInputs(max_writes=3, trace_file=str(trace))
    wear = {"correctable_after": 1, "uncorrectable_after": 1}

    distinct = load_profile(
        word_wear_profile(tmp_path, wear, fault_sweep={
            "sweep_strategy": "distinct_states", "mram_torn_word": "untouched",
        }),
        repo_root=ROOT,
    )
    with pytest.raises(ProfileError, match="distinct_states is not supported with memory.word_wear"):
        build_fault_plan(distinct, calibration, repo_root=ROOT)

    exhaustive = load_profile(
        word_wear_profile(tmp_path, wear, fault_sweep={"mram_torn_word": "untouched"}),
        repo_root=ROOT,
    )
    plan = build_fault_plan(exhaustive, calibration, repo_root=ROOT)
    assert plan.fault_points == [0, 1, 2]
    assert plan.first_cut_states_summary is None


_WEAR_1_1 = {"correctable_after": 1, "uncorrectable_after": 1}


@pytest.mark.parametrize(
    ("options", "error"),
    [
        (
            # The faulted phase replaces the profile's fault types after the
            # top-level list was accepted.
            {"top": {"update_sequence": [
                {"name": "last", "fault_injection": True, "fault_types": ["bit_corruption"]},
            ]}},
            "power_loss and interrupted_erase fault types only .got bit_corruption.",
        ),
        (
            {"fault_sweep": {"phase2_fault": {
                "enabled": True, "first_fault_types": ["power_loss"],
                "fault_types": ["bit_corruption"],
            }}},
            "not supported with fault_sweep.phase2_fault",
        ),
        (
            {"fault_sweep": {"metadata_fault": {"enabled": True, "fault_types": ["bit_corruption"]}}},
            "not supported with fault_sweep.metadata_fault",
        ),
        (
            # A timed bulk copy schedules its programs past the copy itself.
            {"memory": {"flash_timing": {"program_us": 1, "erase_us": 10}}},
            "not supported with memory.flash_timing",
        ),
        (
            # Wear runs every cut live, and a rotated run is credited only
            # for cuts rebuilt from the calibration trace.
            {"fault_sweep": {
                "mram_torn_word": ["untouched", "uncorrectable"],
                "cut_rotation": {"count": 2, "index": 0},
            }},
            "not supported with fault_sweep.cut_rotation",
        ),
        (
            # The same delay set on the device instead of through
            # memory.flash_timing: a cold restore copies the image as timed
            # programs.
            {
                "top": {"machine_properties": {
                    "sysbus.mram": {"WriteLatencyMicros": 1, "EraseLatencyMicros": 10},
                }},
                "fault_sweep": {
                    "mram_torn_word": "untouched", "reset_mode": "cold", "boot_cycles": 2,
                },
            },
            "operation timing set in machine_properties "
            ".sysbus.mram.EraseLatencyMicros, sysbus.mram.WriteLatencyMicros.",
        ),
        (
            # The storage behind a controller, and a part's timing table.
            {"top": {"machine_properties": {
                "sysbus.mram": {"Nvm.WriteLatencyMicros": "0x1", "OperationTiming": "typical"},
            }}},
            "operation timing set in machine_properties "
            ".sysbus.mram.Nvm.WriteLatencyMicros, sysbus.mram.OperationTiming.",
        ),
        (
            # A second plan of faults beside the main one.
            {"fault_sweep": {"multi_fault": {
                "enabled": True, "strategy": "explicit",
                "sequences": [[0, [1, "bit_corruption"]]],
            }}},
            "not supported with fault_sweep.multi_fault",
        ),
        (
            {"fault_sweep": {"multi_fault": {
                "enabled": True, "strategy": "explicit", "sequences": [[0, 1]],
            }}},
            "not supported with fault_sweep.multi_fault",
        ),
        (
            {"fault_sweep": {
                "boot_cycles": 2,
                "boot_cycle_hook": "examples/nxboot_style/hooks/confirm_nxboot.py",
                "hook_fault": {"enabled": True, "fault_types": ["power_loss"], "max_points": 4},
            }},
            "not supported with fault_sweep.hook_fault",
        ),
        (
            {"top": {"state_fuzzer": {"enabled": True}}},
            "not supported with state_fuzzer",
        ),
    ],
)
def test_word_wear_refuses_campaigns_whose_programs_it_cannot_count(tmp_path, options, error):
    # The same campaign without wear loads.
    load_profile(word_wear_profile(tmp_path, None, **options), repo_root=ROOT)
    with pytest.raises(ProfileError, match=error):
        load_profile(word_wear_profile(tmp_path, _WEAR_1_1, **options), repo_root=ROOT)


def test_word_wear_keeps_untimed_machine_properties(tmp_path):
    # Zero is the models' own default, and other properties set no delay.
    profile = load_profile(
        word_wear_profile(tmp_path, _WEAR_1_1, top={"machine_properties": {
            "sysbus.mram": {
                "WriteLatencyMicros": 0, "EraseLatencyMicros": "0",
                "EnforceWordWriteSemantics": True,
            },
        }}),
        repo_root=ROOT,
    )
    assert profile.memory.word_wear == _WEAR_1_1


def _two_component_profile(
    tmp_path, *, parent_memory=None, first_memory=None, first_sweep=None, first_drops=()
):
    """A cross_product parent with two components made from the MRAM profile."""
    data = yaml.safe_load(MRAM_PROFILE.read_text())

    def component(name, memory=None, sweep=None, drops=()):
        fault_sweep = dict(data["fault_sweep"], **(sweep or {}))
        for key in drops:
            del fault_sweep[key]
        return {
            "name": name,
            "platform": data["platform"],
            "flash_backend": data["flash_backend"],
            "bootloader": dict(data["bootloader"]),
            "memory": dict(data["memory"], **(memory or {})),
            "images": dict(data["images"]),
            "pre_boot_state": list(data["pre_boot_state"]),
            "success_criteria": dict(data["success_criteria"]),
            "fault_sweep": fault_sweep,
        }

    data["multi_component"] = {
        "fault_matrix": "cross_product",
        "components": [
            component("first", first_memory, first_sweep, first_drops),
            component("second"),
        ],
    }
    data["memory"].update(parent_memory or {})
    path = tmp_path / "components.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def test_word_wear_is_refused_in_a_multi_component_profile(tmp_path):
    plain = load_profile(_two_component_profile(tmp_path), strict=True, repo_root=ROOT)
    assert [child.name.split("/")[-1] for child in plain.component_profiles()] == [
        "first", "second",
    ]

    refused = "memory.word_wear is not supported in a multi-component profile"
    # Wear on one component, alone and beside an operation model that the
    # same component refuses as a profile of its own.
    marginal = {
        "first_sweep": {"marginal_operations": {
            "window_us": 50, "bit_fraction": 0.125, "direction": "erased",
        }},
        "first_drops": ("mram_torn_word",),
    }
    load_profile(_two_component_profile(tmp_path, **marginal), strict=True, repo_root=ROOT)
    for options in ({}, marginal):
        with pytest.raises(ProfileError, match=refused):
            load_profile(
                _two_component_profile(
                    tmp_path, first_memory={"word_wear": _WEAR_1_1}, **options
                ),
                strict=True, repo_root=ROOT,
            )
    with pytest.raises(ProfileError, match=refused):
        load_profile(
            _two_component_profile(
                tmp_path,
                first_memory={
                    "word_wear": _WEAR_1_1, "flash_timing": {"program_us": 1, "erase_us": 10},
                },
            ),
            strict=True, repo_root=ROOT,
        )
    # Wear on the parent's own memory.
    with pytest.raises(ProfileError, match=refused):
        load_profile(
            _two_component_profile(tmp_path, parent_memory={"word_wear": _WEAR_1_1}),
            strict=True, repo_root=ROOT,
        )


def test_word_wear_is_checked_on_the_effective_settings_before_calibration(tmp_path):
    import argparse

    sys.path.insert(0, str(ROOT))
    from audit_bootloader import _validate_pre_calibration_profile

    def validate(profile, **overrides):
        args = argparse.Namespace(evaluation_mode=None, robot_var=[], no_trace_replay=False)
        for key, value in overrides.items():
            setattr(args, key, value)
        _validate_pre_calibration_profile(
            profile, ROOT, eval_mode="execute", strict=False, args=args
        )

    plain = load_profile(word_wear_profile(tmp_path, None), repo_root=ROOT)
    worn = load_profile(word_wear_profile(tmp_path, _WEAR_1_1), repo_root=ROOT)
    validate(plain)
    validate(worn)

    # The variable would arm wear behind every check the profile key gets.
    # Robot Framework reads every one of these spellings as ${WORD_WEAR}.
    for spelling in ("WORD_WEAR", "WORDWEAR", "word_wear", "Word Wear", "W_ORD_WEAR "):
        with pytest.raises(ProfileError, match="WORD_WEAR cannot be set with --robot-var"):
            validate(plain, robot_var=["{}:1,1".format(spelling)])
    validate(plain, robot_var=["WORD_WEARS:1,1"])
    # With wear on, a variable set outside the profile can undo its refusals.
    with pytest.raises(ProfileError, match="memory.word_wear cannot be combined with --robot-var"):
        validate(worn, robot_var=["FLASH_TIMING:typical"])
    # Settings changed after the profile loaded, as the command line does.
    worn.fault_sweep.cut_rotation = {"count": 2, "index": 0}
    with pytest.raises(ProfileError, match="not supported with fault_sweep.cut_rotation"):
        validate(worn)
    worn.fault_sweep.cut_rotation = None
    worn.fault_sweep.fault_types = ["bit_corruption"]
    with pytest.raises(ProfileError, match="fault types only .got bit_corruption."):
        validate(worn)


def test_word_wear_refuses_a_plan_with_any_other_mechanism(tmp_path):
    from fault_plan import CalibrationInputs, build_fault_plan

    trace = tmp_path / "writes.csv"
    trace.write_text(
        "write_index,flash_offset,value\n1,512,0x0\n2,512,0x0\n3,520,0x0\n",
        encoding="utf-8",
    )
    calibration = CalibrationInputs(max_writes=3, trace_file=str(trace))
    profile = load_profile(
        word_wear_profile(tmp_path, _WEAR_1_1, fault_sweep={"mram_torn_word": "untouched"}),
        repo_root=ROOT,
    )
    plan = build_fault_plan(profile, calibration, repo_root=ROOT)
    assert set(plan.fault_types_list or ["w"]) == {"w"}

    # However the mechanism got into the effective settings, it is not planned.
    profile.fault_sweep.fault_types = ["bit_corruption"]
    with pytest.raises(ProfileError, match="memory.word_wear.*the plan holds b"):
        build_fault_plan(profile, calibration, repo_root=ROOT)


def _wear_model(**timing):
    """A memory model that counts programs per word, with its timing properties."""
    armed = []
    model = types.SimpleNamespace(
        WriteLatencyMicros=0, EraseLatencyMicros=0, armed=armed,
        ConfigureWordWear=lambda correctable, uncorrectable: armed.append(
            (correctable, uncorrectable)
        ),
    )
    for name, value in timing.items():
        setattr(model, name, value)
    return model


def _runtime_startup(variables, device=None, machine_name="sysbus.mram", controller=None):
    """Run the runtime's own startup reading of the wear variables on a device.

    The three stretches of the startup script that read word wear, apply the
    machine properties and read the fault list run in their order, over the
    runtime's own functions.
    """
    import ast

    source = RUNTIME.read_text(encoding="utf-8")
    wanted = {
        "_decode_profile_json_variable", "_resolve_machine_property_peripheral",
        "_coerce_machine_property_value", "apply_machine_properties",
        "_word_wear_target", "_word_wear_operation_timing",
        "_require_word_wear_supported_run", "_begin_word_wear_device_life",
        "_apply_audit_session_request", "_parse_point_budget_var",
    }
    nodes = [
        node for node in ast.parse(source).body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in wanted
    ]
    assert {node.name for node in nodes} == wanted
    device = device if device is not None else _wear_model()
    overrides = {}

    def get_optional_var(name, default=""):
        value = overrides.get(name, variables.get(name, default))
        return str(value).strip() or default

    from read_fault_translation import ReadFaultStats

    namespace = {
        "base64": base64, "json": json, "ReadFaultStats": ReadFaultStats,
        "get_optional_var": get_optional_var,
        "monitor": types.SimpleNamespace(
            GetVariable=lambda name: variables.get(name, ""),
            Machine={machine_name: device},
        ),
        "backend": {
            "data": device, "backend_sysbus_name": machine_name, "controller": controller,
        },
        "log": lambda _message: None,
        "_SESSION_VAR_OVERRIDES": overrides,
        "_base_phase_context": {"success_criteria": {}},
        "expected_exec_sha256": "",
        "_set_session_hash_bypass": lambda _enabled: None,
    }
    exec(compile(ast.Module(body=with_provisioning(nodes), type_ignores=[]), str(RUNTIME), "exec"), namespace)
    for start_marker, end_marker in (
        ("_word_wear_raw = get_optional_var('word_wear', '').strip()\n", "\ndef _word_wear_target():"),
        ("machine_properties = _decode_profile_json_variable(", "\nrun_duration = "),
        ("fault_type_csv_raw = str(monitor.GetVariable('fault_type_csv')).strip()\n", "\n# Read-fault config from profile"),
    ):
        start = source.index(start_marker)
        end = source.index(end_marker, start)
        exec(compile(source[start:end], str(RUNTIME), "exec"), namespace)
    return namespace


def test_runtime_refuses_word_wear_with_variables_it_cannot_count_under():
    assert _runtime_startup({"word_wear": "1,1", "fault_type_csv": "w,e,w"})[
        "word_wear_config"
    ] == (1, 1)
    assert _runtime_startup({"word_wear": "1,1", "fault_type_csv": "control"})["fault_type_list"] == [
        "control"
    ]
    # Without wear the same variables are read as before.
    assert _runtime_startup({"fault_type_csv": "b,p2:0:1:w:b", "flash_timing": "typical"})[
        "fault_type_list"
    ] == ["b", "p2:0:1:w:b"]

    with pytest.raises(RuntimeError, match="word wear is not supported with flash timing"):
        _runtime_startup({"word_wear": "1,1", "flash_timing": "1,10"})
    for csv in ("b", "w,b", "p2:0:1:w:b", "m:b"):
        with pytest.raises(RuntimeError, match="single power_loss and interrupted_erase cuts"):
            _runtime_startup({"word_wear": "1,1", "fault_type_csv": csv})


def _machine_properties_variable(tmp_path, properties):
    """MACHINE_PROPERTIES_B64 as the loader sends it for a profile's machine_properties."""
    profile = load_profile(
        word_wear_profile(tmp_path, None, top={"machine_properties": properties}),
        strict=True, repo_root=ROOT,
    )
    value, = [
        var.split(":", 1)[1] for var in profile.robot_vars(ROOT)
        if var.startswith("MACHINE_PROPERTIES_B64:")
    ]
    return value


def test_runtime_refuses_word_wear_on_a_memory_model_with_operation_timing(tmp_path):
    refused = "word wear is not supported with operation timing on the memory model"
    wear = {"word_wear": "1,1", "fault_type_csv": "w"}

    # The profile's properties, applied to the device by the runtime itself.
    timed = _machine_properties_variable(
        tmp_path, {"sysbus.mram": {"WriteLatencyMicros": 1, "EraseLatencyMicros": 10}}
    )
    device = _wear_model()
    with pytest.raises(RuntimeError, match=refused + r" \(WriteLatencyMicros=1, EraseLatencyMicros=10\)"):
        _runtime_startup(dict(wear, machine_properties_b64=timed), device)
    assert (device.WriteLatencyMicros, device.EraseLatencyMicros) == (1, 10)
    # Without wear the properties are applied and the run goes on.
    assert _runtime_startup({"fault_type_csv": "w", "machine_properties_b64": timed}, _wear_model())[
        "word_wear_config"
    ] is None

    # A delay the platform description gave the device.
    with pytest.raises(RuntimeError, match=refused + r" \(WriteLatencyMicros=5\)"):
        _runtime_startup(wear, _wear_model(WriteLatencyMicros=5))
    # The storage behind a controller, through the dotted path, and a
    # controller's own timing table.
    behind = _machine_properties_variable(tmp_path, {"sysbus.mram": {"Nvm.EraseLatencyMicros": 7}})
    controller = types.SimpleNamespace(Nvm=_wear_model())
    with pytest.raises(RuntimeError, match=refused + r" \(EraseLatencyMicros=7\)"):
        _runtime_startup(dict(wear, machine_properties_b64=behind), controller)
    with pytest.raises(RuntimeError, match=refused + r" \(OperationTiming=Typical\)"):
        _runtime_startup(
            wear, types.SimpleNamespace(Nvm=_wear_model(), OperationTiming="Typical")
        )

    # A separate controller that shares the memory, as the profile's
    # nvm_controller names it: its timing table, and the program clock it
    # puts on the memory in timed write mode.
    shared = _wear_model()
    with pytest.raises(RuntimeError, match=refused + r" \(OperationTiming=Typical\)"):
        _runtime_startup(
            wear, shared,
            controller=types.SimpleNamespace(Nvm=shared, OperationTiming="Typical"),
        )
    with pytest.raises(RuntimeError, match=refused + r" \(ProgramScheduler=set\)"):
        _runtime_startup(wear, _wear_model(ProgramScheduler=lambda *_a: None))
    shared = _wear_model(ProgramScheduler=None)
    assert _runtime_startup(
        wear, shared, controller=types.SimpleNamespace(Nvm=shared, OperationTiming="Off")
    )["word_wear_config"] == (1, 1)

    # An untimed device starts, and each device life is armed.
    device = _wear_model(OperationTiming="Off")
    namespace = _runtime_startup(wear, device)
    assert namespace["_begin_word_wear_device_life"]() is True
    assert device.armed == [(1, 1)]
    # A delay set later, as a setup script can, stops the next device life.
    device.WriteLatencyMicros = 1
    with pytest.raises(RuntimeError, match=refused):
        namespace["_begin_word_wear_device_life"]()
    assert device.armed == [(1, 1)]


class _RecordingWearModel:
    """A wear-counting memory model that records each tooling copy with the delay in force."""

    Size = 32

    def __init__(self):
        self.WriteLatencyMicros = 0
        self.EraseLatencyMicros = 0
        self.armed = []
        self.copies = []

    def ConfigureWordWear(self, correctable_after, uncorrectable_after):
        self.armed.append((correctable_after, uncorrectable_after))

    def ReadBytes(self, _offset, count):
        return bytes(count)

    def WriteBytes(self, _offset, _data, _start, count):
        self.copies.append((count, self.WriteLatencyMicros))


def _wear_life_runtime(model, hook, wear=(1, 1), controller=None):
    """The runtime's own script runners, cold restore and wear checks over ``model``."""
    import ast

    wanted = {
        "_word_wear_target", "_word_wear_operation_timing",
        "_require_word_wear_supported_run", "_begin_word_wear_device_life",
        "run_boot_cycle_hook", "_set_monitor_hook_var", "_probe_memory_context",
        "ProbeMemory", "_include_phase_setup", "prepare_cold_reset",
    }
    nodes = [
        node for node in ast.parse(RUNTIME.read_text(encoding="utf-8")).body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in wanted
    ]
    assert {node.name for node in nodes} == wanted
    namespace = {
        "json": json,
        "backend": {
            "kind": "mram", "data": model, "backend_sysbus_name": "sysbus.mram",
            "controller": controller,
        },
        "word_wear_config": wear,
        "get_optional_var": lambda _name, default="": default,
        "monitor": types.SimpleNamespace(
            Parse=lambda _command: None,
            Machine={"sysbus.mram": model, "sysbus.faultFlash": controller},
        ),
        "bus": object(),
        "boot_cycle_hook": str(hook),
        "success_vtor_slot": "exec",
        "resolve_symbol": lambda _name: 0,
        "resolve_symbols": lambda _names: {},
        "log": lambda _message: None,
        "_machine_reset": lambda apply_tracking_gate=True: None,
        "setup_once_per_machine": False,
        "_phase_setup_runs": set(),
        "_publish_setup_hook_context": lambda: None,
        "setup_phases": ("recovery",),
    }
    exec(compile(ast.Module(body=with_provisioning(nodes), type_ignores=[]), str(RUNTIME), "exec"), namespace)
    return namespace


def _script_runner(runtime, kind, path):
    if kind == "boot_cycle_hook":
        return lambda: runtime["run_boot_cycle_hook"](1, [])
    return lambda: runtime["_include_phase_setup"](str(path), "recovery")


_SCRIPT_KINDS = ["boot_cycle_hook", "recovery_setup_script"]


@pytest.mark.parametrize("kind", _SCRIPT_KINDS)
def test_script_that_sets_a_delay_on_the_wear_model_stops_before_the_next_restore(
    tmp_path, kind
):
    refused = "word wear is not supported with operation timing on the memory model"
    script = tmp_path / "timed.py"
    script.write_text("monitor.Machine['sysbus.mram'].WriteLatencyMicros = 1\n", encoding="utf-8")
    model = _RecordingWearModel()
    runtime = _wear_life_runtime(model, script)

    # One device life: wear is armed, and the first cold restore copies the
    # image on an untimed model.
    assert runtime["_begin_word_wear_device_life"]() is True
    runtime["prepare_cold_reset"]()
    assert model.copies == [(32, 0)]

    # The script runs after that restore and before the next one.
    with pytest.raises(RuntimeError, match=refused + r" \(WriteLatencyMicros=1\)"):
        _script_runner(runtime, kind, script)()
    # The restore makes the same check itself, whatever set the delay and
    # whoever carried on: no copy is made on the timed model.
    with pytest.raises(RuntimeError, match=refused):
        runtime["prepare_cold_reset"]()
    assert model.copies == [(32, 0)]
    assert model.armed == [(1, 1)]

    # Set back to zero before the copy, the restore goes ahead untimed.
    model.WriteLatencyMicros = 0
    runtime["prepare_cold_reset"]()
    assert model.copies == [(32, 0), (32, 0)]


@pytest.mark.parametrize("kind", _SCRIPT_KINDS)
def test_script_that_leaves_the_wear_model_untimed_does_not_stop_the_run(tmp_path, kind):
    script = tmp_path / "untimed.py"
    script.write_text("monitor.Machine['sysbus.mram'].WriteLatencyMicros = 0\n", encoding="utf-8")
    model = _RecordingWearModel()
    runtime = _wear_life_runtime(model, script)

    assert runtime["_begin_word_wear_device_life"]() is True
    runtime["prepare_cold_reset"]()
    _script_runner(runtime, kind, script)()
    runtime["prepare_cold_reset"]()
    assert runtime["_begin_word_wear_device_life"]() is True
    assert model.copies == [(32, 0), (32, 0)]

    # Without word wear a script may time the model, and the restore is made.
    timed = tmp_path / "timed.py"
    timed.write_text("monitor.Machine['sysbus.mram'].WriteLatencyMicros = 1\n", encoding="utf-8")
    plain_model = _RecordingWearModel()
    plain = _wear_life_runtime(plain_model, timed, wear=None)
    _script_runner(plain, kind, timed)()
    plain["prepare_cold_reset"]()
    assert plain_model.copies == [(32, 1)]


class _SeparateController:
    """A controller beside the memory that owns its program clock in timed write mode."""

    def __init__(self, memory):
        self.Nvm = memory
        self.OperationTiming = "Off"

    def WriteDoubleWord(self, offset, value):
        # CONFIG: write enable binds the clock only when timing is on.
        if offset == 0x504 and self.OperationTiming != "Off":
            self.Nvm.ProgramScheduler = (lambda *_args: None) if value == 1 else None


_TIMED_WRITE_MODE = (
    "c = monitor.Machine['sysbus.faultFlash']\n"
    "c.OperationTiming = {timing!r}\n"
    "c.WriteDoubleWord(0x504, 1)\n"
)


@pytest.mark.parametrize("kind", _SCRIPT_KINDS)
def test_script_that_puts_a_controller_clock_on_the_wear_model_stops_the_run(tmp_path, kind):
    refused = "word wear is not supported with operation timing on the memory model"
    script = tmp_path / "timed_write_mode.py"
    script.write_text(_TIMED_WRITE_MODE.format(timing="Typical"), encoding="utf-8")
    model = _RecordingWearModel()
    model.ProgramScheduler = None
    controller = _SeparateController(model)
    runtime = _wear_life_runtime(model, script, controller=controller)

    assert runtime["_begin_word_wear_device_life"]() is True
    with pytest.raises(
        RuntimeError, match=refused + r" \(OperationTiming=Typical, ProgramScheduler=set\)"
    ):
        _script_runner(runtime, kind, script)()
    # Neither the next restore nor the next device life goes ahead.
    with pytest.raises(RuntimeError, match=refused):
        runtime["prepare_cold_reset"]()
    with pytest.raises(RuntimeError, match=refused):
        runtime["_begin_word_wear_device_life"]()
    assert model.copies == [] and model.armed == [(1, 1)]

    # A controller the backend does not name still leaves its clock on the model.
    unnamed_model = _RecordingWearModel()
    unnamed_model.ProgramScheduler = None
    unnamed = _wear_life_runtime(unnamed_model, script)
    unnamed["monitor"].Machine["sysbus.faultFlash"] = _SeparateController(unnamed_model)
    with pytest.raises(RuntimeError, match=refused + r" \(ProgramScheduler=set\)"):
        _script_runner(unnamed, kind, script)()


@pytest.mark.parametrize("kind", _SCRIPT_KINDS)
def test_script_that_enables_untimed_write_mode_does_not_stop_a_wear_run(tmp_path, kind):
    script = tmp_path / "write_mode.py"
    script.write_text(_TIMED_WRITE_MODE.format(timing="Off"), encoding="utf-8")
    model = _RecordingWearModel()
    model.ProgramScheduler = None
    runtime = _wear_life_runtime(model, script, controller=_SeparateController(model))

    assert runtime["_begin_word_wear_device_life"]() is True
    _script_runner(runtime, kind, script)()
    runtime["prepare_cold_reset"]()
    assert model.ProgramScheduler is None and model.copies == [(32, 0)]

    # Without word wear the timed write mode is the script's business.
    timed = tmp_path / "timed_write_mode.py"
    timed.write_text(_TIMED_WRITE_MODE.format(timing="Typical"), encoding="utf-8")
    plain_model = _RecordingWearModel()
    plain_model.ProgramScheduler = None
    plain = _wear_life_runtime(
        plain_model, timed, wear=None, controller=_SeparateController(plain_model)
    )
    _script_runner(plain, kind, timed)()
    plain["prepare_cold_reset"]()
    assert plain_model.ProgramScheduler is not None and plain_model.copies == [(32, 0)]


def _session_batch_request(tmp_path, fault_points, fault_types):
    """The batch request a persistent session sends, taken where it leaves the host."""
    from audit_session import PersistentAuditSession

    work_dir = tmp_path / "work{}".format(len(list(tmp_path.glob("work*"))))
    work_dir.mkdir()
    session = PersistentAuditSession(
        repo_root=ROOT,
        renode_test="renode-test",
        robot_suite="tests/ota_fault_point.robot",
        profile=load_profile(word_wear_profile(tmp_path, None), repo_root=ROOT),
        robot_vars=[],
        work_dir=work_dir,
    )
    session.session_dir.mkdir(parents=True, exist_ok=True)
    sent = []

    def send_and_wait(req, **_kwargs):
        sent.append(json.loads(json.dumps(req)))
        Path(req["result_file"]).write_text("[]", encoding="utf-8")

    session._send_and_wait = send_and_wait
    session.run_batch(fault_points=fault_points, fault_types=fault_types, robot_vars=[])
    request, = sent
    return request


def test_persistent_session_checks_each_batch_against_word_wear(tmp_path):
    # The session starts under the fault list its launcher gives every worker.
    wear = {"word_wear": "1,1", "fault_type_csv": "w"}
    namespace = _runtime_startup(wear)
    assert namespace["fault_type_list"] == ["w"]
    apply_request = namespace["_apply_audit_session_request"]

    supported = _session_batch_request(tmp_path, [0, 1, 0], ["w", "w", "e"])
    apply_request("batch", supported)
    assert namespace["fault_type_list"] == ["w", "w", "e"]
    assert namespace["fault_points"] == [0, 1, 0]

    corrupting = _session_batch_request(tmp_path, [0, 1, 2], ["b", "b", "b"])
    assert corrupting["fault_types"] == ["b", "b", "b"]
    with pytest.raises(RuntimeError, match="single power_loss and interrupted_erase cuts.*asked for b"):
        apply_request("batch", corrupting)
    with pytest.raises(RuntimeError, match="asked for mf:0:1@b"):
        apply_request("batch", _session_batch_request(tmp_path, [0], ["mf:0:1@b"]))

    # Without wear the same session takes the batch.
    plain = _runtime_startup({"fault_type_csv": "w"})
    plain["_apply_audit_session_request"]("batch", corrupting)
    assert plain["fault_type_list"] == ["b", "b", "b"]

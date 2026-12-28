#!/usr/bin/env python3
"""Unit tests for metadata_delta tracking feature.

Tests profile parsing, delta evaluation, fault classification, and
result annotation for boot count suppression, boot count exhaustion,
and rollback floor regression detection.
"""

from __future__ import annotations

import ast
import sys
import unittest
import warnings
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from fault_classification import (
    classify_failure_class,
    result_has_issues,
    result_issue_reasons,
)
from profile_loader import (
    FaultSweepConfig,
    HookFaultConfig,
    InstructionSkipConfig,
    MetadataDeltaConfig,
    MetadataDeltaFieldConfig,
    ProfileError,
    _parse_metadata_delta,
    load_profile,
)
from result_checks import _evaluate_metadata_delta, annotate_result_checks
from test_post_reset_success_window import _build_integrated_harness


def _make_profile_stub(fields=None, enabled=True):
    """Build a minimal profile stub with metadata_delta config."""
    if fields is None:
        fields = [
            MetadataDeltaFieldConfig(
                address=0x000FC010,
                name="boot_count",
                min_delta=1,
                max_delta=1,
            ),
        ]
    md = MetadataDeltaConfig(enabled=enabled, fields=fields)
    fs = SimpleNamespace(metadata_delta=md)
    return SimpleNamespace(
        fault_sweep=fs,
        expect=SimpleNamespace(control_outcome="success"),
    )


class ParseMetadataDeltaTests(unittest.TestCase):
    """Test _parse_metadata_delta YAML parsing."""

    def test_none_returns_disabled(self):
        result = _parse_metadata_delta(None)
        self.assertFalse(result.enabled)
        self.assertEqual(result.fields, [])

    def test_bool_true_returns_enabled_no_fields(self):
        result = _parse_metadata_delta(True)
        self.assertTrue(result.enabled)
        self.assertEqual(result.fields, [])

    def test_bool_false_returns_disabled(self):
        result = _parse_metadata_delta(False)
        self.assertFalse(result.enabled)

    def test_basic_field_parsing(self):
        raw = {
            "fields": [
                {
                    "address": "0x000FC010",
                    "name": "boot_count",
                    "min_delta": 1,
                    "max_delta": 1,
                },
            ],
        }
        result = _parse_metadata_delta(raw)
        self.assertTrue(result.enabled)
        self.assertEqual(len(result.fields), 1)
        f = result.fields[0]
        self.assertEqual(f.address, 0x000FC010)
        self.assertEqual(f.name, "boot_count")
        self.assertEqual(f.min_delta, 1)
        self.assertEqual(f.max_delta, 1)
        self.assertIsNone(f.when)

    def test_field_with_when_condition(self):
        raw = {
            "fields": [
                {
                    "address": 0xFC014,
                    "name": "rollback_min_version",
                    "min_delta": 0,
                    "when": "marker_written",
                },
            ],
        }
        result = _parse_metadata_delta(raw)
        f = result.fields[0]
        self.assertEqual(f.when, "marker_written")
        self.assertEqual(f.min_delta, 0)
        self.assertIsNone(f.max_delta)

    def test_multiple_fields(self):
        raw = {
            "fields": [
                {"address": 0x100, "name": "boot_count", "min_delta": 1, "max_delta": 1},
                {"address": 0x104, "name": "rollback_version", "min_delta": 0},
                {"address": 0x108, "name": "slot_state", "max_delta": 2, "when": "marker_not_written"},
            ],
        }
        result = _parse_metadata_delta(raw)
        self.assertEqual(len(result.fields), 3)
        self.assertEqual(result.fields[2].when, "marker_not_written")

    def test_missing_address_raises(self):
        raw = {"fields": [{"name": "no_addr"}]}
        with self.assertRaises(ProfileError):
            _parse_metadata_delta(raw)

    def test_invalid_when_raises(self):
        raw = {
            "fields": [
                {"address": 0x100, "name": "f", "when": "invalid_condition"},
            ],
        }
        with self.assertRaises(ProfileError):
            _parse_metadata_delta(raw)

    def test_default_name(self):
        raw = {"fields": [{"address": 0x100}]}
        result = _parse_metadata_delta(raw)
        self.assertEqual(result.fields[0].name, "field_0")

    def test_enabled_explicit_false(self):
        raw = {
            "enabled": False,
            "fields": [{"address": 0x100, "name": "f"}],
        }
        result = _parse_metadata_delta(raw)
        self.assertFalse(result.enabled)

    def test_non_dict_raises(self):
        with self.assertRaises(ProfileError):
            _parse_metadata_delta("invalid")


class EvaluateMetadataDeltaTests(unittest.TestCase):
    """Test _evaluate_metadata_delta from result_checks.py."""

    def test_boot_count_suppressed(self):
        """Delta=0 when min_delta=1 means boot count never committed."""
        profile = _make_profile_stub()
        result = {
            "signals": {
                "metadata_delta": {
                    "boot_count_pre": "0x00000005",
                    "boot_count_post": "0x00000005",
                    "boot_count_delta": 0,
                },
                "marker_ok": True,
            },
            "fault_injected": True,
        }
        violations = _evaluate_metadata_delta(result, profile)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["finding_category"], "boot_count_suppressed")
        self.assertEqual(violations[0]["delta"], 0)

    def test_boot_count_exhausted(self):
        """Delta=2 when max_delta=1 means trial burned without firmware running."""
        profile = _make_profile_stub()
        result = {
            "signals": {
                "metadata_delta": {
                    "boot_count_pre": "0x00000005",
                    "boot_count_post": "0x00000007",
                    "boot_count_delta": 2,
                },
                "marker_ok": True,
            },
            "fault_injected": True,
        }
        violations = _evaluate_metadata_delta(result, profile)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["finding_category"], "boot_count_exhausted")
        self.assertEqual(violations[0]["delta"], 2)

    def test_normal_delta_no_violation(self):
        """Delta=1 within [1,1] range is correct."""
        profile = _make_profile_stub()
        result = {
            "signals": {
                "metadata_delta": {
                    "boot_count_pre": "0x00000005",
                    "boot_count_post": "0x00000006",
                    "boot_count_delta": 1,
                },
                "marker_ok": True,
            },
            "fault_injected": True,
        }
        violations = _evaluate_metadata_delta(result, profile)
        self.assertEqual(len(violations), 0)

    def test_when_marker_written_skips_when_not_written(self):
        """when=marker_written should skip check if marker not written."""
        fields = [
            MetadataDeltaFieldConfig(
                address=0x100,
                name="boot_count",
                min_delta=1,
                max_delta=1,
                when="marker_written",
            ),
        ]
        profile = _make_profile_stub(fields=fields)
        result = {
            "signals": {
                "metadata_delta": {
                    "boot_count_pre": "0x00000005",
                    "boot_count_post": "0x00000005",
                    "boot_count_delta": 0,
                },
                "marker_ok": False,
            },
            "fault_injected": True,
        }
        violations = _evaluate_metadata_delta(result, profile)
        self.assertEqual(len(violations), 0)

    def test_when_marker_not_written_checks_when_not_written(self):
        """when=marker_not_written should check delta when marker not written."""
        fields = [
            MetadataDeltaFieldConfig(
                address=0x100,
                name="boot_count",
                min_delta=0,
                max_delta=0,
                when="marker_not_written",
            ),
        ]
        profile = _make_profile_stub(fields=fields)
        # Boot count advanced even though firmware never ran (marker not written).
        result = {
            "signals": {
                "metadata_delta": {
                    "boot_count_pre": "0x00000005",
                    "boot_count_post": "0x00000006",
                    "boot_count_delta": 1,
                },
                "marker_ok": False,
            },
            "fault_injected": True,
        }
        violations = _evaluate_metadata_delta(result, profile)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["finding_category"], "boot_count_exhausted")

    def test_rollback_floor_decreased(self):
        """Negative delta on a rollback field."""
        fields = [
            MetadataDeltaFieldConfig(
                address=0x200,
                name="rollback_min_version",
                min_delta=0,
            ),
        ]
        profile = _make_profile_stub(fields=fields)
        result = {
            "signals": {
                "metadata_delta": {
                    "rollback_min_version_pre": "0x00000003",
                    "rollback_min_version_post": "0x00000002",
                    "rollback_min_version_delta": -1,
                },
                "marker_ok": True,
            },
            "fault_injected": True,
        }
        violations = _evaluate_metadata_delta(result, profile)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["finding_category"], "rollback_floor_decreased")

    def test_disabled_returns_empty(self):
        """Disabled metadata_delta should not produce violations."""
        profile = _make_profile_stub(enabled=False)
        result = {
            "signals": {
                "metadata_delta": {"boot_count_delta": 0},
                "marker_ok": True,
            },
        }
        violations = _evaluate_metadata_delta(result, profile)
        self.assertEqual(len(violations), 0)

    def test_no_signals_returns_empty(self):
        """Missing signals should not crash."""
        profile = _make_profile_stub()
        result = {"fault_injected": True}
        violations = _evaluate_metadata_delta(result, profile)
        self.assertEqual(len(violations), 0)

    def test_generic_field_below_min(self):
        """Non-boot_count, non-rollback field below min gets generic category."""
        fields = [
            MetadataDeltaFieldConfig(
                address=0x300,
                name="slot_state",
                min_delta=0,
            ),
        ]
        profile = _make_profile_stub(fields=fields)
        result = {
            "signals": {
                "metadata_delta": {
                    "slot_state_pre": "0x00000002",
                    "slot_state_post": "0x00000001",
                    "slot_state_delta": -1,
                },
                "marker_ok": True,
            },
        }
        violations = _evaluate_metadata_delta(result, profile)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["finding_category"], "metadata_delta_below_min")


    def test_when_marker_written_checks_when_actually_written(self):
        """when=marker_written should check delta when marker was actually written."""
        fields = [
            MetadataDeltaFieldConfig(
                address=0x100,
                name="boot_count",
                min_delta=1,
                max_delta=1,
                when="marker_written",
            ),
        ]
        profile = _make_profile_stub(fields=fields)
        # marker_actual is non-zero and marker_ok is True -> marker was written.
        result = {
            "signals": {
                "metadata_delta": {
                    "boot_count_pre": "0x00000005",
                    "boot_count_post": "0x00000005",
                    "boot_count_delta": 0,
                },
                "marker_ok": True,
                "marker_actual": "0x600DB00F",
            },
            "fault_injected": True,
        }
        violations = _evaluate_metadata_delta(result, profile)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["finding_category"], "boot_count_suppressed")

    def test_marker_ok_true_without_content_criteria_not_marker_written(self):
        """marker_ok=True with no marker_actual or hash is NOT marker_written."""
        fields = [
            MetadataDeltaFieldConfig(
                address=0x100,
                name="boot_count",
                min_delta=1,
                max_delta=1,
                when="marker_written",
            ),
        ]
        profile = _make_profile_stub(fields=fields)
        # marker_ok=True but no marker_actual or image_hash_match.
        # The marker_ok default is True when no content criteria configured.
        result = {
            "signals": {
                "metadata_delta": {
                    "boot_count_pre": "0x00000005",
                    "boot_count_post": "0x00000005",
                    "boot_count_delta": 0,
                },
                "marker_ok": True,
            },
            "fault_injected": True,
        }
        violations = _evaluate_metadata_delta(result, profile)
        # Should skip the check because marker_written is False.
        self.assertEqual(len(violations), 0)

    def test_violation_includes_pre_post_values(self):
        """Violation dicts should include pre_value and post_value."""
        profile = _make_profile_stub()
        result = {
            "signals": {
                "metadata_delta": {
                    "boot_count_pre": "0x00000005",
                    "boot_count_post": "0x00000005",
                    "boot_count_delta": 0,
                },
            },
            "fault_injected": True,
        }
        violations = _evaluate_metadata_delta(result, profile)
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0]["pre_value"], "0x00000005")
        self.assertEqual(violations[0]["post_value"], "0x00000005")


@pytest.fixture(scope="module")
def metadata_sweep():
    """Load the sweep's field parser and result builder without starting Renode."""
    memory = {}
    image = {}
    runtime, *_ = _build_integrated_harness(
        memory_specs=[], mem_values=memory, image_hash_ref=image, step_fn=lambda *_: None,
    )
    path = SCRIPTS / "run_runtime_fault_sweep.py"
    source = path.read_text(encoding="utf-8")
    names = {
        "_build_fault_result", "fmt_u32", "as_int", "set_multiboot_cycles_run",
        "_match_configured_image_hash", "evaluate_boot_outcome",
    }
    selected = []
    for node in ast.parse(source).body:
        if isinstance(node, ast.ImportFrom) and node.module == "metadata_delta":
            selected.append(node)
        elif isinstance(node, ast.FunctionDef):
            if node.name in names or "metadata_delta" in node.name:
                selected.append(node)
        elif isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id.startswith("metadata_delta_"):
                selected.append(node)
        elif isinstance(node, ast.If) and isinstance(node.test, ast.Name):
            if node.test.id == "metadata_delta_fields_raw":
                selected.append(node)
    sweep = compile(ast.Module(body=selected, type_ignores=[]), str(path), "exec")

    def followup(*args, **kwargs):
        # The hook writes after the first recovery boot.
        memory[0x10100110] = 0x4150504C
        return None, None, 0

    runtime.update(
        success_marker_value=0x50325041, success_terminal_after_reset=False,
        allowed_image_hashes=[], image_exec_sha256="11" * 32, image_staging_sha256="22" * 32,
        merge_verification_probe_signals=lambda signals: None,
        run_followup_boot_cycles=followup, collect_semantic_state=lambda context: None,
        _apply_rc_injection_result_contract=lambda *args: None,
        writeback_active=lambda: False, durability_model="direct",
    )

    def point(profile, marker, digest, post):
        variables = dict(item.split(":", 1) for item in profile.robot_vars(ROOT, materialize=False))
        runtime.update(
            get_optional_var=lambda name, default: variables.get(name.upper(), default),
            success_marker_addr=0x20000100 if marker is not None else 0,
            success_image_hash=digest is not None,
            success_image_hash_slot="staging" if digest == "skipped" else "exec",
        )
        exec(sweep, runtime)
        memory.clear()
        memory.update((field.address, 5) for field in profile.fault_sweep.metadata_delta.fields)
        pre = runtime["capture_metadata_delta_snapshot"]()
        memory.update(post)
        memory[0x20000100] = marker or 0
        image["digest"] = digest
        outcome, slot, signals = runtime["evaluate_boot_outcome"](
            0x10100000, 0x10100050, fault_injected=True,
        )
        return runtime["_build_fault_result"](
            0, "w", True, 0x10100100, 1, signals, boot_outcome=outcome,
            boot_slot=slot, metadata_delta_pre_snapshot=pre,
        )

    return point


@pytest.mark.parametrize(("marker", "digest", "written"), [
    pytest.param(None, None, False, id="no-content-check"),
    pytest.param(0, None, False, id="zero-marker"),
    pytest.param(1, None, False, id="mismatched-marker"),
    pytest.param(0x50325041, None, True, id="written-marker"),
    pytest.param(None, "11" * 32, True, id="exec-hash"),
    pytest.param(0, "22" * 32, True, id="staging-hash"),
    pytest.param(0x50325041, "33" * 32, False, id="unknown-hash"),
    pytest.param(None, "skipped", False, id="skipped-hash"),
    pytest.param(0x50325041, "skipped", True, id="skipped-hash-with-marker"),
])
def test_first_recovery_metadata_records(metadata_sweep, marker, digest, written):
    profile = load_profile(ROOT / "tests/fixtures/profiles/metadata_delta_violation.yaml")
    fields = profile.fault_sweep.metadata_delta.fields
    fields.extend(_parse_metadata_delta({"fields": [
        dict(address=0x10100114, name="boot_count", min_delta=1, max_delta=2,
             when="marker_not_written"),
        dict(address=0x10100118, name="trial_boot_count", min_delta=1, max_delta=2),
        dict(address=0x1010011C, name="rollback_floor", min_delta=0),
        dict(address=0x10100120, name="version", min_delta=0),
        dict(address=0x10100124, name="state", max_delta=1, when="always"),
        dict(address=0x10100128, name="at_min", min_delta=1, max_delta=2),
        dict(address=0x1010012C, name="at_max", min_delta=1, max_delta=2),
    ]}).fields)
    row = metadata_sweep(profile, marker, digest, {
        0x10100118: 8, 0x1010011C: 4, 0x10100120: 4,
        0x10100124: 7, 0x10100128: 6, 0x1010012C: 7,
    })

    def record(name, address, post, minimum, maximum, category, when="always"):
        return {
            "field": name, "address": address, "pre_value": "0x00000005",
            "post_value": f"0x{post:08X}", "delta": post - 5,
            "min_delta": minimum, "max_delta": maximum, "when": when,
            "finding_category": category,
        }

    expected = [
        record("hook_marker", "0x10100110", 5, 1, None, "metadata_delta_below_min", "marker_written")
        if written else
        record("boot_count", "0x10100114", 5, 1, 2, "boot_count_suppressed", "marker_not_written"),
        record("trial_boot_count", "0x10100118", 8, 1, 2, "boot_count_exhausted"),
        record("rollback_floor", "0x1010011C", 4, 0, None, "rollback_floor_decreased"),
        record("version", "0x10100120", 4, 0, None, "rollback_floor_decreased"),
        record("state", "0x10100124", 7, None, 1, "metadata_delta_above_max"),
    ]
    deltas = row["signals"]["metadata_delta"]
    assert deltas["hook_marker_delta"] == 0
    assert deltas["at_min_delta"] == 1
    assert deltas["at_max_delta"] == 2
    runtime_records = row.pop("metadata_delta_violations", [])
    annotate_result_checks([row], profile)
    host_records = row.get("metadata_delta_violations", [])
    assert runtime_records == host_records
    assert runtime_records == expected


class FaultClassificationTests(unittest.TestCase):
    """Test that metadata_delta_violations are properly classified."""

    def test_boot_count_suppressed_classification(self):
        result = {
            "boot_outcome": "success",
            "boot_slot": "exec",
            "metadata_delta_violations": [
                {"finding_category": "boot_count_suppressed"},
            ],
        }
        self.assertEqual(classify_failure_class(result), "boot_count_suppressed")

    def test_boot_count_exhausted_classification(self):
        result = {
            "boot_outcome": "success",
            "boot_slot": "exec",
            "metadata_delta_violations": [
                {"finding_category": "boot_count_exhausted"},
            ],
        }
        self.assertEqual(classify_failure_class(result), "boot_count_exhausted")

    def test_rollback_floor_decreased_classification(self):
        result = {
            "boot_outcome": "success",
            "boot_slot": "exec",
            "metadata_delta_violations": [
                {"finding_category": "rollback_floor_decreased"},
            ],
        }
        self.assertEqual(classify_failure_class(result), "rollback_floor_decreased")

    def test_metadata_delta_in_issue_reasons(self):
        result = {
            "boot_outcome": "success",
            "boot_slot": "exec",
            "metadata_delta_violations": [
                {"finding_category": "boot_count_suppressed"},
            ],
        }
        reasons = result_issue_reasons(result, "success")
        self.assertIn("metadata_delta", reasons)

    def test_metadata_delta_counts_as_issue(self):
        result = {
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_injected": True,
            "metadata_delta_violations": [
                {"finding_category": "boot_count_exhausted"},
            ],
        }
        self.assertTrue(result_has_issues(result, "success"))

    def test_no_violations_not_an_issue(self):
        result = {
            "boot_outcome": "success",
            "boot_slot": "exec",
            "fault_injected": True,
        }
        self.assertFalse(result_has_issues(result, "success"))

    def test_exhausted_takes_precedence_over_suppressed(self):
        """When both present, exhausted wins (higher severity)."""
        result = {
            "boot_outcome": "success",
            "boot_slot": "exec",
            "metadata_delta_violations": [
                {"finding_category": "boot_count_suppressed"},
                {"finding_category": "boot_count_exhausted"},
            ],
        }
        self.assertEqual(classify_failure_class(result), "boot_count_exhausted")


class RobotVarsTests(unittest.TestCase):
    """Test that metadata_delta fields are emitted as robot variables."""

    def test_metadata_delta_robot_vars(self):
        fields = [
            MetadataDeltaFieldConfig(
                address=0x000FC010,
                name="boot_count",
                min_delta=1,
                max_delta=1,
            ),
            MetadataDeltaFieldConfig(
                address=0x000FC014,
                name="rollback_version",
                min_delta=0,
                when="marker_written",
            ),
        ]
        md = MetadataDeltaConfig(enabled=True, fields=fields)
        fs = FaultSweepConfig(metadata_delta=md)
        # Check that the config is properly stored.
        self.assertTrue(fs.metadata_delta.enabled)
        self.assertEqual(len(fs.metadata_delta.fields), 2)
        self.assertEqual(fs.metadata_delta.fields[0].name, "boot_count")
        self.assertEqual(fs.metadata_delta.fields[1].when, "marker_written")


class SummaryIntegrationTests(unittest.TestCase):
    """Test that metadata_delta violations show up in sweep summary."""

    def test_metadata_delta_issue_points_in_summary(self):
        from audit_report import summarize_runtime_sweep

        results = [
            {
                "fault_at": 0,
                "fault_injected": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "metadata_delta_violations": [
                    {"finding_category": "boot_count_suppressed"},
                ],
            },
            {
                "fault_at": 1,
                "fault_injected": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
            },
        ]
        summary = summarize_runtime_sweep(results)
        self.assertEqual(summary["metadata_delta_issue_points"], 1)
        self.assertEqual(summary["issue_points"], 1)


@pytest.mark.parametrize("setting,reason", [
    ("mode", "fault_sweep.mode"),
    ("state", "metadata_delta.*evaluation_mode"),
    ("instruction_skip", "metadata_delta.*instruction_skip"),
    ("hook_fault", "metadata_delta.*hook_fault"),
])
def test_metadata_delta_refuses_paths_without_collection(tmp_path, setting, reason):
    import yaml
    from profile_loader import load_profile_raw
    raw = load_profile_raw(ROOT / "examples/phase2_mram_parity/profile_followup.yaml")
    fs = {"mode": "runtime", "evaluation_mode": "execute", "fault_types": ["power_loss"],
          "metadata_delta": {"enabled": True, "fields": [{"address": 0x10100100, "name": "boot_count", "min_delta": 1}]}}
    raw["fault_sweep"] = fs
    if setting == "mode":
        fs["mode"] = "pre_state"
    elif setting == "state":
        fs["evaluation_mode"] = "state"
    elif setting == "instruction_skip":
        fs["fault_types"] = ["instruction_skip"]
        fs["instruction_skip_config"] = {"target_addresses": [{"start": 0x10000000, "end": 0x10000002}]}
    else:
        fs.update(boot_cycles=2, boot_cycle_hook="examples/phase2_mram_parity/hook.py",
                  hook_fault={"enabled": True})
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(raw))
    with pytest.raises(ProfileError, match=reason):
        load_profile(path, repo_root=ROOT)
    fs.update(mode="runtime", evaluation_mode="execute", fault_types=["power_loss"])
    fs.pop("instruction_skip_config", None)
    fs.pop("hook_fault", None)
    path.write_text(yaml.safe_dump(raw))
    loaded = load_profile(path, repo_root=ROOT)
    if setting == "mode":
        from profile_loader import validate_runtime_observation_compat
        loaded.fault_sweep.mode = "pre_state"
        with pytest.raises(ProfileError, match="metadata_delta.*fault_sweep.mode"):
            validate_runtime_observation_compat(loaded)


if __name__ == "__main__":
    unittest.main()

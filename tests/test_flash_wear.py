# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import base64
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

import pytest
import yaml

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

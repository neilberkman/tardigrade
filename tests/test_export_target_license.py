# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from export_repro import export_reproducer  # noqa: E402
from profile_loader import ProfileError, load_profile  # noqa: E402


MRAM_PROFILE = ROOT / "examples/mram_ecc_record_recovery/profile_unhandled.yaml"
DECLARED_PROFILE = ROOT / "examples/erase_before_program/profile.yaml"


def _export_fixture(
    tmp_path: Path,
    *,
    license_expression: str | None = None,
    target_source: dict[str, str] | None = None,
    include_firmware: bool = False,
) -> Path:
    profile_path = MRAM_PROFILE
    profile_data = yaml.safe_load(MRAM_PROFILE.read_text(encoding="utf-8"))
    if target_source is not None or license_expression is not None:
        profile_data["target_source"] = (
            target_source if target_source is not None else {"license": license_expression}
        )
        profile_path = tmp_path / "profile.yaml"
        profile_path.write_text(yaml.safe_dump(profile_data), encoding="utf-8")

    report = {
        "profile": profile_data["name"],
        "profile_path": str(profile_path),
        "verdict": "FAIL",
        "renode_version": "Renode v1.17.1",
        "runtime_sweep_results": [
            {
                "fault_at": 0,
                "fault_requested": 0,
                "fault_type": "w",
                "fault_injected": True,
                "fault_address": "0x10100000",
                "boot_outcome": "no_boot",
                "boot_slot": None,
                "fault_class": "unrecoverable",
            }
        ],
    }
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    bundle = tmp_path / "bundle"
    export_reproducer(
        report=report_path,
        point="0",
        output=bundle,
        include_firmware=include_firmware,
        renode_test="",
        repo_root=ROOT,
    )
    return bundle


def _firmware_metadata(bundle: Path) -> tuple[dict, dict[str, str]]:
    metadata = json.loads(
        (bundle / "state/persistent_state.json").read_text(encoding="utf-8")
    )
    required = {
        entry["path"]: entry["sha256"]
        for entry in metadata["required_firmware"]
    }
    return metadata, required


def test_strict_profile_accepts_target_license_without_revision(tmp_path):
    path = tmp_path / "profile.yaml"
    data = yaml.safe_load(MRAM_PROFILE.read_text())
    data["target_source"] = {"license": "MIT or (Apache-2.0 AND BSD-3-Clause)"}
    path.write_text(yaml.safe_dump(data))

    profile = load_profile(path, strict=True, repo_root=ROOT)
    assert profile.target_source.to_dict() == {
        "license": "MIT OR (Apache-2.0 AND BSD-3-Clause)",
    }


def test_repository_example_declares_permissive_target_license():
    profile = load_profile(DECLARED_PROFILE, strict=True, repo_root=ROOT)
    assert profile.target_source.to_dict() == {"license": "Apache-2.0"}


@pytest.mark.parametrize("expression", [None, 42, "", "MIT AND ()", "MIT OR", "Wrong-1.0"])
def test_strict_profile_rejects_invalid_target_license(tmp_path, expression):
    path = tmp_path / "profile.yaml"
    data = yaml.safe_load(MRAM_PROFILE.read_text())
    data["target_source"] = {"revision": "v1", "license": expression}
    path.write_text(yaml.safe_dump(data))

    with pytest.raises(ProfileError, match=r"target_source\.license: .*SPDX"):
        load_profile(path, strict=True, repo_root=ROOT)


def test_undeclared_license_is_not_redistributable_and_omits_firmware(tmp_path):
    bundle = _export_fixture(tmp_path)
    metadata, required = _firmware_metadata(bundle)

    assert metadata["license"] == {
        "firmware_bundled": False,
        "firmware_inclusion_allowed": True,
        "reason": (
            "Target license was not declared. Set target_source.license in the profile "
            "to the SPDX expression for the target firmware."
        ),
        "redistributable": False,
        "spdx": "NOASSERTION",
    }
    assert list((bundle / "firmware").iterdir()) == []
    assert required == {
        "firmware/firmware_unhandled.elf": hashlib.sha256(
            (ROOT / "examples/mram_ecc_record_recovery/firmware_unhandled.elf").read_bytes()
        ).hexdigest(),
        "firmware/initial_mram.bin": hashlib.sha256(
            (ROOT / "examples/mram_ecc_record_recovery/initial_mram.bin").read_bytes()
        ).hexdigest(),
    }
    readme = (bundle / "README.md").read_text(encoding="utf-8")
    assert "Target License**: `NOASSERTION` (firmware files omitted; supply locally)" in readme
    assert "Target license was not declared" in readme
    assert "target_source.license" in readme
    for path, digest in required.items():
        assert path in readme
        assert digest in readme


def test_explicit_option_bundles_clean_undeclared_firmware(tmp_path):
    bundle = _export_fixture(tmp_path, include_firmware=True)
    metadata, required = _firmware_metadata(bundle)

    assert metadata["license"]["spdx"] == "NOASSERTION"
    assert metadata["license"]["redistributable"] is False
    assert metadata["license"]["firmware_bundled"] is True
    for relative, digest in required.items():
        bundled = bundle / relative
        assert bundled.is_file()
        assert hashlib.sha256(bundled.read_bytes()).hexdigest() == digest
    assert "bundled at explicit request; no redistribution permission asserted" in (
        bundle / "README.md"
    ).read_text(encoding="utf-8")


def test_declared_permissive_license_is_used_when_bundling(tmp_path):
    bundle = _export_fixture(
        tmp_path,
        license_expression="Apache-2.0",
        include_firmware=True,
    )
    metadata, required = _firmware_metadata(bundle)

    assert metadata["license"]["spdx"] == "Apache-2.0"
    assert metadata["license"]["redistributable"] is True
    assert metadata["license"]["firmware_bundled"] is True
    assert all((bundle / relative).is_file() for relative in required)


def test_declared_permissive_license_still_omits_without_option(tmp_path):
    bundle = _export_fixture(tmp_path, license_expression="Apache-2.0")
    metadata, required = _firmware_metadata(bundle)

    assert metadata["license"]["spdx"] == "Apache-2.0"
    assert metadata["license"]["redistributable"] is True
    assert metadata["license"]["firmware_bundled"] is False
    assert list((bundle / "firmware").iterdir()) == []
    assert all(digest for digest in required.values())


def test_nonpermissive_license_without_repository_exports_without_firmware(tmp_path):
    bundle = _export_fixture(
        tmp_path,
        license_expression="GPL-3.0-only",
        include_firmware=True,
    )
    metadata, required = _firmware_metadata(bundle)

    assert metadata["license"]["spdx"] == "GPL-3.0-only"
    assert metadata["license"]["redistributable"] is False
    assert metadata["license"]["firmware_inclusion_allowed"] is False
    assert metadata["license"]["firmware_bundled"] is False
    assert "does not permit binary redistribution" in metadata["license"]["reason"]
    assert "No pinned source build recipe is available" in metadata["license"]["reason"]
    assert list((bundle / "firmware").iterdir()) == []
    assert not (bundle / "fetch_and_build.sh").exists()
    assert all(digest for digest in required.values())


def test_repository_and_revision_do_not_invent_a_build_recipe(tmp_path):
    bundle = _export_fixture(
        tmp_path,
        target_source={
            "name": "example-target",
            "repository": "https://example.invalid/source.git",
            "commit": "0123456789abcdef0123456789abcdef01234567",
            "license": "Apache-2.0",
        },
    )
    _metadata, _required = _firmware_metadata(bundle)

    assert not (bundle / "fetch_and_build.sh").exists()
    assert "--firmware-dir" in (bundle / "README.md").read_text(encoding="utf-8")


def test_recorded_build_failure_lists_local_firmware_requirements(tmp_path):
    bundle = _export_fixture(
        tmp_path,
        target_source={
            "name": "wolfboot",
            "repository": "https://github.com/wolfSSL/wolfBoot.git",
            "commit": "ad8dc62131fc0067a3ab25edc1b7e731397712d4",
            "license": "GPL-3.0-or-later",
        },
    )
    metadata, required = _firmware_metadata(bundle)
    fetch = bundle / "fetch_and_build.sh"
    assert fetch.is_file()
    fetch.write_text("#!/usr/bin/env bash\nexit 9\n", encoding="utf-8")

    failed = subprocess.run(
        ["./run.sh", "--renode", "/not-used"],
        cwd=bundle,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=10,
    )

    assert failed.returncode != 0
    assert "The recorded source build recipe failed" in failed.stdout
    assert "Required firmware files" in failed.stdout
    for path, digest in required.items():
        assert path in failed.stdout
        assert digest in failed.stdout
    assert metadata["license"]["firmware_bundled"] is False
    assert not (bundle / "result.json").exists()

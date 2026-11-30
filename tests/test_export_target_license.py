# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from pathlib import Path
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from profile_loader import ProfileError, load_profile  # noqa: E402


MRAM_PROFILE = ROOT / "examples/mram_ecc_record_recovery/profile_unhandled.yaml"


def test_strict_profile_accepts_target_license_without_revision(tmp_path):
    path = tmp_path / "profile.yaml"
    data = yaml.safe_load(MRAM_PROFILE.read_text())
    data["target_source"] = {"license": "MIT or (Apache-2.0 AND BSD-3-Clause)"}
    path.write_text(yaml.safe_dump(data))

    profile = load_profile(path, strict=True, repo_root=ROOT)
    assert profile.target_source.to_dict() == {
        "license": "MIT OR (Apache-2.0 AND BSD-3-Clause)",
    }


@pytest.mark.parametrize("expression", [None, 42, "", "MIT AND ()", "MIT OR", "Wrong-1.0"])
def test_strict_profile_rejects_invalid_target_license(tmp_path, expression):
    path = tmp_path / "profile.yaml"
    data = yaml.safe_load(MRAM_PROFILE.read_text())
    data["target_source"] = {"revision": "v1", "license": expression}
    path.write_text(yaml.safe_dump(data))

    with pytest.raises(ProfileError, match=r"target_source\.license: .*SPDX"):
        load_profile(path, strict=True, repo_root=ROOT)

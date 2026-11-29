# SPDX-License-Identifier: Apache-2.0
"""Check path resolution from the target generators' written profiles."""

import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from test_tfm_bl2_target_package import _write_synthetic_an521_headers
from profile_loader import load_profile


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "target,output_arg,elf,images",
    [
        (
            "nuttx_nxboot",
            "--output-profile",
            "nxboot-loader.elf",
            {
                "exec": "images/nxboot-primary-v1-h400.img",
                "staging": "images/nxboot-update-v2-h400.img",
            },
        ),
        (
            "tf_m_bl2",
            "--output",
            "bl2.axf",
            {
                "exec": "tfm_s_signed.bin",
                "staging": "tfm_s_staging_signed.bin",
                "tertiary": "tfm_ns_signed.bin",
                "recovery": "tfm_ns_staging_signed.bin",
            },
        ),
        (
            "rustboot",
            "--output",
            "rustboot_nrf52840.elf",
            {"exec": "rustboot_boot_v1.bin", "staging": "rustboot_update_v2.bin"},
        ),
    ],
    ids=["nuttx_nxboot", "tf_m_bl2", "rustboot"],
)
def test_generated_profile_resolves_all_inputs(
    tmp_path, monkeypatch, target, output_arg, elf, images,
):
    build_dir = tmp_path / "artifacts # fixtures" / "build"
    build_dir.mkdir(parents=True)
    (build_dir / elf).write_bytes(
        (ROOT / "examples" / "vulnerable_ota" / "firmware.elf").read_bytes()
    )
    for image in images.values():
        path = build_dir / image
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"image")
    if target == "tf_m_bl2":
        _write_synthetic_an521_headers(build_dir / "partition")
    caller = tmp_path / "caller"
    caller.mkdir()
    monkeypatch.chdir(caller)
    failures = []
    with tempfile.TemporaryDirectory(dir=ROOT, prefix="generated-profile-test-") as repo_dir:
        locations = {
            "inside": build_dir / "profile.yaml",
            "nested": build_dir / "profiles" / "profile.yaml",
            "beside": build_dir.parent / "profile.yaml",
            "unrelated": tmp_path / "elsewhere" / "profile.yaml",
            "repository": Path(repo_dir) / "profile.yaml",
            "shadowed": build_dir / "shadowed.yaml",
        }
        for label, output in locations.items():
            if label == "shadowed":
                (caller / elf).write_bytes(b"wrong ELF")
            subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "targets" / target / "generate_runtime_profile.py"),
                    "--build-dir", str(build_dir),
                    output_arg, str(output),
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=20,
            )
            profile = load_profile(output, repo_root=ROOT)
            assert profile.images.keys() == images.keys()
            firmware = [(profile.bootloader_elf, build_dir / elf)] + [
                (profile.images[slot], build_dir / image) for slot, image in images.items()
            ]
            for value, expected in firmware:
                resolved = Path(profile.resolve_path(ROOT, value))
                if not resolved.is_file() or resolved.resolve() != expected.resolve():
                    failures.append(f"{label}: {value} resolved to {resolved}, expected {expected}")
                if label in {"inside", "nested", "beside"} and Path(value).is_absolute():
                    failures.append(f"{label}: expected a portable path for {value}")
            for value in (
                profile.platform,
                profile.state_probe.script,
                *profile.extra_peripherals,
                *profile.invariant_providers,
            ):
                assert Path(profile.resolve_path(ROOT, value)).is_file(), (label, value)

    assert not failures, "\n".join(failures)

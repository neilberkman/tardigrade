# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Materialize the legacy MRAM reproducer from this repository's fixtures."""

import argparse
from pathlib import Path
import re
import shutil
import subprocess

FIXTURE = Path(__file__).resolve().parent
ROOT = FIXTURE.parents[2]
LEGACY_SOURCE = "f97e7873a9293ed373358f6069446c41dd16fa08:peripherals/NVMemoryController.cs"


def prepare(destination):
    destination.mkdir(parents=True, exist_ok=True)
    for name in ("firmware.elf", "firmware.bin"):
        shutil.copyfile(ROOT / "examples" / "heuristic_mram_trace" / name, destination / name)
    shutil.copyfile(FIXTURE / "profile.yaml", destination / "profile.yaml")
    platform = (ROOT / "platforms" / "cortex_m0_mram.repl").read_text()
    (destination / "platform.repl").write_text(
        platform.replace("Memory.NVMemory", "Memory.LegacyNVMemory")
    )
    legacy = subprocess.check_output(
        ["git", "show", LEGACY_SOURCE], cwd=ROOT, text=True, timeout=15
    )
    imports, memory, _ = re.split(r"(?m)(?=^namespace\s)", legacy, maxsplit=2)
    (destination / "LegacyNVMemory.cs").write_text(
        imports + re.sub(r"\bNVMemory\b", "LegacyNVMemory", memory)
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    prepare(parser.parse_args().destination)

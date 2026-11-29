# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Resolve the write site of traced operations from the current executable.

A write site is the function that asked for the write and that function's
caller. Frames of the flash driver layer are skipped first, so a store whose
writes all pass through one driver routine still separates into the functions
that issued them. Resolution uses the ELF symbol table and the stack bytes
captured with each operation; it needs neither DWARF nor frame pointers.
"""

import json
import sys
from functools import lru_cache
from pathlib import Path

from source_locations import SourceLocations, _strip_clone_suffix


def site_from_frames(frames):
    """Return [writing function, caller] for an innermost-first call chain.

    The chain ends at the first frame without a function name. The writing
    function is the first named frame outside the driver layer, or the
    outermost named frame when every frame is a driver frame. The caller is
    the next named frame, or None when unwinding stopped there. Returns None
    when no frame has a function name.
    """
    named = []
    for frame in frames or ():
        name = _strip_clone_suffix(str(frame.get("function") or ""))
        if not name:
            break
        named.append((name, bool(frame.get("driver"))))
    if not named:
        return None
    position = len(named) - 1
    for index, (_name, driver) in enumerate(named):
        if not driver:
            position = index
            break
    caller = named[position + 1][0] if position + 1 < len(named) else None
    return [named[position][0], caller]


class WriteSites:
    def __init__(self, elf, driver_functions=()):
        self.locations = SourceLocations(elf, elf.parent)
        self.driver_functions = tuple(driver_functions or ())
        _, _, _, _, functions = self.locations.index
        if not functions:
            raise ValueError("the bootloader ELF has no function symbols")

    @lru_cache(maxsize=65536)
    def resolve(self, pc, context):
        if pc is None:
            return None
        frames, _ = self.locations.resolve_call_chain(
            pc, context, driver_functions=self.driver_functions
        )
        return site_from_frames(frames)


def main():
    try:
        drivers = json.loads(sys.argv[2]) if len(sys.argv) > 2 else ()
        source = WriteSites(Path(sys.argv[1]), drivers)
        print(json.dumps({"ready": True}), flush=True)
        for line in sys.stdin:
            operations = json.loads(line)
            print(
                json.dumps({"sites": [source.resolve(pc, context) for pc, context in operations]}),
                flush=True,
            )
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

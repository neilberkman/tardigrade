# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Resolve operation PCs and unwind contexts from the current executable."""

import json
import sys
from bisect import bisect_right
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from elftools.elf.elffile import ELFFile

from source_locations import SourceLocations


def _name(die):
    attribute = die.attributes.get("DW_AT_name")
    if attribute:
        return attribute.value.decode("utf-8", "replace")
    for reference in ("DW_AT_abstract_origin", "DW_AT_specification"):
        if reference in die.attributes:
            return _name(die.get_DIE_from_attribute(reference))
    return None


def _ranges(die, dwarf, cu_base):
    attributes = die.attributes
    low = attributes.get("DW_AT_low_pc")
    high = attributes.get("DW_AT_high_pc")
    if low and high:
        start = low.value & ~1
        end = high.value if high.form == "DW_FORM_addr" else start + high.value
        yield start, end
    elif "DW_AT_ranges" in attributes:
        entries = dwarf.range_lists().get_range_list_at_offset(
            attributes["DW_AT_ranges"].value, cu=die.cu
        )
        for entry in entries:
            if hasattr(entry, "base_address"):
                cu_base = entry.base_address
            else:
                base = 0 if entry.is_absolute else cu_base
                yield base + entry.begin_offset, base + entry.end_offset


class DwarfFunctions:
    def __init__(self, elf_path, source_label="bootloader ELF"):
        changes = defaultdict(lambda: ([], []))
        with elf_path.open("rb") as stream:
            elf = ELFFile(stream)
            if not elf.has_dwarf_info(strict=True):
                if source_label == "bootloader ELF":
                    raise ValueError(
                        "chain corpus requires DWARF function information in the bootloader ELF"
                    )
                raise ValueError(
                    "chain corpus requires DWARF function information in {} '{}'".format(
                        source_label, elf_path
                    )
                )
            dwarf = elf.get_dwarf_info()
            for unit in dwarf.iter_CUs():
                base = unit.get_top_DIE().attributes.get("DW_AT_low_pc")
                for ordinal, die in enumerate(unit.iter_DIEs()):
                    if die.tag not in ("DW_TAG_subprogram", "DW_TAG_inlined_subroutine"):
                        continue
                    if not (name := _name(die)):
                        continue
                    for start, end in _ranges(die, dwarf, base.value if base else 0):
                        if end > start:
                            # The innermost (smallest) executable range comes first.
                            record = (die.tag != "DW_TAG_inlined_subroutine",
                                      end - start, unit.cu_offset, ordinal, name)
                            changes[start][1].append(record)
                            changes[end][0].append(record)
        if not changes:
            if source_label == "bootloader ELF":
                raise ValueError(
                    "chain corpus requires DWARF function ranges in the bootloader ELF"
                )
            raise ValueError(
                "chain corpus requires DWARF function ranges in {} '{}'".format(
                    source_label, elf_path
                )
            )
        self.starts = sorted(changes)
        self.names = []
        active = defaultdict(int)
        for address in self.starts:
            leaves, enters = changes[address]
            for record in leaves:
                active[record] -= 1
                if not active[record]:
                    del active[record]
            for record in enters:
                active[record] += 1
            self.names.append(tuple(dict.fromkeys(record[-1] for record in sorted(active))))

    def at(self, pc):
        index = bisect_right(self.starts, int(str(pc), 0) & ~1) - 1
        return self.names[index] if index >= 0 else ()


class OperationNames:
    def __init__(self, elf, source_label="bootloader ELF"):
        self.functions = DwarfFunctions(elf, source_label=source_label)
        self.locations = SourceLocations(elf, elf.parent)

    @lru_cache(maxsize=16384)
    def resolve(self, pc, context):
        if pc is None or not self.functions.at(pc):
            return ()
        frames, _ = self.locations.resolve_call_chain(pc, context)
        names = []
        for frame in frames:
            names.extend(self.functions.at(frame["pc"]))
        return names


def main():
    try:
        source = OperationNames(
            Path(sys.argv[1]),
            source_label=(sys.argv[2] if len(sys.argv) > 2 else "bootloader ELF"),
        )
        print(json.dumps({"ready": True}), flush=True)
        for line in sys.stdin:
            operations = json.loads(line)
            print(json.dumps({"frames": [source.resolve(*operation) for operation in operations]}),
                  flush=True)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

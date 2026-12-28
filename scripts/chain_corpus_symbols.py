# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Resolve operation PCs and unwind contexts from the current executable."""

import base64
import hashlib
import io
import json
import struct
import sys
from bisect import bisect_right
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.common.exceptions import ELFError

from recovery_symbols import RecoverySymbols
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


def prepare_recovery_symbols(elf_path, *, require_dwarf=False, require_sites=False):
    """Read and validate an immutable recovery lookup input on the host."""
    path = Path(elf_path)
    try:
        contents = path.read_bytes()
        # Configured searches refuse unreadable input before any launch.
        ELFFile(io.BytesIO(contents))
        table = _prepare_recovery_symbols(
            str(path.resolve()), hashlib.sha256(contents).hexdigest(), require_dwarf
        )
        if require_sites and not table['functions']:
            raise ValueError("ELF has no function symbols for write sites")
        return table
    except (OSError, ELFError, ValueError, TypeError, KeyError, IndexError, struct.error) as exc:
        raise ValueError("cannot prepare recovery functions from ELF '{}': {}".format(path, exc)) from exc


@lru_cache(maxsize=16)
def _prepare_recovery_symbols(path, digest, require_dwarf):
    path = Path(path)
    dwarf = DwarfFunctions(path) if require_dwarf else None
    locations = SourceLocations(path, path.parent)
    _, ranges, _, _, functions = locations.index
    lines = []
    for start, end, source, line, is_code in ranges:
        if source.is_relative_to(locations.root):
            source = source.relative_to(locations.root)
        elif source.is_absolute():
            source = Path(source.name)
        lines.append([start, end, str(source), line, is_code])
    _, entries, _, exidx, segments, _, units = locations.unwind_index
    cfi = []
    for start, end, ra_reg, rows in entries:
        encoded = []
        for row in rows:
            cfa = row.get('cfa')
            encoded.append({
                'pc': row['pc'],
                'cfa': ([getattr(cfa, 'reg', None), getattr(cfa, 'offset', None)]
                        if cfa is not None else None),
                'registers': [[reg, getattr(rule, 'type', None), getattr(rule, 'arg', None)]
                              for reg, rule in row.items() if isinstance(reg, int)],
            })
        cfi.append([start, end, ra_reg, encoded])
    return {
        'format': 'tardigrade-recovery-symbols-v1', 'elf_sha256': digest,
        'functions': functions, 'lines': lines, 'cfi': cfi, 'exidx': exidx,
        'code': [[start, end, base64.b64encode(data).decode('ascii')]
                 for start, end, data in segments],
        'cu_ranges': units,
        'dwarf': {'starts': dwarf.starts, 'names': dwarf.names} if dwarf else None,
    }


class OperationNames:
    def __init__(self, elf):
        self.symbols = RecoverySymbols(prepare_recovery_symbols(elf, require_dwarf=True))

    @lru_cache(maxsize=16384)
    def resolve(self, pc, context):
        return self.symbols.resolve_names(pc, context)


def main():
    try:
        prepare_recovery_symbols(Path(sys.argv[1]), require_dwarf=True)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

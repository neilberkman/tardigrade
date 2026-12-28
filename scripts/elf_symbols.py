# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Read the symbol inputs shared by host tools and the emulator."""

from __future__ import annotations

import fnmatch
import hashlib
import io
from pathlib import Path
import re
import struct

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection


class SymbolError(ValueError):
    """A symbol source cannot satisfy a lookup."""


def read_elf_symbols(path, *, contents=None):
    """Return defined symbols, retaining sizes, sections and nm-style kinds."""
    path = Path(path)
    try:
        data = path.read_bytes() if contents is None else contents
        elf = ELFFile(io.BytesIO(data))
        table = elf.get_section_by_name('.symtab')
        if table is None:
            table = elf.get_section_by_name('.dynsym')
        if not isinstance(table, SymbolTableSection):
            raise ValueError('ELF has no symbol table (.symtab or .dynsym)')
        symbols = []
        for symbol in table.iter_symbols():
            name = symbol.name
            section_index = symbol['st_shndx']
            typ = symbol['st_info']['type']
            bind = symbol['st_info']['bind']
            if (not name or section_index == 'SHN_UNDEF'
                    or typ in ('STT_FILE', 'STT_SECTION')
                    or (elf['e_machine'] in ('EM_ARM', 'EM_AARCH64')
                        and re.fullmatch(r'\$[adtx](?:\..*)?', name))):
                continue
            raw_address = int(symbol['st_value'])
            address = raw_address & ~1 if typ == 'STT_FUNC' else raw_address
            if bind == 'STB_WEAK':
                kind = 'V' if typ == 'STT_OBJECT' else 'W'
            elif section_index == 'SHN_ABS':
                kind = 'A'
            elif section_index == 'SHN_COMMON':
                kind = 'C'
            elif isinstance(section_index, int):
                section = elf.get_section(section_index)
                flags = int(section['sh_flags'])
                if flags & 4:
                    kind = 'T'
                elif section['sh_type'] == 'SHT_NOBITS':
                    kind = 'B'
                elif flags & 2:
                    kind = 'D' if flags & 1 else 'R'
                else:
                    kind = '?' if flags & 1 else 'N'
            else:
                kind = '?'
            if bind == 'STB_LOCAL':
                kind = kind.lower()
            symbols.append(dict(name=name, address=address, raw_address=raw_address,
                                size=int(symbol['st_size']), kind=kind,
                                type=typ, section=section_index))
        return dict(path=str(path), sha256=hashlib.sha256(data).hexdigest(), symbols=symbols)
    except (OSError, ValueError, TypeError, KeyError, IndexError, ELFError, struct.error) as exc:
        raise SymbolError("cannot read ELF symbols from '{}': {}".format(path, exc)) from exc


def symbol_source(path):
    """Defer invalid-source refusal until a dynamically chosen name is known."""
    try:
        return read_elf_symbols(path)
    except SymbolError as exc:
        return dict(path=str(path), error=str(exc))


def symbol_addresses(source, query, *, glob=True):
    if source.get('error'):
        raise SymbolError("symbol {!r}: {}".format(query, source['error']))
    return sorted({s['address'] for s in source['symbols']
                   if s['name'] == query or (glob and fnmatch.fnmatchcase(s['name'], query))})


def resolve_symbol_names(sources, names):
    """Resolve every query from the first matching source, refusing omissions."""
    result = {}
    for name in names:
        for source in sources:
            addresses = symbol_addresses(source, name)
            if addresses:
                result[name] = addresses
                break
        else:
            raise SymbolError("symbol {!r} was not found in ELF sources: {}".format(
                name, ', '.join(source['path'] for source in sources)))
    return result


def address_table(path):
    source = read_elf_symbols(path)
    result = {}
    for symbol in source['symbols']:
        result.setdefault(symbol['name'], set()).add(symbol['address'])
    return {name: sorted(values) for name, values in result.items()}


def _variable_key(name):
    return ''.join(ch for ch in str(name).lower() if ch != '_' and not ch.isspace())


def runtime_symbol_sources(variables, *, base_dir=None):
    """Use effective Robot inputs, including command-line path overrides."""
    variables = {_variable_key(key): value for key, value in variables.items()}
    sources = {}
    for role in ('symbols', 'bootloader', 'firmware'):
        path = variables.get(role + 'elf')
        if path:
            source_path = Path(path)
            if base_dir is not None:
                source_path = Path(base_dir).resolve() / source_path
            sources[role] = symbol_source(source_path)
    return sources


def encode_runtime_symbol_sources(bootloader_elf, symbols_elf='', firmware_elf=''):
    """Prepare data for a Robot suite launched directly on the host."""
    import base64
    import json
    sources = runtime_symbol_sources(dict(BOOTLOADER_ELF=bootloader_elf,
                                         SYMBOLS_ELF=symbols_elf, FIRMWARE_ELF=firmware_elf))
    return base64.b64encode(json.dumps(sources, sort_keys=True).encode('utf-8')).decode('ascii')

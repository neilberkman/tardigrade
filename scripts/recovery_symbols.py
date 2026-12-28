# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Resolve recovery-search names from prepared data, including in IronPython."""

import base64
from bisect import bisect_right

from call_unwind import CallUnwinder, _strip_clone_suffix


def site_from_frames(frames):
    """Return the writing function and caller after skipping driver frames."""
    named = []
    for frame in frames or ():
        name = _strip_clone_suffix(u'{}'.format(frame.get('function') or ''))
        if not name:
            break
        named.append((name, bool(frame.get('driver'))))
    if not named:
        return None
    position = len(named) - 1
    for index, (_name, driver) in enumerate(named):
        if not driver:
            position = index
            break
    caller = named[position + 1][0] if position + 1 < len(named) else None
    return [named[position][0], caller]


class _Rule:
    def __init__(self, **values):
        self.__dict__.update(values)


class RecoverySymbols(CallUnwinder):
    def __init__(self, table):
        if table.get('format') != 'tardigrade-recovery-symbols-v1':
            raise ValueError('unsupported recovery symbol table format')
        self.table = table
        functions = table['functions']
        lines = table['lines']
        self.index = ([r[0] for r in lines], lines, {},
                      [f[0] for f in functions], functions)
        cfi = []
        for start, end, ra_reg, rows in table['cfi']:
            decoded = []
            for row in rows:
                item = {'pc': row['pc']}
                if row['cfa'] is not None:
                    reg, offset = row['cfa']
                    item['cfa'] = _Rule(reg=reg, offset=offset)
                for reg, typ, arg in row['registers']:
                    item[reg] = _Rule(type=typ, arg=arg)
                decoded.append(item)
            cfi.append((start, end, ra_reg, decoded))
        exidx = table['exidx']
        code = [(start, end, base64.b64decode(data))
                for start, end, data in table['code']]
        units = table['cu_ranges']
        self.unwind_index = ([e[0] for e in cfi], cfi,
                             [e[0] for e in exidx], exidx, code,
                             [c[0] for c in units], units)

    def resolve_pc(self, value):
        if value is None or isinstance(value, bool):
            return None
        try:
            pc = int(str(value), 0)
        except ValueError:
            return None
        if not 0 <= pc <= 0xFFFFFFFFFFFFFFFF:
            return None
        result = {'pc': '0x{:08X}'.format(pc), 'resolution': 'address_only'}
        starts, lines, _, function_starts, functions = self.index
        index = bisect_right(function_starts, pc) - 1
        if index >= 0:
            start, end, name = functions[index]
            if start <= pc < end:
                result.update(function=name, resolution='symbol_table')
        index = bisect_right(starts, pc) - 1
        if index >= 0:
            _, end, path, line, is_code = lines[index]
            if pc < end and is_code:
                result.update(file=path, line=line, resolution='dwarf')
        return result

    def function_names(self, pc):
        dwarf = self.table.get('dwarf')
        if dwarf is None:
            raise ValueError('recovery chain keys require DWARF function data')
        index = bisect_right(dwarf['starts'], int(str(pc), 0) & ~1) - 1
        return dwarf['names'][index] if index >= 0 else ()

    def resolve_names(self, pc, context):
        if pc is None or not self.function_names(pc):
            return []
        frames, _ = self.resolve_call_chain(pc, context)
        names = []
        for frame in frames:
            names.extend(self.function_names(frame['pc']))
        return names

    def resolve_site(self, pc, context, driver_functions=()):
        if pc is None:
            return None
        frames, _ = self.resolve_call_chain(pc, context, driver_functions)
        return site_from_frames(frames)

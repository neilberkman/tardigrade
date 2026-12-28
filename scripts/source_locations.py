# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Resolve observed addresses in the matching executable."""

from __future__ import annotations

from bisect import bisect_right
import fnmatch
from functools import cached_property
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import tempfile
from urllib.parse import quote

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from call_unwind import CallUnwinder, _strip_clone_suffix


def _sign_extend_31(val: int) -> int:
    val &= 0x7FFFFFFF
    return val - 0x80000000 if (val & 0x40000000) else val


_DWARF_INDEX_CACHE_VERSION = 1
_DWARF_INDEX_MEM_CACHE: dict[tuple[str, str], tuple] = {}


def _default_dwarf_cache_dir() -> Path:
    xdg_cache = os.environ.get("XDG_CACHE_HOME", "").strip()
    base = Path(xdg_cache).expanduser() if xdg_cache else (Path.home() / ".cache")
    return base / "tardigrade" / "dwarf_index"


def _elf_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class SourceLocations(CallUnwinder):
    def __init__(self, elf, root, cache_dir=None, *, input_entries=()):
        self.input_entries = input_entries
        self.elf = Path(elf) if elf is not None else None
        self.root = Path(root).resolve()
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None

    def _effective_cache_dir(self) -> Path:
        return self.cache_dir if self.cache_dir is not None else _default_dwarf_cache_dir()

    def _resolve_cached_source_path(self, raw_path: str, rel_name: str) -> Path:
        path = Path(raw_path)
        if (
            self.elf is not None
            and rel_name
            and not path.is_file()
            and (self.elf.parent / rel_name).is_file()
        ):
            return self.elf.parent / rel_name
        return path

    def _load_disk_cache(self, digest: str):
        cache_file = self._effective_cache_dir() / f"dwarf-v{_DWARF_INDEX_CACHE_VERSION}-{digest}.json"
        if not cache_file.is_file():
            return None
        try:
            payload = json.loads(cache_file.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return None
        if (
            not isinstance(payload, dict)
            or payload.get("version") != _DWARF_INDEX_CACHE_VERSION
            or payload.get("elf_sha256") != digest
        ):
            return None
        raw_ranges = payload.get("ranges")
        symbols = payload.get("symbols")
        raw_functions = payload.get("functions")
        if (
            not isinstance(raw_ranges, list)
            or not isinstance(symbols, dict)
            or not isinstance(raw_functions, list)
        ):
            return None
        ranges = [
            (
                int(item[0]),
                int(item[1]),
                self._resolve_cached_source_path(str(item[2]), str(item[3])),
                int(item[4]),
                bool(item[5]),
            )
            for item in raw_ranges
        ]
        functions = [(int(item[0]), int(item[1]), str(item[2])) for item in raw_functions]
        clean_symbols = {str(k): int(v) for k, v in symbols.items()}
        return (
            [r[0] for r in ranges],
            ranges,
            clean_symbols,
            [f[0] for f in functions],
            functions,
        )

    def _save_disk_cache(self, digest: str, raw_ranges, symbols, functions) -> None:
        cache_dir = self._effective_cache_dir()
        cache_file = cache_dir / f"dwarf-v{_DWARF_INDEX_CACHE_VERSION}-{digest}.json"
        payload = {
            "version": _DWARF_INDEX_CACHE_VERSION,
            "elf_sha256": digest,
            "ranges": raw_ranges,
            "symbols": symbols,
            "functions": [[start, end, name] for start, end, name in functions],
        }
        tmp_path = None
        try:
            cache_dir.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{cache_file.name}.",
                suffix=".tmp",
                dir=str(cache_dir),
            )
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, separators=(",", ":"))
            os.replace(tmp_path, cache_file)
            tmp_path = None
        except OSError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    @cached_property
    def index(self):
        ranges = []
        raw_ranges = []
        symbols = {}
        functions = []
        if self.elf and self.elf.is_file():
            digest = None
            parent_key = str(self.elf.parent.resolve())
            try:
                digest = _elf_sha256(self.elf)
            except OSError:
                digest = None
            if self.input_entries:
                from input_digests import check_pinned_file
                check_pinned_file(self.input_entries, self.elf, actual=digest)
            if digest is not None:
                mem_hit = _DWARF_INDEX_MEM_CACHE.get((digest, parent_key))
                if mem_hit is not None:
                    return mem_hit
                disk_hit = self._load_disk_cache(digest)
                if disk_hit is not None:
                    _DWARF_INDEX_MEM_CACHE[(digest, parent_key)] = disk_hit
                    return disk_hit
            try:
                with self.elf.open("rb") as stream:
                    elf = ELFFile(stream)
                    thumb = elf["e_machine"] == "EM_ARM"
                    objects = {}
                    table = elf.get_section_by_name(".symtab")
                    if table:
                        for symbol in table.iter_symbols():
                            start, size = symbol["st_value"], symbol["st_size"]
                            kind = symbol["st_info"]["type"]
                            if kind == "STT_FUNC" and symbol["st_shndx"] != "SHN_UNDEF":
                                symbols[symbol.name] = start
                                if thumb:
                                    start &= ~1
                                if size:
                                    functions.append((start, start + size, symbol.name))
                            elif kind == "STT_OBJECT" and start and size:
                                objects[symbol.name] = (start, size)
                    if elf.has_dwarf_info() and elf.get_section_by_name(".debug_line"):
                        raw_entries = sorted(self._line_ranges_raw(elf.get_dwarf_info(), objects))
                        raw_ranges = [
                            [start, end, raw_path, rel_name, line, is_code]
                            for start, end, raw_path, rel_name, line, is_code in raw_entries
                        ]
                        ranges = [
                            (
                                start,
                                end,
                                self._resolve_cached_source_path(raw_path, rel_name),
                                line,
                                is_code,
                            )
                            for start, end, raw_path, rel_name, line, is_code in raw_entries
                        ]
            except (ELFError, OSError):
                digest = None
            functions.sort()
            result = ([r[0] for r in ranges], ranges, symbols, [f[0] for f in functions], functions)
            if digest is not None:
                self._save_disk_cache(digest, raw_ranges, symbols, functions)
                _DWARF_INDEX_MEM_CACHE[(digest, parent_key)] = result
            return result
        functions.sort()
        return [r[0] for r in ranges], ranges, symbols, [f[0] for f in functions], functions

    def resolve_pc(self, value):
        """Return observed PC, source, and the evidence used for resolution."""
        if value is None or isinstance(value, bool):
            return None
        try:
            pc = int(str(value), 0)
        except ValueError:
            return None
        if not 0 <= pc <= 0xFFFFFFFFFFFFFFFF:
            return None
        result = {"pc": f"0x{pc:08X}", "resolution": "address_only"}
        starts, ranges, _, function_starts, functions = self.index
        # Executable PC samples are instruction addresses. ELF Thumb symbols
        # were normalized when building the function index.
        index = bisect_right(function_starts, pc) - 1
        if index >= 0:
            start, end, name = functions[index]
            if start <= pc < end:
                result.update(function=name, resolution="symbol_table")
        index = bisect_right(starts, pc) - 1
        if index >= 0:
            _, end, path, line, is_code = ranges[index]
            if pc < end and is_code:
                if path.is_relative_to(self.root):
                    path = path.relative_to(self.root)
                elif path.is_absolute():
                    path = Path(path.name)
                result.update(file=str(path), line=line, resolution="dwarf")
        return result

    @staticmethod
    def _merge_inclusive_ranges(spans):
        if not spans:
            return []
        ordered = sorted((int(s), int(e)) for s, e in spans)
        merged = [ordered[0]]
        for start, end in ordered[1:]:
            prev_start, prev_end = merged[-1]
            if start <= prev_end + 1:
                merged[-1] = (prev_start, max(prev_end, end))
            else:
                merged.append((start, end))
        return merged

    def resolve_symbol_ranges(self, symbol_name):
        """Return merged inclusive instruction address ranges for a function symbol."""
        name = str(symbol_name or "").strip()
        if not name:
            return []
        _, _, symbols, _, functions = self.index
        exact = [
            (start, max(start, end - 1))
            for start, end, fn_name in functions
            if fn_name == name
        ]
        if exact:
            return self._merge_inclusive_ranges(exact)
        clone = [
            (start, max(start, end - 1))
            for start, end, fn_name in functions
            if _strip_clone_suffix(fn_name) == name
        ]
        if clone:
            return self._merge_inclusive_ranges(clone)
        if name in symbols:
            addr = int(symbols[name]) & ~1
            return [(addr, addr)]
        return []

    def resolve_file_line_ranges(self, file_spec, line):
        """Return merged inclusive instruction address ranges for DWARF file:line."""
        target = str(file_spec or "").strip().replace("\\", "/")
        if not target or isinstance(line, bool) or not isinstance(line, int) or line < 1:
            return []
        _, ranges, _, _, _ = self.index
        has_sep = "/" in target
        target_norm = target.lstrip("./")
        exact_matches = []
        suffix_matches = []
        basename_matches = []
        for low, high_excl, raw_path, ln, is_code in ranges:
            if not is_code or int(ln) != line:
                continue
            p_str = str(raw_path).replace("\\", "/")
            rel_str = None
            try:
                if raw_path.is_relative_to(self.root):
                    rel_str = str(raw_path.relative_to(self.root)).replace("\\", "/")
            except Exception:
                rel_str = None
            inclusive = (int(low), max(int(low), int(high_excl) - 1))
            if rel_str is not None and rel_str == target_norm:
                exact_matches.append(inclusive)
            elif p_str == target or p_str == target_norm:
                exact_matches.append(inclusive)
            elif has_sep and (p_str.endswith("/" + target_norm) or (rel_str is not None and rel_str.endswith("/" + target_norm))):
                suffix_matches.append(inclusive)
            elif not has_sep and raw_path.name == target_norm:
                basename_matches.append(inclusive)
        chosen = exact_matches or suffix_matches or basename_matches
        return self._merge_inclusive_ranges(chosen)

    @cached_property
    def unwind_index(self):
        cfi_entries = []
        exidx_entries = []
        code_segments = []
        cu_ranges = []
        if self.elf and self.elf.is_file():
            if self.input_entries:
                from input_digests import check_pinned_file
                check_pinned_file(self.input_entries, self.elf)
            try:
                with self.elf.open("rb") as stream:
                    elf = ELFFile(stream)
                    for sec in elf.iter_sections():
                        sh_flags = int(sec["sh_flags"] or 0)
                        sh_addr = int(sec["sh_addr"] or 0)
                        sh_size = int(sec["sh_size"] or 0)
                        if (sh_flags & 0x4) and sh_size > 0 and sec["sh_type"] != "SHT_NOBITS":
                            try:
                                data = sec.data()
                                if data:
                                    code_segments.append((sh_addr, sh_addr + len(data), data))
                            except Exception:
                                pass
                    if not code_segments:
                        for seg in elf.iter_segments():
                            if seg["p_type"] == "PT_LOAD" and int(seg["p_filesz"] or 0) > 0:
                                try:
                                    vaddr = int(seg["p_vaddr"])
                                    data = seg.data()
                                    if data:
                                        code_segments.append((vaddr, vaddr + len(data), data))
                                except Exception:
                                    pass
                    if elf.has_dwarf_info():
                        dwarf = elf.get_dwarf_info()
                        for entries_fn in (
                            (dwarf.CFI_entries if dwarf.has_CFI() else None),
                            (dwarf.EH_CFI_entries if dwarf.has_EH_CFI() else None),
                        ):
                            if entries_fn is None:
                                continue
                            try:
                                for entry in entries_fn():
                                    if not hasattr(entry, "header") or "initial_location" not in entry.header:
                                        continue
                                    start = int(entry["initial_location"]) & ~1
                                    end = start + int(entry["address_range"])
                                    if end <= start:
                                        continue
                                    ra_reg = int(entry.cie["return_address_register"])
                                    table = list(entry.get_decoded().table)
                                    cfi_entries.append((start, end, ra_reg, table))
                            except Exception:
                                pass
                        try:
                            for unit in dwarf.iter_CUs():
                                top = unit.get_top_DIE()
                                name_attr = top.attributes.get("DW_AT_name")
                                if not name_attr:
                                    continue
                                cu_name = os.fsdecode(name_attr.value)
                                low_attr = top.attributes.get("DW_AT_low_pc")
                                high_attr = top.attributes.get("DW_AT_high_pc")
                                if low_attr and high_attr:
                                    low = int(low_attr.value) & ~1
                                    high = int(high_attr.value)
                                    if high_attr.form != "DW_FORM_addr":
                                        high = low + high
                                    if high > low:
                                        cu_ranges.append((low, high, cu_name))
                        except Exception:
                            pass
                    exidx_sec = elf.get_section_by_name(".ARM.exidx")
                    if exidx_sec and int(exidx_sec["sh_size"] or 0) >= 8:
                        raw = exidx_sec.data()
                        base_addr = int(exidx_sec["sh_addr"] or 0)
                        parsed = []
                        has_real = False
                        for off in range(0, len(raw) - 7, 8):
                            w0, w1 = struct.unpack_from("<II", raw, off)
                            fn_start = ((base_addr + off + _sign_extend_31(w0)) & 0xFFFFFFFF) & ~1
                            parsed.append((fn_start, w1))
                            if w1 != 1 and (w1 & 0x80000000) != 0:
                                has_real = True
                        if has_real:
                            parsed.sort()
                            for i, (fn_start, w1) in enumerate(parsed):
                                fn_end = parsed[i + 1][0] if i + 1 < len(parsed) else fn_start + 0x10000
                                if w1 != 1 and (w1 & 0x80000000) != 0 and fn_end > fn_start:
                                    opcodes = ((w1 >> 16) & 0xFF, (w1 >> 8) & 0xFF, w1 & 0xFF)
                                    exidx_entries.append((fn_start, fn_end, opcodes))
            except (ELFError, OSError):
                pass
        cfi_entries.sort(key=lambda item: item[0])
        exidx_entries.sort(key=lambda item: item[0])
        code_segments.sort(key=lambda item: item[0])
        cu_ranges.sort(key=lambda item: item[0])
        return (
            [e[0] for e in cfi_entries], cfi_entries,
            [e[0] for e in exidx_entries], exidx_entries,
            code_segments,
            [c[0] for c in cu_ranges], cu_ranges,
        )


    def _line_ranges_raw(self, dwarf, objects=()):
        for unit in dwarf.iter_CUs():
            program = dwarf.line_program_for_CU(unit)
            if program is None:
                continue
            attribute = unit.get_top_DIE().attributes.get("DW_AT_comp_dir")
            directory = Path(os.fsdecode(attribute.value)) if attribute else Path(".")
            previous = None
            files = {}
            base = 0 if program["version"] >= 5 else 1

            def source_file_spec(file_id):
                if file_id not in files:
                    file = program["file_entry"][file_id - base]
                    folder = directory
                    if file.dir_index >= base:
                        folder /= os.fsdecode(program["include_directory"][file.dir_index - base])
                    name = Path(os.fsdecode(file.name))
                    raw_path = str(folder / name)
                    rel_name = "" if name.is_absolute() else str(name)
                    files[file_id] = (raw_path, rel_name)
                return files[file_id]

            for entry in program.get_entries():
                state = entry.state
                if state is None:
                    continue
                if previous and previous.line and previous.address < state.address:
                    raw_path, rel_name = source_file_spec(previous.file)
                    yield previous.address, state.address, raw_path, rel_name, previous.line, True
                previous = None if state.end_sequence else state
            for die in (unit.iter_DIEs() if objects else ()):
                attrs = die.attributes
                name = os.fsdecode(attrs["DW_AT_name"].value) if "DW_AT_name" in attrs else None
                if (die.tag == "DW_TAG_variable" and name in objects
                        and "DW_AT_decl_file" in attrs and "DW_AT_decl_line" in attrs):
                    start, size = objects[name]
                    raw_path, rel_name = source_file_spec(attrs["DW_AT_decl_file"].value)
                    yield start, start + size, raw_path, rel_name, attrs["DW_AT_decl_line"].value, False

    def _line_ranges(self, dwarf, objects=()):
        for start, end, raw_path, rel_name, line, is_code in self._line_ranges_raw(dwarf, objects):
            yield start, end, self._resolve_cached_source_path(raw_path, rel_name), line, is_code

    def lookup(self, row):
        signals = row.get("signals") or {}
        rc = row.get("rc_injection") or signals.get("rc_injection") or {}
        starts, ranges, symbols, _, _ = self.index
        candidates = (signals.get("skip_address"), row.get("fault_pc"), row.get("firmware_address"),
                      symbols.get(rc.get("applied_symbol") or row.get("firmware_symbol") or row.get("symbol")
                                  or signals.get("rc_injection_symbol")), rc.get("applied_return_address"),
                      row.get("fault_address"), signals.get("pc"), row.get("pc"),
                      signals.get("vector_reset"), signals.get("vector_base"))
        for value in candidates:
            if value is None:
                continue
            try:
                address = int(str(value), 0)
            except ValueError:
                continue
            for probe in (address, address & ~1):
                index = bisect_right(starts, probe) - 1
                if index >= 0:
                    _, end, path, line, _ = ranges[index]
                    if probe < end:
                        return self.uri(path), line
        return None

    def uri(self, path):
        path = Path(path)
        if path.is_absolute():
            try:
                path = path.relative_to(self.root)
            except ValueError:
                return path.as_uri()
        return quote(path.as_posix(), safe="/")

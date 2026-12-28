#!/usr/bin/env python3
"""Lightweight Renode ``.repl`` parser for pre-flight profile validation.

Parses peripheral declarations, ``using`` chains, sysbus memory regions, and
fault-backend capabilities without launching Renode.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import AbstractSet, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from peripheral_sources import strip_repl_comments
from fault_types import (
    WRITE_FAULT_MODES_BY_MODEL, ERASE_FAULT_MODES_BY_MODEL, READ_FAULT_MODELS,
    BUNDLED_STORAGE_MODELS,
)

_REPL_USING_RE = re.compile(r'^\s*using\s+"([^"]+)"\s*$')
_DECL_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z_][A-Za-z0-9_.]*)?\s*(?:@(.*))?$"
)
_PROP_RE = re.compile(r"^\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$")
_INT_LIT = r"(?:0[xX][0-9A-Fa-f_]+|\d[\d_]*)"
_SYSBUS_ANGLE_REL_RE = re.compile(
    rf"^sysbus\s+<\s*({_INT_LIT})\s*,\s*\+\s*({_INT_LIT})\s*>$"
)
_SYSBUS_ANGLE_ABS_RE = re.compile(
    rf"^sysbus\s+<\s*({_INT_LIT})\s*,\s*({_INT_LIT})\s*>$"
)
_SYSBUS_ADDR_RE = re.compile(rf"^sysbus\s+({_INT_LIT})\s*$")
_BUS_REG_RE = re.compile(
    r"^sysbus\s+new\s+[A-Za-z0-9_.]*(BusRangeRegistration|BusMultiRegistration|BusPointRegistration)\s*\{(.*)\}\s*$",
    re.DOTALL,
)
_EXTRA_FAULT_CLASS_RE = re.compile(r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::([^{]+))?")

SUPPORTED_FLASH_BACKEND_TYPES: frozenset[str] = frozenset(
    {
        "An521NvmInterceptor",
        "CFIFlash",
        "CustomMemoryFaultTracker",
        "GenericNvmController",
        "I2CEEPROM",
        "MappedMRAMTracker",
        "NRF52NVMC",
        "NVMemory",
        "NVMemoryController",
        "SPINORFlash",
        "STM32F1FlashController",
        "STM32F4FastFlash",
        "STM32F4FlashController",
        "STM32F4FlashInterceptor",
        "STM32H7FastFlash",
        "STM32H7FlashController",
        "STM32L4FlashController",
    }
)

MEMORY_PERIPHERAL_TYPES: frozenset[str] = frozenset(
    {
        "MappedMemory",
        "ArrayMemory",
        "NVMemory",
        "CFIFlash",
        "SPINORFlash",
        "I2CEEPROM",
        "OTPMemory",
        "An521NvmInterceptor",
        "STM32F4FlashInterceptor",
        "CustomMemoryFaultTracker",
    }
)

ERASE_CAPABLE_BACKEND_TYPES: frozenset[str] = frozenset(
    {
        "An521NvmInterceptor",
        "CFIFlash",
        "CustomMemoryFaultTracker",
        "GenericNvmController",
        "I2CEEPROM",
        "MappedMRAMTracker",
        "NRF52NVMC",
        "NVMemoryController",
        "SPINORFlash",
        "STM32F1FlashController",
        "STM32F4FastFlash",
        "STM32F4FlashController",
        "STM32F4FlashInterceptor",
        "STM32H7FastFlash",
        "STM32H7FlashController",
        "STM32L4FlashController",
    }
)



def resolve_storage_model(parsed: "ParsedPlatformRepl", name: str) -> "ReplPeripheral":
    """Resolve a selected backend through aliases and separate NVM controllers."""
    visited: Set[str] = set()
    while True:
        name = name.removeprefix("sysbus.")
        if name in visited:
            raise ValueError("cyclic storage reference at {!r}".format(name))
        visited.add(name)
        peripheral = parsed.peripherals.get(name)
        if peripheral is None:
            raise ValueError("peripheral {!r} is not declared".format(name))
        reference = peripheral.properties.get("aliastarget") if peripheral.short_type == "NVMemory" else None
        if peripheral.short_type in {"GenericNvmController", "NVMemoryController"}:
            reference = peripheral.properties.get("nvm")
            if not reference:
                raise ValueError("{} {!r} has no Nvm reference".format(peripheral.short_type, name))
        if not reference:
            return peripheral
        name = reference.strip()


@dataclass(frozen=True)
class ReplPeripheral:
    name: str
    type_name: str
    registrations: Tuple[Tuple[int, Optional[int]], ...]
    properties: Mapping[str, str]

    @property
    def short_type(self) -> str:
        return self.type_name.rsplit(".", 1)[-1] if self.type_name else ""


@dataclass(frozen=True)
class ParsedPlatformRepl:
    files: Tuple[Path, ...]
    peripherals: Mapping[str, ReplPeripheral]
    memory_regions: Tuple[Tuple[int, int], ...]
    unresolved_usings: Tuple[str, ...] = ()
    # Bus addresses of peripherals whose extent this parser cannot read: a
    # model it has no entry for, registered at one address with no size.
    unsized_registration_bases: Tuple[int, ...] = ()

    @property
    def has_unresolved_using(self) -> bool:
        return bool(self.unresolved_usings)

    def peripherals_of_types(self, short_types: AbstractSet[str]) -> List[ReplPeripheral]:
        return [
            p for p in self.peripherals.values() if p.short_type in short_types
        ]

    def has_peripheral_type(self, short_types: AbstractSet[str]) -> bool:
        return any(p.short_type in short_types for p in self.peripherals.values())

    def covers_range(self, base: int, size: int) -> bool:
        if size <= 0:
            return True
        end = base + size
        for reg_start, reg_end in self.memory_regions:
            if reg_start <= base and end <= reg_end:
                return True
        # The nearest peripheral registered at or below the range may contain
        # it when its extent cannot be read. A sized region that starts between
        # the two rules that out.
        below = [addr for addr in self.unsized_registration_bases if addr <= base]
        if not below:
            return False
        nearest = max(below)
        return not any(
            nearest < reg_start <= base for reg_start, _reg_end in self.memory_regions
        )


def _parse_int_literal(text: Optional[str]) -> Optional[int]:
    if text is None:
        return None
    raw = text.strip().rstrip(";").strip()
    if not raw:
        return None
    try:
        return int(raw.replace("_", ""), 0)
    except ValueError:
        return None


def _split_top_level_semicolons(text: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    in_quote: Optional[str] = None
    i = 0
    while i < len(text):
        ch = text[i]
        if in_quote is not None:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(text):
                i += 1
                cur.append(text[i])
            elif ch == in_quote:
                in_quote = None
        elif ch in ('"', "'"):
            in_quote = ch
            cur.append(ch)
        elif ch == "{":
            depth += 1
            cur.append(ch)
        elif ch == "}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == ";" and depth == 0:
            item = "".join(cur).strip()
            if item:
                parts.append(item)
            cur = []
        else:
            cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_single_registration(item: str) -> Optional[Tuple[int, Optional[int]]]:
    s = " ".join(item.strip().split())
    if not s or not s.startswith("sysbus"):
        return None
    m = _SYSBUS_ANGLE_REL_RE.match(s)
    if m:
        base = _parse_int_literal(m.group(1))
        size = _parse_int_literal(m.group(2))
        if base is not None and size is not None:
            return (base, size)
    m = _SYSBUS_ANGLE_ABS_RE.match(s)
    if m:
        base = _parse_int_literal(m.group(1))
        end = _parse_int_literal(m.group(2))
        if base is not None and end is not None and end > base:
            return (base, end - base)
    m = _SYSBUS_ADDR_RE.match(s)
    if m:
        base = _parse_int_literal(m.group(1))
        if base is not None:
            return (base, None)
    m = _BUS_REG_RE.match(s)
    if m:
        reg_kind = m.group(1)
        body = m.group(2)
        kv: Dict[str, str] = {}
        for part in _split_top_level_semicolons(body):
            if ":" in part:
                k, v = part.split(":", 1)
                kv[k.strip().lower()] = v.strip()
        addr = _parse_int_literal(kv.get("address"))
        if addr is None:
            return None
        if reg_kind == "BusPointRegistration":
            return (addr, None)
        size = _parse_int_literal(kv.get("size"))
        return (addr, size)
    return None


def _parse_registrations(at_expr: str) -> List[Tuple[int, Optional[int]]]:
    expr = at_expr.strip()
    if not expr:
        return []
    if expr.startswith("{") and expr.endswith("}"):
        items = _split_top_level_semicolons(expr[1:-1])
    else:
        items = [expr]
    regs: List[Tuple[int, Optional[int]]] = []
    for item in items:
        parsed = _parse_single_registration(item)
        if parsed is not None:
            regs.append(parsed)
    return regs


def _brace_delta(line: str) -> int:
    delta = 0
    in_quote: Optional[str] = None
    i = 0
    while i < len(line):
        ch = line[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < len(line):
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
        elif ch in ('"', "'"):
            in_quote = ch
        elif ch == "{":
            delta += 1
        elif ch == "}":
            delta -= 1
        i += 1
    return delta


def _merge_intervals(intervals: List[Tuple[int, int]]) -> Tuple[Tuple[int, int], ...]:
    valid = sorted((s, e) for s, e in intervals if e > s)
    if not valid:
        return ()
    merged: List[Tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return tuple(merged)


def _builtin_repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def extra_fault_backend_types(extra_peripherals: Sequence[Path | str]) -> Set[str]:
    """Scan extra C# peripheral sources for custom fault-injectable classes."""
    found: Set[str] = set()
    for raw in extra_peripherals:
        p = Path(raw)
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        for m in _EXTRA_FAULT_CLASS_RE.finditer(text):
            cls_name = m.group(1)
            bases = m.group(2) or ""
            if "ITardigradeFaultInjectable" in bases or any(
                marker in text for marker in ("FaultAt", "FlashSize", "ArmFault", "FaultEverFired")
            ):
                found.add(cls_name)
    return found


def _collect_repl_chain(
    main_repl: Path,
    repo_root: Path,
) -> Tuple[List[Path], List[str]]:
    """Return ordered list of .repl files (bases before dependents) and unresolved usings."""
    ordered: List[Path] = []
    unresolved: List[str] = []
    visiting: Set[Path] = set()
    visited: Set[Path] = set()
    builtin_root = _builtin_repo_root()

    def visit(path: Path) -> None:
        resolved = path.resolve()
        if resolved in visited or resolved in visiting or not resolved.is_file():
            return
        visiting.add(resolved)
        text = resolved.read_text(encoding="utf-8", errors="ignore")
        for line in strip_repl_comments(text).splitlines():
            m = _REPL_USING_RE.match(line)
            if not m:
                continue
            target = m.group(1)
            found_target: Optional[Path] = None
            for cand in (
                resolved.parent / target,
                repo_root / target,
                builtin_root / target,
            ):
                if cand.is_file():
                    found_target = cand
                    break
            if found_target is not None:
                visit(found_target)
            elif target not in unresolved:
                unresolved.append(target)
        visiting.discard(resolved)
        visited.add(resolved)
        ordered.append(resolved)

    visit(main_repl)
    return ordered, unresolved


def parse_platform_repl(
    repl_path: Path | str,
    repo_root: Path | str,
) -> ParsedPlatformRepl:
    """Parse a Renode ``.repl`` description and its ``using`` chain."""
    main_repl = Path(repl_path)
    root = Path(repo_root)
    files, unresolved = _collect_repl_chain(main_repl, root)

    # Mutable state accumulated in include order (later overrides earlier).
    periph_types: Dict[str, str] = {}
    periph_regs: Dict[str, List[Tuple[int, Optional[int]]]] = {}
    periph_props: Dict[str, Dict[str, str]] = {}
    periph_order: List[str] = []

    for fpath in files:
        raw_text = fpath.read_text(encoding="utf-8", errors="ignore")
        lines = raw_text.splitlines()
        current_name: Optional[str] = None
        triple_quote: Optional[str] = None
        i = 0
        while i < len(lines):
            raw_line = lines[i]
            i += 1
            if triple_quote is not None:
                if triple_quote in raw_line:
                    triple_quote = None
                continue
            # Strip // comments outside string literals simply via strip_repl_comments
            # unless the line starts a triple-quoted string value.
            line = strip_repl_comments(raw_line)
            stripped = line.strip()
            if not stripped or _REPL_USING_RE.match(line):
                continue

            if not line[0].isspace():
                m = _DECL_RE.match(line)
                if not m:
                    current_name = None
                    continue
                name = m.group(1)
                type_name = (m.group(2) or "").strip()
                at_expr = (m.group(3) or "").strip()
                if name == "sysbus" and not type_name:
                    current_name = None
                    continue
                if at_expr:
                    depth = _brace_delta(at_expr)
                    chunks = [at_expr]
                    while depth > 0 and i < len(lines):
                        nxt = strip_repl_comments(lines[i])
                        i += 1
                        chunks.append(nxt)
                        depth += _brace_delta(nxt)
                    at_expr = " ".join(chunks)
                if type_name:
                    if name not in periph_types:
                        periph_order.append(name)
                        periph_regs[name] = []
                        periph_props[name] = {}
                    periph_types[name] = type_name
                    regs = _parse_registrations(at_expr)
                    if regs:
                        periph_regs[name] = regs
                    current_name = name
                elif name in periph_types:
                    regs = _parse_registrations(at_expr)
                    if regs:
                        periph_regs[name] = regs
                    current_name = name
                else:
                    current_name = None
                continue

            # Indented line inside a peripheral block.
            if current_name is None:
                continue
            pm = _PROP_RE.match(line)
            if not pm:
                continue
            prop_key = pm.group(1).lower()
            prop_val = pm.group(2).strip()
            if prop_key in ("init", "preinit"):
                continue
            for tq in ("'''", '"""'):
                if prop_val.startswith(tq):
                    if prop_val.count(tq) < 2:
                        triple_quote = tq
                    break
            periph_props[current_name][prop_key] = prop_val

    peripherals: Dict[str, ReplPeripheral] = {}
    for name in periph_order:
        peripherals[name] = ReplPeripheral(
            name=name,
            type_name=periph_types[name],
            registrations=tuple(periph_regs[name]),
            properties=dict(periph_props[name]),
        )

    def _resolved_size(p: ReplPeripheral, seen: Optional[Set[str]] = None) -> Optional[int]:
        sz = _parse_int_literal(p.properties.get("size"))
        if sz is not None:
            return sz
        alias = p.properties.get("aliastarget")
        if alias and alias in peripherals:
            visited_names = seen or set()
            if p.name not in visited_names:
                return _resolved_size(peripherals[alias], visited_names | {p.name})
        return None

    intervals: List[Tuple[int, int]] = []
    unsized_bases: List[int] = []
    for p in peripherals.values():
        prop_size = _resolved_size(p)
        for base, reg_size in p.registrations:
            sz = reg_size if reg_size is not None else prop_size
            if sz is not None and sz > 0:
                # Any registered peripheral with a readable extent backs its
                # range, whether it is a model listed in
                # MEMORY_PERIPHERAL_TYPES, another Renode model, or one
                # compiled from extra_peripherals.
                intervals.append((base, base + sz))
            elif p.short_type not in MEMORY_PERIPHERAL_TYPES:
                unsized_bases.append(base)
        fb = _parse_int_literal(p.properties.get("flashbaseaddress"))
        fsz = _parse_int_literal(p.properties.get("flashsize"))
        if fb is not None and fsz is not None and fsz > 0:
            intervals.append((fb, fb + fsz))
        nb = _parse_int_literal(p.properties.get("nvmbaseaddress"))
        nvm_ref = p.properties.get("nvm")
        if nb is not None and nvm_ref and nvm_ref in peripherals:
            nsz = _resolved_size(peripherals[nvm_ref])
            if nsz is not None and nsz > 0:
                intervals.append((nb, nb + nsz))

    return ParsedPlatformRepl(
        files=tuple(files),
        peripherals=peripherals,
        memory_regions=_merge_intervals(intervals),
        unresolved_usings=tuple(unresolved),
        unsized_registration_bases=tuple(sorted(set(unsized_bases))),
    )


def backend_supports_erase(
    parsed: ParsedPlatformRepl,
    flash_backend: Optional[str],
    platform_path: str,
) -> bool:
    """Return True if the platform's flash backend supports erase fault points."""
    name = (flash_backend or "").strip()
    if name.startswith("sysbus."):
        name = name[len("sysbus."):]
    try:
        periph = resolve_storage_model(parsed, name) if name else None
    except ValueError:
        return False
    if periph is None:
        # Check if any erase-capable controller is declared on the platform.
        for p in parsed.peripherals.values():
            if p.short_type in ERASE_CAPABLE_BACKEND_TYPES:
                return True
        return False
    if periph.short_type in ERASE_CAPABLE_BACKEND_TYPES:
        return True
    if periph.short_type == "NVMemory":
        # CPU page erases reach NVMemory through an explicitly wired controller.
        for controller in parsed.peripherals.values():
            if controller.short_type not in {"NVMemoryController", "GenericNvmController"}:
                continue
            try:
                target = resolve_storage_model(parsed, controller.name)
            except ValueError:
                continue
            if target.name == periph.name:
                return True
        return False
    # Preserve interrupted erase for profile-supplied storage models.
    return periph.short_type not in BUNDLED_STORAGE_MODELS


_DEFAULT_ERASE_FILL_BY_TYPE: Dict[str, int] = {
    "An521NvmInterceptor": 0xFF,
    "CFIFlash": 0xFF,
    "CustomMemoryFaultTracker": 0xFF,
    "I2CEEPROM": 0xFF,
    "MappedMRAMTracker": 0x00,
    "NRF52NVMC": 0xFF,
    "NVMemory": 0x00,
    "SPINORFlash": 0xFF,
    "STM32F1FlashController": 0xFF,
    "STM32F4FastFlash": 0xFF,
    "STM32F4FlashController": 0xFF,
    "STM32F4FlashInterceptor": 0xFF,
    "STM32H7FastFlash": 0xFF,
    "STM32H7FlashController": 0xFF,
    "STM32L4FlashController": 0xFF,
}


def backend_erase_fill(
    parsed: ParsedPlatformRepl,
    flash_backend: Optional[str],
) -> Optional[int]:
    """Return the configured or default EraseFill byte (0x00..0xFF) for *flash_backend*.

    Returns ``None`` if the platform has unresolved ``using`` includes, if the
    backend peripheral cannot be located, or if it is an unknown custom type
    that does not declare ``EraseFill`` in the ``.repl`` file.
    """
    if parsed.has_unresolved_using:
        return None
    name = (flash_backend or "").strip()
    if name.startswith("sysbus."):
        name = name[len("sysbus."):]
    if not name:
        return None
    periph = parsed.peripherals.get(name)
    if periph is None:
        return None

    explicit = _parse_int_literal(periph.properties.get("erasefill"))
    if explicit is not None:
        return explicit & 0xFF

    if periph.short_type in ("GenericNvmController", "NVMemoryController"):
        nvm_ref = periph.properties.get("nvm")
        if nvm_ref:
            nvm_name = nvm_ref.strip()
            if nvm_name.startswith("sysbus."):
                nvm_name = nvm_name[len("sysbus."):]
            target = parsed.peripherals.get(nvm_name)
            if target is not None:
                target_explicit = _parse_int_literal(target.properties.get("erasefill"))
                if target_explicit is not None:
                    return target_explicit & 0xFF
                if target.short_type in _DEFAULT_ERASE_FILL_BY_TYPE:
                    return _DEFAULT_ERASE_FILL_BY_TYPE[target.short_type]
        return 0xFF

    return _DEFAULT_ERASE_FILL_BY_TYPE.get(periph.short_type)

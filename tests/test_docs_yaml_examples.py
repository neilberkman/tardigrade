#!/usr/bin/env python3
"""Validate every fenced YAML example across docs/*.md under strict and runtime load."""

from __future__ import annotations

import copy
import os
import re
import shlex
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import pytest
import yaml
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import profile_loader  # noqa: E402

DOCS_DIR = ROOT / "docs"
WRITING_PROFILES = DOCS_DIR / "writing-profiles.md"

_MARKER_HTML_RE = re.compile(r"^<!--\s*docs-test:\s*(.*?)\s*-->$")
_MARKER_YAML_RE = re.compile(r"^#\s*docs-test:\s*(.*?)\s*$")
_FENCE_OPEN_RE = re.compile(r"^```yaml\s*$")
_FENCE_CLOSE_RE = re.compile(r"^```\s*$")


@dataclass(frozen=True)
class DocYamlBlock:
    doc_rel: str
    start_line: int
    end_line: int
    content: str
    marker_raw: Optional[str]
    directives: Dict[str, str]

    @property
    def block_id(self) -> str:
        return f"{self.doc_rel}:L{self.start_line}-L{self.end_line}"


def _parse_directives(raw: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for token in shlex.split(raw):
        if "=" not in token:
            raise ValueError(f"invalid docs-test token (expected key=value): {token!r}")
        key, value = token.split("=", 1)
        out[key.strip()] = value.strip()
    return out


def extract_doc_yaml_blocks(docs_dir: Path = DOCS_DIR) -> List[DocYamlBlock]:
    """Extract every fenced ```yaml block from README.md and docs/*.md with any adjacent docs-test marker."""
    blocks: List[DocYamlBlock] = []
    doc_paths = sorted(docs_dir.glob("*.md"))
    readme_path = ROOT / "README.md"
    if docs_dir == DOCS_DIR and readme_path.is_file():
        doc_paths = [readme_path, *doc_paths]
    for doc_path in doc_paths:
        rel = str(doc_path.relative_to(ROOT))
        lines = doc_path.read_text(encoding="utf-8").splitlines()
        idx = 0
        pending_marker: Optional[str] = None
        while idx < len(lines):
            stripped = lines[idx].strip()
            html_match = _MARKER_HTML_RE.match(stripped)
            if html_match:
                pending_marker = html_match.group(1)
                idx += 1
                continue
            if _FENCE_OPEN_RE.match(stripped):
                start_line = idx + 1
                idx += 1
                body_lines: List[str] = []
                while idx < len(lines) and not _FENCE_CLOSE_RE.match(lines[idx].strip()):
                    body_lines.append(lines[idx])
                    idx += 1
                end_line = idx + 1
                marker_raw = pending_marker
                pending_marker = None
                if marker_raw is None and body_lines:
                    yaml_match = _MARKER_YAML_RE.match(body_lines[0].strip())
                    if yaml_match:
                        marker_raw = yaml_match.group(1)
                directives = _parse_directives(marker_raw) if marker_raw is not None else {}
                blocks.append(
                    DocYamlBlock(
                        doc_rel=rel,
                        start_line=start_line,
                        end_line=end_line,
                        content="\n".join(body_lines) + "\n",
                        marker_raw=marker_raw,
                        directives=directives,
                    )
                )
                idx += 1
                continue
            if stripped:
                # Non-blank prose breaks adjacency for an HTML marker.
                pending_marker = None
            idx += 1
    return blocks


def _extract_starter_profile() -> Dict[str, Any]:
    """Read the starter profile from docs/writing-profiles.md."""
    for block in extract_doc_yaml_blocks(DOCS_DIR):
        if block.doc_rel != "docs/writing-profiles.md":
            continue
        parsed = yaml.safe_load(block.content)
        if isinstance(parsed, dict) and parsed.get("name") == "my_bootloader_upgrade":
            return parsed
    raise AssertionError("Starter profile 'my_bootloader_upgrade' not found in docs/writing-profiles.md")


STARTER_PROFILE: Dict[str, Any] = _extract_starter_profile()


def _deep_merge(base: Dict[str, Any], overlay: Dict[str, Any]) -> Dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


# Named profile contexts for deliberate partial/platform-specific doc fragments.
NAMED_CONTEXTS: Dict[str, Dict[str, Any]] = {
    "stm32_slots": {
        "platform": "platforms/stm32f4_fast.repl",
        "flash_backend": "faultFlash",
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20040000},
            "write_granularity": 4,
            "page_size": 0x20000,
            "slots": {
                "exec": {"base": 0x08020000, "size": 0x20000},
                "staging": {"base": 0x08040000, "size": 0x20000},
            },
        },
    },
    "nvm_flash_backend": {
        "platform": "platforms/cortex_m4_flash.repl",
        "flash_backend": "nvm",
    },
    "mram_platform": {
        "platform": "platforms/cortex_m0_mram.repl",
        "flash_backend": "mram",
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20002000},
            "write_granularity": 8,
            "page_size": 0x400,
            "slots": {
                "exec": {"base": 0x10100000, "size": 0x2000},
                "staging": {"base": 0x10102000, "size": 0x2000},
            },
        },
    },
    "otp_platform": {
        "platform": "platforms/cortex_m0_otp.repl",
        "flash_backend": "nvm",
        "otp_peripheral": "otp",
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20004000},
            "write_granularity": 8,
            "page_size": 0x1000,
            "slots": {
                "exec": {"base": 0x10000000, "size": 0x20000},
                "staging": {"base": 0x10020000, "size": 0x20000},
            },
        },
        "fault_sweep": {
            "evaluation_mode": "state",
        },
    },
    "generic_nvm_ctrl_platform": {
        "platform": "platforms/cortex_m0_nvm_generic_ctrl.repl",
        "flash_backend": "nvm",
        "nvm_controller": "nvm_ctrl",
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20004000},
            "write_granularity": 8,
            "page_size": 0x400,
            "slots": {
                "exec": {"base": 0x10000000, "size": 0x20000},
                "staging": {"base": 0x10020000, "size": 0x20000},
            },
        },
        "fault_sweep": {
            "evaluation_mode": "state",
        },
    },
    "i2c_platform": {
        "platform": "i2c_test_board.repl",
        "flash_backend": "faultFlash",
        "_extra_files": {
            "i2c_test_board.repl": (
                'using "platforms/cortex_m4_flash_fast.repl"\n'
                "i2cProxy: I2C.I2CFaultProxy @ sysbus <0x40003000, +0x100>\n"
                "i2c_proxy: I2C.I2CFaultProxy @ sysbus <0x40003100, +0x100>\n"
            ),
        },
    },
    "state_search": {
        "memory": {
            "persistent_ranges": [
                {"name": "staging", "base": 0x00082000, "size": 0x76000},
                {"name": "exec", "base": 0x0000C000, "size": 0x76000},
            ],
        },
        "fault_sweep": {
            "phase2_fault": {
                "enabled": True,
                "state_search": {
                    "enabled": True,
                },
            },
        },
    },
    "update_sequence_phases": {
        "update_sequence": [
            {
                "name": "setup",
                "fault_injection": False,
                "success_criteria": {"vtor_in_slot": "exec", "expected_image": "exec"},
            },
            {
                "name": "prepare",
                "fault_injection": False,
                "success_criteria": {"vtor_in_slot": "exec", "expected_image": "exec"},
            },
            {
                "name": "expected_fault",
                "fault_injection": True,
            },
        ],
    },
    "non_overlapping_nvs": {
        "memory": {
            "slots": {
                "exec": {"base": 0x0000C000, "size": 0x76000},
                "staging": {"base": 0x00082000, "size": 0x6E000},
            },
        },
    },
    "state_search_nested": {
        "_nest_under": ("fault_sweep", "phase2_fault", "state_search"),
        "memory": {
            "persistent_ranges": [
                {"name": "staging", "base": 0x00082000, "size": 0x76000},
            ],
        },
        "fault_sweep": {
            "phase2_fault": {
                "enabled": True,
                "state_search": {
                    "enabled": True,
                },
            },
        },
    },
}


def _build_minimal_arm_elf(symbols: Iterable[str]) -> bytes:
    """Build a valid little-endian ELF32 ARM object with PT_LOAD and every requested symbol."""
    unique_syms = sorted(
        {s.strip() for s in symbols if isinstance(s, str) and s.strip()}
        | {"boot_go", "main"}
    )
    strtab = bytearray(b"\x00")
    sym_entries: List[bytes] = [struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0)]
    for idx, name in enumerate(unique_syms):
        name_off = len(strtab)
        strtab.extend(name.encode("utf-8") + b"\x00")
        addr = 0x00001000 + idx * 0x10
        # STT_FUNC (2) | STB_GLOBAL (1 << 4) = 0x12, shndx = 1 (.text)
        sym_entries.append(struct.pack("<IIIBBH", name_off, addr, 16, 0x12, 0, 1))

    shstrtab = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"
    text_size = max(0x100, len(unique_syms) * 0x10)
    text_data = b"\x00\xbf" * (text_size // 2)  # Thumb NOPs
    symtab_data = b"".join(sym_entries)
    strtab_data = bytes(strtab)

    ehdr_size = 52
    phdr_size = 32
    off_phdrs = ehdr_size
    off_text = off_phdrs + phdr_size
    off_symtab = off_text + len(text_data)
    off_strtab = off_symtab + len(symtab_data)
    off_shstrtab = off_strtab + len(strtab_data)
    off_shdrs = (off_shstrtab + len(shstrtab) + 3) & ~3
    pad = b"\x00" * (off_shdrs - (off_shstrtab + len(shstrtab)))

    # 1 PT_LOAD executable program header + 5 section headers
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x01\x01" + b"\x00" * 9,
        2,          # ET_EXEC
        40,         # EM_ARM
        1,          # EV_CURRENT
        0x00001000, # e_entry
        off_phdrs,  # e_phoff
        off_shdrs,  # e_shoff
        0,          # e_flags
        ehdr_size,  # e_ehsize
        phdr_size,  # e_phentsize
        1,          # e_phnum
        40,         # e_shentsize
        5,          # e_shnum
        4,          # e_shstrndx
    )
    # PT_LOAD (1), PF_R | PF_X (5)
    phdr = struct.pack(
        "<IIIIIIII",
        1,          # p_type = PT_LOAD
        off_text,   # p_offset
        0x00001000, # p_vaddr
        0x00001000, # p_paddr
        text_size,  # p_filesz
        text_size,  # p_memsz
        5,          # p_flags = PF_R | PF_X
        4,          # p_align
    )

    sh_null = struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_text = struct.pack(
        "<IIIIIIIIII",
        1,          # .text
        1,          # SHT_PROGBITS
        6,          # SHF_ALLOC | SHF_EXECINSTR
        0x00001000,
        off_text,
        len(text_data),
        0,
        0,
        2,
        0,
    )
    sh_symtab = struct.pack(
        "<IIIIIIIIII",
        7,          # .symtab
        2,          # SHT_SYMTAB
        0,
        0,
        off_symtab,
        len(symtab_data),
        3,          # sh_link -> .strtab
        1,          # sh_info -> first global symbol
        4,
        16,         # sh_entsize
    )
    sh_strtab = struct.pack(
        "<IIIIIIIIII",
        15,         # .strtab
        3,          # SHT_STRTAB
        0,
        0,
        off_strtab,
        len(strtab_data),
        0,
        0,
        1,
        0,
    )
    sh_shstrtab = struct.pack(
        "<IIIIIIIIII",
        23,         # .shstrtab
        3,          # SHT_STRTAB
        0,
        0,
        off_shstrtab,
        len(shstrtab),
        0,
        0,
        1,
        0,
    )
    return ehdr + phdr + text_data + symtab_data + strtab_data + shstrtab + pad + sh_null + sh_text + sh_symtab + sh_strtab + sh_shstrtab


def _collect_symbols(node: Any, out: Set[str]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if k in (
                "symbol",
                "tracking_start_symbol",
                "recovery_tracking_start_symbol",
                "firmware_reset_symbol",
                "stimulus_tick_counter_symbol",
                "stimulus_scheduler_state_symbol",
                "idle_symbol",
                "confirm_function",
            ) and isinstance(v, str) and v.strip():
                out.add(v.strip())
            elif k in (
                "symbols",
                "sweep_hash_bypass_symbols",
                "handler_symbols",
                "containing_symbols",
                "forbidden_sink_symbols",
                "functions",
            ) and isinstance(v, list):
                for item in v:
                    if isinstance(item, str) and item.strip():
                        out.add(item.strip())
            else:
                _collect_symbols(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_symbols(item, out)


def _collect_paths(data: Dict[str, Any]) -> Set[str]:
    paths: Set[str] = set()

    def _add(val: Any) -> None:
        if isinstance(val, str) and val.strip():
            paths.add(val.strip())

    def _add_list(val: Any) -> None:
        if isinstance(val, str):
            _add(val)
        elif isinstance(val, list):
            for item in val:
                _add(item)

    def _scan_profile(prof: Dict[str, Any]) -> None:
        _add(prof.get("base_profile"))
        _add(prof.get("platform"))
        _add(prof.get("firmware_elf"))
        _add(prof.get("symbols_elf"))
        _add(prof.get("fuzz_corpus"))
        _add_list(prof.get("extra_peripherals"))
        _add_list(prof.get("invariant_providers"))
        _add_list(prof.get("bundle_support_files"))

        bl = prof.get("bootloader")
        if isinstance(bl, dict):
            _add(bl.get("elf"))

        imgs = prof.get("images")
        if isinstance(imgs, dict):
            for v in imgs.values():
                _add(v)

        ss = prof.get("setup_script")
        if isinstance(ss, dict):
            _add(ss.get("path"))
        else:
            _add(ss)

        sp = prof.get("state_probe")
        if isinstance(sp, dict):
            _add(sp.get("script"))
        else:
            _add(sp)

        nvs = prof.get("nvs_region")
        if isinstance(nvs, dict):
            _add(nvs.get("snapshot"))

        mem = prof.get("memory")
        vol = mem.get("volatile_regions") if isinstance(mem, dict) else None
        for region in vol if isinstance(vol, list) else []:
            if isinstance(region, dict):
                _add(region.get("fill_file"))

        res = prof.get("residual_image")
        if isinstance(res, dict):
            _add(res.get("prior_image"))

        fs = prof.get("fault_sweep")
        if isinstance(fs, dict):
            bch = fs.get("boot_cycle_hook")
            if isinstance(bch, dict):
                _add(bch.get("path"))
                _add(bch.get("script"))
            else:
                _add(bch)
            ps = fs.get("partial_staging")
            if isinstance(ps, dict):
                _add(ps.get("staging_image"))
            p2 = fs.get("phase2_fault")
            if isinstance(p2, dict):
                st = p2.get("state_search")
                if isinstance(st, dict):
                    corp = st.get("corpus")
                    if isinstance(corp, dict):
                        _add(corp.get("path"))

        for state in prof.get("initial_states") or []:
            if isinstance(state, dict):
                _add(state.get("setup_script"))

        for phase in prof.get("update_sequence") or []:
            if isinstance(phase, dict):
                p_imgs = phase.get("images")
                if isinstance(p_imgs, dict):
                    for v in p_imgs.values():
                        _add(v)
                p_ss = phase.get("setup_script")
                if isinstance(p_ss, dict):
                    _add(p_ss.get("path"))
                else:
                    _add(p_ss)
                p_bch = phase.get("boot_cycle_hook")
                if isinstance(p_bch, dict):
                    _add(p_bch.get("path"))
                    _add(p_bch.get("script"))
                else:
                    _add(p_bch)

        mc = prof.get("multi_component")
        if isinstance(mc, dict):
            for comp in mc.get("components") or []:
                if isinstance(comp, dict):
                    _scan_profile(comp)

    _scan_profile(data)
    return paths


def _materialize_workspace(
    tmp_path: Path,
    profile_data: Dict[str, Any],
    *,
    base_dir: Optional[str] = None,
    extra_files: Optional[Dict[str, str]] = None,
) -> Path:
    """Create a stub repo root containing real repo assets (symlinked) plus stubs for doc paths."""
    symbols: Set[str] = set()
    _collect_symbols(profile_data, symbols)

    # Symlink only read-only platform/peripheral definition directories so
    # `.repl` `using` directives resolve in-tree files without ever writing
    # stubs into the real checkout.
    for static_dir in ("platforms", "peripherals"):
        src_dir = ROOT / static_dir
        dst_dir = tmp_path / static_dir
        if src_dir.is_dir() and not dst_dir.exists():
            os.symlink(src_dir, dst_dir)

    for rel_extra, text_extra in (extra_files or {}).items():
        dst_extra = tmp_path / rel_extra
        dst_extra.parent.mkdir(parents=True, exist_ok=True)
        dst_extra.write_text(text_extra, encoding="utf-8")

    # When a child profile uses base_profile inside a real repo directory, copy
    # the sibling YAML/assets into tmp_path/<base_dir>/ so strict_root checks stay
    # within tmp_path while inheriting the real base profile.
    profile_dir = tmp_path
    if base_dir:
        src_base_dir = ROOT / base_dir
        profile_dir = tmp_path / base_dir
        profile_dir.mkdir(parents=True, exist_ok=True)
        for child in src_base_dir.iterdir():
            dst_child = profile_dir / child.name
            if dst_child.exists():
                continue
            if child.is_file():
                # Copy YAML files (so base_profile stays inside strict_root),
                # symlink binaries/other assets.
                if child.suffix.lower() in (".yaml", ".yml"):
                    dst_child.write_text(child.read_text(encoding="utf-8"), encoding="utf-8")
                else:
                    os.symlink(child, dst_child)
            elif child.is_dir():
                os.symlink(child, dst_child)

    effective_data = profile_data
    referenced = _collect_paths(profile_data)
    # Also scan any inherited base_profile so stub paths in parent profiles are resolved.
    bp_rel = profile_data.get("base_profile")
    if isinstance(bp_rel, str) and (profile_dir / bp_rel).is_file():
        bp_raw = yaml.safe_load((profile_dir / bp_rel).read_text(encoding="utf-8"))
        if isinstance(bp_raw, dict):
            referenced.update(_collect_paths(bp_raw))
            _collect_symbols(bp_raw, symbols)
            effective_data = _deep_merge(bp_raw, profile_data)
    search = effective_data.get("fault_sweep", {}).get("phase2_fault", {}).get("state_search", {})
    needs_dwarf = (
        search.get("corpus", {}).get("path")
        or search.get("first_cuts", {}).get("mode") == "keys"
        or search.get("shard_partition") == "call_context"
        or (search.get("enabled") and effective_data.get("known_findings"))
    )
    elf_bytes = ((ROOT / "examples/phase2_mram_parity/firmware.elf").read_bytes()
                 if needs_dwarf else _build_minimal_arm_elf(symbols))

    resolved_root = ROOT.resolve()
    for rel in sorted(referenced):
        if rel.startswith("/") or ".." in Path(rel).parts:
            continue
        dst = tmp_path / rel
        if dst.exists():
            continue
        if (profile_dir / rel).exists():
            continue
        real_src = ROOT / rel
        if real_src.is_file():
            dst.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(real_src, dst)
            continue
        # Never write a stub through a symlink into the real checkout.
        if dst.parent.exists() and dst.parent.resolve().is_relative_to(resolved_root):
            raise AssertionError(f"Refusing to write stub {rel!r} into checkout {resolved_root}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        suffix = dst.suffix.lower()
        if suffix == ".elf":
            dst.write_bytes(elf_bytes)
        elif suffix == ".py":
            dst.write_text("def collect_state(*a, **kw):\n    return {}\n", encoding="utf-8")
        elif suffix in (".yaml", ".yml"):
            dst.write_text("schema_version: 1\nentries: []\nretired: []\n", encoding="utf-8")
        elif suffix == ".repl":
            dst.write_text(
                'cpu: CPU.CortexM @ sysbus\n    cpuType: "cortex-m4"\n'
                "flash: Memory.MappedMemory @ sysbus 0x00000000\n    size: 0x100000\n",
                encoding="utf-8",
            )
        else:
            dst.write_bytes(b"\x00" * 64)

    profile_path = profile_dir / "doc_example.yaml"
    profile_path.write_text(yaml.safe_dump(profile_data, sort_keys=False), encoding="utf-8")
    return profile_path


def _compose_profile_for_block(block: DocYamlBlock) -> Tuple[Dict[str, Any], Dict[str, str]]:
    parsed = yaml.safe_load(block.content)
    if not isinstance(parsed, dict):
        raise AssertionError(f"{block.block_id}: expected YAML mapping, got {type(parsed).__name__}")

    extra_files: Dict[str, str] = {}
    if "base_profile" in parsed:
        return parsed, extra_files
    if "schema_version" in parsed and "platform" in parsed and "bootloader" in parsed and "memory" in parsed:
        merged = copy.deepcopy(parsed)
    else:
        merged = copy.deepcopy(STARTER_PROFILE)
        context_name = block.directives.get("context")
        nest_under: Optional[Tuple[str, ...]] = None
        if context_name:
            ctx_overlay = copy.deepcopy(NAMED_CONTEXTS[context_name])
            nest_under = ctx_overlay.pop("_nest_under", None)
            extra_files.update(ctx_overlay.pop("_extra_files", {}))
            merged = _deep_merge(merged, ctx_overlay)
        if "platform" in block.directives:
            if (block.directives["platform"] != merged.get("platform")
                    and "page_size" not in parsed.get("memory", {})):
                merged.get("memory", {}).pop("page_size", None)
            merged["platform"] = block.directives["platform"]
        if "flash_backend" in block.directives:
            merged["flash_backend"] = block.directives["flash_backend"]
        if nest_under:
            target = merged
            for seg in nest_under:
                target = target.setdefault(seg, {})
            for k, v in parsed.items():
                target[k] = copy.deepcopy(v)
        else:
            if (
                isinstance(parsed.get("memory"), dict)
                and "slots" in parsed["memory"]
                and isinstance(merged.get("memory"), dict)
            ):
                merged["memory"].pop("slots", None)
            merged = _deep_merge(merged, parsed)
    return merged, extra_files


ALL_DOC_BLOCKS: List[DocYamlBlock] = extract_doc_yaml_blocks(DOCS_DIR)
PROFILE_DOC_BLOCKS: List[DocYamlBlock] = [
    b for b in ALL_DOC_BLOCKS if b.directives.get("skip", "").lower() not in ("true", "1", "yes")
]


def test_per_address_docs_platform_drops_starter_page():
    block = DocYamlBlock("example.md", 1, 4, "memory: {write_granularity: 4}",
        None, {"platform": "platforms/stm32f4_fast.repl"})
    composed, _ = _compose_profile_for_block(block)
    assert "page_size" not in composed["memory"]


def test_docs_yaml_markers_are_valid() -> None:
    """Every docs-test marker must name an existing context/platform/base_dir or carry a non-empty reason."""
    allowed_keys = {"skip", "runtime_skip", "reason", "context", "platform", "flash_backend", "base_dir"}
    for block in ALL_DOC_BLOCKS:
        unknown = set(block.directives) - allowed_keys
        assert not unknown, f"{block.block_id}: unknown docs-test directive(s): {sorted(unknown)}"
        if block.directives.get("skip", "").lower() in ("true", "1", "yes"):
            assert block.directives.get("reason", "").strip(), (
                f"{block.block_id}: skip=true requires a non-empty reason=..."
            )
        if block.directives.get("runtime_skip", "").lower() in ("true", "1", "yes"):
            assert block.directives.get("reason", "").strip(), (
                f"{block.block_id}: runtime_skip=true requires a non-empty reason=..."
            )
        ctx = block.directives.get("context")
        if ctx is not None:
            assert ctx in NAMED_CONTEXTS, (
                f"{block.block_id}: unknown docs-test context {ctx!r} "
                f"(known: {sorted(NAMED_CONTEXTS)})"
            )
        plat = block.directives.get("platform")
        if plat is not None:
            assert (ROOT / plat).is_file(), (
                f"{block.block_id}: docs-test platform {plat!r} does not exist in repo"
            )
        bdir = block.directives.get("base_dir")
        if bdir is not None:
            assert (ROOT / bdir).is_dir(), (
                f"{block.block_id}: docs-test base_dir {bdir!r} does not exist in repo"
            )


@pytest.mark.parametrize("block", PROFILE_DOC_BLOCKS, ids=lambda b: b.block_id)
def test_docs_yaml_examples_load_strict(block: DocYamlBlock, tmp_path: Path) -> None:
    profile_data, extra_files = _compose_profile_for_block(block)
    profile_path = _materialize_workspace(
        tmp_path,
        profile_data,
        base_dir=block.directives.get("base_dir"),
        extra_files=extra_files,
    )
    loaded = profile_loader.load_profile(profile_path, strict=True, repo_root=tmp_path)
    assert loaded.name


@pytest.mark.parametrize("block", PROFILE_DOC_BLOCKS, ids=lambda b: b.block_id)
def test_docs_yaml_examples_pass_runtime_validation(block: DocYamlBlock, tmp_path: Path) -> None:
    if block.directives.get("runtime_skip", "").lower() in ("true", "1", "yes"):
        pytest.skip(block.directives["reason"])
    profile_data, extra_files = _compose_profile_for_block(block)
    profile_path = _materialize_workspace(
        tmp_path,
        profile_data,
        base_dir=block.directives.get("base_dir"),
        extra_files=extra_files,
    )
    loaded = profile_loader.load_profile(
        profile_path,
        strict=True,
        validate_runtime=True,
        repo_root=tmp_path,
    )
    assert loaded.name


def test_shipped_nvs_example_has_boot_vectors_and_a_separate_config_region() -> None:
    profile = profile_loader.load_profile(
        ROOT / "examples/nvs_config_migration/profile.yaml",
        strict=True,
        validate_runtime=True,
        repo_root=ROOT,
    )
    with Path(profile.resolve_path(ROOT, profile.bootloader_elf)).open("rb") as firmware:
        elf = ELFFile(firmware)
        vectors = elf.get_section_by_name(".isr_vector")
        assert vectors is not None
        assert vectors["sh_addr"] == profile.bootloader_entry
        stack, reset = struct.unpack_from("<II", vectors.data())
        assert profile.memory.sram_start < stack <= profile.memory.sram_end
        assert reset & 1 and reset == elf["e_entry"]

    region = profile.nvs_region
    for slot in profile.memory.slots.values():
        assert region.address + region.size <= slot.base or slot.base + slot.size <= region.address
    for check in profile.success_criteria.config_checks:
        assert region.address <= check.address <= region.address + region.size - 4

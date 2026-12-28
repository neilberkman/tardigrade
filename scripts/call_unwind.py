# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Call-context unwinding shared by the host and IronPython runtime."""

import binascii
import fnmatch
from bisect import bisect_right
import re
import struct


DEFAULT_DRIVER_FILE_SEGMENTS = frozenset({
    "drivers",
    "hal",
    "nrfx",
    "cmsis",
})


DEFAULT_DRIVER_FILE_PATTERN = re.compile(
    r"^(?:soc_flash|flash_nrf|flash_stm32|nrfx_nvmc|stm32[a-z0-9_]*_hal_flash|"
    r"hal_flash|flash_map|flash_driver|nvm_driver|mram_driver)(?:[._].*|$)",
    re.IGNORECASE,
)


DEFAULT_DRIVER_SYMBOL_PATTERN = re.compile(
    r"^(?:"
    r"nvmc_[a-z0-9_]+|"
    r"nrfx_nvmc_[a-z0-9_]+|"
    r"flash_nrf_[a-z0-9_]+|"
    r"nrf_flash_[a-z0-9_]+|"
    r"_?flash_stm32_[a-z0-9_]+|"
    r"stm32_flash_[a-z0-9_]+|"
    r"HAL_FLASH(?:Ex)?_[A-Za-z0-9_]+|"
    r"FLASH_(?:Program|PageErase|Erase_Sector|MassErase|FlushCaches|WaitForLastOperation)[A-Za-z0-9_]*|"
    r"flash_area_(?:write|erase|read|align|erased_val|get_sectors|get_sector|open|close|get_device|get_device_id)|"
    r"z_impl_flash_[a-z0-9_]+|"
    r"flash_get_page_info[a-z0-9_]*|"
    r"flash_page_foreach|"
    r"flash_(?:write|erase|read|program)(?:_(?:word|words|dword|hword|byte|bytes|page|sector|range|block))?|"
    r"(?:hal|drv)_flash_[a-z0-9_]+|"
    r"flash_(?:hal|drv)_[a-z0-9_]+|"
    r"(?:mram|nvm)_(?:hal|drv)_[a-z0-9_]+|"
    r"spi_flash_[a-z0-9_]+|"
    r"esp_rom_spiflash_[a-z0-9_]+|"
    r"(?:write|program)_(?:dword|word|hword|byte|bytes|page|range)|"
    r"erase_(?:sector|page|block|mass)"
    r")$"
)


def _strip_clone_suffix(name):
    return name.split(".", 1)[0] if name else ""


def is_driver_frame(frame, driver_functions=()):
    """Return whether a resolved call-chain frame belongs to the flash driver layer."""
    if not isinstance(frame, dict):
        return False
    fn = u"{}".format(frame.get("function") or "").strip()
    base_fn = _strip_clone_suffix(fn)
    for pattern in driver_functions or ():
        pat = u"{}".format(pattern or "").strip()
        if not pat:
            continue
        if fn and (fn == pat or base_fn == pat or fnmatch.fnmatchcase(fn, pat) or fnmatch.fnmatchcase(base_fn, pat)):
            return True
        if frame.get("file") and fnmatch.fnmatchcase(u"{}".format(frame["file"]), pat):
            return True
    if base_fn and DEFAULT_DRIVER_SYMBOL_PATTERN.match(base_fn):
        return True
    for path_key in ("file", "cu_file"):
        raw_path = frame.get(path_key)
        if not raw_path:
            continue
        norm = u"{}".format(raw_path).replace("\\", "/")
        parts = [p.lower() for p in norm.split("/") if p]
        if any(seg in DEFAULT_DRIVER_FILE_SEGMENTS for seg in parts[:-1]):
            return True
        if parts and DEFAULT_DRIVER_FILE_PATTERN.match(parts[-1]):
            return True
    return False


def select_caller_frame(call_chain):
    """Return the first frame outside the flash driver layer (without internal 'driver' key)."""
    if not call_chain:
        return None
    for frame in call_chain:
        if not frame.get("driver") and (
            frame.get("function") or frame.get("resolution") == "dwarf"
        ):
            return {k: v for k, v in frame.items() if k not in ("driver", "cu_file")}
    for frame in call_chain:
        if not frame.get("driver"):
            return {k: v for k, v in frame.items() if k not in ("driver", "cu_file")}
    return {k: v for k, v in call_chain[0].items() if k not in ("driver", "cu_file")}


def parse_call_context(call_context):
    """Parse an encoded 'pc@lr@sp@r7@r11@stack_hex' string or dict."""
    if not call_context:
        return None
    if isinstance(call_context, dict):
        try:
            lr = int(str(call_context.get("lr", 0) or 0), 0)
            sp = int(str(call_context.get("sp", 0) or 0), 0)
            r7 = int(str(call_context.get("r7", call_context.get("fp", 0)) or 0), 0)
            r11 = int(str(call_context.get("r11", 0) or 0), 0)
            raw_hex = str(call_context.get("stack_hex", call_context.get("stack", "")) or "").strip()
            stack_bytes = b"".join(binascii.unhexlify(part) for part in raw_hex.split()) if raw_hex else b""
            return {
                "lr": lr & 0xFFFFFFFF,
                "sp": sp & 0xFFFFFFFF,
                "r7": r7 & 0xFFFFFFFF,
                "r11": r11 & 0xFFFFFFFF,
                "stack_base": sp & ~3,
                "stack_bytes": stack_bytes,
            }
        except Exception:
            return None
    text = str(call_context).strip()
    if "@" not in text:
        return None
    parts = text.split("@")
    if len(parts) < 2:
        return None
    try:
        pc_val = int(parts[0], 0) if parts[0] else 0
        lr_val = int(parts[1], 0) if len(parts) > 1 and parts[1] else 0
        sp_val = int(parts[2], 0) if len(parts) > 2 and parts[2] else 0
        r7_val = int(parts[3], 0) if len(parts) > 3 and parts[3] else 0
        r11_val = int(parts[4], 0) if len(parts) > 4 and parts[4] else 0
        stack_hex = parts[5].strip() if len(parts) > 5 else ""
        stack_bytes = b"".join(binascii.unhexlify(part) for part in stack_hex.split()) if stack_hex else b""
        return {
            "pc": pc_val & 0xFFFFFFFF,
            "lr": lr_val & 0xFFFFFFFF,
            "sp": sp_val & 0xFFFFFFFF,
            "r7": r7_val & 0xFFFFFFFF,
            "r11": r11_val & 0xFFFFFFFF,
            "stack_base": sp_val & ~3,
            "stack_bytes": stack_bytes,
        }
    except Exception:
        return None


def _decode_thumb_modified_imm(hw1, hw2):
    i = (hw1 >> 10) & 1
    imm3 = (hw2 >> 12) & 7
    imm8 = hw2 & 0xFF
    imm12 = (i << 11) | (imm3 << 8) | imm8
    if (imm12 >> 10) == 0:
        mode = (imm12 >> 8) & 3
        if mode == 0:
            return imm8
        if mode == 1:
            return (imm8 << 16) | imm8
        if mode == 2:
            return (imm8 << 24) | (imm8 << 8)
        return (imm8 << 24) | (imm8 << 16) | (imm8 << 8) | imm8
    rot = (imm12 >> 7) & 0x1F
    val = 0x80 | (imm12 & 0x7F)
    return ((val >> rot) | (val << (32 - rot))) & 0xFFFFFFFF


def _analyze_thumb_prologue(code, start_addr, target_pc):
    """Decode Thumb-1/Thumb-2 prologue up to target_pc to determine frame size and saved LR."""
    limit = min(len(code), max(0, target_pc - start_addr))
    off = 0
    pushed_bytes = 0
    lr_offset_from_cfa = None
    sub_bytes = 0
    while off + 2 <= limit and off < 32:
        hw1 = struct.unpack_from("<H", code, off)[0]
        is_32 = (hw1 & 0xF800) in (0xE800, 0xF000, 0xF800)
        if is_32:
            if off + 4 > limit:
                break
            hw2 = struct.unpack_from("<H", code, off + 2)[0]
            # stmdb sp!, {reglist} (PUSH.W)
            if hw1 == 0xE92D and pushed_bytes == 0:
                reglist = hw2 & 0x5FFF
                pushed_bytes = bin(reglist).count("1") * 4
                if reglist & (1 << 14):
                    lr_offset_from_cfa = -4
            # sub.w sp, sp, #imm12
            elif hw1 in (0xF1AD, 0xF5AD) and (hw2 & 0x8F00) == 0x0D00:
                sub_bytes += _decode_thumb_modified_imm(hw1, hw2)
            # subw sp, sp, #imm12
            elif hw1 in (0xF2AD, 0xF6AD) and (hw2 & 0x8F00) == 0x0D00:
                i = (hw1 >> 10) & 1
                imm3 = (hw2 >> 12) & 7
                imm8 = hw2 & 0xFF
                sub_bytes += (i << 11) | (imm3 << 8) | imm8
            # vpush {d8..} / vstmdb sp!, {s16..}
            elif (hw1 & 0xFFBF) == 0xED2D and (hw2 & 0x0E00) == 0x0A00:
                sub_bytes += (hw2 & 0xFF) * 4
            # Stop at branch / call / pop.w
            elif (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) in (0xD000, 0xC000, 0x9000, 0x8000):
                break
            elif hw1 == 0xE8BD or (hw1 == 0xF85D and (hw2 & 0xF000) == 0xF000):
                break
            off += 4
        else:
            # 16-bit PUSH {reglist, lr}
            if (hw1 & 0xFE00) == 0xB400 and pushed_bytes == 0:
                reglist = hw1 & 0x00FF
                m = (hw1 >> 8) & 1
                pushed_bytes = (bin(reglist).count("1") + m) * 4
                if m:
                    lr_offset_from_cfa = -4
            # 16-bit SUB sp, #imm7*4
            elif (hw1 & 0xFF80) == 0xB080:
                sub_bytes += (hw1 & 0x7F) * 4
            # Stop at ADD sp, #imm7*4, POP, BX, BLX, B, CBZ/CBNZ
            elif (
                (hw1 & 0xFF80) == 0xB000
                or (hw1 & 0xFE00) == 0xBC00
                or (hw1 & 0xFF00) == 0x4700
                or (hw1 & 0xF800) == 0xE000
                or (hw1 & 0xF500) == 0xB100
            ):
                break
            off += 2
    return pushed_bytes + sub_bytes, lr_offset_from_cfa


class CallUnwinder:
    def _read_code(self, addr, size):
        _, _, _, _, code_segments, _, _ = self.unwind_index
        for seg_start, seg_end, data in code_segments:
            if seg_start <= addr and addr + size <= seg_end:
                off = addr - seg_start
                return data[off:off + size]
        return None

    def _cu_file_for_pc(self, pc):
        _, _, _, _, _, cu_starts, cu_ranges = self.unwind_index
        idx = bisect_right(cu_starts, pc) - 1
        if idx >= 0:
            low, high, cu_name = cu_ranges[idx]
            if low <= pc < high:
                return cu_name
        return None

    def _return_address_to_callsite(self, ret_addr):
        if ret_addr is None:
            return None
        val = int(ret_addr) & 0xFFFFFFFF
        if val == 0 or (val & 0xF0000000) == 0xF0000000:
            return None
        ret_pc = val & ~1
        if ret_pc >= 4:
            prev4 = self._read_code(ret_pc - 4, 4)
            if prev4 is not None:
                hw1, hw2 = struct.unpack_from("<HH", prev4, 0)
                if (hw1 & 0xF800) == 0xF000 and (hw2 & 0xC000) == 0xC000:
                    return ret_pc - 4
        return max(0, ret_pc - 2)

    def _unwind_step(self, pc, regs, stack_base, stack_bytes, depth):
        def read_stack_u32(addr):
            if not stack_bytes or addr < stack_base or (addr & 3) != 0:
                return None
            off = addr - stack_base
            if off < 0 or off + 4 > len(stack_bytes):
                return None
            return struct.unpack_from("<I", stack_bytes, off)[0]

        cfi_starts, cfi_entries, exidx_starts, exidx_entries, _, _, _ = self.unwind_index

        # 1. DWARF .debug_frame / .eh_frame CFI tables
        idx = bisect_right(cfi_starts, pc) - 1
        if idx >= 0:
            start, end, ra_reg, table = cfi_entries[idx]
            if start <= pc < end and table:
                chosen_row = table[0]
                for row in table:
                    if (int(row["pc"]) & ~1) <= pc:
                        chosen_row = row
                    else:
                        break
                cfa_rule = chosen_row.get("cfa")
                if cfa_rule is not None and getattr(cfa_rule, "reg", None) in regs:
                    cfa = (int(regs[cfa_rule.reg]) + int(cfa_rule.offset or 0)) & 0xFFFFFFFF
                    ret_addr = None
                    if ra_reg in chosen_row:
                        rule = chosen_row[ra_reg]
                        rtype = getattr(rule, "type", None)
                        if rtype == "OFFSET":
                            ret_addr = read_stack_u32((cfa + int(rule.arg)) & 0xFFFFFFFF)
                            if ret_addr is None and depth == 0:
                                ret_addr = regs.get(ra_reg)
                        elif rtype == "REGISTER":
                            ret_addr = regs.get(int(rule.arg))
                        elif rtype in ("SAME_VALUE", "UNDEFINED"):
                            ret_addr = regs.get(ra_reg) if depth == 0 else None
                    elif depth == 0:
                        ret_addr = regs.get(ra_reg)
                    new_regs = {k: v for k, v in regs.items() if k != 14}
                    new_regs[13] = cfa
                    for reg_num in (7, 11):
                        if reg_num in chosen_row and getattr(chosen_row[reg_num], "type", None) == "OFFSET":
                            saved = read_stack_u32((cfa + int(chosen_row[reg_num].arg)) & 0xFFFFFFFF)
                            if saved is not None:
                                new_regs[reg_num] = saved
                    return ret_addr, new_regs

        # 2. ARM .ARM.exidx unwind entries
        idx = bisect_right(exidx_starts, pc) - 1
        if idx >= 0:
            start, end, opcodes = exidx_entries[idx]
            if start <= pc < end and 13 in regs:
                vsp = int(regs[13]) & 0xFFFFFFFF
                ret_addr = None
                i = 0
                while i < len(opcodes):
                    op = opcodes[i]
                    i += 1
                    if (op & 0xC0) == 0x00:
                        vsp = (vsp + ((op & 0x3F) << 2) + 4) & 0xFFFFFFFF
                    elif (op & 0xC0) == 0x40:
                        vsp = (vsp - ((op & 0x3F) << 2) - 4) & 0xFFFFFFFF
                    elif (op & 0xF0) == 0x80 and i < len(opcodes):
                        op2 = opcodes[i]
                        i += 1
                        mask = (((op & 0x0F) << 8) | op2) << 4
                        for r in range(4, 16):
                            if mask & (1 << r):
                                val = read_stack_u32(vsp)
                                vsp = (vsp + 4) & 0xFFFFFFFF
                                if r in (14, 15) and val is not None:
                                    ret_addr = val
                    elif (op & 0xF0) == 0x90:
                        reg_num = op & 0x0F
                        if reg_num in regs:
                            vsp = int(regs[reg_num]) & 0xFFFFFFFF
                    elif (op & 0xF8) == 0xA0:
                        cnt = (op & 7) + 1
                        vsp = (vsp + cnt * 4) & 0xFFFFFFFF
                    elif (op & 0xF8) == 0xA8:
                        cnt = (op & 7) + 1
                        vsp = (vsp + cnt * 4) & 0xFFFFFFFF
                        ret_addr = read_stack_u32(vsp)
                        vsp = (vsp + 4) & 0xFFFFFFFF
                    elif op == 0xB0:
                        break
                    elif op == 0xB1 and i < len(opcodes):
                        op2 = opcodes[i]
                        i += 1
                        cnt = bin(op2 & 0x0F).count("1")
                        vsp = (vsp + cnt * 4) & 0xFFFFFFFF
                if ret_addr is None and depth == 0:
                    ret_addr = regs.get(14)
                new_regs = {k: v for k, v in regs.items() if k != 14}
                new_regs[13] = vsp
                return ret_addr, new_regs

        # 3. Thumb function prologue frame info from .symtab + executable code
        _, _, _, function_starts, functions = self.index
        fn_idx = bisect_right(function_starts, pc) - 1
        if fn_idx >= 0:
            fn_start, fn_end, _ = functions[fn_idx]
            if fn_start <= pc < fn_end:
                code = self._read_code(fn_start, min(64, fn_end - fn_start))
                if code:
                    cfa_off, lr_off = _analyze_thumb_prologue(code, fn_start, pc)
                    if lr_off is None:
                        # Leaf function (or before push in prologue): LR holds return address at depth 0
                        if depth == 0:
                            sp = regs.get(13)
                            new_regs = {k: v for k, v in regs.items() if k != 14}
                            if sp is not None:
                                new_regs[13] = (int(sp) + cfa_off) & 0xFFFFFFFF
                            return regs.get(14), new_regs
                        return None, {}
                    if 13 in regs and stack_bytes:
                        cfa = (int(regs[13]) + cfa_off) & 0xFFFFFFFF
                        ret_addr = read_stack_u32((cfa + lr_off) & 0xFFFFFFFF)
                        new_regs = {k: v for k, v in regs.items() if k != 14}
                        new_regs[13] = cfa
                        if ret_addr is not None:
                            return ret_addr, new_regs
                        if depth == 0 and regs.get(14):
                            return regs.get(14), new_regs

        # 4. LR-only fallback when unwind tables / frame info or stack are unavailable
        if depth == 0 and regs.get(14):
            return regs.get(14), {}
        return None, {}

    def resolve_call_chain(self, pc, call_context=None, driver_functions=()):
        """Resolve an operation/cut PC and optional call context into (call_chain, caller_source)."""
        first = self.resolve_pc(pc)
        if first is None:
            return [], None

        def annotate(loc):
            frame = dict(loc)
            if "file" not in frame:
                try:
                    cu_file = self._cu_file_for_pc(int(frame["pc"], 0))
                    if cu_file:
                        frame["cu_file"] = cu_file
                except (KeyError, TypeError, ValueError):
                    frame.pop("cu_file", None)
            frame["driver"] = is_driver_frame(frame, driver_functions)
            frame.pop("cu_file", None)
            return frame

        chain = [annotate(first)]

        # Pre-parsed list of PCs or frame dicts
        if isinstance(call_context, (list, tuple)):
            for item in call_context:
                loc = item if isinstance(item, dict) and "pc" in item else self.resolve_pc(item)
                if loc is None:
                    continue
                if loc.get("pc") == chain[-1].get("pc") and len(chain) == 1:
                    continue
                chain.append(annotate(loc))
            return chain, select_caller_frame(chain)

        parsed = parse_call_context(call_context)
        if not parsed:
            return chain, select_caller_frame(chain)

        regs = {}
        if parsed.get("sp"):
            regs[13] = parsed["sp"]
        if parsed.get("lr"):
            regs[14] = parsed["lr"]
        if parsed.get("r7"):
            regs[7] = parsed["r7"]
        if parsed.get("r11"):
            regs[11] = parsed["r11"]
        stack_base = parsed.get("stack_base", 0)
        stack_bytes = parsed.get("stack_bytes", b"")

        curr_pc = int(str(first["pc"]), 0) & ~1
        seen = {(curr_pc, regs.get(13))}
        for depth in range(16):
            ret_addr, next_regs = self._unwind_step(curr_pc, regs, stack_base, stack_bytes, depth)
            callsite = self._return_address_to_callsite(ret_addr)
            if callsite is None:
                break
            state_key = (callsite, next_regs.get(13))
            if state_key in seen:
                break
            seen.add(state_key)
            loc = self.resolve_pc(callsite)
            if loc is None:
                break
            # Stop if we unwound outside any known function/code on depth > 0
            if depth > 0 and loc.get("resolution") == "address_only" and self._read_code(callsite, 2) is None:
                break
            chain.append(annotate(loc))
            if not next_regs or 13 not in next_regs:
                break
            curr_pc = callsite
            regs = next_regs

        return chain, select_caller_frame(chain)

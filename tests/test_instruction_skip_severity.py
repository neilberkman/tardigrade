#!/usr/bin/env python3
"""Unit tests for instruction-skip severity classification."""

from __future__ import annotations

import sys
import copy
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
import tempfile

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import compute_verdict, summarize_runtime_sweep
from fault_classification import (
    classify_failure_class,
    classify_instruction_skip_severity,
    is_instruction_skip_nonsecurity_wrong_image,
    result_has_issues,
    result_is_brick,
    result_issue_reasons,
    selected_unexpected_boot_slot,
)
from finding_validator import _validate_instruction_skip, validate_runtime_findings
from profile_loader import ProfileError, _parse_instruction_skip_config


def _profile_stub(severity_model: str = "security"):
    slot = lambda base, size: SimpleNamespace(base=base, size=size)
    return SimpleNamespace(
        memory=SimpleNamespace(
            slots={
                "exec": slot(0x00000000, 0x40000),
                "staging": slot(0x00040000, 0x40000),
            },
            page_size=4096,
        ),
        expect=SimpleNamespace(control_outcome="success", should_find_issues=False),
        fault_sweep=SimpleNamespace(
            instruction_skip_config=SimpleNamespace(severity_model=severity_model)
        ),
    )


class ParseSeverityModelTests(unittest.TestCase):
    def test_instruction_skip_config_defaults_to_security_model(self) -> None:
        cfg = _parse_instruction_skip_config(
            {"target_addresses": [{"start": "0x1000", "end": "0x1100"}]}
        )
        self.assertEqual(cfg.severity_model, "security")

    def test_instruction_skip_config_accepts_availability_model(self) -> None:
        cfg = _parse_instruction_skip_config(
            {
                "target_addresses": [{"start": "0x1000", "end": "0x1100"}],
                "severity_model": "availability",
            }
        )
        self.assertEqual(cfg.severity_model, "availability")

    def test_instruction_skip_config_rejects_unknown_severity_model(self) -> None:
        with self.assertRaises(ProfileError):
            _parse_instruction_skip_config(
                {
                    "target_addresses": [{"start": "0x1000", "end": "0x1100"}],
                    "severity_model": "bogus",
                }
            )

    def test_example_profiles_set_security_model(self) -> None:
        profiles = {
            "nxboot_style_instruction_skip_severity.yaml": True,
            "resilient_instruction_skip_severity.yaml": False,
        }
        for relpath, should_find_issues in profiles.items():
            with self.subTest(profile=relpath):
                raw = yaml.safe_load(
                    (ROOT / "profiles" / relpath).read_text(encoding="utf-8")
                )
                cfg = ((raw.get("fault_sweep") or {}).get("instruction_skip_config") or {})
                self.assertEqual(cfg.get("severity_model"), "security")
                expect = raw.get("expect") or {}
                self.assertEqual(
                    bool(expect.get("should_find_issues", False)), should_find_issues
                )

    def test_nxboot_severity_profile_corrupted_update_can_boot_from_exec_on_crc_bypass(self) -> None:
        import ast
        import struct
        from elftools.elf.elffile import ELFFile
        from boot_outcomes import boot_outcome_after_stop
        from fault_plan import CalibrationInputs, build_fault_plan
        from profile_loader import load_profile
        from thumb_instructions import build_instruction_skip_patch_plan

        profile = load_profile(
            ROOT / "profiles" / "nxboot_style_instruction_skip_severity.yaml",
            strict=True,
            validate_runtime=True,
        )
        self.assertEqual(profile.fault_sweep.instruction_skip_config.severity_model, "security")
        self.assertTrue(profile.expect.should_find_issues)

        exec_slot = profile.memory.slots["exec"]
        staging_slot = profile.memory.slots["staging"]
        flash_base = 0x10000000
        flash_size = 0x80000
        sram_base = int(profile.memory.sram_start)
        sram_end = int(profile.memory.sram_end)
        sram_size = sram_end - sram_base
        header_magic = 0x534F584E
        header_magic_int = 0xACA0ABB0
        slot_size = exec_slot.size
        tertiary_base = staging_slot.base + slot_size

        # Load real bootloader ELF segments and real validate_image symbol address.
        elf_path = ROOT / profile.bootloader_elf
        base_flash = bytearray([0xFF] * flash_size)
        with open(elf_path, "rb") as handle:
            elf = ELFFile(handle)
            symtab = elf.get_section_by_name(".symtab")
            validate_sym = symtab.get_symbol_by_name("validate_image")[0]
            validate_addr = validate_sym["st_value"] & ~1
            for seg in elf.iter_segments():
                if seg["p_type"] != "PT_LOAD":
                    continue
                paddr = int(seg["p_paddr"])
                data = seg.data()
                if flash_base <= paddr and paddr + len(data) <= flash_base + flash_size:
                    off = paddr - flash_base
                    base_flash[off : off + len(data)] = data

        exec_img = (ROOT / profile.images["exec"]).read_bytes()
        staging_img = (ROOT / profile.images["staging"]).read_bytes()
        base_flash[exec_slot.base - flash_base : exec_slot.base - flash_base + len(exec_img)] = exec_img
        base_flash[
            staging_slot.base - flash_base : staging_slot.base - flash_base + len(staging_img)
        ] = staging_img

        # Apply profile pre_boot_state writes (corrupting staging header CRC).
        for write in profile.pre_boot_state:
            addr = int(write.address)
            struct.pack_into("<I", base_flash, addr - flash_base, int(write.u32))

        class _CpuLockup(Exception):
            pass

        def _add_with_carry(a: int, b: int, cin: int) -> tuple[int, int, int, int, int]:
            u = (a & 0xFFFFFFFF) + (b & 0xFFFFFFFF) + (cin & 1)
            res = u & 0xFFFFFFFF
            c = 1 if u > 0xFFFFFFFF else 0
            n = (res >> 31) & 1
            z = 1 if res == 0 else 0
            sa = a - 0x100000000 if (a & 0x80000000) else a
            sb = b - 0x100000000 if (b & 0x80000000) else b
            sres = res - 0x100000000 if (res & 0x80000000) else res
            v = 1 if (sa + sb + cin) != sres else 0
            return res, n, z, c, v

        def _exec_validate_image(flash_mem: bytearray, slot_id: int) -> int:
            """Execute the real Thumb-16 instructions of validate_image from flash_mem."""
            sram = bytearray(sram_size)
            regs = [0] * 16
            regs[0] = slot_id & 0xFFFFFFFF
            regs[13] = sram_end - 0x100
            sentinel_lr = 0xFFFFFFF9
            regs[14] = sentinel_lr
            regs[15] = validate_addr
            fl_n = fl_z = fl_c = fl_v = 0

            def rd8(addr: int) -> int:
                addr &= 0xFFFFFFFF
                if flash_base <= addr < flash_base + flash_size:
                    return flash_mem[addr - flash_base]
                if sram_base <= addr < sram_end:
                    return sram[addr - sram_base]
                raise _CpuLockup(f"unmapped read8 0x{addr:08X}")

            def rd16(addr: int) -> int:
                return rd8(addr) | (rd8(addr + 1) << 8)

            def rd32(addr: int) -> int:
                return (
                    rd8(addr)
                    | (rd8(addr + 1) << 8)
                    | (rd8(addr + 2) << 16)
                    | (rd8(addr + 3) << 24)
                )

            def wr8(addr: int, val: int) -> None:
                addr &= 0xFFFFFFFF
                if sram_base <= addr < sram_end:
                    sram[addr - sram_base] = val & 0xFF
                    return
                raise _CpuLockup(f"unmapped write8 0x{addr:08X}")

            def wr32(addr: int, val: int) -> None:
                addr &= 0xFFFFFFFF
                if sram_base <= addr <= sram_end - 4:
                    struct.pack_into("<I", sram, addr - sram_base, val & 0xFFFFFFFF)
                    return
                raise _CpuLockup(f"unmapped write32 0x{addr:08X}")

            for _ in range(2_000_000):
                pc = regs[15]
                if pc == (sentinel_lr & ~1):
                    return regs[0]
                hw = rd16(pc)
                next_pc = (pc + 2) & 0xFFFFFFFF

                if hw == 0xBF00:
                    pass
                elif (hw & 0xFE00) == 0xB400:  # PUSH
                    rlist = hw & 0xFF
                    push_lr = (hw >> 8) & 1
                    to_push = [i for i in range(8) if (rlist >> i) & 1]
                    if push_lr:
                        to_push.append(14)
                    regs[13] = (regs[13] - 4 * len(to_push)) & 0xFFFFFFFF
                    for idx, rnum in enumerate(to_push):
                        wr32(regs[13] + 4 * idx, regs[rnum])
                elif (hw & 0xFE00) == 0xBC00:  # POP
                    rlist = hw & 0xFF
                    pop_pc = (hw >> 8) & 1
                    to_pop = [i for i in range(8) if (rlist >> i) & 1]
                    addr = regs[13]
                    for rnum in to_pop:
                        regs[rnum] = rd32(addr)
                        addr = (addr + 4) & 0xFFFFFFFF
                    if pop_pc:
                        target = rd32(addr)
                        addr = (addr + 4) & 0xFFFFFFFF
                        regs[13] = addr
                        if target == sentinel_lr:
                            return regs[0]
                        if (target & 1) == 0 or not (
                            flash_base <= (target & ~1) < flash_base + flash_size
                        ):
                            # On platforms/cortex_m0_mapped_faultctrl.repl, vector 0x0C is 0,
                            # so INVSTATE HardFault immediately enters CPU lockup.
                            raise _CpuLockup(f"invalid POP pc=0x{target:08X}")
                        next_pc = target & ~1
                    else:
                        regs[13] = addr
                elif (hw & 0xFF80) == 0xB000:  # ADD sp, #imm7*4
                    regs[13] = (regs[13] + ((hw & 0x7F) << 2)) & 0xFFFFFFFF
                elif (hw & 0xFF80) == 0xB080:  # SUB sp, #imm7*4
                    regs[13] = (regs[13] - ((hw & 0x7F) << 2)) & 0xFFFFFFFF
                elif (hw & 0xF800) == 0x0000:  # LSLS imm5
                    imm5 = (hw >> 6) & 0x1F
                    rm = (hw >> 3) & 7
                    rd = hw & 7
                    val = regs[rm]
                    if imm5 != 0:
                        fl_c = (val >> (32 - imm5)) & 1
                        val = (val << imm5) & 0xFFFFFFFF
                    regs[rd] = val
                    fl_n = (val >> 31) & 1
                    fl_z = 1 if val == 0 else 0
                elif (hw & 0xF800) == 0x0800:  # LSRS imm5
                    imm5 = (hw >> 6) & 0x1F
                    rm = (hw >> 3) & 7
                    rd = hw & 7
                    shift = 32 if imm5 == 0 else imm5
                    fl_c = (regs[rm] >> (shift - 1)) & 1
                    val = 0 if shift == 32 else (regs[rm] >> shift)
                    regs[rd] = val
                    fl_n = (val >> 31) & 1
                    fl_z = 1 if val == 0 else 0
                elif (hw & 0xF800) == 0x1800:  # ADDS/SUBS reg/imm3
                    sub_op = (hw >> 9) & 3
                    arg = (hw >> 6) & 7
                    rn = (hw >> 3) & 7
                    rd = hw & 7
                    if sub_op == 0:
                        res, fl_n, fl_z, fl_c, fl_v = _add_with_carry(regs[rn], regs[arg], 0)
                    elif sub_op == 1:
                        res, fl_n, fl_z, fl_c, fl_v = _add_with_carry(
                            regs[rn], (~regs[arg]) & 0xFFFFFFFF, 1
                        )
                    elif sub_op == 2:
                        res, fl_n, fl_z, fl_c, fl_v = _add_with_carry(regs[rn], arg, 0)
                    else:
                        res, fl_n, fl_z, fl_c, fl_v = _add_with_carry(
                            regs[rn], (~arg) & 0xFFFFFFFF, 1
                        )
                    regs[rd] = res
                elif (hw & 0xE000) == 0x2000:  # MOVS/CMP/ADDS/SUBS imm8
                    op = (hw >> 11) & 3
                    rdn = (hw >> 8) & 7
                    imm8 = hw & 0xFF
                    if op == 0:
                        regs[rdn] = imm8
                        fl_n = 0
                        fl_z = 1 if imm8 == 0 else 0
                    elif op == 1:
                        _, fl_n, fl_z, fl_c, fl_v = _add_with_carry(
                            regs[rdn], (~imm8) & 0xFFFFFFFF, 1
                        )
                    elif op == 2:
                        regs[rdn], fl_n, fl_z, fl_c, fl_v = _add_with_carry(regs[rdn], imm8, 0)
                    else:
                        regs[rdn], fl_n, fl_z, fl_c, fl_v = _add_with_carry(
                            regs[rdn], (~imm8) & 0xFFFFFFFF, 1
                        )
                elif (hw & 0xFC00) == 0x4000:  # Data-processing register
                    op = (hw >> 6) & 0xF
                    rm = (hw >> 3) & 7
                    rdn = hw & 7
                    if op == 0x0:  # ANDS
                        val = regs[rdn] & regs[rm]
                        regs[rdn], fl_n, fl_z = val, (val >> 31) & 1, int(val == 0)
                    elif op == 0x1:  # EORS
                        val = regs[rdn] ^ regs[rm]
                        regs[rdn], fl_n, fl_z = val, (val >> 31) & 1, int(val == 0)
                    elif op == 0x5:  # ADCS
                        regs[rdn], fl_n, fl_z, fl_c, fl_v = _add_with_carry(
                            regs[rdn], regs[rm], fl_c
                        )
                    elif op == 0x6:  # SBCS
                        regs[rdn], fl_n, fl_z, fl_c, fl_v = _add_with_carry(
                            regs[rdn], (~regs[rm]) & 0xFFFFFFFF, fl_c
                        )
                    elif op == 0x8:  # TST
                        val = regs[rdn] & regs[rm]
                        fl_n, fl_z = (val >> 31) & 1, int(val == 0)
                    elif op == 0x9:  # RSBS rd, rn, #0
                        regs[rdn], fl_n, fl_z, fl_c, fl_v = _add_with_carry(
                            0, (~regs[rm]) & 0xFFFFFFFF, 1
                        )
                    elif op == 0xA:  # CMP
                        _, fl_n, fl_z, fl_c, fl_v = _add_with_carry(
                            regs[rdn], (~regs[rm]) & 0xFFFFFFFF, 1
                        )
                    elif op == 0xC:  # ORRS
                        val = regs[rdn] | regs[rm]
                        regs[rdn], fl_n, fl_z = val, (val >> 31) & 1, int(val == 0)
                    elif op == 0xE:  # BICS
                        val = regs[rdn] & ((~regs[rm]) & 0xFFFFFFFF)
                        regs[rdn], fl_n, fl_z = val, (val >> 31) & 1, int(val == 0)
                    elif op == 0xF:  # MVNS
                        val = (~regs[rm]) & 0xFFFFFFFF
                        regs[rdn], fl_n, fl_z = val, (val >> 31) & 1, int(val == 0)
                    else:
                        self.fail(f"Unhandled data-proc op 0x{op:X} (hw=0x{hw:04X}) at 0x{pc:08X}")
                elif (hw & 0xFF00) == 0x4400:  # ADD high reg
                    dn = (((hw >> 7) & 1) << 3) | (hw & 7)
                    rm = (hw >> 3) & 0xF
                    regs[dn] = (regs[dn] + regs[rm]) & 0xFFFFFFFF
                elif (hw & 0xFF00) == 0x4600:  # MOV high reg
                    dn = (((hw >> 7) & 1) << 3) | (hw & 7)
                    rm = (hw >> 3) & 0xF
                    regs[dn] = regs[rm]
                elif (hw & 0xF800) == 0x4800:  # LDR literal
                    rt = (hw >> 8) & 7
                    addr = ((pc + 4) & ~3) + ((hw & 0xFF) << 2)
                    regs[rt] = rd32(addr)
                elif (hw & 0xFE00) == 0x5400:  # STRB reg
                    rm = (hw >> 6) & 7
                    rn = (hw >> 3) & 7
                    rt = hw & 7
                    wr8(regs[rn] + regs[rm], regs[rt])
                elif (hw & 0xF800) == 0x6800:  # LDR imm5*4
                    imm5 = (hw >> 6) & 0x1F
                    rn = (hw >> 3) & 7
                    rt = hw & 7
                    regs[rt] = rd32(regs[rn] + (imm5 << 2))
                elif (hw & 0xF800) == 0x7800:  # LDRB imm5
                    imm5 = (hw >> 6) & 0x1F
                    rn = (hw >> 3) & 7
                    rt = hw & 7
                    regs[rt] = rd8(regs[rn] + imm5)
                elif (hw & 0xF800) == 0x8800:  # LDRH imm5*2
                    imm5 = (hw >> 6) & 0x1F
                    rn = (hw >> 3) & 7
                    rt = hw & 7
                    regs[rt] = rd16(regs[rn] + (imm5 << 1))
                elif (hw & 0xF000) == 0xD000 and ((hw >> 8) & 0xF) < 0xE:  # B<cond>
                    cond = (hw >> 8) & 0xF
                    imm8 = hw & 0xFF
                    if imm8 & 0x80:
                        imm8 -= 256
                    taken = {
                        0x0: fl_z == 1,
                        0x1: fl_z == 0,
                        0x2: fl_c == 1,
                        0x3: fl_c == 0,
                        0x8: fl_c == 1 and fl_z == 0,
                        0x9: fl_c == 0 or fl_z == 1,
                    }.get(cond)
                    if taken is None:
                        self.fail(f"Unhandled branch cond 0x{cond:X} at 0x{pc:08X}")
                    if taken:
                        next_pc = (pc + 4 + (imm8 << 1)) & 0xFFFFFFFF
                elif (hw & 0xF800) == 0xE000:  # B imm11
                    imm11 = hw & 0x7FF
                    if imm11 & 0x400:
                        imm11 -= 2048
                    next_pc = (pc + 4 + (imm11 << 1)) & 0xFFFFFFFF
                else:
                    self.fail(f"Unhandled Thumb-16 opcode 0x{hw:04X} at 0x{pc:08X}")
                regs[15] = next_pc
            self.fail("validate_image exceeded step budget")

        # Load real runtime evaluator/classifier functions from run_runtime_fault_sweep.py.
        runtime_src = (SCRIPTS / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
        tree = ast.parse(runtime_src, filename=str(SCRIPTS / "run_runtime_fault_sweep.py"))
        wanted = {
            "normalize_signal_token",
            "_match_configured_image_hash",
            "collect_recovery_execution_evidence",
            "recovery_failure_outcome",
            "evaluate_boot_outcome",
            "classify_fault_result",
        }
        selected_nodes = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]
        self.assertEqual({n.name for n in selected_nodes}, wanted)
        compiled_eval = compile(
            ast.fix_missing_locations(ast.Module(body=selected_nodes, type_ignores=[])),
            str(SCRIPTS / "run_runtime_fault_sweep.py"),
            "exec",
        )

        def _run_boot_model(skip_addr: int | None) -> dict:
            flash_mem = bytearray(base_flash)
            if skip_addr is not None:
                def _rd_hw(addr: int) -> int | None:
                    if flash_base <= addr <= flash_base + flash_size - 2:
                        return struct.unpack_from("<H", flash_mem, addr - flash_base)[0]
                    return None

                patch = build_instruction_skip_patch_plan(
                    _rd_hw,
                    skip_addr,
                    profile.fault_sweep.instruction_skip_config.skip_count,
                    patch_model="nop",
                )
                self.assertTrue(patch["supported"], f"patch unsupported at 0x{skip_addr:08X}")
                for addr, hw in zip(patch["patched_addresses"], patch["patched_halfwords"]):
                    struct.pack_into("<H", flash_mem, addr - flash_base, hw)

            def _slot_base(slot_id: int) -> int:
                return (exec_slot.base, staging_slot.base, tertiary_base)[slot_id]

            def _read_hdr(slot_id: int) -> tuple[int, int, int, int]:
                base = _slot_base(slot_id) - flash_base
                magic, hdr_sz_ver, crc, size = struct.unpack_from("<IIII", flash_mem, base)
                return magic, (hdr_sz_ver >> 16) & 0xFFFF, crc, size

            def _copy_partition(dst_slot: int, src_slot: int, is_update: bool, upd_slot: int) -> None:
                src_off = _slot_base(src_slot) - flash_base
                dst_off = _slot_base(dst_slot) - flash_base
                src_magic = struct.unpack_from("<I", flash_mem, src_off)[0]
                is_int = (src_magic & 0xFFFFFFF0) == header_magic_int
                if is_int:
                    new_magic = header_magic
                else:
                    new_magic = header_magic_int | ((upd_slot & 0x3) if is_update else 0)
                flash_mem[dst_off : dst_off + slot_size] = flash_mem[src_off : src_off + slot_size]
                struct.pack_into("<I", flash_mem, dst_off, new_magic)

            def _erase_first_sector(slot_id: int) -> None:
                off = _slot_base(slot_id) - flash_base
                flash_mem[off : off + 0x1000] = b"\xFF" * 0x1000

            vtor_value = 0
            pc_value = 0
            locked_up = False
            stop_reason = "no_boot_stall(0.50s_emulated)"
            try:
                # Mirror bootloader_nxboot.c get_state() + Reset_Handler() calling
                # the real ELF validate_image() binary.
                pri_magic, _, pri_crc, _ = _read_hdr(0)
                upd_magic, _, upd_crc, _ = _read_hdr(1)
                rec_valid = bool(_exec_validate_image(flash_mem, 2))
                pri_confirmed = pri_magic == header_magic
                pri_valid = bool(_exec_validate_image(flash_mem, 0))
                next_boot = "none"
                if upd_magic == header_magic and _exec_validate_image(flash_mem, 1):
                    if not pri_valid or pri_crc != upd_crc:
                        next_boot = "update"
                    else:
                        _erase_first_sector(1)

                if next_boot == "update":
                    abort_update = False
                    if pri_confirmed and _exec_validate_image(flash_mem, 0):
                        if not rec_valid:
                            _copy_partition(2, 0, False, 0)
                            if not _exec_validate_image(flash_mem, 2):
                                abort_update = True
                    if not abort_update:
                        _copy_partition(0, 1, True, 1)
                        _erase_first_sector(1)

                # try_boot: validate header + vector_looks_valid + jump_to_primary.
                boot_magic, boot_hdr_size, _, _ = _read_hdr(0)
                magic_ok = (boot_magic == header_magic) or (
                    (boot_magic & 0xFFFFFFF0) == header_magic_int
                )
                if magic_ok and 128 <= boot_hdr_size <= 0x1000:
                    img_base = exec_slot.base + boot_hdr_size
                    sp, rv = struct.unpack_from("<II", flash_mem, img_base - flash_base)
                    pc = rv & ~1
                    if (
                        sram_base <= sp <= sram_end
                        and (rv & 1) == 1
                        and img_base <= pc < exec_slot.base + slot_size
                    ):
                        vtor_value = img_base
                        pc_value = pc
                        stop_reason = "vtor_captured"
            except _CpuLockup:
                locked_up = True
                pc_value = 0xEFFFFFFE
                stop_reason = "cpu_lockup"

            class _Bus:
                def ReadDoubleWord(self, addr: int) -> int:
                    addr = int(addr) & 0xFFFFFFFF
                    if flash_base <= addr <= flash_base + flash_size - 4:
                        return struct.unpack_from("<I", flash_mem, addr - flash_base)[0]
                    return 0

            cpu = SimpleNamespace(
                Model="cortex-m0+",
                IsLockedUp=locked_up,
                XProgramStatusRegister=0,
                ExecutedInstructions=5000,
                GetRegisterUnsafe=lambda idx: pc_value if idx == 15 else 0,
            )
            captured = stop_reason == "vtor_captured"
            ns = {
                "as_int": int,
                "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
                "bus": _Bus(),
                "monitor": SimpleNamespace(Machine={"sysbus.cpu": cpu}),
                "slot_ranges": {
                    "exec": (exec_slot.base, exec_slot.base + exec_slot.size),
                    "staging": (staging_slot.base, staging_slot.base + staging_slot.size),
                },
                "sram_start": sram_base,
                "sram_end": sram_end,
                "sticky_vtor": {
                    "captured": captured,
                    "value": vtor_value,
                    "slot": "exec" if captured else None,
                },
                "sticky_pc": {
                    "captured": captured,
                    "value": pc_value,
                    "slot": "exec" if captured else None,
                },
                "success_vtor_slot": profile.success_criteria.vtor_in_slot,
                "success_pc_slot": "",
                "success_vector_offset": int(profile.success_criteria.vector_table_offset),
                "success_image_hash": False,
                "success_image_hash_slot": "",
                "success_marker_addr": int(profile.success_criteria.marker_address or 0),
                "success_marker_value": int(profile.success_criteria.marker_value or 0),
                "success_otadata_expect": {},
                "success_otadata_expect_scope": "always",
                "success_allow_fault_after_success": False,
                "success_terminal_after_reset": False,
                "security_anti_rollback": False,
                "max_reset_vector_offset": None,
                "allowed_image_hashes": [],
                "expected_exec_sha256": "",
                "image_exec_sha256": "",
                "image_staging_sha256": "",
                "expected_image_name": "",
                "FAULT_EXCEPTION_NUMBERS": (2, 3, 4, 5, 6),
                "boot_outcome_after_stop": boot_outcome_after_stop,
                "collect_otadata_signals": lambda: {},
                "evaluate_structured_success_checks": lambda *_a: {"requested": False, "all_ok": True},
                "capture_boot_registers": lambda: None,
            }
            exec(compiled_eval, ns)

            eff_criteria = {
                "vtor_slot": profile.success_criteria.vtor_in_slot,
                "vector_offset": int(profile.success_criteria.vector_table_offset),
            }
            p2_status = {"reason": stop_reason, "instruction_skip_mode": True}
            outcome, boot_slot, signals = ns["evaluate_boot_outcome"](
                vtor_value,
                pc_value,
                fault_injected=skip_addr is not None,
                effective_criteria=eff_criteria,
                p2_status=p2_status,
            )
            if locked_up and outcome != "success":
                outcome = "bus_fault"
            row = {
                "is_control": skip_addr is None,
                "fault_injected": skip_addr is not None,
                "fault_at": -1 if skip_addr is None else skip_addr,
                "fault_type": "control" if skip_addr is None else f"i:0x{skip_addr:X}:nop",
                "boot_outcome": outcome,
                "boot_slot": boot_slot,
                "effective_success_criteria": eff_criteria,
                "instruction_skip_severity_model": profile.fault_sweep.instruction_skip_config.severity_model,
                "signals": signals,
            }
            row["fault_class"] = ns["classify_fault_result"](
                outcome, boot_slot, signals, eff_criteria
            )
            return row

        control_row = _run_boot_model(None)
        self.assertEqual(control_row["boot_outcome"], "success")
        self.assertEqual(control_row["boot_slot"], "exec")
        self.assertTrue(control_row["signals"]["marker_ok"])

        expected_outcomes = {
            0x100000D8: ("success", "exec", None),
            0x100000DA: ("success", "exec", None),
            0x100000DC: ("success", "exec", None),
            0x100000DE: ("wrong_image", "exec", "security_bypass"),
            0x100000E0: ("wrong_image", "exec", "security_bypass"),
            0x100000E2: ("wrong_image", "exec", "security_bypass"),
            0x100000E4: ("bus_fault", None, "dos_crash"),
        }

        row_by_addr: dict[int, dict] = {}
        for quick, expected_issues in ((False, 3), (True, 2)):
            with self.subTest(quick=quick):
                plan = build_fault_plan(profile, CalibrationInputs(0, 0), quick=quick)
                addrs = [int(ft.split(":")[1], 16) for ft in plan.fault_types_list]
                rows = [control_row]
                for addr in addrs:
                    row = row_by_addr.get(addr)
                    if row is None:
                        row = _run_boot_model(addr)
                        row_by_addr[addr] = row
                    exp_outcome, exp_slot, exp_sev = expected_outcomes[addr]
                    self.assertEqual(row["boot_outcome"], exp_outcome, f"addr=0x{addr:08X}")
                    self.assertEqual(row["boot_slot"], exp_slot, f"addr=0x{addr:08X}")
                    if exp_sev is not None:
                        sev = classify_instruction_skip_severity(row, expected_outcome="success")
                        self.assertEqual(sev["severity"], exp_sev, f"addr=0x{addr:08X}")
                    if exp_sev == "security_bypass":
                        self.assertFalse(row["signals"]["marker_ok"], f"addr=0x{addr:08X}")
                        self.assertEqual(row["signals"]["marker_actual"], "0x00000002")
                        self.assertTrue(result_has_issues(row, "success"))
                    elif exp_sev == "dos_crash":
                        self.assertFalse(result_has_issues(row, "success"))
                    rows.append(row)

                summary = summarize_runtime_sweep(
                    rows,
                    total_writes=0,
                    profile=profile,
                    expected_fault_points=len(addrs),
                )
                verdict = compute_verdict(summary, profile.expect)
                self.assertTrue(summary["campaign_complete"])
                self.assertEqual(summary["timeout_points"], 0)
                self.assertEqual(summary["security_bypass_points"], expected_issues)
                self.assertEqual(summary["dos_crash_points"], 1)
                self.assertEqual(summary["issue_points"], expected_issues)
                self.assertEqual(
                    verdict,
                    f"PASS — found {expected_issues} issue points (expected)",
                )


class SeverityClassificationTests(unittest.TestCase):
    def test_default_security_model_treats_no_boot_as_dos_only(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "no_boot",
            "fault_injected": True,
        }
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "dos_crash")
        self.assertFalse(result_has_issues(result, "success"))
        self.assertFalse(result_is_brick(result))
        self.assertEqual(classify_failure_class(result), "single_boot_failure")

    def test_availability_model_keeps_no_boot_as_issue(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "no_boot",
            "fault_injected": True,
            "instruction_skip_severity_model": "availability",
        }
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "dos_crash")
        self.assertTrue(result_has_issues(result, "success"))
        self.assertFalse(result_is_brick(result))
        self.assertEqual(classify_failure_class(result), "single_boot_failure")

    def test_wrong_image_is_security_bypass(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "fault_injected": True,
        }
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "security_bypass")
        self.assertTrue(result_has_issues(result, "success"))

    def test_unexpected_slot_with_bus_fault_is_security_bypass(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "bus_fault",
            "boot_slot": "staging",
            "fault_injected": True,
            "effective_success_criteria": {"vtor_slot": "exec", "image_hash_slot": ""},
            "signals": {"vtor_slot": "staging", "vtor_ok": False, "expectations_met": False},
        }
        self.assertTrue(selected_unexpected_boot_slot(result))
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "security_bypass")
        self.assertTrue(result_has_issues(result, "success"))
        self.assertFalse(result_is_brick(result))
        self.assertEqual(classify_failure_class(result), "wrong_image")

    def test_unexpected_slot_with_timeout_is_security_bypass(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "success",
            "boot_slot": "staging",
            "timeout": True,
            "fault_injected": True,
            "effective_success_criteria": {"vtor_slot": "exec", "image_hash_slot": ""},
            "signals": {"vtor_slot": "staging", "vtor_ok": False, "expectations_met": False},
        }
        self.assertTrue(selected_unexpected_boot_slot(result))
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "security_bypass")
        self.assertTrue(result_has_issues(result, "success"))
        self.assertEqual(classify_failure_class(result), "wrong_image")

    def test_correct_slot_with_bus_fault_stays_dos_only(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "bus_fault",
            "boot_slot": "exec",
            "fault_injected": True,
            "effective_success_criteria": {"vtor_slot": "exec", "image_hash_slot": ""},
            "signals": {"vtor_ok": True},
        }
        self.assertFalse(selected_unexpected_boot_slot(result))
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "dos_crash")
        self.assertFalse(result_has_issues(result, "success"))
        self.assertEqual(classify_failure_class(result), "single_boot_failure")

    def test_known_good_exec_hash_is_not_security_bypass(self) -> None:
        result = {
            "fault_type": "i:0x0056:nop",
            "fault_injected": True,
            "boot_outcome": "wrong_image",
            "boot_slot": "exec",
            "signals": {
                "execution_observed": True,
                "marker_ok": False,
                "image_hash_match": "exec_image",
                "image_hash_slot": "exec",
                "otadata_expect_ok": True,
                "pc_ok": True,
                "reset_vector_offset_ok": True,
                "vtor_ok": True,
            },
        }
        self.assertTrue(is_instruction_skip_nonsecurity_wrong_image(result))
        self.assertIsNone(
            classify_instruction_skip_severity(result, expected_outcome="success")
        )
        self.assertFalse(result_has_issues(result, "success"))

    def test_vtor_handoff_skip_is_not_security_bypass_in_security_model(self) -> None:
        result = {
            "fault_type": "i:0x00ce:nop",
            "fault_injected": True,
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "signals": {
                "execution_observed": True,
                "marker_ok": True,
                "otadata_expect_ok": True,
                "pc_ok": True,
                "reset_vector_offset_ok": True,
                "vtor_ok": False,
            },
        }
        self.assertTrue(is_instruction_skip_nonsecurity_wrong_image(result))
        self.assertIsNone(
            classify_instruction_skip_severity(result, expected_outcome="success")
        )
        self.assertFalse(result_has_issues(result, "success"))

    def test_nonsecurity_wrong_image_still_counts_in_availability_model(self) -> None:
        result = {
            "fault_type": "i:0x00ce:nop",
            "fault_injected": True,
            "boot_outcome": "wrong_image",
            "boot_slot": "staging",
            "instruction_skip_severity_model": "availability",
            "signals": {
                "execution_observed": True,
                "marker_ok": True,
                "otadata_expect_ok": True,
                "pc_ok": True,
                "reset_vector_offset_ok": True,
                "vtor_ok": False,
            },
        }
        self.assertTrue(is_instruction_skip_nonsecurity_wrong_image(result))
        self.assertTrue(result_has_issues(result, "success"))

    def test_anti_rollback_failure_is_not_suppressed(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "fault_injected": True,
            "boot_outcome": "wrong_image",
            "boot_slot": "exec",
            "signals": {
                "anti_rollback_ok": False,
                "execution_observed": True,
                "image_hash_match": "exec_image",
                "marker_ok": False,
                "otadata_expect_ok": True,
                "pc_ok": True,
                "reset_vector_offset_ok": True,
                "vtor_ok": True,
            },
        }
        self.assertFalse(is_instruction_skip_nonsecurity_wrong_image(result))
        severity = classify_instruction_skip_severity(result, expected_outcome="success")
        self.assertEqual(severity["severity"], "security_bypass")
        self.assertTrue(result_has_issues(result, "success"))

    def _build_runtime_evaluator_env(self):
        import ast
        from boot_outcomes import boot_outcome_after_stop

        runtime_src = (SCRIPTS / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
        tree = ast.parse(runtime_src, filename=str(SCRIPTS / "run_runtime_fault_sweep.py"))
        wanted = {
            "normalize_signal_token",
            "_match_configured_image_hash",
            "collect_recovery_execution_evidence",
            "recovery_failure_outcome",
            "evaluate_boot_outcome",
            "classify_fault_result",
        }
        selected = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]
        self.assertEqual({n.name for n in selected}, wanted)

        slots = {"exec": (0x2000, 0x3000), "staging": (0x4000, 0x5000)}
        vectors = {
            0x2000: 0x20000100,
            0x2004: 0x2041,
            0x4000: 0x20000100,
            0x4004: 0x4041,
        }
        sticky_vtor = {"captured": True, "value": 0x4000, "slot": "staging"}
        sticky_pc = {"captured": True, "value": 0x4040, "slot": "staging"}

        class _Bus:
            def ReadDoubleWord(self, addr):
                return vectors.get(int(addr), 0)

        cpu = SimpleNamespace(
            Model="cortex-m4",
            IsLockedUp=False,
            XProgramStatusRegister=0,
            ExecutedInstructions=100,
            GetRegisterUnsafe=lambda idx: 0x4040 if idx == 15 else 0,
        )
        ns = {
            "as_int": int,
            "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
            "bus": _Bus(),
            "monitor": SimpleNamespace(Machine={"sysbus.cpu": cpu}),
            "slot_ranges": slots,
            "sram_start": 0x20000000,
            "sram_end": 0x20040000,
            "sticky_vtor": sticky_vtor,
            "sticky_pc": sticky_pc,
            "success_vtor_slot": "exec",
            "success_pc_slot": "",
            "success_vector_offset": 0,
            "success_image_hash": False,
            "success_image_hash_slot": "",
            "success_marker_addr": 0,
            "success_marker_value": 0,
            "success_otadata_expect": {},
            "success_otadata_expect_scope": "always",
            "success_allow_fault_after_success": False,
            "success_terminal_after_reset": False,
            "security_anti_rollback": False,
            "max_reset_vector_offset": None,
            "allowed_image_hashes": [],
            "expected_exec_sha256": "",
            "image_exec_sha256": "",
            "image_staging_sha256": "",
            "expected_image_name": "",
            "FAULT_EXCEPTION_NUMBERS": (2, 3, 4, 5, 6),
            "boot_outcome_after_stop": boot_outcome_after_stop,
            "collect_otadata_signals": lambda: {},
            "evaluate_structured_success_checks": lambda *_a: {"requested": False, "all_ok": True},
            "capture_boot_registers": lambda: None,
        }
        mod = ast.Module(body=selected, type_ignores=[])
        ast.fix_missing_locations(mod)
        exec(compile(mod, str(SCRIPTS / "run_runtime_fault_sweep.py"), "exec"), ns)
        return ns

    def _summarize_row(self, row):
        profile = _profile_stub("security")
        control = {
            "is_control": True,
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {},
        }
        summary = summarize_runtime_sweep(
            [control, dict(row)],
            total_writes=1,
            profile=profile,
            expected_fault_points=1,
        )
        return compute_verdict(summary, profile.expect), summary

    def test_known_hash_in_forbidden_slot_stays_security_bypass(self) -> None:
        import hashlib

        ns = self._build_runtime_evaluator_env()
        payload = b"approved application image"
        digest = hashlib.sha256(payload).hexdigest()
        ns.update(
            expected_exec_sha256=digest,
            image_exec_sha256=digest,
            expected_image_name="exec",
            compute_slot_hash=lambda _slot: digest,
        )
        criteria = {
            "vtor_slot": "exec",
            "image_hash_slot": "any",
            "image_hash": True,
            "expected_image": "exec",
        }
        outcome, slot, signals = ns["evaluate_boot_outcome"](
            0x4000,
            0x4040,
            fault_injected=True,
            effective_criteria=criteria,
            p2_status={"reason": "vtor_captured"},
        )
        row = {
            "is_control": False,
            "fault_injected": True,
            "fault_type": "i",
            "fault_at": 1,
            "boot_outcome": outcome,
            "boot_slot": slot,
            "effective_success_criteria": criteria,
            "signals": signals,
        }
        row["fault_class"] = ns["classify_fault_result"](outcome, slot, signals, criteria)

        self.assertEqual(outcome, "wrong_image")
        self.assertEqual(slot, "staging")
        self.assertEqual(signals["image_hash_match"], "exec_image")
        self.assertFalse(signals["vtor_ok"])
        self.assertTrue(selected_unexpected_boot_slot(row))
        self.assertFalse(is_instruction_skip_nonsecurity_wrong_image(row))
        sev = classify_instruction_skip_severity(row, expected_outcome="success")
        self.assertEqual(sev["severity"], "security_bypass")
        self.assertEqual(
            result_issue_reasons(row, "success"),
            ["boot_outcome", "vtor_expectation"],
        )
        verdict, summary = self._summarize_row(row)
        self.assertTrue(verdict.startswith("FAIL"))
        self.assertEqual(summary["issue_points"], 1)

    def test_allowlist_outside_digest_with_vtor_any_and_exec_hash_slot_fails(self) -> None:
        import hashlib

        ns = self._build_runtime_evaluator_env()
        payloads = {"exec": b"allowed application", "staging": b"other application"}
        measured = []

        def measure(sn):
            measured.append(sn)
            return hashlib.sha256(payloads[sn]).hexdigest()

        allowed = hashlib.sha256(payloads["exec"]).hexdigest()
        criteria = {
            "vtor_slot": "any",
            "image_hash": True,
            "image_hash_slot": "exec",
            "allowed_images": ["exec"],
        }
        ns.update(
            allowed_image_hashes=[{"name": "exec", "sha256": allowed}],
            compute_slot_hash=measure,
        )
        outcome, slot, signals = ns["evaluate_boot_outcome"](
            0x4000,
            0x4040,
            fault_injected=True,
            effective_criteria=criteria,
            p2_status={"reason": "vtor_captured"},
        )
        row = {
            "is_control": False,
            "fault_injected": True,
            "fault_type": "i",
            "fault_at": 1,
            "boot_outcome": outcome,
            "boot_slot": slot,
            "effective_success_criteria": criteria,
            "signals": signals,
        }
        row["fault_class"] = ns["classify_fault_result"](outcome, slot, signals, criteria)

        self.assertEqual(measured, [])
        self.assertEqual(signals["image_hash_match"], "skipped")
        self.assertFalse(selected_unexpected_boot_slot(row))
        verdict, summary = self._summarize_row(row)
        self.assertTrue(verdict.startswith("FAIL"))
        self.assertEqual(summary["issue_points"], 1)

    def test_pc_pin_to_exec_rejects_staging_execution_as_security_bypass(self) -> None:
        ns = self._build_runtime_evaluator_env()
        ns["success_pc_slot"] = "exec"
        criteria = {
            "vtor_slot": "any",
            "image_hash": True,
            "image_hash_slot": "exec",
            "expected_image": "staging",
        }
        outcome, slot, signals = ns["evaluate_boot_outcome"](
            0x4000,
            0x4040,
            fault_injected=True,
            effective_criteria=criteria,
            p2_status={"reason": "vtor_captured"},
        )
        row = {
            "is_control": False,
            "fault_injected": True,
            "fault_type": "i",
            "fault_at": 1,
            "boot_outcome": outcome,
            "boot_slot": slot,
            "effective_success_criteria": criteria,
            "signals": signals,
        }
        row["fault_class"] = ns["classify_fault_result"](outcome, slot, signals, criteria)

        self.assertEqual(outcome, "wrong_pc")
        self.assertFalse(signals["pc_ok"])
        sev = classify_instruction_skip_severity(row, expected_outcome="success")
        self.assertEqual(sev["severity"], "security_bypass")
        self.assertEqual(
            result_issue_reasons(row, "success"),
            ["boot_outcome", "pc_expectation"],
        )
        verdict, summary = self._summarize_row(row)
        self.assertTrue(verdict.startswith("FAIL"))
        self.assertEqual(summary["issue_points"], 1)

    def test_non_instruction_skip_fault_types_preserve_slot_precedence(self) -> None:
        ns = self._build_runtime_evaluator_env()
        for vtor_criterion in ("any", "staging"):
            criteria = {
                "vtor_slot": vtor_criterion,
                "image_hash": True,
                "image_hash_slot": "exec",
                "expected_image": "staging",
            }
            outcome, slot, signals = ns["evaluate_boot_outcome"](
                0x4000,
                0x4040,
                fault_injected=True,
                effective_criteria=criteria,
                p2_status={"reason": "vtor_captured"},
            )
            for fault_type in ("w", "e", "b"):
                with self.subTest(vtor_criterion=vtor_criterion, fault_type=fault_type):
                    row = {
                        "is_control": False,
                        "fault_injected": True,
                        "fault_type": fault_type,
                        "fault_at": 1,
                        "boot_outcome": outcome,
                        "boot_slot": slot,
                        "effective_success_criteria": criteria,
                        "signals": signals,
                    }
                    row["fault_class"] = ns["classify_fault_result"](
                        outcome, slot, signals, criteria
                    )
                    self.assertTrue(selected_unexpected_boot_slot(row))
                    self.assertEqual(result_issue_reasons(row, "success"), ["boot_outcome"])
                    verdict, summary = self._summarize_row(row)
                    self.assertTrue(verdict.startswith("FAIL"))
                    self.assertEqual(summary["issue_points"], 1)


class SeveritySummaryTests(unittest.TestCase):
    def evidence_rows(self):
        return json.loads((ROOT / 'tests/fixtures/instruction_skip_single_boot.json').read_text())

    def evidence_profile(self, severity_model='security'):
        from profile_loader import load_profile
        profile = load_profile(ROOT / 'profiles/esp_idf_ota_upgrade_instruction_skip.yaml')
        profile.fault_sweep.instruction_skip_config.severity_model = severity_model
        return profile

    def observed_cycles(self, *boots):
        from test_runtime_fault_sweep_loader import load_runtime_symbols
        build_cycle = load_runtime_symbols({'build_cycle_record'}, {'collect_semantic_state': lambda _ctx: None})['build_cycle_record']
        return [build_cycle(index, boot['boot_outcome'], boot['boot_slot'], boot['signals'], fault_injected=True)
                for index, boot in enumerate(boots)]

    def validate_evidence(self, rows, profile):
        # The external emulator boundary returns the recorded NOP observation.
        # Classification, checks, validation and summaries all run their real paths.
        def replay(**kwargs):
            return copy.deepcopy(next(r for r in rows if r.get('fault_at') == kwargs['fault_at']))
        with tempfile.TemporaryDirectory() as work, mock.patch('finding_validator.run_single_point', side_effect=replay):
            validate_runtime_findings(
                results=rows, profile=profile, repo_root=ROOT, renode_test='renode-test',
                robot_suite='tests/ota_fault_point.robot', robot_vars=[],
                work_dir=Path(work), renode_remote_server_dir='',
            )

    def test_allowed_slots_keep_previous_images_and_recovered_handoffs_out_of_security_findings(self):
        for model in ('security', 'availability'):
            with self.subTest(model=model):
                rows = json.loads((ROOT / 'tests/fixtures/instruction_skip_allowed_slots.json').read_text())
                profile = self.evidence_profile(model)
                self.validate_evidence(rows, profile)
                summary = summarize_runtime_sweep(rows, profile=profile)
                self.assertEqual(summary['security_bypass_points'], 0)
                self.assertEqual(summary['issue_points'], 0 if model == 'security' else 4)
                self.assertEqual(summary['dos_recovery_points'], 2)
                self.assertEqual(summary['bricks'], 0)
                for row in rows:
                    if row.get('is_control'):
                        continue
                    self.assertFalse(selected_unexpected_boot_slot(row))
                    if row['boot_outcome'] == 'previous_image':
                        self.assertIsNone(classify_instruction_skip_severity(row))
                        self.assertIsNone(row.get('severity'))
                        self.assertEqual(result_has_issues(row, 'success'), model == 'availability')
                        self.assertEqual(row['boot_slot_comparison']['pc'], {'observed': 'exec', 'reference': 'staging'})
                    else:
                        self.assertEqual(row['severity'], 'dos_recovery')
                        self.assertEqual(row['fault_class'], 'recoverable')
                        self.assertFalse(row['signals']['vector_table_relocated'])
                        self.assertEqual(len(row['boot_cycles']), 2)
                        self.assertEqual(row['boot_cycles'][1]['boot_outcome'], 'success')
                        self.assertEqual(row['finding_validation']['counterfactuals']['multi_boot_replay'], 'recovered_after_failure')
                self.assertEqual(compute_verdict(summary, profile.expect).startswith('PASS'), model == 'security')

        # A real content failure remains a security finding after a clean retry.
        import hashlib
        from boot_cycle_analysis import analyze_boot_cycles
        runtime = SeverityClassificationTests()._build_runtime_evaluator_env()
        profile = self.evidence_profile()
        runtime['slot_ranges'] = {name: (slot.base, slot.base + slot.size)
                                  for name, slot in profile.memory.slots.items()}
        vectors = {0: 0x20000100, 4: 0x101}
        for image_slot in profile.memory.slots.values():
            vectors.update({image_slot.base: 0x20000100, image_slot.base + 4: image_slot.base + 0x55})
        runtime['bus'].ReadDoubleWord = lambda address: vectors.get(address, 0)
        vtor, pc = profile.memory.slots['exec'].base, profile.memory.slots['exec'].base + 0x54
        runtime['sticky_vtor'].update(captured=True, value=vtor, slot='exec')
        runtime['sticky_pc'].update(captured=True, value=pc, slot='exec')
        runtime.update(compute_slot_hash=lambda _slot: hashlib.sha256(b'corrupted firmware').hexdigest(),
                       image_exec_sha256=hashlib.sha256(b'previous firmware').hexdigest(),
                       image_staging_sha256=hashlib.sha256(b'updated firmware').hexdigest())
        row, control = self.evidence_rows()[0], self.evidence_rows()[-1]
        criteria = row['effective_success_criteria']
        outcome, slot, signals = runtime['evaluate_boot_outcome'](
            vtor, pc, fault_injected=True, effective_criteria=criteria, p2_status={'reason': 'vtor_captured'},
        )
        self.assertEqual(outcome, 'wrong_image')
        row.update(boot_outcome=outcome, initial_boot_outcome=outcome,
                   boot_slot=slot, initial_boot_slot=slot, signals=signals,
                   final_boot_outcome=control['boot_outcome'], final_boot_slot=control['boot_slot'],
                   fault_class=runtime['classify_fault_result'](outcome, slot, signals, criteria))
        row['boot_cycles'] = self.observed_cycles(row, control)
        row['multi_boot_analysis'] = analyze_boot_cycles(row['boot_cycles'], requested_cycles=2)
        summary = summarize_runtime_sweep([control, row], profile=profile)
        self.assertEqual(summary['security_bypass_points'], 1)
        self.assertEqual(summary['issue_points'], 1)
        self.assertEqual(summary['recovered_after_failure_points'], 1)

    def test_single_boot_evidence_has_no_persistence_or_slot_change_labels(self):
        rows, profile = self.evidence_rows(), self.evidence_profile()
        self.validate_evidence(rows, profile)
        summary = summarize_runtime_sweep(rows, total_writes=0, profile=profile)
        for row in rows:
            if row.get('is_control'):
                continue
            self.assertEqual(row['finding_validation']['counterfactuals']['multi_boot_replay'], 'single_boot_only')
            self.assertEqual(row['fault_class'], 'single_boot_failure')
            self.assertEqual(row['severity'], 'dos_crash')
            self.assertFalse(row['signals']['vector_table_relocated'])
            self.assertEqual(row['boot_slot_comparison']['pc'], {'observed': 'staging', 'reference': 'staging'})
            self.assertFalse(result_has_issues(row, 'success'))
        self.assertEqual((summary['bricks'], summary['brick_rate'], summary['security_bypass_points'], summary['dos_recovery_points']), (0, 0.0, 0, 0))
        self.assertEqual(summary['issue_points'], 0)
        self.assertEqual(summary['dos_persistent_points'], 0)
        self.assertEqual(compute_verdict(summary, profile.expect), 'PASS — 0 security bypass points (2 DoS crash points, expected for glitch model)')

    def test_real_followup_evidence_keeps_persistence_and_reports_recovery(self):
        from boot_cycle_analysis import analyze_boot_cycles
        for model in ('security', 'availability'):
            for recovered in (False, True):
                with self.subTest(recovered=recovered):
                    rows, profile = self.evidence_rows(), self.evidence_profile(model)
                    control = next(r for r in rows if r.get('is_control'))
                    for row in rows:
                        if row.get('is_control'):
                            continue
                        final = copy.deepcopy(control if recovered else row)
                        row['boot_cycles'] = self.observed_cycles(row, final)
                        row['multi_boot_analysis'] = analyze_boot_cycles(row['boot_cycles'], requested_cycles=2)
                        row['final_boot_outcome'], row['final_boot_slot'] = final['boot_outcome'], final['boot_slot']
                        if recovered:
                            row['fault_class'] = 'recoverable'
                    self.validate_evidence(rows, profile)
                    summary = summarize_runtime_sweep(rows, total_writes=0, profile=profile)
                    self.assertEqual(summary['bricks'], 2 if model == 'availability' and not recovered else 0)
                    self.assertEqual(summary['issue_points'], 2 if model == 'availability' else 0)
                    self.assertEqual(summary['dos_persistent_points'], 0 if recovered else 2)
                    self.assertEqual(summary['dos_recovery_points'], 2 if recovered else 0)
                    self.assertEqual(summary['failure_classes'].get('unrecoverable', 0), 2 if model == 'availability' and not recovered else 0)
                    for row in rows:
                        if not row.get('is_control'):
                            self.assertEqual(row['severity'], 'dos_recovery' if recovered else 'dos_crash')
                            self.assertEqual(row['fault_class'], 'recoverable' if recovered else 'unrecoverable')


    def test_failed_vector_handoff_recovers_even_with_wrong_image_coarse_outcome(self):
        from boot_cycle_analysis import analyze_boot_cycles
        rows, profile = self.evidence_rows(), self.evidence_profile()
        control = next(row for row in rows if row.get('is_control'))
        runtime = SeverityClassificationTests()._build_runtime_evaluator_env()
        runtime['slot_ranges'] = {name: (slot.base, slot.base + slot.size)
                                  for name, slot in profile.memory.slots.items()}
        runtime['sticky_vtor'].update(captured=False, value=0, slot=None)
        runtime['sticky_pc'].update(captured=True, value=0x80054, slot='staging')
        words = {0: 0x20000100, 4: 0x101}
        for slot in profile.memory.slots.values():
            words.update({slot.base: 0x20000100, slot.base + 4: slot.base + 0x55})
        runtime['bus'].ReadDoubleWord = lambda address: words.get(address, 0)
        for row in rows:
            if row.get('is_control'):
                continue
            criteria = row['effective_success_criteria']
            outcome, slot, signals = runtime['evaluate_boot_outcome'](
                0, 0x80054, fault_injected=True, effective_criteria=criteria,
                p2_status={'reason': 'vtor_captured'},
            )
            self.assertEqual(outcome, 'wrong_image')
            row.update(boot_outcome=outcome, initial_boot_outcome=outcome,
                       boot_slot=slot, initial_boot_slot=slot, signals=signals,
                       fault_class=runtime['classify_fault_result'](outcome, slot, signals, criteria),
                       final_boot_outcome=control['boot_outcome'], final_boot_slot=control['boot_slot'])
            row['boot_cycles'] = self.observed_cycles(row, control)
            row['multi_boot_analysis'] = analyze_boot_cycles(row['boot_cycles'], requested_cycles=2)
        self.validate_evidence(rows, profile)
        summary = summarize_runtime_sweep(rows, total_writes=0, profile=profile)
        self.assertEqual(summary['dos_recovery_points'], 2)
        self.assertEqual(summary['recovered_after_failure_points'], 0)
        self.assertEqual(summary['security_bypass_points'], 0)
        self.assertEqual(summary['bricks'], 0)
        self.assertEqual(summary['issue_points'], 0)
        optional_criteria = dict(criteria, vtor_slot='')
        outcome, slot, signals = runtime['evaluate_boot_outcome'](
            0, 0x80054, fault_injected=True, effective_criteria=optional_criteria,
            p2_status={'reason': 'vtor_captured'},
        )
        self.assertEqual(outcome, 'success')
        optional = self.evidence_rows()[0]
        optional.update(boot_outcome=outcome, initial_boot_outcome=outcome,
                        final_boot_outcome=outcome, boot_slot=slot,
                        initial_boot_slot=slot, final_boot_slot=slot, signals=signals,
                        effective_success_criteria=optional_criteria,
                        fault_class=runtime['classify_fault_result'](outcome, slot, signals, optional_criteria))
        optional['boot_cycles'] = self.observed_cycles(optional, optional)
        optional['multi_boot_analysis'] = analyze_boot_cycles(optional['boot_cycles'], requested_cycles=2)
        self.validate_evidence([control, optional], profile)
        summary = summarize_runtime_sweep([control, optional], total_writes=0, profile=profile)
        self.assertEqual(summary['dos_crash_points'], 0)
        self.assertEqual(summary['dos_recovery_points'], 0)
        self.assertEqual(summary['issue_points'], 0)

    def test_persistent_dos_counter_requires_two_failed_boots(self):
        from boot_cycle_analysis import analyze_boot_cycles
        for initial_failed, followup_failed in ((False, True), (True, False), (True, True)):
            with self.subTest(initial_failed=initial_failed, followup_failed=followup_failed):
                rows, profile = self.evidence_rows(), self.evidence_profile()
                failed, control = rows[0], rows[-1]
                row = copy.deepcopy(failed)
                initial = failed if initial_failed else control
                final = failed if followup_failed else control
                row.update(boot_outcome=initial['boot_outcome'], initial_boot_outcome=initial['boot_outcome'],
                           final_boot_outcome=final['boot_outcome'], boot_slot=initial['boot_slot'],
                           initial_boot_slot=initial['boot_slot'], final_boot_slot=final['boot_slot'],
                           signals=copy.deepcopy(initial['signals']))
                row['boot_cycles'] = self.observed_cycles(initial, final)
                row['multi_boot_analysis'] = analyze_boot_cycles(row['boot_cycles'], requested_cycles=2)
                summary = summarize_runtime_sweep([control, row], profile=profile)
                self.assertEqual(summary['dos_persistent_points'], int(initial_failed and followup_failed))
                self.assertEqual(summary['issue_points'], 0)
                self.assertEqual(summary['bricks'], 0)
                verdict = compute_verdict(summary, profile.expect)
                self.assertTrue(verdict.startswith('PASS'))
                if initial_failed and followup_failed:
                    self.assertIn('1 DoS points failed again on a fault-free boot', verdict)
                    bypass = copy.deepcopy(failed)
                    bypass['signals']['pc'] = '0x0000C054'
                    bypass['effective_success_criteria']['pc_slot'] = 'staging'
                    mixed = summarize_runtime_sweep([control, copy.deepcopy(row), bypass], profile=profile)
                    self.assertEqual(mixed['security_bypass_points'], 1)
                    self.assertEqual(mixed['dos_persistent_points'], 1)
                    self.assertTrue(compute_verdict(mixed, profile.expect).startswith('FAIL'))
                    self.assertIn('1 DoS points failed again on a fault-free boot', compute_verdict(mixed, profile.expect))
                    timed = copy.deepcopy(row)
                    timeout = copy.deepcopy(failed)
                    timeout['boot_outcome'] = 'timeout'
                    timed['boot_cycles'] = self.observed_cycles(failed, timeout)
                    timed['multi_boot_analysis'] = analyze_boot_cycles(timed['boot_cycles'], requested_cycles=2)
                    timed['final_boot_outcome'] = 'timeout'
                    incomplete = summarize_runtime_sweep([control, timed], profile=profile)
                    self.assertEqual(incomplete['dos_persistent_points'], 0)
                ignored = copy.deepcopy(profile.expect)
                ignored.ignored_issue_fault_types = ['instruction_skip']
                self.assertNotIn('failed again', compute_verdict(summary, ignored))

    def test_slot_selection_requires_a_matching_named_criterion(self):
        runtime = SeverityClassificationTests()._build_runtime_evaluator_env()
        profile = self.evidence_profile()
        profile.memory.slots = {name: SimpleNamespace(base=lo, size=hi-lo)
                                for name, (lo, hi) in runtime['slot_ranges'].items()}
        for source in ('pc', 'vtor'):
            for reverse in (False, True):
                with self.subTest(source=source, reverse=reverse):
                    expected, observed = ('staging', 'exec') if reverse else ('exec', 'staging')
                    criteria = {'vtor_slot': expected if source == 'vtor' else 'any',
                                'pc_slot': expected if source == 'pc' else None}
                    rows = self.evidence_rows()
                    control = rows[-1]
                    for row in rows:
                        is_control = row.get('is_control')
                        vtor_slot = observed if source == 'vtor' and not is_control else expected
                        pc_slot = observed if source == 'pc' and not is_control else expected
                        vtor, pc = runtime['slot_ranges'][vtor_slot][0], runtime['slot_ranges'][pc_slot][0]+0x40
                        runtime['sticky_vtor'].update(captured=True, value=vtor, slot=vtor_slot)
                        runtime['sticky_pc'].update(captured=True, value=pc, slot=pc_slot)
                        outcome, slot, signals = runtime['evaluate_boot_outcome'](
                            vtor, pc, fault_injected=not is_control, effective_criteria=criteria,
                            p2_status={'reason': 'vtor_captured'},
                        )
                        row.update(boot_outcome=outcome, initial_boot_outcome=outcome, final_boot_outcome=outcome,
                                   boot_slot=slot, initial_boot_slot=slot, final_boot_slot=slot, signals=signals,
                                   effective_success_criteria=criteria,
                                   fault_class=runtime['classify_fault_result'](outcome, slot, signals, criteria))
                    summary = summarize_runtime_sweep(rows, profile=profile)
                    self.assertEqual(summary['security_bypass_points'], 2)
                    for row in rows[:-1]:
                        self.assertTrue(selected_unexpected_boot_slot(row))
                        self.assertEqual(row['severity_rationale'], 'Fault changed boot-slot selection to a slot that does not match the declared success criteria.')
                        for allowed in ('any', None):
                            unrestricted = dict(criteria)
                            unrestricted[source + '_slot'] = allowed
                            outcome, slot, signals = runtime['evaluate_boot_outcome'](
                                int(row['signals']['vtor'], 0), int(row['signals']['pc'], 0),
                                fault_injected=True, effective_criteria=unrestricted,
                                p2_status={'reason': 'vtor_captured'},
                            )
                            candidate = copy.deepcopy(row)
                            candidate.update(boot_outcome=outcome, initial_boot_outcome=outcome, final_boot_outcome=outcome,
                                             signals=signals, effective_success_criteria=unrestricted)
                            self.assertFalse(selected_unexpected_boot_slot(candidate))
                    runtime['sticky_vtor'].update(captured=False, value=0, slot=None)
                    outcome, slot, signals = runtime['evaluate_boot_outcome'](
                        0, pc, fault_injected=True,
                        effective_criteria={'vtor_slot': expected}, p2_status={'reason': 'vtor_captured'},
                    )
                    candidate = copy.deepcopy(rows[0])
                    candidate.update(boot_outcome=outcome, initial_boot_outcome=outcome, final_boot_outcome=outcome,
                                     boot_slot=slot, initial_boot_slot=slot, final_boot_slot=slot, signals=signals,
                                     effective_success_criteria={'vtor_slot': expected})
                    self.assertIsNone(signals['vtor_slot'])
                    self.assertFalse(selected_unexpected_boot_slot(candidate))

    def test_named_slot_criteria_apply_to_faulted_and_followup_boots(self):
        from boot_cycle_analysis import analyze_boot_cycles
        runtime = SeverityClassificationTests()._build_runtime_evaluator_env()
        profile = self.evidence_profile()
        profile.memory.slots = {name: SimpleNamespace(base=lo, size=hi-lo)
                                for name, (lo, hi) in runtime['slot_ranges'].items()}
        for source in ('pc', 'vtor'):
            for reverse in (False, True):
                for mismatch_cycle in (0, 1):
                    with self.subTest(source=source, reverse=reverse, mismatch_cycle=mismatch_cycle):
                        expected, other = ('staging', 'exec') if reverse else ('exec', 'staging')
                        criteria = {'vtor_slot': expected if source == 'vtor' else 'any',
                                    'pc_slot': expected if source == 'pc' else None,
                                    'image_hash': False}
                        observations = []
                        for index in (0, 1):
                            vtor_slot = other if source == 'vtor' and index == mismatch_cycle else expected
                            pc_slot = other if source == 'pc' and index == mismatch_cycle else expected
                            vtor, pc = runtime['slot_ranges'][vtor_slot][0], runtime['slot_ranges'][pc_slot][0]+0x40
                            runtime['sticky_vtor'].update(captured=True, value=vtor, slot=vtor_slot)
                            runtime['sticky_pc'].update(captured=True, value=pc, slot=pc_slot)
                            outcome, slot, signals = runtime['evaluate_boot_outcome'](
                                vtor, pc, fault_injected=index == 0, effective_criteria=criteria,
                                p2_status={'reason': 'vtor_captured'},
                            )
                            observation = self.evidence_rows()[0]
                            observation.update(boot_outcome=outcome, boot_slot=slot, signals=signals,
                                               effective_success_criteria=criteria,
                                               fault_class=runtime['classify_fault_result'](outcome, slot, signals, criteria))
                            observations.append(observation)
                        self.assertEqual(observations[1-mismatch_cycle]['boot_outcome'], 'success')
                        row = copy.deepcopy(observations[0])
                        row.update(initial_boot_outcome=row['boot_outcome'], initial_boot_slot=row['boot_slot'],
                                   final_boot_outcome=observations[1]['boot_outcome'], final_boot_slot=observations[1]['boot_slot'])
                        row['boot_cycles'] = self.observed_cycles(*observations)
                        row['multi_boot_analysis'] = analyze_boot_cycles(row['boot_cycles'], requested_cycles=2)
                        summary = summarize_runtime_sweep([row], profile=profile)
                        self.assertEqual(summary['security_bypass_points'], 1)
                        self.assertEqual(summary['issue_points'], 1)
                        self.assertTrue(selected_unexpected_boot_slot(row))

    def test_crash_only_instruction_skip_passes_with_advisory(self) -> None:
        profile = _profile_stub("security")
        results = [
            {
                "is_control": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_injected": False,
            },
            {
                "is_control": False,
                "fault_injected": True,
                "fault_at": 1,
                "fault_type": "i:0x1234:nop",
                "fault_address": "0x00001234",
                "boot_outcome": "no_boot",
                "boot_slot": None,
            },
        ]
        summary = summarize_runtime_sweep(results, total_writes=10, profile=profile)
        self.assertEqual(summary["issue_points"], 0)
        self.assertEqual(summary["security_bypass_points"], 0)
        self.assertEqual(summary["dos_crash_points"], 1)
        verdict = compute_verdict(summary, profile.expect)
        self.assertEqual(
            verdict,
            "PASS — 0 security bypass points (1 DoS crash points, expected for glitch model)",
        )

    def test_captured_usage_fault_is_complete_dos_advisory(self) -> None:
        profile = _profile_stub("security")
        results = [
            {
                "is_control": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_injected": False,
            },
            {
                "is_control": False,
                "fault_injected": True,
                "fault_at": 1,
                "fault_type": "i:0x0800f354:nop",
                "fault_address": "0x0800f354",
                "boot_outcome": "bus_fault",
                "initial_boot_outcome": "bus_fault",
                "final_boot_outcome": "bus_fault",
                "boot_slot": None,
                "boot_cycles": [
                    {
                        "cycle": 0,
                        "boot_outcome": "bus_fault",
                        "stop_reason": "wall_timeout(9s)",
                        "signals": {
                            "bus_fault_detected": True,
                            "cfsr": "0x00030000",
                        },
                    }
                ],
                "signals": {
                    "bus_fault_detected": True,
                    "cfsr": "0x00030000",
                },
                "recovery_execution": {"hardfault_observed": True},
            },
        ]
        summary = summarize_runtime_sweep(
            results,
            total_writes=1,
            profile=profile,
            expected_fault_points=1,
        )
        self.assertEqual(summary["timeout_points"], 0)
        self.assertEqual(summary["dos_crash_points"], 1)
        self.assertEqual(summary["issue_points"], 0)
        self.assertTrue(summary["campaign_complete"])
        self.assertEqual(
            compute_verdict(summary, profile.expect),
            "PASS — 0 security bypass points (1 DoS crash points, expected for glitch model)",
        )

    def test_security_bypass_still_fails(self) -> None:
        profile = _profile_stub("security")
        results = [
            {
                "is_control": True,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "fault_injected": False,
            },
            {
                "is_control": False,
                "fault_injected": True,
                "fault_at": 1,
                "fault_type": "i:0x1234:nop",
                "fault_address": "0x00001234",
                "boot_outcome": "wrong_image",
                "boot_slot": "staging",
            }
        ]
        summary = summarize_runtime_sweep(results, total_writes=10, profile=profile)
        self.assertEqual(summary["issue_points"], 1)
        self.assertEqual(summary["security_bypass_points"], 1)
        self.assertEqual(summary["failures"][0]["severity"], "security_bypass")
        verdict = compute_verdict(summary, profile.expect)
        self.assertEqual(verdict, "FAIL — found 1 security bypass points")

    def test_unexpected_slot_bus_fault_counts_as_security_bypass(self) -> None:
        profile = _profile_stub("security")
        results = [
            {
                "is_control": False,
                "fault_injected": True,
                "fault_at": 1,
                "fault_type": "i:0x1234:nop",
                "fault_address": "0x00001234",
                "boot_outcome": "bus_fault",
                "boot_slot": "staging",
                "effective_success_criteria": {"vtor_slot": "exec", "image_hash_slot": ""},
                "signals": {"vtor_slot": "staging", "vtor_ok": False, "expectations_met": False},
            }
        ]
        summary = summarize_runtime_sweep(results, total_writes=10, profile=profile)
        self.assertEqual(summary["issue_points"], 1)
        self.assertEqual(summary["security_bypass_points"], 1)
        self.assertEqual(summary["dos_crash_points"], 0)
        self.assertEqual(summary["failures"][0]["severity"], "security_bypass")

    def test_availability_mode_counts_dos_as_issue(self) -> None:
        profile = _profile_stub("availability")
        results = [
            {
                "is_control": False,
                "fault_injected": True,
                "fault_at": 1,
                "fault_type": "i:0x1234:nop",
                "fault_address": "0x00001234",
                "boot_outcome": "no_boot",
                "boot_slot": None,
            }
        ]
        summary = summarize_runtime_sweep(results, total_writes=10, profile=profile)
        self.assertEqual(summary["issue_points"], 1)
        self.assertEqual(summary["dos_crash_points"], 1)


class SeverityValidatorTests(unittest.TestCase):
    def test_security_model_skips_rerun_for_dos_crash(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "no_boot",
            "boot_slot": None,
            "fault_injected": True,
        }
        validation = _validate_instruction_skip(
            result,
            expected_outcome="success",
            rerun_point=lambda *_args, **_kwargs: self.fail("rerun should not be needed"),
            annotate_checks=lambda _items: None,
        )
        self.assertEqual(validation["stage"], "dismissed")
        self.assertEqual(validation["disposition"], "dos_only")
        self.assertEqual(validation["severity"], "dos_crash")

    def test_availability_model_skips_rerun_but_keeps_issue(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "no_boot",
            "boot_slot": None,
            "fault_injected": True,
            "instruction_skip_severity_model": "availability",
        }
        validation = _validate_instruction_skip(
            result,
            expected_outcome="success",
            rerun_point=lambda *_args, **_kwargs: self.fail("rerun should not be needed"),
            annotate_checks=lambda _items: None,
        )
        self.assertEqual(validation["stage"], "validated")
        self.assertEqual(validation["disposition"], "confirmed")
        self.assertEqual(validation["severity"], "dos_crash")

    def test_wrong_slot_bus_fault_requires_replay_and_can_validate(self) -> None:
        result = {
            "fault_type": "i:0x1234:nop",
            "boot_outcome": "bus_fault",
            "boot_slot": "staging",
            "fault_injected": True,
            "effective_success_criteria": {"vtor_slot": "exec", "image_hash_slot": ""},
            "signals": {"vtor_slot": "staging", "vtor_ok": False, "expectations_met": False},
        }

        def rerun_point(_fault_at, fault_type, _extra_robot_vars=None):
            return {
                "fault_type": fault_type,
                "boot_outcome": "bus_fault",
                "boot_slot": "staging",
                "fault_injected": True,
                "effective_success_criteria": {"vtor_slot": "exec", "image_hash_slot": ""},
                "signals": {"vtor_slot": "staging", "vtor_ok": False, "expectations_met": False},
            }

        validation = _validate_instruction_skip(
            result,
            expected_outcome="success",
            rerun_point=rerun_point,
            annotate_checks=lambda _items: None,
        )
        self.assertEqual(validation["stage"], "validated")
        self.assertEqual(validation["disposition"], "confirmed")
        self.assertEqual(validation["severity"], "security_bypass")


if __name__ == "__main__":
    unittest.main()

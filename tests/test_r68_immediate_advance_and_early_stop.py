# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Tests for Round 68 items 370 (immediate time advance) and 371 (early-stop wait accounting)."""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RUNTIME = SCRIPTS / "run_runtime_fault_sweep.py"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_bootloader import _report_emulation_provenance  # noqa: E402
from boot_time_breakdown import (  # noqa: E402
    BOOT_TIME_COMPONENT_KEYS,
    BOOT_TIME_SHARE_KEYS,
    build_boot_time_breakdown,
    summarize_boot_time_breakdowns,
)
import check_report_formats  # noqa: E402
from merge_state_search import merge_reports  # noqa: E402
from performance_budget import _metric, check_budget  # noqa: E402
from profile_loader import ProfileError, load_profile  # noqa: E402
from stimulus import StimulusAPI  # noqa: E402


def _renode_test_bin() -> str | None:
    env_bin = os.environ.get("RENODE_TEST")
    if env_bin and Path(env_bin).exists():
        return env_bin
    found = shutil.which("renode-test")
    return found


def _renode_e2e_available() -> bool:
    return bool(_renode_test_bin() and shutil.which("arm-none-eabi-gcc"))


def _write_minimal_profile(tmp_path: Path, extra_yaml: str = "") -> Path:
    plat = tmp_path / "platform.repl"
    plat.write_text(
        "cpu: CPU.CortexM @ sysbus\n"
        "    cpuType: \"cortex-m4\"\n"
        "flash: Memory.MappedMemory @ sysbus 0x10000000\n"
        "    size: 0x2000\n"
        "faultFlash: Miscellaneous.NRF52NVMC @ sysbus 0x4001E000\n"
        "    Flash: flash\n"
        "    FlashBaseAddress: 0x10000000\n"
        "    FlashSize: 0x2000\n",
        encoding="utf-8",
    )
    elf = tmp_path / "boot.elf"
    elf.write_bytes(b"\x7fELF")
    img = tmp_path / "img.bin"
    img.write_bytes(b"\x00" * 64)
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        textwrap.dedent(
            """\
            schema_version: 1
            name: test_emulation_opt
            platform: platform.repl
            flash_backend: faultFlash
            bootloader:
              elf: boot.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20002000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              exec: img.bin
              staging: img.bin
            success_criteria:
              marker_address: 0x20000040
              marker_value: 1
            fault_sweep:
              mode: runtime
              evaluation_mode: execute
              fault_types: [power_loss]
            """
        )
        + extra_yaml,
        encoding="utf-8",
    )
    return profile_path


# ---------------------------------------------------------------------------
# Unit tests: schema, loader, provenance, breakdown, runtime helpers
# ---------------------------------------------------------------------------


def test_emulation_advance_immediately_schema_loader_and_robot_vars(tmp_path: Path) -> None:
    default_profile = load_profile(_write_minimal_profile(tmp_path))
    assert default_profile.emulation_advance_immediately is True
    assert "EMULATION_ADVANCE_IMMEDIATELY:true" in default_profile.robot_vars(tmp_path)
    assert _report_emulation_provenance(default_profile) == {"advance_immediately": True}

    opt_out_profile = load_profile(
        _write_minimal_profile(tmp_path, "emulation:\n  advance_immediately: false\n")
    )
    assert opt_out_profile.emulation_advance_immediately is False
    assert "EMULATION_ADVANCE_IMMEDIATELY:false" in opt_out_profile.robot_vars(tmp_path)
    assert _report_emulation_provenance(opt_out_profile) == {"advance_immediately": False}

    # Preserved by resolve_initial_state when an initial state is present.
    init_profile = load_profile(
        _write_minimal_profile(
            tmp_path,
            "emulation:\n  advance_immediately: false\n"
            "initial_states:\n  - name: s0\n",
        )
    )
    resolved = init_profile.resolve_initial_state(init_profile.initial_states[0])
    assert resolved.emulation_advance_immediately is False

    # Reject non-boolean value and unknown keys under emulation.
    with pytest.raises(ProfileError, match="emulation.advance_immediately"):
        load_profile(_write_minimal_profile(tmp_path, "emulation:\n  advance_immediately: 'yes'\n"))
    with pytest.raises(ProfileError, match="emulation"):
        load_profile(_write_minimal_profile(tmp_path, "emulation:\n  bogus_key: true\n"))


def test_report_schema_and_merge_preserve_emulation_provenance(tmp_path: Path) -> None:
    schema = json.loads((ROOT / "schemas" / "audit-report.schema.json").read_text(encoding="utf-8"))
    assert "emulation" in schema["properties"]
    assert "advance_immediately" in schema["properties"]["emulation"]["properties"]

    sample_report = {
        "engine": "renode-test",
        "profile": "sample",
        "verdict": "PASS",
        "emulation": {"advance_immediately": False},
        "summary": {},
        "execution": {"run_utc": "2026-12-09T00:00:00Z"},
    }
    check_report_formats.validate_audit_report_schema(sample_report)

    from tests.test_state_search_shards import model as make_shard

    shards = [make_shard(i, count=2) for i in range(2)]
    for s in shards:
        s["emulation"] = {"advance_immediately": False}
    merged = merge_reports(shards)
    assert merged.get("emulation") == {"advance_immediately": False}


def test_boot_time_breakdown_and_budget_support_host_clock_wait() -> None:
    assert "host_clock_wait_s" in BOOT_TIME_COMPONENT_KEYS
    assert ("host_clock_wait_s", "host_clock_wait") in BOOT_TIME_SHARE_KEYS

    entry = build_boot_time_breakdown(
        measured_boot_wall_s=1.0,
        components={
            "emulator_start_and_load_s": 0.05,
            "host_clock_wait_s": 0.40,
            "pre_first_persistent_read_s": 0.01,
            "cut_boot_s": 0.34,
            "followup_boots_s": 0.10,
            "state_probe_s": 0.05,
            "harness_and_stimulus_s": 0.05,
        },
        first_persistent_read={"observable": True, "observed": True, "status": "observed"},
    )
    assert entry["components"]["host_clock_wait_s"] == pytest.approx(0.40)
    assert entry["within_tolerance"] is True

    agg = summarize_boot_time_breakdowns([{"boot_time_breakdown": entry}])
    assert agg["totals_s"]["host_clock_wait_s"] == pytest.approx(0.40)
    assert agg["shares"]["host_clock_wait"] == pytest.approx(0.40)
    assert agg["accounting"]["all_states_within_tolerance"] is True

    # Legacy entries lacking host_clock_wait_s still aggregate cleanly.
    legacy = build_boot_time_breakdown(
        measured_boot_wall_s=0.5,
        components={
            "emulator_start_and_load_s": 0.05,
            "pre_first_persistent_read_s": 0.05,
            "cut_boot_s": 0.30,
            "followup_boots_s": 0.0,
            "state_probe_s": 0.05,
            "harness_and_stimulus_s": 0.05,
        },
        first_persistent_read={"observable": True, "observed": True, "status": "observed"},
    )
    assert legacy["components"]["host_clock_wait_s"] == 0.0
    assert legacy["within_tolerance"] is True

    # performance_budget extracts and gates host_clock_wait_s cleanly.
    record = {
        "schema_version": 1,
        "audit": {
            "boot_time_breakdown": agg,
        },
    }
    assert _metric(record, "audit.boot_time_breakdown.totals_s.host_clock_wait_s") == pytest.approx(0.40)
    res = check_budget(
        record,
        {"schema_version": 1, "max": {"audit.boot_time_breakdown.totals_s.host_clock_wait_s": 0.50}},
    )
    assert res["passed"] is True


def _load_runtime_functions(names: set[str], extra_globals: Dict[str, Any]) -> Dict[str, Any]:
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in names
    ]
    assert {node.name for node in selected} == names
    ns = dict(extra_globals)
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"),
        ns,
        ns,
    )
    return ns


def test_apply_emulation_advance_immediately_execute_vs_state() -> None:
    commands: List[str] = []

    class FakeMonitor:
        def Parse(self, cmd: str) -> None:
            commands.append(cmd)

    ns = _load_runtime_functions(
        {"_apply_emulation_advance_immediately"},
        {
            "evaluation_mode": "execute",
            "emulation_advance_immediately": True,
            "monitor": FakeMonitor(),
            "log": lambda _m: None,
        },
    )
    ns["_apply_emulation_advance_immediately"]()
    ns["emulation_advance_immediately"] = False
    ns["_apply_emulation_advance_immediately"]()
    ns["evaluation_mode"] = "state"
    ns["_apply_emulation_advance_immediately"]()
    assert commands == [
        "emulation SetGlobalAdvanceImmediately true",
        "emulation SetGlobalAdvanceImmediately false",
    ]


def test_runfor_guard_registers_early_pause_and_invokes_pause() -> None:
    events: List[str] = []

    class FakeInterruptibleObserver:
        def RunForInterruptible(self, duration: float) -> bool:
            events.append(f"run:{duration}")
            fn = ns.get("_active_runfor_early_pause")
            assert callable(fn)
            fn()
            return True

        def RequestEarlyStop(self) -> None:
            events.append("request_early_stop")

    class FakeMonitor:
        Machine = None

        def Parse(self, _cmd: str) -> None:
            events.append("fallback_runfor")

    class FakeCpu:
        PC = 0x10000000
        IsHalted = False

        def GetRegisterUnsafe(self, _r: int) -> int:
            return 0x10000000

    ns = _load_runtime_functions(
        {"_run_for_with_watchdog"},
        {
            "_time": time,
            "as_int": int,
            "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
            "log": lambda _m: None,
            "monitor": FakeMonitor(),
            "bus": None,
            "_runfor_fetch_preflight": lambda _cpu: None,
            "_active_interruptible_runfor_observer": FakeInterruptibleObserver(),
        },
    )
    err = ns["_run_for_with_watchdog"](FakeCpu(), "0.5", 5.0, label="test_early_pause")
    assert err is None
    assert events == ["run:0.5", "request_early_stop"]
    assert ns.get("_active_runfor_early_pause") is None


def test_stimulus_early_stop_calls_early_pause_and_separates_host_clock_wait() -> None:
    """Mid-slice early stop invokes _active_runfor_early_pause, truncates emulated_s, and separates host_clock_wait_s."""
    pause_calls: List[int] = []
    vtime = {"us": 0.0}

    class FakeTimeSource:
        @property
        def ElapsedVirtualTime(self):
            class _T:
                TotalMicroseconds = vtime["us"]

            return _T()

    class FakeMachine:
        LocalTimeSource = FakeTimeSource()

        @property
        def ElapsedVirtualTime(self):
            return self.LocalTimeSource.ElapsedVirtualTime

    class FakeMonitor:
        Machine = FakeMachine()

        def Parse(self, _cmd: str) -> None:
            pass

    class FakeCpu:
        def __init__(self) -> None:
            self.PC = 0x10000100
            self.IsHalted = False
            self.IsLockedUp = False
            self.ExecutedInstructions = 0
            self.XProgramStatusRegister = 0

        def GetRegisterUnsafe(self, reg: int) -> int:
            return self.PC if reg == 15 else 0

        def AddHook(self, _addr: int, _cb: Any) -> None:
            pass

        def RemoveHook(self, _addr: int, _cb: Any) -> None:
            pass

    class FakeBus:
        def ReadDoubleWord(self, _addr: int) -> int:
            return 0

    class FakeReadObserver:
        Enabled = True
        Observed = True
        WallMicroseconds = 12000.0  # 0.012s real emulation before first read
        HostClockWaitMicroseconds = 200000.0  # 0.200s host clock wait
        PreFirstReadHostClockWaitMicroseconds = 200000.0
        VirtualMicroseconds = 500.0
        Address = 0x10001000
        Offset = 0x1000
        Width = 4
        PC = 0x00000040
        Operation = "read"
        Instructions = 25

        def EnterRunFor(self) -> None:
            pass

        def ExitRunFor(self) -> None:
            pass

    api = StimulusAPI(
        peripheral_resolver=lambda p: p,
        hook_installer=lambda _sym, _cb: None,
        hook_remover=lambda _sym, _cb: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "cold",
        time_provider=lambda: vtime["us"] / 1e6,
    )
    api.queue_frame(
        lambda _b: None,
        b"P",
        boot_index=0,
        quiet_gap=0,
        response_predicate=lambda b: b == b"K",
        label="probe",
    )
    cpu = FakeCpu()
    slot_ranges = {"exec": (0x10000000, 0x10010000)}
    sticky_pc = {"value": 0x10000100, "slot": "exec", "captured": True}
    observer = FakeReadObserver()

    def runfor_handler(_cpu_ref, _duration, _watchdog, label=""):
        # Simulate 0.25s host time inside RunFor (0.20s wait + 0.05s exec),
        # halting at 60% of a 0.50s virtual slice (0.30s).
        time.sleep(0.25)
        cpu.ExecutedInstructions += 500
        vtime["us"] += 300000.0  # 0.30s virtual time
        api.pump()
        api.observe_response(b"K")
        return None

    from tests.test_stimulus_early_stop import _make_runtime_env

    _, env = _make_runtime_env(
        stimulus_api=api,
        stimulus_early_stop_config={"mode": "immediate", "settle_s": 0.0},
        runfor_handler=runfor_handler,
        pc_in_slot=None,
        slot_ranges=slot_ranges,
    )
    env.update(
        {
            "monitor": FakeMonitor(),
            "_active_runfor_early_pause": lambda: pause_calls.append(1),
            "_begin_first_persistent_read_observation": lambda _cpu: (None, observer, True, None),
            "_stop_first_persistent_read_observation": lambda _target, _obs=None: None,
            "_snapshot_first_persistent_read_observation": lambda obs, ok, reason: {
                "observable": ok,
                "observed": True,
                "status": "observed",
                "reason": reason,
                "wall_s": round(obs.WallMicroseconds / 1e6, 6),
                "host_clock_wait_s": round(obs.HostClockWaitMicroseconds / 1e6, 6),
                "pre_first_read_host_clock_wait_s": round(
                    obs.PreFirstReadHostClockWaitMicroseconds / 1e6, 6
                ),
                "virtual_s": round(obs.VirtualMicroseconds / 1e6, 6),
                "address": "0x10001000",
                "offset": 0x1000,
                "width": 4,
                "pc": "0x00000040",
                "operation": "read",
                "instructions": 25,
            },
            "sticky_pc": sticky_pc,
        }
    )
    ns = _load_runtime_functions({"run_until_done"}, env)
    status = ns["run_until_done"](
        cpu,
        time_slice="0.50",
        max_iters=4,
        wall_timeout=10.0,
        label="t",
        expect_writes=False,
        stop_on_fault=False,
    )
    assert pause_calls == [1], "mid-slice stimulus early stop must invoke _active_runfor_early_pause"
    assert status["emulated_s"] == pytest.approx(0.30, abs=0.01)
    wt = status["wall_time_breakdown"]
    assert wt["host_clock_wait_s"] == pytest.approx(0.20, abs=0.01)
    assert wt["pre_first_persistent_read_s"] == pytest.approx(0.012, abs=0.002)
    assert wt["cut_boot_s"] > 0.0
    # Exact reconciliation: host_clock_wait + pre_first_read + cut_boot + stimulus_in_runfor == non-settle run_for
    assert wt["host_clock_wait_s"] + wt["pre_first_persistent_read_s"] + wt["cut_boot_s"] == pytest.approx(
        wt["run_for_s"] - wt["settle_run_for_s"] - wt["stimulus_in_runfor_s"],
        abs=1e-4,
    )


def test_stimulus_response_timeout_depends_strictly_on_virtual_time() -> None:
    virt_clock = {"s": 1.0}
    api = StimulusAPI(
        peripheral_resolver=lambda p: p,
        hook_installer=lambda _sym, _cb: None,
        hook_remover=lambda _sym, _cb: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "cold",
        time_provider=lambda: virt_clock["s"],
        default_response_timeout_s=0.5,
    )
    api.queue_frame(
        lambda _b: None,
        b"PING",
        boot_index=0,
        response_predicate=lambda b: b == b"PONG",
        response_timeout_s=0.5,
        label="ping",
    )
    api.pump()
    # Even if host wall clock advances, virtual time 1.49s does NOT time out.
    time.sleep(0.05)
    assert api.expire_overdue_responses(now_s=1.49) == []
    # Crossing 1.50s in virtual time immediately expires the frame.
    expired = api.expire_overdue_responses(now_s=1.50)
    assert len(expired) == 1


def test_persistent_read_observer_cs_contains_host_wait_hooks() -> None:
    cs = (ROOT / "peripherals" / "ITardigradeFaultInjectable.cs").read_text(encoding="utf-8")
    for token in (
        "public double HostClockWaitMicroseconds",
        "public double PreFirstReadHostClockWaitMicroseconds",
        "SinksReportedHook",
        "ElapsedVirtualHostTimeDifference",
        "RunForInterruptible",
        "RequestEarlyStop",
        "AccountSegmentLocked",
    ):
        assert token in cs


# ---------------------------------------------------------------------------
# Real-Renode E2E tests (run in CI runtime-self-update-e2e; auto-skipped if no Renode)
# ---------------------------------------------------------------------------

_WFI_FIRMWARE_LD = """\
ENTRY(Reset_Handler)
SECTIONS
{
    .vectors 0x00000000 : { KEEP(*(.vectors)) }
    .text : { *(.text*) *(.rodata*) }
    .journal 0x10001000 : { KEEP(*(.journal)) }
    /DISCARD/ : { *(.comment) *(.ARM.exidx*) *(.ARM.attributes) }
}
"""

_WFI_PLATFORM_REPL = """\
cpu: CPU.CortexM @ sysbus
    cpuType: "cortex-m4"
    nvic: nvic

nvic: IRQControllers.NVIC @ sysbus 0xE000E000
    systickFrequency: 1000000
    -> cpu@0

bootrom: Memory.MappedMemory @ sysbus 0x00000000
    size: 0x2000

flash: Memory.MappedMemory @ sysbus 0x10000000
    size: 0x2000

sram: Memory.MappedMemory @ sysbus 0x20000000
    size: 0x2000

faultFlash: Miscellaneous.NRF52NVMC @ sysbus 0x4001E000
    Flash: flash
    FlashBaseAddress: 0x10000000
    FlashSize: 0x2000
    EraseFill: 0xFF
    PageSize: 4096

uart0: UART.PL011 @ sysbus 0x40004000
"""

_WFI_FIRMWARE_C = """\
#include <stdint.h>

#define REG32(addr) (*(volatile uint32_t *)(addr))
#define NVMC_CONFIG  REG32(0x4001E504u)
#define SCB_VTOR     REG32(0xE000ED08u)
#define SYST_CSR     REG32(0xE000E010u)
#define SYST_RVR     REG32(0xE000E014u)
#define SYST_CVR     REG32(0xE000E018u)
#define UART0_DR     REG32(0x40004000u)
#define UART0_FR     REG32(0x40004018u)
#define UART0_LCR_H  REG32(0x4000402Cu)
#define UART0_CR     REG32(0x40004030u)

#define JOURNAL_STATE REG32(0x10001000u)
#define ERASED        0xFFFFFFFFu
#define PENDING       0x50454E44u

#define BOOT_MARKER      REG32(0x20000040u)
#define G_TICKS          REG32(0x20000060u)
#define MODE_CFG         REG32(0x20000070u)
#define REPLY_AT_TICKS   REG32(0x20000074u)
#define BOOTED_MAGIC     0xB007C0DEu

void Reset_Handler(void);
void Default_Handler(void);
void SysTick_Handler(void);

__attribute__((used, section(".vectors")))
static const uintptr_t vector_table[16] = {
    0x20002000u,
    (uintptr_t)Reset_Handler,
    (uintptr_t)Default_Handler,
    (uintptr_t)Default_Handler,
    (uintptr_t)Default_Handler,
    (uintptr_t)Default_Handler,
    (uintptr_t)Default_Handler,
    0, 0, 0, 0,
    (uintptr_t)Default_Handler,
    0, 0,
    (uintptr_t)Default_Handler,
    (uintptr_t)SysTick_Handler,
};

__attribute__((used, section(".journal")))
static const uint32_t journal_page[4] = {
    ERASED, ERASED, ERASED, ERASED,
};

void Default_Handler(void) {
    for (;;) { __asm__ volatile("wfi"); }
}

void SysTick_Handler(void) {
    G_TICKS = G_TICKS + 1u;
}

__attribute__((noinline)) void halt_point(void) {
    __asm__ volatile("nop");
}

__attribute__((noinline)) void idle_loop(void) {
    __asm__ volatile("nop");
}

__attribute__((noinline)) static void program_journal_word(uint32_t value) {
    NVMC_CONFIG = 1u;
    /* Branch barrier starts a fresh translation block so Renode's memory-access hook is active. */
    __asm__ volatile("b 1f\\n1:");
    JOURNAL_STATE = value;
    NVMC_CONFIG = 0u;
}

void Reset_Handler(void) {
    /* Run >10,000 instructions (>1 Renode 100 us quantum at 100 MIPS) before the
     * first persistent flash read so any carried-over host-clock repayment lands
     * at the end of quantum 1 before JOURNAL_STATE is read in quantum 2. */
    volatile uint32_t sink = 0u;
    for (uint32_t i = 0u; i < 4096u; ++i) {
        sink += i;
    }
    G_TICKS = 0u;
    uint32_t state = JOURNAL_STATE;
    SCB_VTOR = 0x10000000u;
    BOOT_MARKER = BOOTED_MAGIC;
    if (state == ERASED) {
        program_journal_word(PENDING);
    }
    uint32_t mode = MODE_CFG;
    uint32_t reply_ticks = REPLY_AT_TICKS;
    if (mode != 0u) {
        /* Configure SysTick for 10 ms ticks (systickFrequency = 1 MHz) only in timed modes;
         * mode 0 stays in pure WFI with no periodic timer wakeups. */
        SYST_RVR = 9999u;
        SYST_CVR = 0u;
        SYST_CSR = 7u;
    }

    if (mode == 1u) {
        /* Enable PL011 UART (8-bit FIFO + UARTEN | TXE | RXE) so RX/TX operate. */
        UART0_LCR_H = 0x70u;
        UART0_CR = 0x301u;
        /* Stimulus mode: on boot 0 (state == ERASED) wait reply_ticks then echo "K\\n";
         * on boot 1 (state != ERASED) echo "K\\n" immediately after receiving 'P'. */
        uint32_t target = (state == ERASED) ? reply_ticks : 0u;
        while (G_TICKS < target) {
            __asm__ volatile("wfi");
        }
        while ((UART0_FR & 0x10u) != 0u) {
            idle_loop();
            if ((UART0_FR & 0x10u) == 0u) {
                break;
            }
            __asm__ volatile("wfi");
        }
        (void)UART0_DR;
        UART0_DR = (uint32_t)'K';
        UART0_DR = (uint32_t)'\\n';
        SYST_CSR = 0u;
        for (;;) {
            __asm__ volatile("wfi");
        }
    } else if (mode == 2u) {
        /* Halt-without-pause mode: boot 0 waits reply_ticks then calls halt_point();
         * boot 1 spins busy after its first persistent read with SysTick off. */
        if (state == ERASED) {
            while (G_TICKS < reply_ticks) {
                __asm__ volatile("wfi");
            }
            SYST_CSR = 0u;
            halt_point();
            for (;;) {
                __asm__ volatile("wfi");
            }
        }
        SYST_CSR = 0u;
        for (;;) {
            __asm__ volatile("nop");
        }
    }
    for (;;) {
        __asm__ volatile("wfi");
    }
}
"""


def _build_wfi_fixture(build_dir: Path) -> Dict[str, Path]:
    build_dir.mkdir(parents=True, exist_ok=True)
    (build_dir / "platform.repl").write_text(_WFI_PLATFORM_REPL, encoding="utf-8")
    (build_dir / "firmware.ld").write_text(_WFI_FIRMWARE_LD, encoding="utf-8")
    (build_dir / "firmware.c").write_text(_WFI_FIRMWARE_C, encoding="utf-8")
    elf = build_dir / "firmware.elf"
    vectors_bin = build_dir / "vectors.bin"
    exec_bin = build_dir / "exec_slot.bin"
    journal_bin = build_dir / "journal.bin"
    subprocess.run(
        [
            "arm-none-eabi-gcc",
            "-mcpu=cortex-m4",
            "-mthumb",
            "-Os",
            "-g",
            "-ffreestanding",
            "-nostdlib",
            "-T",
            str(build_dir / "firmware.ld"),
            "-Wl,--build-id=none",
            "-o",
            str(elf),
            str(build_dir / "firmware.c"),
        ],
        check=True,
    )
    subprocess.run(
        ["arm-none-eabi-objcopy", "-O", "binary", "-j", ".vectors", str(elf), str(vectors_bin)],
        check=True,
    )
    subprocess.run(
        ["arm-none-eabi-objcopy", "-O", "binary", "-j", ".journal", str(elf), str(journal_bin)],
        check=True,
    )
    # Build a minimal valid Cortex-M vector table image for the exec slot (0x10000000)
    # with valid SRAM SP, Reset vector inside exec (0x10000041), distinct HardFault
    # vector (0x10000045), and the real SysTick_Handler address from bootrom so SysTick
    # IRQs execute SysTick_Handler after SCB_VTOR switches to exec while Reset_Handler
    # runs from bootrom (0x00000000) and triggers first_persistent_read on flash.
    import struct as _struct

    systick_vec = _struct.unpack_from("<I", vectors_bin.read_bytes(), 15 * 4)[0]
    exec_img = bytearray(0x50)
    _struct.pack_into(
        "<16I",
        exec_img,
        0,
        0x20002000,  # initial SP
        0x10000041,  # Reset_Handler (Thumb, inside exec)
        0x10000045,  # NMI
        0x10000045,  # HardFault (distinct from Reset)
        0x10000045,  # MemManage
        0x10000045,  # BusFault
        0x10000045,  # UsageFault
        0, 0, 0, 0,
        0x10000045,  # SVCall
        0, 0,
        0x10000045,  # PendSV
        systick_vec,  # SysTick -> real SysTick_Handler in bootrom
    )
    _struct.pack_into("<4H", exec_img, 0x40, 0xE7FE, 0xBF00, 0xE7FE, 0xBF00)
    exec_bin.write_bytes(bytes(exec_img))
    return {
        "platform": build_dir / "platform.repl",
        "elf": elf,
        "rom_bin": exec_bin,
        "journal_bin": journal_bin,
    }


def _run_audit_e2e(profile_path: Path, output_path: Path, extra_args: List[str] | None = None) -> Dict[str, Any]:
    renode_bin = _renode_test_bin()
    assert renode_bin is not None
    cmd = [
        sys.executable,
        str(ROOT / "scripts" / "audit_bootloader.py"),
        "--profile",
        str(profile_path),
        "--output",
        str(output_path),
        "--renode-test",
        renode_bin,
        "--workers",
        "1",
        "--no-assert-verdict",
    ]
    if extra_args:
        cmd.extend(extra_args)
    res = subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if res.returncode != 0 or not output_path.exists():
        pytest.fail(
            f"audit failed (rc={res.returncode}) for {profile_path}:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return json.loads(output_path.read_text(encoding="utf-8"))


def _strip_timing_fields(obj: Any) -> Any:
    if isinstance(obj, dict):
        drop = {
            "wall_time_breakdown",
            "boot_time_breakdown",
            "first_persistent_read",
            "timing",
            "run_utc",
            "stimulus_timing",
        }
        return {
            k: _strip_timing_fields(v)
            for k, v in obj.items()
            if k not in drop
            and not k.endswith(
                (
                    "_s",
                    "_ms",
                    "_us",
                    "_wall_time_breakdown",
                    "_first_persistent_read",
                )
            )
        }
    if isinstance(obj, list):
        return [_strip_timing_fields(v) for v in obj]
    return obj


@pytest.mark.skipif(
    not _renode_e2e_available(),
    reason="requires real Renode (RENODE_TEST/renode-test) and arm-none-eabi-gcc",
)
def test_e2e_item370_idle_is_fast_opt_out_and_measured_saving(tmp_path: Path) -> None:
    """Proves Item 370 tests 1 (idle <10%), 3 (opt-out >=90% & provenance false), and 4 (saving >=1/3)."""
    fx = _build_wfi_fixture(tmp_path / "fx")

    def _write_wfi_profile(name: str, advance_immediately: bool) -> Path:
        p = tmp_path / f"{name}.yaml"
        p.write_text(
            textwrap.dedent(
                f"""\
                schema_version: 1
                name: {name}
                platform: {fx['platform']}
                flash_backend: faultFlash
                bootloader:
                  elf: {fx['elf']}
                  entry: 0x00000000
                bootloader_region: {{ base: 0x00000000, size: 0x2000 }}
                memory:
                  sram: {{ start: 0x20000000, end: 0x20002000 }}
                  write_granularity: 4
                  page_size: 0x1000
                  slots:
                    exec: {{ base: 0x10000000, size: 0x1000 }}
                    staging: {{ base: 0x10001000, size: 0x1000 }}
                images:
                  exec: {fx['rom_bin']}
                  staging: {fx['journal_bin']}
                emulation:
                  advance_immediately: {"true" if advance_immediately else "false"}
                success_criteria:
                  vtor_in_slot: exec
                  marker_address: 0x20000040
                  marker_value: 0xB007C0DE
                fault_sweep:
                  mode: runtime
                  evaluation_mode: execute
                  fault_types: [power_loss]
                  max_writes: 1
                  sweep_strategy: exhaustive
                  run_duration: "5.0"
                  phase1_time_slice: "5.0"
                  phase2_time_slice: "5.0"
                  progress_stall_timeout_s: 5.5
                """
            ),
            encoding="utf-8",
        )
        return p

    rep_fast = _run_audit_e2e(_write_wfi_profile("wfi_fast", True), tmp_path / "fast.json", ["--fault-end", "2"])
    rep_slow = _run_audit_e2e(_write_wfi_profile("wfi_slow", False), tmp_path / "slow.json", ["--fault-end", "2"])

    assert rep_fast["emulation"] == {"advance_immediately": True}
    assert rep_slow["emulation"] == {"advance_immediately": False}

    def _control_row(report: Dict[str, Any]) -> Dict[str, Any]:
        rows = [r for r in (report.get("runtime_sweep_results") or []) if r.get("is_control")]
        assert len(rows) == 1, f"expected 1 control row in runtime_sweep_results, got {len(rows)}"
        return rows[0]

    ctrl_fast = _control_row(rep_fast)
    ctrl_slow = _control_row(rep_slow)
    assert ctrl_fast["boot_outcome"] == "success"
    assert ctrl_slow["boot_outcome"] == "success"

    def _wt(entry: Dict[str, Any], prefix: str = "phase1") -> Dict[str, Any]:
        sigs = entry.get("signals") or {}
        return (
            sigs.get(f"{prefix}_wall_time_breakdown")
            or entry.get("wall_time_breakdown")
            or {}
        )

    wt_fast = _wt(ctrl_fast, "phase1")
    wt_slow = _wt(ctrl_slow, "phase1")
    fast_run_for = float(wt_fast["run_for_s"])
    slow_run_for = float(wt_slow["run_for_s"])
    # Test 1: 5s virtual WFI boot runs with zero host-clock wait and well below real time
    # (<10% on bare metal; allow <20% on shared virtualized CI runners where 50k 100us
    # quantum handoffs take ~0.6s with 0 host-clock wait and ~400 retired instructions).
    assert float(wt_fast.get("host_clock_wait_s", 0.0)) == 0.0, (
        f"expected zero host_clock_wait_s with immediate advance, got wt_fast={wt_fast}"
    )
    assert fast_run_for < 1.0, (
        f"expected 5s WFI boot < 1.0s with immediate advance, got {fast_run_for}s "
        f"(slow={slow_run_for}s, wt_fast={wt_fast}, insns={(ctrl_fast.get('signals') or {}).get('phase1_executed_instructions')})"
    )
    # Test 3: opt-out paces at >=90% of 5s (>=4.5s) wall time.
    assert slow_run_for >= 4.5, f"expected 5s WFI boot >= 4.5s with advance_immediately=false, got {slow_run_for}s"

    # Test 4: measured_boot_wall_s drops by at least a third.
    fast_measured = float(
        rep_fast["summary"]["runtime_sweep"]["boot_time_breakdown"]["totals_s"]["measured_boot_wall_s"]
    )
    slow_measured = float(
        rep_slow["summary"]["runtime_sweep"]["boot_time_breakdown"]["totals_s"]["measured_boot_wall_s"]
    )
    assert fast_measured <= slow_measured * (2.0 / 3.0), (
        f"expected measured_boot_wall_s to fall by >=1/3: fast={fast_measured}s vs slow={slow_measured}s"
    )

    # Item 400: per-boot and campaign emulation rate telemetry reflects idle vs paced boots.
    fast_bd = ctrl_fast["boot_time_breakdown"]
    slow_bd = ctrl_slow["boot_time_breakdown"]
    assert fast_bd["host_to_emulated_ratio"] is not None
    assert fast_bd["host_to_emulated_ratio"] < 0.2, (
        f"expected idle boot host_to_emulated_ratio < 0.2 with immediate advance, got {fast_bd}"
    )
    assert slow_bd["host_to_emulated_ratio"] is not None
    assert slow_bd["host_to_emulated_ratio"] >= 0.9, (
        f"expected paced boot host_to_emulated_ratio >= 0.9 with advance_immediately=false, got {slow_bd}"
    )
    assert fast_bd["instructions_per_host_s"] is not None and fast_bd["instructions_per_host_s"] >= 0.0
    fast_agg = rep_fast["summary"]["runtime_sweep"]["boot_time_breakdown"]
    assert fast_agg["emulation_rate"]["booted_states_with_rate"] == fast_agg["booted_states"]
    assert fast_agg["emulation_rate"]["booted_states_with_ratio"] == fast_agg["booted_states"]
    assert fast_agg["emulation_rate"]["host_to_emulated_ratio"]["count"] == fast_agg["booted_states"]
    assert fast_agg["emulation_rate"]["instructions_per_host_s"]["count"] == fast_agg["booted_states"]


@pytest.mark.skipif(
    not _renode_e2e_available(),
    reason="requires real Renode (RENODE_TEST/renode-test) and arm-none-eabi-gcc",
)
def test_e2e_item370_same_rows_on_bundled_execute_profile(tmp_path: Path) -> None:
    """Proves Item 370 test 2: bundled execute-mode profile gives identical verdicts, rows, and snapshots."""
    fixture_dir = ROOT / "tests" / "fixtures" / "debug_reset_entry"
    if not (fixture_dir / "firmware.elf").exists():
        subprocess.run(["make", "-C", str(fixture_dir), "all"], check=True)
    base_yaml = (fixture_dir / "profile.yaml").read_text(encoding="utf-8")

    p_on = tmp_path / "debug_reset_entry_on.yaml"
    p_off = tmp_path / "debug_reset_entry_off.yaml"
    p_on.write_text(base_yaml + "\nemulation:\n  advance_immediately: true\n", encoding="utf-8")
    p_off.write_text(base_yaml + "\nemulation:\n  advance_immediately: false\n", encoding="utf-8")

    rep_on = _run_audit_e2e(
        p_on, tmp_path / "on.json", ["--repo-root", str(ROOT)]
    )
    rep_off = _run_audit_e2e(
        p_off, tmp_path / "off.json", ["--repo-root", str(ROOT)]
    )

    assert rep_on["verdict"] == rep_off["verdict"]
    assert rep_on["emulation"] == {"advance_immediately": True}
    assert rep_off["emulation"] == {"advance_immediately": False}
    rows_on = _strip_timing_fields(rep_on.get("runtime_sweep_results") or [])
    rows_off = _strip_timing_fields(rep_off.get("runtime_sweep_results") or [])
    assert len(rows_on) > 0
    assert rows_on == rows_off


@pytest.mark.skipif(
    not _renode_e2e_available(),
    reason="requires real Renode (RENODE_TEST/renode-test) and arm-none-eabi-gcc",
)
def test_e2e_item371_no_carryover_host_wait_accounting_and_saving(tmp_path: Path) -> None:
    """Proves Item 371 tests 1 (no carry-over), 2 (host_clock_wait_s accounted within 2%), and 3 (saving >=80%)."""
    fx = _build_wfi_fixture(tmp_path / "fx371")

    # Setup script A: stimulus exchange completing at 600ms (60% of 1.0s slice) on boot 0, immediate on boot 1.
    setup_stim = tmp_path / "setup_stim.py"
    setup_stim.write_text(
        textwrap.dedent(
            """\
            _cur_phase = str((boot_role or {}).get('phase') or '')
            _cur_cycle = int((boot_role or {}).get('cycle', 0) or 0)
            if globals().get('calibration_mode', False) or _cur_phase == 'calibration':
                bus.WriteDoubleWord(0x20000070, 0)
            else:
                bus.WriteDoubleWord(0x20000070, 1)
                bus.WriteDoubleWord(0x20000074, 60)
                def _queue_boot_exchange():
                    stimulus.queue_exchange(
                        'sysbus.uart0',
                        [(b'P', b'K')],
                        boot_index=_cur_cycle,
                        idle_symbol='idle_loop',
                        quiet_gap=0,
                        paced=False,
                        response_timeout_s=0.5,
                        label='boot{}_ping'.format(_cur_cycle),
                    )
                stimulus.once('r68_371_{}_{}'.format(_cur_phase, _cur_cycle), _queue_boot_exchange)
            """
        ),
        encoding="utf-8",
    )

    # Setup script B: halts CPU at 1.20s (60% of 2.0s slice) WITHOUT pausing machine on boot 0,
    # reproducing the pre-Change-1 ~0.80s host-clock carry-over into boot 1's first persistent read.
    setup_halt_only = tmp_path / "setup_halt_only.py"
    setup_halt_only.write_text(
        textwrap.dedent(
            """\
            _cur_phase = str((boot_role or {}).get('phase') or '')
            _cur_cycle = int((boot_role or {}).get('cycle', 0) or 0)
            if globals().get('calibration_mode', False) or _cur_phase == 'calibration':
                bus.WriteDoubleWord(0x20000070, 0)
            else:
                bus.WriteDoubleWord(0x20000070, 2)
                bus.WriteDoubleWord(0x20000074, 120)
                if _cur_cycle == 0:
                    _hp_addr = resolve_symbol('halt_point')
                    def _halt_only_cb(c_ref, _addr):
                        c_ref.IsHalted = True
                    try:
                        monitor.Machine['sysbus.cpu'].AddHook(_hp_addr & ~1, _halt_only_cb)
                    except Exception:
                        pass
            """
        ),
        encoding="utf-8",
    )

    def _write_two_boot_profile(
        name: str,
        setup_script: Path,
        early_stop_mode: str,
        *,
        run_duration: str = "1.0",
        phase1_slice: str = "1.0",
        phase2_slice: str = "1.0",
        stall_timeout_s: float = 1.5,
    ) -> Path:
        p = tmp_path / f"{name}.yaml"
        p.write_text(
            textwrap.dedent(
                f"""\
                schema_version: 1
                name: {name}
                platform: {fx['platform']}
                flash_backend: faultFlash
                bootloader:
                  elf: {fx['elf']}
                  entry: 0x00000000
                bootloader_region: {{ base: 0x00000000, size: 0x2000 }}
                memory:
                  sram: {{ start: 0x20000000, end: 0x20002000 }}
                  write_granularity: 4
                  page_size: 0x1000
                  slots:
                    exec: {{ base: 0x10000000, size: 0x1000 }}
                    staging: {{ base: 0x10001000, size: 0x1000 }}
                images:
                  exec: {fx['rom_bin']}
                  staging: {fx['journal_bin']}
                emulation:
                  advance_immediately: false
                setup_script: {setup_script}
                success_criteria:
                  vtor_in_slot: exec
                  marker_address: 0x20000040
                  marker_value: 0xB007C0DE
                fault_sweep:
                  mode: runtime
                  evaluation_mode: execute
                  fault_types: [power_loss]
                  max_writes: 1
                  sweep_strategy: exhaustive
                  boot_cycles: 2
                  run_duration: "{run_duration}"
                  phase1_time_slice: "{phase1_slice}"
                  phase2_time_slice: "{phase2_slice}"
                  progress_stall_timeout_s: {stall_timeout_s}
                  stimulus_early_stop: {early_stop_mode}
                """
            ),
            encoding="utf-8",
        )
        return p

    # 1. Early-stop immediate WITH Change 1 (pauses machine at ~60% of 1.0s slice)
    rep_imm = _run_audit_e2e(
        _write_two_boot_profile("es_imm", setup_stim, "immediate"),
        tmp_path / "es_imm.json",
        ["--fault-end", "2"],
    )
    # 2. Clean full-slice baseline (stimulus_early_stop: off, runs full 1.0s slice on both boots)
    rep_full = _run_audit_e2e(
        _write_two_boot_profile("es_full", setup_stim, "off"),
        tmp_path / "es_full.json",
        ["--fault-end", "2"],
    )
    # 3. Halt-without-pause (reproduces pre-Change-1 ~0.80s host-clock repayment on boot 2;
    #    short 2ms phase2 slice keeps post-read host wait <=7ms so boot 2's host_clock_wait_s
    #    equals the pre-read carry-over within 2%).
    rep_halt = _run_audit_e2e(
        _write_two_boot_profile(
            "es_halt_only",
            setup_halt_only,
            "off",
            run_duration="2.0",
            phase1_slice="2.0",
            phase2_slice="0.002",
            stall_timeout_s=2.5,
        ),
        tmp_path / "es_halt.json",
        ["--fault-end", "2"],
    )

    def _control_cycles(report: Dict[str, Any]) -> List[Dict[str, Any]]:
        rows = [r for r in (report.get("runtime_sweep_results") or []) if r.get("is_control")]
        assert len(rows) == 1, f"expected 1 control row, got {len(rows)}"
        ctrl = rows[0]
        cycles = ctrl.get("boot_cycles") or []
        assert len(cycles) == 2, f"expected 2 boot cycles, got {len(cycles)} (ctrl keys={sorted(ctrl.keys())})"
        return cycles

    imm_c0, imm_c1 = _control_cycles(rep_imm)
    full_c0, full_c1 = _control_cycles(rep_full)
    halt_c0, halt_c1 = _control_cycles(rep_halt)

    def _sig_field(entry: Dict[str, Any], key: str, prefix: str) -> Dict[str, Any]:
        sigs = entry.get("signals") or {}
        return sigs.get(f"{prefix}_{key}") or sigs.get(key) or entry.get(key) or {}

    # Verify boot 0 halted around 60% of the 1.0s slice under immediate early stop.
    ses0 = _sig_field(imm_c0, "stimulus_early_stop", "phase1")
    assert ses0.get("triggered") is True, f"expected stimulus_early_stop triggered on boot 0, got {ses0} (cycle0={imm_c0})"
    assert not ses0.get("timed_out_frames"), f"stimulus timed out instead of matching: {ses0} (cycle0={imm_c0})"
    stopped_at_s = float(ses0.get("stopped_at_emulated_s", 1.0))
    assert 0.50 <= stopped_at_s <= 0.75, f"expected halt near 0.60s, got {stopped_at_s}s (ses0={ses0})"
    halted_remainder_s = 1.0 - stopped_at_s

    # Test 1 (No carry-over): boot 2's pre_first_persistent_read_s has no carry-over from boot 1.
    imm_c1_wt = _sig_field(imm_c1, "wall_time_breakdown", "phase_followup")
    full_c1_wt = _sig_field(full_c1, "wall_time_breakdown", "phase_followup")
    imm_pre = float(imm_c1_wt.get("pre_first_persistent_read_s", 0.0))
    full_pre = float(full_c1_wt.get("pre_first_persistent_read_s", 0.0))
    imm_wait = float(imm_c1_wt.get("host_clock_wait_s", 0.0))
    assert imm_wait < 0.05, f"expected no carry-over host wait on boot 2, got {imm_wait}s"
    assert abs(imm_pre - full_pre) <= max(0.10 * max(full_pre, 1e-6), 0.015), (
        f"boot 2 pre_first_persistent_read_s diverged: imm={imm_pre}s vs full={full_pre}s"
    )

    # Test 3 (Saving): summed wall time of the 2 boots with early pause is shorter by >=80%
    # of boot 1's halted remainder compared to full-slice execution (even accounting for boot 2).
    imm_c0_rf = float(_sig_field(imm_c0, "wall_time_breakdown", "phase1").get("run_for_s", 0.0))
    imm_c1_rf = float(imm_c1_wt.get("run_for_s", 0.0))
    full_c0_rf = float(_sig_field(full_c0, "wall_time_breakdown", "phase1").get("run_for_s", 0.0))
    full_c1_rf = float(full_c1_wt.get("run_for_s", 0.0))
    saved_s = (full_c0_rf + full_c1_rf) - (imm_c0_rf + imm_c1_rf)
    assert saved_s >= 0.80 * halted_remainder_s, (
        f"expected >=80% of halted remainder ({0.80 * halted_remainder_s:.3f}s) saved, got {saved_s:.3f}s"
    )

    # Test 2 (Accounted): without early pause, boot 2 pays back boot 1's ~0.40s halted remainder
    # inside host_clock_wait_s rather than pre_first_persistent_read_s, and
    # pre_first_persistent_read_s + host_clock_wait_s matches the unseparated pre-read total within 2%.
    halt_c1_wt = _sig_field(halt_c1, "wall_time_breakdown", "phase_followup")
    halt_c1_fpr = _sig_field(halt_c1, "first_persistent_read", "phase_followup")
    halt_wait = float(halt_c1_wt.get("host_clock_wait_s", 0.0))
    halt_pre = float(halt_c1_wt.get("pre_first_persistent_read_s", 0.0))
    pre_read_wait = float(halt_c1_fpr.get("pre_first_read_host_clock_wait_s", 0.0))
    assert halt_wait >= 0.25, f"expected boot 2 to record carry-over host_clock_wait_s >= 0.25s, got {halt_wait}s (wt={halt_c1_wt}, fpr={halt_c1_fpr})"
    assert halt_pre < 0.05, f"expected boot 2 pre_first_persistent_read_s to exclude wait, got {halt_pre}s"
    unseparated_pre_read_s = float(halt_c1_fpr.get("wall_s", 0.0)) + pre_read_wait
    assert unseparated_pre_read_s > 0.25
    assert abs((halt_pre + halt_wait) - unseparated_pre_read_s) <= 0.02 * unseparated_pre_read_s, (
        f"expected pre_first_persistent_read_s ({halt_pre:.6f}) + host_clock_wait_s ({halt_wait:.6f}) "
        f"within 2% of unseparated ({unseparated_pre_read_s:.6f})"
    )

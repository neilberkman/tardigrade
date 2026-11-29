#!/usr/bin/env python3
# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0
"""Debug the reset-entry fixture in Renode and check what the debugger sees.

The fixture image runs from its first instruction in the success slot and
faults during recovery, well after reset. The fault is an undefined
instruction with UsageFault disabled: Renode 1.17.0 escalates it to HardFault
(exception 3, HFSR FORCED), Renode 1.16.1 enters the UsageFault vector
(exception 6, HFSR clear). Both vectors lead to ``Fault_Handler`` and both
results are accepted. The checks are:

``report``
    The sweep records ``hard_fault`` for cuts 1-4 and ``success`` for cuts 0
    and 5 and the control.
``first-fault``
    ``--stop-at first-fault`` on cut 4 stops at the fault handler with the
    fault registers readable.
``continue-breakpoint``
    After ``--stop-at recovery-reset`` on cut 4, one ``continue`` reaches a
    breakpoint on the fault handler.
``continue-fault``
    After ``--stop-at recovery-reset`` on cut 4 with no breakpoint, one
    ``continue`` returns with the CPU in the fault handler.
``continue-window``
    After ``--stop-at recovery-reset`` on cut 5, which recovers, one
    ``continue`` returns once the image has finished booting.
``boot-stage``
    An MCUboot profile, which reaches its success slot through a boot stage,
    still ends the first-fault search and the ``continue`` at the hand-off.

Build the fixture first: ``make -C tests/fixtures/debug_reset_entry``.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "debug_reset_entry"
PROFILE = FIXTURE / "profile.yaml"
BOOT_STAGE_PROFILE = ROOT / "profiles" / "mcuboot_pr2100_broken.yaml"
BOOT_STAGE_CUT = 3
FAULTING_CUTS = (1, 2, 3, 4)
RECOVERING_CUTS = (0, 5)
CFSR_UNDEFINSTR = 0x00010000
HFSR_FORCED = 0x40000000
# CFSR and HFSR by the exception the CPU is in: escalated or taken directly.
FAULT_STATUS_BY_EXCEPTION = {
    3: [CFSR_UNDEFINSTR, HFSR_FORCED],
    6: [CFSR_UNDEFINSTR, 0],
}
STOP = "Program received signal"
CHECKS = (
    "report",
    "first-fault",
    "continue-breakpoint",
    "continue-fault",
    "continue-window",
    "boot-stage",
)


def run_audit(output: Path, renode_test: str) -> Dict[str, Any]:
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        output.unlink()
    command = [
        sys.executable,
        str(ROOT / "scripts" / "audit_bootloader.py"),
        "--profile", str(PROFILE.relative_to(ROOT)),
        "--output", str(output),
        "--renode-test", renode_test,
        "--workers", "1",
        "--strict-profile",
        "--no-assert-verdict",
    ]
    with output.with_suffix(".audit.log").open("w", encoding="utf-8") as log:
        completed = subprocess.run(
            command, cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT, check=False
        )
    if not output.exists():
        raise SystemExit(
            "audit of {} wrote no report (exit code {})".format(
                PROFILE.name, completed.returncode
            )
        )
    return json.loads(output.read_text(encoding="utf-8"))


def run_debug(
    selector: List[str],
    stop_at: str,
    gdb_commands: List[str],
    output: Path,
    renode_test: str,
    gdb: Optional[str],
    timeout_s: int,
) -> Tuple[int, str, str, Optional[Dict[str, Any]]]:
    """Return (exit code, stdout, stderr, post-session result or None)."""
    if output.exists():
        output.unlink()
    command = [
        sys.executable,
        str(ROOT / "scripts" / "debug_point.py"),
        *selector,
        "--stop-at", stop_at,
        "--port", "0",
        "--renode-test", renode_test,
        "--timeout", str(timeout_s),
        "--output", str(output),
    ]
    if gdb:
        command.extend(["--gdb", gdb])
    for gdb_command in gdb_commands:
        command.extend(["--ex", gdb_command])
    completed = subprocess.run(
        command,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_s + 300,
    )
    output.with_suffix(".log").write_text(
        "$ {}\n--- stdout ---\n{}\n--- stderr ---\n{}\n".format(
            " ".join(command), completed.stdout, completed.stderr
        ),
        encoding="utf-8",
    )
    result = None
    if output.exists():
        result = json.loads(output.read_text(encoding="utf-8"))
    return completed.returncode, completed.stdout, completed.stderr, result


def section(transcript: str, start: str, end: str) -> str:
    """Text printed between two ``echo`` markers in a GDB transcript."""
    begin = transcript.find(start)
    finish = transcript.find(end, begin + len(start)) if begin >= 0 else -1
    if begin < 0 or finish < 0:
        return ""
    return transcript[begin + len(start):finish]


def examined_words(text: str, address: int) -> List[int]:
    match = re.search(
        r"^0x{:x}:\s+(.*)$".format(address), text, re.MULTILINE | re.IGNORECASE
    )
    if not match:
        return []
    return [int(word, 16) for word in match.group(1).split()]


def check_report(report: Dict[str, Any]) -> List[str]:
    errors = []
    outcomes = {}
    for point in report.get("runtime_sweep_results", []):
        key = "control" if point.get("is_control") else int(point["fault_at"])
        outcomes[key] = point.get("boot_outcome")
    for cut in FAULTING_CUTS:
        if outcomes.get(cut) != "hard_fault":
            errors.append(
                "report: cut {} is {!r}, expected 'hard_fault'".format(cut, outcomes.get(cut))
            )
    for cut in RECOVERING_CUTS + ("control",):
        if outcomes.get(cut) != "success":
            errors.append(
                "report: {} is {!r}, expected 'success'".format(cut, outcomes.get(cut))
            )
    return errors


def session_field(result: Optional[Dict[str, Any]], name: str) -> Any:
    return ((result or {}).get("debug_session") or {}).get(name)


def check_fault_registers(name: str, text: str) -> List[str]:
    errors = []
    xpsr = re.search(r"^xpsr\s+0x([0-9a-f]+)", text, re.MULTILINE)
    exception = int(xpsr.group(1), 16) & 0x1FF if xpsr else None
    if exception not in FAULT_STATUS_BY_EXCEPTION:
        errors.append(
            "{}: xPSR shows exception {}, expected 3 (HardFault) or 6 (UsageFault)".format(
                name, exception
            )
        )
        return errors
    expected = FAULT_STATUS_BY_EXCEPTION[exception]
    fault_status = examined_words(text, 0xE000ED28)
    if fault_status != expected:
        errors.append(
            "{}: CFSR/HFSR read {} in exception {}, expected {}".format(
                name,
                ["0x{:08x}".format(word) for word in fault_status],
                exception,
                ["0x{:08x}".format(word) for word in expected],
            )
        )
    if "Fault_Handler" not in text:
        errors.append("{}: Fault_Handler is not in the registers or backtrace".format(name))
    return errors


def check_first_fault(args, report_path: Path, out_dir: Path) -> List[str]:
    name = "first-fault"
    code, stdout, stderr, result = run_debug(
        ["--report", str(report_path), "--point", "4"],
        "first-fault",
        [
            "echo @@fault\\n",
            "info registers pc sp lr xpsr",
            "backtrace",
            "x/2wx 0xE000ED28",
            "x/8wx $sp",
            "echo @@end\\n",
        ],
        out_dir / "first_fault.json",
        args.renode_test, args.gdb, args.timeout,
    )
    if code != 0:
        return ["{}: debug exited {}: {}".format(name, code, stderr.strip()[-400:])]
    errors = []
    reason = session_field(result, "first_fault_reason")
    if reason not in ("cpu_exception(3)", "cpu_exception(6)"):
        errors.append("{}: first_fault_reason is {!r}".format(name, reason))
    if "pc=0x{:08X}".format(args.fault_handler) not in stderr:
        errors.append(
            "{}: the stop line does not give the handler PC 0x{:08X}: {}".format(
                name,
                args.fault_handler,
                [line for line in stderr.splitlines() if "stop_at=" in line],
            )
        )
    fault_text = section(stdout, "@@fault", "@@end")
    errors.extend(check_fault_registers(name, fault_text))
    if "<signal handler called>" not in fault_text:
        errors.append("{}: backtrace has no exception frame".format(name))
    stacked = examined_words(fault_text, 0x20001FD0) + examined_words(fault_text, 0x20001FE0)
    if len(stacked) != 8 or stacked[6] != 0x10001010:
        errors.append(
            "{}: stacked return address is not the erased routine entry 0x10001010: {}".format(
                name, ["0x{:08x}".format(word) for word in stacked]
            )
        )
    if (result or {}).get("boot_outcome") != "hard_fault":
        errors.append(
            "{}: verdict is {!r}, the report row says 'hard_fault'".format(
                name, (result or {}).get("boot_outcome")
            )
        )
    return errors


def check_continue_breakpoint(args, report_path: Path, out_dir: Path) -> List[str]:
    name = "continue-breakpoint"
    code, stdout, stderr, result = run_debug(
        ["--report", str(report_path), "--point", "4"],
        "recovery-reset",
        [
            "break Fault_Handler",
            "echo @@continue\\n",
            "continue",
            "echo @@stopped\\n",
            "info registers pc sp lr xpsr",
            "backtrace",
            "x/2wx 0xE000ED28",
            "echo @@end\\n",
        ],
        out_dir / "continue_breakpoint.json",
        args.renode_test, args.gdb, args.timeout,
    )
    if code != 0:
        return ["{}: debug exited {}: {}".format(name, code, stderr.strip()[-400:])]
    errors = []
    ran = section(stdout, "@@continue", "@@stopped")
    if STOP in ran:
        errors.append(
            "{}: continue returned on a signal before the breakpoint: {}".format(
                name, " | ".join(line for line in ran.splitlines() if line.strip())[:300]
            )
        )
    if "Breakpoint 1, Fault_Handler" not in ran:
        errors.append("{}: continue did not stop at the Fault_Handler breakpoint".format(name))
    errors.extend(check_fault_registers(name, section(stdout, "@@stopped", "@@end")))
    return errors


def check_continue_fault(args, report_path: Path, out_dir: Path) -> List[str]:
    name = "continue-fault"
    code, stdout, stderr, result = run_debug(
        ["--report", str(report_path), "--point", "4"],
        "recovery-reset",
        [
            "echo @@continue\\n",
            "continue",
            "echo @@stopped\\n",
            "info registers pc sp lr xpsr",
            "backtrace",
            "x/2wx 0xE000ED28",
            "echo @@end\\n",
        ],
        out_dir / "continue_fault.json",
        args.renode_test, args.gdb, args.timeout,
    )
    if code != 0:
        return ["{}: debug exited {}: {}".format(name, code, stderr.strip()[-400:])]
    errors = []
    ran = section(stdout, "@@continue", "@@stopped")
    if ran.count(STOP) != 1:
        errors.append("{}: continue reported {} stops, expected 1".format(name, ran.count(STOP)))
    errors.extend(check_fault_registers(name, section(stdout, "@@stopped", "@@end")))
    if session_field(result, "gdb_terminal_reason") != "pc_captured":
        errors.append(
            "{}: gdb_terminal_reason is {!r}".format(
                name, session_field(result, "gdb_terminal_reason")
            )
        )
    if (result or {}).get("boot_outcome") != "hard_fault":
        errors.append(
            "{}: verdict is {!r}, the report row says 'hard_fault'".format(
                name, (result or {}).get("boot_outcome")
            )
        )
    return errors


def check_continue_window(args, report_path: Path, out_dir: Path) -> List[str]:
    name = "continue-window"
    code, stdout, stderr, result = run_debug(
        ["--report", str(report_path), "--point", "5"],
        "recovery-reset",
        [
            "echo @@continue\\n",
            "continue",
            "echo @@stopped\\n",
            "info registers pc xpsr",
            "x/1wx 0x20000040",
            "echo @@end\\n",
        ],
        out_dir / "continue_window.json",
        args.renode_test, args.gdb, args.timeout,
    )
    if code != 0:
        return ["{}: debug exited {}: {}".format(name, code, stderr.strip()[-400:])]
    errors = []
    ran = section(stdout, "@@continue", "@@stopped")
    if ran.count(STOP) != 1:
        errors.append("{}: continue reported {} stops, expected 1".format(name, ran.count(STOP)))
    after = section(stdout, "@@stopped", "@@end")
    if examined_words(after, 0x20000040) != [0xB007C0DE]:
        errors.append(
            "{}: continue returned before the image finished booting "
            "(boot marker {})".format(
                name,
                ["0x{:08x}".format(word) for word in examined_words(after, 0x20000040)],
            )
        )
    if (result or {}).get("boot_outcome") != "success":
        errors.append(
            "{}: verdict is {!r}, the report row says 'success'".format(
                name, (result or {}).get("boot_outcome")
            )
        )
    return errors


def check_boot_stage(args, out_dir: Path) -> List[str]:
    name = "boot-stage"
    reproduction = json.dumps(
        {"FAULT_POINTS_CSV": str(BOOT_STAGE_CUT), "FAULT_TYPE_CSV": "w"}
    )
    selector = [
        "--reproduction", reproduction,
        "--profile", str(BOOT_STAGE_PROFILE.relative_to(ROOT)),
    ]
    errors = []
    code, stdout, stderr, result = run_debug(
        selector, "first-fault", ["info registers pc"],
        out_dir / "boot_stage_first_fault.json",
        args.renode_test, args.gdb, args.timeout,
    )
    expected = "no fault occurred during boot for --stop-at first-fault (boot completed with outcome 'wrong_image'"
    if code != 2 or expected not in stderr:
        errors.append(
            "{}: first-fault exited {} with: {}".format(name, code, stderr.strip()[-300:])
        )
    code, stdout, stderr, result = run_debug(
        selector,
        "recovery-reset",
        [
            "break context_boot_go",
            "echo @@continue\\n",
            "continue",
            "echo @@breakpoint\\n",
            "continue",
            "echo @@stopped\\n",
            "info registers pc",
            "echo @@end\\n",
        ],
        out_dir / "boot_stage_continue.json",
        args.renode_test, args.gdb, args.timeout,
    )
    if code != 0:
        errors.append("{}: debug exited {}: {}".format(name, code, stderr.strip()[-400:]))
        return errors
    to_breakpoint = section(stdout, "@@continue", "@@breakpoint")
    if STOP in to_breakpoint or "Breakpoint 1, " not in to_breakpoint:
        errors.append("{}: continue did not run straight to context_boot_go".format(name))
    to_handoff = section(stdout, "@@breakpoint", "@@stopped")
    if to_handoff.count(STOP) != 1:
        errors.append(
            "{}: continue to the hand-off reported {} stops, expected 1".format(
                name, to_handoff.count(STOP)
            )
        )
    if session_field(result, "gdb_terminal_reason") != "vtor_captured":
        errors.append(
            "{}: gdb_terminal_reason is {!r}, expected 'vtor_captured'".format(
                name, session_field(result, "gdb_terminal_reason")
            )
        )
    if (result or {}).get("boot_outcome") != "wrong_image":
        errors.append(
            "{}: verdict is {!r}, expected 'wrong_image'".format(
                name, (result or {}).get("boot_outcome")
            )
        )
    return errors


def fault_handler_address(nm: str) -> int:
    listing = subprocess.run(
        [nm, str(FIXTURE / "firmware.elf")], capture_output=True, text=True, check=True
    ).stdout
    for line in listing.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == "Fault_Handler":
            return int(parts[0], 16) & ~1
    raise SystemExit("Fault_Handler is not in firmware.elf")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--renode-test", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--gdb", help="GDB executable (default: auto-detect)")
    parser.add_argument("--nm", default="arm-none-eabi-nm")
    parser.add_argument("--timeout", type=int, default=240, help="seconds per debug session")
    parser.add_argument(
        "--report", type=Path,
        help="reuse this audit report of the fixture instead of sweeping it again",
    )
    parser.add_argument(
        "--check", action="append", choices=CHECKS,
        help="run only this check (repeatable; default: all)",
    )
    args = parser.parse_args()

    if not (FIXTURE / "firmware.elf").is_file():
        raise SystemExit(
            "missing {}; run make -C {}".format(
                FIXTURE / "firmware.elf", FIXTURE.relative_to(ROOT)
            )
        )
    args.fault_handler = fault_handler_address(args.nm)
    out_dir = Path(args.output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    selected = args.check or list(CHECKS)

    if args.report:
        report_path = args.report.resolve()
        report = json.loads(report_path.read_text(encoding="utf-8"))
    else:
        report_path = out_dir / "report.json"
        report = run_audit(report_path, args.renode_test)

    failures: List[str] = []
    for name in selected:
        if name == "report":
            errors = check_report(report)
        elif name == "first-fault":
            errors = check_first_fault(args, report_path, out_dir)
        elif name == "continue-breakpoint":
            errors = check_continue_breakpoint(args, report_path, out_dir)
        elif name == "continue-fault":
            errors = check_continue_fault(args, report_path, out_dir)
        elif name == "continue-window":
            errors = check_continue_window(args, report_path, out_dir)
        else:
            errors = check_boot_stage(args, out_dir)
        print("{}: {}".format(name, "ok" if not errors else "FAILED"), flush=True)
        failures.extend(errors)

    for failure in failures:
        print(failure, file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())

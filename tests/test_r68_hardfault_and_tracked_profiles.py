"""Acceptance tests for Round 68 items 350 and 352."""
from __future__ import annotations

import ast
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RUNNER = SCRIPTS / "run_runtime_fault_sweep.py"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import audit_bootloader as ab  # noqa: E402
import audit_report  # noqa: E402
import profile_loader  # noqa: E402


# ---------------------------------------------------------------------------
# Item 350: Execution evidence helper loader + 3 unit test cases
# ---------------------------------------------------------------------------


def _load_collect_recovery_execution_evidence(extra_globals: dict[str, Any]):
    tree = ast.parse(RUNNER.read_text(encoding="utf-8"))
    func = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "collect_recovery_execution_evidence"
    )
    ns: dict[str, Any] = {
        "as_int": lambda v: int(v),
        "fmt_u32": lambda v: "0x{:08X}".format(int(v) & 0xFFFFFFFF),
        **extra_globals,
    }
    exec(
        compile(ast.Module(body=[func], type_ignores=[]), str(RUNNER), "exec"),
        ns,
        ns,
    )
    return ns["collect_recovery_execution_evidence"]


class _FakeCpu:
    def __init__(self, *, xpsr: int | None = 0, model: str = "cortex-m0+", locked_up: bool = False):
        if xpsr is not None:
            self.XProgramStatusRegister = xpsr
        self.Model = model
        self.IsLockedUp = locked_up


class _FakeMonitor:
    def __init__(self, cpu: _FakeCpu):
        self.Machine = {"sysbus.cpu": cpu}


class _FakeBus:
    def __init__(self, words: dict[int, int]):
        self._words = dict(words)

    def ReadDoubleWord(self, addr: int) -> int:
        return int(self._words.get(int(addr), 0))


def _make_evidence_case(
    *,
    reset_vector: int,
    hardfault_vector: int,
    pc_value: int,
    xpsr: int | None,
    busfault_vector: int = 0,
) -> dict[str, Any]:
    vtor = 0x10002200
    bus = _FakeBus(
        {
            vtor + 0: 0x20020000,
            vtor + 4: reset_vector,
            vtor + 12: hardfault_vector,
            vtor + 20: busfault_vector,
        }
    )
    monitor = _FakeMonitor(_FakeCpu(xpsr=xpsr, model="cortex-m0+"))
    fn = _load_collect_recovery_execution_evidence(
        {
            "monitor": monitor,
            "bus": bus,
            "slot_ranges": {"exec": (0x10002000, 0x10025000)},
            "sram_start": 0x20000000,
            "sram_end": 0x20020000,
            "success_vtor_slot": "exec",
            "success_vector_offset": 0x200,
        }
    )
    return fn(
        vtor,
        pc_value,
        "exec",
        {"reason": "completed"},
    )


def test_item350_shared_reset_hardfault_vector_without_active_exception_is_not_hard_fault() -> None:
    """Case 1: HardFault entry == Reset entry with no active exception -> NOT a hard fault."""
    ev = _make_evidence_case(
        reset_vector=0x10002241,
        hardfault_vector=0x10002241,
        pc_value=0x10002240,
        xpsr=0,
    )
    assert ev["fault_exception_active"] is False
    assert ev["hardfault_shares_reset_vector"] is True
    assert ev["pc_at_shared_reset_hardfault_vector"] is True
    assert ev["hardfault_handler_active"] is False
    assert ev["hardfault_observed"] is False


def test_item350_shared_reset_hardfault_vector_with_active_exception_is_hard_fault() -> None:
    """Case 2: HardFault entry == Reset entry WITH active HardFault exception (IPSR=3) -> IS a hard fault."""
    ev = _make_evidence_case(
        reset_vector=0x10002241,
        hardfault_vector=0x10002241,
        pc_value=0x10002240,
        xpsr=3,
    )
    assert ev["ipsr"] == 3
    assert ev["fault_exception_active"] is True
    assert ev["hardfault_handler_active"] is True
    assert ev["hardfault_observed"] is True
    desc = audit_report.describe_hard_fault_signal({"recovery_execution": ev})
    assert "ipsr=3" in desc
    assert "fault_exception_active=True" in desc


def test_item350_distinct_reset_and_hardfault_vectors_at_hardfault_pc_is_hard_fault() -> None:
    """Case 3: Distinct Reset and HardFault entries with PC at HardFault entry -> IS a hard fault."""
    ev = _make_evidence_case(
        reset_vector=0x10002241,
        hardfault_vector=0x10002245,
        pc_value=0x10002244,
        xpsr=0,
    )
    assert ev["hardfault_shares_reset_vector"] is False
    assert ev["hardfault_handler_active"] is True
    assert ev["hardfault_observed"] is True
    desc = audit_report.describe_hard_fault_signal({"recovery_execution": ev})
    assert "distinct HardFault/BusFault vector entry" in desc


def test_item350_regenerated_nxboot_images_have_distinct_fault_handler() -> None:
    """Regenerated nxboot_style images use a separate fault handler distinct from Reset."""
    for name in ("nxboot_primary.bin", "nxboot_update.bin", "nxboot_v3.bin"):
        raw = (ROOT / "examples/nxboot_style" / name).read_bytes()
        vt = struct.unpack_from("<16I", raw, 0x200)
        reset_vec = vt[1]
        hardfault_vec = vt[3]
        assert reset_vec != hardfault_vec, f"{name} still shares Reset and HardFault vectors"
        assert (reset_vec & 1) == 1 and (hardfault_vec & 1) == 1


# ---------------------------------------------------------------------------
# Item 352: requires_build metadata + all tracked profiles pass pre-Renode check
# ---------------------------------------------------------------------------


def test_item352_requires_build_prints_build_command_when_artifact_missing(tmp_path: Path) -> None:
    prof = {
        "schema_version": 1,
        "name": "needs_build_demo",
        "requires_build": "make -C examples/deliberate_crash_report",
        "platform": "platforms/cortex_m4_flash_fast.repl",
        "flash_backend": "faultFlash",
        "bootloader": {"elf": "does/not/exist/boot.elf", "entry": 0x00000000},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20040000},
            "write_granularity": 4,
            "page_size": 0x1000,
            "slots": {
                "exec": {"base": 0x0000C000, "size": 0x1000},
                "staging": {"base": 0x0000D000, "size": 0x1000},
            },
        },
        "fault_sweep": {"evaluation_mode": "execute", "fault_types": ["power_loss"]},
    }
    p = tmp_path / "needs_build.yaml"
    p.write_text(yaml.safe_dump(prof, sort_keys=False), encoding="utf-8")

    with pytest.raises(profile_loader.ProfileError) as exc_info:
        ab.check_profile(p, repo_root=ROOT)
    msg = str(exc_info.value)
    assert "does/not/exist/boot.elf" in msg
    assert "make -C examples/deliberate_crash_report" in msg


def test_tracked_profiles_validate_inputs_or_refuse_compiled_map_mismatch() -> None:
    """Tracked inputs remain loadable; full checks can refuse their compiled geometry."""
    tracked = subprocess.check_output(
        ["git", "ls-files", "profiles/*.yaml", "examples/**/*.yaml", "examples/*.yaml"],
        cwd=str(ROOT),
        text=True,
    ).splitlines()

    expected_mismatches = set()
    mismatches = set()
    checked = 0
    unmarked_failures: list[tuple[str, str]] = []
    marked_without_hint: list[tuple[str, str]] = []

    for rel in sorted(tracked):
        p = ROOT / rel
        raw = yaml.safe_load(p.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            continue
        if not any(k in raw for k in ("platform", "base_profile", "multi_component")):
            continue
        checked += 1
        req_build = raw.get("requires_build")
        if rel == "profiles/zephyr_settings_fcb_spi_nor_head_write_site_hunt.yaml":
            with pytest.raises(ab.ProfileError, match="DWARF function information"):
                ab.check_profile(p, repo_root=ROOT)
            continue
        try:
            ab.check_profile(p, repo_root=ROOT)
        except ab.AuditPreflightRefusal as exc:
            assert exc.geometry["status"] == "mismatch"
            mismatches.add(rel)
        except Exception as exc:
            msg = str(exc)
            if not req_build:
                unmarked_failures.append((rel, msg))
            elif str(req_build) not in msg:
                marked_without_hint.append((rel, msg))

    assert mismatches == expected_mismatches
    assert checked >= 280, f"Expected >=280 tracked profiles, found {checked}"
    assert unmarked_failures == [], (
        "Tracked profile(s) failed pre-Renode check without requires_build:\n"
        + "\n".join(f"  {rel}: {msg}" for rel, msg in unmarked_failures)
    )
    assert marked_without_hint == [], (
        "Marked requires_build profile(s) failed without printing their build instruction:\n"
        + "\n".join(f"  {rel}: {msg}" for rel, msg in marked_without_hint)
    )

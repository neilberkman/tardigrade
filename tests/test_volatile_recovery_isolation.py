from __future__ import annotations

import ast
import base64
import json
from pathlib import Path
from types import SimpleNamespace
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "scripts" / "run_runtime_fault_sweep.py"
FIXTURE = ROOT / "examples" / "volatile_marker_recovery"
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from profile_loader import ProfileError, load_profile
from audit_report import summarize_runtime_sweep


def _load_runtime_functions(names: tuple[str, ...], namespace: dict) -> dict:
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"))
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in names
    ]
    module = ast.Module(body=selected, type_ignores=[])
    ast.fix_missing_locations(module)
    exec(compile(module, str(RUNTIME), "exec"), namespace)
    return namespace


def test_clear_volatile_memory_zeroes_every_declared_region(monkeypatch):
    writes: list[tuple[int, bytes]] = []
    memory: dict[int, int] = {}

    class _Array:
        @staticmethod
        def CreateInstance(_byte_type, size):
            return bytearray(size)

    fake_system = SimpleNamespace(Array=_Array, Byte=object())
    monkeypatch.setitem(sys.modules, "System", fake_system)

    def write_bytes(data, address):
        payload = bytes(data)
        writes.append((address, payload))
        memory.update({address + index: value for index, value in enumerate(payload)})

    def read_bytes(address, size):
        return bytes(memory.get(address + index, 0) for index in range(size))

    namespace = {
        "bus": SimpleNamespace(
            WriteBytes=write_bytes,
            ReadBytes=read_bytes,
        ),
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "log": lambda message: None,
        "to_py_bytes": bytes,
        "volatile_regions": [
            {"name": "sram", "base": 0x20000000, "size": 12},
            {"name": "retained", "base": 0x21000000, "size": 7},
        ],
    }
    functions = _load_runtime_functions(("_clear_volatile_memory",), namespace)

    functions["_clear_volatile_memory"]()

    assert memory[0x20000000] == 0
    assert memory[0x2000000B] == 0
    assert memory[0x21000000] == 0
    assert memory[0x21000006] == 0
    assert (0x20000000, bytes(12)) in writes
    assert (0x21000000, bytes(7)) in writes


def test_clear_volatile_memory_rejects_unmapped_region(monkeypatch):
    class _Array:
        @staticmethod
        def CreateInstance(_byte_type, size):
            return bytearray(size)

    monkeypatch.setitem(
        sys.modules,
        "System",
        SimpleNamespace(Array=_Array, Byte=object()),
    )
    namespace = {
        "bus": SimpleNamespace(
            WriteBytes=lambda data, address: None,
            ReadBytes=lambda address, size: bytes(size),
        ),
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "log": lambda message: None,
        "to_py_bytes": bytes,
        "volatile_regions": [
            {"name": "missing", "base": 0x22000000, "size": 0x100}
        ],
    }
    functions = _load_runtime_functions(("_clear_volatile_memory",), namespace)

    with pytest.raises(RuntimeError, match="not writable"):
        functions["_clear_volatile_memory"]()


@pytest.mark.parametrize(
    "signals",
    [
        {"marker_ok": True},
        {"marker_ok": True, "phase2_stop_reason": "no_boot_stall(0.10s_emulated)"},
    ],
)
def test_marker_surviving_clear_is_inconclusive_with_or_without_stall(signals):
    marker_address = 0x20000100
    marker_value = 0x5A1ECA1B
    namespace = {
        "_recovery_marker_precondition": None,
        "as_int": int,
        "bus": SimpleNamespace(ReadDoubleWord=lambda address: marker_value),
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "log": lambda message: None,
        "success_marker_addr": marker_address,
        "success_marker_value": marker_value,
        "volatile_regions": [
            {"name": "sram", "base": 0x20000000, "size": 0x1000}
        ],
    }
    functions = _load_runtime_functions(
        (
            "_capture_recovery_marker_precondition",
            "_verify_recovery_marker_cleared",
            "_apply_recovery_marker_precondition",
        ),
        namespace,
    )

    functions["_capture_recovery_marker_precondition"]()
    functions["_verify_recovery_marker_cleared"]()
    outcome, fault_class, fields = functions[
        "_apply_recovery_marker_precondition"
    ](signals, "success", "recoverable", True)

    assert outcome == "infra_error"
    assert fault_class == "infrastructure_error"
    assert fields["infrastructure_error"] is True
    assert fields["error_kind"] == "recovery_marker_preexisting"
    assert "inconclusive" in fields["error"]
    assert signals["recovery_marker_preexisting"] is True


def test_successful_clear_removes_preexisting_marker_evidence():
    marker_address = 0x20000100
    marker_value = 0x5A1ECA1B
    reads = iter((marker_value, 0))
    namespace = {
        "_recovery_marker_precondition": None,
        "as_int": int,
        "bus": SimpleNamespace(ReadDoubleWord=lambda address: next(reads)),
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "log": lambda message: None,
        "success_marker_addr": marker_address,
        "success_marker_value": marker_value,
        "volatile_regions": [
            {"name": "sram", "base": 0x20000000, "size": 0x1000}
        ],
    }
    functions = _load_runtime_functions(
        (
            "_capture_recovery_marker_precondition",
            "_verify_recovery_marker_cleared",
            "_apply_recovery_marker_precondition",
        ),
        namespace,
    )

    functions["_capture_recovery_marker_precondition"]()
    functions["_verify_recovery_marker_cleared"]()
    outcome, fault_class, fields = functions[
        "_apply_recovery_marker_precondition"
    ]({}, "success", "recoverable", True)

    assert (outcome, fault_class, fields) == ("success", "recoverable", {})


def test_marker_clear_read_failure_is_inconclusive():
    marker_address = 0x20000100
    marker_value = 0x5A1ECA1B
    reads = iter((marker_value,))

    def read_marker(address):
        try:
            return next(reads)
        except StopIteration:
            raise RuntimeError("unmapped after clear")

    namespace = {
        "_recovery_marker_precondition": None,
        "as_int": int,
        "bus": SimpleNamespace(ReadDoubleWord=read_marker),
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "log": lambda message: None,
        "success_marker_addr": marker_address,
        "success_marker_value": marker_value,
        "volatile_regions": [
            {"name": "sram", "base": 0x20000000, "size": 0x1000}
        ],
    }
    functions = _load_runtime_functions(
        (
            "_capture_recovery_marker_precondition",
            "_verify_recovery_marker_cleared",
            "_apply_recovery_marker_precondition",
        ),
        namespace,
    )

    functions["_capture_recovery_marker_precondition"]()
    functions["_verify_recovery_marker_cleared"]()
    outcome, fault_class, fields = functions[
        "_apply_recovery_marker_precondition"
    ]({}, "success", "recoverable", True)

    assert outcome == "infra_error"
    assert fault_class == "infrastructure_error"
    assert fields["error_kind"] == "recovery_marker_clear_unverified"


def test_followup_boot_cannot_replace_first_boundary_evidence():
    marker_address = 0x20000100
    marker_value = 0x5A1ECA1B
    reads = iter((0, marker_value))
    namespace = {
        "_recovery_marker_precondition": None,
        "as_int": int,
        "bus": SimpleNamespace(ReadDoubleWord=lambda address: next(reads)),
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "log": lambda message: None,
        "success_marker_addr": marker_address,
        "success_marker_value": marker_value,
        "volatile_regions": [
            {"name": "sram", "base": 0x20000000, "size": 0x1000}
        ],
    }
    functions = _load_runtime_functions(
        ("_capture_recovery_marker_precondition",), namespace
    )

    functions["_capture_recovery_marker_precondition"]()
    functions["_capture_recovery_marker_precondition"]()

    evidence = namespace["_recovery_marker_precondition"]
    assert evidence["actual"] == 0
    assert evidence["matched_before_clear"] is False


def test_persistent_marker_is_not_a_volatile_precondition():
    marker_address = 0x0000C014
    marker_value = 0x00000001
    namespace = {
        "_recovery_marker_precondition": None,
        "as_int": int,
        "bus": SimpleNamespace(
            ReadDoubleWord=lambda address: pytest.fail(
                "persistent marker must not be read by volatile precondition"
            )
        ),
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "log": lambda message: None,
        "success_marker_addr": marker_address,
        "success_marker_value": marker_value,
        "volatile_regions": [
            {"name": "sram", "base": 0x20000000, "size": 0x1000}
        ],
    }
    functions = _load_runtime_functions(
        ("_capture_recovery_marker_precondition",), namespace
    )

    functions["_capture_recovery_marker_precondition"]()

    assert namespace["_recovery_marker_precondition"] is None


def test_profile_serializes_additional_volatile_regions(tmp_path):
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        (FIXTURE / "profile.yaml")
        .read_text(encoding="utf-8")
        .replace(
            "  write_granularity: 4",
            "  volatile_regions:\n"
            "    - { name: retained, base: 0x21000000, size: 0x1000 }\n"
            "  write_granularity: 4",
        ),
        encoding="utf-8",
    )
    profile = load_profile(profile_path, strict=True)
    encoded = next(
        item.split(":", 1)[1]
        for item in profile.robot_vars(ROOT)
        if item.startswith("VOLATILE_REGIONS_B64:")
    )

    assert json.loads(base64.b64decode(encoded)) == [
        {"base": 0x21000000, "name": "retained", "size": 0x1000}
    ]


@pytest.mark.parametrize(
    ("declaration", "explicit"),
    [
        ("auto", []),
        (
            "\n    - auto\n    - { name: scratch, base: 0x21000000, size: 0x1000 }",
            [{"base": 0x21000000, "name": "scratch", "size": 0x1000}],
        ),
    ],
)
def test_profile_accepts_auto_and_mixed_volatile_regions(
    tmp_path, declaration, explicit
):
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        (FIXTURE / "profile.yaml")
        .read_text(encoding="utf-8")
        .replace(
            "  write_granularity: 4",
            "  volatile_regions: {}\n  write_granularity: 4".format(declaration),
        ),
        encoding="utf-8",
    )

    profile = load_profile(profile_path, strict=True)
    variables = profile.robot_vars(ROOT)

    assert profile.memory.volatile_regions_auto is True
    assert "VOLATILE_REGIONS_AUTO:true" in variables
    encoded = [
        item.split(":", 1)[1]
        for item in variables
        if item.startswith("VOLATILE_REGIONS_B64:")
    ]
    assert (
        json.loads(base64.b64decode(encoded[0])) if encoded else []
    ) == explicit


@pytest.mark.parametrize(
    ("declaration", "message"),
    [
        ("[auto, auto]", "duplicate auto"),
        ("sometimes", "expected list or auto"),
        ("[sometimes]", "expected mapping or auto"),
    ],
)
def test_profile_rejects_invalid_auto_volatile_regions(
    tmp_path, declaration, message
):
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        (FIXTURE / "profile.yaml")
        .read_text(encoding="utf-8")
        .replace(
            "  write_granularity: 4",
            "  volatile_regions: {}\n  write_granularity: 4".format(declaration),
        ),
        encoding="utf-8",
    )

    with pytest.raises(ProfileError, match=message):
        load_profile(profile_path, strict=True)


def test_mapped_memory_discovery_reports_every_sysbus_registration():
    first = object()
    second = object()
    registrations = {
        first: [
            SimpleNamespace(
                Range=SimpleNamespace(StartAddress=0x20000000, EndAddress=0x20000FFF)
            ),
            SimpleNamespace(
                Range=SimpleNamespace(StartAddress=0x30000000, EndAddress=0x30000FFF)
            ),
        ],
        second: [
            SimpleNamespace(
                Range=SimpleNamespace(StartAddress=0x21000000, EndAddress=0x210001FF)
            )
        ],
    }
    machine = SimpleNamespace(
        GetLocalName=lambda peripheral: "bank_a" if peripheral is first else "bank_b",
        SystemBus=SimpleNamespace(
            GetRegistrationPoints=lambda peripheral: registrations[peripheral]
        ),
    )
    functions = _load_runtime_functions(
        ("_discover_mapped_memory_regions",), {}
    )

    found = functions["_discover_mapped_memory_regions"](
        machine=machine, mapped_memories=[first, second]
    )

    assert [
        (item["name"], item["base"], item["size"])
        for item in found
    ] == [
        ("bank_a", 0x20000000, 0x1000),
        ("bank_b", 0x21000000, 0x200),
        ("bank_a", 0x30000000, 0x1000),
    ]


def test_auto_resolution_clears_unlisted_memory_but_protects_exclusions(
    monkeypatch,
):
    backend_memory = object()
    loader_memory = object()
    extra_memory = object()
    explicit_memory = object()
    declared = [
        {
            "name": "sram",
            "base": 0x20000000,
            "size": 0x100,
            "source": "memory.sram",
        },
        {
            "name": "explicit",
            "base": 0x22000000,
            "size": 0x20,
            "source": "explicit",
        },
        {
            "name": "persistent_alias_declared",
            "base": 0x10200000,
            "size": 0x20,
            "source": "explicit",
        },
    ]
    retained = [
        {"name": "noinit", "base": 0x21000040, "size": 0x20, "fill": 0}
    ]
    discovered = [
        {
            "name": "loader",
            "base": 0x10000000,
            "size": 0x1000,
            "peripheral": loader_memory,
        },
        {
            "name": "persistent",
            "base": 0x10200000,
            "size": 0x1000,
            "peripheral": backend_memory,
        },
        {
            "name": "extra",
            "base": 0x21000000,
            "size": 0x100,
            "peripheral": extra_memory,
        },
        {
            "name": "explicit_bank",
            "base": 0x22000000,
            "size": 0x100,
            "peripheral": explicit_memory,
        },
    ]
    namespace = {"struct": __import__("struct")}
    functions = _load_runtime_functions(
        (
            "_subtract_address_ranges",
            "_bootloader_elf_load_regions",
            "_same_peripheral",
            "_persistent_mapped_memory_objects",
            "_resolve_auto_volatile_regions",
            "_volatile_regions_report",
            "_clear_volatile_memory",
            "annotate_boot_span_result",
        ),
        namespace,
    )
    resolved = functions["_resolve_auto_volatile_regions"](
        declared,
        retained,
        FIXTURE / "firmware.elf",
        {
            "data": SimpleNamespace(Flash=backend_memory),
            "bus_base": 0x10100000,
            "bus_size": 0x1000,
        },
        discovered_regions=discovered,
    )

    intervals = {(item["base"], item["size"]) for item in resolved}
    # The extra bank is split around the retained bytes.
    assert (0x21000000, 0x40) in intervals
    assert (0x21000060, 0xA0) in intervals
    # Explicit bytes remain explicit and auto discovery adds only its tail.
    assert (0x22000000, 0x20) in intervals
    assert (0x22000020, 0xE0) in intervals
    # The backend is excluded by peripheral identity and bus range.
    assert not any(base < 0x10101000 and 0x10100000 < base + size for base, size in intervals)
    # A deliberate explicit entry remains authoritative even when it names a
    # registration of the persistent backing peripheral.
    assert (0x10200000, 0x20) in intervals
    # Auto-discovered portions of both VMA and distinct LMA ranges are excluded.
    elf_ranges = functions["_bootloader_elf_load_regions"](
        FIXTURE / "firmware.elf"
    )
    for elf_base, elf_size in elf_ranges:
        declared_overlap = any(
            region["base"] < elf_base + elf_size
            and elf_base < region["base"] + region["size"]
            for region in declared
        )
        if not declared_overlap:
            assert not any(
                base < elf_base + elf_size and elf_base < base + size
                for base, size in intervals
            )

    class _Array:
        @staticmethod
        def CreateInstance(_byte_type, size):
            return bytearray(size)

    monkeypatch.setitem(
        sys.modules,
        "System",
        SimpleNamespace(Array=_Array, Byte=object()),
    )
    memory = {}
    for base in (
        0x10000000,
        0x10100000,
        0x10200000,
        0x20000000,
        0x21000000,
        0x22000000,
    ):
        memory.update((base + offset, 0xA5) for offset in range(0x1000))

    def write_bytes(data, address):
        memory.update(
            (address + offset, value) for offset, value in enumerate(bytes(data))
        )

    def read_bytes(address, size):
        return bytes(memory.get(address + offset, 0) for offset in range(size))

    namespace.update(
        {
            "bus": SimpleNamespace(WriteBytes=write_bytes, ReadBytes=read_bytes),
            "fmt_u32": lambda value: "0x{:08X}".format(value),
            "log": lambda message: None,
            "to_py_bytes": bytes,
            "volatile_regions": resolved,
            "retained_regions": retained,
            "_current_boot_reset_kind": "warm",
            "volatile_regions_auto_enabled": True,
        }
    )
    functions["_clear_volatile_memory"]()

    assert memory[0x21000000] == 0
    assert memory[0x2100003F] == 0
    assert memory[0x21000040] == 0xA5
    assert memory[0x2100005F] == 0xA5
    assert memory[0x21000060] == 0
    assert memory[0x10100000] == 0xA5
    assert memory[0x10200000] == 0
    for elf_base, elf_size in elf_ranges:
        if 0x20000000 <= elf_base < 0x20000100:
            assert memory[elf_base] == 0
        else:
            assert memory[elf_base] == 0xA5
            assert memory[elf_base + elf_size - 1] == 0xA5

    report_row = functions["annotate_boot_span_result"]({"skipped": True})
    assert report_row["resolved_volatile_regions"] == functions[
        "_volatile_regions_report"
    ]()
    assert any(
        item["source"] == "auto" and item["base"] == 0x21000000
        for item in report_row["resolved_volatile_regions"]
    )
    summary = summarize_runtime_sweep(
        [
            {
                "is_control": True,
                "fault_injected": False,
                "boot_outcome": "success",
                "resolved_volatile_regions": report_row[
                    "resolved_volatile_regions"
                ],
            }
        ],
        expected_fault_points=0,
        expected_control_points=1,
    )
    assert summary["resolved_volatile_regions"] == report_row[
        "resolved_volatile_regions"
    ]


def test_explicit_only_profile_keeps_legacy_runtime_contract(tmp_path):
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        (FIXTURE / "profile.yaml")
        .read_text(encoding="utf-8")
        .replace(
            "  write_granularity: 4",
            "  volatile_regions:\n"
            "    - { name: scratch, base: 0x21000000, size: 0x1000 }\n"
            "  write_granularity: 4",
        ),
        encoding="utf-8",
    )

    variables = load_profile(profile_path, strict=True).robot_vars(ROOT)

    assert not any(item.startswith("VOLATILE_REGIONS_AUTO:") for item in variables)
    assert len(
        [item for item in variables if item.startswith("VOLATILE_REGIONS_B64:")]
    ) == 1

    namespace = {
        "volatile_regions_auto_enabled": False,
        "volatile_regions": [
            {"name": "sram", "base": 0x20000000, "size": 0x2000}
        ],
    }
    functions = _load_runtime_functions(
        ("_volatile_regions_report", "annotate_boot_span_result"), namespace
    )
    assert functions["annotate_boot_span_result"]({"skipped": True}) == {
        "skipped": True
    }


def test_recovery_clear_wiring_and_fixture_contract():
    source = RUNTIME.read_text(encoding="utf-8")
    assert "_capture_recovery_marker_precondition()" in source
    assert source.count("_clear_volatile_memory()") >= 2
    assert "_recovery_marker_precondition = None" in source

    firmware = (FIXTURE / "firmware.c").read_text(encoding="utf-8")
    assert firmware.index("MARKER_ADDRESS = MARKER_VALUE") < firmware.index(
        "NVMC_CONFIG = 0u"
    )
    assert "Brick_Handler();" in firmware
    assert "MARKER_ADDRESS ((uintptr_t)0x20000100u)" in firmware
    assert (FIXTURE / "firmware.elf").stat().st_size < 64 * 1024
    assert (FIXTURE / "firmware.bin").stat().st_size < 1024

    marker_only = load_profile(FIXTURE / "profile_marker_only.yaml", strict=True)
    assert marker_only.fault_sweep.progress_stall_timeout_s == 0
    assert marker_only.fault_sweep.fault_handler_early_stop["symbols"] == ["Brick_Handler"]
    assert marker_only.expect.required_issue_reasons == ["content_criteria"]


def test_prepare_clean_phase1_state_zeroes_declared_and_auto_volatile_regions(
    monkeypatch,
):
    """Item 165 acceptance test 1: prepare_clean_phase1_state() zeroes volatile regions."""
    import time as _time

    ram_base, ram_size = 0x20000000, 16 * 1024
    reg_base, reg_size = 0x40010000, 4 * 1024
    ret_base, ret_size = 0x20008000, 256
    ram_buf = bytearray([0x5A] * ram_size)
    reg_buf = bytearray([0x5A] * reg_size)
    ret_buf = bytearray([0x5A] * ret_size)

    class _Array:
        @staticmethod
        def CreateInstance(_byte_type, size):
            return bytearray(size)

    monkeypatch.setitem(
        sys.modules, "System", SimpleNamespace(Array=_Array, Byte=object())
    )

    regions_backing = (
        (ram_base, ram_buf),
        (reg_base, reg_buf),
        (ret_base, ret_buf),
    )

    def write_bytes(data, address):
        payload = bytes(data)
        for base, buf in regions_backing:
            if base <= address and address + len(payload) <= base + len(buf):
                off = address - base
                buf[off : off + len(payload)] = payload
                return
        raise AssertionError(f"unexpected write at 0x{address:08X}")

    def read_bytes(address, size):
        for base, buf in regions_backing:
            if base <= address and address + size <= base + len(buf):
                off = address - base
                return bytes(buf[off : off + size])
        raise AssertionError(f"unexpected read at 0x{address:08X}")

    events: list[str] = []

    def check_zeroed(stage: str) -> None:
        assert all(b == 0 for b in ram_buf), f"RAM not zeroed before {stage}"
        assert all(b == 0 for b in reg_buf), f"reg window not zeroed before {stage}"
        assert all(b == 0 for b in ret_buf), f"retained window not zeroed before {stage}"
        events.append(stage)

    namespace = {
        "_time": _time,
        "_last_phase1_setup_detail": None,
        "_current_boot_reset_kind": "warm",
        "_hash_bypass_active": False,
        "enable_machine_snapshots": False,
        "backend": {"kind": "fast", "data": SimpleNamespace()},
        "bus": SimpleNamespace(WriteBytes=write_bytes, ReadBytes=read_bytes),
        "monitor": SimpleNamespace(Parse=lambda cmd: events.append(cmd)),
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "log": lambda _msg: None,
        "to_py_bytes": bytes,
        "volatile_regions": [
            {"name": "sram", "base": ram_base, "size": ram_size, "source": "explicit"},
            {"name": "reg_window", "base": reg_base, "size": reg_size, "source": "auto"},
        ],
        "retained_regions": [
            {"name": "retention_ram", "base": ret_base, "size": ret_size, "fill": 0xA5},
        ],
        "_machine_reset": lambda: events.append("machine_reset"),
        "restore_hw_init": lambda: check_zeroed("restore_hw_init"),
        "restore_initial_flash_cache": lambda: True,
        "_clear_mram_uncorrectable_words": lambda: None,
        "apply_pre_boot_state": lambda: check_zeroed("apply_pre_boot_state"),
        "restore_initial_otp_cache": lambda: None,
        "prime_bootloader_entry": lambda: check_zeroed("prime_bootloader_entry"),
    }
    functions = _load_runtime_functions(
        ("_clear_volatile_memory", "prepare_clean_phase1_state"), namespace
    )

    functions["prepare_clean_phase1_state"]()

    assert events == [
        "machine_reset",
        "machine Pause",
        "restore_hw_init",
        "apply_pre_boot_state",
        "prime_bootloader_entry",
    ]
    assert all(b == 0 for b in ram_buf)
    assert all(b == 0 for b in reg_buf)
    assert all(b == 0 for b in ret_buf)
    assert namespace["_last_phase1_setup_detail"]["volatile_clear_s"] >= 0.0


def test_batched_phase1_cut_matches_single_cut_after_ram_populating_recovery(
    monkeypatch,
):
    """Item 165 acceptance test 2: batched cut 1 matches isolated cut 1 after RAM-dirtying recovery."""
    import hashlib
    import struct
    import time as _time

    ram_base, ram_size = 0x20000000, 0x1000
    ram_scratch_addr = 0x20000200
    initial_nvm = bytearray(b"\xFF" * 64)

    class _Array:
        @staticmethod
        def CreateInstance(_byte_type, size):
            return bytearray(size)

    monkeypatch.setitem(
        sys.modules, "System", SimpleNamespace(Array=_Array, Byte=object())
    )

    def run_cuts(cuts: list[int]) -> dict[int, tuple[bytes, str]]:
        ram = bytearray(ram_size)
        nvm = bytearray(initial_nvm)

        def write_bytes(data, address):
            payload = bytes(data)
            off = address - ram_base
            assert 0 <= off and off + len(payload) <= ram_size
            ram[off : off + len(payload)] = payload

        def read_bytes(address, size):
            off = address - ram_base
            assert 0 <= off and off + size <= ram_size
            return bytes(ram[off : off + size])

        namespace = {
            "_time": _time,
            "_last_phase1_setup_detail": None,
            "_current_boot_reset_kind": "power_loss",
            "_hash_bypass_active": False,
            "enable_machine_snapshots": False,  # forced when setup_script is set
            "update_sequence_enabled": False,
            "backend": {"kind": "mram", "data": SimpleNamespace(FaultEverFired=False, EraseFaultFired=False, LastFaultInjected=False)},
            "bus": SimpleNamespace(WriteBytes=write_bytes, ReadBytes=read_bytes),
            "monitor": SimpleNamespace(Parse=lambda _cmd: None),
            "fmt_u32": lambda value: "0x{:08X}".format(value),
            "log": lambda _msg: None,
            "to_py_bytes": bytes,
            "volatile_regions": [
                {"name": "auto_ram", "base": ram_base, "size": ram_size, "source": "auto"},
            ],
            "retained_regions": [],
            "_machine_reset": lambda: None,  # MappedMemory retains backing bytes across machine Reset!
            "restore_hw_init": lambda: None,
            "restore_initial_flash_cache": lambda: (nvm.__setitem__(slice(None), initial_nvm) or True),
            "_clear_mram_uncorrectable_words": lambda: None,
            "apply_pre_boot_state": lambda: None,
            "restore_initial_otp_cache": lambda: None,
            "prime_bootloader_entry": lambda: None,
        }
        functions = _load_runtime_functions(
            ("_clear_volatile_memory", "prepare_clean_phase1_state", "restore_phase1_baseline"),
            namespace,
        )

        snapshots: dict[int, tuple[bytes, str]] = {}
        for cut_idx in cuts:
            functions["restore_phase1_baseline"]()
            # Phase 1: firmware reads RAM scratch word and copies it into NVM before cut fires.
            scratch_word = struct.unpack_from("<I", ram, ram_scratch_addr - ram_base)[0]
            struct.pack_into("<I", nvm, 0, scratch_word)
            if cut_idx == 1:
                struct.pack_into("<I", nvm, 4, 0x11223344)
            snap = bytes(nvm)
            snapshots[cut_idx] = (snap, hashlib.sha256(snap).hexdigest())
            # Phase 2 recovery boot of cut 0 leaves 0x0000CAFE in MappedMemory RAM!
            if cut_idx == 0:
                struct.pack_into("<I", ram, ram_scratch_addr - ram_base, 0x0000CAFE)
        return snapshots

    batched = run_cuts([0, 1])
    isolated = run_cuts([1])
    assert batched[1] == isolated[1]
    assert batched[1][0][:4] == b"\x00\x00\x00\x00"


def _fill_profile(tmp_path, fields, *, strict=False):
    base = FIXTURE / "profile.yaml"
    text = base.read_text().replace("memory:\n", "memory:\n" + fields + "\n")
    path = tmp_path / "profile.yaml"
    path.write_text(text)
    return load_profile(path, strict=strict)


def _decoded_volatile_payload(profile):
    variables = dict(item.split(":", 1) for item in profile.robot_vars(ROOT))
    return json.loads(base64.b64decode(variables["VOLATILE_REGIONS_B64"]))


def _decode_runtime_volatile_regions(payload):
    """Run the runtime's own decoding of the volatile-region Robot variable."""
    source = RUNTIME.read_text(encoding="utf-8")
    start = source.index("volatile_regions_b64 = get_optional_var(")
    end = source.index("retained_regions = []", start)
    namespace = {
        "base64": base64,
        "binascii": __import__("binascii"),
        "json": json,
        "get_optional_var": lambda _name, _default="": base64.b64encode(
            json.dumps(payload).encode("utf-8")
        ).decode("ascii"),
        "volatile_regions": [],
    }
    exec(compile(source[start:end], str(RUNTIME), "exec"), namespace)
    return namespace["volatile_regions"]


def _clear_with_fill(monkeypatch, regions, retained=(), reset_kind="power_loss"):
    class _Array:
        @staticmethod
        def CreateInstance(_byte_type, size):
            return bytearray(size)

    monkeypatch.setitem(
        sys.modules, "System", SimpleNamespace(Array=_Array, Byte=object())
    )
    memory: dict[int, int] = {}

    def write_bytes(data, address):
        memory.update((address + i, value) for i, value in enumerate(bytes(data)))

    namespace = {
        "bus": SimpleNamespace(
            WriteBytes=write_bytes,
            ReadBytes=lambda address, size: bytes(
                memory.get(address + i, 0x77) for i in range(size)
            ),
        ),
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "log": lambda message: None,
        "to_py_bytes": bytes,
        "volatile_regions": regions,
        "retained_regions": list(retained),
        "_current_boot_reset_kind": reset_kind,
    }
    _load_runtime_functions(("_clear_volatile_memory",), namespace)[
        "_clear_volatile_memory"
    ]()
    return memory


def test_volatile_region_fill_byte_replaces_zero_on_clear(tmp_path, monkeypatch):
    profile = _fill_profile(
        tmp_path,
        """  volatile_regions:
    - {name: status_regs, base: 0x21000000, size: 12, fill: 0xFF}
    - {name: plain, base: 0x22000000, size: 8}""",
    )
    payload = _decoded_volatile_payload(profile)
    assert payload == [
        {"name": "status_regs", "base": 0x21000000, "size": 12, "fill": 0xFF},
        {"name": "plain", "base": 0x22000000, "size": 8},
    ]

    memory = _clear_with_fill(monkeypatch, _decode_runtime_volatile_regions(payload))

    assert [memory[0x21000000 + i] for i in range(12)] == [0xFF] * 12
    assert [memory[0x22000000 + i] for i in range(8)] == [0] * 8


def test_volatile_region_fill_file_writes_image_then_fill(tmp_path, monkeypatch):
    image = bytes([0x10, 0x00, 0xA5, 0x5A, 0x01])
    (tmp_path / "reset_image.bin").write_bytes(image)
    profile = _fill_profile(
        tmp_path,
        """  volatile_regions:
    - {name: regs, base: 0x21000000, size: 8, fill: 0xEE, fill_file: reset_image.bin}""",
    )
    payload = _decoded_volatile_payload(profile)
    assert payload == [
        {
            "name": "regs",
            "base": 0x21000000,
            "size": 8,
            "fill": 0xEE,
            "fill_data": image.hex(),
        }
    ]

    memory = _clear_with_fill(monkeypatch, _decode_runtime_volatile_regions(payload))

    assert bytes(memory[0x21000000 + i] for i in range(8)) == image + b"\xEE" * 3


def test_volatile_region_without_fill_keeps_previous_payload_and_zero(tmp_path, monkeypatch):
    profile = _fill_profile(
        tmp_path,
        """  volatile_regions:
    - {name: second_bank, base: 0x21000000, size: 16}""",
    )
    payload = _decoded_volatile_payload(profile)
    assert payload == [{"name": "second_bank", "base": 0x21000000, "size": 16}]
    regions = _decode_runtime_volatile_regions(payload)
    assert regions == [
        {"name": "second_bank", "base": 0x21000000, "size": 16, "source": "explicit"}
    ]
    memory = _clear_with_fill(monkeypatch, regions)
    assert [memory[0x21000000 + i] for i in range(16)] == [0] * 16


def test_volatile_fill_survives_auto_resolution_split_by_retained_bytes(monkeypatch):
    declared = [
        {
            "name": "regs",
            "base": 0x21000000,
            "size": 8,
            "source": "explicit",
            "fill": 0x11,
            "fill_data": "a0a1a2a3a4a5",
        }
    ]
    retained = [{"name": "keep", "base": 0x21000002, "size": 2, "fill": 0}]
    functions = _load_runtime_functions(
        (
            "_subtract_address_ranges",
            "_bootloader_elf_load_regions",
            "_same_peripheral",
            "_persistent_mapped_memory_objects",
            "_resolve_auto_volatile_regions",
            "_volatile_regions_report",
        ),
        {"struct": __import__("struct")},
    )
    resolved = functions["_resolve_auto_volatile_regions"](
        declared,
        retained,
        FIXTURE / "firmware.elf",
        {"data": SimpleNamespace(), "bus_base": 0x10000000, "bus_size": 0x2000},
        discovered_regions=[],
    )
    assert resolved == [
        {
            "name": "regs@0x21000000",
            "base": 0x21000000,
            "size": 2,
            "source": "explicit",
            "fill": 0x11,
            "fill_data": "a0a1",
        },
        {
            "name": "regs@0x21000004",
            "base": 0x21000004,
            "size": 4,
            "source": "explicit",
            "fill": 0x11,
            "fill_data": "a4a5",
        },
    ]
    functions["_volatile_regions_report"].__globals__["volatile_regions"] = resolved
    assert functions["_volatile_regions_report"]() == resolved

    memory = _clear_with_fill(
        monkeypatch, resolved, retained=retained, reset_kind="warm"
    )
    # Retained bytes are read back and rewritten on a warm reset (0x77 here).
    assert bytes(memory[0x21000000 + i] for i in range(8)) == bytes(
        [0xA0, 0xA1, 0x77, 0x77, 0xA4, 0xA5, 0x11, 0x11]
    )


@pytest.mark.parametrize(
    "fields, message",
    [
        ("  volatile_regions: [{base: 0x21000000, size: 4, fill: 256}]", "fill"),
        ("  volatile_regions: [{base: 0x21000000, size: 4, fill: true}]", "fill"),
        ("  volatile_regions: [{base: 0x21000000, size: 4, fill_file: ''}]", "fill_file"),
        ("  volatile_regions: [{base: 0x21000000, size: 4, fill_bytes: [1]}]", "unknown"),
        (
            "  volatile_regions: [{name: latch, base: 0x20001000, size: 4, fill: 1}]",
            "latch sets a reset fill but overlaps memory.sram",
        ),
    ],
)
def test_invalid_volatile_region_fill_is_refused(tmp_path, fields, message):
    with pytest.raises(ProfileError, match=message):
        _fill_profile(tmp_path, fields)


def test_volatile_fill_file_must_exist_and_fit_the_region(tmp_path):
    missing = _fill_profile(
        tmp_path,
        "  volatile_regions: [{base: 0x21000000, size: 4, fill_file: absent.bin}]",
    )
    with pytest.raises(ProfileError, match="fill_file"):
        missing.robot_vars(ROOT)

    (tmp_path / "big.bin").write_bytes(bytes(5))
    oversized = _fill_profile(
        tmp_path,
        "  volatile_regions: [{base: 0x21000000, size: 4, fill_file: big.bin}]",
    )
    with pytest.raises(ProfileError, match=r"expected 1\.\.4"):
        oversized.robot_vars(ROOT)

    (tmp_path / "empty.bin").write_bytes(b"")
    empty = _fill_profile(
        tmp_path,
        "  volatile_regions: [{base: 0x21000000, size: 4, fill_file: empty.bin}]",
    )
    with pytest.raises(ProfileError, match=r"expected 1\.\.4"):
        empty.robot_vars(ROOT)


def test_strict_profile_refuses_fill_file_outside_the_checkout(tmp_path):
    with pytest.raises(ProfileError, match="relative path"):
        _fill_profile(
            tmp_path,
            "  volatile_regions: [{base: 0x21000000, size: 4, fill_file: ../x.bin}]",
            strict=True,
        )


def _marker_fill_profile(tmp_path, region, files=()):
    for name, data in files:
        (tmp_path / name).write_bytes(data)
    text = (FIXTURE / "profile.yaml").read_text()
    text = text.replace("memory:\n", "memory:\n  volatile_regions:\n    - " + region + "\n")
    assert "marker_address: 0x20000100" in text and "marker_value: 0x5A1ECA1B" in text
    text = text.replace("marker_address: 0x20000100", "marker_address: 0x20010004")
    path = tmp_path / "profile.yaml"
    path.write_text(text)
    return load_profile(path)


@pytest.mark.parametrize(
    ("region", "files"),
    [
        # Image bytes alone spell the marker value at its address.
        (
            "{name: latch, base: 0x20010000, size: 16, fill_file: reset.bin}",
            [("reset.bin", bytes(4) + bytes.fromhex("1BCA1E5A"))],
        ),
        # The image ends inside the marker; the fill byte supplies the rest.
        (
            "{name: latch, base: 0x20010000, size: 16, fill: 0x5A, fill_file: reset.bin}",
            [("reset.bin", bytes(4) + bytes.fromhex("1BCA1E"))],
        ),
    ],
)
def test_reset_contents_equal_to_the_success_marker_are_refused(tmp_path, region, files):
    profile = _marker_fill_profile(tmp_path, region, files)
    with pytest.raises(ProfileError, match="a reset alone would satisfy the marker"):
        profile.robot_vars(ROOT)


def test_reset_fill_byte_equal_to_every_marker_byte_is_refused(tmp_path):
    text = (FIXTURE / "profile.yaml").read_text()
    text = text.replace(
        "memory:\n",
        "memory:\n  volatile_regions:\n"
        "    - {name: latch, base: 0x20010000, size: 4, fill: 0xFF}\n",
    )
    text = text.replace("marker_address: 0x20000100", "marker_address: 0x20010000")
    text = text.replace("marker_value: 0x5A1ECA1B", "marker_value: 0xFFFFFFFF")
    path = tmp_path / "profile.yaml"
    path.write_text(text)
    with pytest.raises(ProfileError, match="a reset alone would satisfy the marker"):
        load_profile(path).robot_vars(ROOT)


def test_reset_contents_that_differ_from_the_success_marker_load(tmp_path):
    profile = _marker_fill_profile(
        tmp_path,
        "{name: latch, base: 0x20010000, size: 16, fill: 0x5A, fill_file: reset.bin}",
        [("reset.bin", bytes(4) + bytes.fromhex("1BCA1F"))],
    )
    assert any(
        item.startswith("VOLATILE_REGIONS_B64:") for item in profile.robot_vars(ROOT)
    )


def _marker_reset_rig(monkeypatch, regions, marker_address, marker_value, retained=()):
    """The runtime's reset and marker functions on a byte-addressed bus."""

    class _Array:
        @staticmethod
        def CreateInstance(_byte_type, size):
            return bytearray(size)

    monkeypatch.setitem(sys.modules, "System", SimpleNamespace(Array=_Array, Byte=object()))
    memory: dict[int, int] = {}
    failing_word_reads = []

    def read_word(address):
        if failing_word_reads:
            raise RuntimeError(failing_word_reads.pop())
        return int.from_bytes(bytes(memory.get(address + i, 0) for i in range(4)), "little")

    bus = SimpleNamespace(
        WriteBytes=lambda data, address: memory.update(
            (address + i, value) for i, value in enumerate(bytes(data))
        ),
        ReadBytes=lambda address, size: bytes(memory.get(address + i, 0) for i in range(size)),
        ReadDoubleWord=read_word,
    )
    namespace = {
        "_recovery_marker_precondition": None,
        "_recovery_marker_reset_evidence": None,
        "as_int": int,
        "bus": bus,
        "fmt_u32": lambda value: "0x{:08X}".format(value),
        "log": lambda message: None,
        "to_py_bytes": bytes,
        "success_marker_addr": marker_address,
        "success_marker_value": marker_value,
        "volatile_regions": regions,
        "retained_regions": list(retained),
        "_current_boot_reset_kind": "power_loss",
    }
    functions = _load_runtime_functions(
        (
            "_clear_volatile_memory",
            "_capture_recovery_marker_precondition",
            "_verify_recovery_marker_cleared",
            "_note_recovery_marker_after_reset",
            "_apply_recovery_marker_precondition",
        ),
        namespace,
    )

    def reset(kind):
        namespace["_current_boot_reset_kind"] = kind
        functions["_capture_recovery_marker_precondition"]()
        functions["_clear_volatile_memory"]()
        functions["_verify_recovery_marker_cleared"]()

    def judge():
        signals = {"marker_ok": True}
        outcome, _fault_class, fields = functions["_apply_recovery_marker_precondition"](
            signals, "success", "recoverable", True
        )
        return outcome, fields.get("error_kind"), signals

    def write_word(address, value):
        bus.WriteBytes(value.to_bytes(4, "little"), address)

    return SimpleNamespace(
        reset=reset, judge=judge, write_word=write_word, bus=bus,
        fail_next_word_read=lambda: failing_word_reads.append("bus read failed"),
    )


def test_reset_that_writes_the_marker_makes_the_point_inconclusive(monkeypatch):
    marker_address = 0x20010000
    rig = _marker_reset_rig(
        monkeypatch,
        _decode_runtime_volatile_regions(
            [{"name": "latch", "base": marker_address, "size": 4, "fill": 0xFF}]
        ),
        marker_address,
        0xFFFFFFFF,
    )
    rig.write_word(marker_address, 0)

    rig.reset("power_loss")

    outcome, error_kind, signals = rig.judge()
    assert (outcome, error_kind) == ("infra_error", "recovery_marker_written_by_reset")
    assert signals["recovery_marker_written_by_reset"] == {
        "address": "0x20010000",
        "expected": "0xFFFFFFFF",
        "actual_after_reset": "0xFFFFFFFF",
        "reset_kind": "power_loss",
    }


def test_reset_fill_over_part_of_the_marker_is_caught(tmp_path, monkeypatch):
    # The filled region covers the low two bytes; the rest read zero.
    for regions in (
        "    - {name: latch, base: 0x20010000, size: 2, fill: 0xFF}\n",
        "    - auto\n    - {name: latch, base: 0x20010000, size: 2, fill: 0xFF}\n",
    ):
        text = (FIXTURE / "profile.yaml").read_text()
        text = text.replace("memory:\n", "memory:\n  volatile_regions:\n" + regions)
        text = text.replace("marker_address: 0x20000100", "marker_address: 0x20010000")
        text = text.replace("marker_value: 0x5A1ECA1B", "marker_value: 0x0000FFFF")
        path = tmp_path / "profile.yaml"
        path.write_text(text)
        with pytest.raises(ProfileError, match="write 2 byte.s. of success_criteria.marker_value"):
            load_profile(path).robot_vars(ROOT)

    marker_address = 0x20010000
    rig = _marker_reset_rig(
        monkeypatch,
        _decode_runtime_volatile_regions(
            [{"name": "latch", "base": marker_address, "size": 2, "fill": 0xFF}]
        ),
        marker_address,
        0x0000FFFF,
    )
    rig.write_word(marker_address, 0)
    rig.reset("power_loss")
    assert rig.judge()[:2] == ("infra_error", "recovery_marker_written_by_reset")


def test_warm_reset_that_completes_the_marker_from_retained_bytes_is_kept(monkeypatch):
    marker_address = 0x20010000
    rig = _marker_reset_rig(
        monkeypatch,
        _decode_runtime_volatile_regions(
            [{"name": "latch", "base": marker_address, "size": 4, "fill": 0xFF}]
        ),
        marker_address,
        0x7777FFFF,
        retained=[{"name": "kept", "base": marker_address + 2, "size": 2, "fill": 0x44}],
    )

    # The reset after the cut fills the retained bytes: no match yet.
    rig.reset("power_loss")
    assert int(rig.bus.ReadDoubleWord(marker_address)) == 0x4444FFFF
    assert rig.judge()[:2] == ("success", None)

    # Firmware leaves 0x7777 in the retained bytes and never writes the rest;
    # the warm reset alone then completes the expected word.
    rig.write_word(marker_address, 0x77770000)
    rig.reset("warm")
    assert int(rig.bus.ReadDoubleWord(marker_address)) == 0x7777FFFF
    outcome, error_kind, signals = rig.judge()
    assert (outcome, error_kind) == ("infra_error", "recovery_marker_written_by_reset")
    assert signals["recovery_marker_written_by_reset"]["reset_kind"] == "warm"

    # A later reset that does not produce the value leaves the record standing.
    rig.write_word(marker_address, 0)
    rig.reset("power_loss")
    assert rig.judge()[:2] == ("infra_error", "recovery_marker_written_by_reset")


def test_reset_of_an_unfilled_region_is_judged_as_before(monkeypatch):
    marker_address = 0x20000100
    rig = _marker_reset_rig(
        monkeypatch,
        [{"name": "sram", "base": 0x20000000, "size": 0x1000}],
        marker_address,
        0x5A1ECA1B,
    )
    rig.write_word(marker_address, 0)
    rig.reset("power_loss")
    assert rig.judge() == ("success", None, {"marker_ok": True})


def _zero_fill_profile(tmp_path, region, marker_value):
    text = (FIXTURE / "profile.yaml").read_text()
    text = text.replace("memory:\n", "memory:\n  volatile_regions:\n    - " + region + "\n")
    text = text.replace("marker_address: 0x20000100", "marker_address: 0x20010000")
    text = text.replace("marker_value: 0x5A1ECA1B", "marker_value: " + marker_value)
    path = tmp_path / "profile.yaml"
    path.write_text(text)
    return load_profile(path)


def test_explicit_zero_fill_states_reset_contents_and_an_omitted_key_does_not(
    tmp_path, monkeypatch
):
    marker_address = 0x20010000
    retained = [{"name": "kept", "base": marker_address + 2, "size": 2, "fill": 0x44}]

    # Four zero bytes written over a marker whose value is zero.
    with pytest.raises(ProfileError, match="a reset alone would satisfy the marker"):
        _zero_fill_profile(
            tmp_path, "{name: latch, base: 0x20010000, size: 4, fill: 0}", "0x00000000"
        ).robot_vars(ROOT)

    # The zero bytes the region writes are bytes of this marker value too.
    with pytest.raises(ProfileError, match="write 2 byte.s. of success_criteria.marker_value"):
        _zero_fill_profile(
            tmp_path, "{name: latch, base: 0x20010000, size: 2, fill: 0}", "0x77770000"
        ).robot_vars(ROOT)

    explicit = _decoded_volatile_payload(
        _zero_fill_profile(
            tmp_path, "{name: latch, base: 0x20010000, size: 2, fill: 0}", "0x5A1ECA1B"
        )
    )
    omitted = _decoded_volatile_payload(
        _zero_fill_profile(tmp_path, "{name: latch, base: 0x20010000, size: 2}", "0x77770000")
    )
    assert explicit == [{"name": "latch", "base": marker_address, "size": 2, "fill": 0}]
    assert omitted == [{"name": "latch", "base": marker_address, "size": 2}]

    def warm_reset_outcome(payload):
        rig = _marker_reset_rig(
            monkeypatch,
            _decode_runtime_volatile_regions(payload),
            marker_address,
            0x77770000,
            retained=retained,
        )
        rig.reset("power_loss")
        assert int(rig.bus.ReadDoubleWord(marker_address)) == 0x44440000
        assert rig.judge()[:2] == ("success", None)
        # Firmware leaves 0x7777 in the retained bytes and other data below;
        # the warm reset alone then produces the expected word.
        rig.write_word(marker_address, 0x77771234)
        rig.reset("warm")
        assert int(rig.bus.ReadDoubleWord(marker_address)) == 0x77770000
        return rig.judge()[:2]

    wide = [{"name": "latch", "base": marker_address, "size": 4, "fill": 0}]
    assert warm_reset_outcome(wide) == ("infra_error", "recovery_marker_written_by_reset")
    # A region that states no reset contents keeps the judgment it always had.
    assert warm_reset_outcome([{"name": "latch", "base": marker_address, "size": 4}]) == (
        "success", None,
    )


def _short_image_profile(tmp_path, latch_fields):
    (tmp_path / "image.bin").write_bytes(bytes([1, 0, 0, 0]))
    text = (FIXTURE / "profile.yaml").read_text()
    text = text.replace(
        "memory:\n",
        "memory:\n"
        "  volatile_regions:\n"
        "    - auto\n"
        "    - {name: latch, base: 0x20010000, size: 12" + latch_fields + "}\n"
        "  retained_regions:\n"
        "    - {name: pre, base: 0x20010004, size: 4, fill: 0}\n"
        "    - {name: kept, base: 0x2001000A, size: 2, fill: 0x44}\n",
    )
    text = text.replace("marker_address: 0x20000100", "marker_address: 0x20010008")
    text = text.replace("marker_value: 0x5A1ECA1B", "marker_value: 0x77770000")
    path = tmp_path / "profile.yaml"
    path.write_text(text)
    return load_profile(path)


@pytest.mark.parametrize(
    ("latch_fields", "expected"),
    [
        (", fill: 0, fill_file: image.bin", ("infra_error", "recovery_marker_written_by_reset")),
        (", fill_file: image.bin", ("infra_error", "recovery_marker_written_by_reset")),
        # A region that states no reset contents keeps the judgment it had.
        ("", ("success", None)),
    ],
)
def test_short_reset_image_keeps_its_marker_check_on_the_zero_tail_under_auto_discovery(
    tmp_path, monkeypatch, latch_fields, expected
):
    # The image covers the first four bytes of the region. Retained ranges
    # split the rest, and the marker starts in a piece the image does not
    # reach: its low half resets to zero, its high half is retained.
    marker_address = 0x20010008
    profile = _short_image_profile(tmp_path, latch_fields)
    variables = dict(item.split(":", 1) for item in profile.robot_vars(ROOT))
    assert variables["VOLATILE_REGIONS_AUTO"] == "true"
    retained = json.loads(base64.b64decode(variables["RETAINED_REGIONS_B64"]))
    declared = _decode_runtime_volatile_regions(_decoded_volatile_payload(profile))

    functions = _load_runtime_functions(
        (
            "_subtract_address_ranges",
            "_bootloader_elf_load_regions",
            "_same_peripheral",
            "_persistent_mapped_memory_objects",
            "_resolve_auto_volatile_regions",
            "_volatile_regions_report",
        ),
        {"struct": __import__("struct")},
    )
    resolved = functions["_resolve_auto_volatile_regions"](
        declared,
        retained,
        FIXTURE / "firmware.elf",
        {"data": SimpleNamespace(), "bus_base": 0x10000000, "bus_size": 0x2000},
        discovered_regions=[
            {"name": "sram", "base": 0x20000000, "size": 0x2000, "peripheral": object()}
        ],
    )
    latch_pieces = [piece for piece in resolved if piece["name"].startswith("latch")]
    assert [(piece["base"], piece["size"]) for piece in latch_pieces] == [
        (0x20010000, 4),
        (0x20010008, 2),
    ]
    rig = _marker_reset_rig(
        monkeypatch, resolved, marker_address, 0x77770000, retained=retained
    )
    rig.reset("power_loss")
    assert int(rig.bus.ReadDoubleWord(marker_address)) == 0x44440000
    assert rig.judge()[:2] == ("success", None)
    # Firmware leaves 0x7777 in the retained half; the warm reset then writes
    # the zero half and the word reads as the expected value.
    rig.write_word(marker_address, 0x77771234)
    rig.reset("warm")
    assert int(rig.bus.ReadDoubleWord(marker_address)) == 0x77770000
    assert rig.judge()[:2] == expected
    # Every piece of a region that states reset contents says so, also the
    # one past the end of the image; the report rows carry the same.
    assert ["fill" in piece for piece in latch_pieces] == [bool(latch_fields)] * 2
    functions["_volatile_regions_report"].__globals__["volatile_regions"] = resolved
    assert functions["_volatile_regions_report"]() == resolved


def test_marker_that_cannot_be_read_after_a_reset_keeps_the_point_inconclusive(monkeypatch):
    marker_address = 0x20010000
    rig = _marker_reset_rig(
        monkeypatch,
        _decode_runtime_volatile_regions(
            [{"name": "latch", "base": marker_address, "size": 4, "fill": 0xFF}]
        ),
        marker_address,
        0x7777FFFF,
        retained=[{"name": "kept", "base": marker_address + 2, "size": 2, "fill": 0x44}],
    )
    rig.reset("power_loss")
    assert rig.judge()[:2] == ("success", None)

    rig.write_word(marker_address, 0x77771234)
    rig.fail_next_word_read()  # the read that follows the warm reset fails once
    rig.reset("warm")
    assert int(rig.bus.ReadDoubleWord(marker_address)) == 0x7777FFFF

    outcome, error_kind, signals = rig.judge()
    assert (outcome, error_kind) == ("infra_error", "recovery_marker_clear_unverified")
    assert signals["recovery_marker_written_by_reset"] == {
        "address": "0x20010000",
        "expected": "0x7777FFFF",
        "reset_kind": "warm",
        "read_error": "bus read failed",
    }
    # A later reset that reads back cleanly does not withdraw it.
    rig.write_word(marker_address, 0)
    rig.reset("power_loss")
    assert rig.judge()[:2] == ("infra_error", "recovery_marker_clear_unverified")

"""Tests for Item 139: persistent_ranges derivation, unified range schemas, single erase-cut opt-in, and symbolic control.fault_site."""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from fault_inject import FaultResult
from fault_plan import CalibrationInputs, build_fault_plan
from invariants import check_reference_state_atomicity
from profile_loader import ProfileError, load_profile


def _write_profile(tmp_path: Path, body: str, name: str = "profile.yaml") -> Path:
    path = tmp_path / name
    path.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
    return path


def test_state_search_address_ranges_and_metadata_regions_inherit_persistent_ranges(
    tmp_path: Path,
) -> None:
    def _load(addr_ranges_yaml: str, metadata_yaml: str = "", name: str = "p.yaml"):
        body = (
            "schema_version: 1\n"
            "name: range_derivation\n"
            "description: test\n"
            "platform: platforms/cortex_m4_flash_fast.repl\n"
            "flash_backend: faultFlash\n"
            "bootloader:\n"
            "  elf: examples/vulnerable_ota/firmware.elf\n"
            "  entry: 0x10000000\n"
            "memory:\n"
            "  sram: { start: 0x20000000, end: 0x20020000 }\n"
            "  write_granularity: 4\n"
            "  slots:\n"
            "    exec: { base: 0x10000000, size: 0x1000 }\n"
            "    staging: { base: 0x10001000, size: 0x1000 }\n"
            "  persistent_ranges:\n"
            "    - name: store\n"
            "      base: 0x08040000\n"
            "      size: 0x8000\n"
            + (metadata_yaml + "\n" if metadata_yaml else "")
            + "images:\n"
            "  staging: examples/vulnerable_ota/firmware.bin\n"
            "success_criteria:\n"
            "  vtor_in_slot: exec\n"
            "fault_sweep:\n"
            "  evaluation_mode: execute\n"
            "  phase2_fault:\n"
            "    enabled: true\n"
            "    state_search:\n"
            "      enabled: true\n"
            + (textwrap.indent(addr_ranges_yaml, "      ") + "\n" if addr_ranges_yaml else "")
            + "expect:\n"
            "  should_find_issues: false\n"
        )
        return load_profile(
            _write_profile(tmp_path, body, name=name),
            strict=True,
        )

    # Omitted state_search.address_ranges defaults to memory.persistent_ranges (inclusive end = base + size - 1).
    p_default = _load("", name="default.yaml")
    assert p_default.fault_sweep.phase2_fault.state_search.address_ranges == [
        (0x08040000, 0x08047FFF)
    ]

    # Named reference [{range: store}] resolves cleanly with no manual end - 1 math.
    p_ref = _load(
        "address_ranges:\n  - range: store",
        metadata_yaml="metadata_fault_regions:\n  - range: store",
        name="ref.yaml",
    )
    assert p_ref.fault_sweep.phase2_fault.state_search.address_ranges == [
        (0x08040000, 0x08047FFF)
    ]
    assert len(p_ref.metadata_fault_regions) == 1
    assert p_ref.metadata_fault_regions[0].name == "store"
    assert (p_ref.metadata_fault_regions[0].start, p_ref.metadata_fault_regions[0].end) == (
        0x08040000,
        0x08048000,
    )

    # Shorthand string 'persistent_ranges' and {base, size} form both resolve identically.
    p_short = _load(
        "address_ranges: persistent_ranges",
        metadata_yaml="metadata_fault_regions:\n  - name: hdr\n    base: 0x08040000\n    size: 0x1000",
        name="short.yaml",
    )
    assert p_short.fault_sweep.phase2_fault.state_search.address_ranges == [
        (0x08040000, 0x08047FFF)
    ]
    assert (p_short.metadata_fault_regions[0].start, p_short.metadata_fault_regions[0].end) == (
        0x08040000,
        0x08041000,
    )

    p_bs = _load(
        "address_ranges:\n  - base: 0x08040000\n    size: 0x8000",
        name="bs.yaml",
    )
    assert p_bs.fault_sweep.phase2_fault.state_search.address_ranges == [
        (0x08040000, 0x08047FFF)
    ]

    # Explicit empty list opts out of persistent_ranges filtering.
    p_empty = _load("address_ranges: []", name="empty.yaml")
    assert p_empty.fault_sweep.phase2_fault.state_search.address_ranges == []

    # Unknown persistent range name raises ProfileError.
    with pytest.raises(ProfileError, match="unknown persistent range"):
        _load(
            "address_ranges:\n  - range: missing",
            name="bad_ref.yaml",
        )


def test_single_erase_cut_declaration_derives_include_and_phase2_fault_types(
    tmp_path: Path,
) -> None:
    prof = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: single_erase_optin
            description: test
            platform: platforms/cortex_m0_mapped_faultctrl.repl
            bootloader:
              elf: examples/recovery_vector_fault/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20002000 }
              write_granularity: 4
              page_size: 0x1000
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            flash_backend: faultFlash
            success_criteria:
              vtor_in_slot: exec
            fault_sweep:
              evaluation_mode: execute
              sweep_strategy: exhaustive
              fault_types: [power_loss, interrupted_erase]
              phase2_fault:
                enabled: true
                state_search:
                  enabled: true
            expect:
              should_find_issues: false
            """,
        ),
        strict=True,
    )
    assert prof.fault_sweep.include_erase_fault_points is True
    assert prof.fault_sweep.phase2_fault.first_fault_types == [
        "power_loss",
        "interrupted_erase",
    ]
    assert prof.fault_sweep.phase2_fault.fault_types == [
        "power_loss",
        "interrupted_erase",
    ]

    # Single-cut + phase-2 profile (without state_search) also plans both write and erase cuts.
    prof_single = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: single_cut_erase
            description: test
            platform: platforms/cortex_m0_mapped_faultctrl.repl
            bootloader:
              elf: examples/recovery_vector_fault/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20002000 }
              write_granularity: 4
              page_size: 0x1000
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            flash_backend: faultFlash
            success_criteria:
              vtor_in_slot: exec
            fault_sweep:
              evaluation_mode: execute
              sweep_strategy: exhaustive
              fault_types: [power_loss, interrupted_erase]
              phase2_fault:
                enabled: true
            expect:
              should_find_issues: false
            """,
            name="single_cut_erase.yaml",
        ),
        strict=True,
    )
    assert prof_single.fault_sweep.include_erase_fault_points is True
    assert prof_single.fault_sweep.phase2_fault.first_fault_types == [
        "power_loss",
        "interrupted_erase",
    ]
    assert prof_single.fault_sweep.phase2_fault.fault_types == [
        "power_loss",
        "interrupted_erase",
    ]
    plan = build_fault_plan(prof_single, CalibrationInputs(max_writes=2, total_erases=2))
    assert plan.fault_types_list is not None
    assert "w" in plan.fault_types_list
    assert "e" in plan.fault_types_list
    assert any(ft.startswith("p2:") and ":e:" in ft for ft in plan.fault_types_list)
    assert any(ft.startswith("p2:") and ft.endswith(":e") for ft in plan.fault_types_list)

    # Negative check: power_loss-only keeps include_erase_fault_points False.
    prof_write_only = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: write_only
            description: test
            platform: platforms/cortex_m0_mapped_faultctrl.repl
            bootloader:
              elf: examples/recovery_vector_fault/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20002000 }
              write_granularity: 4
              page_size: 0x1000
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            flash_backend: faultFlash
            success_criteria:
              vtor_in_slot: exec
            fault_sweep:
              evaluation_mode: execute
              fault_types: [power_loss]
            expect:
              should_find_issues: false
            """,
            name="write_only.yaml",
        ),
        strict=True,
    )
    assert prof_write_only.fault_sweep.include_erase_fault_points is False


def test_symbolic_control_fault_site_file_line_and_symbol_dwarf_resolution(
    tmp_path: Path,
) -> None:
    # File:line DWARF resolution against examples/erase_before_program/firmware.elf
    # (line 45 -> 0x10000020..0x10000021, line 43 -> 0x10000022..0x10000023).
    prof_fl = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: symbolic_fault_site_fl
            description: test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/erase_before_program/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            invariants:
              - reference_state_atomicity
            invariant_config:
              reference_state_atomicity:
                control:
                  fault_site:
                    file: examples/erase_before_program/firmware.c
                    line: 45
            expect:
              should_find_issues: false
            """,
            name="fl.yaml",
        ),
        repo_root=REPO_ROOT,
    )
    resolved_ranges = prof_fl.invariant_config["reference_state_atomicity"]["control"][
        "fault_site"
    ]["ranges"]
    assert resolved_ranges == [{"start": 0x10000020, "end": 0x10000021}]

    def _run_control_with_pc(cfg, pc_val):
        state = {"v": 1}
        result = FaultResult(
            fault_at=0,
            boot_outcome="hard_fault",
            boot_slot="exec",
            nvm_state=state,
            raw_log="",
            is_control=True,
        )
        result_dict = {
            "is_control": True,
            "boot_outcome": "hard_fault",
            "fault_address": pc_val,
            "nvm_state": state,
            "update_sequence": {
                "phase_records": [
                    {"phase_name": "init", "fault_injection": False, "semantic_state": {"v": 0}},
                    {"phase_name": "op", "fault_injection": True, "semantic_state": state},
                ]
            },
        }
        check_reference_state_atomicity(
            result,
            invariant_config=cfg,
            result_dict=result_dict,
            control_state=state,
        )

    # PC inside line 45 passes; PC on line 43 fails.
    _run_control_with_pc(prof_fl.invariant_config, 0x10000020)
    with pytest.raises(ValueError, match="outside the allowed ranges"):
        _run_control_with_pc(prof_fl.invariant_config, 0x10000022)

    # Symbol resolution: Default_Handler -> 0x10000020..0x10000023.
    prof_sym = load_profile(
        _write_profile(
            tmp_path,
            """
            schema_version: 1
            name: symbolic_fault_site_sym
            description: test
            platform: platforms/cortex_m4_flash_fast.repl
            flash_backend: faultFlash
            bootloader:
              elf: examples/erase_before_program/firmware.elf
              entry: 0x10000000
            memory:
              sram: { start: 0x20000000, end: 0x20020000 }
              write_granularity: 4
              slots:
                exec: { base: 0x10000000, size: 0x1000 }
                staging: { base: 0x10001000, size: 0x1000 }
            images:
              staging: examples/vulnerable_ota/firmware.bin
            success_criteria:
              vtor_in_slot: exec
            invariants:
              - reference_state_atomicity
            invariant_config:
              reference_state_atomicity:
                control:
                  fault_site:
                    symbol: Default_Handler
            expect:
              should_find_issues: false
            """,
            name="sym.yaml",
        ),
        repo_root=REPO_ROOT,
    )
    assert prof_sym.invariant_config["reference_state_atomicity"]["control"][
        "fault_site"
    ]["ranges"] == [{"start": 0x10000020, "end": 0x10000023}]
    _run_control_with_pc(prof_sym.invariant_config, 0x10000022)
    with pytest.raises(ValueError, match="outside the allowed ranges"):
        _run_control_with_pc(prof_sym.invariant_config, 0x10000040)

    # Unknown symbol raises ProfileError.
    with pytest.raises(ProfileError, match="not found"):
        load_profile(
            _write_profile(
                tmp_path,
                """
                schema_version: 1
                name: bad_sym
                description: test
                platform: platforms/cortex_m4_flash_fast.repl
                flash_backend: faultFlash
                bootloader:
                  elf: examples/erase_before_program/firmware.elf
                  entry: 0x10000000
                memory:
                  sram: { start: 0x20000000, end: 0x20020000 }
                  write_granularity: 4
                  slots:
                    exec: { base: 0x10000000, size: 0x1000 }
                    staging: { base: 0x10001000, size: 0x1000 }
                images:
                  staging: examples/vulnerable_ota/firmware.bin
                success_criteria:
                  vtor_in_slot: exec
                invariants:
                  - reference_state_atomicity
                invariant_config:
                  reference_state_atomicity:
                    control:
                      fault_site:
                        symbol: NoSuchSymbolAnywhere
                expect:
                  should_find_issues: false
                """,
                name="bad_sym.yaml",
            ),
            repo_root=REPO_ROOT,
        )

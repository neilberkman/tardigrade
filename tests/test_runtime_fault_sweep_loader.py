#!/usr/bin/env python3
"""Guardrails for the runtime fault sweep loader/reset boundary."""

from __future__ import annotations

import os
import unittest
from pathlib import Path
import re
import ast
import hashlib
from functools import lru_cache
import struct
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from recovery_state import completed_writes_before_cut  # noqa: E402
from profile_loader import NvsCorruptionConfig  # noqa: E402

RESC_PATH = ROOT / "scripts" / "run_runtime_fault_sweep.resc"
PY_PATH = ROOT / "scripts" / "run_runtime_fault_sweep.py"
ROBOT_PATH = ROOT / "tests" / "ota_fault_point.robot"
IRONPYTHON_HELPERS = (
    ROOT / "scripts" / "erase_geometry.py",
    ROOT / "scripts" / "fault_types.py",
    ROOT / "scripts" / "boot_outcomes.py",
    ROOT / "scripts" / "writeback_reconstruction.py",
    ROOT / "scripts" / "recovery_coverage.py",
    ROOT / "scripts" / "recovery_search.py",
    ROOT / "scripts" / "first_cut_states.py",
    ROOT / "scripts" / "torn_word.py",
    ROOT / "scripts" / "replay_cross_check.py",
    ROOT / "scripts" / "storage_provisioning.py",
)


@lru_cache(maxsize=1)
def _provisioning_definitions():
    tree = ast.parse(PY_PATH.read_text(encoding='utf-8'))
    dependencies = {'_write_pre_boot_value', '_replay_storage_read_bytes',
                    '_parse_uncorrectable_words_table'}
    return tuple(node for node in tree.body
                 if (isinstance(node, ast.ImportFrom) and node.module == 'storage_provisioning')
                 or (isinstance(node, ast.FunctionDef) and node.name in dependencies))


def with_provisioning(nodes):
    """Include the runner's real provisioning dependencies in extracted tests."""
    present = {node.name for node in nodes if isinstance(node, ast.FunctionDef)}
    return [node for node in _provisioning_definitions()
            if not isinstance(node, ast.FunctionDef) or node.name not in present] + list(nodes)


def bind_runtime_geometry(namespace):
    """Supply the actual runtime dependencies for extracted definitions."""
    from erase_geometry import bind_erase_geometry
    namespace["bind_erase_geometry"] = bind_erase_geometry
    layout = namespace.setdefault("postmortem_layout", {})
    backend = namespace.get("backend", {})
    device = backend.get("data")
    base = int(backend.get("bus_base", getattr(device, "FlashBaseAddress", 0)))
    if backend or "_validated_erase_trace" in namespace or "_trace_replay_apply_write_fault" in namespace:
        namespace.setdefault("flash_geometry", lambda: (base, int(getattr(device, "FlashSize", getattr(device, "Size", 0)))))
    page = (namespace["effective_page_size"]() if device is not None and "effective_page_size" in namespace
            else int(layout.get("effective_page_size", layout.get("page_size", 4096))))
    namespace["erase_geometry_at"] = bind_erase_geometry(layout.get("erase_regions", []), page)
    return namespace


def load_runtime_symbols(names: set[str], extra_globals: dict) -> dict:
    """Load selected definitions without starting the Renode sweep."""
    names = set(names)
    names.discard("erase_geometry_at")
    if names & {'_validated_erase_trace', 'run_trace_replay_fault_native'}:
        names.add('effective_page_size')
    tree = ast.parse(PY_PATH.read_text(encoding="utf-8"), filename=str(PY_PATH))
    selected = [
        node
        for node in tree.body
        if (
            (isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names)
            or (
                isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id in names for t in node.targets)
            )
        )
    ]
    ns = dict(extra_globals)
    ns.setdefault('postmortem_layout', {})
    selected = [node for node in tree.body if isinstance(node, ast.ImportFrom)
                and node.module == 'storage_provisioning'] + selected
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(PY_PATH), "exec"),
        ns,
        ns,
    )
    return bind_runtime_geometry(ns)


def mram_page_runtime(page_size=4096, *, writeback=False):
    """Load real profile transport and runtime geometry with an in-memory backend."""
    import base64
    import json
    import yaml
    from profile_loader import load_profile
    from writeback_reconstruction import (
        CommittedStateReplay, iter_committed_prefix, reconstruct_committed_snapshot,
        validate_erase_trace_data, validate_write_trace_width,
    )

    data = yaml.safe_load((ROOT / 'examples/phase2_mram_parity/profile_followup.yaml').read_text())
    if page_size is None:
        data['memory'].pop('page_size')
    else:
        data['memory']['page_size'] = page_size
    if writeback:
        data['fault_sweep'].pop('mram_torn_word')
        data['fault_sweep'].pop('phase2_fault')
        data['fault_sweep']['durability_model'] = 'writeback'
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / 'profile.yaml'
        path.write_text(yaml.safe_dump(data))
        profile = load_profile(path, repo_root=ROOT)
        variables = dict(v.split(':', 1) for v in profile.robot_vars(ROOT, materialize=False))
    layout = json.loads(base64.b64decode(variables['POSTMORTEM_LAYOUT_B64'])) if 'POSTMORTEM_LAYOUT_B64' in variables else {}
    image = bytearray(b'\xff' * 0x4000)
    device = SimpleNamespace(WordSize=8, Size=len(image), EraseFill=0,
        ReadBytes=lambda offset, size: image[offset:offset + size])
    names = {'effective_page_size', '_recovery_model_program_unit', 'flash_geometry',
        '_replay_storage_geometry', '_replay_storage_read_bytes', 'to_py_bytes',
        '_validated_erase_trace', '_validated_writeback_trace', '_writeback_legacy_trace_width', '_writeback_flash_size',
        'writeback_capacity', 'writeback_domain_for_address', 'writeback_simulate_buffer',
        'writeback_dirty_state_at', 'writeback_strip_uncommitted_from_snapshot',
        '_writeback_trace_width_is_safe', '_runtime_erase_fill_byte',
        '_trace_replay_build_seed', '_trace_replay_read_value', '_trace_replay_write_value',
        '_trace_replay_keep_one_to_zero_transitions', '_trace_replay_apply_write_fault',
        '_trace_replay_erase_region', '_build_trace_replay_write_fault_snapshot'}
    ns = load_runtime_symbols(names, dict(backend={'kind': 'mram', 'data': device},
        postmortem_layout=layout, slot_exec_base=0x10100000, slot_exec_size=0x2000,
        slot_staging_base=0x10102000, slot_staging_size=0x2000,
        slot_tertiary_base=None, slot_tertiary_size=None,
        slot_recovery_base=None, slot_recovery_size=None,
        writeback_domains={}, _writeback_barriers=set(), _writeback_barrier_events=[],
        durability_model='writeback' if writeback else 'direct',
        writeback_buffer_capacity='auto', write_granularity=8,
        slot_ranges={'exec': (0x10100000, 0x10102000), 'staging': (0x10102000, 0x10104000)},
        writeback_barriers='', writeback_erase_flushes=False,
        CommittedStateReplay=CommittedStateReplay, iter_committed_prefix=iter_committed_prefix,
        reconstruct_committed_snapshot=reconstruct_committed_snapshot,
        validate_erase_trace_data=validate_erase_trace_data,
        validate_write_trace_width=validate_write_trace_width,
        completed_writes_before_cut=completed_writes_before_cut, memory_erase_fill=None,
        image_pad_byte=None, to_clr_bytes=bytearray, log=lambda _message: None))
    if writeback:
        tree = ast.parse(PY_PATH.read_text())
        setup = next(node for node in tree.body if isinstance(node, ast.If)
            and isinstance(node.test, ast.Compare)
            and ast.unparse(node.test) == "durability_model == 'writeback'"
            and any(isinstance(child, ast.Name) and child.id == '_erase_sz' for child in ast.walk(node)))
        exec(compile(ast.Module(body=[setup], type_ignores=[]), str(PY_PATH), 'exec'), ns)
    return profile, ns, image


def provisioning_runtime(memory, kind, image, elf):
    """Use the runner's provisioning path with a bus obeying the cut guards."""
    origin = 0x10000000

    class Bus:
        drop = False

        def WriteDoubleWord(self, address, value):
            payload = struct.pack('<I', value)
            self.WriteBytes(payload, address)

        def WriteBytes(self, payload, address):
            if not self.drop:
                memory.WriteBytes(address - origin, payload, 0, len(payload))

        def ReadBytes(self, address, size):
            return memory.ReadBytes(address - origin, size)

        def ReadDoubleWord(self, address):
            return struct.unpack('<I', self.ReadBytes(address, 4))[0]

    bus = Bus()
    class Machine(dict):
        SystemBus = bus

    machine = Machine()

    def parse(command):
        if not command.startswith(('sysbus LoadBinary ', 'sysbus LoadELF ')):
            return
        # Match Renode 1.17.1's path regex and PathToken decoding, not shell quoting.
        match = re.fullmatch(r'sysbus (LoadBinary|LoadELF) (@(?:(?!;)(?:\\ |\S))+)(?: (0x[0-9A-Fa-f]+))?', command)
        if match is None or (match[1] == 'LoadBinary') != (match[3] is not None):
            raise RuntimeError('monitor load command has an invalid path token: ' + command)
        path = Path(match[2][1:].replace('\\ ', ' '))
        if not path.is_file():
            raise RuntimeError('monitor file path does not exist: ' + str(path))
        if match[1] == 'LoadBinary':
            bus.WriteBytes(path.read_bytes(), int(match[3], 0))
        else:
            from elftools.elf.elffile import ELFFile
            with path.open('rb') as stream:
                for segment in ELFFile(stream).iter_segments():
                    if segment['p_type'] == 'PT_LOAD':
                        bus.WriteBytes(segment.data(), int(segment['p_paddr']))

    data = SimpleNamespace(Nvm=memory) if kind == 'slow' else memory
    machine['sysbus.nvm_ctrl'] = data
    namespace = {
        'bus': bus, 'monitor': SimpleNamespace(Machine=machine, Parse=parse),
        'backend': {'kind': kind, 'data': data, 'bus_base': origin, 'bus_size': memory.Size},
        'struct': struct, 'hashlib': hashlib,
        'bootloader_elf': str(elf), 'observed_image_loads': set(),
        'slot_load_addresses': {'exec': origin + 0x300}, '_phase_setup_runs': set(),
        'prime_bootloader_entry': Mock(),
    }
    try:
        from storage_provisioning import (
            clear_storage_faults, verify_bytes, write_memory,
        )
    except ImportError:
        pass  # The base runner does not use the checked provisioning helpers.
    else:
        namespace.update(clear_storage_faults=clear_storage_faults,
                         verify_provisioned_bytes=verify_bytes,
                         write_provisioned_memory=write_memory)
    return load_runtime_symbols({
        '_begin_boot_tree', '_begin_fault_point', 'reload_images_from_map',
        '_load_images_mapping', '_bus_load_elf', '_bus_load_binary',
        '_verify_loaded_binary_samples', '_verify_loaded_binary',
        '_read_bus_bytes', '_to_byte_list', '_apply_pre_boot_entries',
        '_write_pre_boot_value',
        'restore_initial_flash_cache', '_fill_slot_region',
        'restore_initial_otp_cache', '_mram_uncorrectable_target',
        '_restore_mram_uncorrectable_offsets', '_parse_uncorrectable_words_table',
        'save_machine_snapshot', 'load_machine_snapshot', '_provisioning_storage_identity',
        '_snapshot_current_flash', '_suspend_cpu_interrupt_begin_hooks',
        '_resume_cpu_interrupt_begin_hooks', '_provisioning_snapshot_identities',
    }, namespace)


class ProvisioningMemory:
    """The NVMemory guard used by the command-register backend at a cut."""
    Size = 0x1000
    EraseFill = 0
    FaultAtWordWrite = 18446744073709551615
    FaultAtPageErase = 18446744073709551615
    FaultEverFired = False
    EraseFaultFired = False
    FaultFired = False
    WriteFaultMode = 0
    drop = False

    def __init__(self):
        self.contents = bytearray(self.Size)

    def WriteBytes(self, offset, data, start, count):
        if self.drop or self.EraseFaultFired or self.FaultEverFired or self.FaultFired:
            return
        self.contents[offset:offset + count] = data[start:start + count]

    def ReadBytes(self, offset, size):
        return self.contents[offset:offset + size]

    def EraseSectorRaw(self, offset, size):
        self.contents[offset:offset + size] = bytes(size)


class ProvisioningAlias(ProvisioningMemory):
    def __init__(self, owner):
        self.AliasTarget = owner

    def WriteBytes(self, offset, data, start, count):
        self.AliasTarget.WriteBytes(offset, data, start, count)

    def ReadBytes(self, offset, size):
        return self.AliasTarget.ReadBytes(offset, size)

    def EraseSectorRaw(self, offset, size):
        self.AliasTarget.EraseSectorRaw(offset, size)


class RuntimeFaultSweepLoaderTests(unittest.TestCase):
    def test_exact_mram_program_csv_preserves_all_16_bytes(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        names = {
            "_decode_exact_program_bytes",
            "_little_endian_trace_value",
            "load_mram_program_trace_data",
        }
        functions = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in names
        ]
        namespace: dict[str, object] = {}
        exec(
            compile(
                ast.Module(body=functions, type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )
        intended = bytes.fromhex("00112233445566778899aabbccddeeff")
        before = bytes.fromhex("ffeeddccbbaa99887766554433221100")
        completed = bytes.fromhex("102132435465768798a9bacbdcedfe0f")
        with tempfile.NamedTemporaryFile("w", suffix=".csv") as trace:
            trace.write(
                "write_index,program_address,offset,width,intended_hex,"
                "pre_program_hex,post_program_hex,faulted\n"
                "1,0x10100100,256,16,{},{},{},false\n".format(
                    intended.hex(), before.hex(), completed.hex()
                )
            )
            trace.flush()
            events = namespace["load_mram_program_trace_data"](trace.name)

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["width"], 16)
        self.assertEqual(
            events[0]["value"], int.from_bytes(intended, "little")
        )
        self.assertEqual(
            events[0]["pre_program_value"], int.from_bytes(before, "little")
        )
        self.assertEqual(
            events[0]["completed_value"], int.from_bytes(completed, "little")
        )

    def test_exact_mram_program_csv_refuses_truncated_program_bytes(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        names = {
            "_decode_exact_program_bytes",
            "_little_endian_trace_value",
            "load_mram_program_trace_data",
        }
        functions = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in names
        ]
        namespace: dict[str, object] = {}
        exec(
            compile(
                ast.Module(body=functions, type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )
        with tempfile.NamedTemporaryFile("w", suffix=".csv") as trace:
            trace.write(
                "write_index,program_address,offset,width,intended_hex,"
                "pre_program_hex,post_program_hex,faulted\n"
                "1,0x10100100,256,16,0011223344556677,"
                "00000000000000000000000000000000,"
                "00000000000000000000000000000000,false\n"
            )
            trace.flush()
            with self.assertRaisesRegex(ValueError, "expected 32 for width 16"):
                namespace["load_mram_program_trace_data"](trace.name)

    def test_exact_mram_replay_validator_requires_aligned_complete_units(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_validated_writeback_trace"
        )
        data = SimpleNamespace(ProgramUnitSize=16)
        namespace: dict[str, object] = {
            "backend": {"kind": "mram", "data": data},
            "program_trace_file_path": "/calibration/program_trace.csv",
            "_writeback_flash_size": lambda: 64,
            "validate_write_trace_width": lambda *_args, **_kwargs: None,
            "_writeback_legacy_trace_width": lambda: None,
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )
        validate = namespace["_validated_writeback_trace"]
        value = int.from_bytes(bytes(range(16)), "little")
        self.assertEqual(validate([(1, 16, value, 16)]), [(1, 16, value, 16)])
        for event in (
            (1, 8, value, 16),
            (1, 16, value, 8),
            (2, 16, value, 16),
            (1, 64, value, 16),
        ):
            with self.subTest(event=event):
                with self.assertRaisesRegex(ValueError, "complete backend program unit"):
                    validate([event])

    def test_exact_mram_replay_is_validated_after_deferred_tracking_start(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_validated_writeback_trace"
        )
        generic_validation_calls: list[tuple[object, object]] = []

        def validate_generic(trace_data: object, **kwargs: object) -> str:
            generic_validation_calls.append((trace_data, kwargs))
            return "generic trace validation"

        namespace: dict[str, object] = {
            "backend": {
                "kind": "mram",
                "data": SimpleNamespace(ProgramUnitSize=16),
            },
            "program_trace_file_path": "/calibration/program_trace.csv",
            "tracking_start_address_config": 0x20000400,
            "_writeback_flash_size": lambda: 64,
            "validate_write_trace_width": validate_generic,
            "_writeback_legacy_trace_width": lambda: None,
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )

        event = (1, 0, int.from_bytes(bytes(range(16)), "little"), 16)
        self.assertEqual(
            namespace["_validated_writeback_trace"]([event]),
            [event],
        )
        self.assertEqual(generic_validation_calls, [])

    def test_loaded_write_trace_validation_is_cached_as_immutable(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_validated_writeback_trace"
        )
        calls: list[object] = []

        def validate_generic(trace_data: object, **_kwargs: object) -> list[object]:
            calls.append(trace_data)
            return [tuple(event) for event in trace_data]

        trace = [(1, 0, 0x11223344, 4), (2, 4, 0x55667788, 4)]
        namespace: dict[str, object] = {
            "backend": {"kind": "fast", "data": SimpleNamespace(FlashSize=16)},
            "program_trace_file_path": "",
            "trace_data_loaded": trace,
            "_validated_trace_data_loaded": None,
            "_writeback_flash_size": lambda: 16,
            "validate_write_trace_width": validate_generic,
            "_writeback_legacy_trace_width": lambda: None,
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )

        first = namespace["_validated_writeback_trace"](trace)
        self.assertIsInstance(first, tuple)
        self.assertIs(namespace["trace_data_loaded"], first)
        self.assertIs(namespace["_validated_trace_data_loaded"], first)
        self.assertIs(namespace["_validated_writeback_trace"](first), first)
        self.assertEqual(len(calls), 1)

        replacement = [(1, 8, 0xAABBCCDD, 4)]
        namespace["trace_data_loaded"] = replacement
        second = namespace["_validated_writeback_trace"](replacement)
        self.assertEqual(second, tuple(replacement))
        self.assertEqual(len(calls), 2)

    def test_mram_run_page_uses_declaration_and_keeps_program_word(self):
        profile, ns, _ = mram_page_runtime()
        self.assertEqual(ns['effective_page_size'](), profile.memory.page_size)
        self.assertEqual(ns['_replay_storage_geometry']()[2], 4096)
        self.assertEqual(ns['_recovery_model_program_unit'](), 8)

    def test_unknown_mram_geometry_host_does_not_reserve_an_unrelated_region(self):
        self._check_unknown_mram_geometry("host")

    def test_unknown_mram_geometry_runtime_does_not_reserve_an_unrelated_region(self):
        self._check_unknown_mram_geometry("runtime")

    def _check_unknown_mram_geometry(self, side):
        import yaml
        from profile_loader import load_profile, last_erase_sector_reserve
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "profile.yaml"
            raw = yaml.safe_load((ROOT / "examples/phase2_mram_parity/profile_followup.yaml").read_text())
            raw["memory"].pop("page_size")
            raw["persistent_state_layout"] = {"fields": [], "erase_regions": [{"start": 0x101f0000, "end": 0x101f1000, "erase_size": 0x1000}]}
            path.write_text(yaml.safe_dump(raw))
            profile = load_profile(path, repo_root=ROOT)
            regions, page = profile._slot_erase_geometry(ROOT)
            slot = profile.memory.slots["exec"]
            if side == "host":
                self.assertIsNone(last_erase_sector_reserve(slot.base, slot.size, regions, page))
                return
            ns = load_runtime_symbols({"resolve_slot_hash_extent", "effective_page_size"}, {
                "backend": {"kind": "mram", "data": SimpleNamespace(WordSize=8)},
                "postmortem_layout": {"erase_regions": [{"base": 0x101f0000, "size": 0x1000, "sector_size": 0x1000}]},
            })
            self.assertEqual(ns["resolve_slot_hash_extent"](slot.base, slot.size,
                slot_bytes=b"x" * slot.size, erase_regions=regions), (slot.size, "slot"))

    def test_native_late_corruption_uses_native_only_for_matching_geometry(self):
        import struct
        class EngineReached(Exception):
            pass
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "trace.bin"
            for address, expected in ((0x08020000, True), (0x08008000, False)):
                with self.subTest(address=address):
                    offset = address - 0x08000000
                    path.write_bytes(struct.pack("<III", 1, offset, 1))
                    csv = Path(td) / "trace.csv"
                    csv.write_text("write_index,flash_offset,value\n1,{},1\n".format(offset))
                    def engine():
                        raise EngineReached()
                    ns = load_runtime_symbols({"run_trace_replay_fault_native", "_native_write_trace_is_safe",
                        "_validate_native_write_trace_binary", "_validated_writeback_trace", "_writeback_legacy_trace_width", "_writeback_flash_size",
                        "load_trace_data"}, {
                        "backend": {"kind": "fast", "legacy_write_trace_width": 4, "data": SimpleNamespace(PageSize=0x20000, FlashSize=0x200000, FlashBaseAddress=0x08000000)},
                        "postmortem_layout": {"effective_page_size": 0x20000, "erase_regions": [
                            {"base": 0x08008000, "size": 0x4000, "sector_size": 0x4000},
                            {"base": 0x08020000, "size": 0x20000, "sector_size": 0x20000}]},
                        "torn_word_explicit": False, "_base_fault_type_code": lambda code: code,
                        "_TRACE_REPLAY_SUPPORTED_FAULT_TYPES": {"l"}, "writeback_active": lambda: False,
                        "trace_file_bin_path": str(path), "trace_file_path": str(csv),
                        "erase_trace_file_path": "", "erase_trace_file_bin_path": "", "ensure_trace_replay_engine": engine,
                        "completed_writes_before_cut": completed_writes_before_cut,
                        "struct": struct, "validate_write_trace_width": __import__("writeback_reconstruction").validate_write_trace_width,
                        "write_granularity": 4,
                    })
                    if expected:
                        with self.assertRaises(EngineReached):
                            ns["run_trace_replay_fault_native"](0, "l")
                    else:
                        self.assertIsNone(ns["run_trace_replay_fault_native"](0, "l"))

    def test_per_address_startup_rejects_disagreement_before_points(self):
        _, ns, _ = mram_page_runtime(8192)
        ns['backend'] = {'kind': 'fast', 'data': SimpleNamespace(PageSize=4096)}
        tree = ast.parse(PY_PATH.read_text())
        startup = [node for node in tree.body if isinstance(node, ast.Expr)
                   and isinstance(node.value, ast.Call)
                   and isinstance(node.value.func, ast.Name)
                   and node.value.func.id == 'effective_page_size']
        self.assertEqual(len(startup), 1)
        with self.assertRaisesRegex(RuntimeError, 'memory.page_size=8192.*PageSize=4096'):
            exec(compile(ast.Module(startup, type_ignores=[]), str(PY_PATH), 'exec'), ns)

    def test_per_address_runtime_probe_erase_and_corruption_units(self):
        from test_calibration_coverage import per_address_profile
        import base64, json
        with tempfile.TemporaryDirectory() as td:
            profile = per_address_profile(Path(td))
            variables = dict(v.split(':', 1) for v in profile.robot_vars(ROOT, materialize=False))
        _, ns, _ = mram_page_runtime()
        ns['postmortem_layout'] = json.loads(base64.b64decode(variables['POSTMORTEM_LAYOUT_B64']))
        ns['backend'] = {'kind': 'fast', 'data': SimpleNamespace(PageSize=0x20000,
            FlashSize=0x200000, EraseFill=0xff), 'bus_base': 0x08000000}
        ns['backend']['data'].FlashBaseAddress = 0x08000000
        ns['backend']['data'].GetType = lambda: SimpleNamespace(FullName='STM32F4FastFlash')
        ns.update(load_runtime_symbols({'known_erase_regions'}, ns))
        tree = ast.parse(PY_PATH.read_text())
        known = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                     and node.name == 'known_erase_regions')
        geometry = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                        and node.name == 'flash_geometry')
        setup = [node for node in tree.body if known.end_lineno < node.lineno < geometry.lineno]
        exec(compile(ast.Module(setup, type_ignores=[]), str(PY_PATH), 'exec'), ns)
        ns['flash_geometry'] = lambda: (0x08000000, 0x200000)
        for address, unit in [(0x08008000, 0x4000), (0x08020000, 0x20000)]:
            with self.subTest(address=address):
                ns['slot_staging_base'] = address
                tree = ast.parse(PY_PATH.read_text())
                control = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                               and node.name == 'run_execute_fault')
                probe_offset = next(node for node in ast.walk(control) if isinstance(node, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == 'staging_offset' for t in node.targets))
                exec(compile(ast.Module([probe_offset], type_ignores=[]), str(PY_PATH), 'exec'), ns)
                self.assertEqual(ns['staging_offset'], unit)
                erases = ns['_validated_erase_trace']([(address - 0x08000000, 0, 0)])
                self.assertEqual(erases[0][2], 0)
                ns['trace_data_loaded'] = [(1, address - 0x08000000, 0xffffffff, 4)]
                ns['erase_trace_loaded'] = erases
                ns['_replay_storage_read_bytes'] = lambda offset, count: b'\x00' * count
                snapshot = ns['_build_trace_replay_write_fault_snapshot'](
                    0, 'r', 0x08000000, 0x200000, 0x20000, 0xff)[0]
                offset = address - 0x08000000
                self.assertEqual(bytes(snapshot[offset:offset + unit]), b'\xff' * unit)
                if offset + unit < len(snapshot):
                    self.assertEqual(snapshot[offset + unit], 0)
                image = bytearray(b'\xff' * 0x200000)
                offset = address - 0x08000000
                ns['_trace_replay_apply_write_fault'](image, offset, 0xffffffff,
                    'l', 1, 0, 0x20000)
                changed = [i for i, value in enumerate(image) if value != 0xff]
                self.assertTrue(changed)
                self.assertTrue(all(offset <= i < offset + unit for i in changed))


    def test_mram_run_page_defaults_to_documented_4096_bytes(self):
        profile, ns, _ = mram_page_runtime(None)
        self.assertEqual(profile.memory.page_size, 4096)
        self.assertEqual(ns['effective_page_size'](), 4096)

    def test_run_page_refuses_live_model_contradiction(self):
        _, ns, _ = mram_page_runtime(8192)
        ns['backend'] = {'kind': 'fast', 'data': SimpleNamespace(PageSize=4096)}
        with self.assertRaisesRegex(RuntimeError, 'memory.page_size=8192.*PageSize=4096'):
            ns['effective_page_size']()

    def test_mram_writeback_auto_capacity_uses_declared_page(self):
        _, ns, _ = mram_page_runtime(writeback=True)
        self.assertEqual(ns['writeback_capacity'](), 512)

    def test_mram_writeback_dirty_state_and_barriers_use_declared_page(self):
        _, ns, _ = mram_page_runtime(writeback=True)
        trace = [(i + 1, i * 8, i + 1, 8) for i in range(4)]
        dirty = ns['writeback_dirty_state_at'](trace, [], 3, 0x10100000, ns['effective_page_size']())
        self.assertEqual(dirty['exec']['pending'], 3)
        ns['_writeback_barriers'].add(0x10100018)
        committed, pending, events = ns['writeback_simulate_buffer'](
            trace, [], 4, 0x10100000, ns['effective_page_size'](), record_events=True)
        self.assertEqual(committed, {1, 2, 3, 4})
        self.assertEqual(pending, [])
        self.assertEqual(events[-1]['flushed_count'], 4)

    def test_mram_writeback_snapshot_uses_declared_page_capacity(self):
        _, ns, image = mram_page_runtime(writeback=True)
        trace = [(i + 1, i * 8, i + 1, 8) for i in range(4)]
        committed, discarded = ns['writeback_strip_uncommitted_from_snapshot'](
            image, trace, [], 3, 0x10100000, ns['effective_page_size'](), initial_snapshot=bytes(image))
        self.assertEqual(discarded, 3)
        self.assertEqual(committed[:24], b'\xff' * 24)

    def test_writeback_fifo_preserves_barrier_and_erase_semantics(self) -> None:
        from writeback_reconstruction import CommittedStateReplay, iter_committed_prefix

        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "writeback_simulate_buffer"
        )
        flash_base = 0x08000000
        namespace: dict[str, object] = {
            "CommittedStateReplay": CommittedStateReplay,
            "iter_committed_prefix": iter_committed_prefix,
            "writeback_capacity": lambda: 2,
            "_writeback_barriers": {flash_base + 16},
            "_validated_writeback_trace": lambda trace: trace,
            "_validated_erase_trace": lambda trace, **_kwargs: trace,
            "writeback_erase_flushes": False,
            "writeback_domain_for_address": lambda address: (
                "metadata" if address < flash_base + 32 else None
            ),
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )
        trace = [
            (1, 0, 0x11, 4),
            (2, 4, 0x22, 4),
            (3, 8, 0x33, 4),
            (4, 12, 0x44, 4),
            (5, 16, 0x55, 4),
        ]
        # The erase occurs after write 3 and removes pending writes 2 and 3.
        erases = [(4, 3, 8)]
        committed, pending, events = namespace["writeback_simulate_buffer"](
            trace, erases, 5, flash_base, 16, record_events=True
        )
        self.assertEqual(committed, {1, 4, 5})
        self.assertEqual(pending, [])
        self.assertEqual(
            events,
            [
                {
                    "write_index": 1,
                    "trigger": "capacity",
                    "domain": "metadata",
                    "address": flash_base,
                    "flushed_count": 1,
                },
                {
                    "write_index": 5,
                    "trigger": "address",
                    "domain": "metadata",
                    "address": flash_base + 16,
                    "flushed_count": 2,
                },
            ],
        )

    def test_deferred_tracking_base_capture_includes_backend_bytes_and_marks(
        self,
    ) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_tracking_base_state_from_peripheral"
        )
        captured: dict[str, object] = {}

        def from_bytes(data: object, **kwargs: object) -> dict[str, object]:
            captured["data"] = bytes(data)
            captured.update(kwargs)
            return captured

        target = SimpleNamespace(
            TrackingBaseSnapshotAvailable=True,
            TrackingBaseSnapshotSize=8,
            TrackingBaseSnapshot=b"setup123",
            TrackingBaseUncorrectableWordsToString=lambda: "4:0x00001004\n",
        )
        namespace: dict[str, object] = {
            "backend": {"data": target},
            "_tracking_base_capability_error": lambda: None,
            "_tracking_base_geometry": lambda: (8, 4),
            "to_py_bytes": bytes,
            "_tracking_base_marks_from_text": (
                lambda raw, size, unit: (4,)
            ),
            "_replay_storage_geometry": lambda: (0x1000, 8, 4, 0xFF),
            "PersistentState": SimpleNamespace(from_bytes=from_bytes),
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )

        state = namespace["_tracking_base_state_from_peripheral"]()

        self.assertIs(state, captured)
        self.assertEqual(captured["data"], b"setup123")
        self.assertEqual(captured["base_address"], 0x1000)
        self.assertEqual(captured["uncorrectable_words"], (("nvm", 4),))
        self.assertEqual(captured["persistent_values"], {})

    def test_deferred_tracking_base_capture_refuses_missing_or_partial_state(
        self,
    ) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_tracking_base_state_from_peripheral"
        )
        target = SimpleNamespace(
            TrackingBaseSnapshotAvailable=False,
            TrackingBaseSnapshotSize=0,
        )
        namespace: dict[str, object] = {
            "backend": {"data": target},
            "_tracking_base_capability_error": lambda: None,
            "_tracking_base_geometry": lambda: (8, 4),
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )

        with self.assertRaisesRegex(RuntimeError, "was not captured"):
            namespace["_tracking_base_state_from_peripheral"]()

        self.assertIsNone(
            namespace["_tracking_base_state_from_peripheral"](
                require_available=False
            )
        )

        target.TrackingBaseSnapshotAvailable = True
        with self.assertRaisesRegex(RuntimeError, "complete backend region"):
            namespace["_tracking_base_state_from_peripheral"](
                require_available=False
            )

        namespace["_tracking_base_capability_error"] = (
            lambda: "declared persistent values are missing"
        )
        with self.assertRaisesRegex(RuntimeError, "complete persistent state"):
            namespace["_tracking_base_state_from_peripheral"]()

    def test_calibration_clears_stale_tracking_base_without_snapshot(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        names = {"_write_tracking_base_artifact", "_tracking_base_state_from_peripheral"}
        functions = [
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in names
        ]
        namespace = {
            "os": os,
            "_tracking_base_capability_error": lambda: "backend lacks tracking-base snapshot members",
            "_tracking_base_artifact_path": lambda path: path + ".tracking_base.bin",
        }
        exec(
            compile(ast.Module(body=functions, type_ignores=[]), str(PY_PATH), "exec"),
            namespace,
        )

        with tempfile.TemporaryDirectory() as directory:
            program_path = str(Path(directory) / "program.csv")
            stale = Path(program_path + ".tracking_base.bin")
            stale.write_bytes(b"previous calibration")
            self.assertIsNone(namespace["_write_tracking_base_artifact"](program_path))
            self.assertFalse(stale.exists())

    def test_state_search_boot_before_deferred_gate_has_no_candidates(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_state_search_resolve_recovery_trace"
        )
        calls: list[str] = []
        state = object()
        namespace: dict[str, object] = {
            "backend": {"kind": "mram"},
            "tracking_start_address_config": 0x10000200,
            "_tracking_base_state_from_peripheral": (
                lambda require_available: calls.append(
                    f"base:{require_available}"
                )
            ),
            "_state_search_capture_trace": lambda: self.fail(
                "a boot before the gate must not export a trace"
            ),
            "_state_search_validate_program_prefix": lambda *_args: self.fail(
                "a boot before the gate has no program prefix"
            ),
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )

        operations, trace_base, gate_reached = namespace[
            "_state_search_resolve_recovery_trace"
        ](state, True, namespace["tracking_start_address_config"])

        self.assertEqual(operations, ())
        self.assertIs(trace_base, state)
        self.assertFalse(gate_reached)
        self.assertEqual(calls, ["base:False"])

    def test_state_search_uses_reached_deferred_gate_trace_and_base(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_state_search_resolve_recovery_trace"
        )
        calls: list[object] = []
        state = object()
        captured_base = object()
        operations = ({"kind": "write", "operation_index": 0},)
        namespace: dict[str, object] = {
            "backend": {"kind": "mram"},
            "tracking_start_address_config": 0x10000200,
            "_tracking_base_state_from_peripheral": (
                lambda require_available: (
                    calls.append(("base", require_available)) or captured_base
                )
            ),
            "_state_search_capture_trace": (
                lambda: calls.append("trace") or operations
            ),
            "_state_search_validate_program_prefix": (
                lambda base, trace: calls.append(("validate", base, trace))
            ),
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )

        actual = namespace["_state_search_resolve_recovery_trace"](state, True, namespace["tracking_start_address_config"])

        self.assertEqual(actual, (operations, captured_base, True))
        self.assertEqual(
            calls,
            [
                ("base", False),
                "trace",
                ("validate", captured_base, operations),
            ],
        )

    def test_state_search_boot_start_trace_is_unchanged(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_state_search_resolve_recovery_trace"
        )
        state = object()
        operations = ({"kind": "write", "operation_index": 0},)
        validated: list[tuple[object, object]] = []
        namespace: dict[str, object] = {
            "backend": {"kind": "mram"},
            "tracking_start_address_config": 0,
            "_tracking_base_state_from_peripheral": lambda **_kwargs: self.fail(
                "boot-start tracing has no deferred base"
            ),
            "_state_search_capture_trace": lambda: operations,
            "_state_search_validate_program_prefix": (
                lambda base, trace: validated.append((base, trace))
            ),
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )

        actual = namespace["_state_search_resolve_recovery_trace"](state, True, namespace["tracking_start_address_config"])

        self.assertEqual(actual, (operations, state, None))
        self.assertEqual(validated, [(state, operations)])

    def test_deferred_exact_replay_restores_base_bytes_and_marks(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_restore_tracking_base_for_replay"
        )
        writes: list[tuple[int, bytes]] = []
        restored_marks: list[tuple[int, ...]] = []
        cleared: list[bool] = []
        state = SimpleNamespace(
            materialize=lambda: {"nvm": b"setup-state"},
            uncorrectable_words=frozenset({("nvm", 4), ("nvm", 8)}),
        )
        namespace: dict[str, object] = {
            "_load_tracking_base_state": lambda required: state,
            "_replay_storage_write_bytes": (
                lambda offset, data: writes.append((offset, bytes(data)))
            ),
            "to_clr_bytes": bytes,
            "_clear_mram_uncorrectable_words": lambda: cleared.append(True),
            "_restore_mram_uncorrectable_offsets": (
                lambda offsets: restored_marks.append(tuple(offsets))
            ),
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )

        self.assertIs(namespace["_restore_tracking_base_for_replay"](), state)
        self.assertEqual(writes, [(0, b"setup-state")])
        self.assertEqual(cleared, [True])
        self.assertEqual(restored_marks, [(4, 8)])

    def test_deferred_exact_replay_reconstructs_exact_fault_evidence(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_deferred_mram_replay_fault_evidence"
        )
        namespace: dict[str, object] = {
            "backend": {"kind": "mram", "bus_base": 0x10100000},
            "tracking_start_address_config": 0x10000200,
            "program_trace_file_path": "/calibration/program_trace.csv",
            "load_mram_program_trace_data": lambda _path: [
                {
                    "write_index": 1,
                    "offset": 0x100,
                    "width": 4,
                    "value": 0x11223344,
                    "pre_program_value": 0xAABBCCDD,
                    "completed_value": 0x10203040,
                }
            ],
            "fmt_u32": lambda value: "0x{:08X}".format(value),
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )

        evidence = namespace["_deferred_mram_replay_fault_evidence"](
            0,
            0xAABBCCDD,
            0xAABB3344,
            marked_uncorrectable=True,
        )

        self.assertTrue(evidence["exact"])
        self.assertEqual(evidence["program_width"], 4)
        self.assertEqual(evidence["intended_bytes"], "44332211")
        self.assertEqual(evidence["pre_program_bytes"], "ddccbbaa")
        self.assertEqual(evidence["post_fault_bytes"], "4433bbaa")
        self.assertTrue(evidence["word_marked_uncorrectable"])

        with self.assertRaisesRegex(RuntimeError, "pre-program bytes disagree"):
            namespace["_deferred_mram_replay_fault_evidence"](
                0,
                0,
                0xAABB3344,
            )

        # Item 181: tracking from reset (tracking_start_address_config == 0)
        # emits the same exact fault evidence from the calibration program trace.
        namespace["tracking_start_address_config"] = 0
        reset_evidence = namespace["_deferred_mram_replay_fault_evidence"](
            0,
            0xAABBCCDD,
            0xAABB3344,
            marked_uncorrectable=True,
        )
        self.assertEqual(reset_evidence, evidence)

        # Still returns None without a program trace file or on non-MRAM backends.
        namespace["program_trace_file_path"] = ""
        self.assertIsNone(
            namespace["_deferred_mram_replay_fault_evidence"](0, 0xAABBCCDD, 0xAABB3344)
        )

    def test_terminal_self_branch_requires_fault_context_or_known_halt(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_provable_terminal_self_branch"
        )

        class Bus:
            instruction = 0xE7FE

            def ReadWord(self, _address: int) -> int:
                return self.instruction

        bus = Bus()
        symbol = {"name": "ordinary_loop", "start": 0x100, "end": 0x110}
        namespace: dict[str, object] = {
            "as_int": int,
            "bus": bus,
            "fmt_u32": lambda value: f"0x{value:08X}",
            "_elf_symbol_context": lambda _address: symbol,
            "_TERMINAL_HALT_SYMBOLS": ("arch_system_halt", "HardFault_Handler"),
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]), str(PY_PATH), "exec"
            ),
            namespace,
        )
        detect = namespace["_provable_terminal_self_branch"]

        self.assertIsNone(detect(SimpleNamespace(XProgramStatusRegister=0), 0x104))
        fault = detect(SimpleNamespace(XProgramStatusRegister=3), 0x104)
        self.assertEqual(fault["rule"], "fault_handler_self_branch")
        symbol["name"] = "arch_system_halt"
        halt = detect(SimpleNamespace(XProgramStatusRegister=0), 0x104)
        self.assertEqual(halt["rule"], "known_halt_self_branch")
        bus.instruction = 0xBF30
        self.assertIsNone(detect(SimpleNamespace(XProgramStatusRegister=3), 0x104))

    def test_state_search_skips_terminal_generation_trace(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_state_search_should_capture_trace"
        )
        namespace: dict[str, object] = {
            "phase2_state_search": {"max_cuts": 3}
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]), str(PY_PATH), "exec"
            ),
            namespace,
        )
        should_capture = namespace["_state_search_should_capture_trace"]
        self.assertTrue(should_capture(1))
        self.assertTrue(should_capture(2))
        self.assertFalse(should_capture(3))
        self.assertTrue(should_capture(3, corpus_replay=True))
        namespace["phase2_state_search"]["order"] = "coverage_guided"
        self.assertFalse(should_capture(3))

    def test_best_first_state_search_traces_terminal_generation(self) -> None:
        # best_first can boot a state at the depth limit before a first cut
        # reaches the same state; expanding it needs the first boot's trace.
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_state_search_should_capture_trace"
        )
        namespace: dict[str, object] = {
            "phase2_state_search": {"max_cuts": 2, "order": "best_first"}
        }
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]), str(PY_PATH), "exec"
            ),
            namespace,
        )
        should_capture = namespace["_state_search_should_capture_trace"]
        self.assertTrue(should_capture(1))
        self.assertTrue(should_capture(2))
        self.assertTrue(should_capture(3))

    def test_state_search_forces_operation_accurate_fast_trace(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_state_search_enable_operation_trace"
        )
        namespace: dict[str, object] = {"backend": {"kind": "fast"}}
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]), str(PY_PATH), "exec"
            ),
            namespace,
        )

        class Target:
            DiffLookahead = 32
            SkipShadowScan = True
            PassthroughMode = True
            WriteTraceEnabled = False
            EraseTraceEnabled = False

            def __init__(self) -> None:
                self.cleared: list[str] = []

            def WriteTraceClear(self) -> None:
                self.cleared.append("write")

            def EraseTraceClear(self) -> None:
                self.cleared.append("erase")

        target = Target()
        namespace["_state_search_enable_operation_trace"](target)

        self.assertEqual(target.DiffLookahead, 2147483647)
        self.assertFalse(target.SkipShadowScan)
        self.assertFalse(target.PassthroughMode)
        self.assertTrue(target.WriteTraceEnabled)
        self.assertTrue(target.EraseTraceEnabled)
        self.assertEqual(target.cleared, ["write", "erase"])

        target.OperationTraceFastMode = False
        mode = namespace["_state_search_enable_operation_trace"](target)
        self.assertEqual(mode, "direct_cpu_write_hook")
        self.assertTrue(target.OperationTraceFastMode)
        self.assertEqual(target.DiffLookahead, 32)
        self.assertTrue(target.SkipShadowScan)

    def test_clr_byte_conversion_accepts_ironpython_byte_strings(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "to_clr_bytes"
        )

        class FakeArray:
            @staticmethod
            def CreateInstance(_kind: object, length: int) -> list[int | None]:
                return [None] * length

        fake_system = SimpleNamespace(Array=FakeArray, Byte=object())
        previous_system = sys.modules.get("System")
        sys.modules["System"] = fake_system
        try:
            namespace: dict[str, object] = {"string_types": (str,)}
            exec(
                compile(
                    ast.Module(body=[function], type_ignores=[]),
                    str(PY_PATH),
                    "exec",
                ),
                namespace,
            )
            self.assertEqual(namespace["to_clr_bytes"]("\x00\xff"), [0, 255])
            self.assertEqual(namespace["to_clr_bytes"](b"\x00\xff"), [0, 255])
        finally:
            if previous_system is None:
                del sys.modules["System"]
            else:
                sys.modules["System"] = previous_system

    def test_nvs_corruption_writes_clr_bytes_before_boot(self) -> None:
        names = {
            "_generate_nvs_corruption",
            "_load_nvs_clean_data",
            "run_nvs_corruption_fault",
            "to_clr_bytes",
            "to_py_bytes",
        }
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        functions = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in names
        ]

        class FakeArray(list):
            def __class_getitem__(cls, _byte_type):
                def construct(values):
                    # IronPython's generic array constructor takes a sequence.
                    if isinstance(values, int):
                        raise TypeError("expected object with __len__ function, got int")
                    return cls(values)

                return construct

            @staticmethod
            def CreateInstance(_byte_type, length):
                return FakeArray([None] * length)

        address = 0x10103000
        clean = bytes.fromhex("01 00 A5 FF")
        cpu = Mock()
        bus = Mock()
        memory = bytearray(clean)
        bus.ReadBytes.side_effect = lambda address, size: bytes(memory[address - 0x10103000:address - 0x10103000 + size])
        def write_bytes(payload, address):
            memory[address - 0x10103000:address - 0x10103000 + len(payload)] = payload
        bus.WriteBytes.side_effect = write_bytes

        def observe_boot(cpu_ref, **_kwargs):
            self.assertIs(cpu_ref, cpu)
            payload, destination = bus.WriteBytes.call_args.args
            self.assertIsInstance(payload, FakeArray)
            self.assertEqual(destination, address)
            observed.append(bytes(payload))
            return {}

        observed = []
        namespace = dict.fromkeys((
            "_build_fault_result", "_machine_reset", "_reset_trial_boot_history",
            "apply_pre_boot_state", "arm_vtor_watchpoint", "disarm_fault",
            "disarm_vtor_watchpoint", "get_effective_criteria", "log",
            "merge_stop_status_signals", "prime_bootloader_entry", "reload_images",
            "reset_nvmc_for_sweep", "restore_hw_init",
        ), Mock())
        namespace.update({
            "_hash_bypass_active": False,
            "_nvs_clean_data": None,
            "_time": SimpleNamespace(time=lambda: 0),
            "as_int": lambda _value: 0,
            "bus": bus,
            "evaluate_boot_outcome": lambda *_args, **_kwargs: ("success", "exec", {}),
            "monitor": SimpleNamespace(Machine={"sysbus.cpu": cpu}, Parse=Mock()),
            "nvs_corruption_seed": 0,
            "nvs_corruption_variants": NvsCorruptionConfig(
                modes=["truncate"], truncate_offsets=[2, 3],
            ).variant_specs(),
            "nvs_region_addr": address,
            "nvs_region_size": len(clean),
            "nvs_snapshot_path": "",
            "phase2_time_slice": 0.02,
            "phase2_wall_timeout_s": 1,
            "run_until_done": observe_boot,
            "string_types": (str,),
        })
        from storage_provisioning import verify_bytes
        namespace['verify_provisioned_bytes'] = verify_bytes
        exec(compile(ast.Module(body=functions, type_ignores=[]), str(PY_PATH), "exec"), namespace)

        system = SimpleNamespace(Array=FakeArray, Byte=object())
        with patch.dict(sys.modules, {"System": system}):
            for variant_index in range(2):
                namespace["run_nvs_corruption_fault"](variant_index)

        self.assertEqual(observed, [b"\x01\x00\x00\x00", b"\x01\x00\xA5\x00"])
        self.assertEqual(bus.ReadBytes.call_args_list,
                         [unittest.mock.call(address, len(clean))] * 3)

    def test_runtime_helper_modules_avoid_unsupported_future_annotations(self) -> None:
        for path in IRONPYTHON_HELPERS:
            with self.subTest(path=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("from __future__ import annotations", text)

    def test_writeback_lifecycle_dispatch_is_fail_closed(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("is_unsupported_writeback_fault_type(ft)", text)
        self.assertIn("_writeback_unsupported_fault_result(fp, ft)", text)
        self.assertIn("_writeback_fault_path_is_unsupported(", text)
        self.assertIn(
            "_writeback_unsupported_fault_result(fault_at, fault_type)", text
        )
        self.assertIn("'error_kind': 'writeback_unsupported_fault'", text)
        self.assertIn("unsupported_erase_atomicity_path", text)
        self.assertIn("captured partial/neighbor-corruption snapshot", text)
        self.assertIn('"c:"', (ROOT / "scripts" / "writeback_reconstruction.py").read_text(encoding="utf-8"))
        self.assertIn("not is_known_writeback_fault_type(fault_type)", text)
        self.assertIn("unknown or malformed fault", text)

    def test_writeback_requires_execute_mode_before_overlay_setup(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn(
            "if durability_model.lower() == 'writeback' and evaluation_mode != 'execute':",
            text,
        )
        self.assertIn("state evaluation is fail-closed", text)

    def test_followup_cycles_default_to_configured_phase2_timeout(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn(
            "def _boot_followup_cycle(cycle_index, fault_injected, label, effective_criteria=None, wall_timeout=None):",
            text,
        )
        self.assertIn("wall_timeout = phase2_wall_timeout_s", text)

    def test_renode_imported_python_has_embedded_runtime_safe_syntax(self) -> None:
        # Renode embeds IronPython 2.7.  Parse every imported helper and the
        # runner, then reject syntax/library idioms that fail there or produce
        # the wrong byte semantics under its Python 2 ``bytes`` implementation.
        for path in (PY_PATH,) + IRONPYTHON_HELPERS:
            with self.subTest(path=path.name):
                text = path.read_text(encoding="utf-8")
                tree = ast.parse(text, filename=str(path))
                self.assertFalse(
                    any(isinstance(node, ast.Nonlocal) for node in ast.walk(tree)),
                    "Python 3-only closure rebinding in {}".format(path.name),
                )
                self.assertFalse(
                    any(
                        isinstance(node, ast.FunctionDef) and node.args.kwonlyargs
                        for node in ast.walk(tree)
                    ),
                    "Python 3-only keyword-only args in {}".format(path.name),
                )
                self.assertFalse(
                    any(isinstance(node, ast.JoinedStr) for node in ast.walk(tree)),
                    "Python 3-only f-string in {}".format(path.name),
                )
                self.assertNotIn("bytes([", text)

    def test_resc_uses_explicit_file_scoped_exec(self) -> None:
        text = RESC_PATH.read_text(encoding="utf-8")
        self.assertNotIn("exec(open(_sweep_py).read())", text)
        self.assertTrue(
            "_sweep_globals = globals()" in text
            or "_sweep_globals = dict(_tg_base_globals)" in text
        )
        self.assertIn("_sweep_globals['__file__'] = _sweep_py", text)
        self.assertTrue(
            "execfile(_sweep_py, _sweep_globals)" in text
            or "_tg_exec_file(_sweep_py, _sweep_globals)" in text
            or "exec(compile(_sweep_src, _sweep_py, 'exec'), _sweep_globals, _sweep_globals)" in text
        )

    def test_runtime_runner_routes_resets_through_refreshing_helper(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("def _machine_reset(apply_tracking_gate=True):", text)
        self.assertIn("refresh_runtime_handles()", text)
        self.assertEqual(
            text.count("monitor.Parse('machine Reset')"),
            1,
            "raw machine Reset should only exist inside _machine_reset()",
        )

    def test_runtime_runner_exposes_console_observations_in_stop_status(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("def capture_console_state(include_recent=False):", text)
        self.assertIn("console_state = capture_console_state(include_recent=bool(console_fatal))", text)
        self.assertIn("'console_attached_names': console_state.get('attached_names', [])", text)
        self.assertIn("'console_last_line': console_state.get('last_line')", text)
        self.assertIn("'console_fatal_pattern': console_fatal", text)

    def test_runtime_runner_merges_console_status_into_signals(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("def merge_stop_status_signals(signals, prefix, status):", text)
        self.assertIn("signals[prefix + '_console_attached_names'] = status.get('console_attached_names')", text)
        self.assertIn("signals[prefix + '_console_last_line'] = status.get('console_last_line')", text)
        self.assertIn("signals[prefix + '_console_fatal_pattern'] = status.get('console_fatal_pattern')", text)
        self.assertIn("merge_stop_status_signals(signals, 'phase1', phase1_status)", text)
        self.assertIn("merge_stop_status_signals(signals, 'phase2', p2_status)", text)

    def test_phase2_wall_timeout_is_not_classified_as_no_boot(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("from boot_outcomes import boot_outcome_after_stop", text)
        self.assertIn("boot_outcome = boot_outcome_after_stop('no_boot', p2_reason)", text)
        self.assertIn("if reason == 'budget'", text)
        self.assertIn("return 'timeout'", text)

    def test_followup_observations_pass_stop_status_to_outcome_evaluator(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("p2_status=status,", text)
        self.assertIn(
            "phase2_status if phase2_status is not None else phase1_status",
            text,
        )
        self.assertIn("p2_status=initial_observation_status,", text)
        self.assertIn("p2_status=final_status,", text)

    def test_multiboot_telemetry_uses_recorded_followups(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("def set_multiboot_cycles_run(signals, cycle_records):", text)
        self.assertIn("signals['multiboot_cycles_run'] = count_followup_boot_cycles(cycle_records)", text)

    def test_runtime_runner_uses_verified_monitor_binary_loads(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("def _verify_loaded_binary(path, addr):", text)
        self.assertIn("monitor.Parse('sysbus LoadBinary", text)
        self.assertIn("_verify_loaded_binary(path, _a)", text)

    def provisioning_files(self, directory):
        from test_docs_yaml_examples import _build_minimal_arm_elf
        elf_data = bytearray(_build_minimal_arm_elf([]))
        # Relocate the real ELF fixture's PT_LOAD into the storage window.
        struct.pack_into('<II', elf_data, 52 + 8, 0x10000100, 0x10000100)
        elf = Path(directory) / 'boot.elf'
        elf.write_bytes(elf_data)
        image = Path(directory) / 'image.bin'
        image.write_bytes(bytes(range(64)))
        return image, elf

    def test_second_point_provisions_nvm_ctrl_images_and_pre_boot_values_before_boot(self):
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            memory = ProvisioningMemory()
            ns = provisioning_runtime(memory, 'slow', image, elf)
            for point in range(2):
                payload = bytes(value ^ (0xff if point else 0) for value in range(64))
                image.write_bytes(payload)
                value = 0x87654321 if point else 0x12345678
                ns['_begin_fault_point']()
                ns['reload_images_from_map']({'exec': str(image)})
                ns['_apply_pre_boot_entries']([{'address': 0x10000380, 'u32': value}])
                self.assertEqual(memory.ReadBytes(0x300, 64), image.read_bytes())
                self.assertEqual(memory.ReadBytes(0x380, 4), struct.pack('<I', value))
                self.assertFalse(memory.FaultEverFired)
                if point == 0:
                    # The prior point stopped at a program cut with tracking active.
                    memory.FaultEverFired = True

    def test_imported_file_loaders_use_unquoted_monitor_path_tokens(self):
        from storage_provisioning import load_binary, load_elf

        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            memory = ProvisioningMemory()
            ns = provisioning_runtime(memory, 'slow', image, elf)
            self.assertFalse(hasattr(ns['bus'], 'LoadBinary'))
            self.assertFalse(hasattr(ns['bus'], 'LoadELF'))
            load_binary(ns['monitor'], str(image), 0x10000300)
            load_elf(ns['monitor'], str(elf))
            ns['_bus_load_binary'](str(image), 0x10000300, 'exec')
            self.assertEqual(memory.ReadBytes(0x300, 64), image.read_bytes())
            self.assertNotEqual(memory.ReadBytes(0x100, 8), bytes(8))

    def test_imported_file_loaders_escape_spaces_in_monitor_path_tokens(self):
        from storage_provisioning import load_binary, load_elf

        with tempfile.TemporaryDirectory(prefix='monitor files ') as directory:
            image, elf = self.provisioning_files(directory)
            image = image.rename(image.with_name('slot image.bin'))
            elf = elf.rename(elf.with_name('boot image.elf'))
            memory = ProvisioningMemory()
            ns = provisioning_runtime(memory, 'slow', image, elf)
            load_binary(ns['monitor'], str(image), 0x10000300)
            load_elf(ns['monitor'], str(elf))
            ns['_bus_load_binary'](str(image), 0x10000300, 'exec')
            self.assertEqual(memory.ReadBytes(0x300, 64), image.read_bytes())
            self.assertNotEqual(memory.ReadBytes(0x100, 8), bytes(8))

    def test_monitor_rejects_quoted_or_unescaped_file_path_tokens(self):
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            ns = provisioning_runtime(ProvisioningMemory(), 'slow', image, elf)
            for operation, path, suffix in [('LoadBinary', image, ' 0x10000300'),
                                             ('LoadELF', elf, '')]:
                with self.subTest(operation=operation, token='quoted'):
                    with self.assertRaisesRegex(RuntimeError, 'monitor (file path does not exist|load command has an invalid path token)'):
                        ns['monitor'].Parse('sysbus {} @"{}"{}'.format(operation, path, suffix))
                with self.subTest(operation=operation, token='unescaped space'):
                    path = path.rename(path.with_name('image with spaces' + path.suffix))
                    with self.assertRaisesRegex(RuntimeError, 'invalid path token'):
                        ns['monitor'].Parse('sysbus {} @{}{}'.format(operation, path, suffix))

    def test_generic_batch_loaders_share_the_monitor_path_token_helper(self):
        path = ROOT / 'scripts' / 'run_bootloader_ab_fault_batch.py'
        tree = ast.parse(path.read_text(encoding='utf-8'))
        definitions = [node for node in tree.body
                       if isinstance(node, ast.FunctionDef)
                       and node.name in ('_load_machine', '_prepare_point_storage', '_path_token')
                       or isinstance(node, ast.ImportFrom) and node.module == 'storage_provisioning']
        with tempfile.TemporaryDirectory(prefix='batch files ') as directory:
            image, elf = self.provisioning_files(directory)
            memory = ProvisioningMemory()
            ns = provisioning_runtime(memory, 'slow', image, elf)
            ns['monitor'].Machine['sysbus.cpu'] = object()
            ns.update(firmware_elf=str(elf), bootloader_elf=str(elf),
                      boot_meta_bin=str(image), boot_meta_load_addr=0x10000300,
                      nvm_ctrl_path='sysbus.nvm_ctrl', platform_repl='platform.repl')
            exec(compile(ast.Module(body=definitions, type_ignores=[]), str(path), 'exec'), ns)
            ns['_load_machine']()
            self.assertEqual(memory.ReadBytes(0x300, 64), image.read_bytes())
            self.assertNotEqual(memory.ReadBytes(0x100, 8), bytes(8))

    def test_suite_startup_loads_with_an_extensionless_bus_and_shared_python_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            memory = ProvisioningMemory()
            ns = provisioning_runtime(memory, 'slow', image, elf)
            text = ROBOT_PATH.read_text()
            scenario = text.split('\nLoad Runtime Scenario\n', 1)[1].split('\nLoad Resolved Peripherals\n', 1)[0]
            slot = text.split('\nLoad Slot Image\n', 1)[1].split('\nLoad Extra Peripherals\n', 1)[0]
            commands = [line.split('Execute Command    ', 1)[1]
                        for line in scenario.splitlines() if 'Execute Command    ' in line
                        and ('observed_image_loads' in line or 'verify_elf(' in line or 'sysbus LoadELF' in line)]
            commands.insert(1, next(line.split('Execute Command    ', 1)[1]
                                    for line in slot.splitlines() if 'Execute Command    ' in line))
            values = {'ROOT': str(ROOT), 'FLASH_BACKEND': 'nvm_ctrl', 'NVM_CONTROLLER': '',
                      'OTP_PERIPHERAL': '', 'I2C_FAULT_PERIPHERAL': '', 'path': str(image),
                      'address': '0x10000300', 'slot': 'exec', 'BOOTLOADER_ELF': str(elf)}
            scope = {'monitor': ns['monitor']}
            for command in commands:
                for key, value in values.items():
                    command = command.replace('${' + key + '}', value)
                if command.startswith('python "'):
                    exec(command[len('python "'):-1], scope)
                else:
                    ns['monitor'].Parse(command)
            self.assertEqual(memory.ReadBytes(0x300, 64), image.read_bytes())
            self.assertEqual(scope['observed_image_loads'],
                             {('exec', str(image), 0x10000300), ('bootloader', str(elf), None)})

    def test_setup_file_loads_use_monitor_with_an_extensionless_bus(self):
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            memory = ProvisioningMemory()
            ns = provisioning_runtime(memory, 'slow', image, elf)
            ns.update(setup_once_per_machine=False)
            ns = load_runtime_symbols({'_include_phase_setup', '_publish_setup_hook_context'}, ns)
            script = Path(directory) / 'load_storage.py'
            script.write_text('bus.LoadBinary({!r}, 0x10000300)\nbus.LoadELF({!r})\n'
                              'machine.saved_bus = bus\n'.format(str(image), str(elf)))
            ns['_include_phase_setup'](str(script), 'profile')
            self.assertEqual(memory.ReadBytes(0x300, 64), image.read_bytes())
            self.assertNotEqual(memory.ReadBytes(0x100, 8), bytes(8))
            # A retained callback still dispatches loads outside checked setup.
            memory.contents[0x300:0x340] = bytes(64)
            ns['monitor'].Machine.saved_bus.LoadBinary(str(image), 0x10000300)
            ns['monitor'].Machine.saved_bus.LoadELF(str(elf))
            self.assertEqual(memory.ReadBytes(0x300, 64), image.read_bytes())

    def test_monitor_load_failure_is_fatal_even_when_old_bytes_match(self):
        from storage_provisioning import load_binary

        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            memory = ProvisioningMemory()
            ns = provisioning_runtime(memory, 'slow', image, elf)
            memory.WriteBytes(0x300, image.read_bytes(), 0, 64)
            ns['monitor'].Parse = lambda command: False
            with self.assertRaisesRegex(RuntimeError, 'LoadBinary failed'):
                load_binary(ns['monitor'], str(image), 0x10000300)

    def test_second_point_provisions_through_an_nvm_alias_after_its_owners_cut(self):
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            owner = ProvisioningMemory()
            ns = provisioning_runtime(ProvisioningAlias(owner), 'slow', image, elf)
            for point in range(2):
                image.write_bytes(bytes(value ^ (0xff if point else 0) for value in range(64)))
                ns['_begin_fault_point']()
                ns['reload_images_from_map']({'exec': str(image)})
                ns['_apply_pre_boot_entries']([{'address': 0x10000380, 'u32': 0x12345678}])
                self.assertEqual(owner.ReadBytes(0x300, 64), image.read_bytes())
                self.assertEqual(owner.ReadBytes(0x380, 4), b'\x78\x56\x34\x12')
                self.assertFalse(owner.FaultEverFired)
                if point == 0:
                    owner.FaultEverFired = True

    def test_dropped_pre_boot_value_is_an_infrastructure_error_before_boot(self):
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            ns = provisioning_runtime(ProvisioningMemory(), 'slow', image, elf)
            ns['bus'].drop = True
            with self.assertRaisesRegex(RuntimeError, 'update pre_boot_state.*verification failed'):
                ns['_apply_pre_boot_entries']([{'address': 0x10000380, 'u32': 0x12345678}])
            ns['prime_bootloader_entry'].assert_not_called()

    def test_dropped_elf_segment_is_an_infrastructure_error(self):
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            ns = provisioning_runtime(ProvisioningMemory(), 'slow', image, elf)
            ns['bus'].drop = True
            with self.assertRaisesRegex(RuntimeError, 'ELF load.*verification failed'):
                ns['_bus_load_elf'](str(elf))

    def test_generic_batch_image_load_cannot_silently_drop_a_segment(self):
        path = ROOT / 'scripts' / 'run_bootloader_ab_fault_batch.py'
        tree = ast.parse(path.read_text(encoding='utf-8'))
        names = {'_load_machine', '_prepare_point_storage', '_path_token'}
        definitions = [node for node in tree.body
                       if isinstance(node, ast.FunctionDef) and node.name in names
                       or isinstance(node, ast.ImportFrom) and node.module == 'storage_provisioning']
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            memory = ProvisioningMemory()
            ns = provisioning_runtime(memory, 'slow', image, elf)
            machine = {'sysbus.cpu': object(), 'sysbus.nvm_ctrl': ns['backend']['data']}

            class Machine(dict):
                SystemBus = ns['bus']

            ns.update(monitor=SimpleNamespace(Machine=Machine(machine), Parse=lambda command: None),
                      firmware_elf=str(elf), bootloader_elf=str(elf), boot_meta_bin='',
                      nvm_ctrl_path='sysbus.nvm_ctrl', platform_repl='platform.repl')
            exec(compile(ast.Module(body=definitions, type_ignores=[]), str(path), 'exec'), ns)
            with self.assertRaisesRegex(RuntimeError, 'ELF load.*verification failed'):
                ns['_load_machine']()

    def test_generic_batch_dropped_slot_fill_is_an_infrastructure_error(self):
        path = ROOT / 'scripts' / 'run_bootloader_ab_fault_batch.py'
        tree = ast.parse(path.read_text(encoding='utf-8'))
        definitions = [node for node in tree.body
                       if isinstance(node, ast.FunctionDef) and node.name in ('_fill_region', '_write_chunk')
                       or isinstance(node, ast.ImportFrom) and node.module == 'storage_provisioning']
        class Array:
            def __class_getitem__(cls, item):
                return bytearray

        ns = {'Array': Array, 'Byte': int}
        exec(compile(ast.Module(body=definitions, type_ignores=[]), str(path), 'exec'), ns)
        bus = SimpleNamespace(ReadBytes=lambda address, size: bytes(size),
                              WriteBytes=lambda address, data, start, count: None)
        with self.assertRaisesRegex(RuntimeError, 'slot fill.*verification failed'):
            ns['_fill_region'](bus, 0x10000000, 16, 0xff)

    def test_copy_in_place_dropped_staging_write_is_an_infrastructure_error(self):
        path = ROOT / 'scripts' / 'run_copy_in_place_fault_point.resc'
        source = path.read_text(encoding='utf-8').split('python """', 1)[1].rsplit('"""', 1)[0]
        tree = ast.parse(source)
        definitions = [node for node in tree.body
                       if isinstance(node, ast.FunctionDef) and node.name == 'write_chunk']
        class Array:
            def __class_getitem__(cls, item):
                return bytearray

        ns = {'Array': Array, 'Byte': int,
              'bus': SimpleNamespace(WriteBytes=lambda address, data, start, count: None,
                                     ReadBytes=lambda address, size: bytes(size))}
        exec(compile(ast.Module(body=definitions, type_ignores=[]), str(path), 'exec'), ns)
        with self.assertRaisesRegex(RuntimeError, 'copy-in-place write verification failed'):
            ns['write_chunk'](0x10000000, b'provisioned bytes')

    def test_native_elf_load_checks_64_bit_segment_bytes(self):
        from storage_provisioning import verify_elf

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'boot.elf'
            address = 0x100000000
            payload = bytearray(b'persisted segment')
            header = struct.pack('<16sHHIQQQIHHHHHH',
                                 b'\x7fELF\x02\x01\x01' + bytes(9),
                                 2, 183, 1, address, 64, 0, 0, 64, 56, 1, 0, 0, 0)
            segment = struct.pack('<IIQQQQQQ', 1, 5, 120, address, address,
                                  len(payload), len(payload), 8)
            path.write_bytes(header + segment + payload)
            bus = SimpleNamespace(ReadBytes=lambda start, size: payload[start - address:start - address + size])
            verify_elf(bus, path)
            payload[8] = 0
            with self.assertRaisesRegex(RuntimeError, 'ELF load.*verification failed'):
                verify_elf(bus, path)

    def test_binary_load_checks_bytes_between_the_old_samples(self):
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            memory = ProvisioningMemory()
            ns = provisioning_runtime(memory, 'slow', image, elf)
            memory.contents[0x300:0x340] = image.read_bytes()
            memory.contents[0x309] = 0
            ns['bus'].drop = True
            with self.assertRaisesRegex(RuntimeError, 'image load.*verification failed'):
                ns['_bus_load_binary'](str(image), 0x10000300, 'exec')

    def test_dropped_cached_snapshot_is_an_infrastructure_error(self):
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            memory = ProvisioningMemory()
            memory.drop = True
            ns = provisioning_runtime(memory, 'slow', image, elf)
            ns['_cached_initial_flash'] = bytearray(range(64))
            with self.assertRaisesRegex(RuntimeError, 'restore_initial_flash_cache.*verification failed'):
                ns['restore_initial_flash_cache']()

    def test_dropped_slot_fill_is_an_infrastructure_error(self):
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            memory = ProvisioningMemory()
            memory.drop = True
            ns = provisioning_runtime(memory, 'slow', image, elf)
            system = SimpleNamespace(Byte=int, Array=SimpleNamespace(
                CreateInstance=lambda byte_type, size: bytearray(size)))
            with patch.dict(sys.modules, System=system):
                with self.assertRaisesRegex(RuntimeError, 'slot fill.*verification failed'):
                    ns['_fill_slot_region'](0x10000300, 16, 0xa5)

    def test_dropped_otp_restore_is_an_infrastructure_error(self):
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            ns = provisioning_runtime(ProvisioningMemory(), 'slow', image, elf)
            otp = SimpleNamespace(TestRestore=lambda data: None,
                                  TestSnapshot=lambda: b'\x00\x00\x00\x00')
            ns['backend']['otp'] = otp
            ns['_cached_initial_otp'] = b'\x01\x02\x03\x04'
            with self.assertRaisesRegex(RuntimeError, 'OTP restore verification failed'):
                ns['restore_initial_otp_cache']()

    def test_dropped_ecc_mark_restore_is_an_infrastructure_error(self):
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            memory = ProvisioningMemory()
            memory.MarkWordUncorrectable = lambda offset: None
            memory.ClearUncorrectableWords = lambda: None
            memory.UncorrectableWordsToString = lambda: ''
            ns = provisioning_runtime(memory, 'slow', image, elf)
            with self.assertRaisesRegex(RuntimeError, 'restore uncorrectable marks verification failed'):
                ns['_restore_mram_uncorrectable_offsets']([0x100])

    def test_machine_snapshot_restore_checks_storage_before_boot(self):
        with tempfile.TemporaryDirectory() as directory:
            image, elf = self.provisioning_files(directory)
            memory = ProvisioningMemory()
            memory.contents[0x300:0x340] = image.read_bytes()
            ns = provisioning_runtime(memory, 'slow', image, elf)
            ns['_machine_selector'] = '0'
            ns['refresh_runtime_handles'] = lambda: None
            # The native monitor double accepts Save/Load while dropping the restore.
            # Save records the expected persistent identity through the real runner.
            ns['save_machine_snapshot']('baseline.save')
            memory.contents[0x301] = 0
            with self.assertRaisesRegex(RuntimeError, 'machine snapshot restore verification failed'):
                ns['load_machine_snapshot']('baseline.save')

    def test_runtime_runner_persists_fault_snapshots_under_robot_artifacts(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("def persist_fault_snapshot(fault_at, fault_type, snapshot_bytes):", text)
        self.assertIn("os.path.join(root, 'robot', 'snapshots')", text)
        self.assertIn("result['fault_snapshot_file'] = _snapshot_path", text)
        self.assertIn("persist_snapshot=False", text)
        self.assertIn("if persist_snapshot and fault_snapshot_bytes is not None:", text)
        self.assertIn("control_snapshot_bytes = None", text)
        self.assertIn("control_stop_reason = phase1_status.get('reason') if phase1_status is not None else ''", text)
        self.assertIn("if boot_outcome == 'no_boot' or str(control_stop_reason).startswith('no_boot'):", text)
        self.assertIn("control_snapshot_bytes = to_py_bytes(_snapshot_current_flash())", text)

    def test_progress_stall_branch_only_breaks_after_threshold(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("elif progress_stall_timeout_s > 0:", text)
        self.assertIn("if emulated_stall >= progress_stall_timeout_s:", text)
        self.assertRegex(
            text,
            re.compile(
                r"if emulated_stall >= progress_stall_timeout_s:\n"
                r"\s+progress_stalled = True\n"
                r"\s+if cur_writes == 0:\n"
                r"\s+reason = 'no_boot_stall\(\{:\.2f\}s_emulated\)'\.format\(emulated_stall\)\n"
                r"\s+else:\n"
                r"\s+reason = 'no_progress_stall\(\{:\.2f\}s_emulated\)'\.format\(emulated_stall\)\n"
                r"\s+break\n"
            ),
        )

    def test_phase1_uses_scaled_wall_timeout_helper(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn(
            "def phase1_wall_timeout(default_s=4.0, min_wall_s=120.0, wall_per_emulated_s=30.0, budget_s=None):",
            text,
        )
        self.assertNotIn("max(120, progress_stall_timeout_s * 3)", text)
        self.assertIn("wall_timeout=phase1_wall_timeout(default_s=4.0)", text)
        self.assertIn("p1_wall_timeout = phase1_wall_timeout(default_s=4.0)", text)

    def test_phase1_uses_configurable_time_slice(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("phase1_time_slice = get_optional_var('phase1_time_slice', '0.02')", text)
        self.assertIn("def run_until_done(cpu_ref, time_slice=None, max_iters=200, wall_timeout=120, label='',", text)
        self.assertIn("def phase1_max_iters(default_s=4.0, time_slice_s=None, budget_s=None):", text)
        self.assertIn("if time_slice is None:", text)
        self.assertIn("time_slice = phase1_time_slice", text)
        self.assertIn("if time_slice_s is None:", text)
        self.assertIn("time_slice_s = float(phase1_time_slice)", text)

    def test_run_until_done_reports_run_for_and_observation_wall_time(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("'wall_time_breakdown': {", text)
        self.assertIn("'run_for_s': round(run_for_wall_s, 6)", text)
        self.assertIn("'run_for_calls': int(run_for_calls)", text)
        self.assertIn("'settle_run_for_s': round(settle_run_for_wall_s, 6)", text)
        self.assertIn(
            "'setup_before_first_slice_s': round(setup_before_first_slice_s, 6)",
            text,
        )
        self.assertIn("'per_slice_overhead_s': round(per_slice_overhead_s, 6)", text)
        self.assertIn("outside_run_for_s = max(0.0, elapsed - run_for_wall_s)", text)
        self.assertIn("signals[prefix + '_executed_instructions']", text)
        self.assertIn("signals[prefix + '_wall_time_breakdown']", text)
        self.assertIn("'machine_reset_s': round(_reset_s, 6)", text)
        self.assertIn("'flash_restore_s': round(_flash_restore_s, 6)", text)
        self.assertIn("'image_reload_s': round(_image_reload_s, 6)", text)
        self.assertIn("_state_breakdown['trace_export_s']", text)
        self.assertIn("_state_breakdown['snapshot_copy_s']", text)
        self.assertIn("_replay_breakdown['boot_setup_s']", text)
        self.assertIn("'post_decision_s': round(post_decision_wall_s, 6)", text)

    def test_optional_time_slices_use_safe_monitor_helper(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("resume_trace_time_slice = get_optional_var('resume_trace_time_slice', '0.02')", text)
        self.assertIn("calibration_time_slice = get_optional_var('calibration_time_slice', '0.02')", text)
        self.assertIn("zero_point_execute_control = get_optional_var(", text)
        self.assertIn(").strip().lower() in ('1', 'true', 'yes')", text)
        self.assertIn("phase1_time_slice = get_optional_var('phase1_time_slice', '0.02')", text)
        self.assertIn("phase2_time_slice = get_optional_var('phase2_time_slice', '0.05')", text)

    def test_phase1_max_iters_defaults_to_phase1_time_slice(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        match = re.search(
            r"(def parse_duration_seconds\(default=2\.0\):.*?"
            r"def phase1_budget_duration\(default_s=4\.0, prefer_run_duration=False\):.*?"
            r"def phase1_max_iters\(default_s=4\.0, time_slice_s=None, budget_s=None\):.*?)(?=\ndef phase1_wall_timeout)",
            text,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        ns = {"run_duration": "4.1", "phase1_time_slice": "0.25"}
        exec(match.group(1), ns)
        self.assertEqual(ns["phase1_max_iters"](default_s=4.0), 200)

    def test_phase1_budget_helpers_scale_control_runs_to_run_duration(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        match = re.search(
            r"(def parse_duration_seconds\(default=2\.0\):.*?"
            r"def phase1_budget_duration\(default_s=4\.0, prefer_run_duration=False\):.*?"
            r"def phase1_max_iters\(default_s=4\.0, time_slice_s=None, budget_s=None\):.*?"
            r"def phase1_wall_timeout\(default_s=4\.0, min_wall_s=120\.0, wall_per_emulated_s=30\.0, budget_s=None\):.*?)(?=\ndef run_read_bit_flip_fault)",
            text,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        ns = {
            "run_duration": "30.0",
            "phase1_time_slice": "0.10",
            "progress_stall_timeout_s": 20.0,
        }
        exec(match.group(1), ns)
        self.assertEqual(ns["phase1_max_iters"](default_s=4.0), 300)
        self.assertEqual(ns["phase1_wall_timeout"](default_s=4.0), 900)

    def test_phase1_budget_helpers_honor_explicit_resolved_budget(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        match = re.search(
            r"(def parse_duration_seconds\(default=2\.0\):.*?"
            r"def phase1_budget_duration\(default_s=4\.0, prefer_run_duration=False\):.*?"
            r"def phase1_max_iters\(default_s=4\.0, time_slice_s=None, budget_s=None\):.*?"
            r"def phase1_wall_timeout\(default_s=4\.0, min_wall_s=120\.0, wall_per_emulated_s=30\.0, budget_s=None\):.*?)(?=\ndef run_read_bit_flip_fault)",
            text,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        ns = {
            "run_duration": "0.04",
            "phase1_time_slice": "0.02",
            "progress_stall_timeout_s": 20.0,
        }
        exec(match.group(1), ns)
        self.assertEqual(
            ns["phase1_max_iters"](default_s=0.04, budget_s=10.0),
            500,
        )
        self.assertEqual(
            ns["phase1_wall_timeout"](default_s=0.04, budget_s=10.0),
            300,
        )

    def test_phase1_budget_duration_keeps_control_floor_for_zero_point_execute(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        match = re.search(
            r"(def parse_duration_seconds\(default=2\.0\):.*?"
            r"def phase1_budget_duration\(default_s=4\.0, prefer_run_duration=False\):.*?)(?=\ndef phase1_max_iters)",
            text,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        ns = {"run_duration": "10.0"}
        exec(match.group(1), ns)
        self.assertEqual(ns["phase1_budget_duration"](default_s=4.0), 10.0)
        self.assertEqual(
            ns["phase1_budget_duration"](default_s=4.0, prefer_run_duration=True),
            10.0,
        )

        ns = {"run_duration": "0.04"}
        exec(match.group(1), ns)
        self.assertEqual(ns["phase1_budget_duration"](default_s=4.0), 4.0)
        self.assertEqual(
            ns["phase1_budget_duration"](default_s=4.0, prefer_run_duration=True),
            4.0,
        )

    def test_zero_point_execute_control_uses_dedicated_control_phase1_helper(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("def run_control_phase1(cpu_ref, label='control_p1', vtor_settle_iters=0):", text)
        self.assertIn("control_budget_s = phase1_budget_duration(", text)
        self.assertIn("prefer_run_duration=zero_point_execute_control", text)
        self.assertIn("control_time_slice = phase1_time_slice", text)
        self.assertIn("control_time_slice = str(max(1.0, float(phase1_time_slice)))", text)
        self.assertIn(
            "p1_wall_timeout = phase1_wall_timeout(default_s=control_budget_s, budget_s=control_budget_s)",
            text,
        )
        self.assertIn(
            "p1_max_iters = phase1_max_iters(",
            text,
        )
        self.assertIn("saved_stall_timeout_s = progress_stall_timeout_s", text)
        self.assertIn("if zero_point_execute_control:", text)
        self.assertIn("progress_stall_timeout_s = max(1.0, float(control_budget_s))", text)
        self.assertIn("time_slice=control_time_slice", text)
        self.assertIn("progress_stall_timeout_s = saved_stall_timeout_s", text)

    def test_robot_suite_forwards_phase1_time_slice(self) -> None:
        text = ROBOT_PATH.read_text(encoding="utf-8")
        self.assertIn("${PHASE1_TIME_SLICE}           ${EMPTY}", text)
        self.assertIn(
            "Run Keyword If    '${PHASE1_TIME_SLICE}' != ''    Execute Command    $phase1_time_slice=\"${PHASE1_TIME_SLICE}\"",
            text,
        )
        self.assertIn("${ZERO_POINT_EXECUTE_CONTROL}  false", text)
        self.assertIn(
            'Execute Command    $zero_point_execute_control="${ZERO_POINT_EXECUTE_CONTROL}"',
            text,
        )

    def test_robot_suite_forwards_platform_repl(self) -> None:
        text = ROBOT_PATH.read_text(encoding="utf-8")
        self.assertIn('Execute Command    $platform_repl="${PLATFORM_REPL}"', text)

    def test_robot_suite_forwards_every_runtime_monitor_input(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        inputs = set()
        readers = {
            "GetVariable": 1,
            "get_optional_var": 1,
            "get_optional_int_var": 1,
            "_decode_profile_json_variable": 1,
            "_load_runtime_json_payload": 2,
        }
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name):
                name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                name = node.func.attr
            else:
                continue
            for arg in node.args[:readers.get(name, 0)]:
                values = arg.elts if isinstance(arg, (ast.List, ast.Tuple)) else [arg]
                inputs.update(
                    value.value for value in values
                    if isinstance(value, ast.Constant) and isinstance(value.value, str)
                )

        # --robot-var can supply every runtime input, including inputs that
        # profiles leave at the RESC default. Check numeric and string copies.
        suite = ROBOT_PATH.read_text(encoding="utf-8")
        forwarded = dict(re.findall(
            r'Execute Command\s+\$(\w+)="?\$\{(\w+)\}', suite,
        ))
        encoded = dict(re.findall(
            r'\$\{(\w+)\}=\s+Evaluate\s+json.dumps\(\$(\w+)\)\s+modules=json', suite,
        ))
        encoded.update(re.findall(
            r'\$\{(\w+)\}=\s+Set Variable\s+\$\{(\w+)\}', suite,
        ))
        forwarded = {name: encoded.get(value, value) for name, value in forwarded.items()}
        declarations = set(re.findall(r'^\$\{(\w+)\}\s+', suite, re.MULTILINE))
        aliases = {"repo_root": "ROOT"}
        missing = sorted(
            name for name in inputs
            if forwarded.get(name) != aliases.get(name, name.upper())
            or forwarded.get(name) not in declarations
        )
        self.assertEqual(missing, [], "Runtime inputs not delivered by the suite: " + ", ".join(missing))

    def test_direct_suite_refuses_unobservable_runtime_settings(self) -> None:
        defaults = {
            "evaluation_mode": "execute", "metadata_delta_enabled": False,
            "_confirm_cycle_enabled": False, "_function_return_probe_cfgs": [],
            "backend": {"kind": "fast"},
            "fault_type_list": ["w"], "debug_mode": False, "marginal_operations_config": None,
            "write_granularity": 8,
        }
        namespace = load_runtime_symbols({"validate_runtime_observation_path"}, defaults)
        validate = namespace["validate_runtime_observation_path"]
        namespace.update(defaults, evaluation_mode="state", write_granularity=16)
        with self.assertRaisesRegex(RuntimeError, "write_granularity.*state"):
            validate()
        for setting in ("metadata_delta_enabled", "_confirm_cycle_enabled",
                        "_function_return_probe_cfgs"):
            with self.subTest(setting=setting):
                namespace.update(defaults, evaluation_mode="state")
                namespace[setting] = ["effect"] if setting == "_function_return_probe_cfgs" else 1
                with self.assertRaisesRegex(RuntimeError, "{}.*state".format(setting.strip("_").removesuffix("_enabled").replace("_cfgs", ""))):
                    validate()
        for code in ("i", "f", "t", "tb", "nv", "p2", "pc", "h", "cc", "m", "mf", "c", "rs", "rs_worker"):
            with self.subTest(code=code):
                namespace.update(defaults, metadata_delta_enabled=True, fault_type_list=[code])
                with self.assertRaisesRegex(RuntimeError, "metadata_delta.*" + code):
                    validate()
        namespace.update(defaults, _confirm_cycle_enabled=True, backend={"kind": "slow"})
        with self.assertRaisesRegex(RuntimeError, "confirm_cycle.*nvm_ctrl"):
            validate()
        namespace.update(defaults, _confirm_cycle_enabled=True, debug_mode=True)
        with self.assertRaisesRegex(RuntimeError, "confirm_cycle.*debug"):
            validate()
        namespace.update(defaults, metadata_delta_enabled=True, debug_mode=True)
        with self.assertRaisesRegex(RuntimeError, "metadata_delta.*debug"):
            validate()
        namespace.update(defaults, metadata_delta_enabled=True, marginal_operations_config={"enabled": True})
        with self.assertRaisesRegex(RuntimeError, "metadata_delta.*marginal_operations"):
            validate()

    def test_restore_hw_init_reseeds_uicr_words(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("platform_repl = get_optional_var('platform_repl', '').strip().lower()", text)
        self.assertIn("def restore_hw_init():", text)
        self.assertIn(
            "platform_name = os.path.basename(platform_repl)",
            text,
        )
        self.assertIn(
            "if platform_name not in ('cortex_m4_flash.repl', 'cortex_m4_flash_fast.repl'):",
            text,
        )
        self.assertIn("bus.WriteDoubleWord(0x10001200, 0x12)", text)
        self.assertIn("bus.WriteDoubleWord(0x10001204, 0x12)", text)

    def test_prepare_clean_phase1_state_restores_hw_init_after_reset(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertRegex(
            text,
            re.compile(
                r"def prepare_clean_phase1_state\(\):\n"
                r".*?\s+_machine_reset\(\)\n"
                r".*?\s+monitor\.Parse\('machine Pause'\)\n"
                r".*?_clear_volatile_memory.*?\n"
                r".*?\s+restore_hw_init\(\)\n"
                r".*?\s+needs_pre_boot = restore_initial_flash_cache\(\)\n",
                re.DOTALL,
            ),
        )

    def test_control_phase1_switches_to_read_only_progress_for_zero_point_execute(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("control_expect_writes = not zero_point_execute_control", text)
        self.assertIn("progress_stall_timeout_s = max(1.0, float(control_budget_s))", text)
        self.assertRegex(
            text,
            re.compile(
                r"status = run_until_done\(\n"
                r"\s+cpu_ref,\n"
                r"\s+label=label,\n"
                r"\s+stop_on_fault=False,\n"
                r"\s+expect_writes=control_expect_writes,\n"
                r"\s+zero_writes_is_brick=control_expect_writes,\n"
                r"\s+max_iters=p1_max_iters,\n"
            ),
        )
        self.assertIn("phase1_status = run_control_phase1(", text)
        self.assertIn("p2_status=phase1_status", text)

    def test_control_runner_captures_offset_slot_header_debug(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("staging_offset_header_debug = None", text)
        self.assertIn("staging_offset = erase_geometry_at(slot_staging_base)[0]", text)
        self.assertIn("if 0 < staging_offset < slot_staging_size:", text)
        self.assertIn(
            "staging_offset_header_debug = capture_slot_header_debug(",
            text,
        )
        self.assertIn("slot_staging_base + staging_offset", text)
        self.assertIn("signals['staging_offset_header_offset'] = fmt_u32(staging_offset)", text)
        self.assertIn("signals['staging_offset_header_debug'] = staging_offset_header_debug", text)

    def test_zero_point_execute_control_flag_parses_to_boolean(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        match = re.search(
            r"zero_point_execute_control = get_optional_var\(\n"
            r"\s+'zero_point_execute_control', 'false'\n"
            r"\s*\)\.strip\(\)\.lower\(\) in \('1', 'true', 'yes'\)",
            text,
        )
        self.assertIsNotNone(match)

        ns = {"get_optional_var": lambda _name, default="": "true"}
        exec(match.group(0), ns)
        self.assertIs(ns["zero_point_execute_control"], True)

        ns = {"get_optional_var": lambda _name, default="": "false"}
        exec(match.group(0), ns)
        self.assertIs(ns["zero_point_execute_control"], False)

    def test_run_until_done_tracks_pc_progress_for_read_only_control_runs(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("pc_progress = None", text)
        self.assertIn("if (not expect_writes) and cur_writes == 0 and not sticky_vtor['captured']:", text)
        self.assertIn("pc_progress = pc_now", text)
        self.assertRegex(
            text,
            re.compile(
                r"progress_key = \(\n"
                r"\s+cur_writes,\n"
                r"\s+cur_erases,\n"
                r"\s+bool\(sticky_vtor\['captured'\]\),\n"
                r"\s+pc_progress,\n"
                r"\s+\)\n"
            ),
        )
        self.assertRegex(
            text,
            re.compile(
                r"and not sticky_pc\['captured'\]\n"
                r"\s+and progress_stall_timeout_s > 0\n"
                r"\s+and emulated_s >= progress_stall_timeout_s"
            ),
        )

    def test_run_until_done_can_stop_on_configured_pc_handoff(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn(
            "pc_handoff_slot = success_pc_slot if success_pc_slot in slot_ranges else None",
            text,
        )
        self.assertIn("and sticky_pc.get('slot') == pc_handoff_slot", text)
        self.assertIn("and not sticky_vtor['captured']", text)
        self.assertIn("reason = 'pc_captured'", text)

    def test_execute_runner_tracks_sticky_pc_slot_observation(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("console_fatal_patterns = (", text)
        self.assertIn("def _get_console_peripherals():", text)
        self.assertIn("def check_console_fatal():", text)
        self.assertIn("if uart.ContainsLineFragment(pattern):", text)
        self.assertIn("reason = 'console_fatal({})'.format(console_fatal)", text)
        self.assertIn("sticky_pc = {'value': 0, 'slot': None, 'captured': False}", text)
        self.assertIn("def capture_sticky_pc(pc_value):", text)
        self.assertIn("sticky_pc['value'] = pc", text)
        self.assertIn("sticky_pc['slot'] = sn", text)
        self.assertIn("sticky_pc['captured'] = True", text)
        self.assertIn("capture_sticky_pc(pc_now)", text)

    def test_evaluate_boot_outcome_uses_sticky_pc_as_execution_observation(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("no_boot_phase_without_vtor = (", text)
        self.assertIn("sticky_pc_slot = sticky_pc.get('slot') if sticky_pc.get('captured') else None", text)
        self.assertIn("and not no_boot_phase_without_vtor", text)
        self.assertIn("execution_observed = boot_slot is not None", text)
        self.assertIn("'pc_sticky': sticky_pc['captured']", text)
        self.assertIn("'pc_sticky_slot': sticky_pc['slot']", text)
        self.assertIn("'pc_sticky_ignored_no_boot_phase': no_boot_phase_without_vtor", text)
        self.assertIn("if not execution_observed:", text)

    def test_vtor_capture_does_not_override_a_zero_final_pc(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertNotIn("if sticky_vtor['captured'] and pc_value == 0:", text)
        self.assertNotIn("treat the VTOR jump as proof of execution attempt", text)

    def test_slow_backend_flash_reads_use_bulk_nvm_reads(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("def read_flash_bytes(start_addr, size):", text)
        self.assertIn("return read_flash_bytes(start_addr, max_len)", text)
        self.assertIn("return to_py_bytes(b['data'].Nvm.ReadBytes(rel, max_len, None))", text)
        self.assertIn("data = read_flash_bytes(slot_base, data_size)", text)

    def test_elf_symbol_loader_uses_host_data(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("'elf_symbols_b64', 'elf_symbols_file', 'ELF symbols'", text)
        self.assertNotIn("_sp.Popen([", text)


    def test_run_until_done_does_not_abort_on_write_volume_or_host_slowdown(self) -> None:
        # Write volume and host-side slowdown are diagnostics, not boot
        # outcomes. MCUboot swap/revert legitimately performs thousands of
        # writes, and instruction-skip points must still be classified from
        # VTOR/PC/fault evidence or explicit wall-budget exhaustion.
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertNotIn("enable_pathological_aborts", text)
        self.assertNotIn("write_storm(", text)
        self.assertNotIn("step_slowdown(", text)
        self.assertIn("if elapsed > wall_timeout:", text)

    def test_postmortem_evidence_separates_header_vector_and_trailer_limits(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("POSTMORTEM_MAX_RAW_BYTES = 4096", text)
        self.assertIn("postmortem_dump_trailer_bytes", text)
        self.assertIn("vector_table_offset=vector_offset", text)
        self.assertIn("'vector_table': region_dump(vector", text)
        self.assertIn("'raw_base64_truncated': len(raw_bytes) < len(region_bytes)", text)
        self.assertIn("tail_limit=POSTMORTEM_PARTITION_TAIL_BYTES", text)
        self.assertIn("'tail_provenance':", text)
        self.assertIn("'partition_tail_bytes': POSTMORTEM_PARTITION_TAIL_BYTES", text)
        self.assertEqual(text.count("'trailer': region_dump(trailer, slot_base + slot_size - trailer_len)"), 1)

    def test_postmortem_evidence_has_declared_geometry_and_generic_partitions(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("def _normalise_erase_regions(erase_regions):", text)
        self.assertIn("'geometry_source': source", text)
        self.assertIn("'geometry_approximate': bool(approximate)", text)
        self.assertIn("postmortem_layout.get('partitions', [])", text)
        self.assertIn("'partitions': partition_dump", text)
        self.assertIn("def known_erase_regions():", text)
        self.assertIn("postmortem_layout_source = 'profile_declared'", text)
        self.assertIn("postmortem_layout_source = 'modeled_backend'", text)
        self.assertIn("postmortem_layout_source if erase_regions", text)

    def test_trace_replay_normalizes_width_bearing_events(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("for raw_event in trace_data_loaded:", text)
        self.assertIn(
            "write_idx, flash_off, value, width = normalise_write_event(raw_event)",
            text,
        )
        self.assertIn("width=width,", text)

    def test_trace_replay_python_fallback_applies_two_byte_event(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        wanted = {
            "_trace_replay_read_value",
            "_trace_replay_write_value",
            "_trace_replay_keep_one_to_zero_transitions",
            "_trace_replay_build_seed",
            "_trace_replay_apply_write_fault",
            "_build_trace_replay_write_fault_snapshot",
        }
        nodes = [
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]

        class FakeFlash:
            def ReadBytes(self, _offset, _size):
                return b"\xFF" * 8

        def normalise(event):
            return int(event[0]), int(event[1]), int(event[2]), int(event[3])

        namespace = {
            "struct": struct,
            "bytearray": bytearray,
            "backend": {"data": SimpleNamespace(Flash=FakeFlash())},
            "trace_data_loaded": [(0, 0, 0x1234, 2), (1, 2, 0xABCD, 2)],
            "erase_trace_loaded": [],
            "to_py_bytes": bytes,
            "to_clr_bytes": bytes,
            "normalise_write_event": normalise,
            "completed_writes_before_cut": completed_writes_before_cut,
        }
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(PY_PATH), "exec"), namespace)
        snapshot, injected, address, writes, _word = namespace[
            "_build_trace_replay_write_fault_snapshot"
        ](0, "s", 0x08000000, 8, 4, 0xFF)
        self.assertTrue(injected)
        self.assertEqual(address, 0x08000002)
        self.assertEqual(writes, 2)
        self.assertEqual(bytes(snapshot), b"\x34\x12\x00\x00\xFF\xFF\xFF\xFF")

    def test_committed_writeback_profiles_do_not_use_trace_less_nvm_ctrl(self) -> None:
        offenders = []
        for path in sorted((ROOT / "profiles").glob("*.yaml")):
            text = path.read_text(encoding="utf-8")
            if "durability_model: writeback" in text and "flash_backend: nvm_ctrl" in text:
                offenders.append(path.name)
        self.assertEqual(offenders, [])

    def test_writeback_replay_rejects_legacy_width_without_backend_capability(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("write_trace_width_explicit", text)
        self.assertIn("reason': 'width_ambiguous_trace'", text)
        self.assertIn("_native_write_trace_is_safe()", text)

    def test_writeback_rejects_explicitly_inaccurate_write_order_backend(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("PerWriteAccurate", text)
        self.assertIn("address-diff traces cannot establish durable write order", text)

    def test_writeback_trace_preflight_runs_before_machine_reload(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("_preflight_writeback_trace()", text)
        self.assertIn("_writeback_trace_validation_result", text)
        self.assertIn("error_kind': 'writeback_trace_validation'", text)

    def test_native_writeback_capability_is_narrow_and_cached(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_native_writeback_replay_capability"
        )
        safety_calls: list[str] = []
        with tempfile.NamedTemporaryFile() as trace:
            namespace: dict[str, object] = {
                "_native_writeback_replay_eligibility": None,
                "backend": {"kind": "fast"},
                "torn_word_explicit": False,
                "writeback_capacity": lambda: 2,
                "trace_file_bin_path": trace.name,
                "erase_trace_file_path": "",
                "erase_trace_file_bin_path": "",
                "_writeback_barriers": {0x08000010},
                "_native_write_trace_is_safe": lambda: safety_calls.append("write"),
                "_native_erase_trace_is_safe": lambda: safety_calls.append("erase"),
                "ensure_trace_replay_engine": lambda: SimpleNamespace(
                    ReplayWriteback=lambda *_args: None
                ),
                "os": os,
            }
            exec(
                compile(
                    ast.Module(body=[function], type_ignores=[]),
                    str(PY_PATH),
                    "exec",
                ),
                namespace,
            )
            self.assertEqual(
                namespace["_native_writeback_replay_capability"](), (True, "")
            )
            self.assertEqual(
                namespace["_native_writeback_replay_capability"](), (True, "")
            )
        self.assertEqual(safety_calls, ["write"])

        namespace["_native_writeback_replay_eligibility"] = None
        namespace["backend"] = {"kind": "mram"}
        eligible, reason = namespace["_native_writeback_replay_capability"]()
        self.assertFalse(eligible)
        self.assertIn("not fixed-width fast flash", reason)
        self.assertEqual(safety_calls, ["write"])

    def test_native_writeback_executor_never_falls_back_after_invocation(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        wanted = {"NativeWritebackReplayError", "_native_writeback_replay"}
        nodes = [
            node
            for node in tree.body
            if (
                isinstance(node, ast.FunctionDef)
                and node.name == "_native_writeback_replay"
            )
            or (
                isinstance(node, ast.ClassDef)
                and node.name == "NativeWritebackReplayError"
            )
        ]
        self.assertEqual({node.name for node in nodes}, wanted)

        class FakeArray:
            @staticmethod
            def CreateInstance(_kind: object, length: int) -> list[int | None]:
                return [None] * length

        class Engine:
            LastFaultEncountered = True
            LastFaultAddress = 0x08000008
            LastWritebackDiscarded = 2

            def __init__(self) -> None:
                self.calls = 0

            def ReplayWriteback(self, *_args: object) -> int:
                self.calls += 1
                return 7

        fake_system = SimpleNamespace(Array=FakeArray, UInt32=int)
        previous_system = sys.modules.get("System")
        sys.modules["System"] = fake_system
        try:
            engine = Engine()
            namespace: dict[str, object] = {
                "_native_writeback_replay_capability": lambda: (True, ""),
                "_writeback_barriers": set(),
                "ensure_trace_replay_engine": lambda: engine,
                "trace_file_bin_path": "write.bin",
                "erase_trace_file_path": "",
                "erase_trace_file_bin_path": "",
                "writeback_capacity": lambda: 2,
                "writeback_erase_flushes": False,
                "_runtime_erase_fill_byte": lambda: 0xFF,
                "completed_writes_before_cut": completed_writes_before_cut,
                "log": lambda _message: None,
            }
            exec(
                compile(
                    ast.Module(body=nodes, type_ignores=[]),
                    str(PY_PATH),
                    "exec",
                ),
                namespace,
            )
            self.assertIsNone(namespace["_native_writeback_replay"](-1, 16))
            result = namespace["_native_writeback_replay"](8, 16)
            self.assertEqual(
                result,
                {
                    "writes_applied": 7,
                    "fault_injected": True,
                    "fault_address": 0x08000008,
                    "discarded": 2,
                },
            )
            self.assertEqual(engine.calls, 1)

            class BrokenEvidenceEngine(Engine):
                @property
                def LastFaultEncountered(self) -> bool:
                    raise RuntimeError("evidence unavailable")

            broken = BrokenEvidenceEngine()
            namespace["ensure_trace_replay_engine"] = lambda: broken
            with self.assertRaisesRegex(
                namespace["NativeWritebackReplayError"], "evidence unavailable"
            ):
                namespace["_native_writeback_replay"](8, 16)
            self.assertEqual(broken.calls, 1)
        finally:
            if previous_system is None:
                del sys.modules["System"]
            else:
                sys.modules["System"] = previous_system

    def test_native_writeback_failure_row_is_explicit_infrastructure(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_native_writeback_replay_failure_result"
        )
        namespace: dict[str, object] = {}
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )
        result = namespace["_native_writeback_replay_failure_result"](
            17, "w", "target write failed"
        )
        self.assertTrue(result["infrastructure_error"])
        self.assertEqual(result["boot_outcome"], "infra_error")
        self.assertEqual(result["error_kind"], "native_writeback_replay")
        self.assertEqual(
            result["signals"]["trace_replay_mode"], "native_writeback_failed"
        )
        self.assertEqual(
            result["writeback_snapshot_reconstruction"]["status"], "disabled"
        )

    def test_writeback_control_dispatch_runs_without_replay_provenance(self) -> None:
        """A clean control must reach execute mode even when writeback is on."""
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        wanted = {
            "_is_clean_control_fault_point",
            "_writeback_preflight_needed",
            "_writeback_fault_path_is_unsupported",
            "_dispatch_fault_point",
        }
        functions = [
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in wanted
        ]
        self.assertEqual({node.name for node in functions}, wanted)

        preflight_calls = []
        unsupported_calls = []

        def should_not_preflight():
            preflight_calls.append(True)
            raise AssertionError("clean control requested writeback replay")

        def clean_execute(fault_at, fault_type="w"):
            return {
                "fault_at": fault_at,
                "fault_type": fault_type,
                "fault_injected": False,
            }

        def clean_state(fault_at):
            return {
                "fault_at": fault_at,
                "fault_type": "state-control",
                "fault_injected": False,
            }

        def unsupported_result(fault_at, fault_type):
            unsupported_calls.append((fault_at, fault_type))
            return {
                "fault_at": fault_at,
                "fault_type": fault_type,
                "fault_class": "infrastructure_error",
            }

        writeback_enabled = [True]
        namespace = {
            "run_execute_fault": clean_execute,
            "writeback_active": lambda: writeback_enabled[0],
            "is_unsupported_writeback_fault_type": lambda _fault_type: True,
            "_writeback_unsupported_fault_result": unsupported_result,
            "_preflight_writeback_trace": should_not_preflight,
            "_base_fault_type_code": lambda fault_type: fault_type,
            "_EXECUTE_ONLY_FAULT_TYPES": frozenset(),
            "run_trace_replay_fault": object(),
            "run_state_fault": clean_state,
        }
        exec(
            compile(
                ast.Module(body=functions, type_ignores=[]),
                str(PY_PATH),
                "exec",
            ),
            namespace,
        )

        self.assertFalse(namespace["_writeback_preflight_needed"]([-1]))
        self.assertTrue(namespace["_writeback_preflight_needed"]([-1, 0]))
        self.assertFalse(
            namespace["_writeback_fault_path_is_unsupported"](-1, "control")
        )
        self.assertTrue(
            namespace["_writeback_fault_path_is_unsupported"](0, "control")
        )

        result = namespace["_dispatch_fault_point"](
            -1, "w", namespace["run_trace_replay_fault"]
        )

        self.assertEqual(result["fault_at"], -1)
        self.assertEqual(result["fault_type"], "control")
        self.assertFalse(result["fault_injected"])
        self.assertEqual(preflight_calls, [])

        writeback_enabled[0] = False
        state_result = namespace["_dispatch_fault_point"](
            -1, "w", namespace["run_state_fault"]
        )
        self.assertEqual(state_result["fault_type"], "state-control")
        writeback_enabled[0] = True

        rejected = namespace["_dispatch_fault_point"](
            0, "control", namespace["run_trace_replay_fault"]
        )
        self.assertEqual(rejected["fault_class"], "infrastructure_error")
        self.assertEqual(unsupported_calls, [(0, "control")])

    def test_writeback_execute_loads_both_traces_and_fails_closed(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("load_erase_trace_data(erase_trace_file_path)", text)
        self.assertIn("reason': 'malformed_write_trace:", text)
        self.assertIn("reason': 'malformed_erase_trace:", text)
        self.assertIn("reason': 'empty_write_trace'", text)

    def test_writeback_reconstruction_is_required_only_for_injected_power_loss(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("bool(fault_injected) and (", text)
        self.assertIn("_base_fault_type_code(fault_type) in ('w', 'e', 'a')", text)
        self.assertIn("'status': 'not_required'", text)

    def test_calibration_export_preserves_width_column_and_legacy_records(self) -> None:
        import io
        from writeback_reconstruction import (
            decode_write_trace_rows, export_write_trace, parse_write_trace_record,
        )
        cases = (
            (['1:4:17', '2:8:34'], [None, None], ['write', 'write']),
            (['1:4:17:1', '2:8:34:4:0x20000012'], [1, 4], ['write', 'write']),
            (['store:0:0:4:268435475:4:0x20000008',
              '1:4:268435477:4:0x20000012'], [4, 4], ['store', 'write']),
        )
        for records, widths, kinds in cases:
            with self.subTest(records=records):
                events = [parse_write_trace_record(record) for record in records]
                stream = io.StringIO()
                export_write_trace(stream, events)
                rows = list(decode_write_trace_rows(io.StringIO(stream.getvalue())))
                self.assertEqual([row.get('width') for row in rows], widths)
                self.assertEqual([row.get('kind', 'write') for row in rows], kinds)
                self.assertEqual([row['value'] for row in rows], [event[2] for event in events])
                self.assertEqual([row['flash_offset'] for row in rows], [event[1] for event in events])

    def test_native_replay_validates_write_provenance_alignment_and_order(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("_native_write_trace_is_safe()", text)
        self.assertIn("native write trace binary does not match its CSV companion", text)
        self.assertIn("flash_offset % 4 != 0", text)
        self.assertIn("write_index <= previous_index", text)

    def test_write_trace_csv_rejects_ambiguous_or_malformed_headers(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "load_trace_data"
        )
        namespace = {}
        exec(
            compile(ast.Module(body=[function], type_ignores=[]), str(PY_PATH), "exec"),
            namespace,
        )
        load_trace_data = namespace["load_trace_data"]

        rejected = (
            "write_index,flash_offset,value,width,write_width\n1,0,1,4,2\n",
            "write_index,flash_offset,value,width,width\n1,0,1,4,4\n",
            "write_index,flash_offset,width\n1,0,4\n",
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trace.csv"
            for contents in rejected:
                with self.subTest(header=contents.splitlines()[0]):
                    path.write_text(contents, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_trace_data(path)

            path.write_text(
                "write_index,flash_offset,value,write_width\n1,2,4660,2\n",
                encoding="utf-8",
            )
            self.assertEqual(load_trace_data(path), [(1, 2, 4660, 2)])

    def test_load_trace_data_accepts_unsigned_32_bit_values(self) -> None:
        source = PY_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source)
        function = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "load_trace_data"
        )
        namespace: dict[str, object] = {}
        exec(
            compile(
                ast.Module(body=[function], type_ignores=[]), str(PY_PATH), "exec"
            ),
            namespace,
        )
        load_trace_data = namespace["load_trace_data"]

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "trace.csv"
            path.write_text(
                "write_index,flash_offset,value,width\n"
                "1,966632,4294967041,4\n",
                encoding="utf-8",
            )
            self.assertEqual(load_trace_data(path), [(1, 966632, 0xFFFFFF01, 4)])

    def test_native_replay_validates_erase_provenance_and_falls_back(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("_native_erase_trace_is_safe()", text)
        self.assertIn("not _os_native.path.exists(erase_trace_file_bin_path)", text)
        self.assertIn("require_monotonic=True", text)
        self.assertIn("require_replay_metadata=True", text)

    def test_erase_trace_csv_rejects_malformed_headers(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "load_erase_trace_data"
        )
        namespace = {"_validated_erase_trace": lambda entries: entries}
        exec(
            compile(ast.Module(body=[function], type_ignores=[]), str(PY_PATH), "exec"),
            namespace,
        )
        load_erase_trace_data = namespace["load_erase_trace_data"]

        rejected = (
            "",
            "erase_index,flash_offset,flash_offset\n1,0,0\n",
            "erase_index,flash_offset,extra\n1,0,x\n",
            "erase_index,flash_offset\n1,0\n",
            "erase_index,flash_offset,writes_at_this_point,erase_size\n1,0,,4096\n",
            "erase_index,flash_offset,writes_at_this_point,erase_size\n1,0,2,0\n",
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "erase.csv"
            for contents in rejected:
                with self.subTest(header=contents.splitlines()[0] if contents else "empty"):
                    path.write_text(contents, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_erase_trace_data(path, require_replay_metadata=True)

            path.write_text(
                "erase_index,flash_offset,writes_at_this_point,erase_size\n"
                "1,0,2,4096\n",
                encoding="utf-8",
            )
            self.assertEqual(
                load_erase_trace_data(path, require_replay_metadata=True),
                [(0, 2, 4096)],
            )

    def test_non_writeback_erase_loader_preserves_legacy_missing_index(self) -> None:
        tree = ast.parse(PY_PATH.read_text(encoding="utf-8"))
        function = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "load_erase_trace_data"
        )
        namespace = {"_validated_erase_trace": lambda entries: entries}
        exec(
            compile(ast.Module(body=[function], type_ignores=[]), str(PY_PATH), "exec"),
            namespace,
        )
        load_erase_trace_data = namespace["load_erase_trace_data"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy-erase.csv"
            path.write_text(
                "flash_offset,writes_at_this_point,erase_size\n0,0,0\n",
                encoding="utf-8",
            )
            self.assertEqual(load_erase_trace_data(path), [(0, 0, 0)])
            with self.assertRaises(ValueError):
                load_erase_trace_data(path, require_replay_metadata=True)

            path.write_text(
                "flash_offset,writes_at_this_point,erase_size\n0,0,4096\n",
                encoding="utf-8",
            )
            self.assertEqual(
                load_erase_trace_data(path, require_replay_metadata=True),
                [(0, 0, 4096)],
            )

    def test_write_trace_map_rejects_exact_flash_end_offset(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        tree = ast.parse(text)
        function = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "parse_write_trace_map"
        )
        namespace = {
            "flash_geometry": lambda: (0x08000000, 16),
            "parse_write_trace_record": lambda line: tuple(
                int(part) for part in line.split(":")
            ),
            "fmt_u32": lambda value: "0x{:08X}".format(value),
        }
        exec(
            compile(ast.Module(body=[function], type_ignores=[]), str(PY_PATH), "exec"),
            namespace,
        )
        with self.assertRaises(ValueError):
            namespace["parse_write_trace_map"]("1:16:1")

    def test_write_trace_map_preserves_quadword_value(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        tree = ast.parse(text)
        function = next(
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "parse_write_trace_map"
        )
        namespace = {
            "flash_geometry": lambda: (0x10100000, 0x1000),
            "parse_write_trace_record": lambda line: tuple(
                int(part) for part in line.split(":")
            ),
            "fmt_u32": lambda value: "0x{:08X}".format(value & 0xFFFFFFFF),
        }
        exec(
            compile(ast.Module(body=[function], type_ignores=[]), str(PY_PATH), "exec"),
            namespace,
        )

        trace = namespace["parse_write_trace_map"](
            "1:256:6075997274826165297:8"
        )
        self.assertEqual(trace[1]["value"], "0x5452475456414C31")

    def test_mram_erase_validation_uses_declared_page_for_missing_size(self):
        _, ns, _ = mram_page_runtime(0x2000)
        with self.assertRaises(ValueError):
            ns['_validated_erase_trace']([(0x3000, 0, 0)])

    def test_mram_replay_missing_erase_size_uses_declared_page(self):
        _, ns, _ = mram_page_runtime()
        ns['trace_data_loaded'] = [(1, 4096, 1, 8)]
        ns['erase_trace_loaded'] = [(0, 0, 0)]
        base, size, page, fill = ns['_replay_storage_geometry']()
        result = ns['_build_trace_replay_write_fault_snapshot'](0, 'r', base, size, page, fill)
        self.assertEqual(bytes(result[0][:4096]), b'\x00' * 4096)

    def test_mram_replay_late_corruption_uses_declared_page_scope(self):
        _, ns, image = mram_page_runtime()
        ns['_trace_replay_apply_write_fault'](image, 256, 0xFFFFFFFFFFFFFFFF,
            'l', 1, 0, ns['_replay_storage_geometry']()[2], width=8)
        changed = [i for i, value in enumerate(image) if value != 0xFF]
        self.assertTrue(any(i < 256 or i >= 264 for i in changed), changed)
        self.assertTrue(all(i < 4096 for i in changed), changed)

    def test_python_replay_rejects_out_of_bounds_erase_events(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("trace erase event is outside the replay image", text)
        self.assertIn("_validated_erase_trace(entries)", text)

    def test_trace_capable_backends_emit_explicit_widths(self) -> None:
        expected = {
            "STM32F1FlashController.cs": True,
            "STM32F4FastFlash.cs": True,
            "STM32F4FlashController.cs": True,
            "STM32H7FastFlash.cs": True,
            "STM32H7FlashController.cs": True,
            "STM32L4FlashController.cs": True,
            "NRF52NVMC.cs": True,
            "An521NvmInterceptor.cs": True,
            "CFIFlash.cs": True,
            "SPINORFlash.cs": True,
            "I2CEEPROM.cs": True,
        }
        for name, value in expected.items():
            text = (ROOT / "peripherals" / name).read_text(encoding="utf-8")
            self.assertIn(
                "WriteTraceWidthExplicit => {};".format(str(value).lower()),
                text,
                name,
            )

    def test_legacy_trace_width_is_a_separate_capability(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("getattr(backend_obj, 'LegacyWriteTraceWidth', 0)", text)
        self.assertIn("backend.get('legacy_write_trace_width', 0)", text)
        cfi = (ROOT / "peripherals" / "CFIFlash.cs").read_text(encoding="utf-8")
        self.assertIn("public int LegacyWriteTraceWidth => 4;", cfi)
        self.assertIn('string.Format("{0},{1},{2},4"', cfi)

    def test_writeback_capacity_supports_flashsize_and_size_backends(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertIn("for property_name in ('FlashSize', 'Size'):", text)
        self.assertIn("getattr(backend['data'], property_name)", text)

    def test_no_boot_zero_write_counter_increments_once_per_loop(self) -> None:
        text = PY_PATH.read_text(encoding="utf-8")
        self.assertEqual(text.count("no_boot_zero_write_count += 1"), 1)


if __name__ == "__main__":
    unittest.main()

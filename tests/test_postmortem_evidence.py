#!/usr/bin/env python3
"""Pure tests for bounded postmortem evidence helpers."""

from __future__ import annotations

import ast
import json
import struct
import sys
import unittest
from types import SimpleNamespace
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "scripts" / "run_runtime_fault_sweep.py"


def _load_helpers():
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"))
    wanted = {
        "to_py_bytes",
        "_postmortem_erase_fill",
        "_postmortem_erase_fill_regions",
        "_postmortem_flag_state",
        "decode_trailer_flags",
        "build_slot_partition_dump",
        "build_postmortem_partition_dump",
        "_postmortem_append_run",
        "region_dump",
        "streamed_region_dump",
        "evaluate_slot_header",
        "_normalise_erase_regions",
        "summarize_slot_sectors",
    }
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and (node.name in wanted or node.name.startswith("_postmortem_"))]
    nodes += [
        node for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "POSTMORTEM_MAX_SECTOR_ENTRIES"
                for target in node.targets)
    ]
    namespace = {
        "struct": struct,
        "memory_erase_fill": None,
        "backend": {"kind": "fast", "data": SimpleNamespace(EraseFill=0xFF)},
        "sram_start": 0x20000000,
        "sram_end": 0x20040000,
        "fmt_u32": lambda value: "0x{:08X}".format(int(value) & 0xFFFFFFFF),
        "fmt_u8": lambda value: "0x{:02X}".format(int(value) & 0xFF),
        "POSTMORTEM_MAX_RAW_BYTES": 4096,
        "POSTMORTEM_MAX_PREVIEW_BYTES": 512,
        "POSTMORTEM_MAX_BYTE_RUNS": 32,
        "POSTMORTEM_PARTITION_CHUNK_BYTES": 65536,
        "POSTMORTEM_PARTITION_TAIL_BYTES": 512,
        "base64": __import__("base64"),
        "hashlib": __import__("hashlib"),
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(RUNTIME), "exec"), namespace)
    return namespace


def _runtime_steps(operation):
    """Count interpreted runtime lines rather than elapsed time."""
    steps = [0]
    previous = sys.gettrace()

    def trace(frame, event, arg):
        if frame.f_code.co_filename != str(RUNTIME):
            return None
        if event == "line":
            steps[0] += 1
        return trace

    try:
        sys.settrace(trace)
        result = operation()
    finally:
        sys.settrace(previous)
    return result, steps[0]


def _expand_sector_runs(summary):
    sectors = []
    for run in summary["runs"]:
        assert run["size"] == run["count"] * run["sector_size"]
        for index in range(run["count"]):
            delta = index * run["sector_size"]
            sectors.append({
                "index": run["first_index"] + index,
                "address": "0x{:08X}".format((int(run["address"], 16) + delta) & 0xFFFFFFFF),
                "offset": run["offset"] + delta,
                "size": run["sector_size"],
                "declared_sector_size": run["declared_sector_size"],
                "geometry_source": run["geometry_source"],
                "all_erased": run["all_erased"],
            })
    return sectors


def _expected_sector_map(data, base, geometry):
    return [
        {
            "index": index,
            "address": "0x{:08X}".format(base + offset),
            "offset": offset,
            "size": size,
            "declared_sector_size": declared_size,
            "geometry_source": source,
            "all_erased": data[offset:offset + size] == b"\xff" * size,
        }
        for index, (offset, size, declared_size, source) in enumerate(geometry)
    ]


class CountingEraseMemory:
    def __init__(self, fill, companion=None):
        self.fill = fill
        self.companion = companion
        self.erase_reads = 0
        self.companion_reads = 0

    @property
    def EraseFill(self):
        self.erase_reads += 1
        return self.fill

    @property
    def CompanionNvmc(self):
        self.companion_reads += 1
        return self.companion


class PostmortemEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.helpers = _load_helpers()

    def slot_dump(self, data, erase_fill, base=0x08000000):
        self.helpers.update({
            "backend": {"kind": "mram", "data": SimpleNamespace(EraseFill=erase_fill)},
            "effective_page_size": lambda: 4096,
            "postmortem_dump_header_bytes": 4096,
            "postmortem_dump_trailer_bytes": 4096,
            "success_vector_offset": 0,
            "postmortem_layout": {},
            "postmortem_layout_source": "fallback_page_size",
            "slot_ranges": {"exec": (base, base + len(data))},
        })
        self.helpers["read_flash_span"] = lambda address, size, snapshot_bytes=None: data[
            address - base:address - base + size
        ]
        return self.helpers["build_postmortem_partition_dump"]()["slots"]["exec"]

    def test_blank_zero_erased_region_and_slot_are_erased(self):
        data = bytes(8192)
        slot = self.slot_dump(data, 0)
        region = self.helpers["region_dump"](data, 0x08000000)
        for evidence in (region, slot["header"], slot["trailer"]):
            self.assertTrue(evidence["all_erased"])
            self.assertEqual(evidence["non_erased_count"], 0)
            self.assertEqual(evidence.get("non_erased_runs", []), [])
        self.assertEqual(slot["sector_summary"]["all_erased_count"], 2)
        self.assertEqual(self.helpers["build_postmortem_partition_dump"]()["erase_fill"], "0x00")

    def test_zero_erased_slot_reports_data_then_erased_sectors(self):
        slot = self.slot_dump(b"\xff" * 4096 + bytes(4096), 0)
        self.assertFalse(slot["header"]["all_erased"])
        self.assertEqual(slot["header"]["non_erased_count"], 4096)
        self.assertTrue(slot["trailer"]["all_erased"])
        summary = slot["sector_summary"]
        self.assertEqual(summary["all_erased_count"], 1)
        self.assertEqual(summary["non_erased_count"], 1)
        self.assertEqual([run["all_erased"] for run in summary["runs"]], [False, True])

    def test_blank_ff_erased_region_and_slot_preserve_byte_results(self):
        data = b"\xff" * 8192
        slot = self.slot_dump(data, 255)
        region = self.helpers["region_dump"](data, 0x08000000)
        for evidence in (region, slot["header"], slot["trailer"]):
            self.assertTrue(evidence["all_erased"])
            self.assertEqual(evidence["non_erased_count"], 0)
            self.assertEqual(evidence.get("non_erased_runs", []), [])
        self.assertEqual(slot["sector_summary"]["all_erased_count"], 2)

    def test_ff_erased_slot_preserves_data_then_erased_sector_results(self):
        slot = self.slot_dump(bytes(4096) + b"\xff" * 4096, 255)
        self.assertFalse(slot["header"]["all_erased"])
        self.assertEqual(slot["header"]["non_erased_count"], 4096)
        self.assertTrue(slot["trailer"]["all_erased"])
        self.assertEqual([run["all_erased"] for run in slot["sector_summary"]["runs"]], [False, True])

    def test_zero_erased_trailer_uses_device_fill_and_single_flag_bytes(self):
        self.slot_dump(bytes(8192), 0)
        trailer = bytearray(64)
        decode = self.helpers["decode_trailer_flags"]
        blank = decode(0x08000000, 8192, trailer)
        self.assertEqual(blank["status_non_erased_count"], 0)
        self.assertEqual(blank.get("status_non_erased_runs", []), [])
        self.assertEqual(blank["copy_done_state"], "unset")
        self.assertEqual(blank["image_ok_state"], "unset")
        trailer[1] = 255
        trailer[-32] = 1
        trailer[-31] = 255  # Flag padding does not determine the flag state.
        trailer[-24] = 255
        result = decode(0x08000000, 8192, trailer)
        self.assertEqual(result["status_non_erased_count"], 1)
        self.assertEqual(result["copy_done_state"], "set")
        self.assertEqual(result["image_ok_state"], "bad")

    def test_streamed_partition_uses_zero_erase_value_across_chunks(self):
        self.slot_dump(bytes(8192), 0)
        self.helpers["read_flash_span"] = lambda address, size, snapshot_bytes=None: bytes(size)
        result = self.helpers["streamed_region_dump"](0x08000000, 8192, chunk_size=1024)
        self.assertTrue(result["all_erased"])
        self.assertEqual(result["non_erased_count"], 0)
        self.assertEqual(result.get("non_erased_runs", []), [])

    def test_erased_sector_scan_uses_native_block_comparison(self):
        size = 1048576
        result, steps = _runtime_steps(lambda: self.helpers["summarize_slot_sectors"](
            b"\xff" * size, 4096))
        self.assertEqual(result["all_erased_count"], 256)
        self.assertLess(steps, size // 8)

    def test_streamed_erased_partition_counts_bytes_natively(self):
        size = 1048576
        self.helpers["read_flash_span"] = lambda address, count, snapshot_bytes=None: b"\xff" * count
        result, steps = _runtime_steps(lambda: self.helpers["streamed_region_dump"](
            0x08000000, size))
        self.assertTrue(result["read_complete"])
        self.assertEqual(result["non_erased_count"], 0)
        self.assertLess(steps, size // 8)

    def test_string_normalization_uses_native_byte_conversion(self):
        size = 1048576
        result, steps = _runtime_steps(lambda: self.helpers["to_py_bytes"]("\xff" * size))
        self.assertEqual(result, bytearray(b"\xff" * size))
        self.assertLess(steps, size // 8)
        self.assertEqual(self.helpers["to_py_bytes"]("\u0100"), bytearray([0]))

    def test_region_dump_reads_model_erase_value_once_for_large_window(self):
        model = CountingEraseMemory(255)
        self.helpers["backend"]["data"] = model
        result = self.helpers["region_dump"](b"\xff" * 16384, 0x08000000)
        self.assertEqual(model.erase_reads, 1)
        self.assertEqual(model.companion_reads, 1)
        self.assertTrue(result["all_erased"])

    def test_sector_summary_reads_model_erase_value_once_for_large_slot(self):
        model = CountingEraseMemory(255)
        self.helpers["backend"]["data"] = model
        result = self.helpers["summarize_slot_sectors"](b"\xff" * 1048576, 4096)
        self.assertEqual(model.erase_reads, 1)
        self.assertEqual(model.companion_reads, 1)
        self.assertEqual(result["all_erased_count"], 256)

    def test_streamed_partition_reads_model_erase_value_once_across_chunks(self):
        model = CountingEraseMemory(255)
        self.helpers["backend"]["data"] = model
        self.helpers["read_flash_span"] = lambda address, size, snapshot_bytes=None: b"\xff" * size
        result = self.helpers["streamed_region_dump"](0x08000000, 1048576)
        self.assertEqual(model.erase_reads, 1)
        self.assertEqual(model.companion_reads, 1)
        self.assertTrue(result["all_erased"])

    def test_trailer_status_and_flags_share_one_model_erase_read(self):
        model = CountingEraseMemory(255)
        self.helpers["backend"]["data"] = model
        result = self.helpers["decode_trailer_flags"](0x08000000, 16384, b"\xff" * 16384)
        self.assertEqual(model.erase_reads, 1)
        self.assertEqual(model.companion_reads, 1)
        self.assertEqual(result["status_non_erased_count"], 0)
        self.assertEqual(result["copy_done_state"], "unset")
        self.assertEqual(result["image_ok_state"], "unset")

    def test_dump_erase_source_prefers_model_over_profile_and_padding(self):
        self.slot_dump(bytes(8192), 0)
        self.helpers.update(memory_erase_fill=165, image_pad_byte=204)
        dump = self.helpers["build_postmortem_partition_dump"]()
        self.assertEqual(dump["erase_fill"], "0x00")
        self.assertEqual(dump["erase_fill_source"], "model")
        self.assertTrue(dump["slots"]["exec"]["header"]["all_erased"])

    def test_dump_erase_source_uses_profile_when_model_exposes_no_value(self):
        self.slot_dump(b"\xa5" * 8192, 0)
        self.helpers["backend"]["data"] = SimpleNamespace()
        self.helpers.update(memory_erase_fill=165, image_pad_byte=204)
        dump = self.helpers["build_postmortem_partition_dump"]()
        self.assertEqual(dump["erase_fill"], "0xA5")
        self.assertEqual(dump["erase_fill_source"], "profile")
        self.assertTrue(dump["slots"]["exec"]["header"]["all_erased"])

    def test_dump_erase_source_uses_backend_default_without_model_or_profile(self):
        for kind, fill in (("mram", 0), ("fast", 255)):
            self.slot_dump(bytes([fill]) * 8192, fill)
            self.helpers["backend"] = {"kind": kind, "data": SimpleNamespace()}
            self.helpers.update(memory_erase_fill=None, image_pad_byte=165)
            dump = self.helpers["build_postmortem_partition_dump"]()
            self.assertEqual(dump["erase_fill"], "0x{:02X}".format(fill))
            self.assertEqual(dump["erase_fill_source"], "backend_default")
            self.assertTrue(dump["slots"]["exec"]["header"]["all_erased"])

    def test_combined_ranges_cache_both_models_across_windows_sectors_and_status(self):
        base = 0x08000000
        companion = CountingEraseMemory(0)
        companion.FlashBaseAddress, companion.FlashSize = base + 16, 32
        model = CountingEraseMemory(255, companion)
        self.helpers["backend"]["data"] = model
        data = bytearray(b"\xff" * 16 + bytes(32) + b"\xff" * 16)
        for populated in (False, True):
            if populated:
                data[0], data[16] = 0, 255
            self.helpers["read_flash_span"] = lambda address, size, snapshot_bytes=None: data[
                address - base:address - base + size]
            operations = [
                lambda: self.helpers["region_dump"](data, base),
                lambda: self.helpers["streamed_region_dump"](base, len(data), chunk_size=7),
                lambda: self.helpers["summarize_slot_sectors"](data, 64, slot_base=base),
                lambda: self.helpers["decode_trailer_flags"](base, len(data), data),
            ]
            for index, operation in enumerate(operations):
                model.erase_reads = model.companion_reads = companion.erase_reads = 0
                result = operation()
                self.assertEqual(model.erase_reads, 1)
                self.assertEqual(model.companion_reads, 1)
                self.assertEqual(companion.erase_reads, 1)
                if index == 2:
                    self.assertEqual(result["all_erased_count"], 0 if populated else 1)
                elif index == 3:
                    self.assertEqual(result["status_non_erased_count"], 2 if populated else 0)
                    self.assertEqual(result["copy_done_state"], "unset")
                    self.assertEqual(result["image_ok_state"], "unset")
                else:
                    self.assertEqual(result["non_erased_count"], 2 if populated else 0)
                    self.assertEqual(result["all_erased"], not populated)

    def test_erase_segments_clip_both_internal_flash_boundaries(self):
        base = 0x08000000
        self.helpers["backend"]["data"] = SimpleNamespace(
            EraseFill=255, CompanionNvmc=SimpleNamespace(
                EraseFill=0, FlashBaseAddress=base + 16, FlashSize=32))
        segments = self.helpers["_postmortem_erase_segments"]
        self.assertEqual(segments(base, 64), [
            (base, base + 16, 255), (base + 16, base + 48, 0),
            (base + 48, base + 64, 255)])
        self.assertEqual(segments(base + 20, 8), [(base + 20, base + 28, 0)])
        self.assertEqual(segments(base + 48, 16), [(base + 48, base + 64, 255)])
        self.assertEqual(segments(base, 0), [])

    def test_combined_memory_evidence_uses_each_models_erase_value(self):
        self.slot_dump(bytes(8192), 0)
        base = 0x08000000
        self.helpers["backend"] = {"kind": "fast", "data": SimpleNamespace(
            EraseFill=255, CompanionNvmc=SimpleNamespace(
                FlashBaseAddress=base, FlashSize=4096, EraseFill=0,
            ),
        )}
        data = bytes(4096) + b"\xff" * 4096
        region = self.helpers["region_dump"](data, base)
        self.assertTrue(region["all_erased"])
        self.assertEqual(region["non_erased_count"], 0)
        summary = self.helpers["summarize_slot_sectors"](data, 8192, slot_base=base)
        self.assertEqual(summary["all_erased_count"], 1)
        dump = self.helpers["build_postmortem_partition_dump"]()
        self.assertEqual(dump["erase_fill"], "0xFF")
        self.assertEqual(dump["erase_fill_regions"], [
            {"base": "0x08000000", "size": 4096, "erase_fill": "0x00",
             "erase_fill_source": "model"},
        ])

    def test_vector_evaluation_uses_configured_offset(self):
        evaluate = self.helpers["evaluate_slot_header"]
        vector = struct.pack("<II", 0x20001000, 0x08001001)
        result = evaluate(0x08000000, 0x20000, vector, vector_table_offset=0x200)
        self.assertTrue(result["valid"])
        self.assertEqual(result["vector_table_offset"], 0x200)
        self.assertEqual(result["vector_table_address"], "0x08000200")

    def test_complete_window_stores_bytes_only_in_raw_base64(self):
        data = bytes(range(256)) * 16
        dump = self.helpers["region_dump"](data, 0x08000000)
        self.assertEqual(__import__("base64").b64decode(dump["raw_base64"]), data)
        self.assertEqual(dump["non_erased_count"], 4096 - 16)
        self.assertFalse(dump["raw_base64_truncated"])
        self.assertFalse(any(isinstance(value, list) for value in dump.values()))
        self.assertNotIn("non_erased_preview", dump)
        self.assertNotIn("non_ff_preview", dump)

    def test_large_window_retains_bounded_runs_beyond_raw_with_exact_count(self):
        data = b"\x12" * 4096 + b"\xff" * 3 + b"\x34" * 600
        dump = self.helpers["region_dump"](data, 0x08000000)
        self.assertEqual(dump["non_erased_count"], 4696)
        self.assertEqual(dump["non_erased_runs"], [{"offset": 4099, "hex": "34" * 512}])
        self.assertTrue(dump["non_erased_runs_truncated"])
        self.assertEqual(__import__("base64").b64decode(dump["raw_base64"]), data[:4096])

    def test_sparse_window_runs_cap_entries_and_preserve_exact_count(self):
        data = b"\xff" * 4096 + b"\xff\x12" * 40
        dump = self.helpers["region_dump"](data, 0)
        self.assertEqual(dump["non_erased_count"], 40)
        self.assertEqual(len(dump["non_erased_runs"]), 32)
        self.assertEqual(dump["non_erased_runs"][-1], {"offset": 4159, "hex": "12"})
        self.assertTrue(dump["non_erased_runs_truncated"])

    def test_large_trailer_keeps_status_beyond_raw_in_one_run_sample(self):
        data = bytearray(b"\xff" * 8192)
        data[4099:4103] = b"\x01\x02\x03\x04"
        slot = self.slot_dump(data, 255)
        self.helpers["postmortem_dump_trailer_bytes"] = len(data)
        slot = self.helpers["build_slot_partition_dump"]("exec", 0x08000000, len(data))
        self.assertEqual(slot["trailer"]["non_erased_runs"], [{"offset": 4099, "hex": "01020304"}])
        self.assertFalse(slot["trailer"]["non_erased_runs_truncated"])
        self.assertEqual(slot["trailer_flags"]["status_non_erased_count"], 4)
        self.assertFalse(any(isinstance(v, list) for k, v in slot["trailer_flags"].items() if k != "magic"))
        self.assertNotIn("status_non_erased_preview", slot["trailer_flags"])

    def test_data_filled_slot_dump_stays_within_documented_size_limit(self):
        slot = self.slot_dump(b"\x12" * 65536, 255)
        self.helpers["postmortem_dump_header_bytes"] = 16384
        self.helpers["postmortem_dump_trailer_bytes"] = 16384
        slot = self.helpers["build_slot_partition_dump"]("exec", 0x08000000, 65536)
        self.assertLess(len(json.dumps(slot, sort_keys=True).encode()), 160 * 1024)
        self.assertEqual(slot["header"]["non_erased_count"], 16384)
        self.assertEqual(slot["trailer"]["non_erased_count"], 16384)
        self.assertNotIn("non_erased_preview", slot["header"])
        self.assertNotIn("status_non_erased_preview", slot["trailer_flags"])

    def test_slot_size_limit_includes_maximum_sector_and_byte_runs(self):
        data = (b"\x12\xff" * 512) + b"\x12" * 64512
        self.slot_dump(data, 255)
        self.helpers["effective_page_size"] = lambda: 1
        self.helpers["postmortem_dump_header_bytes"] = 16384
        self.helpers["postmortem_dump_trailer_bytes"] = 16384
        slot = self.helpers["build_slot_partition_dump"]("exec", 0x08000000, len(data))
        self.assertEqual(len(slot["sector_summary"]["runs"]), 512)
        self.assertTrue(slot["sector_summary"]["runs_truncated"])
        self.assertLess(len(json.dumps(slot, sort_keys=True).encode()), 160 * 1024)
        self.assertNotIn("status_non_erased_preview", slot["trailer_flags"])

    def test_streamed_evidence_uses_disjoint_raw_runs_and_suffix(self):
        data = bytes(range(254)) * 24
        self.slot_dump(data, 255)
        dump = self.helpers["streamed_region_dump"](0x08000000, len(data), chunk_size=73)
        self.assertEqual(dump["non_erased_count"], len(data))
        self.assertEqual(__import__("base64").b64decode(dump["raw_base64"]), data[:4096])
        self.assertEqual(dump["non_erased_runs"], [{"offset": 4096, "hex": data[4096:4608].hex()}])
        self.assertTrue(dump["non_erased_runs_truncated"])
        self.assertEqual(bytes.fromhex(dump["tail_hex"]), data[-512:])
        self.assertEqual(dump["tail_offset"], len(data) - 512)
        self.assertNotIn("tail_base64", dump)
        self.assertNotIn("non_erased_preview", dump)

    def test_streamed_short_read_clips_preview_and_suffix_overlap(self):
        data = b"\x12" * 400
        self.slot_dump(data, 255)
        dump = self.helpers["streamed_region_dump"](
            0x08000000, 800, raw_limit=100, tail_limit=200, chunk_size=700,
        )
        self.assertFalse(dump["read_complete"])
        self.assertIsNone(dump["sha256"])
        self.assertEqual(dump["non_erased_count"], 400)
        self.assertEqual(dump["non_erased_runs"], [{"offset": 100, "hex": "12" * 100}])
        self.assertFalse(dump["non_erased_runs_truncated"])
        self.assertEqual(dump["tail_offset"], 200)
        self.assertEqual(dump["tail_size"], 200)

    def test_streamed_suffix_excludes_bytes_already_stored_in_raw(self):
        data = b"\x12" * 9
        self.slot_dump(data, 255)
        dump = self.helpers["streamed_region_dump"](
            0x08000000, len(data), raw_limit=5, tail_limit=7, chunk_size=3,
        )
        self.assertEqual(dump["tail_offset"], 5)
        self.assertEqual(dump["tail_size"], 4)
        self.assertEqual(dump["tail_hex"], "12" * 4)
        self.assertNotIn("non_erased_runs", dump)

    def test_region_dump_caps_raw_evidence_but_keeps_full_hash(self):
        dump = self.helpers["region_dump"](b"\x00" * 10000, 0x08000000)
        self.assertEqual(dump["size"], 10000)
        self.assertEqual(dump["raw_base64_bytes"], 4096)
        self.assertTrue(dump["raw_base64_truncated"])
        self.assertEqual(len(dump["raw_base64"]), 4 * ((4096 + 2) // 3))

    def test_to_py_bytes_normalises_character_and_numeric_iteration(self):
        convert = self.helpers["to_py_bytes"]

        class CharacterIterable(object):
            def __iter__(self):
                return iter("\x00\xffA")

        self.assertIsInstance(convert(CharacterIterable()), bytearray)
        self.assertEqual(list(convert(CharacterIterable())), [0, 255, 65])
        self.assertEqual(list(convert(b"\x00\xffA")), [0, 255, 65])
        self.assertEqual(list(convert(bytearray([0, 255, 65]))), [0, 255, 65])
        self.assertEqual(list(convert([0, 255, 65])), [0, 255, 65])

    def test_streamed_partition_dump_bounds_reads_and_keeps_complete_hash(self):
        streamed = self.helpers["streamed_region_dump"]
        source = b"\xff\x00\xff\x01\x80\xff\x7f\xff"
        calls = []
        convert = self.helpers["to_py_bytes"]

        def read_span(address, size, snapshot_bytes=None):
            calls.append((address, size))
            offset = address - 0x08000000
            # Emulate IronPython 2/CLR reads that yield one-character strings.
            character_chunk = "".join(
                chr(value) for value in source[offset:offset + size]
            )
            return convert(character_chunk)

        self.helpers["read_flash_span"] = read_span
        dump = streamed(
            0x08000000,
            len(source),
            chunk_size=17,
        )
        self.assertTrue(dump["read_complete"])
        self.assertEqual(dump["size"], len(source))
        self.assertEqual(dump["requested_size"], len(source))
        self.assertEqual(dump["sha256"], __import__("hashlib").sha256(source).hexdigest())
        self.assertEqual(dump["non_erased_count"], 4)
        self.assertNotIn("non_erased_runs", dump)
        self.assertEqual(dump["tail_size"], 0)
        self.assertEqual(
            dump["raw_base64"],
            __import__("base64").b64encode(source).decode("ascii"),
        )
        self.assertLessEqual(max(size for _address, size in calls), 17)

    def test_streamed_partition_dump_normalises_signed_ff_and_keeps_tail(self):
        streamed = self.helpers["streamed_region_dump"]
        source = b"\xff\x00\xff\x7f\xff\x01\xff"

        class ClrLikeBytes(object):
            def __init__(self, values):
                self.values = values

            def __iter__(self):
                return iter(self.values)

            def __len__(self):
                return len(self.values)

        def read_span(address, size, snapshot_bytes=None):
            offset = address - 0x08000000
            values = []
            for value in source[offset:offset + size]:
                # Exercise both CLR signed bytes (-1 for 0xFF) and
                # IronPython character bytes in one streamed read.
                values.append(-1 if value == 0xFF else chr(value))
            return ClrLikeBytes(values)

        self.helpers["read_flash_span"] = read_span
        dump = streamed(
            0x08000000,
            len(source),
            raw_limit=3,
            chunk_size=3,
            tail_limit=4,
        )

        self.assertTrue(dump["read_complete"])
        self.assertEqual(dump["non_erased_count"], 3)
        self.assertNotIn("non_erased_runs", dump)
        self.assertEqual(
            dump["sha256"], __import__("hashlib").sha256(source).hexdigest()
        )
        self.assertEqual(
            dump["raw_base64"],
            __import__("base64").b64encode(source[:3]).decode("ascii"),
        )
        self.assertEqual(dump["tail_hex"], source[-4:].hex())
        self.assertNotIn("tail_base64", dump)
        self.assertEqual(dump["tail_size"], 4)
        self.assertEqual(dump["tail_offset"], 3)
        self.assertEqual(dump["tail_address"], "0x08000003")
        self.assertEqual(dump["tail_source"], "streamed_read_suffix")
        self.assertEqual(dump["tail_provenance"]["offset"], 3)
        self.assertEqual(dump["tail_provenance"]["limit"], 4)
        self.assertEqual(dump["tail_provenance"]["size"], 4)

    def test_streamed_partition_dump_omits_digest_when_read_is_truncated(self):
        streamed = self.helpers["streamed_region_dump"]
        self.helpers["read_flash_span"] = lambda _address, _size, snapshot_bytes=None: b"\xFF" * 3
        dump = streamed(0x08000000, 10, chunk_size=4)
        self.assertFalse(dump["read_complete"])
        self.assertEqual(dump["size"], 3)
        self.assertIsNone(dump["sha256"])

    def test_sector_evidence_normalises_character_bytes_before_erase_test(self):
        data = "\xff" * 8
        result = self.helpers["summarize_slot_sectors"](data, 4)
        self.assertEqual(result["all_erased_count"], 2)
        self.assertTrue(result["runs"][0]["all_erased"])

    def test_sector_summary_reports_nonuniform_declared_geometry(self):
        summarize = self.helpers["summarize_slot_sectors"]
        data = b"\xFF" * 0x14000
        result = summarize(
            data,
            0x20000,
            slot_base=0x08000000,
            erase_regions=[
                {"base": 0x08000000, "size": 0x4000, "sector_size": 0x4000},
                {"base": 0x08004000, "size": 0x10000, "sector_size": 0x10000},
            ],
            geometry_provenance="profile_declared",
        )
        self.assertEqual(result["geometry_source"], "profile_declared")
        self.assertFalse(result["geometry_approximate"])
        self.assertEqual([item["sector_size"] for item in result["runs"]], [0x4000, 0x10000])
        self.assertEqual(result["all_erased_count"], 2)
        self.assertEqual(result["non_erased_count"], 0)
        self.assertEqual(result["run_count"], 2)
        self.assertFalse(result["runs_truncated"])

    def test_sector_summary_preserves_modeled_backend_provenance(self):
        summarize = self.helpers["summarize_slot_sectors"]
        result = summarize(
            b"\xFF" * 0x4000,
            0x20000,
            slot_base=0x08000000,
            erase_regions=[
                {"base": 0x08000000, "size": 0x4000, "sector_size": 0x4000}
            ],
            geometry_provenance="modeled_backend",
        )
        self.assertEqual(result["geometry_source"], "modeled_backend")
        self.assertEqual(result["runs"][0]["geometry_source"], "modeled_backend")

    def test_mram_partition_evidence_uses_declared_page_for_summary_and_row(self):
        from test_runtime_fault_sweep_loader import mram_page_runtime, load_runtime_symbols
        _, ns, image = mram_page_runtime()
        backend = ns['backend']
        ns.update(self.helpers)
        ns['backend'] = backend  # the MRAM device, not the helpers' default
        ns.update(postmortem_dump_header_bytes=32, postmortem_dump_trailer_bytes=32,
            success_vector_offset=0, postmortem_layout_source='fallback_page_size')
        ns = load_runtime_symbols({'build_slot_partition_dump', 'build_postmortem_partition_dump',
            'read_flash_span', 'decode_trailer_flags', 'region_dump', 'summarize_slot_sectors',
            '_postmortem_erase_value', '_postmortem_erase_values', '_postmortem_erase_segments',
            '_postmortem_flag_state', '_postmortem_append_run'}, ns)
        result = ns['build_postmortem_partition_dump'](snapshot_bytes=image)
        self.assertEqual(result['erase_fill'], '0x00')
        self.assertEqual(result['sector_size'], 4096)
        self.assertEqual(result['slots']['exec']['sector_summary']['count'], 2)
        self.assertEqual(result['slots']['staging']['sector_summary']['count'], 2)

    def test_sector_summary_marks_uniform_page_fallback_as_approximate(self):
        summarize = self.helpers["summarize_slot_sectors"]
        result = summarize(b"\xFF" * 0x3000, 0x2000, slot_base=0x1000)
        self.assertEqual(result["geometry_source"], "fallback_page_size")
        self.assertTrue(result["geometry_approximate"])
        self.assertEqual(result["count"], 2)
        self.assertEqual([run["sector_size"] for run in result["runs"]], [0x2000, 0x1000])

    def test_sector_runs_scale_with_content_pattern(self):
        for pattern in ("all_erased", "half_data"):
            sizes = []
            for slot_size in (8192, 1048576):
                for sector_size in (8, 4096):
                    with self.subTest(pattern=pattern, slot_size=slot_size, sector_size=sector_size):
                        data = b"\xff" * slot_size
                        if pattern == "half_data":
                            data = b"\x00" * (slot_size // 2) + data[slot_size // 2:]
                        result = self.helpers["summarize_slot_sectors"](data, sector_size)
                        expected_runs = 1 if pattern == "all_erased" else 2
                        self.assertEqual(len(result["runs"]), expected_runs)
                        self.assertEqual(result["run_count"], expected_runs)
                        self.assertFalse(result["runs_truncated"])
                        self.assertEqual(result["count"], slot_size // sector_size)
                        sizes.append(len(json.dumps(result).encode("utf-8")))
            self.assertLess(max(sizes), 1024)
            self.assertLess(max(sizes) - min(sizes), 128)

    def test_sector_runs_expand_nonuniform_geometry_with_clipped_edges(self):
        base = 0x08000800
        data = b"\xff" * 0x2800 + b"\x00" * 0x3000
        result = self.helpers["summarize_slot_sectors"](
            data, 0x1000, slot_base=base,
            erase_regions=[
                {"base": 0x08000000, "size": 0x3000, "sector_size": 0x1000},
                {"base": 0x08003000, "size": 0x4000, "sector_size": 0x2000},
            ],
        )
        expected = _expected_sector_map(data, base, [
            (0, 0x800, 0x1000, "profile_declared"),
            (0x800, 0x1000, 0x1000, "profile_declared"),
            (0x1800, 0x1000, 0x1000, "profile_declared"),
            (0x2800, 0x2000, 0x2000, "profile_declared"),
            (0x4800, 0x1000, 0x2000, "profile_declared"),
        ])
        self.assertEqual(_expand_sector_runs(result), expected)
        self.assertEqual(result["all_erased_count"], 3)
        self.assertEqual(result["non_erased_count"], 2)
        self.assertFalse(result["geometry_approximate"])

    def test_sector_runs_expand_gaps_before_between_and_after_regions(self):
        base = 0x08000000
        data = b"\xff" * 0x9000
        result = self.helpers["summarize_slot_sectors"](
            data, 0x1000, slot_base=base,
            erase_regions=[
                {"base": base + 0x2000, "size": 0x2000, "sector_size": 0x1000},
                {"base": base + 0x6000, "size": 0x1000, "sector_size": 0x1000},
            ],
        )
        expected = _expected_sector_map(data, base, [
            (index * 0x1000, 0x1000, 0x1000,
             "profile_declared" if index in (2, 3, 6) else "fallback_gap")
            for index in range(9)
        ])
        self.assertEqual(_expand_sector_runs(result), expected)
        self.assertEqual(result["run_count"], 5)
        self.assertTrue(result["geometry_approximate"])

    def test_sector_runs_expand_uniform_fallback_with_short_last_sector(self):
        base = 0x08000000
        data = b"\x00" * 0x1000 + b"\xff" * 0x2001
        result = self.helpers["summarize_slot_sectors"](data, 0x1000, slot_base=base)
        expected = _expected_sector_map(data, base, [
            (0, 0x1000, 0x1000, "fallback_page_size"),
            (0x1000, 0x1000, 0x1000, "fallback_page_size"),
            (0x2000, 0x1000, 0x1000, "fallback_page_size"),
            (0x3000, 1, 0x1000, "fallback_page_size"),
        ])
        self.assertEqual(_expand_sector_runs(result), expected)
        self.assertEqual(result["run_count"], 3)

    def test_sector_runs_truncate_without_losing_exact_totals(self):
        data = b"\xff\x00" * 515 + b"\xff" * 3
        result = self.helpers["summarize_slot_sectors"](data, 1)
        self.assertEqual(len(result["runs"]), 512)
        self.assertTrue(result["runs_truncated"])
        self.assertEqual(result["run_count"], 1031)
        self.assertEqual(result["count"], 1033)
        self.assertEqual(result["all_erased_count"], 518)
        self.assertEqual(result["non_erased_count"], 515)
        self.assertEqual(_expand_sector_runs(result), _expected_sector_map(data, 0, [
            (index, 1, 1, "fallback_page_size") for index in range(512)
        ]))

    def test_sector_summary_bounds_runs_with_declared_per_sector_geometry(self):
        base = 0xFFFF0000
        data = b"\xff\x00" * 1024
        result = self.helpers["summarize_slot_sectors"](
            data, 1, slot_base=base,
            erase_regions=[
                {"base": base + index, "size": 1, "sector_size": 1}
                for index in range(len(data))
            ],
        )
        self.assertEqual(len(result["runs"]), 512)
        self.assertTrue(result["runs_truncated"])
        self.assertEqual(result["run_count"], len(data))
        self.assertEqual(result["count"], len(data))
        self.assertEqual(result["all_erased_count"], 1024)
        self.assertEqual(result["non_erased_count"], 1024)
        self.assertEqual([
            name for name, value in result.items()
            if isinstance(value, (list, dict))
        ], ["runs"])
        # Allow 256 serialized bytes per run and 512 for scalar metadata.
        max_serialized_bytes = 256 * 512 + 512
        self.assertLess(len(json.dumps(result).encode("utf-8")), max_serialized_bytes)

    def test_sector_counts_use_the_same_erase_value_as_regions(self):
        # Use the same byte predicate as header/trailer evidence.
        data = b"\x00" * 8 + b"\xff" * 8 + b"\x00\xff" * 4
        result = self.helpers["summarize_slot_sectors"](data, 8)
        region = self.helpers["region_dump"](data, 0)
        self.assertEqual(result["all_erased_count"], 1)
        self.assertEqual(result["non_erased_count"], 2)
        self.assertEqual([run["all_erased"] for run in result["runs"]], [False, True, False])
        self.assertEqual(region["non_erased_count"], 12)
        self.assertFalse(region["all_erased"])
        self.assertEqual(set(result), {
            "count", "all_erased_count", "non_erased_count", "sector_size",
            "geometry_source", "geometry_approximate",
            "runs", "run_count", "runs_truncated",
        })


if __name__ == "__main__":
    unittest.main()

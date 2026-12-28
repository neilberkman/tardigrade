"""Tests for scripts/cbmc_to_profile.py."""

from __future__ import annotations

import json
import struct
import subprocess
import textwrap
from pathlib import Path
from typing import Any, Dict

import pytest
import yaml

# Import the module under test.
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import cbmc_to_profile as ctp


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

TEMPLATE_YAML = textwrap.dedent("""\
    schema_version: 1
    name: test_template
    description: "Test template"
    platform: platforms/cortex_m0_nvm.repl
    flash_backend: nvm_ctrl
    bootloader:
      elf: examples/vulnerable_ota/firmware.elf
      entry: 0x10000000
    memory:
      sram: { start: 0x20000000, end: 0x20020000 }
      write_granularity: 8
      slots:
        exec:    { base: 0x10000000, size: 0x38000 }
        staging: { base: 0x10038000, size: 0x38000 }
    images:
      staging: examples/vulnerable_ota/firmware.bin
    success_criteria:
      vtor_in_slot: exec
    fault_sweep:
      mode: runtime
      max_writes: 28672
    expect:
      should_find_issues: false
""")


def _make_json_trace(byte_values: Dict[int, int]) -> str:
    """Build a minimal CBMC JSON output with one failing trace."""
    steps = []
    for idx in sorted(byte_values):
        steps.append({
            "stepType": "assignment",
            "lhs": "meta_bytes[{}]".format(idx),
            "value": str(byte_values[idx]),
        })
    steps.append({
        "stepType": "failure",
        "property": "test_property",
        "reason": "test failure",
    })
    return json.dumps([{
        "result": [{
            "property": "test_property",
            "status": "FAILURE",
            "trace": steps,
        }]
    }])


def _make_xml_trace(byte_values: Dict[int, int]) -> str:
    """Build a minimal CBMC XML output with one failing trace."""
    assignments = ""
    for idx in sorted(byte_values):
        assignments += textwrap.dedent("""\
            <assignment>
              <lhs>meta_bytes[{idx}]</lhs>
              <full_lhs>meta_bytes[(signed long int){idx}]</full_lhs>
              <full_lhs_value>{val}</full_lhs_value>
              <type>unsigned char</type>
            </assignment>
        """).format(idx=idx, val=byte_values[idx])
    return textwrap.dedent("""\
        <?xml version="1.0" encoding="UTF-8"?>
        <cprover>
          <result property="test_property" status="FAILURE">
            <goto_trace>
              {assignments}
              <failure property="test_property" reason="test failure"/>
            </goto_trace>
          </result>
        </cprover>
    """).format(assignments=assignments)


# ---------------------------------------------------------------------------
# Tests: _parse_scalar_int
# ---------------------------------------------------------------------------

class TestParseScalarInt:
    def test_plain_int(self):
        assert ctp._parse_scalar_int(42) == 42

    def test_hex_string(self):
        assert ctp._parse_scalar_int("0xFF") == 255

    def test_binary_string(self):
        assert ctp._parse_scalar_int("0b1010") == 10

    def test_bool_true(self):
        assert ctp._parse_scalar_int(True) == 1

    def test_bool_false(self):
        assert ctp._parse_scalar_int(False) == 0

    def test_empty_string(self):
        assert ctp._parse_scalar_int("") is None

    def test_dict_with_data(self):
        assert ctp._parse_scalar_int({"data": "0x10"}) == 16

    def test_none(self):
        assert ctp._parse_scalar_int(None) is None


# ---------------------------------------------------------------------------
# Tests: _extract_byte_assignments
# ---------------------------------------------------------------------------

class TestExtractByteAssignments:
    def test_basic_extraction(self):
        trace = [
            {"lhs": "meta_bytes[0]", "value": "77"},
            {"lhs": "meta_bytes[1]", "value": "65"},
        ]
        name, bmap = ctp._extract_byte_assignments(trace)
        assert name == "meta_bytes"
        assert bmap == {0: 77, 1: 65}

    def test_nvm_array(self):
        trace = [{"lhs": "nvm[5]", "value": "0xFF"}]
        name, bmap = ctp._extract_byte_assignments(trace)
        assert name == "nvm"
        assert bmap == {5: 255}

    def test_extra_arrays(self):
        trace = [{"lhs": "header[0]", "value": "42"}]
        name, bmap = ctp._extract_byte_assignments(trace, extra_arrays=["header"])
        assert name == "header"
        assert bmap == {0: 42}

    def test_empty_trace(self):
        name, bmap = ctp._extract_byte_assignments([])
        assert name == ""
        assert bmap == {}

    def test_aggregate_assignment(self):
        trace = [{
            "lhs": "meta_bytes",
            "value": {
                "elements": [
                    {"index": 0, "value": 10},
                    {"index": 1, "value": 20},
                ]
            },
        }]
        name, bmap = ctp._extract_byte_assignments(trace)
        assert name == "meta_bytes"
        assert bmap == {0: 10, 1: 20}


# ---------------------------------------------------------------------------
# Tests: sparse pre_boot_state writes
# ---------------------------------------------------------------------------

class TestBytesToPreBootState:
    def test_single_word(self):
        writes = ctp.pack_metadata({0: 0x4D, 1: 0x41, 2: 0x54, 3: 0x4F}, base_address=0x10070000)
        assert len(writes) == 1
        assert writes[0]["address"] == "0x10070000"
        assert writes[0]["u32"] == "0x4F54414D"

    def test_two_words(self):
        bmap = {0: 1, 1: 0, 2: 0, 3: 0, 4: 2, 5: 0, 6: 0, 7: 0}
        writes = ctp.pack_metadata(bmap, base_address=0x1000)
        assert len(writes) == 2
        assert writes[0]["address"] == "0x00001000"
        assert writes[0]["u32"] == "0x00000001"
        assert writes[1]["address"] == "0x00001004"
        assert writes[1]["u32"] == "0x00000002"

    def test_sparse_bytes(self):
        # Only byte 0 and byte 5 are set -- should produce 2 words
        writes = ctp.pack_metadata({0: 0xAA, 5: 0xBB}, base_address=0x0)
        assert len(writes) == 2
        assert writes[0]["u32"] == "0x000000AA"
        assert writes[1]["u32"] == "0x0000BB00"


# ---------------------------------------------------------------------------
# Tests: JSON end-to-end
# ---------------------------------------------------------------------------

class TestJsonEndToEnd:
    def test_json_conversion(self, tmp_path):
        template_file = tmp_path / "template.yaml"
        template_file.write_text(TEMPLATE_YAML)

        byte_vals = {i: (0x4D, 0x41, 0x54, 0x4F, 1, 0, 0, 0, 0, 0, 0, 0, 99, 0, 0, 0)[i] for i in range(16)}
        cbmc_file = tmp_path / "cbmc.json"
        cbmc_file.write_text(_make_json_trace(byte_vals))

        output_file = tmp_path / "output.yaml"
        sys.argv = [
            "cbmc_to_profile.py",
            "--cbmc-output", str(cbmc_file),
            "--template", str(template_file),
            "--output", str(output_file),
            "--meta-size", "16",
            "--meta-base", "0x10070000",
        ]
        rc = ctp.main()
        assert rc == 0
        assert output_file.exists()

        profile = yaml.safe_load(output_file.read_text())
        assert "cbmc_001" in profile["name"]
        assert len(profile["pre_boot_state"]) == 4
        assert profile["pre_boot_state"][0]["address"] == "0x10070000"
        assert profile["pre_boot_state"][0]["u32"] == "0x4F54414D"
        assert profile["expect"]["should_find_issues"] is True


# ---------------------------------------------------------------------------
# Tests: XML end-to-end
# ---------------------------------------------------------------------------

class TestXmlEndToEnd:
    def test_xml_conversion(self, tmp_path):
        template_file = tmp_path / "template.yaml"
        template_file.write_text(TEMPLATE_YAML)

        byte_vals = {0: 0x4D, 1: 0x41, 2: 0x54, 3: 0x4F, 4: 1, 5: 0, 6: 0, 7: 0}
        xml_file = tmp_path / "cbmc.xml"
        xml_file.write_text(_make_xml_trace(byte_vals))

        output_file = tmp_path / "output.yaml"
        sys.argv = [
            "cbmc_to_profile.py",
            "--cbmc-output", str(xml_file),
            "--template", str(template_file),
            "--output", str(output_file),
            "--meta-size", "16",
            "--meta-base", "0x10070000",
        ]
        rc = ctp.main()
        assert rc == 0

        profile = yaml.safe_load(output_file.read_text())
        assert len(profile["pre_boot_state"]) == 2
        assert profile["pre_boot_state"][0]["u32"] == "0x4F54414D"

    def test_xml_success_no_output(self, tmp_path):
        template_file = tmp_path / "template.yaml"
        template_file.write_text(TEMPLATE_YAML)

        xml_file = tmp_path / "cbmc_ok.xml"
        xml_file.write_text(textwrap.dedent("""\
            <?xml version="1.0"?>
            <cprover>
              <result property="p1" status="SUCCESS"/>
            </cprover>
        """))

        output_file = tmp_path / "output.yaml"
        sys.argv = [
            "cbmc_to_profile.py",
            "--cbmc-output", str(xml_file),
            "--template", str(template_file),
            "--output", str(output_file),
            "--meta-size", "16",
        ]
        rc = ctp.main()
        assert rc == 0
        assert not output_file.exists()


# ---------------------------------------------------------------------------
# Tests: address map
# ---------------------------------------------------------------------------

class TestAddressMap:
    def test_load_yaml_map(self, tmp_path):
        m = tmp_path / "map.yaml"
        m.write_text("meta_bytes: 0x10070000\nheader: 0x10038000\n")
        result = ctp.load_address_map(str(m))
        assert result == {"meta_bytes": 0x10070000, "header": 0x10038000}

    def test_load_json_map(self, tmp_path):
        m = tmp_path / "map.json"
        m.write_text('{"nvm": "0x1000"}')
        result = ctp.load_address_map(str(m))
        assert result == {"nvm": 0x1000}

    def test_no_map(self):
        assert ctp.load_address_map(None) == {}
        assert ctp.load_address_map("") == {}

    def test_address_map_overrides_meta_base(self, tmp_path):
        template_file = tmp_path / "template.yaml"
        template_file.write_text(TEMPLATE_YAML)

        addr_map_file = tmp_path / "map.yaml"
        addr_map_file.write_text("meta_bytes: 0xDEAD0000\n")

        byte_vals = {0: 0xAA, 1: 0xBB, 2: 0xCC, 3: 0xDD}
        cbmc_file = tmp_path / "cbmc.json"
        cbmc_file.write_text(_make_json_trace(byte_vals))

        output_file = tmp_path / "output.yaml"
        sys.argv = [
            "cbmc_to_profile.py",
            "--cbmc-output", str(cbmc_file),
            "--template", str(template_file),
            "--address-map", str(addr_map_file),
            "--output", str(output_file),
            "--meta-size", "16",
        ]
        rc = ctp.main()
        assert rc == 0

        profile = yaml.safe_load(output_file.read_text())
        assert profile["pre_boot_state"][0]["address"] == "0xDEAD0000"


def run_metadata_converters(tmp_path, *, slots=None, address_map=None, override=None, assigned=None):
    root = Path(__file__).resolve().parents[1]
    template = yaml.safe_load((root / "examples/cbmc_bridge/template.yaml").read_text())
    template["memory"]["slots"] = slots or {}
    template_path = tmp_path / "template.yaml"
    template_path.write_text(yaml.safe_dump(template))
    crash = tmp_path / "crash.bin"
    crash.write_bytes(b"abcd")
    trace = tmp_path / "trace.json"
    trace.write_text(_make_json_trace(assigned or dict(enumerate(crash.read_bytes()))))
    options = []
    if address_map is not None:
        mapping = tmp_path / "map.yaml"
        mapping.write_text(yaml.safe_dump(address_map))
        options += ["--address-map", str(mapping)]
    if override is not None:
        options += ["--meta-base", override]
    replay = tmp_path / "replay.yaml"
    converters = {
        "fuzz_crash_to_profile": ["--crash-input", crash, "--base-profile", template_path],
        "fuzz_to_profile": ["--crash-input", crash, "--template", template_path],
        "cbmc_to_profile": ["--cbmc-output", trace, "--template", template_path, "--replay-output", replay],
    }
    for tool, inputs in converters.items():
        output = tmp_path / (tool + ".yaml")
        result = subprocess.run(
            [sys.executable, root / "scripts" / (tool + ".py"), *inputs, "--output", output, *options],
            text=True, capture_output=True,
        )
        yield result, output
        if tool == "cbmc_to_profile" and result.returncode == 0:
            spec = yaml.safe_load(replay.read_text())
            assert spec["profile_overrides"]["pre_boot_state"] == yaml.safe_load(output.read_text())["pre_boot_state"]
            if address_map and "regions" in address_map:
                assert "meta_base" not in spec["source"]


def test_metadata_converters_use_mixed_slot_numbers(tmp_path):
    slots = {"exec": {"base": "0x1000", "size": 256}, "staging": {"base": 0, "size": "0x100"}}
    for result, output in run_metadata_converters(tmp_path, slots=slots):
        assert result.returncode == 0, result.stderr
        assert yaml.safe_load(output.read_text())["pre_boot_state"] == [
            {"address": "0x00001100", "u32": "0x64636261"}]


def test_metadata_converters_require_a_base_and_honor_zero_override(tmp_path):
    refusals = list(run_metadata_converters(tmp_path))
    for result, output in refusals:
        assert result.returncode != 0 and not output.exists()
        assert "--meta-base" in result.stderr and "--address-map" in result.stderr
    assert len({result.stderr for result, _ in refusals}) == 1
    for result, output in run_metadata_converters(tmp_path, override="0x0"):
        assert result.returncode == 0, result.stderr
        assert yaml.safe_load(output.read_text())["pre_boot_state"] == [
            {"address": "0x00000000", "u32": "0x64636261"}]


def test_metadata_converters_pad_each_split_region_separately(tmp_path):
    mapping = {"regions": [{"address": "0x2000", "size": 3}, {"address": 4096, "size": "0x1"}]}
    for result, output in run_metadata_converters(tmp_path, address_map=mapping):
        assert result.returncode == 0, result.stderr
        assert yaml.safe_load(output.read_text())["pre_boot_state"] == [
            {"address": "0x00002000", "u32": "0x00636261"},
            {"address": "0x00001000", "u32": "0x00000064"}]


def test_metadata_converters_report_missing_region_address(tmp_path):
    mapping = {"regions": [{"name": "header", "size": 4}]}
    for result, output in run_metadata_converters(tmp_path, address_map=mapping):
        assert result.returncode != 0 and not output.exists()
        assert result.stderr.strip() == "regions[0] ('header'): 'address' and 'size' are required."


def test_cbmc_split_regions_require_a_mapped_assignment(tmp_path):
    mapping = {"regions": [{"address": 4096, "size": 1}]}
    result, output = list(run_metadata_converters(tmp_path, address_map=mapping, assigned={2: 1}))[-1]
    assert result.returncode != 0 and not output.exists()
    assert "no byte assignments inside --address-map regions" in result.stderr


def test_cbmc_rejects_split_region_map_with_another_destination(tmp_path):
    mapping = {"regions": [{"address": 4096, "size": 4}]}
    for extra, override, name in [({}, "0x0", "--meta-base"), ({"meta_bytes": 0}, None, "variable")]:
        result, output = list(run_metadata_converters(
            tmp_path, address_map={**mapping, **extra}, override=override,
        ))[-1]
        assert result.returncode != 0 and not output.exists()
        assert name in result.stderr and "regions" in result.stderr


# ---------------------------------------------------------------------------
# Tests: format detection
# ---------------------------------------------------------------------------

class TestFormatDetection:
    def test_json_detected(self, tmp_path):
        f = tmp_path / "test.json"
        f.write_text('[{"foo": 1}]')
        assert ctp._detect_format(f) == "json"

    def test_xml_detected(self, tmp_path):
        f = tmp_path / "test.xml"
        f.write_text('<?xml version="1.0"?><root/>')
        assert ctp._detect_format(f) == "xml"

    def test_xml_no_declaration(self, tmp_path):
        f = tmp_path / "test.xml"
        f.write_text("<cprover></cprover>")
        assert ctp._detect_format(f) == "xml"


# ---------------------------------------------------------------------------
# Tests: input validation
# ---------------------------------------------------------------------------

class TestInputValidation:
    def test_cbmc_file_missing(self, tmp_path):
        with pytest.raises(RuntimeError, match="does not exist"):
            ctp._validate_cbmc_path(tmp_path / "nonexistent.json")

    def test_cbmc_file_empty(self, tmp_path):
        f = tmp_path / "empty.json"
        f.write_text("")
        with pytest.raises(RuntimeError, match="empty"):
            ctp._validate_cbmc_path(f)

    def test_cbmc_file_valid(self, tmp_path):
        f = tmp_path / "ok.json"
        f.write_text('[{"result": []}]')
        ctp._validate_cbmc_path(f)  # should not raise

    def test_template_missing_schema_version(self):
        data = {"bootloader": {"elf": "test.elf"}}
        with pytest.raises(RuntimeError, match="schema_version"):
            ctp._validate_template(data, "test.yaml")

    def test_template_missing_bootloader(self):
        data = {"schema_version": 1}
        with pytest.raises(RuntimeError, match="bootloader"):
            ctp._validate_template(data, "test.yaml")

    def test_template_not_a_dict(self):
        with pytest.raises(RuntimeError, match="mapping"):
            ctp._validate_template("just a string", "test.yaml")

    def test_template_valid(self):
        data = {"schema_version": 1, "bootloader": {"elf": "test.elf"}}
        ctp._validate_template(data, "test.yaml")  # should not raise

    def test_validate_trace_not_a_list(self):
        with pytest.raises(RuntimeError, match="expected list"):
            ctp._validate_trace("not a list", 1)

    def test_validate_trace_empty(self):
        with pytest.raises(RuntimeError, match="empty trace"):
            ctp._validate_trace([], 1)

    def test_validate_trace_valid(self):
        ctp._validate_trace([{"stepType": "assignment"}], 1)  # should not raise


# ---------------------------------------------------------------------------
# Tests: malformed CBMC input (end-to-end)
# ---------------------------------------------------------------------------

class TestMalformedInput:
    def test_invalid_json(self, tmp_path):
        template_file = tmp_path / "template.yaml"
        template_file.write_text(TEMPLATE_YAML)

        cbmc_file = tmp_path / "bad.json"
        cbmc_file.write_text("{not valid json!!")

        output_file = tmp_path / "output.yaml"
        sys.argv = [
            "cbmc_to_profile.py",
            "--cbmc-output", str(cbmc_file),
            "--template", str(template_file),
            "--output", str(output_file),
        ]
        with pytest.raises(RuntimeError, match="not valid JSON"):
            ctp.main()

    def test_missing_cbmc_file(self, tmp_path):
        template_file = tmp_path / "template.yaml"
        template_file.write_text(TEMPLATE_YAML)

        output_file = tmp_path / "output.yaml"
        sys.argv = [
            "cbmc_to_profile.py",
            "--cbmc-output", str(tmp_path / "ghost.json"),
            "--template", str(template_file),
            "--output", str(output_file),
        ]
        with pytest.raises(RuntimeError, match="does not exist"):
            ctp.main()

    def test_missing_template_file(self, tmp_path):
        cbmc_file = tmp_path / "cbmc.json"
        cbmc_file.write_text('[{"result": []}]')

        output_file = tmp_path / "output.yaml"
        sys.argv = [
            "cbmc_to_profile.py",
            "--cbmc-output", str(cbmc_file),
            "--template", str(tmp_path / "ghost_template.yaml"),
            "--output", str(output_file),
        ]
        with pytest.raises(RuntimeError, match="does not exist"):
            ctp.main()

    def test_template_missing_required_keys(self, tmp_path):
        template_file = tmp_path / "bad_template.yaml"
        template_file.write_text("name: incomplete\n")

        cbmc_file = tmp_path / "cbmc.json"
        cbmc_file.write_text('[{"result": []}]')

        output_file = tmp_path / "output.yaml"
        sys.argv = [
            "cbmc_to_profile.py",
            "--cbmc-output", str(cbmc_file),
            "--template", str(template_file),
            "--output", str(output_file),
        ]
        with pytest.raises(RuntimeError, match="missing required key"):
            ctp.main()

    def test_trace_with_no_array_assignments(self, tmp_path):
        """Trace has steps but none are array assignments we recognize."""
        template_file = tmp_path / "template.yaml"
        template_file.write_text(TEMPLATE_YAML)

        steps = [
            {"stepType": "assignment", "lhs": "some_scalar", "value": "42"},
            {"stepType": "failure", "property": "p1", "reason": "fail"},
        ]
        cbmc_json = json.dumps([{
            "result": [{
                "property": "p1",
                "status": "FAILURE",
                "trace": steps,
            }]
        }])
        cbmc_file = tmp_path / "cbmc.json"
        cbmc_file.write_text(cbmc_json)

        output_file = tmp_path / "output.yaml"
        sys.argv = [
            "cbmc_to_profile.py",
            "--cbmc-output", str(cbmc_file),
            "--template", str(template_file),
            "--output", str(output_file),
            "--meta-size", "16",
        ]
        with pytest.raises(RuntimeError, match="does not contain array assignments"):
            ctp.main()

    def test_indices_out_of_meta_range(self, tmp_path):
        """Array indices exist but all fall outside meta_size."""
        template_file = tmp_path / "template.yaml"
        template_file.write_text(TEMPLATE_YAML)

        # Indices 2000..2003 with meta_size=16 -- normalization will
        # set base_index=2000 and rel offsets 0..3, which IS within 16.
        # Use indices far apart straddling a huge gap instead:
        # index 0 and index 5000 -- with meta_size=4, index 5000 is out.
        steps = [
            {"stepType": "assignment", "lhs": "meta_bytes[0]", "value": "1"},
            {"stepType": "assignment", "lhs": "meta_bytes[5000]", "value": "2"},
            {"stepType": "failure", "property": "p1", "reason": "fail"},
        ]
        cbmc_json = json.dumps([{
            "result": [{
                "property": "p1",
                "status": "FAILURE",
                "trace": steps,
            }]
        }])
        cbmc_file = tmp_path / "cbmc.json"
        cbmc_file.write_text(cbmc_json)

        output_file = tmp_path / "output.yaml"
        sys.argv = [
            "cbmc_to_profile.py",
            "--cbmc-output", str(cbmc_file),
            "--template", str(template_file),
            "--output", str(output_file),
            "--meta-size", "4",
            "--meta-base", "0x1000",
        ]
        # Index 0 maps to rel 0 (within meta_size=4), so this should succeed
        # with only index 0 captured. Index 5000 is outside 0..3, so dropped.
        rc = ctp.main()
        assert rc == 0
        profile = yaml.safe_load(output_file.read_text())
        assert len(profile["pre_boot_state"]) == 1
        assert profile["pre_boot_state"][0]["address"] == "0x00001000"

    def test_address_map_bad_type(self, tmp_path):
        m = tmp_path / "map.json"
        m.write_text('{"nvm": [1, 2, 3]}')
        with pytest.raises(RuntimeError, match="unsupported type"):
            ctp.load_address_map(str(m))

    def test_address_map_not_a_dict(self, tmp_path):
        m = tmp_path / "map.json"
        m.write_text("[1, 2, 3]")
        with pytest.raises(RuntimeError, match="must be a JSON/YAML object"):
            ctp.load_address_map(str(m))


# ---------------------------------------------------------------------------
# Tests: dry-run mode
# ---------------------------------------------------------------------------

class TestDryRun:
    def test_dry_run_no_file_written(self, tmp_path, capsys):
        template_file = tmp_path / "template.yaml"
        template_file.write_text(TEMPLATE_YAML)

        byte_vals = {0: 0xAA, 1: 0xBB, 2: 0xCC, 3: 0xDD}
        cbmc_file = tmp_path / "cbmc.json"
        cbmc_file.write_text(_make_json_trace(byte_vals))

        output_file = tmp_path / "output.yaml"
        sys.argv = [
            "cbmc_to_profile.py",
            "--cbmc-output", str(cbmc_file),
            "--template", str(template_file),
            "--output", str(output_file),
            "--meta-size", "16",
            "--meta-base", "0x10070000",
            "--dry-run",
        ]
        rc = ctp.main()
        assert rc == 0
        assert not output_file.exists(), "dry-run should not write the output file"

    def test_dry_run_prints_yaml(self, tmp_path, capsys):
        template_file = tmp_path / "template.yaml"
        template_file.write_text(TEMPLATE_YAML)

        byte_vals = {0: 0xAA, 1: 0xBB, 2: 0xCC, 3: 0xDD}
        cbmc_file = tmp_path / "cbmc.json"
        cbmc_file.write_text(_make_json_trace(byte_vals))

        output_file = tmp_path / "output.yaml"
        sys.argv = [
            "cbmc_to_profile.py",
            "--cbmc-output", str(cbmc_file),
            "--template", str(template_file),
            "--output", str(output_file),
            "--meta-size", "16",
            "--meta-base", "0x10070000",
            "--dry-run",
        ]
        ctp.main()
        captured = capsys.readouterr()
        assert "dry-run" in captured.out
        assert "pre_boot_state" in captured.out
        assert "0x10070000" in captured.out

    def test_dry_run_replay_no_file_written(self, tmp_path, capsys):
        template_file = tmp_path / "template.yaml"
        template_file.write_text(TEMPLATE_YAML)

        byte_vals = {0: 0xAA, 1: 0xBB, 2: 0xCC, 3: 0xDD}
        cbmc_file = tmp_path / "cbmc.json"
        cbmc_file.write_text(_make_json_trace(byte_vals))

        output_file = tmp_path / "output.yaml"
        replay_file = tmp_path / "replay.yaml"
        sys.argv = [
            "cbmc_to_profile.py",
            "--cbmc-output", str(cbmc_file),
            "--template", str(template_file),
            "--output", str(output_file),
            "--replay-output", str(replay_file),
            "--meta-size", "16",
            "--meta-base", "0x10070000",
            "--dry-run",
        ]
        rc = ctp.main()
        assert rc == 0
        assert not output_file.exists()
        assert not replay_file.exists()
        captured = capsys.readouterr()
        assert "dry-run replay" in captured.out

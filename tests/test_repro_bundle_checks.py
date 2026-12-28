"""A reproducer bundle checks the row's recorded failures, not only the boot outcome.

The bundles here are exported from a report row and run through their own
``run.sh``.  Renode is replaced by a stand-in that executes the bundle's
``reproduce_recovery.py`` against a memory image, so the exported files are the
ones under test.
"""

from __future__ import annotations

import ast
import base64
import io
import json
import os
import stat
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from export_repro import (  # noqa: E402
    ExportReproError,
    _render_reproduce_recovery_py,
    export_reproducer,
)
from profile_loader import load_profile  # noqa: E402
from recovery_state import PersistentState  # noqa: E402
from repro_bundle_checks import bundle_observation  # noqa: E402
from repro_bundle_export import stage_runtime_sources  # noqa: E402
from result_checks import annotate_result_checks  # noqa: E402

BASE_PROFILE = ROOT / "examples/phase2_mram_parity/profile_deferred_state_search_16_uncorrectable.yaml"
NVM_BASE = 0x10100000
EPOCH_A = 0x0200
EPOCH_B = 0x0204

# Like the tracked probes, it takes the slot layout from the monitor variables
# the sweep defines.
PROBE_SOURCE = '''\
def collect_state(bus, monitor, context):
    base = int(str(monitor.GetVariable("slot_exec_base")), 0)
    def word(offset):
        raw = bus.ReadDoubleWord(base + offset)
        return int(getattr(raw, "RawValue", raw)) & 0xFFFFFFFF
    return {
        "a": {"epoch": word(0x%X)},
        "b": {"epoch": word(0x%X)},
    }
''' % (EPOCH_A, EPOCH_B)

# Stands in for Renode: runs the bundle's reproduce_recovery.py on a byte map.
# The "firmware" boots the exec slot and writes the success marker.  With
# RECOVERY_REPAIRS_EPOCH set it also makes the two epochs equal, which is the
# recovery a fixed bootloader would perform.
FAKE_RENODE = '''\
import ast, json, os, sys
if "--version" in sys.argv:
    print("Renode v1.17.1")
    sys.exit(0)
bundle = os.path.dirname(os.path.abspath(sys.argv[-1]))
os.environ["REPRO_BUNDLE_DIR"] = bundle
meta = json.load(open(os.path.join(bundle, "state", "persistent_state.json")))
config = meta["recovery_config"]
criteria = config["success_criteria"]
exec_base = int(config["slots"]["exec"]["base"], 0)
memory = {}

class Bus(object):
    def WriteBytes(self, data, address):
        for offset, value in enumerate(bytearray(data)):
            memory[int(address) + offset] = value
    def ReadBytes(self, address, count):
        return bytearray(memory.get(int(address) + i, 0) for i in range(int(count)))
    def ReadDoubleWord(self, address):
        return int.from_bytes(self.ReadBytes(address, 4), "little")
    def WriteDoubleWord(self, address, value):
        self.WriteBytes(int(value).to_bytes(4, "little"), address)
    def ReadWord(self, address):
        return int.from_bytes(self.ReadBytes(address, 2), "little")
    def WriteWord(self, address, value):
        self.WriteBytes(int(value).to_bytes(2, "little"), address)

class Cpu(object):
    IsHalted = False
    PC = 0
    ExecutedInstructions = 1000
    def SetRegisterUnsafe(self, register, value):
        pass
    def GetRegisterUnsafe(self, register):
        return exec_base + 0x101

class Machine(object):
    SystemBus = Bus()
    def __getitem__(self, name):
        if name == "sysbus.cpu":
            return Cpu()
        raise KeyError(name)

class Monitor(object):
    Machine = Machine()
    variables = {}
    def GetVariable(self, name):
        return self.variables[name]
    def Parse(self, command):
        if command.startswith("$"):
            name, value = command[1:].split("=", 1)
            self.variables[name] = value
        if "RunFor" not in command:
            return
        bus = self.Machine.SystemBus
        bus.WriteDoubleWord(0xE000ED08, exec_base)
        bus.WriteDoubleWord(int(criteria["marker_address"], 0), int(criteria["marker_value"], 0))
        if os.environ.get("RECOVERY_REPAIRS_EPOCH"):
            bus.WriteDoubleWord(%d, bus.ReadDoubleWord(%d))
        if os.environ.get("RECOVERY_BUMPS_EPOCH"):
            bus.WriteDoubleWord(%d, 7)

script = os.path.join(bundle, "reproduce_recovery.py")
tree = ast.parse(open(script).read())
tree.body = [
    node for node in tree.body
    if not (isinstance(node, ast.ImportFrom) and node.module.split(".")[0] in ("Antmicro", "System"))
]
namespace = {
    "__name__": "reproduce_recovery",
    "RegisterValue": type("RegisterValue", (), {"Create": staticmethod(lambda value, width: value)}),
    "Array": type("Array", (), {"CreateInstance": staticmethod(lambda kind, count: bytearray(count))}),
    "Byte": int,
    "Convert": type("Convert", (), {}),
    "NetFile": type("NetFile", (), {"ReadAllBytes": staticmethod(lambda path: bytearray(open(path, "rb").read()))}),
    "monitor": Monitor(),
}
exec(compile(tree, script, "exec"), namespace)
''' % (NVM_BASE + EPOCH_B, NVM_BASE + EPOCH_A, NVM_BASE + EPOCH_A)


def _write_profile(tmp_path: Path, extra: str = "") -> Path:
    (tmp_path / "epoch_probe.py").write_text(PROBE_SOURCE, encoding="utf-8")
    profile = tmp_path / "epoch_profile.yaml"
    profile.write_text(
        f"base_profile: {BASE_PROFILE}\n"
        "name: bundle_checks_epoch_relation\n"
        "state_probe:\n"
        "  script: epoch_probe.py\n"
        "invariants:\n"
        "  - state_relations\n"
        "invariant_config:\n"
        "  state_relations:\n"
        "    - name: same_epoch\n"
        "      compare:\n"
        "        left: {source: post, path: a.epoch}\n"
        "        op: eq\n"
        "        right: {source: post, path: b.epoch}\n"
        + extra,
        encoding="utf-8",
    )
    return profile


def _write_memory_check_profile(tmp_path: Path) -> Path:
    profile = tmp_path / "memory_check_profile.yaml"
    profile.write_text(
        f"base_profile: {BASE_PROFILE}\n"
        "name: bundle_checks_per_boot_memory\n"
        "success_criteria:\n"
        "  memory_checks:\n"
        "    - {address: 0x20001000, width: 4, op: ge, expected_value: 20}\n"
        "fault_sweep:\n"
        "  boot_cycles: 2\n",
        encoding="utf-8",
    )
    return profile


def _memory_cycle(index: int, actual: int) -> dict:
    check = {
        "index": 0,
        "address": "0x20001000",
        "op": "ge",
        "expected": 20,
        "actual": actual,
        "ok": actual >= 20,
    }
    return {
        "cycle": index,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "success_checks": {"memory_checks": [check]},
        "failed_memory_checks": [] if check["ok"] else [check],
        "signals": {},
    }


def _standalone_memory_result(cycles: list[dict]) -> dict:
    final = cycles[-1]
    return {
        "observed_outcome": final["boot_outcome"],
        "boot_outcome": cycles[0]["boot_outcome"],
        "final_boot_outcome": final["boot_outcome"],
        "boot_slot": final["boot_slot"],
        "success_checks": final["success_checks"],
        "failed_memory_checks": final["failed_memory_checks"],
        "signals": final["signals"],
        "boot_cycles": cycles,
    }


def _export_memory_check_bundle(
    tmp_path: Path, report_cycles: list[dict]
) -> Path:
    profile = _write_memory_check_profile(tmp_path)
    report, state_id = _write_report(
        tmp_path,
        profile,
        annotate=False,
        row_overrides={
            "boot_cycles": report_cycles,
            # Audit rows retain the first boot at the top level.
            "failed_memory_checks": report_cycles[0]["failed_memory_checks"],
            "success_checks": report_cycles[0]["success_checks"],
            "signals": report_cycles[0]["signals"],
        },
    )
    bundle = tmp_path / "bundle"
    export_reproducer(
        report=report, state=state_id[:12], output=bundle, repo_root=ROOT
    )
    return bundle


def _verify_memory_result(bundle: Path, cycles: list[dict]) -> tuple[int, dict]:
    result_path = bundle / "result.json"
    result_path.write_text(
        json.dumps(_standalone_memory_result(cycles)), encoding="utf-8"
    )
    import repro_bundle_checks as bundle_checks

    status = bundle_checks.verify_bundle(bundle, out=io.StringIO())
    return status, json.loads(result_path.read_text(encoding="utf-8"))


def _write_report(tmp_path: Path, profile_path: Path, *, row_overrides: dict | None = None,
                  annotate: bool = True) -> tuple[Path, str]:
    """A report whose one faulted row boots the exec slot with unequal epochs."""
    nvm = bytearray(0x4000)
    nvm[EPOCH_A:EPOCH_A + 4] = (2).to_bytes(4, "little")
    nvm[EPOCH_B:EPOCH_B + 4] = (1).to_bytes(4, "little")
    state_id = PersistentState.from_bytes(nvm, name="nvm", base_address=NVM_BASE).identity_hex().lower()
    control = {
        "is_control": True, "fault_at": -1, "fault_type": "control", "fault_injected": False,
        "boot_outcome": "success", "boot_slot": "exec", "fault_class": "recoverable",
        "semantic_state": {"a": {"epoch": 1}, "b": {"epoch": 1}},
        "signals": {},
    }
    row = {
        "fault_at": 2, "fault_requested": 2, "fault_type": "rs", "fault_injected": True,
        "fault_address": "0x10100200", "boot_outcome": "success", "boot_slot": "exec",
        "fault_class": "recoverable", "actual_writes": 1,
        "semantic_state": {"a": {"epoch": 2}, "b": {"epoch": 1}},
        "signals": {},
        "_pre_recovery_state": {
            "base_address": "0x%08X" % NVM_BASE,
            "size": len(nvm),
            "zlib_b64": base64.b64encode(zlib.compress(bytes(nvm), level=1)).decode("ascii"),
            "uncorrectable_words": [],
        },
        "recovery_state_search": {
            "generation": 1, "state_identity": state_id, "reused": False, "cut_count": 1,
            "cuts": [{
                "cut": 1, "operation": "write", "operation_index": 2, "fault_type": "power_loss",
                "address": "0x10100200", "offset": EPOCH_A, "size": 16,
            }],
            "chain": {"cut_count": 1, "text": "write[2]@0x10100200"},
        },
    }
    if annotate:
        # The recorded failures are the ones the sweep's own evaluation gives.
        annotate_result_checks([control, row], load_profile(profile_path), repo_root=ROOT)
    row.update(row_overrides or {})
    report = {
        "profile": "bundle_checks_epoch_relation",
        "profile_path": str(profile_path),
        "verdict": "FAIL",
        "renode_version": "Renode v1.17.1.40905",
        "control_result": control,
        "runtime_sweep_results": [row],
    }
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return path, state_id


def _fake_renode(tmp_path: Path) -> Path:
    path = tmp_path / "fake-renode"
    path.write_text(f"#!{sys.executable}\n" + FAKE_RENODE, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _run_bundle(bundle: Path, renode: Path, **env: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["./run.sh", "--renode", str(renode)],
        cwd=str(bundle), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, timeout=120,
        env={**os.environ, "REPRO_PYTHON": sys.executable, **env},
    )


@pytest.fixture
def relation_bundle(tmp_path):
    profile = _write_profile(tmp_path)
    report, state_id = _write_report(tmp_path, profile)
    row = json.loads(report.read_text(encoding="utf-8"))["runtime_sweep_results"][0]
    assert row["boot_outcome"] == "success"
    assert [item["details"]["relation"] for item in row["invariant_violations"]] == ["same_epoch"]
    bundle = tmp_path / "bundle"
    export_reproducer(report=report, state=state_id[:12], output=bundle, repo_root=ROOT)
    return bundle, _fake_renode(tmp_path)


def test_bundle_reproduces_a_row_that_boots_and_fails_a_state_relation(relation_bundle):
    bundle, renode = relation_bundle
    run = _run_bundle(bundle, renode)
    result = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    assert result["observed_outcome"] == "success"
    assert run.returncode == 0, run.stdout
    assert "Recorded failures observed again (1):" in run.stdout
    assert "state relation same_epoch" in run.stdout
    assert "Recorded failures not observed (0):" in run.stdout
    assert result["matches_report"] is True
    assert [item["relation"] for item in result["recurred_failures"]] == ["same_epoch"]


def test_bundle_fails_once_the_recorded_state_relation_no_longer_fails(relation_bundle):
    bundle, renode = relation_bundle
    # The recovery now leaves equal epochs: the boot outcome is unchanged and
    # the recorded state relation failure is gone.
    run = _run_bundle(bundle, renode, RECOVERY_REPAIRS_EPOCH="1")
    result = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    assert result["observed_outcome"] == "success"
    assert run.returncode != 0, (
        "the bundle reported the finding as reproduced although the recorded "
        "state relation failure did not occur:\n" + run.stdout
    )
    assert "Recorded failures not observed (1):" in run.stdout
    assert "state relation same_epoch" in run.stdout
    assert "ERROR: not reproduced" in run.stdout
    assert result["matches_report"] is False
    assert [item["relation"] for item in result["missing_failures"]] == ["same_epoch"]


def test_bundle_fails_when_the_relation_fails_on_other_values(relation_bundle):
    bundle, renode = relation_bundle
    # The epochs are still unequal, but not the 2 and 1 the row recorded.
    run = _run_bundle(bundle, renode, RECOVERY_BUMPS_EPOCH="1")
    assert run.returncode != 0, run.stdout
    assert "Recorded failures observed on other values (1):" in run.stdout
    assert 'recorded {"left": 2, "right": 1}, observed {"left": 7, "right": 1}' in run.stdout
    result = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    assert result["matches_report"] is False
    assert [item["observed_now"] for item in result["changed_failures"]] == [{"left": 7, "right": 1}]


def test_bundle_fails_on_a_failure_the_row_did_not_record(tmp_path):
    profile = _write_profile(tmp_path)
    # The row itself has equal epochs and no failure.
    report, state_id = _write_report(
        tmp_path, profile,
        row_overrides={"semantic_state": {"a": {"epoch": 2}, "b": {"epoch": 2}}},
        annotate=False,
    )
    bundle = tmp_path / "bundle"
    export_reproducer(report=report, state=state_id[:12], output=bundle, repo_root=ROOT)
    meta = json.loads((bundle / "state/persistent_state.json").read_text(encoding="utf-8"))
    assert meta["expected_failures"] == []
    assert meta["result_checks"]["invariants"] == ["state_relations"]
    # The exported state still has unequal epochs, so the bundle observes the failure.
    run = _run_bundle(bundle, _fake_renode(tmp_path))
    assert run.returncode != 0, run.stdout
    assert "Observed failures not in the report row (1):" in run.stdout


def test_bundle_evaluates_a_relation_on_the_state_at_the_fault(tmp_path):
    # The profile evaluates invariants on the state the fault left, before recovery.
    profile = _write_profile(tmp_path, extra="  semantic_state_stage: fault_snapshot\n")
    report, state_id = _write_report(tmp_path, profile, row_overrides={
        "fault_semantic_state": {"a": {"epoch": 2}, "b": {"epoch": 1}},
        "semantic_state": {"a": {"epoch": 2}, "b": {"epoch": 2}},
    }, annotate=False)
    data = json.loads(report.read_text(encoding="utf-8"))
    annotate_result_checks(
        [data["control_result"], data["runtime_sweep_results"][0]], load_profile(profile), repo_root=ROOT,
    )
    row = data["runtime_sweep_results"][0]
    assert [item.get("semantic_state_stage") for item in row["invariant_violations"]] == ["fault_snapshot"]
    report.write_text(json.dumps(data), encoding="utf-8")
    bundle = tmp_path / "bundle"
    export_reproducer(report=report, state=state_id[:12], output=bundle, repo_root=ROOT)
    # The recovery repairs the epochs; the failure is in the state before it ran.
    run = _run_bundle(bundle, _fake_renode(tmp_path), RECOVERY_REPAIRS_EPOCH="1")
    assert run.returncode == 0, run.stdout
    result = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    assert result["fault_semantic_state"] == {"a": {"epoch": 2}, "b": {"epoch": 1}}
    assert result["semantic_state"] == {"a": {"epoch": 2}, "b": {"epoch": 2}}
    assert [item["relation"] for item in result["recurred_failures"]] == ["same_epoch"]


def test_bundle_carries_the_probe_and_the_modules_the_checker_imports(relation_bundle):
    bundle, _renode = relation_bundle
    meta = json.loads((bundle / "state/persistent_state.json").read_text(encoding="utf-8"))
    checks = meta["result_checks"]
    assert (bundle / "checks" / checks["state_probe"]).read_text(encoding="utf-8") == PROBE_SOURCE
    for name in ("repro_bundle_checks.py", "result_checks.py", "invariants.py", "fault_inject.py"):
        assert (bundle / "checks/scripts" / name).is_file()
    assert not (bundle / "checks/scripts/profile_loader.py").exists()
    assert not list((bundle / "checks").rglob("__pycache__"))
    # The checker runs with nothing but the bundle on its path.
    (bundle / "result.json").write_text(json.dumps({
        "observed_outcome": "success", "boot_slot": "exec",
        "semantic_state": {"a": {"epoch": 2}, "b": {"epoch": 1}}, "signals": {},
    }), encoding="utf-8")
    run = subprocess.run(
        [sys.executable, "-I", str(bundle / "checks/scripts/repro_bundle_checks.py")],
        cwd="/", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60,
        env={"PATH": os.environ.get("PATH", "")},
    )
    assert run.returncode == 0, run.stdout
    readme = (bundle / "README.md").read_text(encoding="utf-8")
    assert "## Checked Failures" in readme
    assert "state relation same_epoch" in readme


def test_export_carries_multi_cycle_rows_into_the_bundle(tmp_path):
    profile = _write_profile(tmp_path)
    # The relation failed on the state the third boot cycle left; a bundle boots once.
    cycles = [{"cycle": index, "boot_outcome": "success", "boot_slot": "exec",
               "semantic_state": {"a": {"epoch": 2}, "b": {"epoch": 2 if index < 2 else 1}}}
              for index in range(3)]
    report, state_id = _write_report(tmp_path, profile, row_overrides={"boot_cycles": cycles})
    bundle = tmp_path / "bundle"
    export_reproducer(report=report, state=state_id[:12], output=bundle, repo_root=ROOT)
    meta = json.loads((bundle / "state/persistent_state.json").read_text())
    assert meta["recovery_config"]["boot_cycles"] == 3
    assert len(meta["report_boot_cycles"]) == 3
    assert meta["result_checks"]["invariants"] == ["state_relations"]


def test_bundle_carries_recovery_setup_and_boot_cycle_hook(tmp_path):
    (tmp_path / "recovery_setup.py").write_text(
        "stimulus.queue_frame('uart', [1], idle_symbol='cut_fence')\n",
        encoding="utf-8",
    )
    (tmp_path / "next_boot.py").write_text(
        "assert stimulus is stimulus_api\nassert boot_role['phase'] == 'recovery'\n",
        encoding="utf-8",
    )
    profile = _write_profile(
        tmp_path,
        f"symbols_elf: {ROOT / 'examples/recovery_coverage_parity/firmware.elf'}\n"
        "setup_script: recovery_setup.py\n"
        "fault_sweep:\n"
        "  boot_cycles: 2\n"
        "  boot_cycle_hook: next_boot.py\n"
        "  firmware_reset_symbol: cut_fence\n"
        "  stimulus_tick_counter_symbol: cut_fence\n"
        "  stimulus_scheduler_state_symbol: cut_fence\n",
    )
    cycles = [
        {
            "cycle": index,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "semantic_state": {"a": {"epoch": 2}, "b": {"epoch": 1}},
        }
        for index in range(2)
    ]
    report, state_id = _write_report(
        tmp_path, profile, row_overrides={"boot_cycles": cycles}
    )
    bundle = tmp_path / "bundle"

    export_reproducer(
        report=report, state=state_id[:12], output=bundle, repo_root=ROOT
    )

    meta = json.loads((bundle / "state/persistent_state.json").read_text())
    assert meta["recovery_config"]["setup_script"] == "hooks/recovery_setup.py"
    assert meta["recovery_config"]["boot_cycle_hook"] == "hooks/next_boot.py"
    assert meta["recovery_config"]["firmware_reset_symbol"] == "cut_fence"
    assert meta["recovery_config"]["stimulus_tick_counter_symbol"] == "cut_fence"
    assert meta["recovery_config"]["stimulus_scheduler_state_symbol"] == "cut_fence"
    assert (bundle / "hooks/recovery_setup.py").is_file()
    assert (bundle / "hooks/next_boot.py").is_file()
    symbol_addresses = meta["recovery_config"]["symbol_addresses"]
    assert symbol_addresses["cut_fence"] == ["0x10000014"]
    # The analysis ELF wins when both it and the loaded bootloader define a name.
    assert symbol_addresses["Reset_Handler"] == ["0x10000028"]

    source = (bundle / "reproduce_recovery.py").read_text(encoding="utf-8")
    assert "cpu_ref.AddHook(init_pc & ~1, _reset_entry_observed)" in source
    assert "if stimulus.reset_pending:" in source
    tree = ast.parse(source)
    resolver = next(
        node for node in tree.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "_standalone_symbol_addresses"
    )
    namespace = {}
    exec(
        compile(ast.Module(body=[resolver], type_ignores=[]), str(bundle), "exec"),
        namespace,
    )

    class LoadedBootloaderBus:
        def GetSymbolAddress(self, _name):
            raise KeyError("analysis-only symbol is not loaded")

    assert namespace["_standalone_symbol_addresses"](
        LoadedBootloaderBus(), meta["recovery_config"], "cut_fence"
    ) == [0x10000014]


def test_exported_lookup_names_the_overridden_elf_without_a_symbol_table(tmp_path):
    import struct
    from elftools.elf.elffile import ELFFile
    from tardigrade import cli

    original = ROOT / 'examples/phase2_mram_parity/firmware_deferred.elf'
    with original.open('rb') as stream:
        elf = ELFFile(stream)
        index = next(index for index, section in enumerate(elf.iter_sections())
                     if section.name == '.symtab')
        type_offset = int(elf['e_shoff']) + index * int(elf['e_shentsize']) + 4
    data = bytearray(original.read_bytes())
    struct.pack_into('<I', data, type_offset, 1)
    stripped = tmp_path / 'stripped.elf'
    stripped.write_bytes(data)
    profile = _write_profile(tmp_path)
    report, state_id = _write_report(tmp_path, profile)
    bundle = tmp_path / 'bundle'
    assert cli.main(['export-repro', '--report', str(report), '--state', state_id[:12],
                     '--elf', str(stripped), '--output', str(bundle), '--repo-root', str(ROOT)]) == 0
    metadata = json.loads((bundle / 'state/persistent_state.json').read_text())
    source = bundle / 'reproduce_recovery.py'
    tree = ast.parse(source.read_text())
    resolver = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                    and node.name == '_standalone_symbol_addresses')
    namespace = {}
    exec(compile(ast.Module(body=[resolver], type_ignores=[]), str(source), 'exec'), namespace)
    with pytest.raises(ValueError) as error:
        namespace['_standalone_symbol_addresses'](None, metadata['recovery_config'], 'requested_function')
    assert str(stripped) in str(error.value)
    assert 'requested_function' in str(error.value)
    assert 'no symbol table' in str(error.value)


def test_standalone_reset_gate_and_logical_cycle_preserve_reset_context() -> None:
    source = _render_reproduce_recovery_py()
    tree = ast.parse(source)
    functions = {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        and node.name in {
            "_reset_gate_satisfied",
            "_clear_sticky_after_reset",
            "_enrich_probe_context_with_boot_role",
        }
    }
    namespace = {
        "terminal_after_reset": True,
        "boot_role": {"cycle": 0, "reset_kind": "power_on"},
        "reset_completion": {"observed": False},
        "sticky_vtor": {"captured": True, "value": 7, "slot": "exec"},
        "sticky_pc": {"captured": True, "value": 9, "slot": "exec"},
    }
    exec(
        compile(
            ast.Module(body=list(functions.values()), type_ignores=[]),
            "reproduce_recovery.py",
            "exec",
        ),
        namespace,
    )

    assert namespace["_reset_gate_satisfied"]() is False
    namespace["boot_role"].update(cycle=1, reset_kind="firmware_requested")
    assert namespace["_reset_gate_satisfied"]() is False
    namespace["reset_completion"]["observed"] = True
    assert namespace["_reset_gate_satisfied"]() is True
    namespace["_clear_sticky_after_reset"]()
    assert namespace["sticky_vtor"] == {
        "captured": False, "value": 0, "slot": None,
    }
    assert namespace["sticky_pc"] == {
        "captured": False, "value": 0, "slot": None,
    }

    context = {}
    namespace["_enrich_probe_context_with_boot_role"](
        context,
        {"cycle": 1, "reset_kind": "firmware_requested"},
        0,
    )
    assert context["boot_role"]["cycle"] == context["cycle"] == 0
    assert context["boot_role"]["reset_kind"] == "firmware_requested"
    assert "cycle=0, boot_role=boot_role" in source
    assert "'reset_kind': str(boot_role.get('reset_kind') or 'power_on')" in source


def test_bundle_uses_the_audits_resolved_auto_volatile_regions(tmp_path):
    profile = _write_profile(
        tmp_path,
        "memory:\n"
        "  volatile_regions: auto\n",
    )
    resolved = [
        {
            "name": "sram",
            "base": 0x20000000,
            "size": 0x1000,
            "source": "memory.sram",
        },
        {
            "name": "auto:scratch@0x21000000",
            "base": 0x21000000,
            "size": 0x80,
            "source": "auto",
        },
    ]
    report, state_id = _write_report(
        tmp_path,
        profile,
        row_overrides={"resolved_volatile_regions": resolved},
    )
    bundle = tmp_path / "bundle"

    export_reproducer(
        report=report, state=state_id[:12], output=bundle, repo_root=ROOT
    )

    recovery = json.loads(
        (bundle / "state/persistent_state.json").read_text(encoding="utf-8")
    )["recovery_config"]
    assert recovery["volatile_regions_auto"] is False
    assert recovery["volatile_regions"] == [
        {**region, "base": "0x{:08X}".format(region["base"])}
        for region in resolved
    ]


def test_bundle_falls_back_to_runtime_auto_volatile_discovery(tmp_path):
    profile_path = _write_profile(
        tmp_path,
        "memory:\n"
        "  volatile_regions: auto\n",
    )
    report, state_id = _write_report(tmp_path, profile_path)
    bundle = tmp_path / "bundle"

    export_reproducer(
        report=report, state=state_id[:12], output=bundle, repo_root=ROOT
    )

    recovery = json.loads(
        (bundle / "state/persistent_state.json").read_text(encoding="utf-8")
    )["recovery_config"]
    profile = load_profile(profile_path)
    assert recovery["volatile_regions_auto"] is True
    assert recovery["volatile_regions"][0] == {
        "name": "sram",
        "base": "0x{:08X}".format(profile.memory.sram_start),
        "size": profile.memory.sram_end - profile.memory.sram_start,
        "source": "memory.sram",
    }
    assert recovery["volatile_auto_exclusions"]


def test_bundle_carries_retained_regions_and_recorded_reset_bytes(tmp_path):
    (tmp_path / "reset.bin").write_bytes(bytes([0x01, 0x02]))
    profile = _write_profile(
        tmp_path,
        "memory:\n"
        "  volatile_regions:\n"
        "    - auto\n"
        "    - {name: regs, base: 0x21000000, size: 8, fill: 0xEE, fill_file: reset.bin}\n"
        "  retained_regions:\n"
        "    - {name: latch, base: 0x21000002, size: 2, fill: 0x44}\n",
    )
    resolved = [
        {
            "name": "regs",
            "base": 0x21000000,
            "size": 8,
            "source": "explicit",
            "fill": 0xEE,
            "fill_data": "0102",
        },
    ]
    report, state_id = _write_report(
        tmp_path,
        profile,
        row_overrides={"resolved_volatile_regions": resolved},
    )
    # The row records the reset bytes, so the image file is not read again.
    (tmp_path / "reset.bin").unlink()
    bundle = tmp_path / "bundle"

    export_reproducer(
        report=report, state=state_id[:12], output=bundle, repo_root=ROOT
    )

    recovery = json.loads(
        (bundle / "state/persistent_state.json").read_text(encoding="utf-8")
    )["recovery_config"]
    assert recovery["volatile_regions"] == [
        {**region, "base": "0x{:08X}".format(region["base"])}
        for region in resolved
    ]
    assert recovery["retained_regions"] == [
        {"base": "0x21000002", "size": 2, "fill": 0x44}
    ]


@pytest.mark.parametrize(
    ("row_fields", "expected"),
    [
        ({"boot_role": {"reset_kind": "power_loss", "cycle": 0}}, "power_loss"),
        ({"initial_reset_kind": "warm"}, "warm"),
        ({}, "power_loss"),
    ],
)
def test_bundle_boots_from_the_reset_kind_the_row_recorded(tmp_path, row_fields, expected):
    profile = _write_profile(tmp_path)
    report, state_id = _write_report(tmp_path, profile, row_overrides=row_fields)
    bundle = tmp_path / "bundle"

    export_reproducer(
        report=report, state=state_id[:12], output=bundle, repo_root=ROOT
    )

    recovery = json.loads(
        (bundle / "state/persistent_state.json").read_text(encoding="utf-8")
    )["recovery_config"]
    assert recovery["initial_reset_kind"] == expected

    # A frame bound to that reset is delivered under the role the bundle
    # builds from it, and cancelled under the power-on label it used before.
    from stimulus import StimulusAPI

    def sent_under(reset_kind):
        sent = []
        hooks = {}
        api = StimulusAPI(
            peripheral_resolver=lambda _name: sent.append,
            hook_installer=lambda symbol, callback: hooks.setdefault(symbol, callback) and symbol,
            hook_remover=lambda token: hooks.pop(token, None),
            boot_index_provider=lambda: 0,
            reset_kind_provider=lambda: reset_kind,
        )
        api.queue_frame(
            "uart", b"x", delivery="during_operation", operation_symbol="nvm",
            require_previous_reset_kind=expected,
        )
        if "nvm" in hooks:  # a cancelled frame leaves no hook behind
            hooks["nvm"]()
        return sent

    assert sent_under(recovery["initial_reset_kind"]) == [b"x"]
    if expected != "power_on":
        assert sent_under("power_on") == []


def test_bundle_stages_runtime_imports_and_explicit_support_tree(tmp_path):
    (tmp_path / "framing.py").write_text("FRAME = 'aa'\n", encoding="utf-8")
    (tmp_path / "pacer.py").write_text(
        "import framing\n"
        "def queue(*args): return framing.FRAME\n"
        "def queue_repeat(*args): return framing.FRAME\n",
        encoding="utf-8",
    )
    support = tmp_path / "support"
    support.mkdir()
    (support / "extra.py").write_text("VALUE = 7\n", encoding="utf-8")
    (tmp_path / "recovery_setup.resc").write_text(
        'python "import pacer; pacer.queue(stimulus, setup_args)"\n',
        encoding="utf-8",
    )
    (tmp_path / "next_boot.py").write_text(
        "from pacer import queue_repeat\n"
        "import os, sys\n"
        "sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'support'))\n"
        "import extra\n"
        "assert queue_repeat() == 'aa' and extra.VALUE == 7\n",
        encoding="utf-8",
    )
    profile = _write_profile(
        tmp_path,
        "setup_script: recovery_setup.resc\n"
        "bundle_support_files: [support]\n"
        "fault_sweep:\n"
        "  boot_cycles: 2\n"
        "  boot_cycle_hook: next_boot.py\n",
    )
    report, state_id = _write_report(tmp_path, profile)
    bundle = tmp_path / "bundle"

    export_reproducer(
        report=report, state=state_id[:12], output=bundle, repo_root=ROOT
    )

    meta = json.loads(
        (bundle / "state/persistent_state.json").read_text(encoding="utf-8")
    )
    expected = [
        "hooks/framing.py",
        "hooks/next_boot.py",
        "hooks/pacer.py",
        "hooks/recovery_setup.resc",
        "hooks/support/extra.py",
    ]
    assert meta["bundle_manifest"]["runtime_files"] == expected
    assert all((bundle / relative).is_file() for relative in expected)
    run = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            "import runpy,sys; sys.path.insert(0, {!r}); runpy.run_path({!r})".format(
                str(bundle / "hooks"), str(bundle / "hooks/next_boot.py")
            ),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=30,
    )
    assert run.returncode == 0, run.stdout


def test_bundle_stages_relative_imports_inside_hook_packages(tmp_path):
    package = tmp_path / "hookpkg"
    package.mkdir()
    (package / "__init__.py").write_text(
        "from .helper import VALUE\n", encoding="utf-8"
    )
    (package / "helper.py").write_text("VALUE = 7\n", encoding="utf-8")
    hook = tmp_path / "next_boot.py"
    hook.write_text("import hookpkg\nassert hookpkg.VALUE == 7\n", encoding="utf-8")
    staged = tmp_path / "staged"

    manifest = stage_runtime_sources(
        scripts=[hook], support_paths=[], stage_dir=staged, repo_root=tmp_path
    )

    assert manifest == [
        "hooks/hookpkg/__init__.py",
        "hooks/hookpkg/helper.py",
        "hooks/next_boot.py",
    ]
    run = subprocess.run(
        [sys.executable, "-I", "-c", "import sys; sys.path.insert(0, {!r}); import hookpkg".format(str(staged))],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert run.returncode == 0, run.stderr


def test_bundle_rewrites_origin_and_cwd_relative_resc_includes(tmp_path):
    hooks = tmp_path / "hooks_src"
    hooks.mkdir()
    common = tmp_path / "common"
    common.mkdir()
    (hooks / "origin.resc").write_text("# origin\n", encoding="utf-8")
    (common / "cwd.resc").write_text("# cwd\n", encoding="utf-8")
    setup = hooks / "setup.resc"
    setup.write_text(
        "include @$ORIGIN/origin.resc\ninclude @common/cwd.resc\n",
        encoding="utf-8",
    )
    staged = tmp_path / "staged"

    stage_runtime_sources(
        scripts=[setup], support_paths=[], stage_dir=staged, repo_root=tmp_path
    )

    assert (staged / "origin.resc").is_file()
    assert (staged / "common/cwd.resc").is_file()
    assert (staged / "setup.resc").read_text(encoding="utf-8") == (
        'include @"$ORIGIN/origin.resc"\n'
        'include @"$ORIGIN/common/cwd.resc"\n'
    )


def test_bundle_scans_multiline_resc_python_and_declared_python_encoding(tmp_path):
    (tmp_path / "helper.py").write_bytes(
        b"# coding: latin-1\nVALUE = 'caf\xe9'\n"
    )
    setup = tmp_path / "setup.resc"
    setup.write_text('python """\nimport helper\n"""\n', encoding="utf-8")
    staged = tmp_path / "staged"

    stage_runtime_sources(
        scripts=[setup], support_paths=[], stage_dir=staged, repo_root=tmp_path
    )

    assert (staged / "helper.py").read_bytes().startswith(b"# coding: latin-1")


def test_bundle_names_unparseable_runtime_source(tmp_path):
    hook = tmp_path / "broken.py"
    hook.write_text("def broken(:\n", encoding="utf-8")

    with pytest.raises(ValueError, match=r"broken\.py"):
        stage_runtime_sources(
            scripts=[hook], support_paths=[], stage_dir=tmp_path / "staged",
            repo_root=tmp_path,
        )


def test_bundle_observation_carries_reference_atomicity_telemetry() -> None:
    cycles = [{"cycle": 0, "semantic_state": {"epoch": 2}}]
    sequence = {"phase_records": [{"fault_injection": False}]}

    observed = bundle_observation(
        {"boot_cycles": cycles}, {"update_sequence": sequence}
    )

    assert observed["boot_cycles"] == cycles
    assert observed["update_sequence"] == sequence


def test_bundle_observation_preserves_initial_and_final_boot_outcomes() -> None:
    cycles = [
        {"cycle": 0, "boot_outcome": "hard_fault"},
        {"cycle": 1, "boot_outcome": "success"},
    ]

    dry_run = bundle_observation(
        {"boot_outcome": "hard_fault", "boot_cycles": cycles}, {}
    )
    standalone = bundle_observation(
        {
            "observed_outcome": "success",
            "boot_outcome": "hard_fault",
            "final_boot_outcome": "success",
            "boot_cycles": cycles,
        },
        {},
    )

    assert dry_run["boot_outcome"] == standalone["boot_outcome"] == "hard_fault"
    assert dry_run["final_boot_outcome"] == standalone["final_boot_outcome"] == "success"


def test_reference_atomicity_failure_comparison_keeps_stage_evidence() -> None:
    import repro_bundle_checks as bundle_checks

    def failure(after_cut, after_repeat):
        return bundle_checks.invariant_failures([{
            "name": "reference_state_atomicity",
            "details": {
                "after_cut": after_cut,
                "after_repeat": after_repeat,
            },
        }])[0]

    recorded = failure(
        [{"path": "config.alpha", "actual": 1}],
        [{"path": "config.beta", "actual": 2}],
    )
    same = failure(
        [{"actual": 1, "path": "config.alpha"}],
        [{"actual": 2, "path": "config.beta"}],
    )
    other_path = failure(
        [{"path": "config.gamma", "actual": 1}],
        [{"path": "config.beta", "actual": 2}],
    )
    other_value = failure(
        [{"path": "config.alpha", "actual": 9}],
        [{"path": "config.beta", "actual": 2}],
    )

    assert bundle_checks.compare_failures([recorded], [same])["recurred"] == [recorded]
    assert bundle_checks.compare_failures([recorded], [other_path])["changed"]
    assert bundle_checks.compare_failures([recorded], [other_value])["changed"]
    missing_evidence = bundle_checks.invariant_failures([{
        "name": "reference_state_atomicity",
        "details": {},
    }])[0]
    comparison = bundle_checks.compare_failures([recorded], [missing_evidence])
    assert comparison["recurred"] == []
    assert comparison["changed"][0]["observed_now"] is None


def test_bundle_without_declared_dynamic_import_reports_the_missing_module(tmp_path):
    support = tmp_path / "support"
    support.mkdir()
    (support / "extra.py").write_text("VALUE = 7\n", encoding="utf-8")
    (tmp_path / "next_boot.py").write_text(
        "import os, sys\n"
        "sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'support'))\n"
        "import extra\n",
        encoding="utf-8",
    )
    profile = _write_profile(
        tmp_path,
        "fault_sweep:\n"
        "  boot_cycles: 2\n"
        "  boot_cycle_hook: next_boot.py\n",
    )
    report, state_id = _write_report(tmp_path, profile)
    bundle = tmp_path / "bundle"
    export_reproducer(
        report=report, state=state_id[:12], output=bundle, repo_root=ROOT
    )

    run = subprocess.run(
        [sys.executable, "-I", str(bundle / "hooks/next_boot.py")],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=30,
    )
    assert run.returncode != 0
    assert "No module named 'extra'" in run.stdout


def test_a_row_whose_boot_cycles_all_left_the_same_state_is_checked(tmp_path):
    profile = _write_profile(tmp_path)
    cycles = [{"cycle": index, "boot_outcome": "success", "boot_slot": "exec",
               "semantic_state": {"a": {"epoch": 2}, "b": {"epoch": 1}}} for index in range(3)]
    report, state_id = _write_report(tmp_path, profile, row_overrides={"boot_cycles": cycles})
    bundle = tmp_path / "bundle"
    export_reproducer(report=report, state=state_id[:12], output=bundle, repo_root=ROOT)
    meta = json.loads((bundle / "state/persistent_state.json").read_text(encoding="utf-8"))
    assert meta["result_checks"]["invariants"] == ["state_relations"]
    assert [item["relation"] for item in meta["expected_failures"]] == ["same_epoch"]
    assert _run_bundle(bundle, _fake_renode(tmp_path)).returncode == 0


def test_multi_cycle_bundle_evaluates_checks_on_the_final_cycle(tmp_path):
    profile = _write_profile(tmp_path)
    cycles = [{"cycle": index, "boot_outcome": "success", "boot_slot": "exec",
               "semantic_state": {"a": {"epoch": 2}, "b": {"epoch": 1 + index}}} for index in range(2)]
    report, state_id = _write_report(
        tmp_path, profile, annotate=False,
        row_overrides={"boot_cycles": cycles, "boot_outcome": "no_boot", "boot_slot": None},
    )
    bundle = tmp_path / "bundle"
    export_reproducer(report=report, state=state_id[:12], output=bundle, repo_root=ROOT)
    checks = json.loads((bundle / "state/persistent_state.json").read_text(encoding="utf-8"))["result_checks"]
    assert checks["invariants"] == ["state_relations"]
    assert checks["skipped_checks"] == []


def test_bundle_compares_first_boot_memory_failure_with_first_boot(tmp_path):
    reported = [_memory_cycle(0, 3), _memory_cycle(1, 25)]
    bundle = _export_memory_check_bundle(tmp_path, reported)
    meta = json.loads(
        (bundle / "state/persistent_state.json").read_text(encoding="utf-8")
    )

    assert [(item["boot_cycle"], item["observed"]) for item in meta["expected_failures"]] == [
        (0, 3)
    ]
    status, result = _verify_memory_result(
        bundle, [_memory_cycle(0, 3), _memory_cycle(1, 25)]
    )

    assert status == 0
    assert result["matches_report"] is True
    assert [(item["boot_cycle"], item["observed"]) for item in result["recurred_failures"]] == [
        (0, 3)
    ]


@pytest.mark.parametrize(
    "observed",
    [
        [_memory_cycle(0, 25), _memory_cycle(1, 1)],
        [_memory_cycle(0, 25), _memory_cycle(1, 25)],
    ],
)
def test_bundle_rejects_cross_cycle_or_missing_memory_failure(
    tmp_path, observed
):
    bundle = _export_memory_check_bundle(
        tmp_path, [_memory_cycle(0, 3), _memory_cycle(1, 25)]
    )

    status, result = _verify_memory_result(bundle, observed)

    assert status != 0
    assert result["matches_report"] is False
    assert [item["boot_cycle"] for item in result["missing_failures"]] == [0]
    if observed[1]["failed_memory_checks"]:
        assert [item["boot_cycle"] for item in result["unrecorded_failures"]] == [1]


def test_bundle_compares_repeat_boot_memory_failure_with_repeat_boot(tmp_path):
    reported = [_memory_cycle(0, 25), _memory_cycle(1, 1)]
    bundle = _export_memory_check_bundle(tmp_path, reported)

    status, result = _verify_memory_result(
        bundle, [_memory_cycle(0, 25), _memory_cycle(1, 1)]
    )
    assert status == 0
    assert result["matches_report"] is True
    assert [(item["boot_cycle"], item["observed"]) for item in result["recurred_failures"]] == [
        (1, 1)
    ]

    status, result = _verify_memory_result(
        bundle, [_memory_cycle(0, 25), _memory_cycle(1, 25)]
    )
    assert status != 0
    assert result["matches_report"] is False
    assert [item["boot_cycle"] for item in result["missing_failures"]] == [1]


def test_failed_memory_checks_are_compared_with_the_row(tmp_path):
    import repro_bundle_checks as bundle_checks

    recorded = bundle_checks.memory_check_failures({"signals": {"failed_memory_checks": [
        {"index": 3, "address": "0x2003F00C", "op": "eq", "expected": 1, "actual": 0,
         "summary": "memory_check[3] @ 0x2003F00C: actual 0x00000000 (0) does not satisfy eq 1"},
    ]}})
    same_check_other_value = bundle_checks.memory_check_failures({"failed_memory_checks": [
        {"index": 3, "address": "0x2003F00C", "op": "eq", "expected": 1, "actual": 7, "ok": False},
    ]})
    other_check = bundle_checks.memory_check_failures({"success_checks": {"memory_checks": [
        {"index": 3, "address": "0x2003F00C", "op": "eq", "expected": 1, "actual": 1, "ok": True},
        {"index": 4, "address": "0x2003F010", "op": "eq", "expected": 1, "actual": 0, "ok": False},
    ]}})
    assert bundle_checks.compare_failures(recorded, recorded)["recurred"] == recorded
    other_value = bundle_checks.compare_failures(recorded, same_check_other_value)
    assert (other_value["recurred"], other_value["missing"], other_value["unrecorded"]) == ([], [], [])
    assert [(item["observed"], item["observed_now"]) for item in other_value["changed"]] == [(0, 7)]
    differs = bundle_checks.compare_failures(recorded, other_check)
    assert [item["index"] for item in differs["missing"]] == [3]
    assert [item["index"] for item in differs["unrecorded"]] == [4]
    # A row that names no check is met by any failed memory check.
    unspecific = bundle_checks.memory_check_failures({"failed_memory_checks": [
        {"index": None, "summary": "memory_checks: one or more checks did not hold"},
    ]})
    met = bundle_checks.compare_failures(unspecific, other_check)
    assert (len(met["recurred"]), met["missing"], met["unrecorded"]) == (1, [], [])
    assert bundle_checks.compare_failures(unspecific, [])["missing"] == unspecific
    cycle_zero = [dict(unspecific[0], boot_cycle=0)]
    cycle_one = [dict(other_check[0], boot_cycle=1)]
    cross_cycle = bundle_checks.compare_failures(cycle_zero, cycle_one)
    assert cross_cycle["missing"] == cycle_zero
    assert cross_cycle["unrecorded"] == cycle_one

    # Reports from before per-cycle observations remain top-level compatible.
    assert bundle_checks.cycle_memory_check_failures(
        {"failed_memory_checks": [{"index": 3, "actual": 0}]}
    ) == bundle_checks.memory_check_failures(
        {"failed_memory_checks": [{"index": 3, "actual": 0}]}
    )
    assert bundle_checks.cycle_memory_check_failures(
        {
            "boot_cycles": [],
            "failed_memory_checks": [{"index": 3, "actual": 0}],
        }
    ) == []


@pytest.mark.parametrize("cycles", [None, {}, "cycle-zero"])
def test_present_malformed_boot_cycles_do_not_use_legacy_fallback(cycles):
    import repro_bundle_checks as bundle_checks

    with pytest.raises(ValueError, match="boot_cycles must be a list"):
        bundle_checks.cycle_memory_check_failures({
            "boot_cycles": cycles,
            "failed_memory_checks": [{"index": 3, "actual": 0}],
        })


def test_non_mapping_boot_cycle_fails_closed():
    import repro_bundle_checks as bundle_checks

    with pytest.raises(ValueError, match=r"boot_cycles\[1\] must be a mapping"):
        bundle_checks.cycle_memory_check_failures({
            "boot_cycles": [
                _memory_cycle(0, 25),
                None,
            ],
            "failed_memory_checks": [{"index": 3, "actual": 0}],
        })


def test_bundle_verification_surfaces_malformed_observed_cycles(tmp_path):
    import repro_bundle_checks as bundle_checks

    bundle = _export_memory_check_bundle(
        tmp_path, [_memory_cycle(0, 3), _memory_cycle(1, 25)]
    )
    result = _standalone_memory_result([
        _memory_cycle(0, 3), _memory_cycle(1, 25),
    ])
    result["boot_cycles"] = None
    (bundle / "result.json").write_text(json.dumps(result), encoding="utf-8")

    with pytest.raises(ValueError, match="boot_cycles must be a list"):
        bundle_checks.verify_bundle(bundle, out=io.StringIO())


def _write_cut_word_profile(
    tmp_path: Path,
    *,
    boot_cycles: int = 1,
    platform: Path | None = None,
    flash_backend: str | None = None,
) -> Path:
    profile = tmp_path / f"cut_word_profile_{boot_cycles}.yaml"
    if platform is not None:
        profile.write_text(
            "schema_version: 1\n"
            f"name: bundle_checks_cut_word_{boot_cycles}\n"
            f"platform: {platform}\n"
            f"flash_backend: {flash_backend or 'faultFlash'}\n"
            "bootloader:\n"
            f"  elf: {ROOT / 'examples/phase2_mram_parity/firmware_deferred.elf'}\n"
            "  entry: 0x10000000\n"
            "memory:\n"
            "  sram: { start: 0x20000000, end: 0x20002000 }\n"
            "  write_granularity: 8\n"
            "  slots:\n"
            "    exec: { base: 0x10100000, size: 0x4000 }\n"
            "success_criteria:\n"
            "  vtor_in_slot: exec\n"
            "fault_sweep:\n"
            "  mode: runtime\n"
            "  evaluation_mode: execute\n"
            f"  boot_cycles: {boot_cycles}\n",
            encoding="utf-8",
        )
        return profile
    profile.write_text(
        f"base_profile: {BASE_PROFILE}\n"
        f"name: bundle_checks_cut_word_{boot_cycles}\n"
        "fault_sweep:\n"
        f"  boot_cycles: {boot_cycles}\n",
        encoding="utf-8",
    )
    return profile


def _export_cut_word_bundle(
    tmp_path: Path,
    *,
    cut_address: str = "0x10100200",
    boot_cycles: int = 1,
    platform: Path | None = None,
    flash_backend: str | None = None,
) -> Path:
    profile = _write_cut_word_profile(
        tmp_path,
        boot_cycles=boot_cycles,
        platform=platform,
        flash_backend=flash_backend,
    )
    cut_int = int(cut_address, 0)
    nvm = bytearray(0x4000)
    base_addr = cut_int - EPOCH_A
    state_id = PersistentState.from_bytes(
        nvm,
        name="nvm",
        base_address=base_addr,
        uncorrectable_words=(("nvm", EPOCH_A),),
    ).identity_hex().lower()
    cycle_rows = [
        {
            "cycle": idx,
            "boot_outcome": "hard_fault",
            "boot_slot": None,
            "finding_class": "uncorrectable_read_of_cut_word",
            "finding_address": cut_address,
            "finding_codes": ["uncorrectable_read_of_cut_word"],
            "signals": {
                "uncorrectable_words_at_fault": [cut_address],
                "uncorrectable_read": {
                    "read_observed": True,
                    "word_addresses": [cut_address],
                },
            },
        }
        for idx in range(boot_cycles)
    ]
    control = {
        "is_control": True,
        "fault_at": -1,
        "fault_type": "control",
        "fault_injected": False,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "recoverable",
        "signals": {},
    }
    row = {
        "fault_at": 2,
        "fault_requested": 2,
        "fault_type": "rs",
        "fault_injected": True,
        "fault_address": cut_address,
        "boot_outcome": "hard_fault",
        "boot_slot": None,
        "fault_class": "hard_fault",
        "actual_writes": 1,
        "finding_class": "uncorrectable_read_of_cut_word",
        "finding_address": cut_address,
        "finding_codes": ["uncorrectable_read_of_cut_word"],
        "uncorrectable_cut_word_cycles": list(range(boot_cycles)),
        "signals": cycle_rows[0]["signals"],
        "_pre_recovery_state": {
            "base_address": f"0x{base_addr:08X}",
            "size": len(nvm),
            "zlib_b64": base64.b64encode(zlib.compress(bytes(nvm), level=1)).decode("ascii"),
            "uncorrectable_words": [cut_address],
        },
        "recovery_state_search": {
            "generation": 1,
            "state_identity": state_id,
            "reused": False,
            "cut_count": 1,
            "cuts": [{
                "cut": 1,
                "operation": "write",
                "operation_index": 2,
                "fault_type": "power_loss",
                "address": cut_address,
                "offset": EPOCH_A,
                "size": 16,
            }],
            "chain": {"cut_count": 1, "text": f"write[2]@{cut_address}"},
        },
    }
    if boot_cycles > 1:
        row["boot_cycles"] = cycle_rows
    report = {
        "profile": f"bundle_checks_cut_word_{boot_cycles}",
        "profile_path": str(profile),
        "verdict": "FAIL",
        "renode_version": "Renode v1.17.1.40905",
        "control_result": control,
        "runtime_sweep_results": [row],
    }
    report_path = tmp_path / f"report_{boot_cycles}.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    bundle = tmp_path / f"bundle_{boot_cycles}"
    export_reproducer(
        report=report_path, state=state_id[:12], output=bundle, repo_root=ROOT
    )
    return bundle


def test_bundle_verifies_uncorrectable_read_of_cut_word_attribution(tmp_path):
    import repro_bundle_checks as bundle_checks

    cut_address = "0x08040200"
    bundle = _export_cut_word_bundle(tmp_path, cut_address=cut_address, boot_cycles=1)
    meta = json.loads((bundle / "state/persistent_state.json").read_text(encoding="utf-8"))
    assert meta["result_checks"]["check_uncorrectable_cut_word"] is True
    assert meta["result_checks"]["row_inputs"]["fault_address"] == cut_address
    assert meta["unchecked_failures"] == []
    assert [
        (item["kind"], item["finding"], item["boot_cycle"], item["observed"])
        for item in meta["expected_failures"]
    ] == [("uncorrectable_cut_word", "uncorrectable_read_of_cut_word", 0, cut_address)]

    # 1. Hard fault reading the marked cut word reproduces and matches.
    matching_result = {
        "observed_outcome": "hard_fault",
        "boot_outcome": "hard_fault",
        "final_boot_outcome": "hard_fault",
        "boot_slot": None,
        "uncorrectable_words": [cut_address],
        "signals": {
            "uncorrectable_words_at_fault": [cut_address],
            "uncorrectable_read": {"read_observed": True, "word_addresses": [cut_address]},
        },
        "boot_cycles": [{
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "boot_slot": None,
            "signals": {
                "uncorrectable_words_at_fault": [cut_address],
                "uncorrectable_read": {"read_observed": True, "word_addresses": [cut_address]},
            },
        }],
    }
    (bundle / "result.json").write_text(json.dumps(matching_result), encoding="utf-8")
    status = bundle_checks.verify_bundle(bundle, out=io.StringIO())
    verified = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    assert status == 0
    assert verified["matches_report"] is True
    assert verified["unchecked_failures"] == []
    assert verified["finding_class"] == "uncorrectable_read_of_cut_word"
    assert verified["finding_address"] == cut_address
    assert verified["uncorrectable_cut_word_cycles"] == [0]

    # 2. Hard fault without reading the marked cut word fails verification.
    for bad_read in (
        {"read_observed": False, "word_addresses": []},
        {"read_observed": True, "word_addresses": ["0x08040210"]},
    ):
        mismatch_result = {
            "observed_outcome": "hard_fault",
            "boot_outcome": "hard_fault",
            "final_boot_outcome": "hard_fault",
            "boot_slot": None,
            "uncorrectable_words": [cut_address],
            "signals": {
                "uncorrectable_words_at_fault": [cut_address],
                "uncorrectable_read": bad_read,
            },
            "boot_cycles": [{
                "cycle": 0,
                "boot_outcome": "hard_fault",
                "boot_slot": None,
                "signals": {
                    "uncorrectable_words_at_fault": [cut_address],
                    "uncorrectable_read": bad_read,
                },
            }],
        }
        (bundle / "result.json").write_text(json.dumps(mismatch_result), encoding="utf-8")
        status = bundle_checks.verify_bundle(bundle, out=io.StringIO())
        verified = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
        assert status != 0
        assert verified["matches_report"] is False
        assert len(verified["missing_failures"]) == 1
        assert verified["missing_failures"][0]["finding"] == "uncorrectable_read_of_cut_word"
        assert verified["missing_failures"][0]["observed"] == cut_address


def test_bundle_verifies_multi_cycle_uncorrectable_cut_word_per_cycle(tmp_path):
    import repro_bundle_checks as bundle_checks

    cut_address = "0x08040200"
    bundle = _export_cut_word_bundle(tmp_path, cut_address=cut_address, boot_cycles=2)

    def _cycle(index: int, read_observed: bool, words: list[str]) -> dict:
        return {
            "cycle": index,
            "boot_outcome": "hard_fault",
            "boot_slot": None,
            "signals": {
                "uncorrectable_words_at_fault": [cut_address],
                "uncorrectable_read": {
                    "read_observed": read_observed,
                    "word_addresses": words,
                },
            },
        }

    # Both cycles reading the marked cut word match.
    both_match = {
        "observed_outcome": "hard_fault",
        "boot_outcome": "hard_fault",
        "final_boot_outcome": "hard_fault",
        "boot_cycles": [
            _cycle(0, True, [cut_address]),
            _cycle(1, True, [cut_address]),
        ],
    }
    (bundle / "result.json").write_text(json.dumps(both_match), encoding="utf-8")
    assert bundle_checks.verify_bundle(bundle, out=io.StringIO()) == 0
    verified = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    assert verified["matches_report"] is True
    assert verified["uncorrectable_cut_word_cycles"] == [0, 1]

    # Cycle 0 reads cut word, cycle 1 hard-faults without reading cut word -> fails.
    only_cycle0 = {
        "observed_outcome": "hard_fault",
        "boot_outcome": "hard_fault",
        "final_boot_outcome": "hard_fault",
        "boot_cycles": [
            _cycle(0, True, [cut_address]),
            _cycle(1, False, []),
        ],
    }
    (bundle / "result.json").write_text(json.dumps(only_cycle0), encoding="utf-8")
    status = bundle_checks.verify_bundle(bundle, out=io.StringIO())
    verified = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    assert status != 0
    assert verified["matches_report"] is False
    assert [item["boot_cycle"] for item in verified["recurred_failures"]] == [0]
    assert [item["boot_cycle"] for item in verified["missing_failures"]] == [1]


def test_reproduce_recovery_records_per_cycle_uncorrectable_reads_and_clears_between_cycles(
    tmp_path,
):
    cut_address = "0x10100200"
    bundle = _export_cut_word_bundle(tmp_path, cut_address=cut_address, boot_cycles=2)
    fake_mram_renode = tmp_path / "fake-mram-renode"
    fake_mram_renode.write_text(
        f"#!{sys.executable}\n"
        '''\
import ast, json, os, sys
if "--version" in sys.argv:
    print("Renode v1.17.1")
    sys.exit(0)
bundle = os.path.dirname(os.path.abspath(sys.argv[-1]))
os.environ["REPRO_BUNDLE_DIR"] = bundle
meta = json.load(open(os.path.join(bundle, "state", "persistent_state.json")))
pstate = meta["persistent_state"]
base = int(pstate["base_address"], 0)
nvm = bytearray(int(pstate["size"]))
memory = {}
cycle_reads_cfg = json.loads(os.environ.get("CYCLE_UNCORR_READS", "[[512], [512]]"))

class FakeMram(object):
    WordSize = 16
    def __init__(self):
        self.marked = set()
        self.reads = []
        self.clear_calls = 0
    def Reset(self):
        pass
    def RestoreSnapshotRaw(self, data):
        nvm[:] = bytearray(data)
    def WriteBytes(self, offset, data, src_offset, count):
        nvm[offset:offset + count] = bytearray(data)[src_offset:src_offset + count]
    def ReadBytes(self, offset, count):
        return bytearray(nvm[offset:offset + count])
    def ClearUncorrectableWords(self):
        self.marked.clear()
    def MarkWordUncorrectable(self, offset):
        self.marked.add(int(offset))
    def ClearUncorrectableReadLog(self):
        self.reads.clear()
        self.clear_calls += 1
    def UncorrectableWordsToString(self):
        return "\\n".join("0x{:X}:0x{:X}".format(off, base + off) for off in sorted(self.marked))
    @property
    def UncorrectableReadCount(self):
        return len(self.reads)
    def UncorrectableReadsToString(self):
        return "\\n".join(
            "{}:0x{:X}:0x{:X}:0x{:X}:4:0x10000100".format(i, off, base + off, base + off)
            for i, off in enumerate(self.reads)
        )

mram = FakeMram()
cycle_counter = [0]

class Bus(object):
    def WriteBytes(self, data, address):
        for offset, value in enumerate(bytearray(data)):
            memory[int(address) + offset] = value
    def ReadBytes(self, address, count):
        return bytearray(memory.get(int(address) + i, 0) for i in range(int(count)))
    def ReadDoubleWord(self, address):
        return int.from_bytes(self.ReadBytes(address, 4), "little")
    def WriteDoubleWord(self, address, value):
        self.WriteBytes(int(value).to_bytes(4, "little"), address)
    def ReadWord(self, address):
        return int.from_bytes(self.ReadBytes(address, 2), "little")
    def WriteWord(self, address, value):
        self.WriteBytes(int(value).to_bytes(2, "little"), address)

class Cpu(object):
    IsHalted = False
    PC = 0
    ExecutedInstructions = 100
    XProgramStatusRegister = 3
    IsLockedUp = False
    def SetRegisterUnsafe(self, register, value):
        pass
    def GetRegisterUnsafe(self, register):
        return 0x10000100

class Machine(object):
    SystemBus = Bus()
    def __getitem__(self, name):
        if name == "sysbus.cpu":
            return Cpu()
        if name in ("mramTracker", "sysbus.mramTracker"):
            return mram
        raise KeyError(name)

class Monitor(object):
    Machine = Machine()
    def Parse(self, command):
        if "RunFor" not in command:
            return
        idx = cycle_counter[0]
        cycle_counter[0] += 1
        if idx < len(cycle_reads_cfg):
            for off in cycle_reads_cfg[idx]:
                mram.reads.append(int(off))

script = os.path.join(bundle, "reproduce_recovery.py")
tree = ast.parse(open(script).read())
tree.body = [
    node for node in tree.body
    if not (isinstance(node, ast.ImportFrom) and node.module.split(".")[0] in ("Antmicro", "System"))
]
namespace = {
    "__name__": "reproduce_recovery",
    "RegisterValue": type("RegisterValue", (), {"Create": staticmethod(lambda value, width: value)}),
    "Array": type("Array", (), {"CreateInstance": staticmethod(lambda kind, count: bytearray(count))}),
    "Byte": int,
    "Convert": type("Convert", (), {}),
    "NetFile": type("NetFile", (), {"ReadAllBytes": staticmethod(lambda path: bytearray(open(path, "rb").read()))}),
    "monitor": Monitor(),
}
exec(compile(tree, script, "exec"), namespace)
''',
        encoding="utf-8",
    )
    fake_mram_renode.chmod(fake_mram_renode.stat().st_mode | stat.S_IXUSR)

    # Both cycles read 0x10100200 (offset 0x200 = 512) -> matches and exits 0.
    ok_run = _run_bundle(
        bundle, fake_mram_renode, CYCLE_UNCORR_READS=json.dumps([[0x200], [0x200]])
    )
    assert ok_run.returncode == 0, ok_run.stdout
    ok_result = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    assert ok_result["matches_report"] is True
    assert ok_result["uncorrectable_read_logging_available"] is True
    assert ok_result["boot_cycles"][0]["signals"]["uncorrectable_read"]["word_addresses"] == [cut_address]
    assert ok_result["boot_cycles"][1]["signals"]["uncorrectable_read"]["word_addresses"] == [cut_address]

    # Cycle 0 reads 0x10100200, cycle 1 reads nothing -> ClearUncorrectableReadLog prevents
    # cycle 0's read from leaking into cycle 1, so cycle 1 fails verification!
    miss_run = _run_bundle(
        bundle, fake_mram_renode, CYCLE_UNCORR_READS=json.dumps([[0x200], []])
    )
    assert miss_run.returncode != 0, miss_run.stdout
    miss_result = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    assert miss_result["matches_report"] is False
    assert miss_result["boot_cycles"][0]["signals"]["uncorrectable_read"]["read_observed"] is True
    assert miss_result["boot_cycles"][1]["signals"]["uncorrectable_read"]["read_observed"] is False
    assert [item["boot_cycle"] for item in miss_result["missing_failures"]] == [1]


def test_bundle_lists_cut_word_finding_as_unchecked_when_read_logging_unavailable(tmp_path):
    import repro_bundle_checks as bundle_checks

    # Export with a platform whose peripherals lack UncorrectableReadsToString.
    no_ecc_platform = tmp_path / "no_ecc.repl"
    no_ecc_platform.write_text(
        'using "platforms/cortex_m0_mapped.repl"\n'
        'faultFlash: Tardigrade.CFIFlash @ sysbus 0x10200000\n',
        encoding="utf-8",
    )
    cut_address = "0x08040200"
    bundle = _export_cut_word_bundle(
        tmp_path,
        cut_address=cut_address,
        boot_cycles=1,
        platform=no_ecc_platform,
        flash_backend="faultFlash",
    )
    meta = json.loads((bundle / "state/persistent_state.json").read_text(encoding="utf-8"))
    assert meta["result_checks"]["check_uncorrectable_cut_word"] is False
    assert meta["expected_failures"] == []
    assert len(meta["unchecked_failures"]) == 1
    assert "uncorrectable_read_of_cut_word" in meta["unchecked_failures"][0]
    assert "unavailable" in meta["unchecked_failures"][0]

    # Runtime verification surfaces the unchecked finding instead of reporting unchecked_failures=[].
    (bundle / "result.json").write_text(
        json.dumps({"observed_outcome": "hard_fault", "boot_outcome": "hard_fault"}),
        encoding="utf-8",
    )
    out = io.StringIO()
    bundle_checks.verify_bundle(bundle, out=out)
    verified = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    assert len(verified["unchecked_failures"]) == 1
    assert "Recorded failures this bundle does not check (1):" in out.getvalue()

    # If a bundle expected cut-word verification but runtime reported logging unavailable,
    # verify_bundle fails closed and also records the unchecked failure.
    ecc_dir = tmp_path / "ecc"
    ecc_dir.mkdir(parents=True, exist_ok=True)
    ecc_bundle = _export_cut_word_bundle(
        ecc_dir, cut_address=cut_address, boot_cycles=1
    )
    (ecc_bundle / "result.json").write_text(
        json.dumps({
            "observed_outcome": "hard_fault",
            "boot_outcome": "hard_fault",
            "uncorrectable_read_logging_available": False,
        }),
        encoding="utf-8",
    )
    status = bundle_checks.verify_bundle(ecc_bundle, out=io.StringIO())
    verified_ecc = json.loads((ecc_bundle / "result.json").read_text(encoding="utf-8"))
    assert status != 0
    assert verified_ecc["matches_report"] is False
    assert len(verified_ecc["unchecked_failures"]) == 1


def _export_allow_fault_after_success_bundle(
    tmp_path: Path,
    *,
    allow_fault_after_success: bool = True,
    boot_cycles: int = 2,
    final_boot_outcome: str = "success",
) -> Path:
    import yaml

    fixture = ROOT / "examples/phase2_mram_parity"
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "name": "repro_allow_fault_after_success",
                "platform": str(ROOT / "platforms/cortex_m0_mram_tracked.repl"),
                "flash_backend": "mramTracker",
                "bootloader": {
                    "elf": str(fixture / "firmware.elf"),
                    "entry": 0x10000000,
                },
                "memory": {
                    "sram": {"start": 0x20000000, "end": 0x20002000},
                    "write_granularity": 8,
                    "page_size": 4096,
                    "slots": {
                        "exec": {"base": 0x10100000, "size": 0x2000},
                        "staging": {"base": 0x10102000, "size": 0x2000},
                    },
                },
                "images": {"exec": str(fixture / "slot.bin")},
                "success_criteria": {
                    "pc_in_slot": "exec",
                    "allow_fault_after_success": bool(allow_fault_after_success),
                    "memory_checks": [
                        {
                            "address": "0x20000100",
                            "width": 4,
                            "op": "eq",
                            "expected_value": "0x50325041",
                        }
                    ],
                },
                "fault_sweep": {
                    "mode": "runtime",
                    "evaluation_mode": "execute",
                    "fault_types": ["power_loss"],
                    "mram_torn_word": "uncorrectable",
                    "boot_cycles": int(boot_cycles),
                    "phase2_time_slice": "0.05",
                    "phase2_fault": {
                        "enabled": True,
                        "fault_types": ["power_loss"],
                        "state_search": {"enabled": True},
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    nvm = bytearray(0x4000)
    base_addr = 0x10100000
    cut_addr = f"0x{base_addr + 0x200:08X}"
    state_id = PersistentState.from_bytes(
        nvm,
        name="nvm",
        base_address=base_addr,
        uncorrectable_words=(("nvm", 0x200),),
    ).identity_hex().lower()
    cycles = [
        {
            "cycle": idx,
            "boot_outcome": "success" if idx == 0 else final_boot_outcome,
            "boot_slot": "exec",
            "signals": {},
        }
        for idx in range(boot_cycles)
    ]
    control = {
        "is_control": True,
        "fault_at": -1,
        "fault_type": "control",
        "fault_injected": False,
        "boot_outcome": "success",
        "boot_slot": "exec",
        "fault_class": "recoverable",
        "signals": {},
    }
    row = {
        "fault_type": "rs",
        "fault_at": 0,
        "fault_requested": 0,
        "fault_injected": True,
        "fault_address": cut_addr,
        "boot_outcome": "success",
        "final_boot_outcome": final_boot_outcome,
        "boot_slot": "exec",
        "fault_class": "recoverable" if final_boot_outcome == "success" else "hard_fault",
        "actual_writes": 1,
        "boot_cycles": cycles,
        "signals": {},
        "_pre_recovery_state": {
            "base_address": f"0x{base_addr:08X}",
            "size": len(nvm),
            "zlib_b64": base64.b64encode(zlib.compress(bytes(nvm), level=1)).decode("ascii"),
            "uncorrectable_words": [cut_addr],
        },
        "recovery_state_search": {
            "generation": 1,
            "state_identity": state_id,
            "reused": False,
            "cut_count": 1,
            "cuts": [{
                "cut": 1,
                "operation": "write",
                "operation_index": 0,
                "fault_type": "power_loss",
                "address": cut_addr,
                "offset": 0x200,
                "size": 16,
            }],
            "chain": {"cut_count": 1, "text": f"write[0]@{cut_addr}"},
        },
    }
    report = {
        "profile": "repro_allow_fault_after_success",
        "profile_path": str(profile_path),
        "verdict": "PASS" if final_boot_outcome == "success" else "FAIL",
        "renode_version": "Renode v1.17.1.40905",
        "control_result": control,
        "runtime_sweep_results": [row],
    }
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    out_dir = tmp_path / "bundle"
    export_reproducer(
        report=report_path,
        state=state_id[:12],
        output=out_dir,
        repo_root=ROOT,
    )
    return out_dir


def _write_allow_fault_fake_renode(script_path: Path) -> Path:
    script_path.write_text(
        f"#!{sys.executable}\n"
        '''\
import ast, json, os, sys
if "--version" in sys.argv:
    print("Renode v1.17.1")
    sys.exit(0)
bundle = os.path.dirname(os.path.abspath(sys.argv[-1]))
os.environ["REPRO_BUNDLE_DIR"] = bundle
meta = json.load(open(os.path.join(bundle, "state", "persistent_state.json")))
pstate = meta["persistent_state"]
base = int(pstate["base_address"], 0)
nvm = bytearray(int(pstate["size"]))
memory = {}
scenario = os.environ.get("FAULT_SCENARIO", "post_success_repeat_fault")

class FakeMram(object):
    WordSize = 16
    def __init__(self):
        self.marked = set()
        self.reads = []
    def Reset(self):
        pass
    def RestoreSnapshotRaw(self, data):
        nvm[:] = bytearray(data)
    def WriteBytes(self, offset, data, src_offset, count):
        nvm[offset:offset + count] = bytearray(data)[src_offset:src_offset + count]
    def ReadBytes(self, offset, count):
        return bytearray(nvm[offset:offset + count])
    def ClearUncorrectableWords(self):
        self.marked.clear()
    def MarkWordUncorrectable(self, offset):
        self.marked.add(int(offset))
    def ClearUncorrectableReadLog(self):
        self.reads.clear()
    def UncorrectableWordsToString(self):
        return "\\n".join("0x{:X}:0x{:X}".format(off, base + off) for off in sorted(self.marked))
    @property
    def UncorrectableReadCount(self):
        return len(self.reads)
    def UncorrectableReadsToString(self):
        return "\\n".join(
            "{}:0x{:X}:0x{:X}:0x{:X}:4:0x10100020".format(i, off, base + off, base + off)
            for i, off in enumerate(self.reads)
        )

mram = FakeMram()

class Bus(object):
    def WriteBytes(self, data, address):
        for offset, value in enumerate(bytearray(data)):
            memory[int(address) + offset] = value
    def ReadBytes(self, address, count):
        return bytearray(memory.get(int(address) + i, 0) for i in range(int(count)))
    def ReadDoubleWord(self, address):
        return int.from_bytes(self.ReadBytes(address, 4), "little")
    def WriteDoubleWord(self, address, value):
        self.WriteBytes(int(value).to_bytes(4, "little"), address)
    def ReadWord(self, address):
        return int.from_bytes(self.ReadBytes(address, 2), "little")
    def WriteWord(self, address, value):
        self.WriteBytes(int(value).to_bytes(2, "little"), address)

bus = Bus()

class Nvic(object):
    def __init__(self):
        self.pending = None
    def FindPendingInterrupt(self):
        return self.pending

nvic = Nvic()

class Cpu(object):
    def __init__(self):
        self.IsHalted = False
        self.PC = 0x10000010
        self.ExecutedInstructions = 0
        self.XProgramStatusRegister = 0
        self.IsLockedUp = False
        self.irq_hooks = []
    def SetRegisterUnsafe(self, register, value):
        if register == 15:
            self.PC = int(value)
    def GetRegisterUnsafe(self, register):
        if register == 15:
            return int(self.PC)
        return 0
    def AddHookAtInterruptBegin(self, cb):
        self.irq_hooks.append(cb)
    def fire_fault_entry(self, exc_num):
        nvic.pending = int(exc_num)
        for cb in list(self.irq_hooks):
            cb(5)
        nvic.pending = None
        self.XProgramStatusRegister = int(exc_num)
        self.PC = 0x10000080  # HardFault handler in bootloader outside exec slot

cpu = Cpu()
run_cycle = [0]

class Machine(object):
    SystemBus = bus
    def __getitem__(self, name):
        if name == "sysbus.cpu":
            return cpu
        if name in ("sysbus.nvic", "nvic"):
            return nvic
        if name in ("mramTracker", "sysbus.mramTracker"):
            return mram
        raise KeyError(name)

class Monitor(object):
    Machine = Machine()
    def Parse(self, command):
        if command.strip() == "machine Reset":
            run_cycle[0] += 1
            cpu.XProgramStatusRegister = 0
            cpu.IsLockedUp = False
            cpu.ExecutedInstructions = 0
            return
        if "RunFor" not in command:
            return
        cyc = run_cycle[0]
        cpu.ExecutedInstructions += 500
        if cyc == 0:
            # Cycle 0: reaches exec slot, satisfies memory_checks cleanly.
            cpu.PC = 0x10100020
            bus.WriteDoubleWord(0x20000100, 0x50325041)
            return
        # Cycle 1 (repeat boot):
        if scenario == "post_success_repeat_fault":
            # Same-slice intentional post-success HardFault: exec PC + memory_check hold first,
            # then CPU enters HardFault(3) without any uncorrectable read.
            cpu.PC = 0x10100020
            bus.WriteDoubleWord(0x20000100, 0x50325041)
            cpu.ExecutedInstructions += 100
            cpu.fire_fault_entry(3)
        elif scenario == "pre_success_repeat_fault":
            # Fault fires BEFORE memory_checks hold (0x20000100 still 0).
            cpu.PC = 0x10100020
            bus.WriteDoubleWord(0x20000100, 0)
            cpu.fire_fault_entry(3)
            # Even if fault handler later wrote the address, checks did NOT hold before fault.
            bus.WriteDoubleWord(0x20000100, 0x50325041)
        elif scenario == "uncorrectable_read_post_success_fault":
            # memory_checks hold, then an uncorrectable read triggers HardFault(3).
            cpu.PC = 0x10100020
            bus.WriteDoubleWord(0x20000100, 0x50325041)
            mram.reads.append(0x200)
            cpu.fire_fault_entry(3)
        elif scenario == "checks_broken_after_fault":
            # memory_checks held before fault, but the fault handler clobbered the marker.
            cpu.PC = 0x10100020
            bus.WriteDoubleWord(0x20000100, 0x50325041)
            cpu.fire_fault_entry(3)
            bus.WriteDoubleWord(0x20000100, 0xDEADBEEF)

script = os.path.join(bundle, "reproduce_recovery.py")
tree = ast.parse(open(script).read())
tree.body = [
    node for node in tree.body
    if not (isinstance(node, ast.ImportFrom) and node.module.split(".")[0] in ("Antmicro", "System"))
]
namespace = {
    "__name__": "reproduce_recovery",
    "RegisterValue": type("RegisterValue", (), {"Create": staticmethod(lambda value, width: value)}),
    "Array": type("Array", (), {"CreateInstance": staticmethod(lambda kind, count: bytearray(count))}),
    "Byte": int,
    "Convert": type("Convert", (), {}),
    "NetFile": type("NetFile", (), {"ReadAllBytes": staticmethod(lambda path: bytearray(open(path, "rb").read()))}),
    "monitor": Monitor(),
}
exec(compile(tree, script, "exec"), namespace)
''',
        encoding="utf-8",
    )
    script_path.chmod(script_path.stat().st_mode | stat.S_IXUSR)
    return script_path


def test_reproduce_recovery_honors_allow_fault_after_success(tmp_path):
    fake_renode = _write_allow_fault_fake_renode(tmp_path / "fake-allow-fault-renode")

    # 1. Post-success intentional fault reproduces as "success" and passes verify_bundle().
    ok_dir = tmp_path / "ok"
    ok_dir.mkdir()
    ok_bundle = _export_allow_fault_after_success_bundle(
        ok_dir,
        allow_fault_after_success=True,
        boot_cycles=2,
        final_boot_outcome="success",
    )
    run_ok = _run_bundle(
        ok_bundle, fake_renode, FAULT_SCENARIO="post_success_repeat_fault"
    )
    assert run_ok.returncode == 0, run_ok.stdout
    ok_result = json.loads((ok_bundle / "result.json").read_text(encoding="utf-8"))
    assert ok_result["final_boot_outcome"] == "success"
    assert ok_result["observed_outcome"] == "success"
    assert ok_result["matches_report"] is True
    cyc1 = ok_result["boot_cycles"][1]
    assert cyc1["boot_outcome"] == "success"
    assert cyc1["signals"]["recovery_execution"]["allow_fault_after_success"] is True
    assert cyc1["signals"]["recovery_execution"]["checks_held_before_fault"] is True
    assert cyc1["signals"]["recovery_execution"]["post_success_fault_suppressed"] is True

    # 2a. Pre-success fault still classifies as "hard_fault" even with allow_fault_after_success=True.
    pre_run = _run_bundle(
        ok_bundle, fake_renode, FAULT_SCENARIO="pre_success_repeat_fault"
    )
    assert pre_run.returncode != 0, pre_run.stdout
    pre_result = json.loads((ok_bundle / "result.json").read_text(encoding="utf-8"))
    assert pre_result["final_boot_outcome"] == "hard_fault"
    assert pre_result["matches_report"] is False
    assert pre_result["boot_cycles"][1]["signals"]["recovery_execution"]["checks_held_before_fault"] is False

    # 2b. Uncorrectable-read fault still classifies as "hard_fault" under allow_fault_after_success=True.
    uncorr_run = _run_bundle(
        ok_bundle, fake_renode, FAULT_SCENARIO="uncorrectable_read_post_success_fault"
    )
    assert uncorr_run.returncode != 0, uncorr_run.stdout
    uncorr_result = json.loads((ok_bundle / "result.json").read_text(encoding="utf-8"))
    assert uncorr_result["final_boot_outcome"] == "hard_fault"
    assert uncorr_result["matches_report"] is False
    ft_uncorr = uncorr_result["boot_cycles"][1]["signals"]["recovery_execution"]["fault_timing"]
    assert ft_uncorr["uncorrectable_read_triggered_fault"] is True
    assert ft_uncorr["checks_held_before_fault"] is False

    # 2c. Fault that clobbers memory_checks after entry still classifies as "hard_fault".
    broken_run = _run_bundle(
        ok_bundle, fake_renode, FAULT_SCENARIO="checks_broken_after_fault"
    )
    assert broken_run.returncode != 0, broken_run.stdout
    broken_result = json.loads((ok_bundle / "result.json").read_text(encoding="utf-8"))
    assert broken_result["final_boot_outcome"] == "hard_fault"

    # 3. With allow_fault_after_success=False (default), post-success fault stays "hard_fault".
    strict_dir = tmp_path / "strict"
    strict_dir.mkdir()
    strict_bundle = _export_allow_fault_after_success_bundle(
        strict_dir,
        allow_fault_after_success=False,
        boot_cycles=2,
        final_boot_outcome="hard_fault",
    )
    strict_run = _run_bundle(
        strict_bundle, fake_renode, FAULT_SCENARIO="post_success_repeat_fault"
    )
    assert strict_run.returncode == 0, strict_run.stdout
    strict_result = json.loads((strict_bundle / "result.json").read_text(encoding="utf-8"))
    assert strict_result["final_boot_outcome"] == "hard_fault"
    assert strict_result["matches_report"] is True


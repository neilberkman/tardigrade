# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for Item 130: CustomMemoryFaultTracker and automatic CutCpu/HaltOnCut/TraceWrites/TraceWritePc arming."""

from __future__ import annotations

import ast
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from profile_loader import (  # noqa: E402
    _is_mram_backend,
    _validate_distinct_states_strategy,
    FaultSweepConfig,
)
from trace_utils import _mram_trace_base  # noqa: E402


def _load_runtime_functions(*names: str) -> dict:
    src = (ROOT / "scripts" / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    wanted = set(names)
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {n.name for n in selected} == wanted
    mod = ast.Module(body=selected, type_ignores=[])
    ns: dict = {
        "log": lambda _msg: None,
        "get_optional_var": lambda _name, default="": default,
        "_DISARM_SENTINEL": 0xFFFFFFFFFFFFFFFF,
    }
    exec(compile(mod, "run_runtime_fault_sweep.py", "exec"), ns)
    return ns


class CustomMemoryFaultTracker:
    pass


class PlainFlashModel:
    pass


class _FakeMachine(dict):
    def __init__(self, entries: dict, cpus: list):
        super().__init__(entries)
        self.SystemBus = SimpleNamespace(GetCPUs=lambda: list(cpus))


def test_minimal_custom_memory_fixture_is_standalone_and_under_150_lines() -> None:
    fixture = ROOT / "tests" / "fixtures" / "custom_memory_tracker" / "MinimalCustomMemory.cs"
    text = fixture.read_text(encoding="utf-8")
    assert len(text.splitlines()) < 150
    code_only = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("//")
    )
    for forbidden in (
        "ITardigradeFaultInjectable",
        "PersistentReadObserver",
        "PersistentReadSetTracker",
        "CustomMemoryFaultTracker",
        "FaultTracker",
    ):
        assert forbidden not in code_only


def test_resolve_backend_classifies_custom_memory_fault_tracker_as_mram() -> None:
    ns = _load_runtime_functions("resolve_backend")
    tracker = CustomMemoryFaultTracker()
    plain = PlainFlashModel()
    machine = _FakeMachine({"sysbus.storage": tracker, "sysbus.flash0": plain}, [])

    def _run(name: str) -> str:
        ns["monitor"] = SimpleNamespace(
            Machine=machine,
            GetVariable=lambda k: name if k == "flash_backend" else "",
        )
        return ns["resolve_backend"]()["kind"]

    # Positive: CustomMemoryFaultTracker resolves to kind == "mram" under any sysbus name.
    assert _run("storage") == "mram"
    # Negative: unrelated peripheral under a non-mram name resolves to "fast".
    assert _run("flash0") == "fast"


@pytest.mark.parametrize("model,name,expected", [
    ("NVMemory", "flash0", "mram"),
    ("NVMemoryController", "storage", "slow"),
    ("GenericNvmController", "storage", "slow"),
    ("NRF52NVMC", "mram", "fast"),
    ("STM32F4FastFlash", "otp", "fast"),
])
def test_runtime_backend_path_uses_the_instantiated_model(model, name, expected):
    ns = _load_runtime_functions("resolve_backend")
    device = SimpleNamespace(GetType=lambda: SimpleNamespace(Name=model))
    if model == "NRF52NVMC":
        device.EnforceWordWriteSemantics, device.WordSize = True, 8
    ns["monitor"] = SimpleNamespace(
        Machine=_FakeMachine({"sysbus." + name: device}, []),
        GetVariable=lambda key: name if key == "flash_backend" else "",
    )
    assert ns["resolve_backend"]()["kind"] == expected


@pytest.mark.parametrize("members,expected", [
    ({"EnforceWordWriteSemantics": True, "WordSize": 8}, "mram"),
    ({"EnforceWordWriteSemantics": True, "WordSize": 8, "Flash": object()}, "fast"),
    ({"Nvm": object()}, "slow"),
    ({"BlowFaultMode": 0, "FaultAtBlow": 0}, "otp"),
])
def test_profile_supplied_runtime_path_uses_members(members, expected):
    ns = _load_runtime_functions("resolve_backend")
    device = SimpleNamespace(GetType=lambda: SimpleNamespace(Name="ProfileStorage"), **members)
    ns["monitor"] = SimpleNamespace(Machine=_FakeMachine({"sysbus.storage": device}, []),
                                    GetVariable=lambda key: "storage" if key == "flash_backend" else "")
    assert ns["resolve_backend"]()["kind"] == expected


@pytest.mark.parametrize("function,property_name", [("arm_fault", "WriteFaultMode"), ("arm_erase_fault", "EraseFaultMode")])
def test_profile_supplied_runtime_arming_keeps_only_mode_zero(function, property_name):
    ns = _load_runtime_functions(function)
    device = SimpleNamespace(GetType=lambda: SimpleNamespace(Name="ProfileStorage"), AliasTarget=object())
    ns.update(backend={"kind": "mram", "data": device, "name": "storage"}, mram_torn_word="half",
              _require_mram_torn_word_support=lambda: None, _apply_mram_torn_word_mode=lambda: None,
              _require_torn_word_support=lambda: None)
    ns[function](1, 0)
    assert getattr(device, property_name) == 0
    with pytest.raises(RuntimeError, match="storage.*ProfileStorage.*not a bundled storage model.*cannot establish"):
        ns[function](1, 1)


def test_bus_geometry_overrides_do_not_replace_the_selected_storage():
    ns = _load_runtime_functions("_discover_backend_bus_base")
    device = SimpleNamespace(Flash=object(), FlashBaseAddress=0x1000, FlashSize=0x4000)
    variables = {"backend_bus_base": 0x2000, "backend_bus_size": 0x1000}
    ns["get_optional_int_var"] = lambda name, default: variables.get(name, default)
    assert ns["_discover_backend_bus_base"](device) == (0x2000, 0x1000)
    assert device.FlashBaseAddress == 0x1000 and device.FlashSize == 0x4000


@pytest.mark.parametrize("controller", [False, True])
@pytest.mark.parametrize("mode", [0, 1, 6])
def test_runtime_write_arming_refuses_an_unforwarded_alias(controller, mode):
    ns = _load_runtime_functions("arm_fault")
    target = SimpleNamespace(GetType=lambda: SimpleNamespace(Name="NVMemory"))
    alias = SimpleNamespace(GetType=lambda: SimpleNamespace(Name="NVMemory"), AliasTarget=target)
    selected = (SimpleNamespace(GetType=lambda: SimpleNamespace(Name="NVMemoryController"), Nvm=alias)
                if controller else alias)
    ns.update(backend={"kind": "mram", "data": selected},
              _require_mram_torn_word_support=lambda: None,
              _apply_mram_torn_word_mode=lambda: None)
    with pytest.raises(RuntimeError, match="write-fault arming.*AliasTarget"):
        ns["arm_fault"](1, mode)
    ns["backend"]["data"] = target
    ns["arm_fault"](1, mode)
    assert target.WriteFaultMode == mode


def test_arm_backend_cut_and_trace_properties_wires_cpu_halt_and_tracing() -> None:
    ns = _load_runtime_functions(
        "_resolve_backend_cut_cpu",
        "_arm_backend_cut_and_trace_properties",
        "arm_fault",
        "arm_erase_fault",
        "_enable_fine_trace",
    )

    class _CustomCutBackend:
        def GetType(self):
            return SimpleNamespace(Name="CustomMemoryFaultTracker")

        def __init__(self) -> None:
            self.CutCpu = None
            self.HaltOnCut = False
            self.TraceWrites = False
            self.TraceWritePc = False
            self.WriteTraceEnabled = False
            self.EraseTraceEnabled = False
            self.WriteFaultMode = 0
            self.FaultAtWordWrite = 0
            self.LastFaultInjected = False
            self.FaultEverFired = False
            self.DriverErrorFired = False
            self.EraseFaultMode = 0
            self.FaultAtPageErase = 0
            self.EraseFaultFired = False
            self.PerWriteAccurate = True
            self.cleared = 0

        def WriteTraceClear(self) -> None:
            self.cleared += 1

        def EraseTraceClear(self) -> None:
            self.cleared += 1

    cpu = object()
    custom = _CustomCutBackend()
    ns["monitor"] = SimpleNamespace(
        Machine=_FakeMachine({"sysbus.cpu": cpu, "sysbus.storage": custom}, [cpu])
    )
    ns["backend"] = {"kind": "mram", "data": custom, "controller": None}
    ns["_require_mram_torn_word_support"] = lambda: None
    ns["_apply_mram_torn_word_mode"] = lambda: None
    ns["_require_torn_word_support"] = lambda: None
    ns["_require_mram_uncorrectable_support"] = lambda: None
    ns["mram_torn_word"] = "corrupted"

    # Initial automatic wiring sets CutCpu, HaltOnCut, TraceWrites, TraceWritePc.
    ns["_arm_backend_cut_and_trace_properties"]()
    assert custom.CutCpu is cpu
    assert custom.HaltOnCut is True
    assert custom.TraceWrites is True
    assert custom.TraceWritePc is True

    # Non-power-loss write_fault_mode (e.g. bit_flip == 1) disables HaltOnCut so execution continues.
    ns["arm_fault"](5, write_fault_mode=1)
    assert custom.HaltOnCut is False
    assert custom.CutCpu is cpu

    # Power-loss write_fault_mode == 0 re-enables HaltOnCut automatically.
    ns["arm_fault"](5, write_fault_mode=0)
    assert custom.HaltOnCut is True

    # Erase fault always enables HaltOnCut automatically.
    custom.HaltOnCut = False
    ns["arm_erase_fault"](2, erase_fault_mode=0)
    assert custom.HaltOnCut is True

    # _enable_fine_trace sets TraceWrites and TraceWritePc alongside WriteTraceEnabled.
    custom.TraceWrites = False
    custom.TraceWritePc = False
    ns["_enable_fine_trace"](custom)
    assert custom.WriteTraceEnabled is True
    assert custom.TraceWrites is True
    assert custom.TraceWritePc is True

    # Negative: backend without CutCpu/HaltOnCut/TraceWrites/TraceWritePc is handled cleanly without error.
    minimal = SimpleNamespace(WriteTraceEnabled=False, WriteTraceClear=lambda: None)
    ns["backend"] = {"kind": "fast", "data": minimal, "controller": None}
    ns["_arm_backend_cut_and_trace_properties"]()
    assert not hasattr(minimal, "CutCpu")


@pytest.mark.parametrize("model,bad,good", [
    ("NVMemory", 2, 1), ("MappedMRAMTracker", 4, 3),
    ("CustomMemoryFaultTracker", 5, 6), ("CFIFlash", 1, 0),
    ("STM32F4FlashController", 5, 1), ("NRF52NVMC", 7, 1),
])
def test_runtime_arming_refuses_a_write_mode_without_its_own_effect(model, bad, good):
    ns = _load_runtime_functions("arm_fault")
    device = SimpleNamespace(GetType=lambda: SimpleNamespace(Name=model))
    ns.update(backend={"kind": "mram", "data": device},
              _require_mram_torn_word_support=lambda: None,
              _apply_mram_torn_word_mode=lambda: None)
    with pytest.raises(RuntimeError, match="WriteFaultMode.*" + model):
        ns["arm_fault"](1, bad)
    assert not hasattr(device, "WriteFaultMode")
    ns["arm_fault"](1, good)
    assert device.WriteFaultMode == good


@pytest.mark.parametrize("model", ["NVMemory", "CFIFlash"])
def test_runtime_arming_refuses_an_unsupported_erase_mode(model):
    ns = _load_runtime_functions("arm_erase_fault")
    device = SimpleNamespace(GetType=lambda: SimpleNamespace(Name=model))
    ns.update(backend={"kind": "mram", "data": device}, mram_torn_word="half",
              _apply_mram_torn_word_mode=lambda: None,
              _require_torn_word_support=lambda: None)
    with pytest.raises(RuntimeError, match="EraseFaultMode.*" + model):
        ns["arm_erase_fault"](1, 1)
    assert not hasattr(device, "EraseFaultMode")
    ns["arm_erase_fault"](1, 0)
    assert device.EraseFaultMode == 0


def test_profile_loader_and_trace_utils_recognize_custom_memory_fault_tracker(
    tmp_path: Path,
) -> None:
    repl = tmp_path / "custom_board.repl"
    repl.write_text(
        "storage: Miscellaneous.CustomMemoryFaultTracker @ sysbus 0x40000000\n"
        "    TargetPeripheral: customMem\n"
        "    FlashBaseAddress: 0x10200000\n"
        "    FlashSize: 0x4000\n"
        "    ProgramUnitSize: 16\n",
        encoding="utf-8",
    )
    assert _is_mram_backend(str(repl), "storage", profile_path=tmp_path / "p.yaml") is True

    fs = FaultSweepConfig(
        mode="runtime",
        evaluation_mode="execute",
        sweep_strategy="distinct_states",
    )
    _validate_distinct_states_strategy(
        fs,
        platform=str(repl),
        flash_backend="storage",
        profile_path=tmp_path / "p.yaml",
    )

    profile = SimpleNamespace(
        platform=str(repl),
        flash_backend="storage",
        profile_path=tmp_path / "p.yaml",
        extra_peripherals=[],
    )
    assert _mram_trace_base(profile, repo_root=tmp_path) == 0x10200000


def test_custom_memory_fault_tracker_short_circuits_reads_before_cpu_lookup() -> None:
    """Item 156: OnTargetRead checks active consumers/ranges before calling TryGetActiveCpu."""
    src = (ROOT / "peripherals" / "CustomMemoryFaultTracker.cs").read_text(encoding="utf-8")
    start = src.index("private void OnTargetRead(")
    end = src.index("private bool OnTargetUncorrectableRead1(", start)
    body = src[start:end]
    # All three active-consumer / range guards must appear before TryGetActiveCpu.
    cpu_lookup_pos = body.index("TryGetActiveCpu(")
    assert body.index("readSetTracker.OverlapsObservedRange(") < cpu_lookup_pos
    assert body.index("readObserver.OverlapsObservedRange(") < cpu_lookup_pos
    assert body.index("HasUncorrectableWordInSpan(") < cpu_lookup_pos
    assert "if(!needReadSet && !needReadObserver && !needUncorrectable)" in body[:cpu_lookup_pos]
    assert "SyncReadHookBinding(" in body


def test_custom_memory_fault_tracker_raises_synchronous_bus_access_exception() -> None:
    """Item 158: RaiseBusError throws BusAccessException and never picks NVIC via FirstOrDefault."""
    src = (ROOT / "peripherals" / "CustomMemoryFaultTracker.cs").read_text(encoding="utf-8")
    start = src.index("private void RaiseBusError(")
    end = src.index("private bool TryResolveAddress(", start)
    body = src[start:end]
    assert "throw new BusAccessException(BusAccessError.GenericError);" in body
    assert "ResolveNvicForCpu(" in body
    assert "GetPeripheralsOfType<NVIC>().FirstOrDefault()" not in src


def test_custom_memory_fault_tracker_interruption_hooks_and_tb_restart() -> None:
    """Item 166: exposes command-interruption hooks and unwinds TB in ScheduleDeferredPowerLossHalt."""
    src = (ROOT / "peripherals" / "CustomMemoryFaultTracker.cs").read_text(encoding="utf-8")
    for token in (
        "OperationInterruptedHook",
        "ProgramWithStatusHook",
        "EraseWithStatusHook",
        "TryInterceptProgram(",
        "TryInterceptErase(",
        "LastOperationInterrupted",
    ):
        assert token in src
    start = src.index("private void ScheduleDeferredPowerLossHalt(")
    end = src.index("private byte[] ApplyProgramFault(", start)
    halt_body = src[start:end]
    assert "OnPossessedThread" in halt_body
    assert "RequestTranslationBlockRestart(" in halt_body
    assert "AddHook(" in halt_body


def test_custom_memory_fault_tracker_record_only_uncorrectable_query_api() -> None:
    """Item 167: exposes QueryUncorrectableReadHook, CheckAndRecordUncorrectableRead, and RaiseBusErrorOnUncorrectableRead."""
    src = (ROOT / "peripherals" / "CustomMemoryFaultTracker.cs").read_text(encoding="utf-8")
    for token in (
        "public bool RaiseBusErrorOnUncorrectableRead { get; set; } = true;",
        "public bool CheckAndRecordUncorrectableRead(long offset, int width)",
        "QueryUncorrectableReadHook",
        "raiseBusError: false",
    ):
        assert token in src


def test_custom_memory_fault_tracker_preserves_ue_mark_on_untouched_program_cut() -> None:
    """Item 171: OnTargetProgram preserves existing UE mark on WriteFaultMode==0 untouched cut."""
    src = (ROOT / "peripherals" / "CustomMemoryFaultTracker.cs").read_text(encoding="utf-8")
    start = src.index("var faulted = !PassthroughMode && writeIndex == faultAtWordWrite;")
    end = src.index("LastFaultInjected = true;", start)
    body = src[start:end]
    assert 'var untouchedProgramCut = WriteFaultMode == 0 && mramTornWordMode == "untouched";' in body
    assert "!untouchedProgramCut" in body

    mapped = (ROOT / "peripherals" / "MappedMRAMTracker.cs").read_text(encoding="utf-8")
    m_start = mapped.index("var faulted = !PassthroughMode && writeIndex == FaultAtWordWrite;")
    m_end = mapped.index("LastFaultInjected = true;", m_start)
    m_body = mapped[m_start:m_end]
    assert 'var untouchedProgramCut = WriteFaultMode == 0 && mramTornWordMode == "untouched";' in m_body
    assert "!untouchedProgramCut" in m_body


def test_custom_memory_fault_tracker_binds_per_unit_rewritten_hooks() -> None:
    """Item 177: CustomMemoryFaultTracker binds 3-tuple (byte[], bool, bool[]) program and erase hooks alongside legacy 2-tuple hooks."""
    src = (ROOT / "peripherals" / "CustomMemoryFaultTracker.cs").read_text(encoding="utf-8")
    for token in (
        "public bool[] LastOperationRewrittenUnits",
        "ValueTuple<byte[], bool, bool[]>",
        "Tuple<byte[], bool, bool[]>",
        "OnTargetProgramWithUnitStatus(",
        "OnTargetProgramWithUnitStatusTuple(",
        "OnTargetProgramSpanWithUnitStatus(",
        "OnTargetProgramSpanWithUnitStatusTuple(",
        "OnTargetEraseWithUnitStatus(",
        "OnTargetEraseWithUnitStatusTuple(",
        "out bool[] rewrittenUnits",
    ):
        assert token in src

    fixture = ROOT / "tests" / "fixtures" / "custom_memory_tracker" / "UnitStatusCustomMemory.cs"
    fixture_code = "\n".join(
        line for line in fixture.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("//")
    )
    for forbidden in ("ITardigradeFaultInjectable", "CustomMemoryFaultTracker", "FaultTracker"):
        assert forbidden not in fixture_code


def test_custom_memory_fault_tracker_synchronizes_sub_unit_torn_writes_and_binds_offset_hooks() -> None:
    """Item 475: CustomMemoryFaultTracker synchronizes outer torn bytes for sub-unit writes and binds offset-returning hooks."""
    src = (ROOT / "peripherals" / "CustomMemoryFaultTracker.cs").read_text(encoding="utf-8")
    for token in (
        "public long LastOperationEffectiveOffset",
        "public byte[] LastOperationEffectiveBytes",
        "public bool LastOperationSubUnitExpanded",
        "public int SubUnitOuterSyncWarnings",
        "TryInterceptProgramSpan(",
        "ValueTuple<long, byte[]>",
        "Tuple<long, byte[]>",
        "ValueTuple<long, byte[], bool>",
        "Tuple<long, byte[], bool>",
        "ValueTuple<long, byte[], bool, bool[]>",
        "Tuple<long, byte[], bool, bool[]>",
        "SubUnitOuterBytesChanged(",
        "OnTargetProgramWithOffset(",
        "OnTargetProgramWithOffsetAndUnitStatus(",
    ):
        assert token in src

    fixture = ROOT / "tests" / "fixtures" / "custom_memory_tracker" / "OffsetSpanCustomMemory.cs"
    fixture_code = "\n".join(
        line for line in fixture.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("//")
    )
    for forbidden in ("ITardigradeFaultInjectable", "CustomMemoryFaultTracker", "FaultTracker"):
        assert forbidden not in fixture_code


def test_custom_memory_fault_tracker_captures_multi_unit_snapshot_after_unit_loop() -> None:
    """Item 476: multi-unit program cut captures FaultMemorySnapshot after trailing units are reverted."""
    src = (ROOT / "peripherals" / "CustomMemoryFaultTracker.cs").read_text(encoding="utf-8")
    core_start = src.index("private byte[] OnTargetProgramCore(")
    core_end = src.index("private static bool SubUnitOuterBytesChanged(", core_start)
    core_body = src[core_start:core_end]

    loop_start = core_body.index("for(var unitIdx = 0; unitIdx < unitCount; unitIdx++)")
    trace_add = core_body.index("programTrace.Add(new ProgramTraceEntry(", loop_start)
    capture_pos = core_body.index("CaptureFaultEvidence(", loop_start)
    assert capture_pos > trace_add, (
        "CaptureFaultEvidence must run after the multi-unit loop restores trailing units to preUnit"
    )
    assert "hasDeferredFaultCapture" in core_body[loop_start:capture_pos]

    robot_src = (ROOT / "tests" / "custom_memory_tracker.robot").read_text(encoding="utf-8")
    assert "CustomMemoryFaultTracker Multi Unit Program Snapshot Matches Target Backing" in robot_src


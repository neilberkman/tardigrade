#!/usr/bin/env python3
"""Profile-supplied setup, stimulus, and state-probe parameter coverage."""

from __future__ import annotations

import ast
import base64
import json
import sys
from types import SimpleNamespace
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_bootloader import _resolved_runtime_profile  # noqa: E402
from export_repro import _render_reproduce_recovery_py  # noqa: E402
from profile_loader import ProfileError, load_profile  # noqa: E402
from stimulus import StimulusAPI  # noqa: E402


_BASE_YAML = """\
schema_version: 1
name: {name}
description: runtime parameters
platform: platforms/cortex_m4_flash_fast.repl
flash_backend: faultFlash
bootloader:
  elf: examples/vulnerable_ota/firmware.elf
  entry: 0x10000000
memory:
  sram: {{ start: 0x20000000, end: 0x20020000 }}
  write_granularity: 8
  slots:
    exec: {{ base: 0x10000000, size: 0x38000 }}
    staging: {{ base: 0x10038000, size: 0x38000 }}
images:
  staging: examples/vulnerable_ota/firmware.bin
setup_args:
  frames: {frames}
  request: profile
stimulus_frames:
  - peripheral: sysbus.uart0
    boot_index: 1
    frames: [[170]]
    quiet_gap: 0
state_probe:
  script: probe.py
  config:
    layout: {layout}
success_criteria:
  vtor_in_slot: exec
  image_hash: true
  expected_image: staging
fault_sweep:
  mode: runtime
  max_writes: 16
  max_writes_cap: 64
  run_duration: "0.01"
update_sequence:
  - name: prepare
    setup_script: shared.resc
    setup_args:
      request: prepare
    stimulus_frames:
      - peripheral: sysbus.uart0
        boot_index: 0
        frames: [[1, 2, 3]]
        idle_symbol: line_idle
        quiet_gap: 2
        not_before_tick: 7
        handoff: response
  - name: install
    setup_script: shared.resc
    setup_args:
      request: install
    fault_injection: true
expect:
  should_find_issues: true
"""


def _write_profile(tmp_path: Path, name: str, frames: list[int], layout: str):
    (tmp_path / "shared.resc").write_text("# shared setup\n", encoding="utf-8")
    (tmp_path / "probe.py").write_text(
        "def collect_state(bus, monitor, context):\n"
        "    return {'layout': context['config']['layout']}\n",
        encoding="utf-8",
    )
    path = tmp_path / (name + ".yaml")
    path.write_text(
        _BASE_YAML.format(
            name=name,
            frames=json.dumps(frames),
            layout=json.dumps(layout),
        ),
        encoding="utf-8",
    )
    return load_profile(path, repo_root=ROOT, strict=True)


def _robot_variables(profile) -> dict[str, str]:
    return dict(item.split(":", 1) for item in profile.robot_vars(ROOT))


def _decoded_variable(variables: dict[str, str], name: str):
    return json.loads(base64.b64decode(variables[name]).decode("utf-8"))


def _exec_functions(path: Path, names: set[str], namespace: dict):
    return _exec_source(path.read_text(encoding="utf-8"), str(path), names, namespace)


def _exec_source(source: str, filename: str, names: set[str], namespace: dict):
    tree = ast.parse(source, filename=filename)
    selected = [
        node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name in names
    ]
    selected = [node for node in tree.body if isinstance(node, ast.ImportFrom)
                and node.module == 'storage_provisioning'] + selected
    exec(compile(ast.Module(body=selected, type_ignores=[]), filename, "exec"), namespace)
    return namespace


def test_shared_profile_script_receives_each_profiles_setup_args(tmp_path: Path) -> None:
    profile_a = _write_profile(tmp_path, "runtime_a", [1, 2], "a")
    profile_b = _write_profile(tmp_path, "runtime_b", [9, 8], "b")

    vars_a = _robot_variables(profile_a)
    vars_b = _robot_variables(profile_b)
    assert _decoded_variable(vars_a, "SETUP_ARGS_B64")["frames"] == [1, 2]
    assert _decoded_variable(vars_b, "SETUP_ARGS_B64")["frames"] == [9, 8]

    delivered: list[bytes] = []
    stimulus = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda _symbol, _callback: object(),
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    shared = tmp_path / "queue_shared.py"
    shared.write_text(
        "stimulus.queue_frame('uart', setup_args['frames'], quiet_gap=0)\n",
        encoding="utf-8",
    )
    namespace = {
        'bus': SimpleNamespace(),
        'backend': {'data': SimpleNamespace()},
        "_phase_setup_runs": set(),
        "setup_once_per_machine": False,
        "stimulus": stimulus,
        "_probe_memory_context": lambda: {},
    }

    class Monitor:
        Machine = SimpleNamespace()
        def Parse(self, command):
            script = Path(command.split("@", 1)[1])
            exec(compile(script.read_text(encoding="utf-8"), str(script), "exec"), namespace)

    namespace["monitor"] = Monitor()
    _exec_functions(
        SCRIPTS / "run_runtime_fault_sweep.py",
        {"_publish_setup_hook_context", "_include_phase_setup"},
        namespace,
    )
    namespace["setup_args"] = profile_a.setup_args
    namespace["_include_phase_setup"](shared, "a")
    namespace["setup_args"] = profile_b.setup_args
    namespace["_include_phase_setup"](shared, "b")

    assert delivered == [b"\x01\x02", b"\x09\x08"]
    for variables in (vars_a, vars_b):
        update_file = variables.get("UPDATE_SEQUENCE_FILE")
        if update_file:
            Path(update_file).unlink(missing_ok=True)


@pytest.mark.parametrize('access', [
    "bus.WriteDoubleWord(0x10000380, 0x12345678)",
    "machine.SystemBus.WriteDoubleWord(0x10000380, 0x12345678)",
    "monitor.Machine.SystemBus.WriteDoubleWord(0x10000380, 0x12345678)",
    "monitor.Machine['sysbus.nvm'].WriteBytes(0x380, bytearray([1, 2, 3, 4]), 0, 4)",
    "monitor.Machine['sysbus.nvm_ctrl'].Nvm.WriteBytes(0x380, bytearray([1, 2, 3, 4]), 0, 4)",
    "monitor.Parse('sysbus WriteDoubleWord 0x10000380 0x12345678')",
])
def test_setup_storage_write_that_does_not_land_is_an_infrastructure_error(tmp_path, access):
    from test_runtime_fault_sweep_loader import ProvisioningMemory

    memory = ProvisioningMemory()
    memory.FaultEverFired = True
    bus = SimpleNamespace(WriteDoubleWord=lambda address, value: None,
                          ReadBytes=lambda address, size: bytes(size))

    class Machine(dict):
        SystemBus = bus

    controller = SimpleNamespace(Nvm=memory)
    monitor = SimpleNamespace(Machine=Machine({'sysbus.nvm': memory, 'sysbus.nvm_ctrl': controller}),
                              Parse=lambda command: None)
    script = tmp_path / 'storage_setup.py'
    script.write_text("machine.saved_bus = bus\n"
                      "assert int(monitor.Machine['sysbus.nvm'].WriteFaultMode) == 0\n" + access + '\n')
    namespace = {
        'monitor': monitor, 'bus': bus,
        'backend': {'kind': 'slow', 'data': controller,
                    'bus_base': 0x10000000, 'bus_size': memory.Size},
        '_phase_setup_runs': set(), 'setup_once_per_machine': False,
    }
    _exec_functions(SCRIPTS / 'run_runtime_fault_sweep.py',
                    {'_include_phase_setup', '_publish_setup_hook_context'}, namespace)
    with pytest.raises(RuntimeError, match='setup script.*verification failed'):
        namespace['_include_phase_setup'](str(script), 'profile')
    # A callback retained by the script belongs to guest execution after setup.
    monitor.Machine.saved_bus.WriteDoubleWord(0x10000380, 0x12345678)
    assert memory.ReadBytes(0x380, 4) == bytes(4)


def test_phase_values_are_merged_and_reported(tmp_path: Path) -> None:
    profile = _write_profile(tmp_path, "runtime_merge", [4], "records-v2")
    payload = profile.update_sequence_runtime_payload(ROOT)
    assert payload is not None
    prepare, install = payload["phases"]

    assert prepare["setup_args"] == {"frames": [4], "request": "prepare"}
    assert prepare["stimulus_frames"][0]["boot_index"] == 1
    assert prepare["stimulus_frames"][1] == {
        "peripheral": "sysbus.uart0",
        "boot_index": 0,
        "frames": [[1, 2, 3]],
        "idle_symbol": "line_idle",
        "quiet_gap": 2,
        "not_before_tick": 7,
        "handoff": "response",
    }
    assert install["setup_args"] == {"frames": [4], "request": "install"}

    resolved = _resolved_runtime_profile(profile)
    assert resolved["state_probe"]["config"] == {"layout": "records-v2"}
    assert resolved["update_sequence"][0]["setup_args"] == prepare["setup_args"]
    assert resolved["update_sequence"][0]["stimulus_frames"] == prepare["stimulus_frames"]


def test_declarative_prepare_frames_use_normal_pacing_and_events() -> None:
    ticks = {"value": 0}
    callbacks = {}
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda symbol, callback: callbacks.setdefault(symbol, callback),
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
        symbol_value_reader=lambda _symbol: ticks["value"],
        default_tick_counter="ticks",
    )
    namespace = {
        "json": json,
        "stimulus": api,
        "declarative_stimulus_frames": [
            {
                "peripheral": "uart",
                "boot_index": 0,
                "frames": [[1, 2, 3]],
                "idle_symbol": "line_idle",
                "quiet_gap": 2,
                "not_before_tick": 7,
            }
        ],
        "_declarative_stimulus_runs": set(),
    }
    _exec_functions(
        SCRIPTS / "run_runtime_fault_sweep.py",
        {"_queue_declarative_stimulus_frames"},
        namespace,
    )

    namespace["_queue_declarative_stimulus_frames"]("prepare")
    assert delivered == []
    ticks["value"] = 5
    callbacks["line_idle"]()
    ticks["value"] = 7
    callbacks["line_idle"]()
    assert delivered == [b"\x01\x02\x03"]
    assert api.report() == [
        {
            "id": 1,
            "label": "profile:prepare:0",
            "status": "delivered",
            "boot_index": 0,
            "previous_reset_kind": "power_on",
            "idle_symbol": "line_idle",
            "quiet_gap": 2,
            "tick_counter": "ticks",
            "delivered_at_tick": 7,
            "frame_hex": "010203",
        }
    ]


def test_prepare_phase_queues_declared_frames_before_setup() -> None:
    tree = ast.parse(
        (SCRIPTS / "run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    )
    run_phase = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_run_clean_update_phase"
    )
    calls = {
        node.func.id: node.lineno
        for node in ast.walk(run_phase)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        and node.func.id in {"_apply_phase_context", "_prepare_update_phase_start_state"}
    }
    assert calls["_apply_phase_context"] < calls["_prepare_update_phase_start_state"]


def test_probe_config_matches_sweep_and_bundle(tmp_path: Path) -> None:
    captured = {}

    def collect_fn(**kwargs):
        captured.update(kwargs["context"])
        return {"layout": kwargs["context"]["config"]["layout"]}

    sweep_namespace = {
        "load_state_probe": lambda: collect_fn,
        "state_probe_config": {"layout": "journal-v3"},
        "_runtime_slot_geometry": lambda: {},
        "_probe_memory_context": lambda: {},
        "bus": object(),
        "monitor": object(),
    }
    _exec_functions(
        SCRIPTS / "run_runtime_fault_sweep.py",
        {"collect_semantic_state"},
        sweep_namespace,
    )
    sweep_state = sweep_namespace["collect_semantic_state"]({"stage": "post_boot"})
    assert captured["config"] == {"layout": "journal-v3"}

    checks = tmp_path / "checks"
    checks.mkdir()
    (checks / "probe.py").write_text(
        "def collect_state(bus, monitor, context):\n"
        "    return {'layout': context['config']['layout']}\n",
        encoding="utf-8",
    )

    class Monitor:
        def Parse(self, _command):
            return None

    bundle_namespace = {
        "os": __import__("os"),
        "_probe_memory_context": lambda *_args: {},
        "monitor": Monitor(),
    }
    _exec_source(
        _render_reproduce_recovery_py(),
        "reproduce_recovery.py",
        {"_collect_probe_state", "_enrich_probe_context_with_boot_role"},
        bundle_namespace,
    )
    bundle_state = bundle_namespace["_collect_probe_state"](
        {
            "result_checks": {
                "state_probe": "probe.py",
                "state_probe_config": {"layout": "journal-v3"},
            },
            "recovery_config": {
                "bootloader_entry": "0x10000000",
                "sram_start": "0x20000000",
                "sram_end": "0x20001000",
                "slots": {},
            },
        },
        str(tmp_path),
        object(),
        "post_boot",
        "success",
        "exec",
        {},
        backend_dev=None,
        backend_kind="fast",
        nvm_base=0x10000000,
        nvm_size=0x1000,
        pstate={},
    )
    assert sweep_state == bundle_state == {"layout": "journal-v3"}


def test_bundle_probe_context_tracks_each_boot_reset_identity(tmp_path: Path) -> None:
    checks = tmp_path / "checks"
    checks.mkdir()
    (checks / "probe.py").write_text(
        "def collect_state(bus, monitor, context):\n"
        "    return {key: context[key] for key in (\n"
        "        'cycle', 'boot_index', 'reset_kind', 'boot_reset_kind',\n"
        "        'boot_previous_reset_kind', 'generation', 'boot_generation',\n"
        "        'source', 'boot_source', 'phase', 'boot_phase')}\n",
        encoding="utf-8",
    )

    class Monitor:
        def Parse(self, _command):
            return None

    namespace = {
        "os": __import__("os"),
        "_probe_memory_context": lambda *_args: {},
        "monitor": Monitor(),
    }
    _exec_source(
        _render_reproduce_recovery_py(),
        "reproduce_recovery.py",
        {"_collect_probe_state", "_enrich_probe_context_with_boot_role"},
        namespace,
    )
    meta = {
        "result_checks": {"state_probe": "probe.py"},
        "recovery_config": {
            "bootloader_entry": "0x10000000",
            "sram_start": "0x20000000",
            "sram_end": "0x20001000",
            "slots": {},
        },
    }
    common = (meta, str(tmp_path), object(), "post_boot", "success", "exec", {})
    first = namespace["_collect_probe_state"](
        *common,
        cycle=0,
        boot_role={
            "phase": "recovery",
            "generation": 1,
            "source": "computed_source",
            "reset_kind": "power_on",
        },
    )
    second = namespace["_collect_probe_state"](
        *common,
        cycle=1,
        boot_role={
            "phase": "recovery",
            "generation": 1,
            "source": "computed_source",
            "reset_kind": "warm",
        },
    )

    assert first["reset_kind"] == first["boot_reset_kind"] == "power_on"
    assert first["cycle"] == first["boot_index"] == 0
    assert second["reset_kind"] == second["boot_reset_kind"] == "warm"
    assert second["boot_previous_reset_kind"] == "warm"
    assert second["cycle"] == second["boot_index"] == 1
    assert second["generation"] == second["boot_generation"] == 1
    assert second["source"] == second["boot_source"] == "computed_source"
    assert second["phase"] == second["boot_phase"] == "recovery"


def test_profiles_without_runtime_parameters_keep_empty_transport() -> None:
    profile = load_profile(ROOT / "profiles" / "naive_bare_copy.yaml", repo_root=ROOT)
    variables = _robot_variables(profile)

    assert profile.setup_args == {}
    assert profile.stimulus_frames == []
    assert "SETUP_ARGS_B64" not in variables
    assert "STIMULUS_FRAMES_B64" not in variables
    assert "STATE_PROBE_CONFIG_B64" not in variables
    assert _resolved_runtime_profile(profile) is None


@pytest.mark.parametrize(
    "field,value,match",
    [
        ("setup_args", "[]", "setup_args: expected mapping"),
        (
            "stimulus_frames",
            "[{peripheral: uart, frames: []}]",
            r"stimulus_frames\[0\].frames: expected non-empty list",
        ),
    ],
)
def test_invalid_runtime_parameter_types_are_rejected(
    tmp_path: Path, field: str, value: str, match: str
) -> None:
    path = tmp_path / "invalid.yaml"
    source = _BASE_YAML.format(
        name="invalid_runtime",
        frames="[1]",
        layout='"x"',
    )
    if field == "setup_args":
        source = source.replace(
            "setup_args:\n  frames: [1]\n  request: profile\n",
            "setup_args: []\n",
            1,
        )
    else:
        source = source.replace(
            "stimulus_frames:\n  - peripheral: sysbus.uart0\n"
            "    boot_index: 1\n    frames: [[170]]\n    quiet_gap: 0\n",
            "stimulus_frames: [{peripheral: uart, frames: []}]\n",
            1,
        )
    path.write_text(source, encoding="utf-8")
    (tmp_path / "shared.resc").write_text("# setup\n", encoding="utf-8")
    (tmp_path / "probe.py").write_text(
        "def collect_state(bus, monitor, context): return {}\n", encoding="utf-8"
    )
    with pytest.raises(ProfileError, match=match):
        load_profile(path, repo_root=ROOT, strict=True)


_DELIVERY_FRAMES = (
    "stimulus_frames:\n"
    "  - peripheral: sysbus.uart0\n"
    "    boot_index: 0\n"
    "    frames: [[1]]\n"
    "    idle_symbol: line_idle\n"
    "  - peripheral: sysbus.uart0\n"
    "    boot_index: 0\n"
    "    frames: [[2]]\n"
    "    idle_symbol: line_idle\n"
    "    delivery: back_to_back\n"
    "  - peripheral: sysbus.uart0\n"
    "    boot_index: 0\n"
    "    frames: [[3]]\n"
    "    idle_symbol: line_idle\n"
    "    delivery: during_operation\n"
    "    operation_symbol: nvm_program_word\n"
    "    after_operations: 1\n"
)
_DEFAULT_FRAMES = (
    "stimulus_frames:\n  - peripheral: sysbus.uart0\n"
    "    boot_index: 1\n    frames: [[170]]\n    quiet_gap: 0\n"
)


def _write_frames_profile(tmp_path: Path, frames_yaml: str):
    source = _BASE_YAML.format(name="delivery", frames="[1]", layout='"x"')
    assert source.count(_DEFAULT_FRAMES) == 1
    path = tmp_path / "delivery.yaml"
    path.write_text(source.replace(_DEFAULT_FRAMES, frames_yaml), encoding="utf-8")
    (tmp_path / "shared.resc").write_text("# setup\n", encoding="utf-8")
    (tmp_path / "probe.py").write_text(
        "def collect_state(bus, monitor, context): return {}\n", encoding="utf-8"
    )
    return load_profile(path, repo_root=ROOT, strict=True)


def test_declarative_frames_carry_their_delivery_mode_to_the_queue(tmp_path: Path) -> None:
    profile = _write_frames_profile(tmp_path, _DELIVERY_FRAMES)
    frames = profile.stimulus_frames
    assert "delivery" not in frames[0]
    assert frames[1]["delivery"] == "back_to_back"
    assert {
        key: frames[2][key]
        for key in ("delivery", "operation_symbol", "after_operations")
    } == {
        "delivery": "during_operation",
        "operation_symbol": "nvm_program_word",
        "after_operations": 1,
    }

    callbacks = {}
    delivered: list[bytes] = []
    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda symbol, callback: callbacks.setdefault(symbol, callback),
        hook_remover=lambda token: [
            callbacks.pop(key) for key in [k for k, v in callbacks.items() if v is token]
        ],
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    namespace = {
        "json": json,
        "stimulus": api,
        "declarative_stimulus_frames": frames,
        "_declarative_stimulus_runs": set(),
    }
    _exec_functions(
        SCRIPTS / "run_runtime_fault_sweep.py",
        {"_queue_declarative_stimulus_frames"},
        namespace,
    )
    namespace["_queue_declarative_stimulus_frames"]("profile")

    callbacks["line_idle"]()
    assert delivered == [b"\x01", b"\x02"]
    callbacks["nvm_program_word"]()
    assert delivered == [b"\x01", b"\x02"]
    callbacks["nvm_program_word"]()
    assert delivered == [b"\x01", b"\x02", b"\x03"]
    assert [event.get("delivery") for event in api.report()] == [
        None, "back_to_back", "during_operation",
    ]
    assert api.status()["delivery_modes"] == {
        "idle": 1, "back_to_back": 1, "during_operation": 1,
    }


@pytest.mark.parametrize(
    "extra,match",
    [
        ("    delivery: eager\n", "delivery: expected idle, back_to_back, or during_operation"),
        ("    operation_symbol: nvm_program_word\n", "require delivery: during_operation"),
        ("    delivery: during_operation\n", "requires operation_symbol or idle_symbol"),
        (
            "    delivery: during_operation\n    idle_symbol: line_idle\n"
            "    after_operations: 2\n",
            "after_operations requires operation_symbol",
        ),
        (
            "    delivery: during_operation\n    operation_symbol: f\n"
            "    after_operations: -1\n",
            "after_operations: expected non-negative integer",
        ),
    ],
)
def test_invalid_declarative_delivery_is_rejected(tmp_path: Path, extra: str, match: str) -> None:
    frames_yaml = (
        "stimulus_frames:\n  - peripheral: sysbus.uart0\n    frames: [[1]]\n" + extra
    )
    with pytest.raises(ProfileError, match=match):
        _write_frames_profile(tmp_path, frames_yaml)


@pytest.mark.parametrize(
    "backend,expected",
    [
        ({"data": SimpleNamespace()}, None),
        ({"data": SimpleNamespace(WriteInProgress=False)}, False),
        ({"data": SimpleNamespace(Nvm=SimpleNamespace(IsWriteInProgress=lambda: True))}, True),
        (
            {
                "data": SimpleNamespace(WriteInProgress=False),
                "controller": SimpleNamespace(EraseInProgress=True),
            },
            True,
        ),
    ],
)
def test_runtime_reads_the_memory_busy_state_from_the_backend(backend, expected) -> None:
    namespace = {"backend": backend}
    _exec_functions(
        SCRIPTS / "run_runtime_fault_sweep.py",
        {"_stimulus_operation_in_progress"},
        namespace,
    )
    assert namespace["_stimulus_operation_in_progress"]() is expected

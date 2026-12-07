"""Tests for Item 133: managed UART transport, stimulus_completion, and Python setup_script."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import compute_verdict, summarize_runtime_sweep  # noqa: E402
from profile_loader import ProfileError, load_profile  # noqa: E402
from repro_bundle_checks import bundle_observation  # noqa: E402
from repro_bundle_export import stage_runtime_sources  # noqa: E402
from result_checks import annotate_result_checks  # noqa: E402
from stimulus import StimulusAPI, StimulusError  # noqa: E402


class _MockEvent:
    """Minimal .NET-like event supporting += and -= with handler inspection."""

    def __init__(self) -> None:
        self.handlers: List[Any] = []

    def __iadd__(self, handler: Any) -> "_MockEvent":
        self.handlers.append(handler)
        return self

    def __isub__(self, handler: Any) -> "_MockEvent":
        if handler in self.handlers:
            self.handlers.remove(handler)
        return self

    def fire(self, value: int) -> None:
        for handler in list(self.handlers):
            handler(value)


class _MockUart:
    """Mock Renode UART peripheral with CharReceived, PacedReceive, and PendingRxBytes."""

    def __init__(self, name: str = "sysbus.uart0") -> None:
        self.Name = name
        self.CharReceived = _MockEvent()
        self.rx_bytes: bytearray = bytearray()
        self.paced_calls: int = 0
        self.write_char_calls: int = 0
        self.PendingRxBytes: int = 0
        self._auto_responder = None

    def PacedReceive(self, byte_val: int) -> None:
        self.paced_calls += 1
        self.rx_bytes.append(int(byte_val) & 0xFF)
        if self._auto_responder is not None:
            self._auto_responder(self)

    def WriteChar(self, byte_val: int) -> None:
        self.write_char_calls += 1
        self.rx_bytes.append(int(byte_val) & 0xFF)
        if self._auto_responder is not None:
            self._auto_responder(self)

    def emit_tx(self, data: bytes) -> None:
        for b in data:
            self.CharReceived.fire(b)


# ---------------------------------------------------------------------------
# Acceptance Test 1: Managed UART exchange across resets & snapshot restore
# ---------------------------------------------------------------------------


def test_managed_uart_exchange_across_resets_and_snapshot_restore() -> None:
    """2-cycle boot with 3-step UART exchange across reset and snapshot restore."""
    state: Dict[str, Any] = {
        "boot_index": 0,
        "reset_kind": "power_on",
        "uart": _MockUart("sysbus.uart0"),
    }
    idle_hooks: Dict[str, Any] = {}

    def resolve_peripheral(spec: Any) -> Any:
        if isinstance(spec, str) and spec in ("uart0", "sysbus.uart0"):
            return state["uart"]
        return spec

    api = StimulusAPI(
        peripheral_resolver=resolve_peripheral,
        hook_installer=lambda symbol, cb: idle_hooks.setdefault(symbol, cb),
        hook_remover=lambda token: None,
        boot_index_provider=lambda: state["boot_index"],
        reset_kind_provider=lambda: state["reset_kind"],
    )

    # Queue 3-request sequential exchange for boot 0 and boot 1 without recursive callbacks.
    def install_exchange_for_boot(boot_idx: int) -> List[int]:
        session = api.uart_session("sysbus.uart0", paced=True)
        # Re-calling uart_session must NEVER double-attach CharReceived.
        session2 = api.uart_session("sysbus.uart0", paced=True)
        assert session2 is session
        assert len(state["uart"].CharReceived.handlers) == 1
        return api.queue_exchange(
            "sysbus.uart0",
            [
                (b"REQ0\n", b"ACK0"),
                (b"REQ1\n", b"ACK1"),
                (b"REQ2\n", b"ACK2"),
            ],
            boot_index=boot_idx,
            idle_symbol="uart_idle",
            quiet_gap=0,
            label="boot{}_proto".format(boot_idx),
        )

    install_exchange_for_boot(0)
    install_exchange_for_boot(1)

    uart0 = state["uart"]
    assert len(uart0.CharReceived.handlers) == 1

    # PendingRxBytes > 0 holds paced delivery via line_idle.
    uart0.PendingRxBytes = 3
    assert api.pump("uart_idle") is None
    assert uart0.rx_bytes == bytearray()

    # Clear PendingRxBytes -> step 0 delivered via PacedReceive.
    uart0.PendingRxBytes = 0
    assert api.pump("uart_idle") is not None
    assert bytes(uart0.rx_bytes) == b"REQ0\n"
    assert uart0.paced_calls == 5
    assert uart0.write_char_calls == 0

    # Step 1 must NOT be delivered until ACK0 arrives.
    assert api.pump("uart_idle") is None
    st_mid = api.status(boot_index=0)
    assert st_mid["expected"] == 3
    assert st_mid["delivered"] == 1
    assert st_mid["completed"] == 0
    assert st_mid["pending"] == 3
    assert st_mid["all_completed"] is False

    # Firmware sends ACK0 -> response handoff immediately sends REQ1.
    uart0.emit_tx(b"ACK0\n")
    assert bytes(uart0.rx_bytes) == b"REQ0\nREQ1\n"

    # Firmware sends ACK1 -> response handoff immediately sends REQ2.
    uart0.emit_tx(b"ACK1\n")
    assert bytes(uart0.rx_bytes) == b"REQ0\nREQ1\nREQ2\n"

    # Firmware sends ACK2 plus stale trailing partial bytes before reset.
    uart0.emit_tx(b"ACK2\nSTALE_PARTIAL")
    st_boot0 = api.status(boot_index=0)
    assert st_boot0["all_completed"] is True
    assert st_boot0["failed"] is False
    assert st_boot0["completed"] == 3
    assert st_boot0["exchanges"][0]["status"] == "completed"

    # Simulate cycle-1 follow-up via snapshot_start: replace UART instance (new machine!).
    api.begin_machine_reset("warm")
    assert len(uart0.CharReceived.handlers) == 0  # detached from old UART!
    state["boot_index"] = 1
    state["reset_kind"] = "warm"
    uart1 = _MockUart("sysbus.uart0")
    state["uart"] = uart1

    api.on_snapshot_restore()
    # Even if setup re-attaches after snapshot restore, CharReceived attaches ONCE.
    api.uart_session("sysbus.uart0", paced=True)
    assert len(uart1.CharReceived.handlers) == 1
    assert len(uart0.CharReceived.handlers) == 0

    # Stale TX bytes on the old machine's UART are ignored.
    uart0.emit_tx(b"BOGUS\n")
    assert api.uart_session("sysbus.uart0").rx_buffer == b""

    api.after_machine_reset()
    assert len(uart1.CharReceived.handlers) == 1

    # Cycle 1 completes all 3 steps identically to a cold boot, with clean RX buffer.
    assert api.pump("uart_idle") is not None
    assert bytes(uart1.rx_bytes) == b"REQ0\n"
    uart1.emit_tx(b"ACK0\n")
    assert bytes(uart1.rx_bytes) == b"REQ0\nREQ1\n"
    uart1.emit_tx(b"ACK1\n")
    assert bytes(uart1.rx_bytes) == b"REQ0\nREQ1\nREQ2\n"
    uart1.emit_tx(b"ACK2\n")

    st_boot1 = api.status(boot_index=1)
    assert st_boot1["all_completed"] is True
    assert st_boot1["completed"] == 3
    st_all = api.status("all")
    assert st_all["expected"] == 6
    assert st_all["completed"] == 6
    assert st_all["all_completed"] is True
    assert st_all["failed"] is False


def test_managed_uart_exchange_negative_rejection_and_custom_rx_parser() -> None:
    """Rejected responses cancel remaining steps and populate structured errors."""
    uart = _MockUart("sysbus.uart0")
    api = StimulusAPI(
        peripheral_resolver=lambda _spec: uart,
        hook_installer=lambda _s, _cb: object(),
        hook_remover=lambda _t: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )

    # Custom binary length-prefixed rx_parser taking mutable bytearray.
    def parse_tlv(buf: bytearray):
        if len(buf) < 2:
            return None
        length = buf[1]
        if len(buf) < 2 + length:
            return None
        frame = bytes(buf[: 2 + length])
        del buf[: 2 + length]
        return frame

    with pytest.raises(StimulusError, match="at least one request"):
        api.queue_exchange("uart0", [])
    with pytest.raises(StimulusError, match="length"):
        api.queue_exchange("uart0", [b"a", b"b"], match_response=[b"x"])

    api.queue_exchange(
        "uart0",
        [b"\x01\x01A", b"\x01\x01B"],
        match_response=[b"\x81\x02OK", b"\x82\x02OK"],
        rx_parser=parse_tlv,
    )
    # Step 0 delivered immediately (idle_symbol=None).
    assert bytes(uart.rx_bytes) == b"\x01\x01A"

    # Firmware responds with unexpected error frame -> step 0 rejected, step 1 cancelled.
    uart.emit_tx(b"\x81\x03ERR")
    st = api.exchange_status(boot_index=0)
    assert st["failed"] is True
    assert st["all_completed"] is False
    assert st["rejected"] == 1
    assert st["cancelled"] == 1
    assert st["exchanges"][0]["status"] == "rejected"
    assert any(err["kind"] == "response_rejected" for err in st["errors"])
    assert any(err["kind"] == "cancelled" for err in st["errors"])
    # Step 1 was never sent.
    assert bytes(uart.rx_bytes) == b"\x01\x01A"


# ---------------------------------------------------------------------------
# Acceptance Test 2: Built-in stimulus_completion invariant
# ---------------------------------------------------------------------------


def _write_basic_profile(tmp_path: Path, extra: Dict[str, Any]) -> Path:
    elf = tmp_path / "bl.elf"
    elf.write_bytes(b"\x7fELF")
    img = tmp_path / "app.bin"
    img.write_bytes(b"\x11" * 64)
    data: Dict[str, Any] = {
        "schema_version": 1,
        "name": "stimulus_completion_test",
        "platform": str(ROOT / "platforms/cortex_m0_nvm.repl"),
        "bootloader": {"elf": str(elf), "entry": 0x10000000},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20020000},
            "write_granularity": 4,
            "slots": {
                "exec": {"base": 0x10000000, "size": 0x4000},
                "staging": {"base": 0x10004000, "size": 0x4000},
            },
        },
        "images": {"staging": str(img)},
        "success_criteria": {"vtor_in_slot": "exec"},
        "expect": {"should_find_issues": False, "control_outcome": "success"},
    }
    data.update(extra)
    path = tmp_path / "profile.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _complete_status(expected: int = 3) -> Dict[str, Any]:
    return {
        "has_stimulus": True,
        "expected": expected,
        "delivered": expected,
        "completed": expected,
        "pending": 0,
        "rejected": 0,
        "cancelled": 0,
        "all_completed": True,
        "failed": False,
        "errors": [],
        "exchanges": [{"id": 1, "steps": expected, "completed_steps": expected, "status": "completed"}],
    }


def _incomplete_status(completed: int = 1, expected: int = 3) -> Dict[str, Any]:
    pending = expected - completed
    return {
        "has_stimulus": True,
        "expected": expected,
        "delivered": completed + 1,
        "completed": completed,
        "pending": pending,
        "rejected": 0,
        "cancelled": 0,
        "all_completed": False,
        "failed": True,
        "errors": [{"id": completed + 1, "kind": "awaiting_response"}],
        "exchanges": [{"id": 1, "steps": expected, "completed_steps": completed, "status": "incomplete"}],
    }


def test_stimulus_completion_invariant_control_faulted_and_clean(tmp_path: Path) -> None:
    """require_completion fails closed on control & clean phases, flags faulted drops, passes clean."""
    prof_path = _write_basic_profile(
        tmp_path,
        {"stimulus": {"require_completion": True}},
    )
    prof = load_profile(prof_path)
    assert "stimulus_completion" in prof.invariants
    assert "STIMULUS_REQUIRE_COMPLETION:true" in prof.robot_vars(ROOT)

    # (a) Control run stalls mid-exchange -> control fails closed.
    ctrl_stall = [
        {
            "fault_at": -1,
            "is_control": True,
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {},
            "boot_cycles": [
                {
                    "cycle": 0,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "stimulus_status": _incomplete_status(1, 3),
                }
            ],
            "stimulus_status": _incomplete_status(1, 3),
        },
        {
            "fault_at": 1,
            "fault_type": "w",
            "is_control": False,
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {},
            "stimulus_status": _complete_status(3),
        },
    ]
    annotate_result_checks(ctrl_stall, prof, repo_root=ROOT)
    assert ctrl_stall[0]["invariant_violations"][0]["name"] == "stimulus_completion"
    assert ctrl_stall[0]["invariant_violations"][0]["finding"] == "stimulus_incomplete_control"
    summary_a = summarize_runtime_sweep(ctrl_stall, total_writes=10, profile=prof)
    verdict_a = compute_verdict(summary_a, prof.expect)
    assert verdict_a.startswith("FAIL")

    # (b) Faulted recovery boot drops a response -> structured finding on that row.
    fault_drop = [
        {
            "fault_at": -1,
            "is_control": True,
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {},
            "stimulus_status": _complete_status(3),
        },
        {
            "fault_at": 5,
            "fault_type": "w",
            "is_control": False,
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {},
            "boot_cycles": [
                {
                    "cycle": 0,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "stimulus_status": _incomplete_status(2, 3),
                }
            ],
            "stimulus_status": _incomplete_status(2, 3),
        },
    ]
    annotate_result_checks(fault_drop, prof, repo_root=ROOT)
    assert not fault_drop[0].get("invariant_violations")
    assert fault_drop[1]["invariant_violations"][0]["name"] == "stimulus_completion"
    assert fault_drop[1]["invariant_violations"][0]["finding"] == "stimulus_incomplete"
    assert "stimulus_incomplete" in fault_drop[1]["finding_codes"]
    summary_b = summarize_runtime_sweep(fault_drop, total_writes=10, profile=prof)
    assert summary_b["issue_points"] == 1
    assert compute_verdict(summary_b, prof.expect).startswith("FAIL")

    # (a2) Clean update_sequence phase stalls -> fails closed.
    clean_phase_stall = [
        {
            "fault_at": 7,
            "fault_type": "w",
            "is_control": False,
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {},
            "stimulus_status": _complete_status(3),
            "update_sequence": {
                "phase_records": [
                    {
                        "phase_name": "seed_phase",
                        "fault_injection": False,
                        "stimulus_status": _incomplete_status(0, 2),
                    }
                ]
            },
        }
    ]
    annotate_result_checks(clean_phase_stall, prof, repo_root=ROOT)
    assert (
        clean_phase_stall[0]["invariant_violations"][0]["finding"]
        == "stimulus_incomplete_clean_phase"
    )

    # (c) Clean boot completes all exchanges -> PASS with zero custom invariant code.
    all_clean = [
        {
            "fault_at": -1,
            "is_control": True,
            "fault_injected": False,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {},
            "stimulus_status": _complete_status(3),
        },
        {
            "fault_at": 1,
            "fault_type": "w",
            "is_control": False,
            "fault_injected": True,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "signals": {},
            "stimulus_status": _complete_status(3),
        },
    ]
    annotate_result_checks(all_clean, prof, repo_root=ROOT)
    assert not all_clean[0].get("invariant_violations")
    assert not all_clean[1].get("invariant_violations")
    summary_c = summarize_runtime_sweep(all_clean, total_writes=10, profile=prof)
    assert compute_verdict(summary_c, prof.expect) == "PASS"

    # Reproducer bundle observation preserves stimulus_status.
    obs = bundle_observation(
        {"boot_outcome": "success", "stimulus_status": _incomplete_status(1, 3)},
        {"inputs": {"fault_at": 5, "fault_type": "w"}},
    )
    assert obs["stimulus_status"]["pending"] == 2


def test_stimulus_config_validation_rejects_unknown_and_conflicts(tmp_path: Path) -> None:
    bad_unknown = _write_basic_profile(
        tmp_path,
        {"stimulus": {"require_completion": True, "bogus": 1}},
    )
    with pytest.raises(ProfileError, match="unknown field"):
        load_profile(bad_unknown)

    bad_both = _write_basic_profile(
        tmp_path,
        {
            "stimulus": {"require_completion": True},
            "fault_sweep": {"stimulus": {"require_completion": True}},
        },
    )
    with pytest.raises(ProfileError, match="not both"):
        load_profile(bad_both)


# ---------------------------------------------------------------------------
# Acceptance Test 3: Python setup_script, setup_phases/on_recovery, sys.path, bundle export
# ---------------------------------------------------------------------------


def _load_include_phase_setup(namespace: Dict[str, Any]) -> None:
    path = SCRIPTS / "run_runtime_fault_sweep.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    nodes = [
        n
        for n in tree.body
        if isinstance(n, ast.FunctionDef)
        and n.name in ("_publish_setup_hook_context", "_include_phase_setup")
    ]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)


def test_python_setup_script_native_exec_sys_path_and_phase_filters(
    tmp_path: Path,
) -> None:
    """Native .py setup_script imports sibling and repo_root helpers and honors phase filters."""
    consumer_root = tmp_path / "consumer_repo"
    harness_dir = consumer_root / "harness"
    harness_dir.mkdir(parents=True)

    (consumer_root / "repo_level_helper.py").write_text(
        "def tag():\n    return 'from-repo-root'\n",
        encoding="utf-8",
    )
    (harness_dir / "sibling_helper_133.py").write_text(
        "import repo_level_helper\n"
        "def build_frame(prefix):\n"
        "    return (prefix + ':' + repo_level_helper.tag()).encode('utf-8')\n",
        encoding="utf-8",
    )
    setup_py = harness_dir / "my_setup.py"
    setup_py.write_text(
        "import sibling_helper_133\n"
        "recorded.append((boot_role.get('phase'), sibling_helper_133.build_frame(setup_args['prefix'])))\n",
        encoding="utf-8",
    )

    # Profile accepts mapping form for setup_script and rejects conflicting filters.
    prof_path = _write_basic_profile(
        tmp_path,
        {
            "setup_script": {
                "path": str(setup_py),
                "phases": ["first_operation"],
                "on_recovery": False,
            },
            "setup_args": {"prefix": "hello"},
        },
    )
    prof = load_profile(prof_path)
    assert prof.setup_script == str(setup_py)
    assert prof.setup_phases == ("first_operation",)
    assert prof.setup_on_recovery is False
    rv = prof.robot_vars(consumer_root)
    assert "SETUP_PHASES:first_operation" in rv
    assert "SETUP_ON_RECOVERY:false" in rv
    assert "PROFILE_REPO_ROOT:{}".format(consumer_root.resolve()) in rv

    # Negative check: conflicting setup_phases and setup_script.phases rejected.
    bad_conflict = _write_basic_profile(
        tmp_path,
        {
            "setup_script": {"path": str(setup_py), "on_recovery": False},
            "setup_on_recovery": True,
        },
    )
    with pytest.raises(ProfileError, match="not both"):
        load_profile(bad_conflict)

    # Execute _include_phase_setup natively without touching sys.path in the script.
    recorded: List[Any] = []

    class DummyMonitor:
        Machine = object()

        def Parse(self, _cmd: str) -> None:
            raise AssertionError("monitor.Parse must not be called for .py setup_script")

    ns: Dict[str, Any] = {
        "_phase_setup_runs": set(),
        "setup_once_per_machine": False,
        "setup_on_recovery": False,
        "setup_phases": ("first_operation",),
        "profile_repo_root": str(consumer_root),
        "repo_root": str(ROOT),
        "setup_args": {"prefix": "hello"},
        "monitor": DummyMonitor(),
        "bus": object(),
        "stimulus": None,
        "recorded": recorded,
        "_probe_memory_context": lambda: {},
        "_current_boot_role": {"phase": "recovery", "cycle": 0},
    }
    _load_include_phase_setup(ns)

    saved_sys_path = list(sys.path)
    try:
        # Recovery phase must be skipped cleanly when setup_on_recovery=False.
        assert ns["_include_phase_setup"](str(setup_py), "profile") is False
        assert recorded == []

        # first_operation runs natively and imports sibling + repo_root helpers!
        ns["_current_boot_role"] = {"phase": "first_operation", "cycle": 0}
        assert ns["_include_phase_setup"](str(setup_py), "profile") is True
        assert recorded == [("first_operation", b"hello:from-repo-root")]
    finally:
        sys.path[:] = saved_sys_path
        sys.modules.pop("sibling_helper_133", None)
        sys.modules.pop("repo_level_helper", None)


def test_stage_runtime_sources_traces_sibling_and_nested_helpers_without_bundle_support(
    tmp_path: Path,
) -> None:
    """stage_runtime_sources traces local sibling helpers for .py setup_script automatically."""
    repo = tmp_path / "repo"
    harness = repo / "harness"
    sub = harness / "nested"
    sub.mkdir(parents=True)

    (sub / "leaf_helper.py").write_text("VALUE = 40\n", encoding="utf-8")
    (sub / "rel_leaf.py").write_text("BONUS = 2\n", encoding="utf-8")
    (sub / "mid_helper.py").write_text(
        "import leaf_helper\n"
        "from . import rel_leaf\n"
        "def get_val():\n"
        "    return leaf_helper.VALUE + rel_leaf.BONUS\n",
        encoding="utf-8",
    )
    (harness / "sibling_helper.py").write_text(
        "from nested import mid_helper\n"
        "def payload():\n"
        "    return bytes([mid_helper.get_val()])\n",
        encoding="utf-8",
    )
    (sub / "__init__.py").write_text("", encoding="utf-8")
    setup_py = harness / "setup_entry.py"
    setup_py.write_text(
        "import sibling_helper\n"
        "FRAME = sibling_helper.payload()\n",
        encoding="utf-8",
    )

    stage_dir = tmp_path / "bundle" / "hooks"
    manifest = stage_runtime_sources(
        scripts=[setup_py],
        support_paths=[],  # ZERO manual bundle_support_files!
        stage_dir=stage_dir,
        repo_root=repo,
    )
    assert "hooks/setup_entry.py" in manifest
    assert "hooks/sibling_helper.py" in manifest
    assert "hooks/nested/__init__.py" in manifest
    assert "hooks/nested/mid_helper.py" in manifest
    assert "hooks/nested/rel_leaf.py" in manifest
    assert "hooks/leaf_helper.py" in manifest
    assert (stage_dir / "sibling_helper.py").is_file()
    assert (stage_dir / "nested" / "rel_leaf.py").is_file()
    assert (stage_dir / "leaf_helper.py").is_file()

    # Move bundle to a completely different directory and verify relocated import works!
    import shutil

    moved_bundle = tmp_path / "relocated_elsewhere"
    shutil.move(str(tmp_path / "bundle"), str(moved_bundle))
    shutil.rmtree(repo)
    moved_hooks = moved_bundle / "hooks"
    saved_path = list(sys.path)
    try:
        sys.path.insert(0, str(moved_hooks))
        ns: Dict[str, Any] = {"__file__": str(moved_hooks / "setup_entry.py")}
        exec(
            compile(
                (moved_hooks / "setup_entry.py").read_text(encoding="utf-8"),
                str(moved_hooks / "setup_entry.py"),
                "exec",
            ),
            ns,
            ns,
        )
        assert ns["FRAME"] == bytes([42])
    finally:
        sys.path[:] = saved_path
        for mod_name in (
            "sibling_helper",
            "nested",
            "nested.mid_helper",
            "nested.rel_leaf",
            "leaf_helper",
        ):
            sys.modules.pop(mod_name, None)

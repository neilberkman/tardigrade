"""Tests for Item 133: managed UART transport, stimulus_completion, and Python setup_script."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest
import yaml

from test_runtime_fault_sweep_loader import with_provisioning

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from audit_report import compute_verdict, summarize_runtime_sweep  # noqa: E402
from invariants import (  # noqa: E402
    FaultResult,
    InvariantViolation,
    check_stimulus_completion,
)
from profile_loader import ProfileError, load_profile  # noqa: E402
from repro_bundle_checks import bundle_observation  # noqa: E402
from repro_bundle_export import stage_runtime_sources  # noqa: E402
from result_checks import annotate_result_checks  # noqa: E402
from stimulus import StimulusAPI, StimulusError, StimulusExchangeFailure  # noqa: E402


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
        "flash_backend": "nvm_ctrl",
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
    exec(compile(ast.Module(body=with_provisioning(nodes), type_ignores=[]), str(path), "exec"), namespace)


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
        'backend': {'data': object()},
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


# ---------------------------------------------------------------------------
# Item 154 Acceptance Tests: faulted outcome filtering, intentional reset
# cancellation, and explicit callable producer failure signaling
# ---------------------------------------------------------------------------


def _make_fault_result(
    fault_at: int,
    *,
    is_control: bool = False,
    boot_outcome: str = "success",
    boot_slot: str = "exec",
) -> FaultResult:
    return FaultResult(
        fault_at=fault_at,
        boot_outcome=boot_outcome,
        boot_slot=boot_slot,
        nvm_state=None,
        raw_log="",
        is_control=is_control,
    )


def test_stimulus_completion_skips_faulted_non_success_boots_when_configured(
    tmp_path: Path,
) -> None:
    """Item 154 AT1: only_on_success_boots & ignore_boot_outcomes skip non-success faulted cycles."""
    prof_path = _write_basic_profile(
        tmp_path,
        {
            "stimulus": {
                "require_completion": True,
                "only_on_success_boots": True,
            }
        },
    )
    prof = load_profile(prof_path)
    assert prof.invariant_config["stimulus_completion"]["only_on_success_boots"] is True

    # Aggregate top-level status reflects cycle 0's undelivered frame plus
    # cycle 1's completed frame, matching what run_runtime_fault_sweep emits.
    cycle0_status = _incomplete_status(0, 1)
    cycle0_status["boot_index"] = 0
    cycle1_ok_status = _complete_status(1)
    cycle1_ok_status["boot_index"] = 1
    agg_status = {
        "scope": "all",
        "has_stimulus": True,
        "expected": 2,
        "delivered": 1,
        "completed": 1,
        "pending": 1,
        "rejected": 0,
        "timed_out": 0,
        "cancelled": 0,
        "intentionally_cancelled": 0,
        "producer_failed": 0,
        "skipped": 0,
        "all_completed": False,
        "failed": True,
        "errors": [{"id": 1, "kind": "undelivered", "boot_index": 0}],
        "exchanges": [],
        "sessions": [],
        "by_boot": {"0": cycle0_status, "1": cycle1_ok_status},
    }

    # Cycle 0 hard_fault (undelivered) + cycle 1 success (completed) -> PASS.
    result_ok = _make_fault_result(10, is_control=False, boot_outcome="success")
    cycles_ok = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "boot_slot": "exec",
            "stimulus_status": cycle0_status,
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "stimulus_status": cycle1_ok_status,
        },
    ]
    check_stimulus_completion(
        result_ok,
        result_dict={"boot_cycles": cycles_ok, "stimulus_status": agg_status},
        boot_cycles=cycles_ok,
        invariant_config={"stimulus_completion": {"only_on_success_boots": True}},
    )

    # Cycle 0 hard_fault (skipped) + cycle 1 success (incomplete) -> FAIL on cycle 1.
    cycle1_bad = _incomplete_status(0, 1)
    cycle1_bad["boot_index"] = 1
    cycles_bad = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "boot_slot": "exec",
            "stimulus_status": cycle0_status,
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "stimulus_status": cycle1_bad,
        },
    ]
    with pytest.raises(InvariantViolation) as exc_info:
        check_stimulus_completion(
            result_ok,
            result_dict={"boot_cycles": cycles_bad, "stimulus_status": agg_status},
            boot_cycles=cycles_bad,
            invariant_config={"stimulus_completion": {"only_on_success_boots": True}},
        )
    assert exc_info.value.details["cycle"] == 1
    assert exc_info.value.details["finding_code"] == "stimulus_incomplete"

    # ignore_boot_outcomes skips listed faulted outcomes (e.g. hard_fault) but
    # still checks unlisted outcomes (e.g. bus_fault).
    ignore_dir = tmp_path / "ignore"
    ignore_dir.mkdir()
    prof_ignore = load_profile(
        _write_basic_profile(
            ignore_dir,
            {
                "stimulus": {
                    "require_completion": True,
                    "ignore_boot_outcomes": ["Hard_Fault"],
                }
            },
        )
    )
    assert prof_ignore.invariant_config["stimulus_completion"][
        "ignore_boot_outcomes"
    ] == ["hard_fault"]
    check_stimulus_completion(
        result_ok,
        result_dict={"boot_cycles": cycles_ok, "stimulus_status": agg_status},
        boot_cycles=cycles_ok,
        invariant_config=prof_ignore.invariant_config,
    )
    cycles_bus_fault = [
        {
            "cycle": 0,
            "boot_outcome": "bus_fault",
            "boot_slot": "exec",
            "stimulus_status": cycle0_status,
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "stimulus_status": cycle1_ok_status,
        },
    ]
    with pytest.raises(InvariantViolation) as bus_exc:
        check_stimulus_completion(
            result_ok,
            result_dict={"boot_cycles": cycles_bus_fault},
            boot_cycles=cycles_bus_fault,
            invariant_config=prof_ignore.invariant_config,
        )
    assert bus_exc.value.details["cycle"] == 0

    # Control boots NEVER get skipped by only_on_success_boots.
    control_res = _make_fault_result(-1, is_control=True, boot_outcome="hard_fault")
    with pytest.raises(InvariantViolation) as ctrl_exc:
        check_stimulus_completion(
            control_res,
            result_dict={"is_control": True, "boot_cycles": cycles_ok},
            boot_cycles=cycles_ok,
            invariant_config={"stimulus_completion": {"only_on_success_boots": True}},
        )
    assert ctrl_exc.value.details["finding_code"] == "stimulus_incomplete_control"


def test_stimulus_intentional_reset_cancellation_passes_completion() -> None:
    """Item 154 AT2: intentional reset cancel on boot 0 + completed boot 1 passes."""
    boot = [0]
    reset_kind = ["power_on"]
    idle_hooks: Dict[str, Any] = {}
    delivered: List[bytes] = []

    api = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: idle_hooks.__setitem__(sym, cb) or sym,
        hook_remover=lambda sym: idle_hooks.pop(sym, None),
        boot_index_provider=lambda: boot[0],
        reset_kind_provider=lambda: reset_kind[0],
    )

    # Queue an idle-gated frame on boot 0 (never delivered before firmware reboot).
    f0 = api.queue_frame("uart", b"pre_reset_req", boot_index=0, idle_symbol="idle", quiet_gap=0)
    assert api.status(0)["pending"] == 1

    # Firmware triggers reboot; reset hook intentionally cancels boot 0's pending frame.
    cancelled_ids = api.cancel_pending(
        boot_index=0,
        reason="firmware_requested reboot",
        intentional=True,
    )
    assert cancelled_ids == [f0]
    boot0_st = api.status(0)
    assert boot0_st["cancelled"] == 0
    assert boot0_st["intentionally_cancelled"] == 1
    assert boot0_st["failed"] is False
    assert boot0_st["all_completed"] is True
    assert any(
        ev.get("status") == "reset_cancelled" and ev.get("intentional") is True
        for ev in api.report(0)
    )

    # Boot 1 queues and completes its post-reset exchange.
    boot[0] = 1
    reset_kind[0] = "firmware_requested"
    api.queue_frame(
        "uart",
        b"post_reset_req",
        boot_index=1,
        idle_symbol="idle",
        quiet_gap=0,
        response_predicate=lambda resp: resp == "OK",
    )
    idle_hooks["idle"]()
    api.observe_response("OK")
    assert delivered == [b"post_reset_req"]

    boot1_st = api.status(1)
    all_st = api.status("all")
    assert boot1_st["all_completed"] is True
    assert all_st["all_completed"] is True
    assert all_st["failed"] is False
    assert all_st["cancelled"] == 0
    assert all_st["intentionally_cancelled"] == 1

    # check_stimulus_completion passes both per-cycle and aggregate checks.
    cycles = [
        {"cycle": 0, "boot_outcome": "success", "stimulus_status": boot0_st},
        {"cycle": 1, "boot_outcome": "success", "stimulus_status": boot1_st},
    ]
    check_stimulus_completion(
        _make_fault_result(5, is_control=False, boot_outcome="success"),
        result_dict={"boot_cycles": cycles, "stimulus_status": all_st},
        boot_cycles=cycles,
    )

    # Contrast: non-intentional cancel still fails stimulus_completion.
    api2 = StimulusAPI(
        peripheral_resolver=lambda _name: delivered.append,
        hook_installer=lambda sym, cb: sym,
        hook_remover=lambda _sym: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api2.queue_frame("uart", b"aborted", boot_index=0, idle_symbol="idle", quiet_gap=0)
    api2.cancel_pending(boot_index=0, reason="unexpected abort")
    st_bad = api2.status(0)
    assert st_bad["cancelled"] == 1
    assert st_bad["failed"] is True
    with pytest.raises(InvariantViolation) as exc_info:
        check_stimulus_completion(
            _make_fault_result(5, is_control=False, boot_outcome="success"),
            result_dict={"stimulus_status": st_bad},
        )
    assert exc_info.value.details["reason"] == "stimulus_cancelled"


def test_stimulus_callable_producer_explicit_failure_fails_closed() -> None:
    """Item 154 AT3: fail_exchange() and StimulusExchangeFailure fail closed with reason."""
    for mode in ("fail_exchange_return_none", "raise_exception"):
        idle_hooks: Dict[str, Any] = {}
        delivered: List[bytes] = []
        api = StimulusAPI(
            peripheral_resolver=lambda _name: delivered.append,
            hook_installer=lambda sym, cb: idle_hooks.__setitem__(sym, cb) or sym,
            hook_remover=lambda sym: idle_hooks.pop(sym, None),
            boot_index_provider=lambda: 0,
            reset_kind_provider=lambda: "power_on",
        )
        reason_text = "unreadable_nv_store: corrupt header"

        def _failing_producer(_mode: str = mode, _api: StimulusAPI = api) -> Any:
            if _mode == "fail_exchange_return_none":
                _api.fail_exchange(reason_text)
                return None
            raise StimulusExchangeFailure(reason_text)

        api.queue_frame(
            "uart",
            _failing_producer,
            boot_index=0,
            idle_symbol="idle",
            quiet_gap=0,
            label="readback_step0",
            response_predicate=lambda resp: resp == "OK",
        )
        api.queue_frame(
            "uart",
            b"step1_dependent",
            boot_index=0,
            idle_symbol="idle",
            quiet_gap=0,
            handoff="response",
            label="readback_step1",
        )
        idle_hooks["idle"]()

        assert delivered == []
        st = api.status(0)
        assert st["failed"] is True
        assert st["all_completed"] is False
        assert st["producer_failed"] == 1
        assert st["skipped"] == 0
        assert st["reason"] == reason_text
        assert api.pending_count(0) == 0

        with pytest.raises(InvariantViolation) as exc_info:
            check_stimulus_completion(
                _make_fault_result(12, is_control=False, boot_outcome="success"),
                result_dict={"stimulus_status": st},
            )
        assert reason_text in str(exc_info.value)
        assert exc_info.value.details["reason"] == reason_text
        assert exc_info.value.details["failure_reason"] == reason_text

    # Standalone fail_exchange (outside a callable producer, 0 queued frames) also fails closed.
    api_standalone = StimulusAPI(
        peripheral_resolver=lambda _name: (lambda _b: None),
        hook_installer=lambda sym, cb: sym,
        hook_remover=lambda _sym: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )
    api_standalone.fail_exchange("store_open_failed")
    st_standalone = api_standalone.status(0)
    assert st_standalone["has_stimulus"] is True
    assert st_standalone["failed"] is True
    assert st_standalone["all_completed"] is False
    assert st_standalone["reason"] == "store_open_failed"
    with pytest.raises(InvariantViolation) as standalone_exc:
        check_stimulus_completion(
            _make_fault_result(3, is_control=False, boot_outcome="success"),
            result_dict={"stimulus_status": st_standalone},
        )
    assert "store_open_failed" in str(standalone_exc.value)
    assert standalone_exc.value.details["reason"] == "store_open_failed"


def _zero_stimulus_status(boot_index: int = 0) -> Dict[str, Any]:
    return {
        "boot_index": boot_index,
        "has_stimulus": False,
        "expected": 0,
        "delivered": 0,
        "completed": 0,
        "pending": 0,
        "rejected": 0,
        "timed_out": 0,
        "cancelled": 0,
        "intentionally_cancelled": 0,
        "producer_failed": 0,
        "skipped": 0,
        "all_completed": False,
        "failed": False,
        "errors": [],
        "exchanges": [],
        "sessions": [],
    }


def test_stimulus_completion_missing_per_cycle_status_fails_closed() -> None:
    """Item 173 AT1: omitted per-cycle stimulus_status fails with missing_stimulus_status."""
    cycle0_hard_fault = _incomplete_status(0, 1)
    cycle0_hard_fault["boot_index"] = 0
    agg_status = {
        "scope": "all",
        "has_stimulus": True,
        "expected": 1,
        "delivered": 0,
        "completed": 0,
        "pending": 1,
        "rejected": 0,
        "timed_out": 0,
        "cancelled": 0,
        "intentionally_cancelled": 0,
        "producer_failed": 0,
        "skipped": 0,
        "all_completed": False,
        "failed": True,
        "errors": [{"id": 1, "kind": "undelivered", "boot_index": 0}],
        "exchanges": [],
        "sessions": [],
        "by_boot": {"0": cycle0_hard_fault},
    }
    cycles = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "boot_slot": "exec",
            "stimulus_status": cycle0_hard_fault,
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "boot_slot": "exec",
            # stimulus_status intentionally omitted (None)
        },
    ]
    res = _make_fault_result(14, is_control=False, boot_outcome="success")
    with pytest.raises(InvariantViolation) as exc_info:
        check_stimulus_completion(
            res,
            result_dict={"boot_cycles": cycles, "stimulus_status": agg_status},
            boot_cycles=cycles,
            invariant_config={
                "stimulus_completion": {
                    "only_on_success_boots": True,
                    "require_stimulus_present": True,
                }
            },
        )
    assert exc_info.value.invariant_name == "stimulus_completion"
    assert exc_info.value.details["reason"] == "missing_stimulus_status"
    assert exc_info.value.details["cycle"] == 1
    assert exc_info.value.details["policy_scope"] == "faulted_repeat_cycles"

    # Also verify unchecked by_boot entry fails when its scope requires stimulus.
    agg_with_zero_boot1 = dict(agg_status)
    agg_with_zero_boot1["by_boot"] = {
        "0": cycle0_hard_fault,
        "1": _zero_stimulus_status(boot_index=1),
    }
    cycles_only_0 = [cycles[0]]
    with pytest.raises(InvariantViolation) as by_boot_exc:
        check_stimulus_completion(
            res,
            result_dict={
                "boot_cycles": cycles_only_0,
                "stimulus_status": agg_with_zero_boot1,
            },
            boot_cycles=cycles_only_0,
            invariant_config={
                "stimulus_completion": {
                    "only_on_success_boots": True,
                    "require_stimulus_present": True,
                }
            },
        )
    assert by_boot_exc.value.details["reason"] == "no_stimulus_queued"
    assert by_boot_exc.value.details["boot_index"] == 1


def test_stimulus_completion_scoped_presence_controls(tmp_path: Path) -> None:
    """Item 173 AT2: scoped presence allows zero-stimulus control cycle 0 while failing faulted recovery."""
    # Test both per-scope mapping on require_stimulus_present and structured scopes: block.
    configs = [
        (
            "mapping_style",
            {
                "stimulus": {
                    "require_completion": True,
                    "require_stimulus_present": {
                        "clean_phases": True,
                        "control_cycle_0": False,
                        "control_repeat_cycles": True,
                        "faulted": True,
                    },
                }
            },
        ),
        (
            "scopes_block_style",
            {
                "stimulus": {
                    "require_completion": True,
                    "require_stimulus_present": True,
                    "scopes": {
                        "control_cycle_0": {"require_stimulus_present": False},
                    },
                }
            },
        ),
    ]

    for subname, extra_cfg in configs:
        subdir = tmp_path / subname
        subdir.mkdir()
        prof = load_profile(_write_basic_profile(subdir, extra_cfg))
        assert "stimulus_completion" in prof.invariants

        # Control row: clean phase has completed stimulus, cycle 0 has expected==0
        # (and also passes when cycle 0 stimulus_status is omitted), cycle 1 has
        # a completed exchange -> PASS.
        clean_ok = _complete_status(1)
        cycle1_ok = _complete_status(1)
        cycle1_ok["boot_index"] = 1
        control_res = _make_fault_result(-1, is_control=True, boot_outcome="success")
        for cyc0_status in (_zero_stimulus_status(boot_index=0), None):
            ctrl_cycles = [
                {
                    "cycle": 0,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    **({"stimulus_status": cyc0_status} if cyc0_status is not None else {}),
                },
                {
                    "cycle": 1,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "stimulus_status": cycle1_ok,
                },
            ]
            check_stimulus_completion(
                control_res,
                result_dict={
                    "is_control": True,
                    "boot_cycles": ctrl_cycles,
                    "stimulus_status": cycle1_ok,
                    "update_sequence": {
                        "phase_records": [
                            {
                                "phase_name": "provision",
                                "fault_injection": False,
                                "stimulus_status": clean_ok,
                            }
                        ]
                    },
                },
                boot_cycles=ctrl_cycles,
                invariant_config=prof.invariant_config,
            )

        # Control repeat cycle 1 with expected==0 -> FAIL.
        ctrl_bad_repeat = [
            {
                "cycle": 0,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "stimulus_status": _zero_stimulus_status(boot_index=0),
            },
            {
                "cycle": 1,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "stimulus_status": _zero_stimulus_status(boot_index=1),
            },
        ]
        with pytest.raises(InvariantViolation) as ctrl_rep_exc:
            check_stimulus_completion(
                control_res,
                result_dict={"is_control": True, "boot_cycles": ctrl_bad_repeat},
                boot_cycles=ctrl_bad_repeat,
                invariant_config=prof.invariant_config,
            )
        assert ctrl_rep_exc.value.details["finding_code"] == "stimulus_incomplete_control"
        assert ctrl_rep_exc.value.details["reason"] == "no_stimulus_queued"
        assert ctrl_rep_exc.value.details["cycle"] == 1
        assert ctrl_rep_exc.value.details["policy_scope"] == "control_repeat_cycles"

        # Clean phase with expected==0 -> FAIL.
        with pytest.raises(InvariantViolation) as clean_exc:
            check_stimulus_completion(
                control_res,
                result_dict={
                    "is_control": True,
                    "boot_cycles": [
                        {"cycle": 0, "boot_outcome": "success", "boot_slot": "exec"},
                        {
                            "cycle": 1,
                            "boot_outcome": "success",
                            "boot_slot": "exec",
                            "stimulus_status": cycle1_ok,
                        },
                    ],
                    "update_sequence": {
                        "phase_records": [
                            {
                                "phase_name": "provision",
                                "fault_injection": False,
                                "stimulus_status": _zero_stimulus_status(boot_index=0),
                            }
                        ]
                    },
                },
                invariant_config=prof.invariant_config,
            )
        assert clean_exc.value.details["finding_code"] == "stimulus_incomplete_clean_phase"
        assert clean_exc.value.details["reason"] == "no_stimulus_queued"
        assert clean_exc.value.details["policy_scope"] == "clean_phases"

        # Faulted "success" cycle 0 with expected==0 -> FAIL.
        faulted_res = _make_fault_result(22, is_control=False, boot_outcome="success")
        faulted_cycles = [
            {
                "cycle": 0,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "stimulus_status": _zero_stimulus_status(boot_index=0),
            },
            {
                "cycle": 1,
                "boot_outcome": "success",
                "boot_slot": "exec",
                "stimulus_status": cycle1_ok,
            },
        ]
        with pytest.raises(InvariantViolation) as faulted_exc:
            check_stimulus_completion(
                faulted_res,
                result_dict={"boot_cycles": faulted_cycles},
                boot_cycles=faulted_cycles,
                invariant_config=prof.invariant_config,
            )
        assert faulted_exc.value.invariant_name == "stimulus_completion"
        assert faulted_exc.value.details["finding_code"] == "stimulus_incomplete"
        assert faulted_exc.value.details["reason"] == "no_stimulus_queued"
        assert faulted_exc.value.details["cycle"] == 0
        assert faulted_exc.value.details["policy_scope"] == "faulted_cycle_0"


def test_stimulus_completion_require_exchanges_by_scope(tmp_path: Path) -> None:
    """Item 173 AT3: named required exchange fails request-only repeat boot and passes when completed."""
    prof = load_profile(
        _write_basic_profile(
            tmp_path,
            {
                "stimulus": {
                    "require_completion": True,
                    "scopes": {
                        "repeat_cycles": {
                            "require_exchanges": ["confirm_exchange"],
                        }
                    },
                }
            },
        )
    )
    assert prof.invariant_config["stimulus_completion"]["scopes"]["repeat_cycles"] == {
        "require_exchanges": ["confirm_exchange"]
    }

    cyc0_ok = _complete_status(1)
    cyc0_ok["boot_index"] = 0
    cyc0_ok["exchanges"] = []

    # Repeat boot with expected==2, all_completed==True, exchanges==[] -> FAIL.
    cyc1_request_only = _complete_status(2)
    cyc1_request_only["boot_index"] = 1
    cyc1_request_only["exchanges"] = []
    cycles_missing_ex = [
        {"cycle": 0, "boot_outcome": "success", "boot_slot": "exec", "stimulus_status": cyc0_ok},
        {
            "cycle": 1,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "stimulus_status": cyc1_request_only,
        },
    ]
    faulted_res = _make_fault_result(30, is_control=False, boot_outcome="success")
    with pytest.raises(InvariantViolation) as exc_info:
        check_stimulus_completion(
            faulted_res,
            result_dict={"boot_cycles": cycles_missing_ex},
            boot_cycles=cycles_missing_ex,
            invariant_config=prof.invariant_config,
        )
    assert exc_info.value.invariant_name == "stimulus_completion"
    assert exc_info.value.details["reason"] == "missing_required_exchange"
    assert exc_info.value.details["missing_exchanges"] == ["confirm_exchange"]
    assert exc_info.value.details["required_exchanges"] == ["confirm_exchange"]
    assert exc_info.value.details["cycle"] == 1
    assert "confirm_exchange" in str(exc_info.value)

    # Non-completed exchange status (e.g. reset_cancelled) does NOT satisfy require_exchanges.
    cyc1_not_completed = _complete_status(2)
    cyc1_not_completed["boot_index"] = 1
    cyc1_not_completed["exchanges"] = [
        {"label": "confirm_exchange", "status": "reset_cancelled"}
    ]
    cycles_not_completed = [
        {"cycle": 0, "boot_outcome": "success", "boot_slot": "exec", "stimulus_status": cyc0_ok},
        {
            "cycle": 1,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "stimulus_status": cyc1_not_completed,
        },
    ]
    with pytest.raises(InvariantViolation) as not_done_exc:
        check_stimulus_completion(
            faulted_res,
            result_dict={"boot_cycles": cycles_not_completed},
            boot_cycles=cycles_not_completed,
            invariant_config=prof.invariant_config,
        )
    assert not_done_exc.value.details["reason"] == "missing_required_exchange"

    # Repeat boot whose exchanges include {"label": "confirm_exchange", "status": "completed"} -> PASS.
    cyc1_with_confirm = _complete_status(2)
    cyc1_with_confirm["boot_index"] = 1
    cyc1_with_confirm["exchanges"] = [
        {"label": "confirm_exchange", "status": "completed"}
    ]
    cycles_ok = [
        {"cycle": 0, "boot_outcome": "success", "boot_slot": "exec", "stimulus_status": cyc0_ok},
        {
            "cycle": 1,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "stimulus_status": cyc1_with_confirm,
        },
    ]
    check_stimulus_completion(
        faulted_res,
        result_dict={"boot_cycles": cycles_ok},
        boot_cycles=cycles_ok,
        invariant_config=prof.invariant_config,
    )

    # Leaf override (e.g. faulted_repeat_cycles: []) overrides group repeat_cycles.
    override_dir = tmp_path / "override"
    override_dir.mkdir()
    prof_override = load_profile(
        _write_basic_profile(
            override_dir,
            {
                "stimulus": {
                    "require_completion": True,
                    "require_exchanges": {
                        "repeat_cycles": ["confirm_exchange"],
                        "faulted_repeat_cycles": [],
                    },
                }
            },
        )
    )
    check_stimulus_completion(
        faulted_res,
        result_dict={"boot_cycles": cycles_missing_ex},
        boot_cycles=cycles_missing_ex,
        invariant_config=prof_override.invariant_config,
    )
    # Control repeat cycle still enforces confirm_exchange.
    ctrl_res = _make_fault_result(-1, is_control=True, boot_outcome="success")
    with pytest.raises(InvariantViolation) as ctrl_exc:
        check_stimulus_completion(
            ctrl_res,
            result_dict={"is_control": True, "boot_cycles": cycles_missing_ex},
            boot_cycles=cycles_missing_ex,
            invariant_config=prof_override.invariant_config,
        )
    assert ctrl_exc.value.details["finding_code"] == "stimulus_incomplete_control"
    assert ctrl_exc.value.details["reason"] == "missing_required_exchange"


def test_stimulus_completion_scoped_config_validation_fails_closed(tmp_path: Path) -> None:
    """Profile loader rejects unknown scope names, unknown scope fields, and invalid require_exchanges."""
    from profile_loader import ProfileError

    invalid_cases = [
        (
            "bad_present_scope",
            {"stimulus": {"require_completion": True, "require_stimulus_present": {"bogus_scope": True}}},
        ),
        (
            "bad_exchange_scope",
            {"stimulus": {"require_completion": True, "require_exchanges": {"bogus_scope": ["ok"]}}},
        ),
        (
            "bad_scopes_key",
            {"stimulus": {"require_completion": True, "scopes": {"bogus_scope": {"require_stimulus_present": True}}}},
        ),
        (
            "bad_scope_field",
            {"stimulus": {"require_completion": True, "scopes": {"faulted_cycle_0": {"unknown_key": True}}}},
        ),
        (
            "bare_string_exchanges",
            {"stimulus": {"require_completion": True, "require_exchanges": "confirm_exchange"}},
        ),
        (
            "empty_exchange_label",
            {"stimulus": {"require_completion": True, "require_exchanges": ["  "]}},
        ),
        (
            "bad_invariant_config_scope",
            {
                "invariants": ["stimulus_completion"],
                "invariant_config": {
                    "stimulus_completion": {
                        "scopes": {"bad_scope": {"require_stimulus_present": True}}
                    }
                },
            },
        ),
    ]
    for name, extra in invalid_cases:
        subdir = tmp_path / name
        subdir.mkdir()
        with pytest.raises(ProfileError):
            load_profile(_write_basic_profile(subdir, extra))


def test_stimulus_completion_pre_reset_sub_boot_exempt_from_require_exchanges() -> None:
    """Item 175 AT1-AT3: pre-reset sub-boot inside a passing repeat cycle passes require_exchanges while real failures still fail."""
    inv_cfg = {
        "stimulus_completion": {
            "only_on_success_boots": True,
            "scopes": {
                "faulted_repeat_cycles": {
                    "require_stimulus_present": True,
                    "require_exchanges": ["confirm_exchange"],
                }
            },
        }
    }

    boot0_hard_fault = _incomplete_status(0, 1)
    boot0_hard_fault["boot_index"] = 0

    boot1_pre_reset = {
        "boot_index": 1,
        "has_stimulus": True,
        "expected": 2,
        "delivered": 1,
        "completed": 1,
        "pending": 0,
        "rejected": 0,
        "timed_out": 0,
        "cancelled": 0,
        "intentionally_cancelled": 1,
        "producer_failed": 0,
        "skipped": 0,
        "all_completed": True,
        "failed": False,
        "errors": [],
        "exchanges": [
            {"label": "confirm_exchange", "status": "reset_cancelled"},
        ],
        "sessions": [],
    }

    boot2_post_reset = _complete_status(1)
    boot2_post_reset["boot_index"] = 2
    boot2_post_reset["exchanges"] = [
        {"label": "confirm_exchange", "status": "completed"},
    ]

    def _agg(by_boot: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
        return {
            "scope": "all",
            "has_stimulus": True,
            "expected": 4,
            "delivered": 2,
            "completed": 2,
            "pending": 1,
            "rejected": 0,
            "timed_out": 0,
            "cancelled": 0,
            "intentionally_cancelled": 1,
            "producer_failed": 0,
            "skipped": 0,
            "all_completed": False,
            "failed": True,
            "errors": [{"id": 1, "kind": "undelivered", "boot_index": 0}],
            "exchanges": [],
            "sessions": [],
            "by_boot": by_boot,
        }

    cycles_ok = [
        {
            "cycle": 0,
            "boot_outcome": "hard_fault",
            "boot_slot": "exec",
            "stimulus_status": boot0_hard_fault,
        },
        {
            "cycle": 1,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "stimulus_status": boot2_post_reset,
        },
    ]
    res = _make_fault_result(42, is_control=False, boot_outcome="success")

    # AT1: Recovered reset-triggering repeat cycle passes require_exchanges
    # even though boot 1 delivered a trigger frame (completed == 1) and
    # intentionally cancelled confirm_exchange before resetting to boot 2.
    check_stimulus_completion(
        res,
        result_dict={
            "boot_cycles": cycles_ok,
            "stimulus_status": _agg(
                {
                    "0": boot0_hard_fault,
                    "1": boot1_pre_reset,
                    "2": boot2_post_reset,
                }
            ),
        },
        boot_cycles=cycles_ok,
        invariant_config=inv_cfg,
    )

    # Variant: pre-reset sub-boot 1 delivered only a trigger frame
    # (intentionally_cancelled == 0, exchanges == []) before boot 2 completed
    # confirm_exchange -> still passes as preceding sub-boot of checked cycle 1.
    boot1_trigger_only = _complete_status(1)
    boot1_trigger_only["boot_index"] = 1
    boot1_trigger_only["exchanges"] = []
    check_stimulus_completion(
        res,
        result_dict={
            "boot_cycles": cycles_ok,
            "stimulus_status": _agg(
                {
                    "0": boot0_hard_fault,
                    "1": boot1_trigger_only,
                    "2": boot2_post_reset,
                }
            ),
        },
        boot_cycles=cycles_ok,
        invariant_config=inv_cfg,
    )

    # AT2: Pre-reset sub-boot with an actual failure (rejected == 1) still fails.
    boot1_rejected = dict(boot1_pre_reset)
    boot1_rejected["rejected"] = 1
    boot1_rejected["failed"] = True
    boot1_rejected["all_completed"] = False
    with pytest.raises(InvariantViolation) as rej_exc:
        check_stimulus_completion(
            res,
            result_dict={
                "boot_cycles": cycles_ok,
                "stimulus_status": _agg(
                    {
                        "0": boot0_hard_fault,
                        "1": boot1_rejected,
                        "2": boot2_post_reset,
                    }
                ),
            },
            boot_cycles=cycles_ok,
            invariant_config=inv_cfg,
        )
    assert rej_exc.value.invariant_name == "stimulus_completion"
    assert rej_exc.value.details["reason"] == "response_rejected"
    assert rej_exc.value.details["boot_index"] == 1

    # AT3: Post-reset boot 2 missing confirm_exchange still fails on cycle 1.
    boot2_missing_confirm = _complete_status(1)
    boot2_missing_confirm["boot_index"] = 2
    boot2_missing_confirm["exchanges"] = []
    cycles_missing_confirm = [
        cycles_ok[0],
        {
            "cycle": 1,
            "boot_outcome": "success",
            "boot_slot": "exec",
            "stimulus_status": boot2_missing_confirm,
        },
    ]
    with pytest.raises(InvariantViolation) as miss_exc:
        check_stimulus_completion(
            res,
            result_dict={
                "boot_cycles": cycles_missing_confirm,
                "stimulus_status": _agg(
                    {
                        "0": boot0_hard_fault,
                        "1": boot1_pre_reset,
                        "2": boot2_missing_confirm,
                    }
                ),
            },
            boot_cycles=cycles_missing_confirm,
            invariant_config=inv_cfg,
        )
    assert miss_exc.value.invariant_name == "stimulus_completion"
    assert miss_exc.value.details["reason"] == "missing_required_exchange"
    assert miss_exc.value.details["cycle"] == 1


# ---------------------------------------------------------------------------
# Outcome filters and boots that reset inside a logical cycle
# ---------------------------------------------------------------------------


class _RuntimeBootTree:
    """A real StimulusAPI driven by the runtime's own reset and cycle-record code."""

    def __init__(self) -> None:
        self.role: Dict[str, Any] = {"cycle": 0, "reset_kind": "power_on"}
        self.api = StimulusAPI(
            peripheral_resolver=lambda _name: (lambda _data: None),
            hook_installer=lambda symbol, _callback: symbol,
            hook_remover=lambda _token: None,
            boot_index_provider=lambda: int(self.role["cycle"]),
            reset_kind_provider=lambda: str(self.role["reset_kind"]),
        )
        path = SCRIPTS / "run_runtime_fault_sweep.py"
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        wanted = {
            "_firmware_requested_reset",
            "_stimulus_machine_reset_observed",
            "build_cycle_record",
        }
        nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in wanted]
        assert {n.name for n in nodes} == wanted
        self.runtime: Dict[str, Any] = {
            "stimulus": self.api,
            "power_domain": None,
            "_current_boot_role": self.role,
            "_sync_boot_role_globals": lambda role: dict(role),
            "_trial_boot_reset_kinds": [],
            "_next_reset_kind": "power_on",
            "_current_boot_reset_kind": "power_on",
            "collect_semantic_state": lambda _context: None,
        }
        exec(compile(ast.Module(body=with_provisioning(nodes), type_ignores=[]), str(path), "exec"), self.runtime)

    def firmware_reset(self) -> None:
        """The firmware requests a reset inside the running cycle."""
        self.runtime["_firmware_requested_reset"]()
        self.runtime["_stimulus_machine_reset_observed"]()

    def next_cycle(self, cycle_index: int) -> None:
        """The runtime resets the machine to start a follow-up cycle."""
        self.api.begin_machine_reset()
        self.role["cycle"] = int(cycle_index)
        self.role["reset_kind"] = "warm"
        self.runtime["_stimulus_machine_reset_observed"]()

    def cycle_record(self, cycle_index: int, boot_outcome: str) -> Dict[str, Any]:
        return self.runtime["build_cycle_record"](cycle_index, boot_outcome, "exec", {})

    def row(self, cycles: List[Dict[str, Any]]) -> Dict[str, Any]:
        row: Dict[str, Any] = {
            "fault_at": 3,
            "fault_type": "w",
            "is_control": False,
            "fault_injected": True,
            "boot_outcome": cycles[0]["boot_outcome"],
            "boot_slot": "exec",
            "signals": {},
            "boot_cycles": cycles,
        }
        # The runtime attaches the whole-tree status when any stimulus was queued.
        status = self.api.status("all")
        if status.get("has_stimulus") or status.get("sessions"):
            row["stimulus_status"] = status
        return row


def _cycle_with_two_firmware_resets(tree: _RuntimeBootTree, boot1_response: bytes) -> Dict[str, Any]:
    """Cycle 0 spans boots 0, 1, 2; the device answers boot 1's frame with ``boot1_response``."""
    for boot in (0, 1, 2):
        tree.api.queue_frame(
            "uart",
            b"REQ%d" % boot,
            boot_index=boot,
            response_predicate=lambda response: response == b"OK",
            label="req{}".format(boot),
        )
    tree.api.observe_response(b"OK")
    tree.firmware_reset()
    tree.api.observe_response(boot1_response)
    tree.firmware_reset()
    tree.api.observe_response(b"OK")
    return tree.cycle_record(0, "success")


@pytest.mark.parametrize(
    "stimulus_config,final_cycle_outcome",
    [
        ({"only_on_success_boots": True}, "hard_fault"),
        ({"ignore_boot_outcomes": ["hard_fault"]}, "hard_fault"),
        ({}, "unreached"),
    ],
    ids=["only_on_success_boots", "ignore_boot_outcomes", "unreached_cycle"],
)
def test_filtered_later_cycle_does_not_hide_a_failed_sub_boot_of_an_earlier_cycle(
    tmp_path: Path, stimulus_config: Dict[str, Any], final_cycle_outcome: str
) -> None:
    prof = load_profile(
        _write_basic_profile(
            tmp_path, {"stimulus": dict(stimulus_config, require_completion=True)}
        )
    )
    tree = _RuntimeBootTree()
    cycle0 = _cycle_with_two_firmware_resets(tree, boot1_response=b"NAK")
    # Cycle 1 is physical boot 3. It queues no frames, so its record carries no
    # stimulus_status, and its outcome is one the profile does not judge.
    tree.next_cycle(1)
    cycle1 = tree.cycle_record(1, final_cycle_outcome)
    assert cycle0["stimulus_status"]["boot_index"] == 2
    assert tree.api.boot_index == 3
    assert "stimulus_status" not in cycle1
    row = tree.row([cycle0, cycle1])
    assert sorted(row["stimulus_status"]["by_boot"]) == ["0", "1", "2"]

    annotate_result_checks([row], prof, repo_root=ROOT)

    violations = [v for v in row["invariant_violations"] if v["name"] == "stimulus_completion"]
    assert len(violations) == 1
    details = violations[0]["details"]
    assert details["finding_code"] == "stimulus_incomplete"
    assert details["reason"] == "response_rejected"
    assert details["boot_index"] == 1


def test_outcome_filter_still_exempts_the_boot_its_cycle_recorded(tmp_path: Path) -> None:
    prof = load_profile(
        _write_basic_profile(
            tmp_path,
            {"stimulus": {"require_completion": True, "ignore_boot_outcomes": ["hard_fault"]}},
        )
    )
    tree = _RuntimeBootTree()
    cycle0 = _cycle_with_two_firmware_resets(tree, boot1_response=b"OK")
    # Cycle 1 is physical boot 3: its frame is never answered and the boot hard-faults.
    tree.next_cycle(1)
    tree.api.queue_frame(
        "uart", b"REQ3", response_predicate=lambda response: response == b"OK", label="req3"
    )
    cycle1 = tree.cycle_record(1, "hard_fault")
    assert cycle1["stimulus_status"]["boot_index"] == 3
    assert cycle1["stimulus_status"]["pending"] == 1
    row = tree.row([cycle0, cycle1])

    annotate_result_checks([row], prof, repo_root=ROOT)

    assert "invariant_violations" not in row


def test_by_boot_entry_that_names_no_boot_is_an_evaluation_error(tmp_path: Path) -> None:
    prof = load_profile(
        _write_basic_profile(
            tmp_path,
            {"stimulus": {"require_completion": True, "ignore_boot_outcomes": ["hard_fault"]}},
        )
    )
    tree = _RuntimeBootTree()
    cycle0 = _cycle_with_two_firmware_resets(tree, boot1_response=b"NAK")
    tree.next_cycle(1)
    cycle1 = tree.cycle_record(1, "hard_fault")
    row = tree.row([cycle0, cycle1])
    by_boot = row["stimulus_status"]["by_boot"]
    by_boot["first-reset"] = by_boot.pop("1")

    annotate_result_checks([row], prof, repo_root=ROOT)

    assert [v["name"] for v in row["invariant_violations"]] == ["invariant_evaluation_error"]
    assert "by_boot" in row["invariant_violations"][0]["description"]


# ---------------------------------------------------------------------------
# Devices that echo each command line before answering it
# ---------------------------------------------------------------------------


def _echoing_device(reply: bytes = b"OK", echoes: int = 1, line_end: bytes = b"\n"):
    """A device that sends every received command line back, then its reply."""

    def respond(uart: _MockUart) -> None:
        if not bytes(uart.rx_bytes).endswith(line_end):
            return
        line = bytes(uart.rx_bytes)
        del uart.rx_bytes[:]
        for _ in range(echoes):
            uart.emit_tx(line)
        uart.emit_tx(reply + line_end)

    return respond


def _api_with_uart(uart: _MockUart) -> StimulusAPI:
    return StimulusAPI(
        peripheral_resolver=lambda spec: uart if isinstance(spec, str) else spec,
        hook_installer=lambda symbol, _callback: symbol,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: "power_on",
    )


_OK_MATCHERS = [b"OK", "OK", lambda response: response == b"OK"]
_OK_MATCHER_IDS = ["bytes", "str", "lambda"]


@pytest.mark.parametrize("matcher", _OK_MATCHERS, ids=_OK_MATCHER_IDS)
@pytest.mark.parametrize("option_on", ["exchange", "session", "request"])
def test_skip_echo_completes_an_exchange_with_a_device_that_echoes_commands(
    matcher: Any, option_on: str
) -> None:
    uart = _MockUart("sysbus.uart0")
    uart._auto_responder = _echoing_device()
    api = _api_with_uart(uart)

    if option_on == "session":
        session = api.uart_session("sysbus.uart0", skip_echo=True)
        api.queue_exchange(session, [b"PING\n", b"NEXT\n"], match_response=matcher, label="ex")
    elif option_on == "request":
        api.queue_exchange(
            "sysbus.uart0",
            [{"frame": b"PING\n", "skip_echo": True}, {"frame": b"NEXT\n", "skip_echo": True}],
            match_response=matcher,
            label="ex",
        )
    else:
        api.queue_exchange(
            "sysbus.uart0", [b"PING\n", b"NEXT\n"], match_response=matcher, label="ex", skip_echo=True
        )

    status = api.status(0)
    assert status["failed"] is False
    assert status["all_completed"] is True
    assert status["exchanges"][0]["status"] == "completed"
    assert status["exchanges"][0]["completed_steps"] == 2
    assert [event["status"] for event in api.report()] == [
        "delivered", "echo_skipped", "response_matched",
        "delivered", "echo_skipped", "response_matched",
    ]
    # The session still records every line it received, echoes included.
    session = api.uart_session("sysbus.uart0")
    assert session.responses == [b"PING", b"OK", b"NEXT", b"OK"]


@pytest.mark.parametrize("matcher", _OK_MATCHERS, ids=_OK_MATCHER_IDS)
def test_echoed_command_is_rejected_by_an_equality_matcher_unless_skip_echo_is_set(
    matcher: Any,
) -> None:
    uart = _MockUart("sysbus.uart0")
    uart._auto_responder = _echoing_device()
    api = _api_with_uart(uart)

    api.queue_exchange("sysbus.uart0", [b"PING\n", b"NEXT\n"], match_response=matcher, label="ex")

    assert [event["status"] for event in api.report()] == [
        "delivered", "response_rejected", "cancelled",
    ]
    assert api.status(0)["exchanges"][0]["status"] == "rejected"

    # An exchange can turn the session default off again.
    uart2 = _MockUart("sysbus.uart0")
    uart2._auto_responder = _echoing_device()
    api2 = _api_with_uart(uart2)
    session = api2.uart_session("sysbus.uart0", skip_echo=True)
    api2.queue_exchange(session, [b"PING\n"], match_response=matcher, label="ex", skip_echo=False)
    assert api2.status(0)["exchanges"][0]["status"] == "rejected"


def test_skip_echo_drops_at_most_one_response_per_sent_frame() -> None:
    uart = _MockUart("sysbus.uart0")
    uart._auto_responder = _echoing_device(echoes=2)
    api = _api_with_uart(uart)

    api.queue_exchange("sysbus.uart0", [b"PING\n"], match_response=b"OK", label="ex", skip_echo=True)

    # The second copy of the command line is an ordinary response and is rejected.
    assert [event["status"] for event in api.report()] == [
        "delivered", "echo_skipped", "response_rejected",
    ]
    assert api.status(0)["rejected"] == 1


def test_skip_echo_only_drops_a_response_equal_to_the_frame_just_sent() -> None:
    uart = _MockUart("sysbus.uart0")
    # The device answers PONG without echoing; PONG is not the sent frame.
    uart._auto_responder = _echoing_device(reply=b"PONG", echoes=0)
    api = _api_with_uart(uart)

    api.queue_exchange("sysbus.uart0", [b"PING\n"], match_response=b"OK", label="ex", skip_echo=True)

    assert [event["status"] for event in api.report()] == ["delivered", "response_rejected"]


@pytest.mark.parametrize(
    "delimiter,frame",
    [(b"\r\n", b"PING\r\n"), (b"\n", b"PING")],
    ids=["crlf_delimiter", "frame_without_delimiter"],
)
def test_skip_echo_compares_the_frame_as_the_session_reports_response_lines(
    delimiter: bytes, frame: bytes
) -> None:
    uart = _MockUart("sysbus.uart0")
    api = _api_with_uart(uart)
    session = api.uart_session("sysbus.uart0", delimiter=delimiter, skip_echo=True)

    api.queue_exchange(session, [frame], match_response=b"OK", label="ex")
    uart.emit_tx(b"PING" + delimiter)
    uart.emit_tx(b"OK" + delimiter)

    assert [event["status"] for event in api.report()] == [
        "delivered", "echo_skipped", "response_matched",
    ]
    assert api.status(0)["exchanges"][0]["status"] == "completed"


def test_exported_reproducer_carries_the_stimulus_module_with_skip_echo() -> None:
    import export_repro

    rendered = export_repro._render_reproduce_recovery_py()
    stimulus_source = (SCRIPTS / "stimulus.py").read_text(encoding="utf-8")

    assert stimulus_source in rendered
    assert "def _skip_echo_response(self, item, response):" in rendered

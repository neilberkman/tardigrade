"""Tests for Item 126: standalone reproducer parity with fault_sweep.stimulus_early_stop."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import export_repro
from profile_loader import load_profile
from result_checks import annotate_result_checks


def _write_fake_renode(
    path: Path,
    *,
    cycles_cfg: list[dict],
) -> None:
    """Create a lightweight fake `renode` executable that runs reproduce_recovery.py.

    Each entry in `cycles_cfg` describes one boot cycle's deterministic simulated firmware:
      - check_ready_s: virtual time when 0x20001000 becomes 1
      - reply_s: virtual time when the target replies b"OK\\n" on uart0 (None = drop reply)
      - post_write_s: optional virtual time when firmware writes 0xDEAD to 0x20001004
                      (only executes if cpu.IsHalted is False)
      - bad_state: value read at 0x20001008 (default 0xAA)
    """
    cfg_json = json.dumps(cycles_cfg)
    path.write_text(
        f"""#!{sys.executable}
import ast
import json
import os
import re
import sys
from pathlib import Path

if "--version" in sys.argv:
    print("Renode, version 1.17.1")
    sys.exit(0)

CYCLES_CFG = json.loads({cfg_json!r})
bundle = Path(os.environ["REPRO_BUNDLE_DIR"])
source = (bundle / "reproduce_recovery.py").read_text(encoding="utf-8")
tree = ast.parse(source)
body = [
    node for node in tree.body
    if not isinstance(node, ast.ImportFrom)
    and not (
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Call)
        and getattr(node.value.func, "id", None) == "run_standalone_reproducer"
    )
]
nvm = bytearray((bundle / "state" / "persistent_state.bin").read_bytes())

state = {{
    "cycle": 0,
    "virt_s": 0.0,
    "tracked_state": 0,
    "rx_bytes": bytearray(),
    "reply_sent": False,
    "post_write_done": False,
    "pc": 0x08000101,
}}

def _cur_cfg():
    idx = min(state["cycle"], len(CYCLES_CFG) - 1)
    return CYCLES_CFG[idx]

class FakeCharEvent:
    def __init__(self):
        self._handlers = []
    def __iadd__(self, fn):
        self._handlers.append(fn)
        return self
    def __isub__(self, fn):
        if fn in self._handlers:
            self._handlers.remove(fn)
        return self
    def fire_bytes(self, data):
        for b in data:
            for fn in list(self._handlers):
                fn(b)

class FakeUart:
    def __init__(self):
        self.CharReceived = FakeCharEvent()
    def WriteChar(self, b):
        state["rx_bytes"].append(int(b) & 0xFF)

uart0 = FakeUart()

class FakeBus:
    def WriteBytes(self, data, addr):
        pass
    def WriteDoubleWord(self, addr, val):
        pass
    def ReadBytes(self, addr, count):
        off = int(addr) - 0x08000000
        return nvm[off : off + int(count)]
    def ReadDoubleWord(self, addr):
        a = int(addr)
        cfg = _cur_cfg()
        if a == 0xE000ED08:
            return 0x08000000
        if a == 0x20001000:
            return 1 if state["virt_s"] + 1e-9 >= float(cfg["check_ready_s"]) else 0
        if a == 0x20001004:
            return int(state["tracked_state"])
        if a == 0x20001008:
            return int(cfg.get("bad_state", 0xAA))
        return 0

class FakeCpu:
    def __init__(self):
        self.IsHalted = False
        self.PC = 0x08000101
        self.ExecutedInstructions = 100
        self.XProgramStatusRegister = 0
        self.IsLockedUp = False
        self._hooks = []
    def SetRegisterUnsafe(self, reg, val):
        pass
    def GetRegisterUnsafe(self, reg):
        return state["pc"]
    def AddHook(self, addr, cb):
        self._hooks.append((int(addr), cb))
    def RemoveHook(self, addr, cb):
        self._hooks = [h for h in self._hooks if not (h[0] == int(addr) and h[1] == cb)]

cpu0 = FakeCpu()

class FakeElapsed:
    @property
    def TotalSeconds(self):
        return state["virt_s"]

class FakeTimeSource:
    @property
    def ElapsedVirtualTime(self):
        return FakeElapsed()

class FakeMachine:
    SystemBus = FakeBus()
    LocalTimeSource = FakeTimeSource()
    ElapsedVirtualTime = FakeElapsed()
    def __getitem__(self, key):
        if key == "sysbus.cpu":
            return cpu0
        if key in ("sysbus.uart0", "uart0"):
            return uart0
        return None

class FakeMonitor:
    Machine = FakeMachine()
    def Parse(self, cmd):
        text = str(cmd)
        m = re.match(r'^emulation RunFor "([^"]+)"$', text)
        if m:
            dur = float(m.group(1))
            cfg = _cur_cfg()
            end_t = state["virt_s"] + dur
            # Step in 0.05s increments so mid-slice hooks & cpu.IsHalted take effect accurately
            steps = max(1, int(round(dur / 0.05)))
            dt = dur / float(steps)
            for _ in range(steps):
                state["virt_s"] = min(end_t, state["virt_s"] + dt)
                if cpu0.IsHalted:
                    continue
                state["pc"] = 0x08000101 + ((int(round(state["virt_s"] * 20)) % 8) * 2)
                cpu0.ExecutedInstructions += 10
                # Fire any registered idle PC hooks while CPU is running
                for addr, cb in list(cpu0._hooks):
                    cb(cpu0, addr)
                reply_s = cfg.get("reply_s")
                if (
                    reply_s is not None
                    and not state["reply_sent"]
                    and len(state["rx_bytes"]) > 0
                    and state["virt_s"] + 1e-9 >= float(reply_s)
                ):
                    state["reply_sent"] = True
                    uart0.CharReceived.fire_bytes(b"OK\\n")
                post_write_s = cfg.get("post_write_s")
                if (
                    post_write_s is not None
                    and not state["post_write_done"]
                    and not cpu0.IsHalted
                    and state["virt_s"] + 1e-9 >= float(post_write_s)
                ):
                    state["post_write_done"] = True
                    state["tracked_state"] = 0xDEAD
            state["virt_s"] = end_t
        elif text == "machine Reset":
            state["cycle"] += 1
            state["virt_s"] = 0.0
            state["tracked_state"] = 0
            state["rx_bytes"] = bytearray()
            state["reply_sent"] = False
            state["post_write_done"] = False
            state["pc"] = 0x08000101

namespace = {{
    "RegisterValue": type("RV", (), {{"Create": staticmethod(lambda v, w: v)}}),
    "Array": type("Arr", (), {{"CreateInstance": staticmethod(lambda t, n: bytearray(n))}}),
    "Byte": int,
    "Convert": type("Conv", (), {{}}),
    "NetFile": type("NF", (), {{"ReadAllBytes": staticmethod(lambda p: Path(p).read_bytes())}}),
    "monitor": FakeMonitor(),
}}
exec(compile(ast.Module(body=body, type_ignores=[]), "reproduce_recovery.py", "exec"), namespace)
namespace["run_standalone_reproducer"]()
""",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def _export_and_run_bundle(
    tmp_path: Path,
    *,
    name: str,
    phase2_time_slice: str,
    boot_cycles: int,
    stimulus_early_stop_yaml: str,
    setup_py_body: str,
    cycles_cfg: list[dict],
    recorded_tracked_state: int = 0,
    include_stimulus_complete_relation: bool = True,
    expect_match: bool = True,
) -> tuple[Path, dict, dict]:
    work = tmp_path / name
    work.mkdir()
    platform_path = work / "plat.repl"
    platform_path.write_text('using "platforms/cortex_m4_flash_fast.repl"\n', encoding="utf-8")
    elf_path = work / "fw.elf"
    elf_path.write_bytes(b"\x7fELF" + b"\x00" * 60)
    app_bin = work / "app.bin"
    app_bin.write_bytes(b"\x11" * 4096)

    setup_path = work / "setup.py"
    setup_path.write_text(setup_py_body, encoding="utf-8")

    probe_path = work / "probe.py"
    probe_path.write_text(
        """
def collect_state(bus=None, monitor=None, context=None):
    ctx = context if isinstance(context, dict) else {}
    st = ctx.get("stimulus_status")
    stim_complete = True
    if isinstance(st, dict) and st.get("has_stimulus"):
        stim_complete = bool(st.get("all_completed"))
    return {
        "stim_complete": stim_complete,
        "tracked_state": int(bus.ReadDoubleWord(0x20001004)),
        "bad_state": int(bus.ReadDoubleWord(0x20001008)),
    }
""",
        encoding="utf-8",
    )

    stim_rel_yaml = ""
    if include_stimulus_complete_relation:
        stim_rel_yaml = """    - name: stimulus_completed
      compare:
        left: {source: post, path: stim_complete}
        op: eq
        right: {value: true}
"""

    profile_path = work / "profile.yaml"
    profile_path.write_text(
        f"""schema_version: 1
name: {name}
platform: {platform_path}
flash_backend: faultFlash
bootloader:
  elf: {elf_path}
  entry: 0x08000000
memory:
  sram: {{start: 0x20000000, end: 0x20002000}}
  slots:
    app: {{base: 0x08000000, size: 0x1000}}
images:
  app: {app_bin}
success_criteria:
  pc_in_slot: app
  memory_checks:
    - address: 0x20001000
      expected_value: 1
      op: ge
state_probe:
  script: {probe_path}
invariants: [state_relations]
invariant_config:
  state_relations:
{stim_rel_yaml}    - name: tracked_state_clean
      compare:
        left: {{source: post, path: tracked_state}}
        op: eq
        right: {{value: {recorded_tracked_state}}}
    - name: expected_clean_state
      compare:
        left: {{source: post, path: bad_state}}
        op: eq
        right: {{value: 0}}
setup_script: {setup_path}
fault_sweep:
  evaluation_mode: execute
  run_duration: 2.0
  phase2_time_slice: "{phase2_time_slice}"
  boot_cycles: {boot_cycles}
{stimulus_early_stop_yaml}
""",
        encoding="utf-8",
    )

    nvm_bytes = b"\x11" * 4096
    nvm_sha = hashlib.sha256(nvm_bytes).hexdigest()
    snap_path = work / "fault_snap.bin"
    snap_path.write_bytes(nvm_bytes)

    loaded_profile = load_profile(profile_path)
    recorded_state = {
        "stim_complete": True,
        "tracked_state": recorded_tracked_state,
        "bad_state": 0xAA,
    }
    report_row = {
        "fault_at": 0,
        "fault_requested": 0,
        "fault_type": "w",
        "fault_injected": True,
        "fault_address": "0x08000000",
        "boot_outcome": "success",
        "boot_slot": "app",
        "fault_class": "semantic_issue",
        "fault_snapshot_file": str(snap_path),
        "fault_snapshot_sha256": nvm_sha,
        "fault_semantic_state": {
            "stim_complete": False,
            "tracked_state": 0,
            "bad_state": 0xAA,
        },
        "semantic_state": dict(recorded_state),
        "boot_cycles": [
            {
                "cycle": idx,
                "boot_outcome": "success",
                "boot_slot": "app",
                "semantic_state": dict(recorded_state),
            }
            for idx in range(boot_cycles)
        ],
        "signals": {},
    }
    annotate_result_checks([report_row], loaded_profile)
    assert len(report_row["invariant_violations"]) == 1
    assert "expected_clean_state" in json.dumps(report_row["invariant_violations"][0])

    report = {
        "schema_version": 2,
        "profile": name,
        "profile_path": str(profile_path),
        "runtime_sweep_results": [report_row],
        "summary": {"runtime_sweep": {}},
        "verdict": "FAIL",
    }
    report_path = work / "audit_report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")

    bundle_dir = work / "bundle"
    export_repro.export_reproducer(
        report=report_path,
        point="w[0]",
        profile=profile_path,
        output=bundle_dir,
        repo_root=ROOT,
    )
    state_meta = json.loads(
        (bundle_dir / "state" / "persistent_state.json").read_text(encoding="utf-8")
    )

    fake_renode = work / "fake_renode"
    _write_fake_renode(fake_renode, cycles_cfg=cycles_cfg)

    env = dict(os.environ)
    env["RENODE"] = str(fake_renode)
    env["PYTHON"] = sys.executable
    proc = subprocess.run(
        ["bash", str(bundle_dir / "run.sh")],
        cwd=str(bundle_dir),
        env=env,
        capture_output=True,
        text=True,
    )
    if expect_match:
        assert proc.returncode == 0, "run.sh failed:\nSTDOUT:\n{}\nSTDERR:\n{}".format(
            proc.stdout, proc.stderr
        )
    else:
        assert proc.returncode != 0, "expected run.sh mismatch, got 0:\nSTDOUT:\n{}".format(
            proc.stdout
        )
    result = json.loads((bundle_dir / "result.json").read_text(encoding="utf-8"))
    return bundle_dir, state_meta, result


def test_export_recovery_config_includes_and_omits_stimulus_early_stop(
    tmp_path: Path,
) -> None:
    """meta.json exports stimulus_early_stop (including response_timeout_s) iff enabled."""
    setup_body = """
uart = stimulus.uart_session("sysbus.uart0", delimiter=b"\\n")
uart.queue_exchange(
    [b"PING\\n"],
    match_response=b"OK",
    boot_index=0,
    label="ping_c0",
)
"""
    _, meta_on, _ = _export_and_run_bundle(
        tmp_path,
        name="ses_meta_on",
        phase2_time_slice="0.4",
        boot_cycles=1,
        stimulus_early_stop_yaml=(
            "  stimulus_early_stop:\n"
            "    mode: immediate\n"
            "    settle_s: 0.0\n"
            "    response_timeout_s: 1.25\n"
        ),
        setup_py_body=setup_body,
        cycles_cfg=[{"check_ready_s": 0.2, "reply_s": 0.3}],
    )
    assert meta_on["recovery_config"]["stimulus_early_stop"] == {
        "mode": "immediate",
        "settle_s": 0.0,
        "response_timeout_s": 1.25,
    }

    _, meta_off, _ = _export_and_run_bundle(
        tmp_path,
        name="ses_meta_off",
        phase2_time_slice="0.4",
        boot_cycles=1,
        stimulus_early_stop_yaml="  stimulus_early_stop: off\n",
        setup_py_body=setup_body,
        cycles_cfg=[{"check_ready_s": 0.2, "reply_s": 0.3}],
    )
    assert "stimulus_early_stop" not in meta_off["recovery_config"]


def test_at1_cycle0_reply_arrives_slice_after_memory_checks_matches_report(
    tmp_path: Path,
) -> None:
    """AT1: cycle-0 defers past slice 1 (0.4s), completes reply at 0.55s, matches_report=True."""
    setup_body = """
uart = stimulus.uart_session("sysbus.uart0", delimiter=b"\\n")
uart.queue_exchange(
    [b"REQ0\\n"],
    match_response=b"OK",
    boot_index=0,
    label="req_c0",
)
"""
    _, _, res_on = _export_and_run_bundle(
        tmp_path,
        name="at1_immediate",
        phase2_time_slice="0.4",
        boot_cycles=1,
        stimulus_early_stop_yaml="  stimulus_early_stop: immediate\n",
        setup_py_body=setup_body,
        cycles_cfg=[{"check_ready_s": 0.3, "reply_s": 0.55}],
    )
    assert res_on["observed_outcome"] == "success"
    assert res_on["stop_reason"] == "success_checks_held"
    assert res_on["stimulus_status"]["all_completed"] is True
    assert res_on["semantic_state"]["stim_complete"] is True
    ses = res_on["signals"]["stimulus_early_stop"]
    assert ses["mode"] == "immediate"
    assert ses["deferred_slices"] == 1
    assert ses["triggered"] is True
    assert ses["halted_mid_slice"] is True
    assert ses["stopped_at_iter"] == 2
    assert ses["stopped_at_emulated_s"] == pytest.approx(0.55, abs=0.06)
    assert res_on["unrecorded_failures"] == []
    assert res_on["missing_failures"] == []
    assert res_on["matches_report"] is True

    # Negative control: with stimulus_early_stop off, bundle stops at slice 1 (0.4s)
    # before the 0.55s reply arrives, creating a spurious stimulus_completed failure.
    _, _, res_off = _export_and_run_bundle(
        tmp_path,
        name="at1_off",
        phase2_time_slice="0.4",
        boot_cycles=1,
        stimulus_early_stop_yaml="  stimulus_early_stop: off\n",
        setup_py_body=setup_body,
        cycles_cfg=[{"check_ready_s": 0.3, "reply_s": 0.55}],
        expect_match=False,
    )
    assert res_off["stimulus_status"]["all_completed"] is False
    assert res_off["semantic_state"]["stim_complete"] is False
    assert res_off["matches_report"] is False
    assert any(
        f.get("relation") == "stimulus_completed"
        for f in res_off["unrecorded_failures"]
    )


def test_at2_followup_cycle_reply_arrives_slice_after_memory_checks_matches_report(
    tmp_path: Path,
) -> None:
    """AT2: follow-up cycle 1 defers past slice 1 (0.4s) and receives reply at 0.55s."""
    setup_body = """
uart = stimulus.uart_session("sysbus.uart0", delimiter=b"\\n")
for cyc in (0, 1):
    uart.queue_exchange(
        [("REQ%d\\n" % cyc).encode("ascii")],
        match_response=b"OK",
        boot_index=cyc,
        label="req_c%d" % cyc,
    )
"""
    _, _, res = _export_and_run_bundle(
        tmp_path,
        name="at2_followup",
        phase2_time_slice="0.4",
        boot_cycles=2,
        stimulus_early_stop_yaml="  stimulus_early_stop: immediate\n",
        setup_py_body=setup_body,
        cycles_cfg=[
            {"check_ready_s": 0.2, "reply_s": 0.30},
            {"check_ready_s": 0.3, "reply_s": 0.55},
        ],
    )
    assert res["observed_outcome"] == "success"
    assert len(res["boot_cycles"]) == 2
    cyc0, cyc1 = res["boot_cycles"]
    assert cyc0["stimulus_status"]["all_completed"] is True
    assert cyc1["stimulus_status"]["all_completed"] is True
    assert cyc1["semantic_state"]["stim_complete"] is True
    cyc1_ses = cyc1["signals"]["stimulus_early_stop"]
    assert cyc1_ses["deferred_slices"] == 1
    assert cyc1_ses["triggered"] is True
    assert cyc1_ses["halted_mid_slice"] is True
    assert cyc1_ses["stopped_at_iter"] == 2
    assert cyc1_ses["stopped_at_emulated_s"] == pytest.approx(0.55, abs=0.06)
    assert res["stimulus_status"]["all_completed"] is True
    assert res["unrecorded_failures"] == []
    assert res["missing_failures"] == []
    assert res["matches_report"] is True


def test_at3_immediate_mode_halts_mid_slice_and_never_halts_on_fire_and_forget(
    tmp_path: Path,
) -> None:
    """AT3: immediate mode halts mid-slice at 0.35s before 1.0s write; fire-and-forget does not."""
    setup_resp = """
uart = stimulus.uart_session("sysbus.uart0", delimiter=b"\\n")
uart.queue_exchange(
    [b"REQ\\n"],
    match_response=b"OK",
    boot_index=0,
    label="req_resp",
)
"""
    _, _, res_imm = _export_and_run_bundle(
        tmp_path,
        name="at3_immediate_halt",
        phase2_time_slice="2.0",
        boot_cycles=1,
        stimulus_early_stop_yaml="  stimulus_early_stop: immediate\n",
        setup_py_body=setup_resp,
        cycles_cfg=[{"check_ready_s": 0.2, "reply_s": 0.35, "post_write_s": 1.0}],
        recorded_tracked_state=0,
    )
    assert res_imm["observed_outcome"] == "success"
    assert res_imm["semantic_state"]["tracked_state"] == 0
    ses_imm = res_imm["signals"]["stimulus_early_stop"]
    assert ses_imm["halted_mid_slice"] is True
    assert ses_imm["stopped_at_emulated_s"] == pytest.approx(0.35, abs=0.06)
    assert res_imm["matches_report"] is True

    # Negative check: fire-and-forget frame (no response_predicate, status == "delivered")
    # must NEVER halt the CPU mid-slice, so the 1.0s post-reply write still runs.
    setup_ff = """
stimulus.queue_frame(
    "sysbus.uart0",
    b"FIRE\\n",
    boot_index=0,
    label="fire_and_forget",
)
"""
    _, _, res_ff = _export_and_run_bundle(
        tmp_path,
        name="at3_fire_and_forget",
        phase2_time_slice="2.0",
        boot_cycles=1,
        stimulus_early_stop_yaml="  stimulus_early_stop: immediate\n",
        setup_py_body=setup_ff,
        cycles_cfg=[{"check_ready_s": 0.2, "reply_s": None, "post_write_s": 1.0}],
        recorded_tracked_state=0xDEAD,
    )
    assert res_ff["observed_outcome"] == "success"
    assert res_ff["semantic_state"]["tracked_state"] == 0xDEAD
    ses_ff = res_ff["signals"]["stimulus_early_stop"]
    assert ses_ff["halted_mid_slice"] is False
    assert res_ff["matches_report"] is True


def test_repro_response_deadline_expires_overdue_reply_and_preserves_success(
    tmp_path: Path,
) -> None:
    """Standalone reproducer honors response_timeout_s from Item 125 instead of hanging."""
    setup_drop = """
uart = stimulus.uart_session("sysbus.uart0", delimiter=b"\\n")
uart.queue_exchange(
    [b"DROP\\n"],
    match_response=b"OK",
    boot_index=0,
    label="dropped_req",
)
"""
    _, _, res = _export_and_run_bundle(
        tmp_path,
        name="repro_resp_timeout",
        phase2_time_slice="0.4",
        boot_cycles=1,
        stimulus_early_stop_yaml=(
            "  stimulus_early_stop:\n"
            "    mode: immediate\n"
            "    response_timeout_s: 0.6\n"
        ),
        setup_py_body=setup_drop,
        cycles_cfg=[{"check_ready_s": 0.3, "reply_s": None}],
        include_stimulus_complete_relation=False,
    )
    assert res["observed_outcome"] == "success"
    assert res["stop_reason"] == "success_checks_held"
    assert res["stimulus_status"]["timed_out"] == 1
    assert res["stimulus_status"]["all_completed"] is False
    assert res["semantic_state"]["stim_complete"] is False
    ses = res["signals"]["stimulus_early_stop"]
    assert ses["timed_out_frames"] == [1]
    assert any(ev.get("status") == "response_timeout" for ev in res["stimulus"])

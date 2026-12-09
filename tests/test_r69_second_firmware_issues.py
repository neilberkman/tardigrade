# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for Round 69 second-firmware issues (items 472-475)."""

from __future__ import annotations

import ast
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from stimulus import StimulusAPI  # noqa: E402

RUNTIME_PATH = SCRIPTS / "run_runtime_fault_sweep.py"


def _load_runtime_nodes(*names: str, globals_dict: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    src = RUNTIME_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(RUNTIME_PATH))
    wanted = set(names)
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {n.name for n in selected} == wanted
    ns: Dict[str, Any] = dict(globals_dict or {})
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME_PATH), "exec"),
        ns,
        ns,
    )
    return ns


# ---------------------------------------------------------------------------
# Item 472: Firmware-requested CPU reset recorded as firmware_requested
# ---------------------------------------------------------------------------


class _FakePowerDomain:
    def __init__(self, initial_boots: int = 0) -> None:
        self.BootCount = initial_boots

    def StartTrial(self) -> None:
        self.BootCount = 0

    def PreparePowerOn(self) -> None:
        pass

    def BeginPowerLoss(self) -> None:
        pass

    def EndPowerLoss(self) -> None:
        pass

    def reset_boot(self) -> None:
        self.BootCount += 1


def _simulate_two_cycle_cpu_reset(
    *,
    firmware_requested: bool,
    with_power_domain: bool,
    domain_increments_on_cpu_reset: bool = False,
) -> tuple[Dict[str, Any], List[tuple[int, str]]]:
    on_reset_events: List[tuple[int, str]] = []
    role: Dict[str, Any] = {"cycle": 0, "reset_kind": "power_on"}
    dom = _FakePowerDomain() if with_power_domain else None

    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: int(role.get("cycle", 0)),
        reset_kind_provider=lambda: str(role.get("reset_kind", "power_on")),
    )
    api.on_reset(lambda boot_idx, kind: on_reset_events.append((boot_idx, kind)))

    def _sync_role_globals(updated_role: Dict[str, Any]) -> Dict[str, Any]:
        role.update(updated_role)
        return dict(role)

    ns = _load_runtime_nodes(
        "_set_next_reset_kind",
        "_reset_trial_boot_history",
        "_sync_boot_reset_kinds_from_domain",
        "_before_machine_reset",
        "_after_machine_reset",
        "_firmware_requested_reset",
        "_stimulus_machine_reset_observed",
        "_stimulus_boot_entry_observed",
        "build_cycle_record",
        "annotate_boot_span_result",
        globals_dict={
            "stimulus": api,
            "power_domain": dom,
            "_trial_boot_reset_kinds": [],
            "_next_reset_kind": "power_on",
            "_current_boot_reset_kind": "power_on",
            "_reset_domain_boot_count_seen": 0,
            "_current_boot_role": role,
            "_sync_boot_role_globals": _sync_role_globals,
            "_sync_boot_role_reset_kind": lambda rk=None: role.update(
                {"reset_kind": str(rk or ns["_current_boot_reset_kind"])}
            ),
            "get_boot_role": lambda: dict(role),
            "collect_semantic_state": lambda _ctx: None,
            "log": lambda _msg: None,
        },
    )

    # Cycle 0: power-on initial boot.
    ns["_reset_trial_boot_history"]("power_on")
    ns["_before_machine_reset"]()
    if dom is not None:
        dom.reset_boot()
    ns["_after_machine_reset"]()
    # Initial boot entry hit 1 (must not trigger unsolicited reset).
    assert ns["_stimulus_boot_entry_observed"]() is False
    cycle0 = ns["build_cycle_record"](0, "success", "exec", {})

    # Cycle 1: runner-initiated warm follow-up boot.
    ns["_set_next_reset_kind"]("warm")
    ns["_before_machine_reset"]()
    if dom is not None:
        dom.reset_boot()
    ns["_after_machine_reset"]()
    # First entry into cycle 1 (boot_entry_hits == 1).
    assert ns["_stimulus_boot_entry_observed"]() is False

    # In-run CPU reset during cycle 1 (cpu_resets=1, machine_resets=0, boot_entry_hits=2).
    if firmware_requested:
        ns["_firmware_requested_reset"]()
        if dom is not None and domain_increments_on_cpu_reset:
            dom.reset_boot()
        completed = ns["_stimulus_boot_entry_observed"]()
        assert completed is True
    else:
        if dom is not None and domain_increments_on_cpu_reset:
            dom.reset_boot()
        assert ns["_stimulus_boot_entry_observed"]() is False
        assert ns["_stimulus_boot_entry_observed"](unsolicited_reset=True) is True

    cycle1 = ns["build_cycle_record"](1, "success", "exec", {})

    result: Dict[str, Any] = {
        "boot_outcome": "success",
        "boot_slot": "exec",
        "boot_cycles": [cycle0, cycle1],
        "signals": {},
    }
    ns["annotate_boot_span_result"](result)
    return result, on_reset_events


def test_item_472_firmware_requested_cpu_reset_without_power_domain() -> None:
    """AT1: Without a power domain, firmware_reset_symbol CPU reset records firmware_requested in all four places."""
    result, on_reset_events = _simulate_two_cycle_cpu_reset(
        firmware_requested=True,
        with_power_domain=False,
    )
    assert any(kind == "firmware_requested" for _, kind in on_reset_events)
    assert result["boot_cycles"][0]["reset_kind"] == "power_on"
    assert result["boot_cycles"][1]["reset_kind"] == "firmware_requested"
    assert result["reset_kind"] == "firmware_requested"
    assert result["final_reset_kind"] == "firmware_requested"
    assert result["boot_reset_kinds"] == ["power_on", "warm", "firmware_requested"]


def test_item_472_unsolicited_cpu_reset_records_warm_in_all_four_places() -> None:
    """AT2: A CPU reset not preceded by firmware_reset_symbol records warm in all four places."""
    result, on_reset_events = _simulate_two_cycle_cpu_reset(
        firmware_requested=False,
        with_power_domain=False,
    )
    assert all(kind != "firmware_requested" for _, kind in on_reset_events)
    assert any(kind == "warm" for _, kind in on_reset_events)
    assert result["boot_cycles"][1]["reset_kind"] == "warm"
    assert result["reset_kind"] == "warm"
    assert result["final_reset_kind"] == "warm"
    assert result["boot_reset_kinds"] == ["power_on", "warm", "warm"]

    # Also verify single-cycle power_on boot with unsolicited CPU reset becomes warm (not power_on).
    role = {"cycle": 0, "reset_kind": "power_on"}
    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: 0,
        reset_kind_provider=lambda: str(role["reset_kind"]),
    )
    ns = _load_runtime_nodes(
        "_reset_trial_boot_history",
        "_before_machine_reset",
        "_after_machine_reset",
        "_stimulus_boot_entry_observed",
        "build_cycle_record",
        "annotate_boot_span_result",
        globals_dict={
            "stimulus": api,
            "power_domain": None,
            "_trial_boot_reset_kinds": [],
            "_next_reset_kind": "power_on",
            "_current_boot_reset_kind": "power_on",
            "_reset_domain_boot_count_seen": 0,
            "_current_boot_role": role,
            "get_boot_role": lambda: dict(role),
            "collect_semantic_state": lambda _ctx: None,
            "log": lambda _msg: None,
        },
    )
    ns["_reset_trial_boot_history"]("power_on")
    ns["_before_machine_reset"]()
    ns["_after_machine_reset"]()
    assert ns["_stimulus_boot_entry_observed"](unsolicited_reset=True) is True
    c0 = ns["build_cycle_record"](0, "success", "exec", {})
    single = {"boot_outcome": "success", "boot_slot": "exec", "boot_cycles": [c0], "signals": {}}
    ns["annotate_boot_span_result"](single)
    assert c0["reset_kind"] == "warm"
    assert single["reset_kind"] == "warm"
    assert single["final_reset_kind"] == "warm"
    assert single["boot_reset_kinds"] == ["power_on", "warm"]


@pytest.mark.parametrize("domain_increments", [False, True])
def test_item_472_firmware_requested_cpu_reset_with_power_domain(
    domain_increments: bool,
) -> None:
    """AT3: With a power domain present, both CPU-only and domain-counted resets record firmware_requested."""
    result, on_reset_events = _simulate_two_cycle_cpu_reset(
        firmware_requested=True,
        with_power_domain=True,
        domain_increments_on_cpu_reset=domain_increments,
    )
    assert any(kind == "firmware_requested" for _, kind in on_reset_events)
    assert result["boot_cycles"][1]["reset_kind"] == "firmware_requested"
    assert result["reset_kind"] == "firmware_requested"
    assert result["final_reset_kind"] == "firmware_requested"
    assert result["boot_reset_kinds"] == ["power_on", "warm", "firmware_requested"]


def test_item_472_machine_reset_observer_preserves_firmware_requested_with_power_domain() -> None:
    """Machine-reset completion syncs power_domain.BootCount so _sync_boot_reset_kinds_from_domain does not overwrite firmware_requested with warm."""
    role = {"cycle": 0, "reset_kind": "power_on"}
    dom = _FakePowerDomain(initial_boots=1)
    api = StimulusAPI(
        peripheral_resolver=lambda _name: None,
        hook_installer=lambda _symbol, _callback: None,
        hook_remover=lambda _token: None,
        boot_index_provider=lambda: int(role.get("cycle", 0)),
        reset_kind_provider=lambda: str(role.get("reset_kind", "power_on")),
    )
    ns = _load_runtime_nodes(
        "_firmware_requested_reset",
        "_stimulus_machine_reset_observed",
        "_sync_boot_reset_kinds_from_domain",
        "build_cycle_record",
        "annotate_boot_span_result",
        globals_dict={
            "stimulus": api,
            "power_domain": dom,
            "_trial_boot_reset_kinds": ["power_on"],
            "_next_reset_kind": "power_loss",
            "_current_boot_reset_kind": "power_on",
            "_reset_domain_boot_count_seen": 1,
            "_current_boot_role": role,
            "get_boot_role": lambda: dict(role),
            "collect_semantic_state": lambda _ctx: None,
        },
    )
    ns["_firmware_requested_reset"]()
    dom.reset_boot()
    ns["_stimulus_machine_reset_observed"]()
    ns["_sync_boot_reset_kinds_from_domain"]()
    c0 = ns["build_cycle_record"](0, "success", "exec", {})
    row = {"boot_outcome": "success", "boot_slot": "exec", "boot_cycles": [c0], "signals": {}}
    ns["annotate_boot_span_result"](row)
    assert c0["reset_kind"] == "firmware_requested"
    assert row["reset_kind"] == "firmware_requested"
    assert row["final_reset_kind"] == "firmware_requested"
    assert row["boot_reset_kinds"] == ["power_on", "firmware_requested"]


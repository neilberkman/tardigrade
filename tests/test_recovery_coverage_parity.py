# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Recovery coverage must not perturb the boot being measured."""

from __future__ import annotations

import ast
from pathlib import Path
import sys
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "scripts" / "run_runtime_fault_sweep.py"
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from recovery_search import SearchBudget


def _runtime_functions(
    *names: str, namespace: dict | None = None, require: bool = True
) -> dict:
    tree = ast.parse(RUNTIME.read_text(encoding="utf-8"), filename=str(RUNTIME))
    wanted = set(names)
    selected = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    if require:
        assert {node.name for node in selected} == wanted
    result = dict(namespace or {})
    exec(
        compile(ast.Module(body=selected, type_ignores=[]), str(RUNTIME), "exec"),
        result,
        result,
    )
    return result


def _operation(at_us: float = 10.0) -> dict:
    return {
        "kind": "write",
        "region": "nvm",
        "offset": 0,
        "width": 4,
        "value": 0x12345678,
        "virtual_us_since_reset": at_us,
    }


def test_determinism_preflight_compares_recording_on_off_and_live_recording() -> None:
    calls: list[bool] = []
    trace = [_operation()]
    runtime_namespace: dict = {}

    def boot_state(_state, _chain, _generation, observe_trace=False):
        calls.append(bool(runtime_namespace["_recovery_coverage_suppressed"]))
        return (
            {
                "boot_outcome": "success",
                "recovery_boot_start_identity": "start",
                "recovery_trace_base_identity": "base",
            },
            list(trace),
            None,
        )

    def run_live(_first, _second, _kind, *, diagnostic, **_kwargs):
        calls.append(bool(runtime_namespace["_recovery_coverage_suppressed"]))
        diagnostic["live"] = ("start", list(trace), "base")
        diagnostic["live_boot_outcome"] = "success"
        return {}

    def compare(left, right, *_args, **_kwargs):
        return {
            "classification": "identical traces",
            "traces_identical": left == right,
        }

    namespace = {
        "_time": SimpleNamespace(time=lambda: 1.0),
        "_in_live_cross_check": False,
        "_recovery_coverage_suppressed": False,
        "recovery_coverage_config": {
            "enabled": True,
            "mechanism": "oneshot_address_hooks",
        },
        "_state_search_boot_state": boot_state,
        "run_phase2_fault": run_live,
        "compare_recovery_traces": compare,
    }
    runtime_namespace = _runtime_functions(
        "_compare_recovery_boot_parity",
        "_state_search_determinism_preflight",
        namespace=namespace,
    )

    observation = runtime_namespace["_state_search_determinism_preflight"](
        object(),
        [{"operation": "write", "operation_index": 0}],
        0x1000,
        0xFF,
        10.0,
        SearchBudget(10, 10.0, lambda: 1.0),
        lambda *_: None,
    )

    # Recorded boot, control boot with recording absent, repeat, live.
    assert calls == [False, True, False, False]
    assert runtime_namespace["_recovery_coverage_suppressed"] is False
    assert observation["recording_on_vs_off"]["classification"] == "identical traces"
    assert observation["computed_vs_live"]["boot_outcomes"] == {
        "computed": "success",
        "live": "success",
    }


def _unobserved_search_runtime(state_search: dict, observations: list) -> tuple:
    """Real computed-source boot and preflight over a stubbed machine."""
    from recovery_state import PersistentState
    from recovery_trace_comparison import compare_recovery_traces

    state = PersistentState.from_bytes(b"\xff" * 4, base_address=0x1000)
    trace_base = PersistentState.from_bytes(b"\x00" * 4, base_address=0x1000)
    start_identity = state.identity_hex()
    base_identity = trace_base.identity_hex()
    clock = SimpleNamespace(End=lambda: None, Microseconds=lambda *_: 10.0)
    target = SimpleNamespace(EraseTraceEnabled=False)

    def begin_observation():
        observations.append("computed")
        return start_identity, clock

    def recovery_trace(*_args):
        # The exported trace carries no time; only the trace clock adds it.
        operation = dict(_operation(), operation_index=0)
        del operation["virtual_us_since_reset"]
        return [operation], trace_base, None

    def run_live(*_args, diagnostic, **_kwargs):
        diagnostic["live"] = (start_identity, [_operation()], base_identity)
        diagnostic["live_boot_outcome"] = "success"

    def noop(*_args, **_kwargs):
        pass

    namespace = _runtime_functions(
        "_state_search_boot_state",
        "_state_search_should_capture_trace",
        "_state_search_timestamp",
        "_state_search_timestamp_operation",
        "_compare_recovery_boot_parity",
        "_state_search_determinism_preflight",
        namespace={
            "_time": SimpleNamespace(time=lambda: 1.0),
            "_in_live_cross_check": False,
            "_hash_bypass_active": False,
            "_last_recovery_setup_detail": None,
            "phase2_state_search": state_search,
            "recovery_coverage_config": {"enabled": True},
            "backend": {"kind": "mram"},
            "_state_search_trace_target": lambda: target,
            "_state_search_enable_operation_trace": lambda _: "exact_mram_program_trace",
            "_state_search_begin_observation": begin_observation,
            "_state_search_resolve_recovery_trace": recovery_trace,
            "_state_search_mark_addresses": lambda _: [],
            "recovery_tracking_start_address": None,
            "_recovery_tracking_start": lambda: 0,
            "reset_nvmc_for_recovery": noop,
            "restore_flash_and_boot": noop,
            "_clear_mram_uncorrectable_words": noop,
            "_restore_mram_uncorrectable_offsets": noop,
            "_clear_mram_uncorrectable_read_log": noop,
            "_attach_uncorrectable_read_signals": noop,
            "torn_word_explicit": False,
            "mram_torn_word": "half",
            "to_clr_bytes": bytes,
            "monitor": SimpleNamespace(Machine={"sysbus.cpu": SimpleNamespace(
                GetRegisterUnsafe=lambda _: 0,
            )}),
            "bus": SimpleNamespace(ReadDoubleWord=lambda _: 0),
            "as_int": int,
            "arm_vtor_watchpoint": noop,
            "disarm_vtor_watchpoint": noop,
            "get_effective_criteria": noop,
            "run_until_done": lambda *_args, **_kwargs: {},
            "phase2_wall_timeout_s": 3.0,
            "phase2_time_slice": "0.1",
            "get_total_writes": lambda: 1,
            "evaluate_boot_outcome": lambda *_args, **_kwargs: ("success", "exec", {}),
            "merge_stop_status_signals": noop,
            "collect_semantic_state": noop,
            "_build_fault_result": lambda *_args, boot_outcome, extra_fields, **_kwargs: {
                "boot_outcome": boot_outcome, **extra_fields,
            },
            "annotate_boot_span_result": lambda result: result,
            "annotate_update_sequence_result": lambda result: result,
            "_finalize_recovery_marker_precondition_result": lambda result: result,
            "run_phase2_fault": run_live,
            "compare_recovery_traces": compare_recovery_traces,
        },
    )
    chain = [{"operation": "write", "operation_index": 0, "address": "0x1000"}]
    return namespace, state, chain, start_identity, base_identity


def test_coverage_preflight_observes_traces_with_cross_checks_disabled() -> None:
    observations: list = []
    namespace, state, chain, start_identity, base_identity = _unobserved_search_runtime(
        {"max_cuts": 2, "cross_check_every": 0}, observations
    )

    observation = namespace["_state_search_determinism_preflight"](
        state, chain, 0x1000, 0xFF, 10.0,
        SearchBudget(10, 10.0, lambda: 1.0),
        lambda *_: None,
    )

    # Recorded boot, control boot and repeat each record their own start.
    assert observations == ["computed"] * 3
    for name, other in (("computed_vs_live", "live"),
                        ("computed_vs_repeat", "repeat"),
                        ("recording_on_vs_off", "recording_off")):
        comparison = observation[name]
        assert comparison["parity_identical"] is True
        assert comparison["virtual_times_identical"] is True
        assert comparison["starting_state"] == {"computed": start_identity, other: start_identity}
        assert comparison["tracking_base"] == {"computed": base_identity, other: base_identity}

    # A search boot still skips the state hash and the trace clock.
    row, operations, _ = namespace["_state_search_boot_state"](state, chain, 1)
    assert observations == ["computed"] * 3
    assert "recovery_boot_start_identity" not in row
    assert "recovery_trace_base_identity" not in row
    assert "virtual_us_since_reset" not in operations[0]


def test_preflight_names_a_computed_boot_that_was_not_observed() -> None:
    import pytest

    for missing_key in (
        "recovery_boot_start_identity",
        "recovery_trace_base_identity",
    ):
        row = {
            "boot_outcome": "success",
            "recovery_boot_start_identity": "start",
            "recovery_trace_base_identity": "base",
        }
        del row[missing_key]
        namespace = _runtime_functions(
            "_compare_recovery_boot_parity",
            "_state_search_determinism_preflight",
            namespace={
                "_time": SimpleNamespace(time=lambda: 1.0),
                "_in_live_cross_check": False,
                "_recovery_coverage_suppressed": False,
                "recovery_coverage_config": {"enabled": True},
                "_state_search_boot_state": lambda *_args, **_kwargs: (row, [], None),
                "run_phase2_fault": lambda *_args, diagnostic, **_kwargs: diagnostic.update(
                    live=("start", [], "base"),
                ),
            },
        )

        with pytest.raises(RuntimeError, match="recorded no " + missing_key):
            namespace["_state_search_determinism_preflight"](
                object(), [{"operation": "write", "operation_index": 0}],
                0x1000, 0xFF, 10.0,
                SearchBudget(10, 10.0, lambda: 1.0),
                lambda *_: None,
            )


class _HookCpu:
    def __init__(self) -> None:
        self.hooks: dict[int, object] = {}
        self.block_hooks: list[object] = []

    def AddHook(self, pc: int, callback) -> None:
        self.hooks[int(pc)] = callback

    def RemoveHook(self, pc: int, callback) -> None:
        if self.hooks.get(int(pc)) is callback:
            del self.hooks[int(pc)]

    def SetHookAtBlockBegin(self, callback) -> None:
        self.block_hooks.append(callback)


def _coverage_namespace(mechanism: str, **overrides) -> dict:
    namespace = {
        "_time": SimpleNamespace(time=lambda: 1.0),
        "as_int": int,
        "fmt_u32": lambda value: "0x{:08X}".format(int(value)),
        "recovery_coverage_config": {
            "enabled": True,
            "mechanism": mechanism,
            "probe_pcs": [0x100, 0x120],
            "active_intervals": [],
        },
        "calibration_mode": False,
        "_in_live_cross_check": False,
        "_recovery_coverage_suppressed": False,
        "_RECOVERY_COVERAGE_AUTO_ORDER": (
            "block_begin_hook",
            "oneshot_address_hooks",
            "execution_tracing",
        ),
        "_RECOVERY_COVERAGE_BUDGET_SCALE": {
            "oneshot_address_hooks": 1.25,
            "block_begin_hook": 2.0,
            "execution_tracing": 6.0,
        },
    }
    namespace.update(overrides)
    functions = _runtime_functions(
        "_recovery_coverage_active",
        "_recovery_coverage_requested_mechanism",
        "_recovery_coverage_mechanism",
        "_recovery_coverage_candidates",
        "_recovery_coverage_preflight_budget_scale",
        "_recovery_coverage_probe_pcs",
        "_recovery_coverage_intervals",
        "_pc_in_recovery_coverage_intervals",
        "_recovery_coverage_installed_block_hook",
        "_start_recovery_coverage_boot",
        "_stop_recovery_coverage_boot",
        namespace=namespace,
        require=False,
    )
    for name, value in overrides.items():
        functions[name] = value
    return functions


def test_live_boot_installs_the_same_oneshot_hooks_as_the_computed_boot() -> None:
    hooked = []
    for live in (False, True):
        namespace = _coverage_namespace(
            "oneshot_address_hooks", _in_live_cross_check=live
        )
        cpu = _HookCpu()
        session = namespace["_start_recovery_coverage_boot"](cpu, label="boot")
        assert session is not None
        hooked.append(sorted(cpu.hooks))
        status: dict = {}
        namespace["_stop_recovery_coverage_boot"](cpu, session, status)
        assert cpu.hooks == {}
        assert status["recovery_coverage"]["mechanism"] == "oneshot_address_hooks"
    assert hooked == [[0x100, 0x120], [0x100, 0x120]]


def test_control_boot_runs_without_any_recorder() -> None:
    for mechanism in ("oneshot_address_hooks", "block_begin_hook"):
        namespace = _coverage_namespace(mechanism, _recovery_coverage_suppressed=True)
        cpu = _HookCpu()
        assert namespace["_start_recovery_coverage_boot"](cpu, label="off") is None
        assert cpu.hooks == {}
        assert cpu.block_hooks == []


def test_block_begin_recorder_keeps_the_profile_hook_and_restores_it() -> None:
    order: list[str] = []

    def profile_hook(address, _size) -> None:
        order.append("profile:{:#x}".format(int(address)))

    namespace = _coverage_namespace(
        "block_begin_hook",
        _recovery_coverage_installed_block_hook=lambda _cpu: (profile_hook, True),
    )
    cpu = _HookCpu()
    session = namespace["_start_recovery_coverage_boot"](cpu, label="boot")
    recorder = cpu.block_hooks[-1]
    assert recorder is not profile_hook
    recorder(0x121, 2)
    assert order == ["profile:0x121"]
    status: dict = {}
    namespace["_stop_recovery_coverage_boot"](cpu, session, status)
    assert cpu.block_hooks[-1] is profile_hook
    record = status["recovery_coverage"]
    assert record["executed_pcs"] == [0x120]
    assert record["profile_block_begin_hook"] == "chained"


def _qualification_namespace(mechanism: str, failing: dict) -> dict:
    from recovery_trace_comparison import RecoveryTraceMismatch

    booted: list[str] = []

    def preflight(_sample, _chain, _base, _fill, _deadline, _budget, _begin_work):
        current = namespace["recovery_coverage_config"]["selected_mechanism"]
        booted.append(current)
        observation = {
            name: {
                "classification": "identical traces",
                "trace_lengths": {"computed": 1, side: 1},
                "starting_state_identical": True,
                "first_differing_operation": None,
            }
            for name, side in (
                ("recording_on_vs_off", "recording_off"),
                ("computed_vs_live", "live"),
                ("computed_vs_repeat", "repeat"),
            )
        }
        if current in failing:
            observation[failing[current]]["classification"] = (
                "same operations and data, different virtual time"
            )
        return observation

    namespace = _coverage_namespace(
        mechanism,
        RecoveryTraceMismatch=RecoveryTraceMismatch,
        _state_search_determinism_preflight=preflight,
    )
    namespace.update(
        _runtime_functions(
            "_state_search_preflight_failure",
            "_state_search_qualified_preflight",
            namespace=namespace,
        )
    )
    namespace["booted"] = booted
    return namespace


def test_default_mechanism_is_the_first_one_that_keeps_recording_parity() -> None:
    namespace = _qualification_namespace("auto", {})
    _observations, selection, failure = namespace["_state_search_qualified_preflight"](
        [("state", ("cut",))], 0x1000, 0xFF, 10.0, None, None
    )
    assert failure is None
    assert namespace["booted"] == ["block_begin_hook"]
    assert selection["selected"] == "block_begin_hook"

    namespace = _qualification_namespace(
        "auto", {"block_begin_hook": "recording_on_vs_off"}
    )
    observations, selection, failure = namespace["_state_search_qualified_preflight"](
        [("state", ("cut",))], 0x1000, 0xFF, 10.0, None, None
    )

    assert failure is None
    assert namespace["booted"] == ["block_begin_hook", "oneshot_address_hooks"]
    assert [item["coverage_mechanism"] for item in observations] == namespace["booted"]
    assert selection["requested"] == "auto"
    assert selection["selected"] == "oneshot_address_hooks"
    assert selection["candidates"] == [
        {
            "mechanism": "block_begin_hook",
            "parity": False,
            "failed_comparison": "recording_on_vs_off",
            "classification": "same operations and data, different virtual time",
        },
        {"mechanism": "oneshot_address_hooks", "parity": True},
    ]
    assert namespace["_recovery_coverage_mechanism"]() == "oneshot_address_hooks"


def test_configured_mechanism_that_fails_parity_is_an_error_not_a_fallback() -> None:
    namespace = _qualification_namespace(
        "oneshot_address_hooks", {"oneshot_address_hooks": "recording_on_vs_off"}
    )
    _observations, selection, failure = namespace["_state_search_qualified_preflight"](
        [("state", ("cut",))], 0x1000, 0xFF, 10.0, None, None
    )

    assert namespace["booted"] == ["oneshot_address_hooks"]
    assert selection["selected"] is None
    row = failure.result()
    assert row["infrastructure_error"] is True
    assert row["error_kind"] == "recovery_coverage_parity"
    assert "oneshot_address_hooks" in row["error"]


def test_default_reports_an_error_when_no_mechanism_keeps_parity() -> None:
    namespace = _qualification_namespace(
        "auto",
        {
            "oneshot_address_hooks": "recording_on_vs_off",
            "block_begin_hook": "recording_on_vs_off",
            "execution_tracing": "recording_on_vs_off",
        },
    )
    _observations, selection, failure = namespace["_state_search_qualified_preflight"](
        [("state", ("cut",))], 0x1000, 0xFF, 10.0, None, None
    )

    assert len(namespace["booted"]) == 3
    assert selection["selected"] is None
    assert failure.result()["error_kind"] == "recovery_coverage_parity"
    assert "execution_tracing" in failure.result()["error"]


def test_computed_vs_live_mismatch_is_not_blamed_on_the_recorder() -> None:
    namespace = _qualification_namespace(
        "auto", {"block_begin_hook": "computed_vs_live"}
    )
    _observations, selection, failure = namespace["_state_search_qualified_preflight"](
        [("state", ("cut",))], 0x1000, 0xFF, 10.0, None, None
    )

    assert namespace["booted"] == ["block_begin_hook"]
    assert selection["selected"] is None
    assert failure.result()["error_kind"] == "recovery_state_determinism_preflight"


def test_a_repeat_boot_mismatch_is_not_blamed_on_the_recorder() -> None:
    namespace = _qualification_namespace(
        "auto", {"block_begin_hook": "computed_vs_repeat"}
    )
    _observations, _selection, failure = namespace["_state_search_qualified_preflight"](
        [("state", ("cut",))], 0x1000, 0xFF, 10.0, None, None
    )

    assert namespace["booted"] == ["block_begin_hook"]
    assert failure.result()["error_kind"] == "recovery_state_determinism_preflight"


def test_recovery_boot_parity_rejects_different_outcomes() -> None:
    namespace = {
        "compare_recovery_traces": lambda *_args, **_kwargs: {
            "classification": "identical traces",
            "traces_identical": True,
        }
    }
    namespace.update(
        _runtime_functions("_compare_recovery_boot_parity", namespace=namespace)
    )

    comparison = namespace["_compare_recovery_boot_parity"](
        [_operation()],
        [_operation()],
        {"boot_outcome": "success"},
        "hard_fault",
        "start",
        "start",
        0x1000,
        0xFF,
    )

    assert comparison["classification"] == "identical traces, different outcomes"
    assert comparison["outcomes_identical"] is False
    assert comparison["parity_identical"] is False


def test_selected_mechanism_parity_failure_is_a_named_infrastructure_error() -> None:
    from recovery_trace_comparison import (
        RecoveryTraceMismatch,
        compare_recovery_traces,
    )

    namespace = {"RecoveryTraceMismatch": RecoveryTraceMismatch}
    namespace.update(
        _runtime_functions("_state_search_preflight_failure", namespace=namespace)
    )
    comparison = compare_recovery_traces(
        [_operation(10.0)],
        [_operation(11.0)],
        "start",
        "start",
        0x1000,
        0xFF,
        other_side="recording_off",
        compare_virtual_time=True,
    )

    failure = namespace["_state_search_preflight_failure"](
        "recording_on_vs_off",
        comparison,
        True,
        {"enabled": True, "mechanism": "block_begin_hook"},
    )

    row = failure.result()
    assert row["infrastructure_error"] is True
    assert row["error_kind"] == "recovery_coverage_parity"
    assert "block_begin_hook" in row["error"]


def test_preflight_budget_scales_with_the_mechanisms_it_has_to_boot() -> None:
    tracing = _coverage_namespace("execution_tracing")
    assert tracing["_recovery_coverage_preflight_budget_scale"]() == 6.0
    automatic = _coverage_namespace("auto")
    assert automatic["_recovery_coverage_preflight_budget_scale"]() == 2.0
    assert automatic["_recovery_coverage_preflight_budget_scale"](
        automatic["_recovery_coverage_candidates"]()
    ) == 9.25
    off = _coverage_namespace("execution_tracing")
    off["recovery_coverage_config"]["enabled"] = False
    assert off["_recovery_coverage_preflight_budget_scale"]() == 1.0


def test_live_preflight_boot_timeout_scales_with_the_mechanism() -> None:
    source = RUNTIME.read_text(encoding="utf-8")
    start = source.index("label='preflight_live_recovery'")
    call = source[start:source.index(")", source.index("wall_timeout", start))]
    assert "wall_timeout=60 * _recovery_coverage_preflight_budget_scale(" in call


def test_operation_virtual_time_is_canonicalized_before_parity_comparison() -> None:
    operations = [{"kind": "write", "operation_index": 0}]
    clock = SimpleNamespace(
        Microseconds=lambda _erase, _index: 0.20999999999912689
    )
    namespace = {
        "_state_search_trace_target": lambda: SimpleNamespace(),
        "backend": {"kind": "mram"},
    }
    namespace.update(
        _runtime_functions("_state_search_timestamp", "_state_search_timestamp_operation", namespace=namespace)
    )

    namespace["_state_search_timestamp"](operations, clock)

    assert operations[0]["virtual_us_since_reset"] == 0.21


def test_report_names_the_mechanism_that_recorded_each_boot() -> None:
    from recovery_coverage import summarize_recovery_coverage

    scope = {
        "enabled": True,
        "mechanism": "auto",
        "probe_pcs": [0x100, 0x120],
        "basic_blocks": [
            {"start": 0x100, "end": 0x120, "pc": 0x100},
            {"start": 0x120, "end": 0x140, "pc": 0x120},
        ],
        "functions": [],
        "lines": [],
    }
    selection = {
        "requested": "auto",
        "selected": "block_begin_hook",
        "candidates": [{"mechanism": "block_begin_hook", "parity": True}],
    }
    results = [
        {
            "fault_at": -1,
            "fault_injected": False,
            "boot_outcome": "success",
            "recovery_coverage": {
                "mechanism": "block_begin_hook",
                "executed_pcs": [0x100],
            },
        },
        {
            "fault_at": 0,
            "fault_type": "w",
            "fault_injected": True,
            "boot_outcome": "success",
            "recovery_coverage": {
                "mechanism": "block_begin_hook",
                "executed_pcs": [0x100, 0x120],
            },
        },
    ]

    report = summarize_recovery_coverage(
        results,
        scope,
        state_search_summary={"recovery_coverage_mechanism_selection": selection},
    )

    assert report["requested_mechanism"] == "auto"
    assert report["mechanism"] == "block_begin_hook"
    assert report["recording_overhead"]["mechanism"] == "block_begin_hook"
    assert report["mechanism_selection"] == selection
    assert [boot["mechanism"] for boot in report["coverage_by_boot"]] == [
        "block_begin_hook"
    ]


def test_profile_without_a_mechanism_asks_for_the_automatic_choice() -> None:
    from profile_loader import ProfileError, RecoveryCoverageConfig

    assert RecoveryCoverageConfig(enabled=True, functions=["f"]).mechanism == "auto"
    explicit = RecoveryCoverageConfig(
        enabled=True, functions=["f"], mechanism="block_begin_hook"
    )
    assert explicit.mechanism == "block_begin_hook"
    try:
        RecoveryCoverageConfig(enabled=True, functions=["f"], mechanism="fastest")
    except ProfileError as exc:
        assert "auto" in str(exc)
    else:
        raise AssertionError("an unknown mechanism was accepted")


def test_plain_determinism_preflight_still_ignores_virtual_time_and_outcome() -> None:
    from recovery_trace_comparison import compare_recovery_traces

    namespace = {"compare_recovery_traces": compare_recovery_traces}
    namespace.update(
        _runtime_functions("_compare_recovery_boot_parity", namespace=namespace)
    )
    arguments = (
        [_operation(10.0)],
        [_operation(11.0)],
        {"boot_outcome": "success"},
        "hard_fault",
        "start",
        "start",
        0x1000,
        0xFF,
    )

    plain = namespace["_compare_recovery_boot_parity"](*arguments, strict=False)
    assert plain["classification"] == "identical traces"
    assert "boot_outcomes" not in plain
    strict = namespace["_compare_recovery_boot_parity"](*arguments)
    assert strict["classification"] == "same operations and data, different virtual time"
    assert strict["outcomes_identical"] is False

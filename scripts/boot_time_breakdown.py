# -*- coding: utf-8 -*-
# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Per-boot wall-time breakdown builder and campaign aggregator.

Compatible with both Renode's IronPython 2.7 runtime and CPython 3.
"""

import math


BOOT_TIME_BREAKDOWN_SCHEMA_VERSION = 1

BOOT_TIME_COMPONENT_KEYS = (
    'emulator_start_and_load_s',
    'host_clock_wait_s',
    'pre_first_persistent_read_s',
    'cut_boot_s',
    'followup_boots_s',
    'state_probe_s',
    'harness_and_stimulus_waits_s',
)

BOOT_TIME_SHARE_KEYS = (
    ('emulator_start_and_load_s', 'emulator_start_and_load'),
    ('host_clock_wait_s', 'host_clock_wait'),
    ('pre_first_persistent_read_s', 'pre_first_persistent_read'),
    ('cut_boot_s', 'cut_boot'),
    ('followup_boots_s', 'followup_boots'),
    ('state_probe_s', 'state_probe'),
    ('harness_and_stimulus_waits_s', 'harness_and_stimulus_waits'),
)

# Stated reconciliation tolerance between sum(components) and independently
# measured boot wall time: max(50 ms, 2% of measured boot wall time).
BOOT_TIME_TOLERANCE_ABS_S = 0.05
BOOT_TIME_TOLERANCE_REL = 0.02


def _coerce_nonneg_float(value):
    if value is None or isinstance(value, bool):
        return 0.0
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return 0.0
    if math.isnan(numeric) or math.isinf(numeric) or numeric < 0.0:
        return 0.0
    return numeric


def _coerce_optional_nonneg_float(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(numeric) or math.isinf(numeric) or numeric < 0.0:
        return None
    return numeric


def _coerce_optional_nonneg_int(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(numeric) or math.isinf(numeric) or numeric < 0.0:
        return None
    return int(numeric)


def compute_emulation_rate(executed_instructions, emulated_s, emulation_host_s):
    """Compute per-boot emulation throughput and host-to-emulated time ratio.

    Returns finite non-negative values, or None when an input or denominator
    is missing or zero.
    """
    insns = _coerce_optional_nonneg_int(executed_instructions)
    emul_s = _coerce_optional_nonneg_float(emulated_s)
    host_s = _coerce_optional_nonneg_float(emulation_host_s)

    rate = None
    if insns is not None and host_s is not None and host_s > 0.0:
        raw_rate = float(insns) / host_s
        if not (math.isnan(raw_rate) or math.isinf(raw_rate)) and raw_rate >= 0.0:
            rate = round(raw_rate, 3)

    ratio = None
    if emul_s is not None and emul_s > 0.0 and host_s is not None:
        raw_ratio = host_s / emul_s
        if not (math.isnan(raw_ratio) or math.isinf(raw_ratio)) and raw_ratio >= 0.0:
            ratio = round(raw_ratio, 6)

    return {
        'executed_instructions': insns,
        'emulated_s': round(emul_s, 6) if emul_s is not None else None,
        'emulation_host_s': round(host_s, 6) if host_s is not None else None,
        'instructions_per_host_s': rate,
        'host_to_emulated_ratio': ratio,
    }


def boot_time_tolerance_s(measured_s):
    """Return the stated reconciliation tolerance in seconds for a wall duration."""
    measured = _coerce_nonneg_float(measured_s)
    return round(
        max(BOOT_TIME_TOLERANCE_ABS_S, BOOT_TIME_TOLERANCE_REL * measured),
        6,
    )


def _compute_shares(components, denominator):
    denom = _coerce_nonneg_float(denominator)
    shares = {}
    for comp_key, share_key in BOOT_TIME_SHARE_KEYS:
        value = _coerce_nonneg_float(components.get(comp_key, 0.0))
        shares[share_key] = round(value / denom, 6) if denom > 0.0 else 0.0
    return shares


def build_boot_time_breakdown(
    measured_boot_wall_s,
    components,
    first_persistent_read=None,
    followup_boots=None,
    details=None,
    executed_instructions=None,
    emulated_s=None,
    host_execution_s=None,
):
    """Build a canonical per-boot wall-time breakdown dictionary."""
    measured = round(_coerce_nonneg_float(measured_boot_wall_s), 6)
    comp_map = components if isinstance(components, dict) else {}
    normalized_components = {}
    components_sum = 0.0
    for key in BOOT_TIME_COMPONENT_KEYS:
        val = round(_coerce_nonneg_float(comp_map.get(key, 0.0)), 6)
        normalized_components[key] = val
        components_sum += val
    components_sum = round(components_sum, 6)
    residual = round(measured - components_sum, 6)
    tolerance = boot_time_tolerance_s(measured)
    within_tolerance = bool(abs(residual) <= tolerance + 1e-9)

    first_read = (
        dict(first_persistent_read)
        if isinstance(first_persistent_read, dict)
        else {
            'observable': False,
            'observed': False,
            'status': 'unobservable',
            'reason': 'not_recorded',
        }
    )

    followup_list = []
    if isinstance(followup_boots, (list, tuple)):
        for entry in followup_boots:
            if isinstance(entry, dict):
                followup_list.append(dict(entry))

    shares = _compute_shares(normalized_components, measured)
    if first_read.get('observable') is not True:
        shares['pre_first_persistent_read'] = None

    if host_execution_s is not None:
        emul_host_s = _coerce_optional_nonneg_float(host_execution_s)
    else:
        comp_emul_s = (
            normalized_components['host_clock_wait_s']
            + normalized_components['pre_first_persistent_read_s']
            + normalized_components['cut_boot_s']
        )
        emul_host_s = comp_emul_s if comp_emul_s > 0.0 else measured
    rate_metrics = compute_emulation_rate(
        executed_instructions=executed_instructions,
        emulated_s=emulated_s,
        emulation_host_s=emul_host_s,
    )

    record = {
        'schema_version': BOOT_TIME_BREAKDOWN_SCHEMA_VERSION,
        'measured_boot_wall_s': measured,
        'components_sum_s': components_sum,
        'residual_s': residual,
        'tolerance_s': tolerance,
        'within_tolerance': within_tolerance,
        'components': normalized_components,
        'shares': shares,
        'executed_instructions': rate_metrics['executed_instructions'],
        'emulated_s': rate_metrics['emulated_s'],
        'emulation_host_s': rate_metrics['emulation_host_s'],
        'instructions_per_host_s': rate_metrics['instructions_per_host_s'],
        'host_to_emulated_ratio': rate_metrics['host_to_emulated_ratio'],
        'first_persistent_read': first_read,
        'followup_boots': followup_list,
    }
    if isinstance(details, dict) and details:
        record['details'] = dict(details)
    return record


def add_emulator_start_to_breakdown(breakdown, emulator_start_s):
    """Attribute one-time Renode process start/load time to a boot breakdown."""
    if not isinstance(breakdown, dict):
        return breakdown
    extra = _coerce_nonneg_float(emulator_start_s)
    if extra <= 0.0:
        return breakdown
    components = dict(breakdown.get('components') or {})
    components['emulator_start_and_load_s'] = round(
        _coerce_nonneg_float(components.get('emulator_start_and_load_s', 0.0)) + extra,
        6,
    )
    measured = round(
        _coerce_nonneg_float(breakdown.get('measured_boot_wall_s', 0.0)) + extra,
        6,
    )
    details = dict(breakdown.get('details') or {})
    details['emulator_start_s'] = round(
        _coerce_nonneg_float(details.get('emulator_start_s', 0.0)) + extra,
        6,
    )
    return build_boot_time_breakdown(
        measured_boot_wall_s=measured,
        components=components,
        first_persistent_read=breakdown.get('first_persistent_read'),
        followup_boots=breakdown.get('followup_boots'),
        details=details,
        executed_instructions=breakdown.get('executed_instructions'),
        emulated_s=breakdown.get('emulated_s'),
        host_execution_s=breakdown.get('emulation_host_s'),
    )


def _percentile(sorted_values, fraction):
    count = len(sorted_values)
    if count == 0:
        return None
    if count == 1:
        return round(float(sorted_values[0]), 6)
    pos = float(fraction) * float(count - 1)
    lower = int(math.floor(pos))
    upper = int(math.ceil(pos))
    if lower == upper:
        return round(float(sorted_values[lower]), 6)
    weight = pos - float(lower)
    interpolated = sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight
    return round(float(interpolated), 6)


def compute_percentiles(values):
    """Compute min, p50, p90, p95, p99, max, mean for a list of non-negative floats."""
    cleaned = sorted(_coerce_nonneg_float(v) for v in values)
    count = len(cleaned)
    if count == 0:
        return {
            'count': 0,
            'min': None,
            'p50': None,
            'p90': None,
            'p95': None,
            'p99': None,
            'max': None,
            'mean': None,
        }
    return {
        'count': count,
        'min': round(cleaned[0], 6),
        'p50': _percentile(cleaned, 0.50),
        'p90': _percentile(cleaned, 0.90),
        'p95': _percentile(cleaned, 0.95),
        'p99': _percentile(cleaned, 0.99),
        'max': round(cleaned[-1], 6),
        'mean': round(sum(cleaned) / float(count), 6),
    }


def summarize_boot_time_breakdowns(rows):
    """Summarize per-boot wall-time breakdowns across a campaign's booted states."""
    breakdowns = []
    if isinstance(rows, (list, tuple)):
        for row in rows:
            if not isinstance(row, dict):
                continue
            bd = row.get('boot_time_breakdown')
            if isinstance(bd, dict) and isinstance(bd.get('components'), dict):
                breakdowns.append(bd)

    measured_values = []
    steady_measured_values = []
    component_values = {}
    steady_component_values = {}
    for key in BOOT_TIME_COMPONENT_KEYS:
        component_values[key] = []
        steady_component_values[key] = []

    session_starts = 0
    session_startup_s = 0.0
    followup_cycle_values = []
    followup_rate_values = []
    followup_ratio_values = []
    rate_values = []
    ratio_values = []
    total_executed_instructions = 0
    total_emulated_s = 0.0
    total_emulation_host_s = 0.0
    observable_states = 0
    observed_states = 0
    unobserved_states = 0
    unobservable_states = 0
    unobservable_reasons = {}

    max_state_abs_residual = 0.0
    states_within_tolerance = 0
    states_outside_tolerance = 0

    for bd in breakdowns:
        measured = _coerce_nonneg_float(bd.get('measured_boot_wall_s', 0.0))
        measured_values.append(measured)
        comps = bd.get('components') or {}
        details = bd.get('details') if isinstance(bd.get('details'), dict) else {}
        emu_load = _coerce_nonneg_float(comps.get('emulator_start_and_load_s', 0.0))
        raw_emu_start = _coerce_nonneg_float(details.get('emulator_start_s', 0.0))
        emu_start = min(raw_emu_start, measured, emu_load)
        if emu_start > 0.0:
            session_starts += 1
            session_startup_s += emu_start
        steady_measured_values.append(max(0.0, measured - emu_start))
        comp_sum = 0.0
        for key in BOOT_TIME_COMPONENT_KEYS:
            val = _coerce_nonneg_float(comps.get(key, 0.0))
            component_values[key].append(val)
            if key == 'emulator_start_and_load_s':
                steady_component_values[key].append(max(0.0, val - emu_start))
            else:
                steady_component_values[key].append(val)
            comp_sum += val
        residual = measured - comp_sum
        abs_residual = abs(residual)
        if abs_residual > max_state_abs_residual:
            max_state_abs_residual = abs_residual
        tol = boot_time_tolerance_s(measured)
        if abs_residual <= tol + 1e-9:
            states_within_tolerance += 1
        else:
            states_outside_tolerance += 1

        insns_val = _coerce_optional_nonneg_int(bd.get('executed_instructions'))
        if insns_val is not None:
            total_executed_instructions += insns_val
        emul_val = _coerce_optional_nonneg_float(bd.get('emulated_s'))
        if emul_val is not None:
            total_emulated_s += emul_val
        emul_host_val = _coerce_optional_nonneg_float(bd.get('emulation_host_s'))
        if emul_host_val is not None:
            total_emulation_host_s += emul_host_val
        rate_val = _coerce_optional_nonneg_float(bd.get('instructions_per_host_s'))
        if rate_val is not None:
            rate_values.append(rate_val)
        ratio_val = _coerce_optional_nonneg_float(bd.get('host_to_emulated_ratio'))
        if ratio_val is not None:
            ratio_values.append(ratio_val)

        for cycle in bd.get('followup_boots') or ():
            if not isinstance(cycle, dict):
                continue
            if 'boot_wall_s' in cycle:
                followup_cycle_values.append(_coerce_nonneg_float(cycle.get('boot_wall_s')))
            elif 'measured_wall_s' in cycle:
                followup_cycle_values.append(_coerce_nonneg_float(cycle.get('measured_wall_s')))
            c_rate = _coerce_optional_nonneg_float(cycle.get('instructions_per_host_s'))
            if c_rate is not None:
                followup_rate_values.append(c_rate)
            c_ratio = _coerce_optional_nonneg_float(cycle.get('host_to_emulated_ratio'))
            if c_ratio is not None:
                followup_ratio_values.append(c_ratio)

        fpr = bd.get('first_persistent_read')
        if isinstance(fpr, dict):
            if fpr.get('observable') is True:
                observable_states += 1
                if fpr.get('observed') is True:
                    observed_states += 1
                else:
                    unobserved_states += 1
            else:
                unobservable_states += 1
                reason = str(fpr.get('reason') or 'unknown')
                unobservable_reasons[reason] = unobservable_reasons.get(reason, 0) + 1
        else:
            unobservable_states += 1
            unobservable_reasons['not_recorded'] = (
                unobservable_reasons.get('not_recorded', 0) + 1
            )

    total_measured = round(sum(measured_values), 6)
    totals_components = {}
    total_components_sum = 0.0
    for key in BOOT_TIME_COMPONENT_KEYS:
        total_val = round(sum(component_values[key]), 6)
        totals_components[key] = total_val
        total_components_sum += total_val
    total_components_sum = round(total_components_sum, 6)
    campaign_residual = round(total_measured - total_components_sum, 6)
    campaign_tolerance = boot_time_tolerance_s(total_measured)
    campaign_within_tolerance = bool(abs(campaign_residual) <= campaign_tolerance + 1e-9)

    totals_s = {
        'measured_boot_wall_s': total_measured,
        'components_sum_s': total_components_sum,
        'residual_s': campaign_residual,
    }
    for key in BOOT_TIME_COMPONENT_KEYS:
        totals_s[key] = totals_components[key]

    shares = _compute_shares(totals_components, total_measured)

    percentiles_s = {
        'measured_boot_wall_s': compute_percentiles(measured_values),
    }
    for key in BOOT_TIME_COMPONENT_KEYS:
        percentiles_s[key] = compute_percentiles(component_values[key])

    total_steady_measured = round(sum(steady_measured_values), 6)
    steady_totals_components = {}
    total_steady_components_sum = 0.0
    for key in BOOT_TIME_COMPONENT_KEYS:
        total_val = round(sum(steady_component_values[key]), 6)
        steady_totals_components[key] = total_val
        total_steady_components_sum += total_val
    total_steady_components_sum = round(total_steady_components_sum, 6)
    steady_residual = round(total_steady_measured - total_steady_components_sum, 6)
    steady_totals_s = {
        'measured_boot_wall_s': total_steady_measured,
        'components_sum_s': total_steady_components_sum,
        'residual_s': steady_residual,
    }
    for key in BOOT_TIME_COMPONENT_KEYS:
        steady_totals_s[key] = steady_totals_components[key]
    steady_shares = _compute_shares(steady_totals_components, total_steady_measured)
    steady_percentiles_s = {
        'measured_boot_wall_s': compute_percentiles(steady_measured_values),
    }
    for key in BOOT_TIME_COMPONENT_KEYS:
        steady_percentiles_s[key] = compute_percentiles(steady_component_values[key])

    if unobservable_states > 0:
        totals_s['pre_first_persistent_read_s'] = None
        shares['pre_first_persistent_read'] = None
        percentiles_s['pre_first_persistent_read_s'] = compute_percentiles([])
        steady_totals_s['pre_first_persistent_read_s'] = None
        steady_shares['pre_first_persistent_read'] = None
        steady_percentiles_s['pre_first_persistent_read_s'] = compute_percentiles([])

    return {
        'schema_version': BOOT_TIME_BREAKDOWN_SCHEMA_VERSION,
        'booted_states': len(breakdowns),
        'totals_s': totals_s,
        'shares': shares,
        'percentiles_s': percentiles_s,
        'session_startup': {
            'sessions': session_starts,
            'total_s': round(session_startup_s, 6),
        },
        'steady_state': {
            'totals_s': steady_totals_s,
            'shares': steady_shares,
            'percentiles_s': steady_percentiles_s,
        },
        'emulation_rate': {
            'booted_states_with_rate': len(rate_values),
            'booted_states_with_ratio': len(ratio_values),
            'total_executed_instructions': int(total_executed_instructions),
            'total_emulated_s': round(total_emulated_s, 6),
            'total_emulation_host_s': round(total_emulation_host_s, 6),
            'instructions_per_host_s': compute_percentiles(rate_values),
            'host_to_emulated_ratio': compute_percentiles(ratio_values),
        },
        'followup_boot_cycles': {
            'count': len(followup_cycle_values),
            'total_s': round(sum(followup_cycle_values), 6),
            'percentiles_s': compute_percentiles(followup_cycle_values),
            'emulation_rate': {
                'cycles_with_rate': len(followup_rate_values),
                'cycles_with_ratio': len(followup_ratio_values),
                'instructions_per_host_s': compute_percentiles(followup_rate_values),
                'host_to_emulated_ratio': compute_percentiles(followup_ratio_values),
            },
        },
        'first_persistent_read': {
            'observable_states': observable_states,
            'observed_states': observed_states,
            'unobserved_states': unobserved_states,
            'unobservable_states': unobservable_states,
            'unobservable_reasons': unobservable_reasons,
        },
        'accounting': {
            'tolerance_abs_s': BOOT_TIME_TOLERANCE_ABS_S,
            'tolerance_rel': BOOT_TIME_TOLERANCE_REL,
            'campaign_tolerance_s': campaign_tolerance,
            'campaign_residual_s': campaign_residual,
            'campaign_within_tolerance': campaign_within_tolerance,
            'max_state_abs_residual_s': round(max_state_abs_residual, 6),
            'states_within_tolerance': states_within_tolerance,
            'states_outside_tolerance': states_outside_tolerance,
            'all_states_within_tolerance': bool(
                len(breakdowns) > 0
                and states_outside_tolerance == 0
                and campaign_within_tolerance
            ),
        },
    }

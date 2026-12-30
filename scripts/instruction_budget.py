# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Instruction ceilings shared by host validation and IronPython execution."""


def resolve_instruction_limit(configured, duration_value, performance_mips,
                              active_timing='', performance_source='cpu.PerformanceInMips'):
    if configured > 0 and active_timing in ('', 'off'):
        return {
            'value': configured,
            'configured': configured,
            'source': 'profile',
            'performance_mips': performance_mips,
            'performance_source': performance_source,
        }

    try:
        duration_s = max(0.02, float(duration_value))
    except Exception:
        duration_s = 0.5
    # Execute-mode controls can use a four-second default budget even when
    # run_duration is shorter. Keep the implicit ceiling above both that
    # floor and the requested run, with two-times headroom for scheduler and
    # emulator accounting variance.
    budget_s = max(4.0, duration_s)
    derived = int(
        (budget_s * performance_mips * 1000000.0 * 2.0) + 0.999999
    )
    if active_timing in ('', 'off'):
        derived = min(2000000000, derived)
    derived = max(1, derived)
    if configured > 0:
        effective = max(configured, derived)
        return {
            'value': effective,
            'configured': configured,
            'source': 'flash_timing_scaled_profile' if effective > configured else 'profile',
            'duration_s': duration_s,
            'budget_s': budget_s,
            'headroom': 2.0,
            'performance_mips': performance_mips,
            'performance_source': performance_source,
        }
    return {
        'value': derived,
        'configured': None,
        'source': 'derived_run_duration_and_cpu_rate',
        'duration_s': duration_s,
        'budget_s': budget_s,
        'headroom': 2.0,
        'performance_mips': performance_mips,
        'performance_source': performance_source,
    }

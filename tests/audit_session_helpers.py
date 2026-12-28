# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Profiles for persistent audit session and batch worker tests."""

from types import SimpleNamespace


def dummy_profile(
    control_outcome: str = "success",
    *,
    name: str,
    state_search_enabled: bool,
    plan_only: bool = False,
    replay_only: bool = False,
) -> SimpleNamespace:
    return SimpleNamespace(
        name=name,
        expect=SimpleNamespace(
            control_outcome=control_outcome,
            control_slot=None,
            control_image=None,
        ),
        fault_sweep=SimpleNamespace(
            max_writes_cap=100000,
            calibration_stop=SimpleNamespace(address=None, success_criteria=False),
            sweep_hash_bypass_symbols=[],
            run_duration="1.0",
            boot_cycles=1,
            phase2_fault=SimpleNamespace(
                enabled=state_search_enabled,
                state_search=SimpleNamespace(
                    enabled=state_search_enabled,
                    plan_only=plan_only,
                    replay_only=replay_only,
                    shard_count=1,
                    workers=1,
                ),
            ),
        ),
        success_criteria=SimpleNamespace(
            vtor_in_slot=None,
            image_hash=False,
            marker=None,
            otadata_expect=None,
            allowed_images=(),
            approved_image_running=None,
        ),
        has_update_sequence=False,
    )

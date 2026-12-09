# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 69 items 432 and 433."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from scripts import authenticated_equivalence as ae  # noqa: E402
from scripts import freshness_oracle as oracle  # noqa: E402


# ---------------------------------------------------------------------------
# Item 432: Authenticated equivalence rejected security_state & truncation
# ---------------------------------------------------------------------------


def _ae_config(*, max_mutants: int = 8, duplicate_types=None, reorder_types=None) -> dict:
    return {
        "schema_version": 2,
        "name": "item432_auth_equiv",
        # Boundary(0xA0="AUTH"), Sig(0xA1=01020304), Target(0x10="app"),
        # Payload(0x20="DATA"), Version(0x11=02), Extra(0x20="MORE")
        "input_hex": "a00441555448a10401020304100361707020044441544111010220044d4f5245",
        "grammar": {
            "kind": "tlv",
            "type_width": 1,
            "length_width": 1,
            "byteorder": "little",
            "max_records": 32,
            "max_record_length": 64,
        },
        "authentication": {
            "boundary_type": 0xA0,
            "signature_type": 0xA1,
            "include_boundary": True,
        },
        "mutations": {
            "duplicate_types": [0x20] if duplicate_types is None else duplicate_types,
            "reorder_types": [0x10, 0x20] if reorder_types is None else reorder_types,
            "max_mutants": max_mutants,
        },
        "harness": {"command": ["synthetic", "{input}"], "timeout_seconds": 5},
        "mode": "default",
        "outcomes": list(ae.REQUIRED_OUTCOME_FIELDS + ae.REQUIRED_SEMANTIC_OUTCOME_FIELDS),
    }


def _ae_base_output() -> dict:
    return {
        "authenticated_bytes_b64": "oARBVVRI",
        "authenticated_digest": "f16719742870ca30e8b935bd6d323003b3d5c3c0245fb54286122e5727652a9c",
        "signature_bytes_b64": "AQIDBA==",
        "accepted": True,
        "committed": True,
        "version": 2,
        "target": "app",
        "size": 8,
        "installed_payload_digest": "c97c29c7a71b392b437ee03fd17f09bb10b75e879466fc0eb757b2c4a78ac938",
        "rollback_outcome": "none",
        "security_state": {"rollback_counter": 2},
    }


def test_item432_rejected_mutant_changed_security_state_without_transition_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Item 432: rejected mutant with changed security_state and no transition evidence fails closed."""
    config = _ae_config(max_mutants=2, duplicate_types=[0x20], reorder_types=[])
    base = _ae_base_output()
    mutant = {
        **base,
        "accepted": False,
        "committed": False,
        "version": None,
        "target": None,
        "size": -1,
        "installed_payload_digest": "not-applicable",
        "rollback_outcome": "rejected",
        "security_state": {"rollback_counter": 3},
    }

    def fake_harness(_cfg: dict, path: Path, mutation_id: str, _index: int) -> dict:
        row = base if mutation_id == "base" else mutant
        return {**row, "input_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

    monkeypatch.setattr(ae, "_run_harness", fake_harness)
    with pytest.raises(ae.CampaignError, match="without security_state_before/security_state_after"):
        ae.run_campaign(config)


def test_item432_rejected_mutant_unchanged_security_state_without_transition_passes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Item 432: legacy v2 harness without transition evidence still passes when security_state is unchanged."""
    config = _ae_config(max_mutants=2, duplicate_types=[0x20], reorder_types=[])
    base = _ae_base_output()
    mutant = {
        **base,
        "accepted": False,
        "committed": False,
        "version": None,
        "target": None,
        "size": -1,
        "installed_payload_digest": "not-applicable",
        "rollback_outcome": "rejected",
        "security_state": {"rollback_counter": 2},
    }

    def fake_harness(_cfg: dict, path: Path, mutation_id: str, _index: int) -> dict:
        row = base if mutation_id == "base" else mutant
        return {**row, "input_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

    monkeypatch.setattr(ae, "_run_harness", fake_harness)
    report = ae.run_campaign(config)
    assert report["status"] == "PASS"
    assert report["truncated"] is False
    assert report["mutations_available"] == 2
    assert report["mutations_run"] == 2


def test_item432_legacy_truncation_reports_available_run_and_truncated_true(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Item 432: legacy campaign exceeding max_mutants reports mutations_available, mutations_run, truncated: true."""
    # Two duplicate 0x20 mutations + 3 reorder pairs across {0x10, 0x20, 0x20} = 5 distinct mutations; cap at 2.
    config = _ae_config(max_mutants=2, duplicate_types=[0x20], reorder_types=[0x10, 0x20])
    base = _ae_base_output()

    def fake_harness(_cfg: dict, path: Path, _mutation_id: str, _index: int) -> dict:
        return {**base, "input_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

    monkeypatch.setattr(ae, "_run_harness", fake_harness)
    report = ae.run_campaign(config)
    assert report["status"] == "PASS"
    assert report["mutations_run"] == 2
    assert report["mutations_available"] == 5
    assert report["truncated"] is True
    assert len(report["mutants"]) == 2

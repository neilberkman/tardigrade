"""Acceptance tests for base_profile omission from digest and resolved_base_profiles (Item 215)."""

from __future__ import annotations

import hashlib
from pathlib import Path
import sys
from unittest import mock

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import audit_bootloader
from profile_loader import (
    ProfileError,
    _MAX_INHERITANCE_DEPTH,
    load_profile,
    load_profile_raw,
    resolve_base_profiles,
)


def _write_reproduction_tree(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Create src/base.yaml (without phase2_fault) and out/a/p.yaml + out/a/b/p.yaml."""
    example = yaml.safe_load(
        (ROOT / "examples/phase2_mram_parity/profile_state_search.yaml").read_text(
            encoding="utf-8"
        )
    )
    phase2_block = example["fault_sweep"].pop("phase2_fault")

    src_dir = tmp_path / "src"
    src_dir.mkdir(parents=True)
    base_path = src_dir / "base.yaml"
    base_path.write_text(yaml.safe_dump(example, sort_keys=False), encoding="utf-8")

    child_a = tmp_path / "out" / "a" / "p.yaml"
    child_b = tmp_path / "out" / "a" / "b" / "p.yaml"
    child_a.parent.mkdir(parents=True)
    child_b.parent.mkdir(parents=True)

    child_a.write_text(
        yaml.safe_dump(
            {
                "base_profile": "../../src/base.yaml",
                "fault_sweep": {"phase2_fault": phase2_block},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    child_b.write_text(
        yaml.safe_dump(
            {
                "base_profile": "../../../src/base.yaml",
                "fault_sweep": {"phase2_fault": phase2_block},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    return base_path, child_a, child_b


def _campaign_digest(profile, shard_inputs: dict, corpus_sha256: str) -> str:
    campaign_inputs = {
        key: value
        for key, value in shard_inputs.items()
        if key != "firmware_sha256"
    }
    campaign_inputs["chain_corpus_sha256"] = corpus_sha256
    return audit_bootloader.json_digest(campaign_inputs)


def test_different_base_profile_relative_depths_produce_equal_digests_and_campaign_identity(
    tmp_path: Path,
):
    """Acceptance test 1: out/a/p.yaml and out/a/b/p.yaml produce equal profile_sha256 and campaign_sha256."""
    _, child_a, child_b = _write_reproduction_tree(tmp_path)

    raw_a = load_profile_raw(child_a)
    raw_b = load_profile_raw(child_b)
    assert raw_a == raw_b
    assert audit_bootloader.json_digest(raw_a) == audit_bootloader.json_digest(raw_b)

    prof_a = load_profile(child_a, repo_root=ROOT)
    prof_b = load_profile(child_b, repo_root=ROOT)

    inputs_a = audit_bootloader._state_search_inputs(prof_a, ROOT)
    inputs_b = audit_bootloader._state_search_inputs(prof_b, ROOT)
    assert inputs_a["profile_sha256"] == inputs_b["profile_sha256"]

    shard_a = audit_bootloader._state_search_shard_inputs(prof_a, ROOT)
    shard_b = audit_bootloader._state_search_shard_inputs(prof_b, ROOT)
    assert shard_a["profile_sha256"] == shard_b["profile_sha256"]

    corpus_digest = "a" * 64
    assert _campaign_digest(prof_a, shard_a, corpus_digest) == _campaign_digest(
        prof_b, shard_b, corpus_digest
    )


def test_changing_field_in_base_profile_changes_profile_sha256(tmp_path: Path):
    """Acceptance test 2: changing one field in src/base.yaml changes profile_sha256."""
    base_path, child_a, _ = _write_reproduction_tree(tmp_path)

    prof_before = load_profile(child_a, repo_root=ROOT)
    before_inputs = audit_bootloader._state_search_inputs(prof_before, ROOT)
    before_shard = audit_bootloader._state_search_shard_inputs(prof_before, ROOT)
    before_base_sha = prof_before.resolved_base_profiles[0]["sha256"]

    base_data = yaml.safe_load(base_path.read_text(encoding="utf-8"))
    base_data["fault_sweep"]["max_writes_cap"] = 8
    base_path.write_text(yaml.safe_dump(base_data, sort_keys=False), encoding="utf-8")

    prof_after = load_profile(child_a, repo_root=ROOT)
    after_inputs = audit_bootloader._state_search_inputs(prof_after, ROOT)
    after_shard = audit_bootloader._state_search_shard_inputs(prof_after, ROOT)
    after_base_sha = prof_after.resolved_base_profiles[0]["sha256"]

    assert after_inputs["profile_sha256"] != before_inputs["profile_sha256"]
    assert after_shard["profile_sha256"] != before_shard["profile_sha256"]
    assert after_base_sha != before_base_sha


def test_load_profile_raw_omits_base_profile_and_records_resolved_base_profiles(
    tmp_path: Path,
):
    """Acceptance test 3: load_profile_raw has no base_profile; resolved_base_profiles names src/base.yaml with digest."""
    base_path, child_a, child_b = _write_reproduction_tree(tmp_path)
    expected_sha = hashlib.sha256(base_path.read_bytes()).hexdigest()

    raw_a = load_profile_raw(child_a)
    raw_b = load_profile_raw(child_b)
    assert "base_profile" not in raw_a
    assert "base_profile" not in raw_b
    assert "resolved_base_profiles" not in raw_a
    assert "resolved_base_profiles" not in raw_b

    # Relative to tmp_path as repo_root, both children name "src/base.yaml" with its sha256.
    chain_a = resolve_base_profiles(child_a, repo_root=tmp_path)
    chain_b = resolve_base_profiles(child_b, repo_root=tmp_path)
    assert chain_a == chain_b == [{"path": "src/base.yaml", "sha256": expected_sha}]

    # ProfileConfig and report provenance carry resolved_base_profiles outside the digested body.
    prof_a = load_profile(child_a, repo_root=ROOT)
    assert len(prof_a.resolved_base_profiles) == 1
    assert prof_a.resolved_base_profiles[0]["path"].endswith("src/base.yaml")
    assert prof_a.resolved_base_profiles[0]["sha256"] == expected_sha

    with mock.patch(
        "audit_bootloader.git_metadata",
        return_value={"commit": "test-commit"},
    ):
        provenance = audit_bootloader._report_provenance(prof_a, ROOT)
    assert provenance["resolved_base_profiles"] == prof_a.resolved_base_profiles


def test_cycle_and_too_deep_base_profile_chains_still_refused(tmp_path: Path):
    """Acceptance test 4: base_profile cycle and too-deep chain are still refused."""
    # Cycle: a.yaml -> b.yaml -> a.yaml
    a_path = tmp_path / "a.yaml"
    b_path = tmp_path / "b.yaml"
    a_path.write_text("base_profile: b.yaml\nname: a\n", encoding="utf-8")
    b_path.write_text("base_profile: a.yaml\nname: b\n", encoding="utf-8")

    with pytest.raises(ProfileError, match="cycle"):
        load_profile_raw(a_path)
    with pytest.raises(ProfileError, match="cycle"):
        resolve_base_profiles(a_path)

    # Too-deep chain (> _MAX_INHERITANCE_DEPTH)
    prev = tmp_path / "level_0.yaml"
    prev.write_text("schema_version: 1\nname: leaf\n", encoding="utf-8")
    for idx in range(1, _MAX_INHERITANCE_DEPTH + 2):
        nxt = tmp_path / f"level_{idx}.yaml"
        nxt.write_text(f"base_profile: {prev.name}\n", encoding="utf-8")
        prev = nxt

    with pytest.raises(ProfileError, match="too deep"):
        load_profile_raw(prev)
    with pytest.raises(ProfileError, match="too deep"):
        resolve_base_profiles(prev)

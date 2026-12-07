"""Tests for Item 140: CLI --repo-root, pyproject compatible deps, local HMAC calibration cache."""

from __future__ import annotations

import json
import os
import sys
import tomllib
from pathlib import Path

import pytest
import yaml
from packaging.requirements import Requirement
from packaging.version import Version

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))


def test_audit_and_corpus_merge_resolve_generated_profile_against_repo_root(
    tmp_path: Path, monkeypatch
):
    from tardigrade import cli
    from chain_corpus import (
        delta_payload_sha256,
        empty_corpus,
        make_delta,
        write_delta_atomic,
    )

    repo = tmp_path / "consumer_repo"
    (repo / "assets").mkdir(parents=True)
    (repo / "corpora").mkdir(parents=True)
    (repo / "assets" / "board.repl").write_text("// board\n", encoding="utf-8")
    (repo / "assets" / "boot.elf").write_bytes(b"\x7fELF" + b"\x00" * 60)
    (repo / "assets" / "exec.bin").write_bytes(b"\x00\x00\x02\x20\x01\x01\x00\x10" + b"\x11" * 248)
    (repo / "assets" / "staging.bin").write_bytes(b"\x00\x00\x02\x20\x01\x01\x00\x10" + b"\x22" * 248)

    # Generated profile sits under an unrelated /.../corrupted/profiles/ directory
    gen_profiles = tmp_path / "out" / "corrupted" / "profiles"
    gen_profiles.mkdir(parents=True)
    profile_path = gen_profiles / "op.yaml"
    profile_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "name": "generated_op",
                "platform": "assets/board.repl",
                "bootloader": {"elf": "assets/boot.elf", "entry": "0x10000000"},
                "memory": {
                    "sram": {"start": "0x20000000", "end": "0x20020000"},
                    "slots": {
                        "exec": {"base": "0x10000000", "size": "0x10000"},
                        "staging": {"base": "0x10010000", "size": "0x10000"},
                    },
                    "write_granularity": 4,
                },
                "images": {"exec": "assets/exec.bin", "staging": "assets/staging.bin"},
                "success_criteria": {"vtor_in_slot": "exec"},
                "fault_sweep": {
                    "mode": "runtime",
                    "evaluation_mode": "execute",
                    "phase2_fault": {
                        "enabled": True,
                        "state_search": {
                            "enabled": True,
                            "shard_count": 2,
                            "corpus": {"path": "corpora/op_chains.yaml"},
                        },
                    },
                },
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    unrelated_cwd = tmp_path / "unrelated_cwd"
    unrelated_cwd.mkdir()
    monkeypatch.chdir(unrelated_cwd)

    # Without --repo-root, _audit_workdir must NOT misguess /.../out/corrupted as root.
    assert cli._audit_workdir(profile_path) == unrelated_cwd.resolve()
    assert cli._audit_workdir(profile_path, repo_root=repo) == repo.resolve()

    # 1. tardigrade audit --repo-root <repo> forwards --repo-root and uses cwd=<repo>.
    recorded = {}

    class DummyProc:
        pid = 999

        def __init__(self, command, *, cwd, env, start_new_session):
            recorded["command"] = command
            recorded["cwd"] = cwd

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(cli.subprocess, "Popen", DummyProc)
    rc = cli.main(
        [
            "audit",
            "--repo-root",
            str(repo),
            "--profile",
            str(profile_path),
            "--output",
            str(tmp_path / "out" / "report.json"),
        ]
    )
    assert rc == 0
    assert recorded["cwd"] == str(repo.resolve())
    assert "--repo-root" in recorded["command"]
    idx = recorded["command"].index("--repo-root")
    assert recorded["command"][idx + 1] == str(repo.resolve())

    # 2. tardigrade corpus merge --repo-root <repo> --profile <gen_profile> resolves corpus under <repo>.
    base = empty_corpus()
    delta_paths = []
    for shard_index in range(2):
        delta_path = tmp_path / "out" / f"op.shard-{shard_index}.delta.yaml"
        delta = make_delta(
            base,
            [],
            [],
            provenance={
                "firmware_sha256": "a" * 64,
                "campaign_sha256": "b" * 64,
                "producer_run_id": str(shard_index) * 32,
                "shard_index": shard_index,
                "shard_count": 2,
                "audit": {"status": "pending"},
            },
        )
        delta["provenance"]["audit"] = {
            "status": "passed",
            "report_sha256": chr(ord("c") + shard_index) * 64,
            "delta_sha256": delta_payload_sha256(delta),
        }
        write_delta_atomic(delta_path, delta)
        delta_paths.append(str(delta_path))

    rc_merge = cli.main(
        [
            "corpus",
            "merge",
            *delta_paths,
            "--repo-root",
            str(repo),
            "--profile",
            str(profile_path),
        ]
    )
    assert rc_merge == 0
    assert (repo / "corpora" / "op_chains.yaml").is_file()


def test_pyproject_dependencies_allow_compatible_minor_patch_versions():
    config = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = config["project"]["dependencies"]
    parsed = {Requirement(item).name.lower(): Requirement(item) for item in deps}
    for name, req in parsed.items():
        operators = {spec.operator for spec in req.specifier}
        assert "==" not in operators, f"{name} must not use exact == pin in pyproject.toml: {req}"

    # Newer patch/minor versions of PyYAML, psutil, pyelftools, robotframework must satisfy specs.
    assert Version("6.0.9") in parsed["pyyaml"].specifier
    assert Version("6.1.0") in parsed["pyyaml"].specifier
    assert Version("7.3.0") in parsed["psutil"].specifier
    assert Version("0.33") in parsed["pyelftools"].specifier
    assert Version("7.1.0") in parsed["robotframework"].specifier


def test_local_hmac_calibration_cache_reuses_safely_and_rejects_tampering(
    tmp_path: Path, monkeypatch
):
    from calibration_cache import (
        get_local_calibration_hmac_key,
        load_calibration,
        save_calibration,
    )
    from renode_runner import CalibrationResult

    key_file = tmp_path / "state" / "calibration_hmac.key"
    monkeypatch.setenv("TARDIGRADE_CALIBRATION_HMAC_KEY_FILE", str(key_file))

    assert get_local_calibration_hmac_key(create=False) is None
    hmac_key = get_local_calibration_hmac_key(create=True)
    assert hmac_key is not None and len(hmac_key) == 32
    assert get_local_calibration_hmac_key(create=False) == hmac_key

    cache_path = tmp_path / "out" / "calibration.json"
    cal = CalibrationResult(
        total_writes=12,
        total_erases=2,
        trace_file=None,
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        calibration_exec_hash="a" * 64,
        calibration_matched_image="staging",
        calibration_boot_outcome="success",
        stop_reason="vtor_captured",
        emulated_s=0.05,
        elapsed_s=0.4,
        pc="0x10000010",
    )

    # First run saves with local HMAC companion.
    save_calibration(str(cache_path), cal, "cache-key-v1", hmac_key=hmac_key)
    assert Path(str(cache_path) + ".hmac").is_file()

    # Second run loads cleanly WITHOUT allow_unsigned or expected_sha256.
    loaded = load_calibration(
        str(cache_path),
        "cache-key-v1",
        tmp_path / "work1",
        hmac_key=get_local_calibration_hmac_key(create=False),
    )
    assert loaded is not None
    assert loaded.total_writes == 12
    assert loaded.total_erases == 2

    # Different ELF/profile cache key misses cleanly (returns None, triggers fresh calibration).
    miss = load_calibration(
        str(cache_path),
        "cache-key-different-elf",
        tmp_path / "work2",
        hmac_key=hmac_key,
    )
    assert miss is None

    # Tampered cache file is rejected with HMAC mismatch!
    tampered = json.loads(cache_path.read_text(encoding="utf-8"))
    tampered["total_writes"] = 999
    cache_path.write_text(json.dumps(tampered, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="HMAC mismatch"):
        load_calibration(
            str(cache_path),
            "cache-key-v1",
            tmp_path / "work3",
            hmac_key=hmac_key,
        )

    # Foreign unsigned cache (no .hmac companion) is still rejected without allow_unsigned.
    foreign = tmp_path / "out" / "foreign.json"
    save_calibration(str(foreign), cal, "cache-key-v1")
    with pytest.raises(ValueError, match="refusing unsigned"):
        load_calibration(
            str(foreign),
            "cache-key-v1",
            tmp_path / "work4",
            hmac_key=hmac_key,
        )

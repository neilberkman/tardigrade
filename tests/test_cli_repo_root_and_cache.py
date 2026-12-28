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
    (repo / "assets" / "board.repl").write_text('using "platforms/cortex_m4_flash_fast.repl"\n', encoding="utf-8")
    (repo / "assets" / "boot.elf").write_bytes(
        (REPO_ROOT / "examples/phase2_mram_parity/firmware.elf").read_bytes()
    )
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
                "flash_backend": "faultFlash",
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

    # Without --repo-root, _audit_workdir must NOT misguess /.../out/corrupted as root;
    # for a standalone profile outside any checkout it resolves to the profile's own directory.
    assert cli._audit_workdir(profile_path) == profile_path.parent.resolve()
    assert cli._audit_workdir(profile_path) != (tmp_path / "out" / "corrupted").resolve()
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
        if name == "robotframework":
            # Renode 1.17.1 listeners require exact robotframework==6.1 (item 251).
            assert Version("6.1") in req.specifier
            assert Version("6.1.1") not in req.specifier
            assert Version("7.1.0") not in req.specifier
            continue
        assert "==" not in operators, f"{name} must not use exact == pin in pyproject.toml: {req}"

    # Newer patch/minor versions of PyYAML, psutil, and pyelftools must satisfy specs.
    assert Version("6.0.9") in parsed["pyyaml"].specifier
    assert Version("6.1.0") in parsed["pyyaml"].specifier
    assert Version("7.3.0") in parsed["psutil"].specifier
    assert Version("0.33") in parsed["pyelftools"].specifier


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


def test_disposable_containers_reuse_cache_with_external_hmac_key_mount(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 169 AT1: consecutive containers with ephemeral HOME reuse cache via external key mount."""
    from calibration_cache import (
        get_local_calibration_hmac_key,
        load_calibration,
        save_calibration,
    )
    from renode_runner import CalibrationResult

    shared_out = tmp_path / "out"
    private_state = tmp_path / "state"
    home_container_1 = tmp_path / "container1_home"
    home_container_2 = tmp_path / "container2_home"
    shared_out.mkdir()
    home_container_1.mkdir()
    home_container_2.mkdir()

    key_file = private_state / "calibration_hmac.key"
    cache_path = shared_out / "calibration-cache.json"
    cal = CalibrationResult(
        total_writes=24,
        total_erases=3,
        trace_file=None,
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        calibration_exec_hash="b" * 64,
        calibration_matched_image="staging",
        calibration_boot_outcome="success",
        stop_reason="vtor_captured",
        emulated_s=0.08,
        elapsed_s=0.5,
        pc="0x10000020",
    )

    # Container 1: ephemeral HOME + mounted external key path outside /out.
    monkeypatch.setenv("HOME", str(home_container_1))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setenv("TARDIGRADE_CALIBRATION_HMAC_KEY_FILE", str(key_file))
    key1 = get_local_calibration_hmac_key(create=True)
    assert key1 is not None
    save_calibration(str(cache_path), cal, "container-cache-key", hmac_key=key1)

    # Verify the key lives under /state and NO key file was written inside /out.
    assert key_file.is_file()
    out_files = {p.name for p in shared_out.rglob("*") if p.is_file()}
    assert out_files == {"calibration-cache.json", "calibration-cache.json.hmac"}

    # Container 2: fresh ephemeral HOME, same /state mount -> loads cleanly.
    monkeypatch.setenv("HOME", str(home_container_2))
    key2 = get_local_calibration_hmac_key(create=False)
    assert key2 == key1
    loaded = load_calibration(
        str(cache_path),
        "container-cache-key",
        tmp_path / "work_c2",
        hmac_key=key2,
    )
    assert loaded is not None
    assert loaded.total_writes == 24
    assert loaded.total_erases == 3


def test_recalibrate_on_unauthenticated_cache_warns_recalibrates_and_resigns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Item 169 AT2 & AT3: opt-in recalibrates safely on missing/wrong key; pinned SHA-256 stays fail-closed."""
    import audit_bootloader
    from calibration_cache import (
        get_local_calibration_hmac_key,
        load_calibration,
        save_calibration,
    )
    from profile_loader import load_profile
    from renode_runner import CalibrationResult

    home_a = tmp_path / "home_a"
    home_b = tmp_path / "home_b"
    home_a.mkdir()
    home_b.mkdir()
    cache_path = tmp_path / "shared_out" / "cal_cache.json"
    work_dir = tmp_path / "work"
    work_dir.mkdir()

    # Create a minimal profile so _load_calibration_cache computes a real cache key.
    elf = tmp_path / "bl.elf"
    img = tmp_path / "app.bin"
    elf.write_bytes(b"\x7fELF" + b"\x00" * 60)
    img.write_bytes(b"\x11\x22\x33\x44" * 16)
    prof_path = tmp_path / "profile.yaml"
    prof_path.write_text(
        f"""
schema_version: 1
name: cal_recal_test
description: test
platform: platforms/cortex_m4_flash_fast.repl
flash_backend: faultFlash
bootloader:
  elf: {elf}
  entry: 0x10000000
memory:
  sram: {{ start: 0x20000000, end: 0x20020000 }}
  write_granularity: 4
  slots:
    exec: {{ base: 0x10000000, size: 0x1000 }}
    staging: {{ base: 0x10001000, size: 0x1000 }}
images:
  staging: {img}
success_criteria:
  vtor_in_slot: exec
expect:
  should_find_issues: false
""",
        encoding="utf-8",
    )
    profile = load_profile(prof_path)
    old_cal = CalibrationResult(
        total_writes=999,
        total_erases=9,
        trace_file=None,
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        calibration_exec_hash="c" * 64,
        calibration_matched_image="staging",
        calibration_boot_outcome="success",
        stop_reason="vtor_captured",
        emulated_s=0.1,
        elapsed_s=0.6,
        pc="0x10000010",
    )

    # Container 1 (HOME A): save calibration signed with ephemeral key A.
    out_report = tmp_path / "report.json"
    monkeypatch.delenv("TARDIGRADE_CALIBRATION_HMAC_KEY_FILE", raising=False)
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    monkeypatch.setenv("HOME", str(home_a))
    args_a = audit_bootloader.parse_args([
        "--profile", str(prof_path),
        "--output", str(out_report),
        "--reuse-calibration", str(cache_path),
    ])
    key_str, miss_first = audit_bootloader._load_calibration_cache(
        args_a, profile, REPO_ROOT, "renode-test", [], work_dir,
    )
    assert miss_first is None
    key_a = get_local_calibration_hmac_key(create=True)
    assert key_a is not None
    save_calibration(str(cache_path), old_cal, key_str, hmac_key=key_a)
    assert cache_path.is_file()
    assert Path(str(cache_path) + ".hmac").is_file()

    # Container 2 (fresh HOME B, without key A):
    monkeypatch.setenv("HOME", str(home_b))
    # (a) Default mode still refuses the unauthenticated cache.
    args_default = audit_bootloader.parse_args([
        "--profile", str(prof_path),
        "--output", str(out_report),
        "--reuse-calibration", str(cache_path),
    ])
    with pytest.raises(ValueError, match="refusing unsigned"):
        audit_bootloader._load_calibration_cache(
            args_default, profile, REPO_ROOT, "renode-test", [], work_dir,
        )

    # (b) With --recalibrate-on-unauthenticated-cache: warns, discards old cache,
    # returns None so audit runs a fresh calibration, and fresh save re-signs under key B.
    args_recal = audit_bootloader.parse_args([
        "--profile", str(prof_path),
        "--output", str(out_report),
        "--reuse-calibration", str(cache_path),
        "--recalibrate-on-unauthenticated-cache",
    ])
    assert args_recal.recalibrate_on_unauthenticated_cache is True
    capsys.readouterr()
    recal_key, loaded = audit_bootloader._load_calibration_cache(
        args_recal, profile, REPO_ROOT, "renode-test", [], work_dir,
    )
    stderr_text = capsys.readouterr().err
    assert recal_key == key_str
    assert loaded is None
    assert "WARNING: discarding unauthenticated calibration cache" in stderr_text
    assert not cache_path.exists()
    assert not Path(str(cache_path) + ".hmac").exists()

    # Simulate fresh calibration completing and saving under container 2's key B.
    fresh_cal = CalibrationResult(
        total_writes=42,
        total_erases=2,
        trace_file=None,
        erase_trace_file=None,
        trace_file_bin=None,
        erase_trace_file_bin=None,
        calibration_exec_hash="d" * 64,
        calibration_matched_image="staging",
        calibration_boot_outcome="success",
        stop_reason="vtor_captured",
        emulated_s=0.05,
        elapsed_s=0.4,
        pc="0x10000010",
    )
    key_b = get_local_calibration_hmac_key(create=True)
    assert key_b is not None and key_b != key_a
    save_calibration(str(cache_path), fresh_cal, recal_key, hmac_key=key_b)

    # Subsequent load under HOME B now hits the freshly signed cache cleanly.
    _, reloaded = audit_bootloader._load_calibration_cache(
        args_recal, profile, REPO_ROOT, "renode-test", [], work_dir,
    )
    assert reloaded is not None
    assert reloaded.total_writes == 42

    # Also verify a cache signed under a DIFFERENT existing key (HMAC mismatch)
    # discards and recalibrates cleanly when --recalibrate-on-unauthenticated-cache is set.
    save_calibration(str(cache_path), old_cal, recal_key, hmac_key=key_a)
    capsys.readouterr()
    _, mismatch_miss = audit_bootloader._load_calibration_cache(
        args_recal, profile, REPO_ROOT, "renode-test", [], work_dir,
    )
    mismatch_err = capsys.readouterr().err
    assert mismatch_miss is None
    assert "HMAC mismatch" in mismatch_err
    assert not cache_path.exists()
    # Restore fresh cache under key B for AT3 check.
    save_calibration(str(cache_path), fresh_cal, recal_key, hmac_key=key_b)

    # (c) AT3: Pinned --reuse-calibration-sha256 STILL fails closed even when
    # recalibrate_on_unauthenticated=True is requested.
    wrong_sha = "0" * 64
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        load_calibration(
            str(cache_path),
            recal_key,
            work_dir,
            expected_sha256=wrong_sha,
            recalibrate_on_unauthenticated=True,
        )
    # Pinned failure must NOT delete the cache file either.
    assert cache_path.is_file()

    # Also verify CLI flag validation rejects --recalibrate-on-unauthenticated-cache without --reuse-calibration.
    with pytest.raises(SystemExit):
        audit_bootloader.parse_args([
            "--profile", str(prof_path),
            "--output", str(out_report),
            "--recalibrate-on-unauthenticated-cache",
        ])

    # Docs mention both TARDIGRADE_CALIBRATION_HMAC_KEY_FILE and --recalibrate-on-unauthenticated-cache.
    for doc_rel in ("docs/writing-profiles.md", "docs/performance-tuning.md"):
        doc_text = (REPO_ROOT / doc_rel).read_text(encoding="utf-8")
        assert "TARDIGRADE_CALIBRATION_HMAC_KEY_FILE" in doc_text
        assert "--recalibrate-on-unauthenticated-cache" in doc_text

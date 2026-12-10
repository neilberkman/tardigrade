# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 66 items 232, 233, 281, and 282."""

from __future__ import annotations

import copy
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict

from elftools.elf.elffile import ELFFile
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT, ROOT / "scripts"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from profile_loader import (  # noqa: E402
    ProfileError,
    load_profile,
    load_profile_raw,
    resolve_base_profiles,
)
from tardigrade import cli  # noqa: E402


def _deep_merge(base: Dict[str, Any], overlay: Dict[str, Any]) -> Dict[str, Any]:
    merged = copy.deepcopy(base)
    for k, v in overlay.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = _deep_merge(merged[k], v)
        else:
            merged[k] = copy.deepcopy(v)
    return merged


def _base_profile(
    *,
    platform: str = "platforms/cortex_m4_flash_fast.repl",
    evaluation_mode: Any = "execute",
    include_eval_mode: bool = True,
) -> Dict[str, Any]:
    fs: Dict[str, Any] = {}
    if include_eval_mode:
        fs["evaluation_mode"] = evaluation_mode
    return {
        "schema_version": 1,
        "name": "r66_test",
        "platform": platform,
        "bootloader": {
            "elf": "examples/vulnerable_ota/firmware.elf",
            "entry": 0x10000000,
        },
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20020000},
            "write_granularity": 4,
            "page_size": 0x1000,
            "slots": {
                "exec": {"base": 0x10000000, "size": 0x1000},
                "staging": {"base": 0x10001000, "size": 0x1000},
            },
        },
        "images": {
            "exec": "examples/vulnerable_ota/firmware.bin",
            "staging": "examples/vulnerable_ota/firmware.bin",
        },
        "flash_backend": "faultFlash",
        "success_criteria": {
            "marker_address": 0x20000100,
            "marker_value": 1,
        },
        "fault_sweep": fs,
    }


def _write_profile(tmp_path: Path, data: Dict[str, Any], name: str = "p.yaml") -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def _first_elf_func_symbol(elf_path: Path) -> tuple[str, int]:
    with elf_path.open("rb") as fh:
        symtab = ELFFile(fh).get_section_by_name(".symtab")
        assert symtab is not None
        counts: Dict[str, int] = {}
        addrs: Dict[str, int] = {}
        for sym in symtab.iter_symbols():
            if (
                sym.name
                and sym["st_shndx"] != "SHN_UNDEF"
                and sym["st_info"]["type"] == "STT_FUNC"
                and int(sym["st_value"]) > 0
            ):
                counts[sym.name] = counts.get(sym.name, 0) + 1
                addrs[sym.name] = int(sym["st_value"]) & ~1
        for name, count in counts.items():
            if count == 1:
                return name, addrs[name]
    raise AssertionError(f"no unique function symbol in {elf_path}")


# ---------------------------------------------------------------------------
# Item 232: state_search.shard_partition refuses present empty/falsy values
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_partition", ["", "   ", None, 0, False, "invalid", []])
def test_shard_partition_refuses_present_empty_falsy_or_invalid(
    tmp_path: Path, bad_partition: Any
) -> None:
    """Item 232: present empty/null/0/false/invalid shard_partition raises ProfileError."""
    data = _deep_merge(
        _base_profile(),
        {
            "fault_sweep": {
                "phase2_fault": {
                    "enabled": True,
                    "state_search": {
                        "enabled": True,
                        "shard_count": 3,
                        "shard_index": 1,
                        "shard_partition": bad_partition,
                    },
                }
            }
        },
    )
    p = _write_profile(tmp_path, data)
    for kwargs in (
        {"strict": False},
        {"strict": True},
        {"allow_unknown_keys": True},
    ):
        with pytest.raises(ProfileError, match="state_search.shard_partition"):
            load_profile(p, repo_root=ROOT, **kwargs)


def test_shard_partition_defaults_only_when_absent(tmp_path: Path) -> None:
    """Item 232: absent shard_partition defaults to state_identity; call_context works."""
    data_absent = _deep_merge(
        _base_profile(),
        {
            "fault_sweep": {
                "phase2_fault": {
                    "enabled": True,
                    "state_search": {
                        "enabled": True,
                        "shard_count": 3,
                        "shard_index": 1,
                    },
                }
            }
        },
    )
    loaded = load_profile(_write_profile(tmp_path, data_absent, "a.yaml"), repo_root=ROOT)
    assert loaded.fault_sweep.phase2_fault.state_search.shard_partition == "state_identity"

    data_cc = _deep_merge(
        data_absent,
        {"fault_sweep": {"phase2_fault": {"state_search": {"shard_partition": "Call_Context"}}}},
    )
    loaded_cc = load_profile(_write_profile(tmp_path, data_cc, "b.yaml"), repo_root=ROOT)
    assert loaded_cc.fault_sweep.phase2_fault.state_search.shard_partition == "call_context"


# ---------------------------------------------------------------------------
# Item 233: `tardigrade check` validates profiles without Renode or files
# ---------------------------------------------------------------------------


def test_tardigrade_check_valid_and_invalid_without_renode_or_files(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """Item 233: check exits 0 for valid, 2 for invalid, checks all profiles, writes no files."""
    # Ensure Renode is completely unavailable.
    monkeypatch.setenv("RENODE_TEST", str(tmp_path / "no-such-renode-test"))

    good1 = _write_profile(tmp_path, _base_profile(), "good1.yaml")
    good2_data = _base_profile()
    good2_data["name"] = "r66_test_2"
    good2 = _write_profile(tmp_path, good2_data, "good2.yaml")

    bad_unknown = _write_profile(
        tmp_path,
        _deep_merge(_base_profile(), {"sucess_criteria": {"marker_value": 1}}),
        "bad_unknown.yaml",
    )
    bad_missing_input = _write_profile(
        tmp_path,
        _deep_merge(_base_profile(), {"images": {"staging": "does/not/exist.bin"}}),
        "bad_missing.yaml",
    )
    bad_backend = _write_profile(
        tmp_path,
        _deep_merge(_base_profile(), {"flash_backend": "noSuchPeripheral"}),
        "bad_backend.yaml",
    )

    before_files = set(tmp_path.iterdir())

    # Single valid profile exits 0 and prints OK <name>.
    rc = cli.main(["check", "--profile", str(good1), "--repo-root", str(ROOT)])
    assert rc == 0
    out, err = capsys.readouterr()
    assert out.strip() == "OK r66_test"
    assert err == ""
    assert set(tmp_path.iterdir()) == before_files

    # Invalid profile (unknown key) exits 2 with suggestion on stderr.
    rc = cli.main(["check", "--profile", str(bad_unknown), "--repo-root", str(ROOT)])
    assert rc == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert "sucess_criteria" in err
    assert "success_criteria" in err

    # Pre-Renode runtime input checks also run (missing file, bad flash_backend).
    rc = cli.main(["check", "--profile", str(bad_missing_input), "--repo-root", str(ROOT)])
    assert rc == 2
    assert "does/not/exist.bin" in capsys.readouterr().err

    rc = cli.main(["check", "--profile", str(bad_backend), "--repo-root", str(ROOT)])
    assert rc == 2
    assert "noSuchPeripheral" in capsys.readouterr().err

    # Multiple --profile flags do not short-circuit on failure.
    rc = cli.main([
        "check",
        "--profile", str(good1),
        "--profile", str(bad_unknown),
        "--profile", str(good2),
        "--repo-root", str(ROOT),
    ])
    assert rc == 2
    out, err = capsys.readouterr()
    assert "OK r66_test" in out
    assert "OK r66_test_2" in out
    assert "sucess_criteria" in err
    assert set(tmp_path.iterdir()) == before_files

    # --strict-profile enforces strict rules (e.g. absolute path refusal).
    abs_img_data = _base_profile()
    abs_img_data["images"]["staging"] = str((ROOT / "examples/vulnerable_ota/firmware.bin").resolve())
    abs_img = _write_profile(tmp_path, abs_img_data, "abs_img.yaml")
    assert cli.main(["check", "--profile", str(abs_img), "--repo-root", str(ROOT)]) == 0
    capsys.readouterr()
    assert cli.main(["check", "--profile", str(abs_img), "--strict-profile", "--repo-root", str(ROOT)]) == 2
    assert "relative" in capsys.readouterr().err.lower()


def test_yaml_syntax_error_is_a_profile_error_naming_file_line_and_column(
    tmp_path: Path,
) -> None:
    """The loader reports unparseable YAML as ProfileError, for a profile and for its base."""
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema_version: 1\nname: [unclosed\n", encoding="utf-8")

    with pytest.raises(ProfileError) as exc_info:
        load_profile(bad, repo_root=ROOT)
    message = str(exc_info.value)
    assert message.startswith(f"{bad}: YAML syntax error at line 3, column 1: ")
    assert "\n" not in message

    with pytest.raises(ProfileError, match="YAML syntax error at line 3, column 1"):
        load_profile_raw(bad)
    with pytest.raises(ProfileError, match="YAML syntax error at line 3, column 1"):
        resolve_base_profiles(bad, repo_root=ROOT)

    child = _write_profile(
        tmp_path, _deep_merge(_base_profile(), {"base_profile": "bad.yaml"}), "child.yaml"
    )
    with pytest.raises(ProfileError) as base_exc:
        load_profile(child, repo_root=ROOT)
    assert str(base_exc.value).startswith(
        f"{bad.resolve()}: YAML syntax error at line 3, column 1: "
    )


def test_tardigrade_check_reports_yaml_syntax_error_and_checks_remaining_profiles(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """check prints one PROFILE ERROR line for unparseable YAML, continues, and exits 2."""
    monkeypatch.setenv("RENODE_TEST", str(tmp_path / "no-such-renode-test"))
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema_version: 1\nname: [unclosed\n", encoding="utf-8")
    good = _write_profile(tmp_path, _base_profile(), "good.yaml")

    rc = cli.main([
        "check",
        "--profile", str(bad),
        "--profile", str(good),
        "--repo-root", str(ROOT),
    ])

    out, err = capsys.readouterr()
    assert rc == 2
    assert out.strip() == "OK r66_test"
    err_lines = err.splitlines()
    assert len(err_lines) == 1
    assert err_lines[0].startswith(f"PROFILE ERROR ({bad}): ")
    assert "YAML syntax error at line 3, column 1" in err_lines[0]


def test_audit_reports_yaml_syntax_error_as_profile_error(tmp_path: Path) -> None:
    """audit exits with the profile-error status and one PROFILE ERROR line, before any run."""
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema_version: 1\nname: [unclosed\n", encoding="utf-8")
    env = dict(os.environ)
    env["RENODE_TEST"] = str(tmp_path / "no-such-renode-test")
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "audit_bootloader.py"),
            "--profile", str(bad),
            "--output", str(tmp_path / "report.json"),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
        timeout=120,
    )

    assert proc.returncode == 2, proc.stderr
    err_lines = proc.stderr.splitlines()
    assert len(err_lines) == 1, proc.stderr
    assert err_lines[0].startswith(f"PROFILE ERROR: {bad}: YAML syntax error at line 3, column 1: ")
    assert not (tmp_path / "report.json").exists()


def test_tardigrade_check_is_documented() -> None:
    """Item 233: installed-command.md and writing-profiles.md document tardigrade check."""
    assert "tardigrade check" in (ROOT / "docs/installed-command.md").read_text(encoding="utf-8")
    assert "tardigrade check" in (ROOT / "docs/writing-profiles.md").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Item 281: invariant_config key table, atomic_state_groups,
# monotonic_state_fields, and writeback.barriers[]
# ---------------------------------------------------------------------------


def test_invariant_config_rejects_unknown_keys_without_providers_and_allows_with_providers(
    tmp_path: Path,
) -> None:
    """Item 281: unknown invariant_config keys refused by default; custom providers still allowed."""
    bad = _write_profile(
        tmp_path,
        _deep_merge(_base_profile(), {"invariant_config": {"zz_unknown_probe": 1}}),
        "bad_inv.yaml",
    )
    with pytest.raises(ProfileError, match="invariant_config: unknown field"):
        load_profile(bad, repo_root=ROOT)
    with pytest.raises(ProfileError, match="invariant_config: unknown field"):
        load_profile(bad, strict=True, repo_root=ROOT)

    # Typo suggests built-in key.
    typo = _write_profile(
        tmp_path,
        _deep_merge(_base_profile(), {"invariant_config": {"atomic_state_group": []}}),
        "typo_inv.yaml",
    )
    with pytest.raises(ProfileError, match="atomic_state_groups"):
        load_profile(typo, repo_root=ROOT)

    # With invariant_providers, custom provider keys remain accepted.
    prov_file = tmp_path / "custom_provider.py"
    prov_file.write_text("INVARIANTS = {}\n", encoding="utf-8")
    with_prov = _write_profile(
        tmp_path,
        _deep_merge(
            _base_profile(),
            {
                "invariant_providers": [str(prov_file)],
                "invariant_config": {"custom_provider_key": 42},
            },
        ),
        "with_prov.yaml",
    )
    loaded = load_profile(with_prov, repo_root=ROOT)
    assert loaded.invariant_config["custom_provider_key"] == 42


def test_reference_state_atomicity_listed_without_config_is_rejected(
    tmp_path: Path,
) -> None:
    """The loader refuses reference_state_atomicity listed without its invariant_config mapping."""
    listed_only = _write_profile(
        tmp_path,
        _deep_merge(_base_profile(), {"invariants": ["reference_state_atomicity"]}),
        "listed_only.yaml",
    )
    with pytest.raises(
        ProfileError,
        match=(
            "invariants includes reference_state_atomicity but "
            "invariant_config.reference_state_atomicity is missing"
        ),
    ):
        load_profile(listed_only, repo_root=ROOT)

    # A sibling invariant's block does not stand in for the missing one.
    other_block = _write_profile(
        tmp_path,
        _deep_merge(
            _base_profile(),
            {
                "invariants": ["reference_state_atomicity"],
                "invariant_config": {"persistent_state_fail_closed": {}},
            },
        ),
        "other_block.yaml",
    )
    with pytest.raises(
        ProfileError, match="invariant_config.reference_state_atomicity is missing"
    ):
        load_profile(other_block, repo_root=ROOT)

    # An empty mapping is a complete configuration: every leaf is judged with
    # the default rules, so the listing loads.
    configured = _write_profile(
        tmp_path,
        _deep_merge(
            _base_profile(),
            {
                "invariants": ["reference_state_atomicity"],
                "invariant_config": {"reference_state_atomicity": {}},
            },
        ),
        "configured.yaml",
    )
    loaded = load_profile(configured, repo_root=ROOT)
    assert loaded.invariants == ["reference_state_atomicity"]
    assert loaded.invariant_config["reference_state_atomicity"] == {}


def test_atomic_state_groups_and_monotonic_state_fields_validation(
    tmp_path: Path,
) -> None:
    """Item 281: shape validation and required config when listed in invariants."""
    # Listing atomic_state_groups without config fails.
    no_asg = _write_profile(
        tmp_path,
        _deep_merge(_base_profile(), {"invariants": ["atomic_state_groups"]}),
        "no_asg.yaml",
    )
    with pytest.raises(ProfileError, match="invariant_config.atomic_state_groups is missing"):
        load_profile(no_asg, repo_root=ROOT)

    # Listing monotonic_state_fields without config fails.
    no_msf = _write_profile(
        tmp_path,
        _deep_merge(_base_profile(), {"invariants": ["monotonic_state_fields"]}),
        "no_msf.yaml",
    )
    with pytest.raises(ProfileError, match="invariant_config.monotonic_state_fields is missing"):
        load_profile(no_msf, repo_root=ROOT)

    # Malformed atomic_state_groups shapes fail at load time.
    for idx, bad_asg in enumerate([
        [],
        [{"name": "g", "members": [{"path": "a", "before": 0, "after": 1}]}],  # <2 members
        [{"name": "g", "bad_key": 1, "members": [
            {"path": "a", "before": 0, "after": 1},
            {"path": "b", "before": 0, "after": 1},
        ]}],
        [{"name": "g", "members": [
            {"path": "a", "before": 1, "after": 1},
            {"path": "b", "before": 0, "after": 1},
        ]}],
    ]):
        p = _write_profile(
            tmp_path,
            _deep_merge(
                _base_profile(),
                {
                    "invariants": ["atomic_state_groups"],
                    "invariant_config": {"atomic_state_groups": bad_asg},
                },
            ),
            f"bad_asg_{idx}.yaml",
        )
        with pytest.raises(ProfileError):
            load_profile(p, repo_root=ROOT)

    # Valid atomic_state_groups loads.
    good_asg = _write_profile(
        tmp_path,
        _deep_merge(
            _base_profile(),
            {
                "invariants": ["atomic_state_groups"],
                "invariant_config": {
                    "atomic_state_groups": [
                        {
                            "name": "header_pair",
                            "members": [
                                {"path": "a.magic", "before": 1, "after": 2},
                                {"path": "a.ver", "before": 1, "after": 2},
                            ],
                        }
                    ]
                },
            },
        ),
        "good_asg.yaml",
    )
    assert load_profile(good_asg, repo_root=ROOT).invariants == ["atomic_state_groups"]

    # Malformed monotonic_state_fields shapes fail at load time.
    for idx, bad_msf in enumerate([
        {"directon": "nonincreasing", "paths": ["a.counter"]},
        {"zz_unknown_probe": 1},
        {"direction": "nondecreasing"},
        {"paths": []},
        [{"path": "a.counter", "bad": 1}],
    ]):
        p = _write_profile(
            tmp_path,
            _deep_merge(
                _base_profile(),
                {
                    "invariants": ["monotonic_state_fields"],
                    "invariant_config": {"monotonic_state_fields": bad_msf},
                },
            ),
            f"bad_msf_{idx}.yaml",
        )
        with pytest.raises(ProfileError):
            load_profile(p, repo_root=ROOT)

    # All three valid monotonic_state_fields shapes load cleanly.
    for idx, good_msf in enumerate([
        ["a.counter", {"path": "b.counter", "direction": "nonincreasing"}],
        {"direction": "nondecreasing", "paths": ["a.counter"]},
        {"a.counter": "nondecreasing", "b.counter": "nonincreasing"},
    ]):
        p = _write_profile(
            tmp_path,
            _deep_merge(
                _base_profile(),
                {
                    "invariants": ["monotonic_state_fields"],
                    "invariant_config": {"monotonic_state_fields": good_msf},
                },
            ),
            f"good_msf_{idx}.yaml",
        )
        assert load_profile(p, repo_root=ROOT).invariants == ["monotonic_state_fields"]


def test_writeback_barriers_validation_and_symbol_resolution(tmp_path: Path) -> None:
    """Item 281: writeback.barriers[] validates {address}|{symbol} and resolves symbols via ELF."""
    elf_path = ROOT / "examples/vulnerable_ota/firmware.elf"
    sym_name, sym_addr = _first_elf_func_symbol(elf_path)

    # Valid address and symbol barriers resolve and emit hex addresses in robot_vars.
    valid = _write_profile(
        tmp_path,
        _deep_merge(
            _base_profile(),
            {
                "fault_sweep": {
                    "durability_model": "writeback",
                    "writeback": {
                        "barriers": [
                            {"address": 0x10000100},
                            {"symbol": sym_name},
                        ]
                    },
                }
            },
        ),
        "wb_valid.yaml",
    )
    loaded = load_profile(valid, repo_root=ROOT)
    assert loaded.fault_sweep.writeback is not None
    assert loaded.fault_sweep.writeback.barriers == [
        {"address": 0x10000100},
        {"symbol": sym_name, "address": sym_addr},
    ]
    rv = loaded.robot_vars(ROOT)
    assert f"WRITEBACK_BARRIERS:0x10000100,0x{sym_addr:X}" in rv

    # Invalid barrier shapes and unknown symbols raise ProfileError.
    for idx, bad_barriers in enumerate([
        [{"zz_unknown_probe": 1}],
        [{}],
        [{"address": 0x1000, "symbol": sym_name}],
        [{"address": -4}],
        [{"symbol": "definitely_nonexistent_barrier_symbol_xyz"}],
        "not_a_list",
    ]):
        p = _write_profile(
            tmp_path,
            _deep_merge(
                _base_profile(),
                {
                    "fault_sweep": {
                        "durability_model": "writeback",
                        "writeback": {"barriers": bad_barriers},
                    }
                },
            ),
            f"wb_bad_{idx}.yaml",
        )
        with pytest.raises(ProfileError, match="writeback.barriers"):
            load_profile(p, repo_root=ROOT)


# ---------------------------------------------------------------------------
# Item 282: fault_sweep.evaluation_mode validation & single-parse consistency
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_mode", ["banana", "exec", "", "  ", None, 0, True, [1], {}])
def test_evaluation_mode_refuses_unknown_or_invalid_values(
    tmp_path: Path, bad_mode: Any
) -> None:
    """Item 282: invalid evaluation_mode raises ProfileError in all load modes."""
    p = _write_profile(tmp_path, _base_profile(evaluation_mode=bad_mode))
    for kwargs in ({"strict": False}, {"strict": True}, {"allow_unknown_keys": True}):
        with pytest.raises(ProfileError, match="fault_sweep.evaluation_mode"):
            load_profile(p, repo_root=ROOT, **kwargs)


def test_evaluation_mode_case_normalization_and_platform_checks(tmp_path: Path) -> None:
    """Item 282: Execute/State normalize consistently and cannot bypass platform/slot checks."""
    # Case normalization on executable platform.
    p_exec = _write_profile(tmp_path, _base_profile(evaluation_mode="Execute"), "exec.yaml")
    assert load_profile(p_exec, repo_root=ROOT).fault_sweep.evaluation_mode == "execute"

    p_state = _write_profile(tmp_path, _base_profile(evaluation_mode="State"), "state.yaml")
    assert load_profile(p_state, repo_root=ROOT).fault_sweep.evaluation_mode == "state"

    # "Execute" on NVMemory platform is refused (cannot bypass == "execute").
    nvm_base = _base_profile(platform="platforms/cortex_m0_nvm.repl", evaluation_mode="Execute")
    nvm_base["flash_backend"] = "nvm"
    p_nvm_exec = _write_profile(tmp_path, nvm_base, "nvm_exec.yaml")
    with pytest.raises(ProfileError, match="incompatible with NVMemory"):
        load_profile(p_nvm_exec, repo_root=ROOT)

    # "State" with >2 slots is refused (cannot bypass == "state").
    multi_slot = _deep_merge(
        _base_profile(evaluation_mode="State"),
        {"memory": {"slots": {"tertiary": {"base": 0x10002000, "size": 0x1000}}}},
    )
    p_multi = _write_profile(tmp_path, multi_slot, "multi_state.yaml")
    with pytest.raises(ProfileError, match="multi-slot"):
        load_profile(p_multi, repo_root=ROOT)


@pytest.mark.parametrize(
    "execute_only_overlay",
    [
        {"fault_sweep": {"durability_model": "writeback"}},
        {"fault_sweep": {"recovery_coverage": {"enabled": True, "functions": ["Reset_Handler"]}}},
        {"fault_sweep": {"recovery_tracking_start_address": 0x10000100}},
        {"fault_sweep": {"phase2_fault": {"enabled": True, "state_search": {"enabled": True}}}},
        {"fault_sweep": {"marginal_operations": {"enabled": True, "window_us": 100.0, "bit_fraction": 0.25}}},
        {"fault_sweep": {"phase2_fault": {"enabled": True, "chains": [["w[0]", "w[1]"]]}}},
        {"fault_sweep": {"calibration_stop": {"address": 0x10000100}}},
        {"success_criteria": {"approved_image_running": {"slot": "exec", "images": ["exec"]}}},
        {"success_criteria": {"terminal_after_reset": True}},
        {"success_criteria": {"allow_fault_after_success": True}},
    ],
)
def test_execute_only_keys_consistent_across_omitted_execute_and_state(
    tmp_path: Path, execute_only_overlay: Dict[str, Any]
) -> None:
    """Item 282: all 10 execute-only keys behave consistently for omitted, execute/Execute, and state/State."""
    # On executable platform: omitted, execute, and Execute ALL resolve to execute and load.
    for tag, mode_kw in [
        ("omitted", {"include_eval_mode": False}),
        ("execute", {"evaluation_mode": "execute"}),
        ("Execute", {"evaluation_mode": "Execute"}),
    ]:
        data = _deep_merge(_base_profile(**mode_kw), execute_only_overlay)
        loaded = load_profile(_write_profile(tmp_path, data, f"ok_{tag}.yaml"), repo_root=ROOT)
        assert loaded.fault_sweep.evaluation_mode == "execute"

    # On executable platform with state / State: ALL 10 are refused.
    for tag, mode_val in [("state", "state"), ("State", "State")]:
        data = _deep_merge(_base_profile(evaluation_mode=mode_val), execute_only_overlay)
        with pytest.raises(ProfileError):
            load_profile(_write_profile(tmp_path, data, f"fail_execplat_{tag}.yaml"), repo_root=ROOT)

    # On pure-NVMemory platform (omitted defaults to state): ALL 10 are refused!
    nvm_omitted = _base_profile(
        platform="platforms/cortex_m0_nvm.repl", include_eval_mode=False
    )
    nvm_omitted["flash_backend"] = "nvm"
    data_nvm = _deep_merge(nvm_omitted, execute_only_overlay)
    with pytest.raises(ProfileError):
        load_profile(_write_profile(tmp_path, data_nvm, "fail_nvm_omitted.yaml"), repo_root=ROOT)

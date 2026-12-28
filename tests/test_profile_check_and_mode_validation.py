# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Acceptance tests for Round 66 items 232, 233, 281, and 282."""

from __future__ import annotations

import copy
import hashlib
import json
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


@pytest.mark.parametrize('source_kind', ['unreadable', 'stripped'])
@pytest.mark.parametrize('feature', ['hash_bypass', 'instruction_skip'])
def test_check_refuses_unusable_elf_for_configured_symbol(tmp_path, capsys, source_kind, feature):
    from tests.test_resolve_symbol import _write_minimal_elf32
    import struct

    elf = tmp_path / 'symbols.elf'
    if source_kind == 'unreadable':
        elf.write_bytes(b'not an ELF')
    else:
        _write_minimal_elf32(elf, [])
        data = bytearray(elf.read_bytes())
        section_headers = struct.unpack_from('<I', data, 32)[0]
        struct.pack_into('<I', data, section_headers + 3 * 40 + 4, 1)
        elf.write_bytes(data)
    raw = _base_profile()
    if feature == 'hash_bypass':
        raw['symbols_elf'] = str(elf)
        raw['fault_sweep']['sweep_hash_bypass_symbols'] = ['requested_function']
    else:
        raw['bootloader']['elf'] = str(elf)
        raw['fault_sweep']['fault_types'] = ['instruction_skip']
        raw['fault_sweep']['instruction_skip_config'] = {
            'target_addresses': [{'symbol': 'requested_function'}]}

    profile = tmp_path / 'profile.yaml'
    profile.write_text(yaml.safe_dump(raw))
    assert cli.main(['check', '--profile', str(profile), '--repo-root', str(ROOT)]) == 2
    error = capsys.readouterr().err
    assert str(elf) in error
    assert 'requested_function' in error

@pytest.mark.parametrize('kind', ['unreadable', 'stripped'])
def test_declared_symbols_elf_is_validated_without_a_configured_name(tmp_path, capsys, kind):
    from tests.test_resolve_symbol import _write_minimal_elf32, _strip_symbol_table
    elf = tmp_path / 'symbols.elf'
    if kind == 'stripped':
        _strip_symbol_table(_write_minimal_elf32(elf, []))
    else:
        elf.write_bytes(b'invalid ELF')
    raw = _base_profile()
    raw['symbols_elf'] = str(elf)
    profile = _write_profile(tmp_path, raw)
    assert cli.main(['check', '--profile', str(profile), '--repo-root', str(ROOT)]) == 2
    assert str(elf) in capsys.readouterr().err


def test_symbol_free_bootloader_loads_without_a_symbol_request(tmp_path):
    from tests.test_resolve_symbol import _write_minimal_elf32, _strip_symbol_table
    raw = _base_profile()
    raw['bootloader']['elf'] = str(_strip_symbol_table(_write_minimal_elf32(tmp_path / 'boot.elf', [])))
    assert load_profile(_write_profile(tmp_path, raw), repo_root=ROOT).symbols_elf is None


@pytest.mark.parametrize('feature', ['sweep_hash_bypass_symbols', 'firmware_reset_symbol'])
def test_symbol_free_bootloader_refuses_a_configured_name(tmp_path, capsys, feature):
    from tests.test_resolve_symbol import _write_minimal_elf32, _strip_symbol_table
    raw = _base_profile()
    boot = _strip_symbol_table(_write_minimal_elf32(tmp_path / 'boot.elf', []))
    raw['bootloader']['elf'] = str(boot)
    raw['fault_sweep'][feature] = ['handler_alpha'] if feature.endswith('symbols') else 'handler_alpha'
    assert cli.main(['check', '--profile', str(_write_profile(tmp_path, raw)), '--repo-root', str(ROOT)]) == 2
    error = capsys.readouterr().err
    assert str(boot) in error and 'handler_alpha' in error


@pytest.mark.parametrize('names', [['handler_alpha', 'absent'], ['absent']])
def test_hash_bypass_refuses_any_missing_name_before_a_run(tmp_path, capsys, names):
    from tests.test_resolve_symbol import _write_minimal_elf32, _test_symbols
    raw = _base_profile()
    boot = _write_minimal_elf32(tmp_path / 'boot.elf', _test_symbols())
    symbols = _write_minimal_elf32(tmp_path / 'symbols.elf', [])
    raw['bootloader']['elf'], raw['symbols_elf'] = str(boot), str(symbols)
    raw['fault_sweep']['sweep_hash_bypass_symbols'] = names
    assert cli.main(['check', '--profile', str(_write_profile(tmp_path, raw)), '--repo-root', str(ROOT)]) == 2
    error = capsys.readouterr().err
    assert all(value in error for value in ('absent', str(boot), str(symbols)))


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


@pytest.mark.parametrize("multi_component", [False, True])
@pytest.mark.parametrize("evaluation_mode", ["state", "execute"])
def test_audit_check_only_runs_host_planning_for_each_component(tmp_path, multi_component, evaluation_mode):
    data = _base_profile(evaluation_mode=evaluation_mode)
    if evaluation_mode == "state":
        data["platform"] = "platforms/cortex_m0_nvm.repl"
        data["flash_backend"] = "nvm_ctrl"
    data["fault_sweep"].update(max_writes=4, sweep_strategy="heuristic")
    if multi_component:
        first = {key: copy.deepcopy(data[key]) for key in
                 ("name", "platform", "flash_backend", "bootloader", "memory", "images", "success_criteria", "fault_sweep")}
        first["name"] = "primary"
        second = copy.deepcopy(first)
        second["name"] = "secondary"
        data["multi_component"] = {"components": [first, second]}
    profile = _write_profile(tmp_path, data)
    result = subprocess.run(_check_only_command(profile, "--renode-test", "absent-runner"),
                            cwd=ROOT, capture_output=True, text=True)
    if evaluation_mode == "execute" and not multi_component:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode == 2
        assert "heuristic sweep requested" in result.stderr
        assert "did not supply an address-bearing calibration write trace" in result.stderr


def test_audit_check_only_checks_zero_point_plans_without_calibration(tmp_path):
    data = _base_profile()
    data["fault_sweep"].update(max_writes=0, require_planned_points_per_kind=True)
    profile = _write_profile(tmp_path, data)
    result = subprocess.run(_check_only_command(profile, "--renode-test", "absent-runner"),
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 2
    assert "requested fault kind(s) yielded zero planned points" in result.stderr


def _runtime_observation_profile():
    data = yaml.safe_load((ROOT / "examples/phase2_mram_parity/profile_followup.yaml").read_text())
    data["fault_sweep"]["phase2_fault"] = {"enabled": False}
    data["fault_sweep"]["mram_torn_word"] = "half"
    return data


@pytest.mark.parametrize("setting,source", [
    ("metadata_delta", "profile"), ("metadata_delta", "command"),
    ("confirm_cycle", "profile"), ("confirm_cycle", "command"),
    ("function_return_probes", "command"),
    ("write_granularity", "profile"), ("write_granularity", "command"),
])
def test_check_only_refuses_runtime_observations_in_state_mode(tmp_path, setting, source):
    data = _runtime_observation_profile()
    if setting == "write_granularity":
        data["memory"][setting] = 16
    elif setting == "metadata_delta":
        data["fault_sweep"][setting] = {"fields": [
            {"address": 0x10100100, "name": "boot_count", "min_delta": 1},
        ]}
    elif setting == "confirm_cycle":
        data["fault_sweep"][setting] = {"enabled": True, "confirm_function": "0x10000000", "max_points": 1}
    else:
        symbol, _ = _first_elf_func_symbol(ROOT / data["bootloader"]["elf"])
        data["fault_sweep"][setting] = [{"symbol": symbol, "label": "effect"}]
    options = []
    if source == "profile":
        data["fault_sweep"]["evaluation_mode"] = "state"
    else:
        options = ["--evaluation-mode", "state"]
    profile = _write_profile(tmp_path, data)
    result = subprocess.run(_check_only_command(profile, *options),
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 2, result.stdout + result.stderr
    assert setting in result.stderr
    assert "state" in result.stderr
    supported = subprocess.run(_check_only_command(profile, "--evaluation-mode", "execute"),
                               cwd=ROOT, capture_output=True, text=True)
    assert supported.returncode == 0, supported.stdout + supported.stderr


@pytest.mark.parametrize("path", [
    "phase2_fault", "hook_fault", "confirm_cycle", "metadata_fault", "multi_fault",
    "marginal_operations", "instruction_skip", "read_bit_flip", "reset_at_time",
    "timed_bit_corruption", "nvs_corruption",
])
def test_check_only_refuses_paths_without_metadata_delta_observations(tmp_path, path):
    data = _runtime_observation_profile()
    fs = data["fault_sweep"]
    fs["metadata_delta"] = {"fields": [
        {"address": 0x10100100, "name": "boot_count", "min_delta": 1},
    ]}
    if path in {"instruction_skip", "read_bit_flip", "reset_at_time", "timed_bit_corruption", "nvs_corruption"}:
        fs["fault_types"] = [path]
        if path == "instruction_skip":
            fs["instruction_skip_config"] = {"target_addresses": [{"start": 0x10000000, "end": 0x10000002}]}
        elif path == "nvs_corruption":
            data["memory"]["slots"]["exec"]["size"] = 0x1000
            data["memory"]["slots"]["staging"] = {"base": 0x10101000, "size": 0x1000}
            data["nvs_region"] = {"address": 0x10103000, "size": 0x100}
            fs["nvs_corruption"] = {"enabled": True}
        elif path == "timed_bit_corruption":
            fs["timed_bit_corruption_config"] = {"pairs": [
                {"trigger": {"address": 0x10000000}, "corrupt_address": 0x10100100},
            ]}
    elif path == "phase2_fault":
        fs[path] = yaml.safe_load((ROOT / "examples/phase2_mram_parity/profile_followup.yaml").read_text())["fault_sweep"][path]
    elif path == "confirm_cycle":
        fs[path] = {"enabled": True, "confirm_function": "0x10000000", "max_points": 1}
    elif path == "marginal_operations":
        del fs["mram_torn_word"]
        fs[path] = {"enabled": True, "window_us": 1, "bit_fraction": 0.5, "direction": "erased"}
    else:
        fs[path] = {"enabled": True}
    result = subprocess.run(_check_only_command(_write_profile(tmp_path, data)),
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 2, result.stdout + result.stderr
    assert "metadata_delta" in result.stderr
    assert path in result.stderr


def test_check_only_refuses_confirm_cycle_on_slow_backend(tmp_path):
    data = _runtime_observation_profile()
    data["platform"] = "platforms/cortex_m0_hybrid_nvm.repl"
    data["flash_backend"] = "nvm_ctrl"
    del data["fault_sweep"]["mram_torn_word"]
    data["fault_sweep"]["confirm_cycle"] = {"enabled": True, "confirm_function": "0x10000000", "max_points": 1}
    result = subprocess.run(_check_only_command(_write_profile(tmp_path, data)),
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 2, result.stdout + result.stderr
    assert "confirm_cycle" in result.stderr
    assert "nvm_ctrl" in result.stderr


def _check_only_command(profile, *options):
    return [sys.executable, "-m", "tardigrade.cli", "audit", "--profile", str(profile),
            "--repo-root", str(ROOT), "--check-only", *map(str, options)]


@pytest.mark.parametrize("refusal", ["load", "mode", "preflight", None])
def test_audit_check_only_uses_effective_inputs_and_writes_nothing(tmp_path, refusal):
    data = _base_profile()
    options = []
    expected = None
    if refusal == "load":
        data["unexpected_key"] = True
        expected = "unexpected_key"
    elif refusal == "mode":
        data["boot_registers"] = [{"address": 0xE000ED94, "name": "MPU_CTRL"}]
        data["invariants"] = ["boot_registers_match"]
        data["success_criteria"]["boot_register_values"] = {"MPU_CTRL": 0}
        options = ["--evaluation-mode", "state"]
        expected = "boot_register_values requires evaluation_mode"
    elif refusal == "preflight":
        data["images"]["staging"] = "missing-input.bin"
        expected = "missing-input.bin"
    profile = _write_profile(tmp_path, data)
    for name in ("cache", "sessions", "temp", "home"):
        (tmp_path / name).mkdir()
    output = tmp_path / "report.json"
    output.write_text("existing report\n", encoding="utf-8")
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(tmp_path / "temp"),
           "HOME": str(tmp_path / "home"), "XDG_CACHE_HOME": str(tmp_path / "cache")}
    def listing():
        return {str(p.relative_to(tmp_path)): p.read_bytes() if p.is_file() else None
                for p in tmp_path.rglob("*")}
    before = listing()
    import tempfile
    # Audit hooks observe creation attempts even when a directory is removed
    # before the command exits. Use the real system temporary directory.
    bootstrap = (
        "import runpy, sys, tempfile; "
        "tempfile.tempdir = sys.argv.pop(1); "
        "sys.addaudithook(lambda event, args: "
        "(_ for _ in ()).throw(AssertionError('temporary artifact: ' + str(args))) "
        "if event in ('tempfile.mkdtemp', 'tempfile.mkstemp') else None); "
        "sys.argv = ['tardigrade.cli'] + sys.argv[1:]; "
        "runpy.run_module('tardigrade.cli', run_name='__main__')"
    )
    command = _check_only_command(
        profile, "--output", output, "--renode-test", tmp_path / "absent-runner",
        "--keep-run-artifacts", "--results-dir", tmp_path / "sessions",
        "--peripheral-cache-dir", tmp_path / "cache", *options,
    )
    def run(arguments):
        return subprocess.run([sys.executable, "-c", bootstrap, tempfile.gettempdir(), *arguments],
                              cwd=ROOT, env=env, capture_output=True, text=True)
    result = run(command[3:])
    if refusal in (None, "load", "preflight"):
        checked = run(["check", "--profile", str(profile), "--repo-root", str(ROOT)])
        assert checked.returncode == (2 if expected else 0), checked.stderr
        assert "temporary artifact:" not in checked.stderr
    assert listing() == before
    assert result.returncode == (2 if expected else 0), result.stderr
    if expected:
        assert expected in result.stderr
        assert result.stdout == ""
    else:
        assert result.stdout == "OK r66_test\n"
        assert result.stderr == ""


def test_audit_check_only_needs_no_output_or_runner(tmp_path):
    profile = _write_profile(tmp_path, _base_profile())
    result = subprocess.run(_check_only_command(profile, "--renode-test", "absent-runner"),
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "OK r66_test\n"


def test_check_refuses_indistinguishable_allowed_images_like_audit(tmp_path):
    data = _base_profile()
    data["success_criteria"]["image_hash"] = True
    data["success_criteria"]["allowed_images"] = ["exec", "staging"]
    profile = _write_profile(tmp_path, data)
    for command in ([sys.executable, "-m", "tardigrade.cli", "check", "--profile", str(profile),
                     "--repo-root", str(ROOT)], _check_only_command(profile)):
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
        assert result.returncode == 2, result.stderr
        assert "indistinguishable image content" in result.stderr


@pytest.mark.parametrize("run_kind", ["initial_states", "selected_state", "multiple_profiles", "plan_only", "replay_only"])
def test_audit_check_only_validates_campaigns_without_creating_sessions(tmp_path, run_kind):
    data = _base_profile()
    options = []
    if run_kind in ("initial_states", "selected_state"):
        data["initial_states"] = [{"name": "ready", "pre_boot_state": []},
                                  {"name": "pending", "pre_boot_state": []}]
        if run_kind == "selected_state":
            options = ["--initial-state", "ready"]
    if run_kind in ("plan_only", "replay_only"):
        data["fault_sweep"]["phase2_fault"] = {"enabled": True, "state_search": {"enabled": True}}
        options = ["--plan-only" if run_kind == "plan_only" else "--replay-only"]
    profile = _write_profile(tmp_path, data)
    if run_kind == "multiple_profiles":
        second_data = _base_profile()
        second_data["name"] = "second"
        second = _write_profile(tmp_path, second_data, "second.yaml")
        options = ["--profile", second, "--output-dir", tmp_path / "outputs"]
    before = set(tmp_path.rglob("*"))
    result = subprocess.run(_check_only_command(profile, "--renode-test", "absent-runner", *options),
                            cwd=ROOT, capture_output=True, text=True)
    assert set(tmp_path.rglob("*")) == before
    if run_kind == "replay_only":
        assert result.returncode == 2
        assert "replay_only requires corpus.path or --corpus" in result.stderr
    else:
        assert result.returncode == 0, result.stderr
        assert len(result.stdout.splitlines()) == 1


_SEARCH_PROFILE = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"


def _assert_preparation_refusal(tmp_path, profile, status, message, *options,
                                root=ROOT, audit_only=False, runner="absent-runner"):
    output = tmp_path / "report.json"
    commands = [["audit", "--output", output], ["audit", "--check-only", "--output", output]]
    if not audit_only:
        commands.append(["check"])
    label = {2: "PROFILE ERROR", 3: "INFRASTRUCTURE FAILURE"}[status]
    results = []
    for command in commands:
        args = [*command, "--repo-root", root, "--profile", profile, *options]
        result = subprocess.run(
            [sys.executable, "-m", "tardigrade.cli", *map(str, args)],
            cwd=ROOT, env={**os.environ, "RENODE_TEST": runner}, capture_output=True, text=True,
        )
        results.append((command, result))
    for command, result in results:
        prefix = f"{label} ({profile})" if command[0] == "check" else label
        assert result.returncode == status, (command, result.stderr)
        assert f"{prefix}: {message}" in result.stderr, (command, result.stderr)
        assert not output.exists()


@pytest.mark.parametrize("asset", ["escape", "directory", "missing"])
def test_strict_asset_refusal_is_a_profile_error(tmp_path, asset):
    root = tmp_path / "project"
    root.mkdir()
    target = root / "device.cs"
    if asset == "escape":
        outside = tmp_path / "outside.cs"
        outside.touch()
        target.symlink_to(outside)
        message = "strict profile asset escapes repository root: extra_peripherals[0]=device.cs"
    elif asset == "directory":
        target.mkdir()
        message = "strict profile asset is not a file: extra_peripherals[0]=device.cs"
    else:
        message = "[Errno 2] No such file or directory"
    data = load_profile_raw(_SEARCH_PROFILE)
    data["extra_peripherals"] = [target.name]
    profile = _write_profile(root, data)
    _assert_preparation_refusal(tmp_path, profile, 2, message, "--strict-profile", root=root)


@pytest.mark.parametrize("invalid", ["directory", "encoding"])
def test_unreadable_profile_is_a_profile_error(tmp_path, invalid):
    profile = tmp_path / "profile.yaml"
    if invalid == "directory":
        profile.mkdir()
        message = "[Errno 21] Is a directory"
    else:
        profile.write_bytes(b"\xff" + _SEARCH_PROFILE.read_bytes())
        message = "'utf-8' codec can't decode byte"
    _assert_preparation_refusal(tmp_path, profile, 2, message)


@pytest.mark.parametrize("options", [(), ("--no-assert-verdict",)], ids=["assert", "no_assert"])
def test_compiled_map_mismatch_is_a_profile_error_only_when_checking(tmp_path, options):
    data = load_profile_raw(
        ROOT / "profiles/mcuboot_head_move_nrf52_seccounter_downgrade_rc_injection.yaml"
    )
    data["memory"]["slots"] = {
        "exec": {"base": 0xC000, "size": 0x6E000},
        "staging": {"base": 0x7A000, "size": 0x6E000},
    }
    profile = _write_profile(tmp_path, data)
    output = tmp_path / "report.json"
    message = "geometry preflight mismatch: compiled flash map does not match declared slot layout"
    audit = [sys.executable, "-m", "tardigrade.cli", "audit", "--profile", str(profile),
             "--repo-root", str(ROOT), "--output", str(output), "--renode-test", "/usr/bin/true", *options]
    result = subprocess.run(audit, cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == (0 if options else 1), result.stderr
    assert json.loads(output.read_text())["summary"]["geometry_preflight"]["status"] == "mismatch"
    output.unlink()
    for command in ([sys.executable, "-m", "tardigrade.cli", "check", "--profile", str(profile),
                     "--repo-root", str(ROOT)], audit + ["--check-only"]):
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
        assert result.returncode == 2, result.stderr
        assert result.stderr.startswith("PROFILE ERROR") and message in result.stderr
        assert not result.stdout
        assert not output.exists()


def test_security_counter_rc_profile_passes_compiled_layout_check():
    profile = ROOT / "profiles/mcuboot_head_move_nrf52_seccounter_downgrade_rc_injection.yaml"
    result = subprocess.run(
        [sys.executable, "-m", "tardigrade.cli", "check", "--profile", str(profile),
         "--repo-root", str(ROOT)],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "OK mcuboot_head_move_nrf52_seccounter_downgrade_rc_injection"
    assert not result.stderr


def test_security_counter_rc_profile_targets_the_rejection_erases():
    from fault_plan import CalibrationInputs, build_fault_plan

    profile = load_profile(
        ROOT / "profiles/mcuboot_head_move_nrf52_seccounter_downgrade_rc_injection.yaml"
    )
    assert {"rc_injection", "power_loss"} <= set(profile.fault_sweep.fault_types)
    # The clean downgrade calibration records no writes and 118 staging erases.
    plan = build_fault_plan(profile, CalibrationInputs(max_writes=0, total_erases=118))
    assert plan.fault_points == list(range(118))
    assert plan.fault_types_list == ["e"] * 118


@pytest.mark.parametrize("case", ["required", "replay", "malformed", "nontext_key", "unreadable"])
def test_saved_corpus_refusal_is_infrastructure_failure(tmp_path, case):
    from chain_corpus import empty_corpus, write_corpus_atomic

    corpus = tmp_path / "chains.yaml"
    if case == "unreadable":
        corpus.mkdir()
        message = "cannot read chain corpus"
    else:
        write_corpus_atomic(corpus, empty_corpus())
        message = "recovery_state_search.corpus.entries_available must be nonzero"
        if case == "malformed":
            corpus.write_text(corpus.read_text() + "unknown_field: true\n")
            message = "chain corpus has unknown keys: unknown_field"
        elif case == "nontext_key":
            corpus.write_text(corpus.read_text() + "1: true\n")
            message = "sequence item 0: expected str instance"
    data = load_profile_raw(_SEARCH_PROFILE)
    search = data["fault_sweep"]["phase2_fault"]["state_search"]
    search["corpus"] = {"path": str(corpus)}
    search["replay_only"] = case == "replay"
    options = ["--require-complete-state-search"] if case == "required" else []
    _assert_preparation_refusal(tmp_path, _write_profile(tmp_path, data), 3, message, *options)


def test_malformed_runner_is_infrastructure_failure_in_both_checks_and_audit(tmp_path):
    _assert_preparation_refusal(tmp_path, _SEARCH_PROFILE, 3,
                                "docker renode-test spec must use docker://IMAGE", runner="docker://")


@pytest.mark.parametrize("case, option, value, message", [
    ("multi_component_dual_mcu", "--no-control", None,
     "multi-component sweeps require observed clean controls for every component"),
    ("search", "--robot-var", "missing-value", "--robot-var must use KEY:VALUE"),
    ("search", "--junit", "report.checkpoint.json", "state search checkpoint must be distinct"),
    ("search", "--junit", "report.partial.json", "state search partial report must be distinct"),
    ("authorization", "--trace", "missing.json", "[Errno 2] No such file or directory"),
    ("authorization", "--trace", "bad.json", "trace {} must contain a JSON object"),
], ids=["no_control", "robot_var", "checkpoint", "partial_report", "missing_trace", "invalid_trace"])
def test_audit_option_refusal_is_a_profile_error(tmp_path, case, option, value, message):
    profile = _SEARCH_PROFILE
    if case == "multi_component_dual_mcu":
        profile = ROOT / "profiles/examples/multi_component_dual_mcu.yaml"
    if case == "authorization":
        profile = ROOT / "profiles/authorization_review_fixed.yaml"
        (tmp_path / "bad.json").write_text("[]")
    if option in ("--junit", "--trace"):
        value = tmp_path / value
        message = message.format(value)
    options = [option, value] if value else [option]
    _assert_preparation_refusal(tmp_path, profile, 2, message, *options, audit_only=True)


@pytest.mark.parametrize("matrix", [False, True])
def test_state_search_output_requires_a_filename(tmp_path, matrix):
    data = load_profile_raw(_SEARCH_PROFILE)
    if matrix:
        states = load_profile_raw(ROOT / "examples/seeded_initial_states.yaml")
        data["initial_states"] = states["initial_states"][:1]
    profile = _write_profile(tmp_path, data)
    command = [sys.executable, "-m", "tardigrade.cli", "audit", "--profile", str(profile),
               "--repo-root", str(ROOT), "--output", tmp_path.anchor, "--renode-test", "absent-runner"]
    for options in ([], ["--check-only"]):
        result = subprocess.run(command + options, cwd=ROOT, capture_output=True, text=True)
        assert result.returncode == 2, result.stderr
        assert result.stderr.startswith("PROFILE ERROR:") and "empty name" in result.stderr


@pytest.mark.parametrize("case", [
    "missing", "final", "version", "mismatch", "initial_state", "unknown_state",
    "missing_image", "search_profile", "corpus_path", "corpus_digest", "plan_only", "replay_only",
])
def test_resume_distinguishes_saved_data_from_option_conflicts(tmp_path, case):
    import audit_bootloader as audit
    from test_recovery_checkpoint import model

    profile = _SEARCH_PROFILE
    if case in ("initial_state", "unknown_state"):
        profile = ROOT / "examples/seeded_initial_states.yaml"
    elif case == "missing_image":
        profile = _write_profile(tmp_path, load_profile_raw(profile))
    elif case == "search_profile":
        profile = ROOT / "profiles/examples/multi_component_dual_mcu.yaml"
    elif case in ("corpus_digest", "replay_only"):
        data = load_profile_raw(profile)
        data["fault_sweep"]["phase2_fault"]["state_search"]["corpus"] = {
            "path": str(tmp_path / "missing.yaml"), "seed_chains": ["w[0]"]
        }
        profile = _write_profile(tmp_path, data)
    loaded = load_profile(profile, repo_root=ROOT)
    inputs = audit._state_search_inputs(loaded, ROOT)
    checkpoint = model().checkpoint(inputs, elapsed_s=0)
    saved = tmp_path / "saved.checkpoint.json"
    options = ["--resume-state-search", saved]
    status = 3
    if case == "missing":
        message = "[Errno 2] No such file or directory"
    elif case == "final":
        checkpoint["final"] = True
        message = "state search checkpoint is final"
    elif case == "version":
        checkpoint["version"] += 1
        message = "unsupported state search checkpoint version"
    elif case == "mismatch":
        checkpoint["inputs"]["firmware_sha256"] = "different"
        message = "state search checkpoint mismatch: firmware_sha256"
    elif case in ("initial_state", "search_profile"):
        message = "state search checkpoint mismatch: " + case
    elif case == "unknown_state":
        checkpoint["inputs"]["initial_state"] = "unknown"
        message = "initial state 'unknown' was not declared exactly once"
    elif case == "missing_image":
        data = load_profile_raw(profile)
        data["images"]["exec"] = "missing.bin"
        _write_profile(tmp_path, data)
        status = 2
        message = "[Errno 2] No such file or directory"
    elif case in ("corpus_path", "corpus_digest"):
        checkpoint["inputs"]["chain_corpus_sha256"] = "different"
        reason = "path is missing" if case == "corpus_path" else "contents changed"
        message = "state search checkpoint mismatch: chain corpus " + reason
    else:
        status = 2
        options.append("--" + case.replace("_", "-"))
        message = case + " cannot resume a state search checkpoint"
    if case != "missing":
        saved.write_text(json.dumps(checkpoint))
    _assert_preparation_refusal(tmp_path, profile, status, message, *options, audit_only=True)


@pytest.mark.parametrize("check_only", [False, True])
def test_corpus_checkpoint_base_refusal_is_infrastructure_failure(tmp_path, check_only):
    import hashlib
    import json
    import audit_bootloader as audit
    from chain_corpus import empty_corpus, seed_entry, write_corpus_atomic
    from test_recovery_checkpoint import model

    corpus = tmp_path / "corpus.yaml"
    base = empty_corpus()
    base["entries"].append(seed_entry("w[0]"))
    write_corpus_atomic(corpus, base)
    profile = _write_profile(tmp_path, {
        "base_profile": str(ROOT / "tests/fixtures/chain_corpus/profile.yaml"),
        "bootloader": {"elf": "examples/phase2_mram_parity/firmware.elf"},
        "fault_sweep": {"phase2_fault": {"state_search": {
            "shard_count": 2, "corpus": {"path": str(corpus)},
        }}},
    })
    loaded = load_profile(profile, repo_root=ROOT)
    checkpoint = model().checkpoint(audit._state_search_inputs(loaded, ROOT), elapsed_s=0)
    digest = hashlib.sha256(corpus.read_bytes()).hexdigest()
    checkpoint["chain_corpus_write"] = {
        "before_sha256": digest, "after_sha256": digest,
        "base": dict(base, unknown_field=True),
    }
    saved = tmp_path / "saved.checkpoint.json"
    saved.write_text(json.dumps(checkpoint))
    command = [sys.executable, "-m", "tardigrade.cli", "audit", "--profile", str(profile),
               "--repo-root", str(ROOT), "--output", str(tmp_path / "report.json"),
               "--resume-state-search", str(saved), "--renode-test", "/usr/bin/true"]
    if check_only:
        command.append("--check-only")
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 3, result.stderr
    assert "INFRASTRUCTURE FAILURE: chain corpus has unknown keys: unknown_field" in result.stderr
    assert not (tmp_path / "report.json").exists()


def test_audit_check_only_validates_restored_checkpoint_notices_before_runner_lookup(tmp_path):
    import json
    import audit_bootloader as audit
    from script_notices import NoticeRecorder
    from test_recovery_checkpoint import model

    profile = ROOT / "examples/phase2_mram_parity/profile_state_search.yaml"
    loaded = load_profile(profile, repo_root=ROOT)
    checkpoint = model().checkpoint(audit._state_search_inputs(loaded, ROOT), elapsed_s=0)
    recorder = NoticeRecorder(str(tmp_path))
    recorder.record("retained notice")
    checkpoint["notices"] = dict(recorder.summary, unexpected=True)
    saved = tmp_path / "saved.checkpoint.json"
    saved.write_text(json.dumps(checkpoint))
    command = [sys.executable, "-m", "tardigrade.cli", "audit", "--profile", str(profile),
               "--repo-root", str(ROOT), "--resume-state-search", str(saved),
               "--renode-test", "/usr/bin/true"]
    for check_only in (False, True):
        output = tmp_path / ("checked.json" if check_only else "real.json")
        result = subprocess.run(command + ["--output", str(output)] +
                                (["--check-only"] if check_only else []),
                                cwd=ROOT, capture_output=True, text=True)
        assert result.returncode == 3, result.stderr
        assert "notices must contain entries and omitted_calls" in result.stderr
        assert "Calibrating" not in result.stderr
        if check_only:
            assert not output.exists()


def test_audit_check_only_refuses_older_calibration_cache_before_runner_lookup(tmp_path):
    import json
    from calibration_cache import save_calibration
    from renode_runner import CalibrationResult

    cache = tmp_path / "calibration.json"
    save_calibration(str(cache), CalibrationResult(0, 0, None, None, None, None), "recorded-calibration")
    payload = json.loads(cache.read_text())
    payload["version"] = 7
    payload.pop("notices", None)
    cache.write_text(json.dumps(payload))
    profile = ROOT / "examples/phase2_mram_parity/profile_followup.yaml"
    command = _check_only_command(profile, "--output", tmp_path / "report.json",
                                  "--renode-test", "absent-runner", "--reuse-calibration", cache,
                                  "--trust-unsigned-calibration-cache")
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 3, result.stderr
    assert "unsupported calibration cache version 7; regenerate the cache" in result.stderr
    assert "not found" not in result.stderr
    assert not (tmp_path / "report.json").exists()

@pytest.mark.parametrize("key", ["images.exec", "bootloader.elf", "symbols_elf",
                                  "update_sequence[0].images.staging",
                                  "multi_component.components[0].images.exec",
                                  "multi_component.components[0].bootloader.elf"])
def test_input_sha256_covers_declared_inputs_before_any_runner(tmp_path, key):
    import hashlib
    data = _base_profile()
    data["symbols_elf"] = data["bootloader"]["elf"]
    if key.startswith("update_sequence"):
        data["update_sequence"] = [{"name": "install", "images": dict(data["images"]), "fault_injection": True}]
    elif key.startswith("multi_component"):
        component = {name: copy.deepcopy(data[name]) for name in
                     ("name", "platform", "bootloader", "memory", "images", "success_criteria", "fault_sweep")}
        component["name"] = "controller"
        second = copy.deepcopy(component)
        second["name"] = "secondary"
        data["multi_component"] = {"components": [component, second]}
    from input_digests import input_entries
    entry = next(item for item in input_entries(data) if item["key"] == key)
    actual = hashlib.sha256((ROOT / entry["path"]).read_bytes()).hexdigest()
    data["input_sha256"] = {key: actual.upper()}
    profile = _write_profile(tmp_path, data)
    accepted = subprocess.run(_check_only_command(profile, "--renode-test", "absent-runner"),
                              cwd=ROOT, capture_output=True, text=True)
    assert accepted.returncode == 0, accepted.stderr
    data["input_sha256"][key] = "0" * 64
    _write_profile(tmp_path, data)
    for command in (_check_only_command(profile),
                    [sys.executable, "-m", "tardigrade.cli", "check", "--profile", str(profile), "--repo-root", str(ROOT)]):
        refused = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
        assert refused.returncode == 2
        assert "input_sha256." + key in refused.stderr
        assert entry["path"] in refused.stderr
        assert "expected " + "0" * 64 in refused.stderr
        assert "actual " + actual in refused.stderr


def _image_symbol_profile(tmp_path):
    data = _base_profile()
    image = tmp_path / "candidate.bin"
    image.write_bytes((ROOT / data["images"]["staging"]).read_bytes())
    elf = image.with_suffix(".elf")
    elf.write_bytes((ROOT / data["bootloader"]["elf"]).read_bytes())
    data["images"]["staging"] = image.name
    data["success_criteria"].update(
        image_hash=True, allowed_images=["staging"],
        memory_checks=[{"symbol": "vector_table", "op": "nonzero"}],
    )
    data["input_sha256"] = {"image_symbols_elf.staging": hashlib.sha256(elf.read_bytes()).hexdigest()}
    return data, elf


@pytest.mark.parametrize("command", ["audit", "check-only", "check"])
def test_image_symbol_pin_checked_before_runner_lookup(tmp_path, command):
    data, elf = _image_symbol_profile(tmp_path)
    key, expected = next(iter(data["input_sha256"].items()))
    path = _write_profile(tmp_path, data)
    runner = tmp_path / "absent-runner"
    args = [sys.executable, "-m", "tardigrade.cli", "check" if command == "check" else "audit",
            "--profile", str(path), "--repo-root", str(ROOT)]
    if command != "check":
        args.extend(["--renode-test", str(runner), "--output", str(tmp_path / "report.json")])
    if command == "check-only":
        args.append("--check-only")
    accepted = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
    if command == "audit":
        assert accepted.returncode == 3, accepted.stderr
        assert "renode-test not found at " + str(runner) in accepted.stderr
    else:
        assert accepted.returncode == 0, accepted.stderr

    elf.write_bytes((ROOT / "examples/phase2_mram_parity/firmware.elf").read_bytes())
    actual = hashlib.sha256(elf.read_bytes()).hexdigest()
    refused = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
    assert refused.returncode == 2, refused.stderr
    assert f"input_sha256.{key}: {elf.name!r}: expected {expected}, actual {actual}" in refused.stderr
    assert str(runner) not in refused.stderr


@pytest.mark.parametrize("source", ["no_check", "unscoped", "other_slot", "elf_image"])
def test_image_symbol_pin_requires_resolution_in_that_sibling(tmp_path, source):
    data, elf = _image_symbol_profile(tmp_path)
    data["memory"]["slots"]["staging.symbols_elf"] = {"base": 0x10002000, "size": 0x1000}
    data["images"]["staging.symbols_elf"] = data["images"]["exec"]
    data["input_sha256"]["images.staging.symbols_elf"] = hashlib.sha256(
        (ROOT / data["images"]["exec"]).read_bytes()
    ).hexdigest()
    load_profile(_write_profile(tmp_path, data), repo_root=ROOT)
    criteria = data["success_criteria"]
    if source == "no_check":
        del criteria["memory_checks"]
    elif source == "unscoped":
        del criteria["allowed_images"]
    elif source == "other_slot":
        criteria["allowed_images"] = ["exec", "staging"]
        criteria["memory_checks"][0]["image"] = "exec"
    else:
        (tmp_path / data["images"]["staging"]).write_bytes(elf.read_bytes())
    with pytest.raises(ProfileError, match="input_sha256.image_symbols_elf.staging: expected a declared"):
        load_profile(_write_profile(tmp_path, data), repo_root=ROOT)


@pytest.mark.parametrize("scope", ["phase", "component"])
def test_image_symbol_pin_follows_the_declaring_image(tmp_path, scope):
    data, elf = _image_symbol_profile(tmp_path)
    criteria = data.pop("success_criteria")
    criteria["config_checks"] = [{"symbol": "vector_table", "nonzero": True}]
    del criteria["memory_checks"]
    data["success_criteria"] = _base_profile()["success_criteria"]
    digest = data.pop("input_sha256")["image_symbols_elf.staging"]
    if scope == "phase":
        criteria["allowed_images"] = ["exec"]
        data["update_sequence"] = [
            {"name": "install", "images": {"staging": data["images"]["staging"]},
             "success_criteria": {"expected_image": "staging", "image_hash": True}},
            {"name": "boot", "fault_injection": True, "success_criteria": criteria},
        ]
        prefix = "update_sequence[0]."
    else:
        first = {k: data[k] for k in ("platform", "bootloader", "memory", "images", "success_criteria")}
        first["name"] = "primary"
        second = dict(first, name="secondary", success_criteria=criteria)
        data["multi_component"] = {"components": [first, second]}
        prefix = "multi_component.components[1]."
    key = prefix + "image_symbols_elf.staging"
    data["input_sha256"] = {key: digest}
    path = _write_profile(tmp_path, data)
    load_profile(path, repo_root=ROOT)
    data["input_sha256"] = {"image_symbols_elf.staging": digest}
    with pytest.raises(ProfileError, match="expected a declared"):
        load_profile(_write_profile(tmp_path, data), repo_root=ROOT)
    data["input_sha256"] = {key: digest}
    elf.write_bytes(b"not an ELF")
    with pytest.raises(ProfileError) as error:
        load_profile(_write_profile(tmp_path, data), repo_root=ROOT)
    assert f"input_sha256.{key}: {elf.name!r}: expected {digest}, actual " in str(error.value)


def test_image_symbol_pin_refuses_robot_replacement_of_the_source_slot(tmp_path):
    data, _ = _image_symbol_profile(tmp_path)
    profile = _write_profile(tmp_path, data)
    result = subprocess.run(_check_only_command(profile, "--robot-var", "IMAGE_STAGING_PATH:other.bin"),
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 2
    assert "--robot-var IMAGE_STAGING_PATH cannot replace pinned input_sha256.image_symbols_elf.staging" in result.stderr


def test_resolved_input_pin_covers_header_bytes_when_search_roots_disagree(tmp_path):
    profile = ROOT / "profiles/mcuboot_head_scratch_stm32f4_upgrade.yaml"
    data = load_profile_raw(profile)
    raw = data["images"]["staging"]
    project_image = tmp_path / raw
    project_image.parent.mkdir(parents=True)
    project_image.write_bytes((ROOT / raw).read_bytes() + b"project image")
    digest = hashlib.sha256(project_image.read_bytes()).hexdigest()
    data["input_sha256"] = {"images.staging": digest}
    with pytest.raises(ProfileError) as error:
        load_profile(_write_profile(tmp_path, data), repo_root=tmp_path)
    actual = hashlib.sha256((ROOT / raw).read_bytes()).hexdigest()
    assert f"input_sha256.images.staging: {raw!r}: expected {digest}, actual {actual}" in str(error.value)


@pytest.mark.parametrize("lookup", ["tracking_start_symbol", "instruction_skip", "recovery_coverage"])
def test_resolved_input_pin_precedes_fault_sweep_symbol_lookup(tmp_path, lookup):
    data = _base_profile()
    elf = tmp_path / "boot.elf"
    elf.write_bytes((ROOT / data["bootloader"]["elf"]).read_bytes())
    data["bootloader"]["elf"] = elf.name
    data["input_sha256"] = {"bootloader.elf": hashlib.sha256(elf.read_bytes()).hexdigest()}
    sweep = data["fault_sweep"]
    if lookup == "instruction_skip":
        sweep["fault_types"] = ["instruction_skip"]
        sweep["instruction_skip_config"] = {"target_addresses": [{"symbol": "Reset_Handler"}]}
    elif lookup == "recovery_coverage":
        sweep["recovery_coverage"] = {"enabled": True, "functions": ["Reset_Handler"]}
    else:
        sweep[lookup] = "Reset_Handler"
    path = _write_profile(tmp_path, data)
    original = load_profile(path, repo_root=ROOT)
    elf.write_bytes((ROOT / "examples/phase2_mram_parity/firmware.elf").read_bytes())
    with pytest.raises(ProfileError, match="input_sha256.bootloader.elf: 'boot.elf': expected"):
        load_profile(path, repo_root=ROOT)
    if lookup == "instruction_skip":
        data["input_sha256"]["bootloader.elf"] = hashlib.sha256(elf.read_bytes()).hexdigest()
        updated = load_profile(_write_profile(tmp_path, data), repo_root=ROOT)
        assert (updated.fault_sweep.instruction_skip_config.target_addresses
                != original.fault_sweep.instruction_skip_config.target_addresses)


def test_offset_image_pin_covers_the_base_image_only_for_offset_discovery(tmp_path):
    data = _base_profile()
    data["name"] = "mcuboot_offset"
    data["memory"]["page_size"] = 0x100
    data["update_trigger"] = "auto"
    base = tmp_path / "update.bin"
    base.write_bytes((ROOT / data["images"]["staging"]).read_bytes())
    placed = tmp_path / "update_offsetslot.bin"
    placed.write_bytes(b"\xff" * 0x100 + base.read_bytes())
    data["images"]["staging"] = placed.name
    digest = hashlib.sha256(base.read_bytes()).hexdigest()
    data["input_sha256"] = {"offset_image.staging": digest}
    path = _write_profile(tmp_path, data)
    accepted = subprocess.run(_check_only_command(path), cwd=ROOT, capture_output=True, text=True)
    assert accepted.returncode == 0, accepted.stderr
    disabled = subprocess.run(_check_only_command(path, "--fault-end", "0"),
                              cwd=ROOT, capture_output=True, text=True)
    assert disabled.returncode == 2
    assert "input_sha256.offset_image.staging" in disabled.stderr
    assert "nonempty fault range" in disabled.stderr
    base.write_bytes(b"replacement")
    refused = subprocess.run(_check_only_command(path), cwd=ROOT, capture_output=True, text=True)
    assert refused.returncode == 2
    assert f"input_sha256.offset_image.staging: {base.name!r}: expected {digest}, actual " in refused.stderr
    del data["update_trigger"]
    with pytest.raises(ProfileError, match="input_sha256.offset_image.staging: expected a declared"):
        load_profile(_write_profile(tmp_path, data), repo_root=ROOT)


@pytest.mark.parametrize("value", [None, False, 123, "abc", "g" * 64, "a" * 63, "a" * 65])
def test_input_sha256_rejects_non_hex_values_at_load(tmp_path, value):
    data = _base_profile()
    data["input_sha256"] = {"images.exec": value}
    with pytest.raises(ProfileError, match="input_sha256.images.exec"):
        load_profile(_write_profile(tmp_path, data), repo_root=ROOT)


@pytest.mark.parametrize("key", ["images.generated", "setup_script", "multi_component.components[0].symbols_elf"])
def test_input_sha256_refuses_entries_that_do_not_name_supported_files(tmp_path, key):
    data = _base_profile()
    data["input_sha256"] = {key: "0" * 64}
    with pytest.raises(ProfileError, match="declared image or ELF file"):
        load_profile(_write_profile(tmp_path, data), repo_root=ROOT, allow_unknown_keys=True)


def test_input_sha256_follows_inherited_input_and_refuses_path_override(tmp_path):
    import hashlib
    base = tmp_path / "base"
    child = tmp_path / "child"
    base.mkdir()
    child.mkdir()
    image = base / "input.bin"
    image.write_bytes((ROOT / "examples/vulnerable_ota/firmware.bin").read_bytes())
    data = _base_profile()
    data["images"]["staging"] = "input.bin"
    data["input_sha256"] = {"images.staging": hashlib.sha256(image.read_bytes()).hexdigest()}
    _write_profile(base, data, "base.yaml")
    profile = _write_profile(child, {"base_profile": "../base/base.yaml", "name": "inherited"})
    accepted = subprocess.run(_check_only_command(profile), cwd=ROOT, capture_output=True, text=True)
    assert accepted.returncode == 0, accepted.stderr
    replacement = child / "different.bin"
    replacement.write_bytes(b"different content")
    _write_profile(child, {"base_profile": "../base/base.yaml", "name": "inherited",
                           "images": {"staging": "different.bin"}})
    refused = subprocess.run(_check_only_command(profile), cwd=ROOT, capture_output=True, text=True)
    assert refused.returncode == 2
    assert "input_sha256.images.staging" in refused.stderr
    assert "different.bin" in refused.stderr




@pytest.mark.parametrize("variable,key", [("BOOTLOADER_ELF", "bootloader.elf"),
    ("IMAGE_STAGING_PATH", "images.staging"), ("image staging path", "images.staging"),
    ("SYMBOLS_ELF", "symbols_elf"), ("FIRMWARE_ELF", "firmware_elf"),
    ("UPDATE_SEQUENCE_FILE", "update_sequence[0].images.staging")])
def test_input_sha256_refuses_only_replacements_of_pinned_entries(tmp_path, variable, key):
    import hashlib
    from input_digests import input_entries
    data = _base_profile()
    data["symbols_elf"] = data["firmware_elf"] = data["bootloader"]["elf"]
    data["update_sequence"] = [{"name": "install", "images": dict(data["images"]), "fault_injection": True}]
    raw = next(entry["path"] for entry in input_entries(data) if entry["key"] == key)
    data["input_sha256"] = {key: hashlib.sha256((ROOT / raw).read_bytes()).hexdigest()}
    profile = _write_profile(tmp_path, data)
    result = subprocess.run(_check_only_command(profile, "--robot-var", variable + ":replacement"),
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 2, result.stderr
    assert "--robot-var " + variable in result.stderr
    assert "input_sha256." + key in result.stderr
    data["input_sha256"] = {}
    _write_profile(tmp_path, data)
    accepted = subprocess.run(_check_only_command(profile, "--robot-var", variable + ":replacement"),
                              cwd=ROOT, capture_output=True, text=True)
    assert accepted.returncode == 0, accepted.stderr


def test_input_sha256_allows_replacing_an_unpinned_entry(tmp_path):
    import hashlib
    data = _base_profile()
    data["input_sha256"] = {"bootloader.elf": hashlib.sha256((ROOT / data["bootloader"]["elf"]).read_bytes()).hexdigest()}
    profile = _write_profile(tmp_path, data)
    result = subprocess.run(_check_only_command(profile, "--robot-var", "IMAGE_STAGING_PATH:replacement"),
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr

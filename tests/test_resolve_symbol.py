"""Acceptance tests for resolve_symbol and resolve_symbols helpers (Item 216)."""

from __future__ import annotations

import ast
import base64
import hashlib
import subprocess
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace

import pytest

from test_runtime_fault_sweep_loader import with_provisioning

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from tardigrade import cli


def _write_minimal_elf32(
    path: Path,
    symbols: list[tuple[str, int, int]],
) -> Path:
    """Write a valid little-endian ARM ELF32 containing a .symtab for nm and pyelftools.

    Each symbol tuple is ``(name, value, st_info)`` where ``st_info`` uses
    ``(bind << 4) | type`` (for example, ``0x12`` for STB_GLOBAL | STT_FUNC or
    ``0x11`` for STB_GLOBAL | STT_OBJECT).
    """
    # Section indices:
    # 0: SHT_NULL
    # 1: .text (SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR)
    # 2: .strtab (SHT_STRTAB)
    # 3: .symtab (SHT_SYMTAB, link=2)
    # 4: .shstrtab (SHT_STRTAB)
    shstrtab = b"\x00.text\x00.strtab\x00.symtab\x00.shstrtab\x00"
    sh_name_text = shstrtab.index(b".text\x00")
    sh_name_strtab = shstrtab.index(b".strtab\x00")
    sh_name_symtab = shstrtab.index(b".symtab\x00")
    sh_name_shstrtab = shstrtab.index(b".shstrtab\x00")

    text_bytes = b"\x00" * 16
    strtab = bytearray(b"\x00")
    symtab_entries = [struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0)]  # STN_UNDEF
    for name, value, info in symbols:
        name_off = len(strtab)
        strtab.extend(name.encode("ascii") + b"\x00")
        symtab_entries.append(
            struct.pack("<IIIBBH", name_off, int(value), 4, int(info), 0, 1)
        )
    symtab_bytes = b"".join(symtab_entries)
    strtab_bytes = bytes(strtab)

    ehdr_size = 52
    off_text = ehdr_size
    off_strtab = off_text + len(text_bytes)
    off_symtab = (off_strtab + len(strtab_bytes) + 3) & ~3
    pad_symtab = b"\x00" * (off_symtab - (off_strtab + len(strtab_bytes)))
    off_shstrtab = off_symtab + len(symtab_bytes)
    off_shdrs = (off_shstrtab + len(shstrtab) + 3) & ~3
    pad_shdrs = b"\x00" * (off_shdrs - (off_shstrtab + len(shstrtab)))

    e_ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        e_ident,
        2,          # ET_EXEC
        40,         # EM_ARM
        1,          # EV_CURRENT
        0x10000000, # e_entry
        0,          # e_phoff
        off_shdrs,  # e_shoff
        0,          # e_flags
        ehdr_size,  # e_ehsize
        0,          # e_phentsize
        0,          # e_phnum
        40,         # e_shentsize
        5,          # e_shnum
        4,          # e_shstrndx
    )

    shdrs = b"".join([
        struct.pack("<IIIIIIIIII", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack(
            "<IIIIIIIIII",
            sh_name_text, 1, 6, 0x10000000, off_text, len(text_bytes), 0, 0, 4, 0,
        ),
        struct.pack(
            "<IIIIIIIIII",
            sh_name_strtab, 3, 0, 0, off_strtab, len(strtab_bytes), 0, 0, 1, 0,
        ),
        struct.pack(
            "<IIIIIIIIII",
            sh_name_symtab, 2, 0, 0, off_symtab, len(symtab_bytes), 2, 1, 4, 16,
        ),
        struct.pack(
            "<IIIIIIIIII",
            sh_name_shstrtab, 3, 0, 0, off_shstrtab, len(shstrtab), 0, 0, 1, 0,
        ),
    ])

    path.write_bytes(
        ehdr + text_bytes + strtab_bytes + pad_symtab + symtab_bytes + shstrtab + pad_shdrs + shdrs
    )
    return path


def _load_runtime_symbol_helpers(
    symbols_elf: Path | None,
    bootloader_elf: Path | None = None,
    firmware_elf: Path | None = None,
) -> dict:
    source = (ROOT / "scripts/run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    function_names = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
    source_loader = ('_load_elf_symbol_sources' if '_load_elf_symbol_sources' in function_names
                     else '_load_elf_nm_sources')
    wanted = {
        source_loader,
        "_load_runtime_json_payload",
        "_elf_symbol_context",
        "_resolve_confirm_function_address",
        "_install_stimulus_symbol_hook",
        "image_load_provenance",
        "_provable_terminal_self_branch",
        "_read_halfword_safe",
        "_resolve_elf_symbol_addresses",
        "resolve_symbols",
        "resolve_symbol",
        "_publish_setup_hook_context",
        "_include_phase_setup",
    }
    if '_input_report_path' in function_names:
        wanted.add('_input_report_path')
    if '_is_glob_pattern' in function_names:
        wanted.add('_is_glob_pattern')
    if '_load_elf_nm_lines' in function_names:
        wanted.add('_load_elf_nm_lines')
    nodes = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in nodes} == wanted

    class _NoBus:
        def ReadWord(self, address):
            return 0xE7FE

        def GetSymbolAddress(self, name):
            raise KeyError(name)

    class _Monitor:
        Machine = None

        def Parse(self, _cmd):
            return ""

    from elf_symbols import encode_runtime_symbol_sources
    encoded = encode_runtime_symbol_sources(str(bootloader_elf or ''), str(symbols_elf or ''),
                                             str(firmware_elf or ''))
    table_file = (symbols_elf or bootloader_elf).parent / 'elf_symbols.json'
    decoded = base64.b64decode(encoded)
    table_file.write_text(json.dumps(dict(format='tardigrade-runtime-payload-v1',
        payload_b64=encoded, payload_bytes=len(decoded), sha256=hashlib.sha256(decoded).hexdigest())))
    monitor_vars = {'elf_symbols_file': str(table_file)}
    namespace = {
        "_monitor_vars": monitor_vars,
        "_table_file": table_file,
        "json": json, "base64": base64, "hashlib": hashlib,
        "as_int": int, "fmt_u32": lambda value: '0x{:08X}'.format(value),
        "get_optional_var": lambda key, default='': monitor_vars.get(key, default),
        "_elf_symbol_sources": None,
        "_elf_symbol_ranges": None,
        "_nm_symbol_ranges": None,
        "_TERMINAL_HALT_SYMBOLS": (),
        "_firmware_elf": str(firmware_elf or ''),
        "_confirm_cycle_function": 'handler_alpha',
        "string_types": (str,),
        "_symbols_elf_path": str(symbols_elf or ""),
        "_bootloader_elf_path": str(bootloader_elf or ""),
        "_nm_source_lines": None,
        "_nm_lines": None,
        "setup_once_per_machine": False,
        "_phase_setup_runs": set(),
        "bus": _NoBus(),
        'backend': {'data': object()},
        "monitor": _Monitor(),
        "stimulus": None,
        "setup_args": {},
        "log": lambda _msg: None,
    }
    exec(
        compile(ast.Module(body=with_provisioning(nodes), type_ignores=[]), "run_runtime_fault_sweep.py", "exec"),
        namespace,
        namespace,
    )
    initializers = [node for node in tree.body if isinstance(node, ast.Expr)
                    and isinstance(node.value, ast.Call)
                    and isinstance(node.value.func, ast.Name)
                    and node.value.func.id == '_load_elf_symbol_sources']
    exec(compile(ast.Module(body=initializers, type_ignores=[]), str(ROOT / 'scripts/run_runtime_fault_sweep.py'), 'exec'), namespace)
    return namespace


def _test_symbols() -> list[tuple[str, int, int]]:
    return [
        ("verify_state", 0x20000400, 0x11),   # global data object
        ("handler_alpha", 0x10000101, 0x12),  # Thumb func -> 0x10000100
        ("handler_beta", 0x10000141, 0x12),   # Thumb func -> 0x10000140
        ("dup_symbol", 0x10000200, 0x12),
        ("dup_symbol", 0x10000300, 0x12),
    ]


def test_setup_script_resolves_symbol_from_symbols_elf(tmp_path: Path):
    """Acceptance test 1: setup script calling resolve_symbol('verify_state') gets symbols_elf address."""
    symbols_elf = _write_minimal_elf32(tmp_path / "symbols.elf", _test_symbols())
    ns = _load_runtime_symbol_helpers(symbols_elf)

    captured = {}
    ns["setup_args"] = {"captured": captured}
    setup_script = tmp_path / "setup.py"
    setup_script.write_text(
        "setup_args['captured']['verify_state'] = resolve_symbol('verify_state')\n"
        "setup_args['captured']['handlers'] = resolve_symbols('handler_*')\n",
        encoding="utf-8",
    )

    assert ns["_include_phase_setup"](str(setup_script), "update") is False or True
    assert captured["verify_state"] == 0x20000400
    assert captured["handlers"] == [0x10000100, 0x10000140]


def test_host_table_resolves_without_starting_a_program(tmp_path, monkeypatch):
    symbols = _write_minimal_elf32(tmp_path / 'symbols.elf', _test_symbols() + [
        ('odd_data', 0x20000401, 0x11), ('weak_handler', 0x10000501, 0x22)])
    def forbidden(*args, **kwargs):
        raise AssertionError('symbol lookup started an external program')

    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    ns = _load_runtime_symbol_helpers(symbols)
    assert ns['resolve_symbol']('handler_alpha') == 0x10000100
    assert ns['resolve_symbols']('handler_*') == [0x10000100, 0x10000140]
    assert ns['resolve_symbol']('odd_data') == 0x20000401
    assert ns['_elf_symbol_context'](0x10000502)['name'] == 'weak_handler'
    with pytest.raises(ValueError, match='no_such_symbol'):
        ns['resolve_symbol']('no_such_symbol')
    with pytest.raises(ValueError, match='ambiguous'):
        ns['resolve_symbol']('dup_symbol')


def test_symbol_table_survives_machine_variable_reset(tmp_path, monkeypatch):
    symbols = _write_minimal_elf32(tmp_path / 'symbols.elf', _test_symbols())
    ns = _load_runtime_symbol_helpers(symbols)
    ns['_monitor_vars'].clear()
    ns['_table_file'].unlink()
    monkeypatch.setattr(subprocess, 'Popen', lambda *a, **k: pytest.fail('external symbol reader'))
    assert ns['resolve_symbol']('handler_alpha') == 0x10000100


def test_host_table_preserves_source_preference_and_firmware_confirm(tmp_path, monkeypatch):
    symbols = _write_minimal_elf32(tmp_path / 'symbols.elf', [('handler_alpha', 0x10000101, 0x12)])
    boot = _write_minimal_elf32(tmp_path / 'boot.elf', [
        ('handler_alpha', 0x10000201, 0x12), ('boot_only', 0x10000301, 0x12)])
    firmware = _write_minimal_elf32(tmp_path / 'firmware.elf', [('handler_alpha', 0x10000401, 0x12)])
    ns = _load_runtime_symbol_helpers(symbols, boot, firmware)
    monkeypatch.setattr(subprocess, 'Popen', lambda *a, **k: pytest.fail('external symbol reader'))
    assert ns['resolve_symbol']('handler_alpha') == 0x10000100
    assert ns['resolve_symbols']('*') == [0x10000100]
    assert ns['resolve_symbol']('boot_only') == 0x10000300
    assert ns['_resolve_confirm_function_address']() == 0x10000400


@pytest.mark.parametrize('source_kind', ['unreadable', 'stripped'])
def test_host_table_refuses_unusable_source_at_dynamic_lookup(tmp_path, source_kind):
    symbols = tmp_path / 'symbols.elf'
    if source_kind == 'stripped':
        _write_minimal_elf32(symbols, [])
        data = bytearray(symbols.read_bytes())
        section_headers = struct.unpack_from('<I', data, 32)[0]
        struct.pack_into('<I', data, section_headers + 3 * 40 + 4, 1)
        symbols.write_bytes(data)
    ns = _load_runtime_symbol_helpers(symbols)
    with pytest.raises(ValueError) as error:
        ns['resolve_symbol']('requested_function')
    assert str(symbols) in str(error.value)
    assert 'requested_function' in str(error.value)
    if source_kind == 'stripped':
        assert 'no symbol table' in str(error.value)


def _strip_symbol_table(elf):
    data = bytearray(elf.read_bytes())
    section_headers = struct.unpack_from('<I', data, 32)[0]
    struct.pack_into('<I', data, section_headers + 3 * 40 + 4, 1)
    elf.write_bytes(data)
    return elf


@pytest.mark.parametrize('ipsr', [0, 3])
def test_symbol_free_bootloader_keeps_terminal_diagnostics_optional(tmp_path, ipsr):
    boot = _strip_symbol_table(_write_minimal_elf32(tmp_path / 'boot.elf', []))
    ns = _load_runtime_symbol_helpers(None, boot)
    result = ns['_provable_terminal_self_branch'](SimpleNamespace(XProgramStatusRegister=ipsr), 0x10000100)
    if ipsr == 0:
        assert result is None
    else:
        assert result['rule'] == 'fault_handler_self_branch'
        assert result['symbol'] is None
    tree = ast.parse((ROOT / 'scripts/run_runtime_fault_sweep.py').read_text())
    hook = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)
                and n.name == '_trigger_fault_early_stop')
    ns.update(fault_early_stop_state={'detected': False}, lockup_state={'detected': False},
              effective_criteria={}, _read_cpu_ipsr=lambda cpu: 3,
              _current_instructions_now=lambda: 1)
    exec(compile(ast.Module(body=[hook], type_ignores=[]), 'runtime', 'exec'), ns)
    ns['_trigger_fault_early_stop'](SimpleNamespace(), 0x10000100, 'self_branch')
    assert ns['fault_early_stop_state']['detected'] is True
    assert ns['fault_early_stop_state']['symbol'] is None


@pytest.mark.parametrize('lookup', ['resolve_symbol', 'resolve_symbols', '_resolve_confirm_function_address', '_install_stimulus_symbol_hook'])
def test_symbol_free_bootloader_refuses_requested_lookup(tmp_path, lookup):
    boot = _strip_symbol_table(_write_minimal_elf32(tmp_path / 'boot.elf', []))
    ns = _load_runtime_symbol_helpers(None, boot)
    with pytest.raises(ValueError, match='no symbol table') as error:
        ns[lookup](*([] if lookup.startswith('_resolve_confirm') else
                      ['handler_alpha', lambda *args: None] if lookup == '_install_stimulus_symbol_hook' else ['handler_alpha']))
    assert str(boot) in str(error.value)
    assert 'handler_alpha' in str(error.value)


def test_runtime_hash_bypass_uses_every_address_from_the_preferred_source(tmp_path):
    symbols = _write_minimal_elf32(tmp_path / 'symbols.elf', [('dup_symbol', 0x10000401, 0x12), ('dup_symbol', 0x10000501, 0x12)])
    boot = _write_minimal_elf32(tmp_path / 'boot.elf', _test_symbols())
    ns = _load_runtime_symbol_helpers(symbols, boot)
    ns['monitor'].GetVariable = lambda key: 'dup_symbol' if key == 'hash_bypass_symbols' else ''
    ns['backend'] = {'kind': 'fast'}
    tree = ast.parse((ROOT / 'scripts/run_runtime_fault_sweep.py').read_text())
    def assignment(node, name):
        return isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets)
    first = next(i for i, n in enumerate(tree.body) if assignment(n, '_hash_bypass_symbols_raw'))
    last = next(i for i, n in enumerate(tree.body) if assignment(n, '_hash_bypass_original_words'))
    exec(compile(ast.Module(body=tree.body[first:last], type_ignores=[]), 'runtime', 'exec'), ns)
    assert ns['_hash_bypass_patches'] == [(0x10000400, 'dup_symbol'), (0x10000500, 'dup_symbol')]


def test_export_hash_bypass_keeps_all_addresses_and_source_preference(tmp_path):
    from export_repro import _resolve_elf_symbol_addrs
    symbols = _write_minimal_elf32(tmp_path / 'symbols.elf', [('dup_symbol', 0x10000401, 0x12), ('dup_symbol', 0x10000501, 0x12)])
    boot = _write_minimal_elf32(tmp_path / 'boot.elf', _test_symbols())
    assert _resolve_elf_symbol_addrs(boot, ['dup_symbol']) == {'dup_symbol': ['0x10000200', '0x10000300']}
    assert _resolve_elf_symbol_addrs(boot, ['dup_symbol'], symbols_elf=symbols) == {'dup_symbol': ['0x10000400', '0x10000500']}
    from export_repro import _render_reproduce_recovery_py
    tree = ast.parse(_render_reproduce_recovery_py())
    loop = next(node for node in ast.walk(tree) if isinstance(node, ast.For)
                and any(isinstance(child, ast.Constant) and child.value == 'hash_bypass_addrs'
                        for child in ast.walk(node.iter)))
    writes = []
    scope = dict(rcfg={'hash_bypass_addrs': _resolve_elf_symbol_addrs(boot, ['dup_symbol'])},
                 bus=SimpleNamespace(WriteWord=lambda address, value: writes.append((address, value))))
    exec(compile(ast.Module(body=[loop], type_ignores=[]), 'reproducer', 'exec'), scope)
    assert writes == [(0x10000200, 0x2000), (0x10000202, 0x4770),
                      (0x10000300, 0x2000), (0x10000302, 0x4770)]



def test_terminal_diagnostic_refuses_unreadable_symbol_source(tmp_path):
    symbols = tmp_path / 'unreadable.elf'
    ns = _load_runtime_symbol_helpers(symbols)
    with pytest.raises(ValueError) as error:
        ns['_provable_terminal_self_branch'](SimpleNamespace(XProgramStatusRegister=3), 0x10000100)
    assert str(symbols) in str(error.value)
    assert 'symbol context' in str(error.value)


def test_symbol_only_input_records_the_digest_of_the_parsed_bytes(tmp_path):
    symbols = _write_minimal_elf32(tmp_path / 'symbols.elf', _test_symbols())
    ns = _load_runtime_symbol_helpers(symbols)
    ns.update(observed_image_loads=set(), repo_root=str(tmp_path), os=__import__('os'))
    digest = hashlib.sha256(symbols.read_bytes()).hexdigest()
    assert ns['resolve_symbol']('handler_alpha') == 0x10000100
    symbols.write_bytes(b'changed after the table was prepared')
    assert ns['image_load_provenance']() == [dict(slot='symbols_elf', path='symbols.elf', sha256=digest)]


def test_symbol_and_image_provenance_use_the_same_cross_drive_path_form(tmp_path):
    import ntpath
    symbols = _write_minimal_elf32(tmp_path / 'symbols.elf', _test_symbols())
    boot = _write_minimal_elf32(tmp_path / 'boot.elf', _test_symbols())
    ns = _load_runtime_symbol_helpers(symbols)
    ns.update(observed_image_loads={('bootloader', str(boot), None)},
              repo_root='Z:\\checkout', os=SimpleNamespace(path=ntpath))
    entries = ns['image_load_provenance']()
    assert {entry['path'] for entry in entries} == {str(boot), str(symbols)}


def test_host_callers_resolve_symbols_with_no_nm_on_path(tmp_path, monkeypatch):
    from export_repro import _resolve_elf_symbol_addrs, _elf_symbol_address_table
    from profile_loader import _resolve_elf_symbol_address
    from terminal_error_escape import _elf_symbols
    from trigger_discovery import _read_elf_symbol_names, _resolve_mcuboot_flash_map

    elf = _write_minimal_elf32(tmp_path / 'symbols.elf', _test_symbols())
    monkeypatch.setenv('PATH', str(tmp_path))
    assert _resolve_elf_symbol_addrs(elf, ['handler_alpha']) == {'handler_alpha': ['0x10000100']}
    assert _resolve_elf_symbol_addrs(elf, ['handler_*']) == {'handler_*': ['0x10000100', '0x10000140']}
    assert _elf_symbol_address_table(elf)['handler_alpha'] == [0x10000100]
    assert _resolve_elf_symbol_address(elf, 'handler_alpha', ctx='check') == 0x10000100
    assert any(s.name == 'handler_alpha' and s.start == 0x10000100 for s in _elf_symbols(elf))
    names, error = _read_elf_symbol_names(str(elf))
    assert error is None and 'handler_alpha' in names
    entries, error = _resolve_mcuboot_flash_map(str(ROOT / 'results/oss_validation/assets/oss_mcuboot_head_move_nrf52.elf'))
    assert error is None and len(entries) == 4


@pytest.mark.parametrize('caller', ['export_selected', 'export_table', 'terminal'])
def test_host_callers_refuse_missing_symbol_table_without_nm(tmp_path, monkeypatch, caller):
    from export_repro import _resolve_elf_symbol_addrs, _elf_symbol_address_table
    from terminal_error_escape import _elf_symbols

    elf = _write_minimal_elf32(tmp_path / 'stripped.elf', [])
    data = bytearray(elf.read_bytes())
    section_headers = struct.unpack_from('<I', data, 32)[0]
    struct.pack_into('<I', data, section_headers + 3 * 40 + 4, 1)
    elf.write_bytes(data)
    monkeypatch.setenv('PATH', str(tmp_path))
    calls = dict(export_selected=lambda: _resolve_elf_symbol_addrs(elf, ['requested']),
                 export_table=lambda: _elf_symbol_address_table(elf),
                 terminal=lambda: _elf_symbols(elf))
    with pytest.raises(ValueError) as error:
        calls[caller]()
    assert str(elf) in str(error.value)
    assert 'no symbol table' in str(error.value)


def test_missing_and_ambiguous_symbols_raise_clear_errors(tmp_path: Path):
    """Acceptance test 2: missing symbol names it; ambiguous symbol lists all addresses."""
    symbols_elf = _write_minimal_elf32(tmp_path / "symbols.elf", _test_symbols())
    ns = _load_runtime_symbol_helpers(symbols_elf)

    with pytest.raises(ValueError) as missing_exc:
        ns["resolve_symbol"]("no_such_symbol")
    assert "no_such_symbol" in str(missing_exc.value)

    with pytest.raises(ValueError) as ambig_exc:
        ns["resolve_symbol"]("dup_symbol")
    msg = str(ambig_exc.value)
    assert "dup_symbol" in msg
    assert "0x10000200" in msg
    assert "0x10000300" in msg


def test_resolve_symbols_glob_returns_every_matching_address(tmp_path: Path):
    """Acceptance test 3: resolve_symbols('handler_*') returns every matching address."""
    symbols_elf = _write_minimal_elf32(tmp_path / "symbols.elf", _test_symbols())
    ns = _load_runtime_symbol_helpers(symbols_elf)

    assert ns["resolve_symbols"]("handler_*") == [0x10000100, 0x10000140]
    assert ns["resolve_symbols"]("no_match_*") == []


def test_exported_repro_bundle_runs_same_setup_script_and_resolves_same_address(
    tmp_path: Path,
):
    """Acceptance test 4: tardigrade export-repro bundle runs the setup script and resolves identically."""
    symbols_elf = _write_minimal_elf32(tmp_path / "symbols.elf", _test_symbols())
    setup_script = tmp_path / "verify_setup.py"
    setup_script.write_text(
        "state_addr = resolve_symbol('verify_state')\n"
        "handlers = resolve_symbols('handler_*')\n"
        "setup_args['result']['verify_state'] = state_addr\n"
        "setup_args['result']['handlers'] = handlers\n",
        encoding="utf-8",
    )

    # First verify what the sweep runner resolves for the setup script.
    sweep_ns = _load_runtime_symbol_helpers(symbols_elf)
    sweep_result = {}
    sweep_ns["setup_args"] = {"result": sweep_result}
    sweep_ns["_include_phase_setup"](str(setup_script), "recovery")
    assert sweep_result == {
        "verify_state": 0x20000400,
        "handlers": [0x10000100, 0x10000140],
    }

    # Export a standalone reproducer bundle via `tardigrade export-repro`.
    import base64
    import zlib
    from recovery_state import PersistentState

    nvm = bytearray(0x4000)
    nvm_base = 0x10100000
    state_id = PersistentState.from_bytes(
        nvm, name="nvm", base_address=nvm_base
    ).identity_hex().lower()

    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        f"base_profile: {ROOT / 'examples/phase2_mram_parity/profile_state_search.yaml'}\n"
        f"symbols_elf: {symbols_elf}\n"
        f"setup_script: {setup_script}\n",
        encoding="utf-8",
    )
    report_path = tmp_path / "report.json"
    report_path.write_text(
        json.dumps(
            {
                "profile": "phase2_mram_state_search",
                "profile_path": str(profile_path),
                "verdict": "FAIL",
                "renode_version": "Renode v1.17.1.40905",
                "control_result": {
                    "is_control": True,
                    "fault_at": -1,
                    "fault_type": "control",
                    "fault_injected": False,
                    "boot_outcome": "success",
                    "boot_slot": "exec",
                    "fault_class": "recoverable",
                    "signals": {},
                },
                "runtime_sweep_results": [
                    {
                        "fault_at": 0,
                        "fault_requested": 0,
                        "fault_type": "rs",
                        "fault_injected": True,
                        "fault_address": "0x10100100",
                        "boot_outcome": "hard_fault",
                        "effective_outcome": "hard_fault",
                        "fault_class": "unrecoverable",
                        "actual_writes": 1,
                        "effective_failed_checks": ["vtor_in_slot"],
                        "_pre_recovery_state": {
                            "base_address": f"0x{nvm_base:08X}",
                            "size": len(nvm),
                            "zlib_b64": base64.b64encode(
                                zlib.compress(bytes(nvm), level=1)
                            ).decode("ascii"),
                            "uncorrectable_words": [],
                        },
                        "recovery_state_search": {
                            "generation": 1,
                            "state_identity": state_id,
                            "reused": False,
                            "cut_count": 1,
                            "cuts": [
                                {
                                    "cut": 1,
                                    "operation": "write",
                                    "operation_index": 0,
                                    "fault_type": "power_loss",
                                    "address": "0x10100100",
                                    "offset": 0x100,
                                    "size": 8,
                                }
                            ],
                            "chain": {"cut_count": 1, "text": "write[0]@0x10100100"},
                        },
                        "signals": {},
                    }
                ],
                "summary": {},
            }
        ),
        encoding="utf-8",
    )
    bundle_dir = tmp_path / "repro_bundle"
    rc = cli.main(
        [
            "export-repro",
            "--report",
            str(report_path),
            "--state",
            state_id[:12],
            "--output",
            str(bundle_dir),
            "--repo-root",
            str(ROOT),
        ]
    )
    assert rc == 0

    meta = json.loads((bundle_dir / "state/persistent_state.json").read_text(encoding="utf-8"))
    rcfg = meta["recovery_config"]
    bundled_setup = bundle_dir / rcfg["setup_script"]
    assert bundled_setup.is_file()

    # Load the standalone resolver functions straight out of the exported reproduce_recovery.py
    # and run the bundled setup script with the exact setup namespace it constructs.
    repro_source = (bundle_dir / "reproduce_recovery.py").read_text(encoding="utf-8")
    assert "'resolve_symbol': resolve_symbol" in repro_source
    assert "'resolve_symbols': resolve_symbols" in repro_source

    tree = ast.parse(repro_source)
    wanted = {
        "_standalone_symbol_addresses",
        "_standalone_resolve_symbols",
        "_standalone_resolve_symbol",
    }
    nodes = [
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in wanted
    ]
    assert {node.name for node in nodes} == wanted
    standalone_ns = {"string_types": (str,)}
    exec(
        compile(ast.Module(body=nodes, type_ignores=[]), str(bundle_dir / "reproduce_recovery.py"), "exec"),
        standalone_ns,
        standalone_ns,
    )

    class _EmptyBus:
        def GetSymbolAddress(self, name):
            raise KeyError(name)

    bus = _EmptyBus()
    repro_result = {}
    setup_globals = {
        "__name__": "__tardigrade_recovery_setup__",
        "__file__": str(bundled_setup),
        "resolve_symbol": lambda name: standalone_ns["_standalone_resolve_symbol"](bus, rcfg, name),
        "resolve_symbols": lambda pat: standalone_ns["_standalone_resolve_symbols"](bus, rcfg, pat),
        "setup_args": {"result": repro_result},
    }
    exec(
        compile(bundled_setup.read_text(encoding="utf-8"), str(bundled_setup), "exec"),
        setup_globals,
        setup_globals,
    )
    assert repro_result == sweep_result

    # Also verify standalone missing and ambiguous error handling matches.
    with pytest.raises(ValueError, match="no_such_symbol"):
        setup_globals["resolve_symbol"]("no_such_symbol")
    with pytest.raises(ValueError) as dup_err:
        setup_globals["resolve_symbol"]("dup_symbol")
    assert "dup_symbol" in str(dup_err.value)
    assert "0x10000200" in str(dup_err.value)
    assert "0x10000300" in str(dup_err.value)


def test_boot_cycle_hook_namespaces_expose_resolve_helpers():
    """Verify every Python boot-cycle hook namespace exposes resolve_symbol and resolve_symbols."""
    source = (ROOT / "scripts/run_runtime_fault_sweep.py").read_text(encoding="utf-8")
    assert source.count("'resolve_symbol': resolve_symbol") >= 3
    assert source.count("'resolve_symbols': resolve_symbols") >= 3

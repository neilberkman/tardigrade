# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_bootloader  # noqa: E402
import load_peripherals  # noqa: E402
import peripheral_sources  # noqa: E402
import profile_loader  # noqa: E402
import renode_runner  # noqa: E402
from audit_session import PersistentAuditSession  # noqa: E402


UNUSED_CONTROLLER_SOURCES = (
    "STM32F1FlashController.cs",
    "STM32F4FlashController.cs",
    "STM32F4FlashInterceptor.cs",
    "STM32F4FastFlash.cs",
    "STM32H7FlashController.cs",
    "STM32H7FastFlash.cs",
    "STM32L4FlashController.cs",
    "NRF52NVMC.cs",
    "CFIFlash.cs",
    "SPINORFlash.cs",
    "I2CEEPROM.cs",
)


def _renode_test_bin() -> str | None:
    configured = os.environ.get("RENODE_TEST", "renode-test")
    if configured.startswith("docker://"):
        return configured
    return shutil.which(configured)


def _renode_bin() -> str | None:
    rt = _renode_test_bin()
    if not rt or rt.startswith("docker://"):
        return shutil.which("renode")
    sibling = Path(rt).resolve().with_name("renode")
    if sibling.is_file():
        return str(sibling)
    return shutil.which("renode")


def test_resolve_runtime_peripheral_sources_custom_memory_tracker_omits_unused_controllers(
    tmp_path: Path,
) -> None:
    """Acceptance test 1 (resolver): custom memory tracker platform excludes unused controllers."""
    repl = tmp_path / "custom_tracker.repl"
    repl.write_text(
        textwrap.dedent(
            """
            cpu: CPU.CortexM @ sysbus
                cpuType: "cortex-m4"
                nvic: nvic
            nvic: IRQControllers.NVIC @ sysbus 0xE000E000
            flash: Memory.CustomMemoryFaultTracker @ sysbus 0x08000000
                size: 0x10000
            """
        ).lstrip(),
        encoding="utf-8",
    )

    resolved = peripheral_sources.resolve_runtime_peripheral_sources(
        repl, REPO_ROOT
    )
    names = [p.name for p in resolved]

    assert "CustomMemoryFaultTracker.cs" in names
    assert "PowerResetDomain.cs" in names
    assert "ITardigradeFaultInjectable.cs" in names
    for unused in UNUSED_CONTROLLER_SOURCES:
        assert unused not in names, f"unused controller {unused} should not be compiled"
    assert "NVMemoryController.cs" not in names

    sources = peripheral_sources.PeripheralSources.scan_directories(
        peripheral_sources.peripheral_search_dirs(REPO_ROOT)
    )
    assert sources.include_order_problems(names) == []


def test_resolve_runtime_peripheral_sources_handles_platform_included_and_extra_peripherals(
    tmp_path: Path,
) -> None:
    """Platform-included sources stay out of precompile list; extra peripherals pull in transitive deps."""
    extra_cs = tmp_path / "CustomBoardStub.cs"
    extra_cs.write_text(
        textwrap.dedent(
            """
            using Antmicro.Renode.Peripherals.Memory;
            namespace Antmicro.Renode.Peripherals.Miscellaneous {
                public class CustomBoardStub {
                    public ITardigradeFaultInjectable Target { get; set; }
                }
            }
            """
        ).lstrip(),
        encoding="utf-8",
    )

    h7_repl = REPO_ROOT / "platforms" / "stm32h743_tardigrade.repl"
    resolved = peripheral_sources.resolve_runtime_peripheral_sources(
        h7_repl,
        REPO_ROOT,
        extra_peripherals=[extra_cs, REPO_ROOT / "peripherals" / "PowerResetDomain.cs"],
    )
    names = [p.name for p in resolved]

    # STM32H7Constructors.cs is included by stm32h743_tardigrade.repl itself.
    assert "STM32H7Constructors.cs" not in names
    assert "STM32H7FlashController.cs" in names
    assert "TraceReplayEngine.cs" in names
    assert "PowerResetDomain.cs" in names
    assert names.count("PowerResetDomain.cs") == 1
    assert names[-1] == "CustomBoardStub.cs"
    assert "NRF52NVMC.cs" not in names
    assert "STM32F4FlashController.cs" not in names


def test_attach_peripheral_compile_vars_anchors_cache_and_keeps_calibration_key_stable(
    tmp_path: Path,
) -> None:
    profile = profile_loader.load_profile(
        REPO_ROOT / "examples/mram_ecc_record_recovery/profile_handled.yaml",
        repo_root=REPO_ROOT,
    )
    base_vars = profile.robot_vars(REPO_ROOT)
    work_a = tmp_path / "work_a"
    work_b = tmp_path / "work_b"
    work_a.mkdir()
    work_b.mkdir()

    xdg_cache = tmp_path / "xdg_cache"
    shared_env = {"XDG_CACHE_HOME": str(xdg_cache)}
    vars_a = renode_runner.attach_peripheral_compile_vars(
        base_vars, profile, REPO_ROOT, work_a, env=shared_env
    )
    vars_b = renode_runner.attach_peripheral_compile_vars(
        base_vars, profile, REPO_ROOT, work_b, env=shared_env
    )
    map_a = dict(v.split(":", 1) for v in vars_a if ":" in v)
    map_b = dict(v.split(":", 1) for v in vars_b if ":" in v)

    expected_shared = str((xdg_cache / "tardigrade" / "peripherals").resolve())
    assert map_a["PERIPHERAL_CACHE_ENABLED"] == "true"
    assert map_a["PERIPHERAL_CACHE_DIR"] == expected_shared
    assert map_b["PERIPHERAL_CACHE_DIR"] == expected_shared
    assert Path(map_a["PERIPHERAL_CACHE_DIR"]).is_dir()

    # Explicit TARDIGRADE_PERIPHERAL_CACHE_DIR overrides XDG_CACHE_HOME.
    explicit_cache = tmp_path / "explicit_periph_cache"
    vars_explicit = renode_runner.attach_peripheral_compile_vars(
        base_vars,
        profile,
        REPO_ROOT,
        work_a,
        env={
            "XDG_CACHE_HOME": str(xdg_cache),
            renode_runner.PERIPHERAL_CACHE_DIR_ENV: str(explicit_cache),
        },
    )
    map_explicit = dict(v.split(":", 1) for v in vars_explicit if ":" in v)
    assert map_explicit["PERIPHERAL_CACHE_DIR"] == str(explicit_cache.resolve())
    assert Path(map_explicit["PERIPHERAL_CACHE_DIR"]).is_dir()
    sources_list = [Path(p).name for p in map_a["PERIPHERAL_SOURCES"].split(",")]
    assert "NVMemoryController.cs" in sources_list
    assert "PowerResetDomain.cs" in sources_list
    for unused in UNUSED_CONTROLLER_SOURCES:
        assert unused not in sources_list

    # Re-attaching in a child work_dir preserves the existing PERIPHERAL_CACHE_DIR.
    child_vars = renode_runner.attach_peripheral_compile_vars(
        vars_explicit, profile, REPO_ROOT, work_a / "worker_1", env=shared_env
    )
    child_map = dict(v.split(":", 1) for v in child_vars if ":" in v)
    assert child_map["PERIPHERAL_CACHE_DIR"] == map_explicit["PERIPHERAL_CACHE_DIR"]

    # Disabling cache via env keeps selective PERIPHERAL_SOURCES but disables cache.
    disabled_vars = renode_runner.attach_peripheral_compile_vars(
        base_vars,
        profile,
        REPO_ROOT,
        work_a,
        env={
            "XDG_CACHE_HOME": str(xdg_cache),
            renode_runner.PERIPHERAL_CACHE_DISABLE_ENV: "1",
        },
    )
    disabled_map = dict(v.split(":", 1) for v in disabled_vars if ":" in v)
    assert disabled_map["PERIPHERAL_CACHE_ENABLED"] == "false"
    assert "PERIPHERAL_CACHE_DIR" not in disabled_map
    assert disabled_map["PERIPHERAL_SOURCES"] == map_a["PERIPHERAL_SOURCES"]

    # Different PERIPHERAL_CACHE_DIR values must not perturb calibration cache keys.
    key_base = audit_bootloader._compute_calibration_cache_key(
        profile,
        REPO_ROOT,
        renode_test="docker://example@sha256:" + "a" * 64,
        robot_suite="tests/ota_fault_point.robot",
        robot_vars=base_vars,
    )
    key_a = audit_bootloader._compute_calibration_cache_key(
        profile,
        REPO_ROOT,
        renode_test="docker://example@sha256:" + "a" * 64,
        robot_suite="tests/ota_fault_point.robot",
        robot_vars=vars_a,
    )
    key_b = audit_bootloader._compute_calibration_cache_key(
        profile,
        REPO_ROOT,
        renode_test="docker://example@sha256:" + "a" * 64,
        robot_suite="tests/ota_fault_point.robot",
        robot_vars=vars_explicit,
    )
    assert key_a == key_base
    assert key_b == key_base


def test_load_or_compile_peripherals_reuse_and_invalidation(tmp_path: Path) -> None:
    src_a = tmp_path / "A.cs"
    src_b = tmp_path / "Extra.cs"
    src_a.write_text("class A {}\n", encoding="utf-8")
    src_b.write_text("class Extra { int v = 1; }\n", encoding="utf-8")
    cache_dir = tmp_path / "work" / ".peripheral_cache"
    tmp_out = tmp_path / "compiler_out"
    tmp_out.mkdir()

    compiled_calls = []
    scanned_calls = []

    def fake_compile(paths):
        idx = len(compiled_calls) + 1
        compiled_calls.append(list(paths))
        out = tmp_out / f"compiled_{idx}.dll"
        out.write_bytes(f"DLL-{idx}-".encode("ascii") + src_b.read_bytes())
        return str(out)

    def fake_scan(dll_path):
        scanned_calls.append(str(dll_path))
        return Path(dll_path).is_file()

    # First run compiles once and stores in cache_dir.
    r1 = load_peripherals.load_or_compile_peripherals(
        [str(src_a), str(src_b)],
        cache_dir=str(cache_dir),
        cache_enabled=True,
        emulator_identity="renode-1.17.1-abc",
        compiler_options="opt-v1",
        compile_fn=fake_compile,
        scan_fn=fake_scan,
    )
    assert r1["cache_hit"] is False
    assert "[tardigrade-peripherals] compiled:" in r1["message"]
    assert len(compiled_calls) == 1
    assert Path(r1["assembly_path"]).parent == cache_dir

    # Second run with identical sources/emulator/options hits the cache without compiling.
    r2 = load_peripherals.load_or_compile_peripherals(
        [str(src_a), str(src_b)],
        cache_dir=str(cache_dir),
        cache_enabled=True,
        emulator_identity="renode-1.17.1-abc",
        compiler_options="opt-v1",
        compile_fn=fake_compile,
        scan_fn=fake_scan,
    )
    assert r2["cache_hit"] is True
    assert "[tardigrade-peripherals] cache hit:" in r2["message"]
    assert r2["key"] == r1["key"]
    assert r2["assembly_path"] == r1["assembly_path"]
    assert len(compiled_calls) == 1

    # Editing Extra.cs invalidates the cache key and triggers recompilation.
    src_b.write_text("class Extra { int v = 2; }\n", encoding="utf-8")
    r3 = load_peripherals.load_or_compile_peripherals(
        [str(src_a), str(src_b)],
        cache_dir=str(cache_dir),
        cache_enabled=True,
        emulator_identity="renode-1.17.1-abc",
        compiler_options="opt-v1",
        compile_fn=fake_compile,
        scan_fn=fake_scan,
    )
    assert r3["cache_hit"] is False
    assert r3["key"] != r1["key"]
    assert len(compiled_calls) == 2

    # Changing emulator build identity invalidates the cache.
    r4 = load_peripherals.load_or_compile_peripherals(
        [str(src_a), str(src_b)],
        cache_dir=str(cache_dir),
        cache_enabled=True,
        emulator_identity="renode-1.17.2-def",
        compiler_options="opt-v1",
        compile_fn=fake_compile,
        scan_fn=fake_scan,
    )
    assert r4["cache_hit"] is False
    assert r4["key"] != r3["key"]
    assert len(compiled_calls) == 3

    # Changing compiler options invalidates the cache.
    r5 = load_peripherals.load_or_compile_peripherals(
        [str(src_a), str(src_b)],
        cache_dir=str(cache_dir),
        cache_enabled=True,
        emulator_identity="renode-1.17.2-def",
        compiler_options="opt-v2",
        compile_fn=fake_compile,
        scan_fn=fake_scan,
    )
    assert r5["cache_hit"] is False
    assert r5["key"] != r4["key"]
    assert len(compiled_calls) == 4

    # Disabling cache always compiles directly without writing to cache_dir.
    r6 = load_peripherals.load_or_compile_peripherals(
        [str(src_a), str(src_b)],
        cache_dir=str(cache_dir),
        cache_enabled=False,
        emulator_identity="renode-1.17.2-def",
        compiler_options="opt-v2",
        compile_fn=fake_compile,
        scan_fn=fake_scan,
    )
    assert r6["cache_hit"] is False
    assert "cache=disabled" in r6["message"]
    assert len(compiled_calls) == 5


class _StubPeripheralBuild:
    """Stub compile and scan functions; a scan loads only a complete stub build."""

    def __init__(self, tmp_path: Path) -> None:
        self.source = tmp_path / "Periph.cs"
        self.source.write_text("class Periph {}\n", encoding="utf-8")
        self.cache_dir = tmp_path / "cache"
        self.out_dir = tmp_path / "compiler_out"
        self.out_dir.mkdir()
        self.compiled: list[bytes] = []
        self.scanned: list[tuple[str, bytes]] = []
        self.during_compile = None

    def compile(self, paths):
        content = f"DLL-{len(self.compiled) + 1}-complete".encode("ascii")
        self.compiled.append(content)
        out = self.out_dir / f"compiled_{len(self.compiled)}.dll"
        out.write_bytes(content)
        if self.during_compile is not None:
            self.during_compile()
        return str(out)

    def scan(self, dll_path):
        content = Path(dll_path).read_bytes()
        self.scanned.append((str(dll_path), content))
        return content.startswith(b"DLL-") and content.endswith(b"-complete")

    def load(self):
        return load_peripherals.load_or_compile_peripherals(
            [str(self.source)],
            cache_dir=str(self.cache_dir),
            emulator_identity="renode-x",
            compile_fn=self.compile,
            scan_fn=self.scan,
        )


def test_unloadable_cached_assembly_is_replaced_by_the_fresh_build(tmp_path: Path) -> None:
    build = _StubPeripheralBuild(tmp_path)
    first = build.load()
    cached = Path(first["assembly_path"])
    assert cached.parent == build.cache_dir
    assert cached.read_bytes() == build.compiled[0]

    # The file under the cache name is left empty, as after a host crash
    # between the publish and the data reaching the disk.
    cached.write_bytes(b"")
    build.scanned.clear()

    second = build.load()

    assert second["cache_hit"] is False
    assert "cache=replaced" in second["message"]
    assert len(build.compiled) == 2
    assert second["assembly_path"] == str(cached)
    assert cached.read_bytes() == build.compiled[1]
    # The unloadable file was tried once; the assembly loaded is the fresh build.
    assert build.scanned == [(str(cached), b""), (str(cached), build.compiled[1])]
    assert [p.name for p in build.cache_dir.iterdir()] == [cached.name]

    third = build.load()
    assert third["cache_hit"] is True
    assert third["assembly_path"] == str(cached)
    assert len(build.compiled) == 2


def test_cached_assembly_is_synced_under_a_temporary_name_before_it_is_visible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build = _StubPeripheralBuild(tmp_path)
    key = load_peripherals.compute_peripheral_cache_key(
        [str(build.source)], emulator_identity="renode-x"
    )
    cached = build.cache_dir / f"peripherals-{key[:32]}.dll"
    synced: list[tuple[list[str], bytes | None]] = []
    real_fsync = os.fsync

    def recording_fsync(fd):
        real_fsync(fd)
        names = sorted(p.name for p in build.cache_dir.iterdir())
        synced.append((names, cached.read_bytes() if cached.exists() else None))

    monkeypatch.setattr(load_peripherals.os, "fsync", recording_fsync)

    first = build.load()
    assert first["assembly_path"] == str(cached)
    # When the copy was synced it had a temporary name only.
    assert len(synced) == 1
    names, visible = synced[0]
    assert visible is None
    assert len(names) == 1 and names[0].endswith(".tmp")
    assert cached.read_bytes() == build.compiled[0]

    # Replacing an unloadable file: the old bytes stay under the cache name
    # until the synced copy is renamed over them.
    cached.write_bytes(b"torn")
    synced.clear()
    build.load()
    assert len(synced) == 1
    names, visible = synced[0]
    assert visible == b"torn"
    assert sorted(n for n in names if n != cached.name)[0].endswith(".tmp")
    assert cached.read_bytes() == build.compiled[1]
    assert [p.name for p in build.cache_dir.iterdir()] == [cached.name]


def test_unloadable_assembly_published_during_compile_is_replaced(tmp_path: Path) -> None:
    build = _StubPeripheralBuild(tmp_path)
    key = load_peripherals.compute_peripheral_cache_key(
        [str(build.source)], emulator_identity="renode-x"
    )
    cached = build.cache_dir / f"peripherals-{key[:32]}.dll"

    def other_session_leaves_partial_file():
        build.cache_dir.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(b"DLL-partial")

    build.during_compile = other_session_leaves_partial_file
    result = build.load()

    assert result["cache_hit"] is False
    assert "cache=replaced" in result["message"]
    assert result["assembly_path"] == str(cached)
    assert cached.read_bytes() == build.compiled[0]
    assert build.scanned == [
        (str(cached), b"DLL-partial"),
        (str(cached), build.compiled[0]),
    ]


def test_loadable_assembly_published_first_by_another_session_is_kept(tmp_path: Path) -> None:
    build = _StubPeripheralBuild(tmp_path)
    key = load_peripherals.compute_peripheral_cache_key(
        [str(build.source)], emulator_identity="renode-x"
    )
    cached = build.cache_dir / f"peripherals-{key[:32]}.dll"
    other = b"DLL-other-session-complete"

    def other_session_publishes_first():
        build.cache_dir.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(other)

    build.during_compile = other_session_publishes_first
    result = build.load()

    assert result["cache_hit"] is False
    assert result["assembly_path"] == str(cached)
    assert cached.read_bytes() == other
    assert build.scanned == [(str(cached), other)]
    assert [p.name for p in build.cache_dir.iterdir()] == [cached.name]


def test_load_peripherals_is_ironpython_27_compatible() -> None:
    """scripts/load_peripherals.py runs inside Renode's IronPython 2.7 engine."""
    source = (SCRIPTS_DIR / "load_peripherals.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        assert not isinstance(node, ast.JoinedStr), "f-strings are not valid in IronPython 2.7"
        assert not isinstance(node, ast.AnnAssign), "type annotations are not valid in IronPython 2.7"
        assert not isinstance(node, ast.Nonlocal), "nonlocal is not valid in IronPython 2.7"
        if isinstance(node, ast.FunctionDef):
            assert not node.args.kwonlyargs, (
                f"keyword-only args in {node.name} are not valid in IronPython 2.7"
            )
            assert node.returns is None, (
                f"return annotation in {node.name} is not valid in IronPython 2.7"
            )


@pytest.mark.skipif(
    _renode_test_bin() is None,
    reason="live Renode peripheral cache test requires renode-test",
)
def test_renode_live_selective_compile_and_cache_hit_parity(tmp_path: Path) -> None:
    """Live Acceptance tests 1 & 2: selective compile, cache hit on second session, identical rows."""
    renode_test = _renode_test_bin()
    assert renode_test is not None
    profile = profile_loader.load_profile(
        REPO_ROOT / "examples/mram_ecc_record_recovery/profile_handled.yaml",
        repo_root=REPO_ROOT,
    )
    base_vars = profile.robot_vars(REPO_ROOT) + [
        "EVALUATION_MODE:execute",
        "PROGRESS_STALL_TIMEOUT_S:5",
    ]
    cache_dir = tmp_path / "shared_work" / ".peripheral_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached_vars = list(base_vars) + [f"PERIPHERAL_CACHE_DIR:{cache_dir}"]

    def _run_session(work_subdir: Path, extra_vars: list[str], disable_cache: bool = False):
        prev = os.environ.get(renode_runner.PERIPHERAL_CACHE_DISABLE_ENV)
        if disable_cache:
            os.environ[renode_runner.PERIPHERAL_CACHE_DISABLE_ENV] = "1"
        else:
            os.environ.pop(renode_runner.PERIPHERAL_CACHE_DISABLE_ENV, None)
        try:
            session = PersistentAuditSession(
                repo_root=REPO_ROOT,
                renode_test=renode_test,
                robot_suite=str(REPO_ROOT / "tests/ota_fault_point.robot"),
                profile=profile,
                robot_vars=extra_vars,
                work_dir=work_subdir,
            )
            session.start()
            try:
                control = session.run_control(timeout_s=120.0)
                stdout_text = session.stdout_log.read_text(encoding="utf-8", errors="replace")
                return session.startup_s, stdout_text, control
            finally:
                session.close()
        finally:
            if prev is None:
                os.environ.pop(renode_runner.PERIPHERAL_CACHE_DISABLE_ENV, None)
            else:
                os.environ[renode_runner.PERIPHERAL_CACHE_DISABLE_ENV] = prev

    t1, log1, row1 = _run_session(tmp_path / "s1", cached_vars)
    t2, log2, row2 = _run_session(tmp_path / "s2", cached_vars)
    _, log_nocache, row_nocache = _run_session(
        tmp_path / "s_nocache", base_vars, disable_cache=True
    )

    # AT1: only used sources compiled, zero unused controllers in session log.
    assert "[tardigrade-peripherals] compiled:" in log1
    for unused in UNUSED_CONTROLLER_SOURCES:
        assert unused not in log1

    # AT2: second session records a cache hit, starts faster, and produces identical outcome.
    assert "[tardigrade-peripherals] cache hit:" in log2
    assert "[tardigrade-peripherals] compiled:" not in log2
    assert "[tardigrade-peripherals] compiled:" in log_nocache
    assert "cache=disabled" in log_nocache

    m1 = re.search(r"compile_s=([0-9.]+)", log1)
    m2 = re.search(r"load_s=([0-9.]+)", log2)
    assert m1 is not None and m2 is not None
    assert float(m2.group(1)) < float(m1.group(1))
    assert t2 < t1

    for key in ("boot_outcome", "fault_injected", "final_vtor", "vtor_in_exec_slot"):
        if key in row_nocache:
            assert row1.get(key) == row_nocache.get(key)
            assert row2.get(key) == row_nocache.get(key)


@pytest.mark.skipif(
    _renode_bin() is None,
    reason="live Renode invalidation test requires renode binary",
)
def test_renode_live_extra_peripheral_edit_invalidates_and_recompiles(
    tmp_path: Path,
) -> None:
    """Live Acceptance test 3: editing an extra peripheral recompiles and exposes new behavior."""
    renode = _renode_bin()
    assert renode is not None
    cache_dir = tmp_path / "shared_work" / ".peripheral_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    extra_cs = tmp_path / "DynamicMarkerPeripheral.cs"

    def _write_stub(magic: str) -> None:
        extra_cs.write_text(
            textwrap.dedent(
                f"""
                using Antmicro.Renode.Core;
                using Antmicro.Renode.Peripherals.Bus;
                namespace Antmicro.Renode.Peripherals.Miscellaneous {{
                    public class DynamicMarkerPeripheral : IDoubleWordPeripheral, IKnownSize {{
                        public uint ReadDoubleWord(long offset) => {magic}u;
                        public void WriteDoubleWord(long offset, uint value) {{}}
                        public void Reset() {{}}
                        public long Size => 0x100;
                    }}
                }}
                """
            ).lstrip(),
            encoding="utf-8",
        )

    def _run_probe() -> str:
        srcs = ",".join([
            str(REPO_ROOT / "peripherals/ITardigradeFaultInjectable.cs"),
            str(REPO_ROOT / "peripherals/PowerResetDomain.cs"),
            str(extra_cs),
        ])
        script = (
            f'$peripheral_sources_csv="{srcs}"; '
            f'$peripheral_cache_dir="{cache_dir}"; '
            '$peripheral_cache_enabled="true"; '
            f'include @{REPO_ROOT / "scripts/load_peripherals.py"}; '
            'mach create; '
            'machine LoadPlatformDescriptionFromString "marker: Miscellaneous.DynamicMarkerPeripheral @ sysbus 0x50000000"; '
            'sysbus ReadDoubleWord 0x50000000; '
            'quit'
        )
        proc = subprocess.run(
            [renode, "--disable-xwt", "--console", "--hide-log", "-e", script],
            capture_output=True,
            text=True,
            timeout=120,
            check=True,
        )
        return proc.stdout + "\n" + proc.stderr

    _write_stub("0x11223344")
    out1 = _run_probe()
    assert "[tardigrade-peripherals] compiled:" in out1
    assert "0x11223344" in out1

    out1_cached = _run_probe()
    assert "[tardigrade-peripherals] cache hit:" in out1_cached
    assert "0x11223344" in out1_cached

    _write_stub("0x55667788")
    out2 = _run_probe()
    assert "[tardigrade-peripherals] compiled:" in out2
    assert "[tardigrade-peripherals] cache hit:" not in out2
    assert "0x55667788" in out2


def test_disable_peripheral_batch_compile_env_omits_peripheral_sources(tmp_path: Path) -> None:
    """Item 228: TARDIGRADE_DISABLE_PERIPHERAL_BATCH_COMPILE=1 opts out to per-file include."""
    import renode_runner

    repl = REPO_ROOT / "platforms/cortex_m4_flash_fast.repl"
    base_vars = [f"PLATFORM_REPL:{repl}"]

    default_vars = renode_runner.attach_peripheral_compile_vars(
        base_vars, profile=None, repo_root=REPO_ROOT, work_dir=tmp_path, env={}
    )
    assert any(v.startswith("PERIPHERAL_SOURCES:") for v in default_vars)

    opt_out_vars = renode_runner.attach_peripheral_compile_vars(
        base_vars,
        profile=None,
        repo_root=REPO_ROOT,
        work_dir=tmp_path,
        env={"TARDIGRADE_DISABLE_PERIPHERAL_BATCH_COMPILE": "1"},
    )
    assert opt_out_vars == base_vars
    assert not any(v.startswith("PERIPHERAL_SOURCES:") for v in opt_out_vars)

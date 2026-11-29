"""scripts/check_repro_bundle.py: what it stages and how it reads a Renode run."""

from __future__ import annotations

import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import check_repro_bundle as checker  # noqa: E402


def _fake_renode(tmp_path: Path, fail_on: str = "") -> str:
    """A stand-in that runs a staged script the way Renode does: line by line,
    stopping at the first line that fails."""
    path = tmp_path / "fake-renode"
    path.write_text(
        f"#!{sys.executable}\n"
        "import re, sys\n"
        f"fail_on = {fail_on!r}\n"
        "script = re.search(r'include @(.*?);', sys.argv[-1]).group(1)\n"
        "for line in open(script):\n"
        "    line = line.strip()\n"
        "    if fail_on and fail_on in line:\n"
        "        print('error CS0246: ' + line)\n"
        "        break\n"
        "    marker = re.match(r'python \"open\\((.*), \\'w\\'\\)', line)\n"
        "    if marker:\n"
        "        open(eval(marker.group(1)), 'w').write('ok')\n",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


def test_every_tracked_platform_is_checked_with_the_exporters_own_list():
    file_sets = checker.bundle_file_sets(ROOT)
    platform_sets = [fs for fs in file_sets if fs["variant"] == "platform"]
    checked = sorted(p["name"] for fs in platform_sets for p in fs["platforms"])
    assert checked == sorted(path.name for path in (ROOT / "platforms").glob("*.repl"))
    # The profile-driven additions are checked too.
    assert {fs["variant"] for fs in file_sets} == {"platform", "otp_peripheral", "nvm_controller"}
    assert any(
        "OTPMemory.cs" in [p.name for p in fs["peripheral_files"]]
        for fs in file_sets if fs["variant"] == "otp_peripheral"
    )
    assert any(
        "GenericNvmController.cs" in [p.name for p in fs["peripheral_files"]]
        for fs in file_sets if fs["variant"] == "nvm_controller"
    )


def test_a_staged_set_holds_only_the_bundled_files_and_loads_them_as_a_bundle_does(tmp_path):
    file_set = next(
        fs for fs in checker.bundle_file_sets(ROOT, [ROOT / "platforms/stm32f4.repl"])
        if fs["variant"] == "platform"
    )
    script, markers = checker.stage_bundle_files(file_set, tmp_path / "bundle")
    staged = sorted(p.name for p in (tmp_path / "bundle/peripherals").iterdir())
    assert staged == sorted(p.name for p in file_set["peripheral_files"])
    assert "FlashTiming.cs" in staged
    lines = script.read_text(encoding="utf-8").splitlines()
    includes = [line for line in lines if line.startswith("include ")]
    assert includes == checker.peripheral_include_lines(
        file_set["platforms"][0]["repl_files"], file_set["peripheral_files"]
    )
    assert "machine LoadPlatformDescription @platforms/stm32f4.repl" in lines
    assert lines[-1] == "quit"
    assert list(markers) == ["stm32f4.repl"]


def test_a_platform_passes_only_when_its_script_ran_to_the_marker(tmp_path):
    file_set = next(
        fs for fs in checker.bundle_file_sets(ROOT, [ROOT / "platforms/stm32f4.repl"])
        if fs["variant"] == "platform"
    )
    (passed,) = checker.check_file_set_compiles(file_set, _fake_renode(tmp_path), 30)
    assert passed["ok"] is True and passed["timed_out"] is False

    (failed,) = checker.check_file_set_compiles(
        file_set, _fake_renode(tmp_path, fail_on="STM32F4FlashController.cs"), 30
    )
    assert failed["ok"] is False
    assert "CS0246" in failed["output"]


def test_platforms_that_share_a_file_set_each_get_a_fresh_process(tmp_path, monkeypatch):
    file_set = next(
        fs for fs in checker.bundle_file_sets(ROOT, [ROOT / "platforms/stm32f4.repl"])
        if fs["variant"] == "platform"
    )
    first = file_set["platforms"][0]
    file_set["platforms"] = [first, dict(first, name="same-files.repl")]
    calls = []
    real_run = checker.run_renode_script

    def counted_run(*args, **kwargs):
        calls.append(args[1])
        return real_run(*args, **kwargs)

    monkeypatch.setattr(checker, "run_renode_script", counted_run)
    results = checker.check_file_set_compiles(file_set, _fake_renode(tmp_path), 30)

    assert [result["ok"] for result in results] == [True, True]
    assert len(calls) == 2


def test_compile_command_exits_nonzero_when_a_set_does_not_load(tmp_path, capsys):
    ok = checker.main(["compile", "--renode", _fake_renode(tmp_path), "--platform", "stm32f4.repl"])
    assert ok == 0
    bad = checker.main([
        "compile", "--renode", _fake_renode(tmp_path, fail_on="LoadPlatformDescription"),
        "--platform", "stm32f4.repl",
    ])
    assert bad == 1
    assert "FAIL stm32f4.repl" in capsys.readouterr().out


def test_point_selectors_match_what_export_repro_accepts():
    assert checker.failing_point_selector({"fault_at": 16291, "fault_type": "w"}) == "w[16291]"
    assert checker.failing_point_selector({"fault_at": 1, "fault_type": "e"}) == "e[1]"
    assert checker.failing_point_selector({
        "fault_at": 3,
        "fault_type": "p2:3:0:w:w",
        "phase2_fault": {"p1_fault_at": 3, "p2_fault_at": 0},
    }) == "3,0"

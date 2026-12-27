"""The peripheral sources a platform needs are read from the sources.

These tests pin the resolver itself and then hold every place that assembles
a peripheral set to it: the reproducer exporter, the Robot suites and Renode
scripts that list ``include`` lines, the boot scripts, profile
``extra_peripherals`` and the installed package's runtime data.
"""

from __future__ import annotations

import fnmatch
import re
import sys
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from peripheral_sources import (  # noqa: E402
    PeripheralSourceError,
    PeripheralSources,
    declared_top_level_types,
    platform_description_files,
    referenced_identifiers,
    resolve_platform_peripherals,
    strip_csharp_comments_and_literals,
)
import check_repro_bundle  # noqa: E402
import export_repro  # noqa: E402

PERIPHERALS = ROOT / "peripherals"
SOURCES = PeripheralSources.scan(PERIPHERALS)
KNOWN_STEMS = {name[: -len(".cs")] for name in SOURCES.declares}


def _write(directory: Path, name: str, body: str) -> None:
    (directory / name).write_text(body, encoding="utf-8")


# --- reading one source ------------------------------------------------------


def test_comments_and_literals_do_not_count_as_code():
    text = '''
    // class InLineComment { Helper h; }
    /* class InBlockComment {
         Helper h; } */
    namespace N {
        public class Real {
            string a = "class InString { Helper }";
            string b = @"verbatim ""Helper"" { ";
            string c = $"interpolated {x} Helper";
            char d = '{';
            char e = '\\'';
            Used u;
        }
    }
    '''
    assert declared_top_level_types(text) == ("Real",)
    identifiers = referenced_identifiers(text)
    assert "Used" in identifiers
    assert "Helper" not in identifiers
    assert "InString" not in identifiers
    # Line structure survives, so positions in messages stay meaningful.
    assert strip_csharp_comments_and_literals(text).count("\n") == text.count("\n")


def test_only_namespace_level_types_are_declarations():
    text = '''
    namespace Outer.Inner
    {
        public enum Mode { Off, On }
        public interface IThing { void Go(); }
        public struct Pair { public int A; }
        public delegate void Callback(int value);
        public sealed class Owner : IThing
        {
            private enum Registers { Control = 0 }
            private class Nested { }
            public void Go() { }
        }
    }
    '''
    assert declared_top_level_types(text) == ("Mode", "IThing", "Pair", "Callback", "Owner")


def test_a_file_needs_the_files_that_declare_the_types_it_mentions(tmp_path):
    _write(tmp_path, "Base.cs", "namespace N { public interface IBase { } }")
    _write(tmp_path, "Helper.cs", "namespace N { public class Helper : IBase { } }")
    _write(
        tmp_path,
        "Device.cs",
        "namespace N { public class Device { Helper h; /* IBase only in a comment */ } }",
    )
    _write(tmp_path, "Alone.cs", "namespace N { public class Alone { } }")
    sources = PeripheralSources.scan(tmp_path)
    assert sources.requires["Device.cs"] == ("Helper.cs",)
    assert sources.requires["Helper.cs"] == ("Base.cs",)
    # Transitive, and each file after what it needs.
    assert sources.closure(["Device.cs"]) == ["Base.cs", "Helper.cs", "Device.cs"]
    assert sources.closure(["Alone.cs", "Helper.cs"]) == ["Alone.cs", "Base.cs", "Helper.cs"]


def test_a_new_shared_helper_is_picked_up_without_editing_any_list(tmp_path):
    """The failure this module exists for: a helper file added later."""
    for path in PERIPHERALS.glob("*.cs"):
        (tmp_path / path.name).write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
    _write(
        tmp_path,
        "ZzNewSharedHelper.cs",
        "namespace Antmicro.Renode.Peripherals.Miscellaneous { public static class ZzNewSharedHelper { } }",
    )
    with (tmp_path / "NRF52NVMC.cs").open("a", encoding="utf-8") as handle:
        handle.write(
            "\nnamespace Antmicro.Renode.Peripherals.Miscellaneous"
            " { internal class UsesIt { object o = typeof(ZzNewSharedHelper); } }\n"
        )
    sources = PeripheralSources.scan(tmp_path)
    repl = (ROOT / "platforms/cortex_m4_flash_fast.repl").read_text(encoding="utf-8")
    needed = resolve_platform_peripherals(sources, [repl])
    assert "ZzNewSharedHelper.cs" in needed.include
    assert needed.include.index("ZzNewSharedHelper.cs") < needed.include.index("NRF52NVMC.cs")


# --- refusals ----------------------------------------------------------------


def test_a_dependency_cycle_is_refused(tmp_path):
    _write(tmp_path, "A.cs", "namespace N { public class A { B b; } }")
    _write(tmp_path, "B.cs", "namespace N { public class B { A a; } }")
    sources = PeripheralSources.scan(tmp_path)
    with pytest.raises(PeripheralSourceError, match="cycle.*A.cs, B.cs"):
        sources.closure(["A.cs"])


def test_using_a_type_two_files_declare_is_refused(tmp_path):
    _write(tmp_path, "New.cs", "namespace N { public class Shim { } }")
    _write(tmp_path, "Legacy.cs", "namespace N { public class Shim { } }")
    _write(tmp_path, "User.cs", "namespace N { public class User { Shim s; } }")
    with pytest.raises(PeripheralSourceError, match="User.cs uses Shim.*Legacy.cs, New.cs"):
        PeripheralSources.scan(tmp_path)


def test_alternatives_are_fine_until_something_has_to_choose(tmp_path):
    _write(tmp_path, "New.cs", "namespace N { public class Shim { } }")
    _write(tmp_path, "Legacy.cs", "namespace N { public class Shim { } }")
    sources = PeripheralSources.scan(tmp_path)
    assert sources.alternatives["New.cs"] == ("Legacy.cs",)
    # A description that only names the type cannot say which file it means.
    with pytest.raises(PeripheralSourceError, match="names Shim"):
        resolve_platform_peripherals(sources, ["shim: N.Shim @ sysbus 0x0"])
    # One that includes the files itself has chosen; both travel with it and
    # neither is included by the script.
    repl = (
        "shim: N.Shim @ sysbus 0x0\n"
        "    include `python \"print '@../peripherals/Legacy.cs' if old else '@../peripherals/New.cs'\"`\n"
    )
    needed = resolve_platform_peripherals(sources, [repl])
    assert needed.include == ()
    assert needed.platform_included == ("Legacy.cs", "New.cs")


@pytest.mark.parametrize("using", ['using"child.repl"', 'using /* board */ "child.repl"'])
def test_platform_descriptions_follow_using_without_a_space(tmp_path, using):
    main = tmp_path / "main.repl"
    child = tmp_path / "child.repl"
    child.touch()
    main.write_text(using + "\n")
    assert platform_description_files(main, tmp_path) == [main, child]


def test_platform_descriptions_ignore_commented_using(tmp_path):
    main = tmp_path / "main.repl"
    (tmp_path / "unused.repl").touch()
    main.write_text('// using "unused.repl"\n/* using "unused.repl" */\n')
    assert platform_description_files(main, tmp_path) == [main]


def test_a_description_that_includes_a_missing_source_is_refused(tmp_path):
    _write(tmp_path, "Here.cs", "namespace N { public class Here { } }")
    sources = PeripheralSources.scan(tmp_path)
    with pytest.raises(PeripheralSourceError, match="Gone.cs"):
        resolve_platform_peripherals(sources, ["x: N.Here @ sysbus 0x0\n    include @Gone.cs\n"])


def test_an_unknown_file_name_is_refused():
    with pytest.raises(PeripheralSourceError, match="NoSuchFile.cs"):
        SOURCES.closure(["NoSuchFile.cs"])


def test_a_commented_out_platform_entry_needs_nothing(tmp_path):
    _write(tmp_path, "Dev.cs", "namespace N { public class Dev { } }")
    sources = PeripheralSources.scan(tmp_path)
    assert resolve_platform_peripherals(sources, ["// dev: N.Dev @ sysbus 0x0\n"]).all_files == ()


# --- the tracked sources -----------------------------------------------------


def test_flash_timing_is_a_dependency_of_every_model_that_uses_it():
    users = {name for name, deps in SOURCES.requires.items() if "FlashTiming.cs" in deps}
    # The models the missing file broke; the full set is whatever the sources say.
    assert {
        "CFIFlash.cs",
        "NRF52NVMC.cs",
        "NVMemoryController.cs",
        "STM32F4FastFlash.cs",
        "STM32F4FlashController.cs",
        "STM32H7FlashController.cs",
    } <= users
    for name in users:
        text = strip_csharp_comments_and_literals((PERIPHERALS / name).read_text(encoding="utf-8"))
        assert any(
            re.search(r"\b" + type_name + r"\b", text)
            for type_name in SOURCES.declares["FlashTiming.cs"]
        ), name
    # Reached through another file as well.
    for name in ("GenericNvmController.cs", "SPINORFlash.cs", "STM32F4FlashInterceptor.cs"):
        assert "FlashTiming.cs" in SOURCES.closure([name]), name


def test_the_tracked_sources_order_without_a_cycle():
    ordered = SOURCES.closure(SOURCES.declares)
    assert sorted(ordered) == sorted(SOURCES.declares)
    assert SOURCES.include_order_problems(ordered) == []


def _exporter_set(platform: Path, **profile_fields) -> list[str]:
    fields = {"otp_peripheral": None, "nvm_controller": None, **profile_fields}
    profile = SimpleNamespace(
        platform=str(platform),
        resolve_path=lambda _root, value: value,
        extra_peripherals=None,
        **fields,
    )
    _repls, cs_files = export_repro.resolve_platform_and_peripherals(
        SimpleNamespace(profile=profile), ROOT
    )
    return [path.name for path in cs_files]


@pytest.mark.parametrize(
    "platform", check_repro_bundle.tracked_platforms(ROOT), ids=lambda path: path.name
)
@pytest.mark.parametrize("variant", ["platform", "otp_peripheral", "nvm_controller"])
def test_every_platform_bundle_holds_each_file_its_files_need(platform, variant):
    fields = dict(check_repro_bundle.PROFILE_VARIANTS)[variant]
    bundled = _exporter_set(platform, **fields)
    assert bundled, platform.name
    assert len(set(bundled)) == len(bundled)
    # Complete and in an order Renode can compile.
    assert SOURCES.include_order_problems(bundled) == []
    # Every type the description names that a tracked source declares is there.
    repl_text = "\n".join(
        re.sub(r"//[^\r\n]*", "", path.read_text(encoding="utf-8", errors="ignore"))
        for path in platform_description_files(platform, ROOT)
    )
    for name, types in SOURCES.declares.items():
        if SOURCES.alternatives[name]:
            continue
        for type_name in types:
            if re.search(r"\b" + re.escape(type_name) + r"\b", repl_text):
                assert name in bundled, (platform.name, type_name)


def test_the_reproducer_script_includes_each_bundled_file_once_in_order():
    platform = ROOT / "platforms/stm32h743_tardigrade.repl"
    profile = SimpleNamespace(
        platform=str(platform), resolve_path=lambda _root, value: value,
        extra_peripherals=None, otp_peripheral=None, nvm_controller=None,
    )
    repls, cs_files = export_repro.resolve_platform_and_peripherals(
        SimpleNamespace(profile=profile), ROOT
    )
    lines = export_repro.peripheral_include_lines(repls, cs_files)
    included = [line.rsplit("/", 1)[1] for line in lines]
    names = [path.name for path in cs_files]
    assert "STM32H7Constructors.cs" in names
    assert included == [n for n in names if n != "STM32H7Constructors.cs"]
    assert SOURCES.include_order_problems(included) == []
    assert "FlashTiming.cs" in included


def _exporter_files_with_extras(platform: str, extras: list[str]) -> list[str]:
    profile = SimpleNamespace(
        platform=str(ROOT / "platforms" / platform),
        resolve_path=lambda _root, value: value,
        extra_peripherals=extras, otp_peripheral=None, nvm_controller=None,
    )
    _repls, cs_files = export_repro.resolve_platform_and_peripherals(
        SimpleNamespace(profile=profile), ROOT
    )
    return [path.name for path in cs_files]


def test_a_tracked_extra_peripheral_brings_the_files_it_needs():
    # cortex_m0_mapped names no flash model; the profile adds one.
    without = _exporter_files_with_extras("cortex_m0_mapped.repl", [])
    assert "FlashTiming.cs" not in without
    names = _exporter_files_with_extras(
        "cortex_m0_mapped.repl", [str(PERIPHERALS / "STM32H7FlashController.cs")]
    )
    assert names.count("STM32H7FlashController.cs") == 1
    assert SOURCES.include_order_problems(names) == []
    assert names.index("FlashTiming.cs") < names.index("STM32H7FlashController.cs")


def test_an_extra_peripheral_from_outside_brings_the_tracked_types_it_uses(tmp_path):
    extra = tmp_path / "VendorFlash.cs"
    extra.write_text(
        "namespace Vendor { public class VendorFlash { FlashOperationTimer timer; } }",
        encoding="utf-8",
    )
    names = _exporter_files_with_extras("cortex_m0_mapped.repl", [str(extra)])
    assert names[-1] == "VendorFlash.cs"
    assert "FlashTiming.cs" in names
    assert SOURCES.include_order_problems(names[:-1]) == []


# --- every other place that lists peripheral sources -------------------------

_CS_NAME = re.compile(r"([A-Za-z0-9_]+)\.cs\b")
_TEMPLATED_INCLUDE = re.compile(r"\$\{[A-Za-z_]+\}\.cs\b")


def _robot_blocks(text: str) -> list[tuple[str, list[str]]]:
    """(name, body lines) of each keyword and test case."""
    blocks: list[tuple[str, list[str]]] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("***"):
            blocks.append((line.strip(), []))
        elif not line[0].isspace():
            blocks.append((line.strip(), []))
        elif blocks:
            blocks[-1][1].append(line)
    return blocks


def _names_in_line(line: str, cells_name_files: bool, stems: set[str]) -> list[str]:
    names = [m.group(1) + ".cs" for m in _CS_NAME.finditer(line) if m.group(1) in stems]
    if cells_name_files:
        # `FOR ${model} IN A B` and `Load Board x y A B` pass bare names to a
        # keyword that includes peripherals/${model}.cs.
        names += [
            cell + ".cs"
            for cell in re.split(r"\s{2,}|\t", line.strip())
            if cell in stems
        ]
    return names


def _include_list_problems(path: Path, sources: PeripheralSources = SOURCES) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    stems = {name[: -len(".cs")] for name in sources.declares}
    problems: list[str] = []
    if path.suffix == ".robot":
        templated = bool(_TEMPLATED_INCLUDE.search(text))
        whole: list[str] = []
        for name, body in _robot_blocks(text):
            block: list[str] = []
            for line in body:
                block += _names_in_line(line, templated, stems)
            whole += block
            # A dependency loaded by an earlier keyword of the same suite is
            # fine; one listed later in the same keyword is not.
            problems += [
                "{} / {}: {}".format(path.name, name, problem)
                for problem in sources.include_order_problems(block)
                if problem.endswith("included after it")
            ]
        problems += [
            "{}: {}".format(path.name, problem)
            for problem in sources.include_order_problems(whole)
            if problem.endswith("not included")
        ]
    else:
        names = [name for line in text.splitlines() for name in _names_in_line(line, False, stems)]
        problems += [
            "{}: {}".format(path.name, problem)
            for problem in sources.include_order_problems(names)
        ]
    return problems


def _files_listing_peripherals() -> list[Path]:
    listed = sorted((ROOT / "tests").glob("*.robot")) + sorted(SCRIPTS.glob("*.resc"))
    # Scripts that build an include list of their own.  The exporter and the
    # bundle checker take theirs from the resolver and name no file.
    for path in sorted(SCRIPTS.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "peripherals" in text and any(
            m.group(1) in KNOWN_STEMS for m in _CS_NAME.finditer(text)
        ):
            listed.append(path)
    return listed


@pytest.mark.parametrize(
    "path", _files_listing_peripherals(), ids=lambda path: str(path.relative_to(ROOT))
)
def test_include_lists_hold_each_file_after_the_files_it_needs(path):
    assert _include_list_problems(path) == []


def test_the_include_list_check_sees_the_idioms_the_suites_use(tmp_path):
    source_dir = tmp_path / "peripherals"
    source_dir.mkdir()
    _write(source_dir, "IBase.cs", "namespace N { public interface IBase { } }")
    _write(source_dir, "Timing.cs", "namespace N { public class Timing { } }")
    _write(source_dir, "Tracker.cs", "namespace N { public class Tracker : IBase { } }")
    _write(source_dir, "Flash.cs", "namespace N { public class Flash : IBase { Timing t; Tracker k; } }")
    sources = PeripheralSources.scan(source_dir)

    literal = tmp_path / "literal.robot"
    literal.write_text(
        "*** Keywords ***\n"
        "Load\n"
        '    Execute Command    include "${ROOT}/peripherals/IBase.cs"\n'
        '    Execute Command    include "${ROOT}/peripherals/Tracker.cs"\n'
        '    Execute Command    include "${ROOT}/peripherals/Flash.cs"\n',
        encoding="utf-8",
    )
    assert _include_list_problems(literal, sources) == [
        "literal.robot: Flash.cs needs Timing.cs, which is not included"
    ]
    looped = tmp_path / "looped.robot"
    looped.write_text(
        "*** Keywords ***\n"
        "Load Board\n"
        "    [Arguments]    @{models}\n"
        "    FOR    ${model}    IN    @{models}\n"
        '        Execute Command    include "${ROOT}/peripherals/${model}.cs"\n'
        "    END\n"
        "Board\n"
        "    Load Board    IBase    Tracker    Flash    Timing\n",
        encoding="utf-8",
    )
    assert _include_list_problems(looped, sources) == [
        "looped.robot / Board: Flash.cs needs Timing.cs, which is included after it"
    ]
    script = tmp_path / "boot.py"
    script.write_text(
        'FILES = [root / "peripherals" / "Tracker.cs", root / "peripherals" / "Timing.cs"]\n',
        encoding="utf-8",
    )
    assert _include_list_problems(script, sources) == [
        "boot.py: Tracker.cs needs IBase.cs, which is not included",
    ]
    # A dependency an earlier keyword of the suite loads is accepted.
    split = tmp_path / "split.robot"
    split.write_text(
        "*** Keywords ***\n"
        "Base\n"
        '    Execute Command    include "${ROOT}/peripherals/IBase.cs"\n'
        "Model\n"
        '    Execute Command    include "${ROOT}/peripherals/Tracker.cs"\n',
        encoding="utf-8",
    )
    assert _include_list_problems(split, sources) == []


def _main_suite_includes() -> list[str]:
    text = (ROOT / "tests/ota_fault_point.robot").read_text(encoding="utf-8")
    return [m.group(1) + ".cs" for m in _CS_NAME.finditer(text) if m.group(1) in KNOWN_STEMS]


def test_the_audit_suite_loads_what_any_profile_backend_needs():
    """The suite the audit, the Action and the installed command run."""
    included = _main_suite_includes()
    assert SOURCES.include_order_problems(included) == []
    # A source the suite leaves out is one no flash backend is built from.
    left_out = sorted(set(SOURCES.declares) - set(included))
    for name in left_out:
        assert not any(name in SOURCES.requires[other] for other in included), name


def _profile_extra_peripherals() -> list[tuple[str, list[str]]]:
    found: list[tuple[str, list[str]]] = []
    candidates = (
        list((ROOT / "profiles").rglob("*.yaml"))
        + list((ROOT / "examples").rglob("*.yaml"))
        + list((ROOT / "targets").rglob("*.py"))
    )
    for path in sorted(candidates):
        text = path.read_text(encoding="utf-8", errors="replace")
        match = re.search(r"^extra_peripherals:(.*(?:\n[ \t]+-.*)*)", text, flags=re.M)
        if not match:
            continue
        names = [m.group(1) + ".cs" for m in _CS_NAME.finditer(match.group(1))]
        found.append((str(path.relative_to(ROOT)), names))
    return found


def test_profile_extra_peripherals_find_their_dependencies_in_the_audit_suite():
    """`extra_peripherals` load after the suite's own list."""
    extras = _profile_extra_peripherals()
    assert extras, "expected at least the NuttX profile generator to list one"
    suite = _main_suite_includes()
    for where, names in extras:
        tracked = [name for name in names if name in SOURCES.declares]
        loaded = suite + [name for name in tracked if name not in suite]
        assert SOURCES.include_order_problems(loaded) == [], where


def test_the_installed_runtime_data_holds_every_peripheral_source():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    patterns = config["tool"]["setuptools"]["package-data"]["tardigrade.runtime"]
    for name in SOURCES.closure(SOURCES.declares):
        relative = "peripherals/" + name
        assert any(fnmatch.fnmatchcase(relative, pattern) for pattern in patterns), relative
    # The audit suite is the only suite installed; it has to be whole.
    assert "tests/ota_fault_point.robot" in patterns

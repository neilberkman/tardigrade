#!/usr/bin/env python3
"""Check that exported reproducer bundles start and reproduce in Renode.

``compile``   For every tracked platform description, stage the platform and
              peripheral files the exporter would bundle and load them in a
              fresh Renode process.  Renode keeps every compiled peripheral
              loaded for the life of the process, so a set that lacks a file
              only fails in a process that has loaded nothing else.

``reproduce`` Audit a profile, export a bundle for one of its failing points,
              and test both firmware modes.  A bundle with included firmware
              and one supplied the same files through ``--firmware-dir`` must
              reach the recorded outcome; the latter must first report its
              missing files and hashes clearly.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from export_repro import (  # noqa: E402
    export_reproducer,
    peripheral_include_lines,
    resolve_platform_and_peripherals,
)
from repro_bundle_checks import describe_failure, recorded_failures  # noqa: E402

COMPILED_MARKER = "peripherals_compiled.ok"

# What a profile can make the exporter add to a platform's set: nothing, an
# OTP peripheral attached by the run, or a generic NVM controller.
PROFILE_VARIANTS: tuple[tuple[str, dict[str, str | None]], ...] = (
    ("platform", {"otp_peripheral": None, "nvm_controller": None}),
    ("otp_peripheral", {"otp_peripheral": "sysbus.otp", "nvm_controller": None}),
    ("nvm_controller", {"otp_peripheral": None, "nvm_controller": "sysbus.nvm_ctrl"}),
)


def tracked_platforms(repo_root: Path) -> list[Path]:
    """Platform descriptions a profile can name: ``platforms/*.repl``.

    ``platforms/reset/*.repl`` are overlays the reset-domain suites load on
    top of a platform; no profile names one and no bundle contains one.
    """
    return sorted((repo_root / "platforms").glob("*.repl"))


def bundle_file_sets(repo_root: Path, platforms: list[Path] | None = None) -> list[dict]:
    """The distinct peripheral file lists the exporter produces, each with the
    platforms that get it.

    A profile variant adds files that do not depend on the platform, so each
    distinct addition is kept once, with the first platform that produces it.
    """
    sets: dict[tuple[str, tuple[str, ...]], dict] = {}
    for platform in platforms if platforms is not None else tracked_platforms(repo_root):
        base_key: tuple[str, ...] | None = None
        for variant, fields in PROFILE_VARIANTS:
            profile = SimpleNamespace(
                platform=str(platform),
                resolve_path=lambda _root, value: value,
                extra_peripherals=None,
                **fields,
            )
            repl_files, cs_files = resolve_platform_and_peripherals(
                SimpleNamespace(profile=profile), repo_root
            )
            names = tuple(path.name for path in cs_files)
            if variant == "platform":
                base_key = names
                key = (variant, names)
            else:
                # The platform's own list is checked on its own, so what a
                # variant can break is in the files it adds.
                added = tuple(name for name in names if name not in (base_key or ()))
                key = (variant, added)
                if not added or key in sets:
                    continue
            entry = sets.setdefault(
                key,
                {"variant": variant, "peripheral_files": cs_files, "platforms": []},
            )
            entry["platforms"].append({"name": platform.name, "repl_files": repl_files})
    return list(sets.values())


def stage_bundle_files(file_set: dict, stage_dir: Path) -> tuple[Path, dict[str, Path]]:
    """Lay the set out as a bundle does and write the script that loads it.

    Returns the script and, per platform, the marker file the script writes
    once that platform has loaded.
    """
    (stage_dir / "platforms").mkdir(parents=True)
    (stage_dir / "peripherals").mkdir()
    for cs_file in file_set["peripheral_files"]:
        shutil.copy2(cs_file, stage_dir / "peripherals" / cs_file.name)
    lines: list[str] = []
    markers: dict[str, Path] = {}
    for index, platform in enumerate(file_set["platforms"]):
        for repl in platform["repl_files"]:
            shutil.copy2(repl, stage_dir / "platforms" / repl.name)
        marker = (stage_dir / "{}.{}".format(platform["name"], COMPILED_MARKER)).resolve()
        markers[platform["name"]] = marker
        # The include lines are the ones reproduce.resc starts with.
        lines += peripheral_include_lines(platform["repl_files"], file_set["peripheral_files"])
        lines += [
            'mach create "bundle_check_{}"'.format(index),
            "machine LoadPlatformDescription @platforms/{}".format(platform["repl_files"][0].name),
            # Renode does not keep the caller's working directory, so the
            # marker is named in full.
            "python \"open({!r}, 'w').write('ok')\"".format(str(marker)),
            "Clear",
        ]
    lines.append("quit")
    script = stage_dir / "check.resc"
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return script, markers


def run_renode_script(renode: str, script: Path, cwd: Path, timeout_s: float) -> tuple[int | None, str]:
    """Run ``script`` in a new Renode process; returns (exit code or None, output)."""
    env = dict(os.environ)
    dotnet_dir = tempfile.mkdtemp(prefix="bundle-check-dotnet-")
    env["DOTNET_BUNDLE_EXTRACT_BASE_DIR"] = dotnet_dir
    try:
        proc = subprocess.Popen(
            [renode, "--disable-xwt", "--console", "-e", "include @{}; quit".format(script)],
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            start_new_session=True,
        )
        try:
            output, _ = proc.communicate(timeout=timeout_s)
            return proc.returncode, output
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            output, _ = proc.communicate()
            return None, output
    finally:
        shutil.rmtree(dotnet_dir, ignore_errors=True)


def check_file_set_compiles(file_set: dict, renode: str, timeout_s: float) -> list[dict]:
    """Load every platform in the set in its own fresh Renode process."""
    results = []
    for platform in file_set["platforms"]:
        with tempfile.TemporaryDirectory(prefix="bundle-check-") as raw:
            stage_dir = Path(raw) / "bundle"
            single_platform_set = dict(file_set, platforms=[platform])
            script, markers = stage_bundle_files(single_platform_set, stage_dir)
            code, output = run_renode_script(renode, script, stage_dir, timeout_s)
            name = platform["name"]
            loaded = markers[name].is_file()
        results.append({
            "platform": name,
            "variant": file_set["variant"],
            "peripherals": [path.name for path in file_set["peripheral_files"]],
            "ok": loaded,
            "timed_out": code is None,
            "output": output,
        })
    return results


def resolve_tool(given: str | None, env_name: str, default_name: str) -> str:
    for candidate in (given, os.environ.get(env_name)):
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return str(Path(candidate).resolve())
    found = shutil.which(default_name)
    if found:
        return found
    raise SystemExit(
        "no {} executable: pass --{} or set {}".format(default_name, default_name, env_name)
    )


def cmd_compile(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    renode = resolve_tool(args.renode, "RENODE", "renode")
    platforms = None
    if args.platform:
        platforms = [repo_root / "platforms" / name for name in args.platform]
    file_sets = bundle_file_sets(repo_root, platforms)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        results = [
            result
            for group in pool.map(
                lambda fs: check_file_set_compiles(fs, renode, args.timeout), file_sets
            )
            for result in group
        ]
    failed = [r for r in results if not r["ok"]]
    for result in results:
        print(
            "{} {} [{}]: {}".format(
                "ok  " if result["ok"] else "FAIL",
                result["platform"],
                result["variant"],
                " ".join(result["peripherals"]),
            )
        )
    for result in failed:
        print("\n--- {} [{}]{}".format(
            result["platform"], result["variant"],
            " (timed out)" if result["timed_out"] else "",
        ))
        print("\n".join(result["output"].splitlines()[-40:]))
    print(
        "\n{} of {} platform loads passed: {} platforms, {} distinct bundled file "
        "lists, one fresh Renode process per platform".format(
            len(results) - len(failed), len(results),
            len({r["platform"] for r in results}), len(file_sets),
        )
    )
    if args.json:
        Path(args.json).write_text(
            json.dumps(
                [{k: v for k, v in r.items() if k != "output" or not r["ok"]} for r in results],
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    return 1 if failed else 0


def failing_point_selector(row: dict) -> str:
    """The export-repro selector of one runtime sweep row."""
    phase2 = row.get("phase2_fault") or {}
    if phase2.get("p1_fault_at") is not None and phase2.get("p2_fault_at") is not None:
        return "{},{}".format(int(phase2["p1_fault_at"]), int(phase2["p2_fault_at"]))
    return "{}[{}]".format(row.get("fault_type") or "w", int(row["fault_at"]))


def cmd_reproduce(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    renode = resolve_tool(args.renode, "RENODE", "renode")
    renode_test = resolve_tool(args.renode_test, "RENODE_TEST", "renode-test")
    work_dir = Path(args.work_dir).resolve() if args.work_dir else Path(
        tempfile.mkdtemp(prefix="bundle-reproduce-")
    )
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        report_path = Path(args.report).resolve() if args.report else work_dir / "report.json"
        if not args.report:
            audit_cmd = [
                sys.executable,
                str(SCRIPT_DIR / "audit_bootloader.py"),
                "--profile", str(args.profile),
                "--output", str(report_path),
                "--renode-test", renode_test,
                "--no-assert-verdict",
                *args.audit_arg,
            ]
            audit = subprocess.run(
                audit_cmd, cwd=str(repo_root), stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, errors="replace",
                timeout=args.timeout,
            )
            if audit.returncode != 0 or not report_path.is_file():
                print("\n".join(audit.stdout.splitlines()[-60:]))
                print("audit failed (exit {})".format(audit.returncode))
                return 1
        report = json.loads(report_path.read_text(encoding="utf-8"))
        rows = [
            row for row in report.get("runtime_sweep_results") or ()
            if row.get("fault_injected")
            and row.get("boot_outcome") not in (None, "infra_error")
            # A row that boots and then fails a check is a failing point too.
            and (row.get("boot_outcome") != "success" or recorded_failures(row))
        ]
        if args.point:
            rows = [row for row in rows if failing_point_selector(row) == args.point]
        if not rows:
            print("the report has no failing point{}".format(
                " " + args.point if args.point else ""
            ))
            return 1
        row = rows[0]
        selector = failing_point_selector(row)
        recorded = str(row["boot_outcome"])
        included_bundle = work_dir / "bundle-included"
        export_reproducer(
            report=report_path,
            point=selector,
            profile=Path(args.profile) if args.profile else None,
            output=included_bundle,
            include_firmware=True,
            renode_test=renode_test,
            timeout=int(args.timeout),
            repo_root=repo_root,
        )

        def run_bundle(bundle_dir: Path, *extra_args: str) -> tuple[subprocess.CompletedProcess, dict]:
            run = subprocess.run(
                ["./run.sh", *extra_args, "--renode", renode],
                cwd=str(bundle_dir), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, errors="replace", timeout=args.timeout,
            )
            result_path = bundle_dir / "result.json"
            result = (
                json.loads(result_path.read_text(encoding="utf-8"))
                if result_path.is_file()
                else {}
            )
            return run, result

        def reproduced(run: subprocess.CompletedProcess, result: dict) -> bool:
            return (
                run.returncode == 0
                and result.get("observed_outcome") == recorded
                and result.get("matches_report") is not False
            )

        included_run, included_result = run_bundle(included_bundle)
        omitted_bundle = work_dir / "bundle-omitted"
        export_reproducer(
            report=report_path,
            point=selector,
            profile=Path(args.profile) if args.profile else None,
            output=omitted_bundle,
            renode_test=renode_test,
            timeout=int(args.timeout),
            repo_root=repo_root,
        )
        metadata = json.loads(
            (omitted_bundle / "state" / "persistent_state.json").read_text(encoding="utf-8")
        )
        required_firmware = metadata.get("required_firmware") or []
        missing_run, missing_result = run_bundle(omitted_bundle)
        missing_output = missing_run.stdout
        missing_is_clear = (
            missing_run.returncode != 0
            and not missing_result
            and "Required firmware files" in missing_output
            and "--firmware-dir DIR" in missing_output
            and all(
                str(item.get("path")) in missing_output
                and str(item.get("sha256")) in missing_output
                for item in required_firmware
            )
        )
        supplied_run, supplied_result = run_bundle(
            omitted_bundle,
            "--firmware-dir",
            str(included_bundle / "firmware"),
        )

        print("profile: {}".format(report.get("profile")))
        print("point: {}".format(selector))
        print("bundled peripherals: {}".format(
            " ".join(sorted(p.name for p in (included_bundle / "peripherals").iterdir()))
        ))
        print("recorded outcome: {}".format(recorded))
        print("included bundle outcome: {}".format(included_result.get("observed_outcome")))
        print("included run.sh exit: {}".format(included_run.returncode))
        print("missing-firmware run.sh exit: {}".format(missing_run.returncode))
        print("supplied bundle outcome: {}".format(supplied_result.get("observed_outcome")))
        print("supplied run.sh exit: {}".format(supplied_run.returncode))
        for label, result in (
            ("included", included_result),
            ("supplied", supplied_result),
        ):
            for description, key in (
                ("recorded failures observed again", "recurred_failures"),
                ("recorded failures observed on other values", "changed_failures"),
                ("recorded failures not observed", "missing_failures"),
                ("observed failures not in the report row", "unrecorded_failures"),
            ):
                items = result.get(key) or ()
                print("{} {}: {}".format(label, description, len(items)))
                for item in items:
                    print("  - " + describe_failure(item))

        if not reproduced(included_run, included_result):
            print("\n".join(included_run.stdout.splitlines()[-60:]))
            print("FAIL: the bundle with included firmware did not reproduce the recorded outcome and failures")
            return 1
        print("ok: the bundle with included firmware reproduced the recorded outcome")
        if not missing_is_clear:
            print("\n".join(missing_output.splitlines()[-60:]))
            print("FAIL: the bundle without firmware did not report every required file and hash")
            return 1
        print("ok: the bundle without firmware clearly reported the missing files and hashes")
        if not reproduced(supplied_run, supplied_result):
            print("\n".join(supplied_run.stdout.splitlines()[-60:]))
            print("FAIL: the bundle with supplied firmware did not reproduce the recorded outcome and failures")
            return 1
        print(
            "ok: the bundle with supplied firmware reproduced the recorded outcome and {} recorded failure(s)".format(
                len(supplied_result.get("recurred_failures") or ())
            )
        )
        return 0
    finally:
        if not args.work_dir:
            shutil.rmtree(work_dir, ignore_errors=True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo-root", default=str(REPO_ROOT))
    sub = parser.add_subparsers(dest="command", required=True)

    compile_parser = sub.add_parser("compile", help="load every platform's bundled file set")
    compile_parser.add_argument("--renode", help="Renode executable (default: $RENODE, then PATH)")
    compile_parser.add_argument("--platform", action="append", help="platforms/<name> to check (repeatable)")
    compile_parser.add_argument("--jobs", type=int, default=4, help="parallel Renode processes")
    compile_parser.add_argument("--timeout", type=float, default=300.0, help="seconds per Renode process")
    compile_parser.add_argument("--json", help="write per-set results to this file")
    compile_parser.set_defaults(func=cmd_compile)

    reproduce_parser = sub.add_parser("reproduce", help="audit, export and run one failing point")
    reproduce_parser.add_argument("--profile", help="profile to audit and export from")
    reproduce_parser.add_argument("--report", help="use this audit report and skip the audit")
    reproduce_parser.add_argument("--point", help="failing point selector (default: the first one)")
    reproduce_parser.add_argument("--renode", help="Renode executable (default: $RENODE, then PATH)")
    reproduce_parser.add_argument("--renode-test", help="renode-test executable (default: $RENODE_TEST, then PATH)")
    reproduce_parser.add_argument("--audit-arg", action="append", default=[], help="extra audit_bootloader.py argument (repeatable)")
    reproduce_parser.add_argument("--work-dir", help="keep the report and the bundle here")
    reproduce_parser.add_argument("--timeout", type=float, default=900.0, help="seconds per step")
    reproduce_parser.set_defaults(func=cmd_reproduce)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.command == "reproduce" and not (args.profile or args.report):
        raise SystemExit("reproduce needs --profile or --report")
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

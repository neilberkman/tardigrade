"""Resolve the files named by calibration inputs without executing user code."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Iterable

from audit_session import _default_robot_and_resc_vars
from peripheral_sources import UnresolvedInclude, platform_description_files, strip_repl_comments
from repro_bundle_export import (
    _RESC_PYTHON,
    _imports_outside_type_checking,
    _python_source,
    _relative_import_files,
    _runtime_module_files,
)
from reset_domain_family import RESET_DOMAIN_FAMILIES


# Monitor commands in .resc files, platform init sections and Robot suites.
_MONITOR_INPUT = re.compile(
    r'(?:^|;)[ \t]*(?:\$(\w+)[ \t]*(\??=)[ \t]*|(?:(?:machine|sysbus)\s+)?'
    r'(include|i|LoadPlatformDescription|LoadELF|LoadBinary|LoadHEX|LoadSRecord|LoadSymbolsFrom|ApplySVD)'
    r'[ \t]+)@?(?:"([^"]*)"|\'([^\']*)\'|(`[^`]*`|[^;\s]+))',
    re.MULTILINE,
)
_MONITOR_VAR = re.compile(r"\$(\w+)")
_ROBOT_COMMAND = re.compile(
    r'^(?![ \t]*#)[ \t]*(?:.*?[ \t]{2,})?'
    r'(Execute Script|Execute Command|Resource|Variables)[ \t]{2,}(.+)$',
    re.MULTILINE | re.IGNORECASE,
)


def calibration_dependencies(
    repo_root: Path,
    runtime_root: Path,
    platform: Path,
    scripts: Iterable[Path],
    suite: Path | None,
    variables: dict[str, str],
) -> list[Path]:
    """Follow static runtime file references in deterministic discovery order."""
    files: dict[Path, None] = {}
    scripts = list(scripts)
    roots = [p.parent for p in scripts] + [repo_root, runtime_root / "scripts"]
    monitor_vars = {
        "repo_root": str(runtime_root), "profile_repo_root": str(repo_root),
        "platform_repl": str(platform), "bootloader_elf": variables.get("BOOTLOADER_ELF", ""),
        "elf": variables.get("BOOTLOADER_ELF", ""),
    }

    def resolve(source: Path, command: str, token: str, *, monitor_file: bool = False) -> None:
        value = token
        if monitor_file:
            value = expand(source, token).removeprefix("@")
        if not value or any(mark in value for mark in ("$", "`", "://")):
            raise UnresolvedInclude(f"{source}: cannot resolve {command} {token}")
        # Monitor paths use the working directory. REPL initialization
        # also checks beside the description before the installation.
        candidates = [repo_root / value]
        if not monitor_file:
            candidates.insert(0, source.parent / value)
        elif source.suffix == ".repl":
            candidates.append(source.parent / value)
        for candidate in candidates:
            if candidate.is_file():
                visit(candidate, description=command == "LoadPlatformDescription")
                return
        # Renode's installation search path belongs to the runner identity.
        if not monitor_file:
            raise UnresolvedInclude(f"{source}: cannot resolve {command} {token}")

    def expand(source: Path, token: str) -> str:
        return _MONITOR_VAR.sub(
            lambda m: str(source.parent) if m[1] == "ORIGIN"
            else monitor_vars.get(m[1], m[0]), token,
        )

    def monitor(source: Path, text: str) -> None:
        if source.suffix == ".resc":
            # Literal Python commands are handled separately by visit().
            dynamic = re.search(r"^[ \t]*python[ \t]+(.+)", text, re.MULTILINE)
            if dynamic:
                raise UnresolvedInclude(f"{source}: cannot analyze python {dynamic[1]}")
        for match in _MONITOR_INPUT.finditer(text):
            name, assignment, command, double, single, bare = match.groups()
            token = next(s for s in (double, single, bare) if s is not None)
            if name:
                if assignment == "=" or name not in monitor_vars:
                    monitor_vars[name] = expand(source, token)
                continue
            resolve(source, command, token, monitor_file=True)

    def literal(node: ast.AST, root: Path) -> str | None:
        # Setup scripts can use the supplied repo_root to qualify a literal
        # file name, including in Python embedded in a monitor script.
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name) and node.id == "repo_root":
            return str(root)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = literal(node.left, root), literal(node.right, root)
            if left is not None and right is not None:
                return left + right
        return None

    def python(source: Path, text: str) -> None:
        try:
            tree = ast.parse(text, filename=str(source))
        except SyntaxError as exc:
            # The host parser cannot read every IronPython script.
            raise UnresolvedInclude(
                f"{source}:{exc.lineno}: cannot analyze imports: {exc.msg}: {(exc.text or '').strip()}"
            ) from exc
        for path, _ in _relative_import_files(tree, source, source.name):
            visit(path)
        for name in _imports_outside_type_checking(tree):
            for path, _ in _runtime_module_files(name, [source.parent, *roots]):
                visit(path)
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call) or not call.args:
                continue
            name = getattr(call.func, "attr", None) or getattr(call.func, "id", None)
            read = name == "open" and (
                len(call.args) == 1 or str(getattr(call.args[1], "value", "")).startswith("r")
            )
            if not read and name not in (
                "Parse", "ExecuteCommand", "LoadPlatformDescription", "LoadELF", "LoadBinary",
                "execfile", "__import__", "import_module",
            ):
                continue
            arg = literal(call.args[0], runtime_root if source.suffix == ".resc" else repo_root)
            if arg is None:
                # The bundled loader and session driver read the compile list,
                # runtime script, images and platform already keyed by the audit.
                if source in (
                    runtime_root / "scripts/load_peripherals.py",
                    runtime_root / "scripts/storage_provisioning.py",
                    runtime_root / "scripts/run_runtime_fault_sweep.resc",
                    repo_root / "scripts/run_runtime_fault_sweep.resc",
                ):
                    continue
                raise UnresolvedInclude(f"{source}:{call.lineno}: cannot resolve {ast.unparse(call)}")
            if name in ("Parse", "ExecuteCommand"):
                monitor(source, arg)
            elif name in ("__import__", "import_module"):
                for path, _ in _runtime_module_files(arg, [source.parent, *roots]):
                    visit(path)
            else:
                resolve(source, name, arg, monitor_file=not read and name != "execfile")

    def robot(source: Path, text: str) -> None:
        values = {
            **_default_robot_and_resc_vars(source, repo_root),
            "ROOT": str(runtime_root), "CURDIR": str(source.parent),
            "PLATFORM_REPL": str(platform), **variables,
        }
        for match in _ROBOT_COMMAND.finditer(text):
            keyword, command = match.groups()
            # The bundled suite loads either the selected batch or the
            # fallback sources. The loop over EXTRA_PERIPHERALS is keyed
            # from the effective list, before Robot assigns its loop variable.
            if command == 'include "${path}"':
                continue
            if variables.get("PERIPHERAL_SOURCES") and re.fullmatch(
                r'include "\$\{ROOT\}/peripherals/[^/]+\.cs"', command
            ):
                continue
            command = re.sub(r'\$\{([^}]+)\}', lambda m: values.get(m[1], m[0]), command)
            if keyword.lower() == "execute command":
                monitor(source, command)
            else:
                resolve(source, keyword, re.split(r'\s{2,}', command)[0].strip())

    def visit(path: Path, *, description: bool = False) -> None:
        path = path.resolve()
        if path in files:
            return
        suffix = path.suffix.lower()
        if description or suffix == ".repl":
            for repl in platform_description_files(path, repo_root, for_cache=True):
                if repl not in files:
                    files[repl] = None
                    monitor(repl, strip_repl_comments(repl.read_text(encoding="utf-8-sig")))
            return
        files[path] = None
        if suffix == ".py":
            try:
                text = _python_source(path)
            except ValueError as exc:
                raise UnresolvedInclude(str(exc)) from exc
            python(path, text)
        elif suffix == ".resc":
            try:
                text = path.read_text(encoding="utf-8-sig")
            except UnicodeError as exc:
                raise UnresolvedInclude(f"{path}: cannot decode monitor script: {exc}") from exc
            # Apply assignments before file loads in embedded Python.
            start = 0
            for match in _RESC_PYTHON.finditer(text):
                monitor(path, text[start:match.start()])
                try:
                    code = ast.literal_eval(match.group("literal"))
                except (SyntaxError, ValueError) as exc:
                    raise UnresolvedInclude(f"{path}: cannot analyze Python command: {exc}") from exc
                python(path, code)
                start = match.end()
            monitor(path, text[start:])
        elif suffix in (".robot", ".resource"):
            robot(path, path.read_text(encoding="utf-8-sig"))

    visit(platform, description=True)
    family = RESET_DOMAIN_FAMILIES.get(platform.stem, "generic")
    overlay = runtime_root / "platforms" / "reset" / (family + ".repl")
    if overlay.is_file():
        visit(overlay)
    if suite:
        visit(suite)
    for script in scripts:
        visit(script)
    return list(files)

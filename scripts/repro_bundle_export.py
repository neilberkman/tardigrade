# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Export-side preparation of the checks a reproducer bundle evaluates.

For one report row this module copies the check modules, invariant providers
and state probe a bundle needs, runs the bundled checker on the row's own
recorded observation, and from that decides which of the profile's checks the
bundle evaluates.  A recorded failure the bundle cannot observe again makes
the export fail.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tokenize
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import repro_bundle_checks as checks

SCRIPT_DIR = Path(__file__).resolve().parent
CHECKER_REL = "{}/scripts/repro_bundle_checks.py".format(checks.CHECKS_DIR_NAME)

_UNOBSERVABLE = (
    "on the row's recorded observation it does not give the row's recorded result; "
    "it reads data a single recovery boot does not produce"
)


class BundleChecksError(Exception):
    """The bundle cannot check the row's recorded failures."""


@dataclass
class BundleChecks:
    expected_failures: List[Dict[str, Any]] = field(default_factory=list)
    unchecked_failures: List[str] = field(default_factory=list)
    config: Optional[Dict[str, Any]] = None
    # Staged ``checks/`` tree to copy into the bundle, or None.
    stage_dir: Optional[Path] = None

    @property
    def needs_checker(self) -> bool:
        return self.config is not None

    def install(self, bundle_dir: Path) -> None:
        if self.stage_dir is not None:
            shutil.copytree(self.stage_dir, bundle_dir / checks.CHECKS_DIR_NAME)

    def cleanup(self) -> None:
        if self.stage_dir is not None:
            shutil.rmtree(self.stage_dir.parent, ignore_errors=True)
            self.stage_dir = None


def _imports_outside_type_checking(tree: ast.AST) -> List[str]:
    """Module names a source file imports at run time, nested imports included."""
    names: List[str] = []

    def visit(node: ast.AST) -> None:
        if isinstance(node, ast.If):
            test = node.test
            guard = getattr(test, "id", None) or getattr(test, "attr", None)
            if guard == "TYPE_CHECKING":
                for child in node.orelse:
                    visit(child)
                return
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names.append(node.module)
            names.extend("{}.{}".format(node.module, alias.name) for alias in node.names)
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(tree)
    return names


def _local_module_files(name: str, repo_root: Path) -> List[Path]:
    """Tracked-tree files that provide module ``name``; empty for anything else."""
    parts = name.split(".")
    script = SCRIPT_DIR / (parts[0] + ".py")
    if len(parts) == 1 and script.is_file():
        return [script]
    found: List[Path] = []
    module = repo_root.joinpath(*parts).with_suffix(".py")
    if module.is_file():
        found.append(module)
        package = module.parent
        while package != repo_root and repo_root in package.parents:
            init = package / "__init__.py"
            if init.is_file():
                found.append(init)
            package = package.parent
    return found


def _bundle_relative(path: Path, repo_root: Path, external: Dict[Path, str]) -> str:
    """Where a source file goes below the bundle's ``checks/`` directory."""
    path = path.resolve()
    if path.parent == SCRIPT_DIR:
        return "scripts/" + path.name
    try:
        return path.relative_to(repo_root).as_posix()
    except ValueError:
        if path not in external:
            external[path] = "external/{}_{}".format(len(external), path.name)
        return external[path]


def stage_check_sources(
    seeds: List[Path],
    stage_dir: Path,
    repo_root: Path,
) -> Dict[Path, str]:
    """Copy ``seeds`` and every local module they import; return each file's place."""
    external: Dict[Path, str] = {}
    placed: Dict[Path, str] = {}
    pending = [Path(seed).resolve() for seed in seeds]
    while pending:
        source = pending.pop()
        if source in placed:
            continue
        relative = _bundle_relative(source, repo_root, external)
        placed[source] = relative
        destination = stage_dir / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        try:
            tree = ast.parse(source.read_text(encoding="utf-8"))
        except SyntaxError:
            # A state probe may be Python 2 source for Renode's interpreter.
            continue
        for name in _imports_outside_type_checking(tree):
            pending.extend(_local_module_files(name, repo_root))
    return placed


def _runtime_module_files(name: str, roots: List[Path]) -> List[Tuple[Path, str]]:
    """Return local files and bundle-relative names that provide ``name``."""
    parts = [part for part in name.split(".") if part]
    if not parts:
        return []
    found: List[Tuple[Path, str]] = []
    for root in roots:
        module = root.joinpath(*parts).with_suffix(".py")
        package = root.joinpath(*parts) / "__init__.py"
        provider = module if module.is_file() else package if package.is_file() else None
        if provider is None:
            continue
        found.append((
            provider.resolve(),
            "/".join(parts) + (
                "/__init__.py" if provider == package else ".py"
            ),
        ))
        package_depth = len(parts) if provider == package else len(parts) - 1
        for depth in range(1, package_depth + 1):
            initializer = root.joinpath(*parts[:depth]) / "__init__.py"
            if initializer.is_file() and initializer.resolve() != provider.resolve():
                found.append((
                    initializer.resolve(),
                    "/".join(parts[:depth]) + "/__init__.py",
                ))
        break
    return found


def _python_source(source: Path) -> str:
    """Read Python using its declared PEP 263 source encoding."""
    try:
        with tokenize.open(str(source)) as stream:
            return stream.read()
    except (OSError, SyntaxError, UnicodeError) as exc:
        raise ValueError(
            "cannot decode runtime Python source {}: {}".format(source, exc)
        ) from exc


def _relative_import_files(
    tree: ast.AST, source: Path, destination: str
) -> List[Tuple[Path, str]]:
    """Resolve package-relative imports and preserve their package paths."""
    pending: List[Tuple[Path, str]] = []
    source_parent = source.parent
    destination_parent = Path(destination).parent
    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom) or node.level < 1:
            continue
        base_source = source_parent
        base_destination = destination_parent
        for _ in range(node.level - 1):
            base_source = base_source.parent
            base_destination = base_destination.parent
        module_parts = [part for part in (node.module or "").split(".") if part]
        module_source = base_source.joinpath(*module_parts)
        module_destination = base_destination.joinpath(*module_parts)
        candidates: List[Tuple[Path, Path]] = [
            (module_source.with_suffix(".py"), module_destination.with_suffix(".py")),
            (module_source / "__init__.py", module_destination / "__init__.py"),
        ]
        for alias in node.names:
            alias_name = str(alias.name or "")
            if alias_name and alias_name != "*":
                candidates.extend([
                    (
                        module_source / (alias_name + ".py"),
                        module_destination / (alias_name + ".py"),
                    ),
                    (
                        module_source / alias_name / "__init__.py",
                        module_destination / alias_name / "__init__.py",
                    ),
                ])
        for candidate, relative in candidates:
            if candidate.is_file():
                pending.append((candidate.resolve(), relative.as_posix()))
    return pending


_RESC_INCLUDE = re.compile(
    r"^(?P<prefix>\s*include\s+@?)(?:\"(?P<double>[^\"]+)\"|'(?P<single>[^']+)'|(?P<bare>\S+))",
    re.MULTILINE,
)
_RESC_PYTHON = re.compile(
    r"^\s*python\s+(?P<literal>\"\"\".*?\"\"\"|'''.*?'''|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')",
    re.MULTILINE | re.DOTALL,
)


def _resc_references(
    source: Path, repo_root: Path
) -> Tuple[List[Tuple[Path, str]], List[str], str]:
    """Return staged includes, Python imports, and a portable Renode script."""
    try:
        text = source.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeError) as exc:
        raise ValueError(
            "cannot decode Renode runtime script {} as UTF-8: {}".format(
                source, exc
            )
        ) from exc
    includes: List[Tuple[Path, str]] = []
    imports: List[str] = []
    replacements: Dict[str, str] = {}
    for include in _RESC_INCLUDE.finditer(text):
        token = next(
            value for value in (
                include.group("double"), include.group("single"), include.group("bare")
            ) if value is not None
        )
        if token.startswith("$ORIGIN/"):
            relative = Path(token[len("$ORIGIN/"):])
            candidate = (source.parent / relative).resolve()
        else:
            relative = Path(token)
            if relative.is_absolute():
                candidate = relative.resolve()
                relative = Path(candidate.name)
            else:
                repo_candidate = (repo_root / relative).resolve()
                local_candidate = (source.parent / relative).resolve()
                candidate = (
                    repo_candidate if repo_candidate.is_file() else local_candidate
                )
        if not candidate.is_file():
            raise FileNotFoundError(
                "runtime script {} includes missing file {}".format(source, token)
            )
        safe = Path(*[
            part for part in relative.parts
            if part not in ("", ".", "..", "$ORIGIN")
        ])
        safe_text = safe.as_posix() or candidate.name
        includes.append((candidate, safe_text))
        indentation = re.match(r"^\s*", include.group(0)).group(0)
        replacements[include.group(0)] = (
            indentation + 'include @"$ORIGIN/' + safe_text + '"'
        )
    rewritten = text
    for original, replacement in replacements.items():
        rewritten = rewritten.replace(original, replacement)

    python_matches = list(_RESC_PYTHON.finditer(text))
    python_commands = len(re.findall(r"^\s*python\s+", text, re.MULTILINE))
    if len(python_matches) != python_commands:
        raise ValueError(
            "cannot analyze a Python command in Renode runtime script {}".format(
                source
            )
        )
    for match in python_matches:
        literal = match.group("literal")
        try:
            code = ast.literal_eval(literal)
            tree = ast.parse(code) if isinstance(code, str) else None
        except (SyntaxError, ValueError) as exc:
            raise ValueError(
                "cannot analyze Python command in Renode runtime script {}: {}".format(
                    source, exc
                )
            ) from exc
        imports.extend(_imports_outside_type_checking(tree))
    return includes, imports, rewritten


def stage_runtime_sources(
    *,
    scripts: List[Path],
    support_paths: List[Path],
    stage_dir: Path,
    repo_root: Path,
) -> List[str]:
    """Stage runtime scripts, their local imports, and explicit support files."""
    resolved_scripts = [Path(path).resolve() for path in scripts]
    resolved_support = [Path(path).resolve() for path in support_paths]
    for path in resolved_scripts:
        if not path.is_file():
            raise FileNotFoundError("reproducer runtime script was not found: {}".format(path))
    for path in resolved_support:
        if not path.exists():
            raise FileNotFoundError("bundle support path was not found: {}".format(path))
        if not path.is_file() and not path.is_dir():
            raise ValueError("bundle support path is not a file or directory: {}".format(path))

    roots: List[Path] = []
    support_roots = []
    for path in resolved_support:
        support_roots.append(path.parent)
        if path.is_dir():
            support_roots.append(path)
    for root in (
        [path.parent for path in resolved_scripts]
        + support_roots
        + [Path(repo_root).resolve()]
    ):
        if root not in roots:
            roots.append(root)

    pending: List[Tuple[Path, str]] = [
        (path, path.name) for path in resolved_scripts
    ]
    for path in resolved_support:
        if path.is_file():
            pending.append((path, path.name))
            continue
        for child in sorted(candidate for candidate in path.rglob("*") if candidate.is_file()):
            pending.append((child.resolve(), (Path(path.name) / child.relative_to(path)).as_posix()))

    placed: Dict[Path, str] = {}
    destinations: Dict[str, Path] = {}
    while pending:
        source, relative = pending.pop(0)
        source = source.resolve()
        if source in placed:
            continue
        destination_key = Path(relative).as_posix().lstrip("/")
        if not destination_key or ".." in Path(destination_key).parts:
            raise ValueError("unsafe runtime bundle destination: {}".format(relative))
        prior = destinations.get(destination_key)
        if prior is not None and prior.read_bytes() != source.read_bytes():
            raise ValueError(
                "runtime bundle files have the same destination {}: {} and {}".format(
                    destination_key, prior, source
                )
            )
        destinations[destination_key] = source
        placed[source] = destination_key
        destination = stage_dir / destination_key
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)

        imports: List[str] = []
        if source.suffix.lower() == ".py":
            try:
                tree = ast.parse(_python_source(source), filename=str(source))
            except SyntaxError as exc:
                raise ValueError(
                    "cannot analyze imports in runtime Python source {}: {}".format(
                        source, exc
                    )
                ) from exc
            imports = _imports_outside_type_checking(tree)
            pending.extend(_relative_import_files(
                tree, source, destination_key
            ))
        elif source.suffix.lower() == ".resc":
            includes, imports, rewritten = _resc_references(source, repo_root)
            destination.write_text(rewritten, encoding="utf-8")
            pending.extend(
                (
                    included,
                    (Path(destination_key).parent / relative).as_posix(),
                )
                for included, relative in includes
            )
        search_roots = [source.parent] + [r for r in roots if r != source.parent]
        for name in imports:
            pending.extend(_runtime_module_files(name, search_roots))

    return ["hooks/" + relative for relative in sorted(destinations)]


def _json_safe(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))


def _platform_supports_uncorrectable_read_log(
    profile: Any, repo_root: Path
) -> bool:
    """Return True when the profile's platform includes uncorrectable read logging."""
    platform = getattr(profile, "platform", None)
    if not platform or not hasattr(profile, "resolve_path"):
        return False
    try:
        main_repl = Path(profile.resolve_path(repo_root, platform)).resolve()
    except Exception:
        return False
    if not main_repl.is_file():
        return False

    from peripheral_sources import (
        PeripheralSourceError,
        PeripheralSources,
        peripheral_search_dirs,
        platform_description_files,
        referenced_identifiers,
        resolve_platform_peripherals,
    )

    try:
        repl_files = platform_description_files(main_repl, repo_root)
    except Exception:
        return False
    combined_repl_text = [
        repl.read_text(encoding="utf-8", errors="ignore") for repl in repl_files
    ]
    script_types: List[str] = []
    if getattr(profile, "otp_peripheral", None):
        script_types.append("OTPMemory")
    if getattr(profile, "nvm_controller", None):
        script_types.append("GenericNvmController")

    search_dirs = peripheral_search_dirs(repo_root)
    extra_paths: List[Path] = []
    for extra in getattr(profile, "extra_peripherals", None) or ():
        try:
            extra_path = Path(profile.resolve_path(repo_root, extra)).resolve()
        except Exception:
            continue
        if extra_path.is_file() and extra_path not in extra_paths:
            extra_paths.append(extra_path)

    cs_paths: List[Path] = []
    if any(d.is_dir() for d in search_dirs):
        try:
            sources = PeripheralSources.scan_directories(search_dirs)
            needed = resolve_platform_peripherals(sources, combined_repl_text, script_types)
            tracked = set(needed.include)
            untracked_extras: List[Path] = []
            for extra_path in extra_paths:
                if (
                    extra_path.name in sources.declares
                    and sources.path_for(extra_path.name).resolve() == extra_path
                ):
                    tracked.add(extra_path.name)
                else:
                    untracked_extras.append(extra_path)
                    tracked.update(
                        sources.files_used_by(
                            extra_path.read_text(encoding="utf-8", errors="replace")
                        )
                    )
            include_names = [
                name for name in sources.closure(tracked)
                if name not in needed.platform_included
            ]
            cs_paths.extend(
                sources.path_for(cs_name)
                for cs_name in (*include_names, *needed.platform_included)
            )
            cs_paths.extend(untracked_extras)
        except PeripheralSourceError:
            cs_paths.extend(extra_paths)
    else:
        cs_paths.extend(extra_paths)

    required = {"UncorrectableReadsToString", "UncorrectableReadCount"}
    for cs_path in cs_paths:
        if not cs_path.is_file():
            continue
        try:
            ids = referenced_identifiers(
                cs_path.read_text(encoding="utf-8", errors="replace")
            )
        except OSError:
            continue
        if required.issubset(ids):
            return True
    return False


def _row_inputs(row: Dict[str, Any], report_data: Optional[Dict[str, Any]], profile: Any) -> Dict[str, Any]:
    inputs: Dict[str, Any] = {
        "fault_at": int(row.get("fault_at") or 0),
        "fault_type": row.get("fault_type"),
    }
    if row.get("operation_kind"):
        inputs["operation_kind"] = row["operation_kind"]
    if "fault_address" in row and isinstance(row["fault_address"], (int, str)) and not isinstance(row["fault_address"], bool):
        inputs["fault_address"] = row["fault_address"]
    if isinstance(row.get("mram_fault_evidence"), dict):
        inputs["mram_fault_evidence"] = dict(row["mram_fault_evidence"])
    search = row.get("recovery_state_search")
    if isinstance(search, dict):
        chain = search.get("chain")
        cuts = chain.get("cuts") if isinstance(chain, dict) else None
        if isinstance(cuts, list) and cuts and isinstance(cuts[-1], dict):
            last_cut = {
                key: value
                for key, value in cuts[-1].items()
                if key in ("address", "fault_address")
            }
            if last_cut:
                inputs["recovery_state_search"] = {"chain": {"cuts": [last_cut]}}
        elif (
            "fault_address" not in inputs
            and isinstance(search.get("cuts"), list)
            and search["cuts"]
            and isinstance(search["cuts"][-1], dict)
        ):
            cand = search["cuts"][-1].get("address")
            if cand is None:
                cand = search["cuts"][-1].get("fault_address")
            if isinstance(cand, (int, str)) and not isinstance(cand, bool):
                inputs["fault_address"] = cand
    if (
        "fault_address" not in inputs
        and "mram_fault_evidence" not in inputs
        and "recovery_state_search" not in inputs
        and checks.uncorrectable_cut_word_failures(row)
    ):
        finding_addr = row.get("finding_address")
        if finding_addr is None and isinstance(row.get("boot_cycles"), list):
            for cycle in row["boot_cycles"]:
                if isinstance(cycle, dict) and cycle.get("finding_address") is not None:
                    finding_addr = cycle["finding_address"]
                    break
        if isinstance(finding_addr, (int, str)) and not isinstance(finding_addr, bool):
            inputs["fault_address"] = finding_addr
    marked_words: List[Any] = []
    row_signals = row.get("signals") if isinstance(row.get("signals"), dict) else {}
    for value in row_signals.get("uncorrectable_words_at_fault") or ():
        if value not in marked_words:
            marked_words.append(value)
    if isinstance(row.get("boot_cycles"), list):
        for cycle in row["boot_cycles"]:
            if isinstance(cycle, dict) and isinstance(cycle.get("signals"), dict):
                for value in cycle["signals"].get("uncorrectable_words_at_fault") or ():
                    if value not in marked_words:
                        marked_words.append(value)
    pre_recovery = row.get("_pre_recovery_state")
    if isinstance(pre_recovery, dict):
        for value in pre_recovery.get("uncorrectable_words") or ():
            if value not in marked_words:
                marked_words.append(value)
    if marked_words:
        inputs["uncorrectable_words_at_fault"] = marked_words
    control = None
    if isinstance(report_data, dict):
        control = report_data.get("control_result")
        if not isinstance(control, dict):
            control = next(
                (
                    candidate
                    for candidate in report_data.get("runtime_sweep_results", ())
                    if isinstance(candidate, dict) and candidate.get("is_control")
                ),
                None,
            )
    pre_state = row.get("pre_state")
    if not isinstance(pre_state, dict) and isinstance(report_data, dict):
        from result_checks import _derive_runtime_pre_state

        if isinstance(control, dict):
            pre_state = _derive_runtime_pre_state(row, control, profile)
    if isinstance(pre_state, dict):
        inputs["pre_state"] = pre_state
    if isinstance(control, dict):
        from result_checks import _result_cycle_count, _result_state_payload

        control_state = _result_state_payload(control)
        if isinstance(control_state, dict):
            inputs["control_state"] = control_state
            inputs["control_cycle_count"] = _result_cycle_count(control)
    sequence = row.get("update_sequence")
    if (
        isinstance(sequence, dict)
        and isinstance(sequence.get("phase_records"), list)
    ):
        inputs["update_sequence"] = {
            "phase_records": sequence["phase_records"]
        }
    return inputs


def _recorded_observation(row: Dict[str, Any], inputs: Dict[str, Any], has_probe: bool) -> Tuple[Dict[str, Any], Optional[str]]:
    """The row as the bundle's final judged boot will observe it."""
    from result_checks import _result_state_payload

    source = dict(row)
    source.pop("semantic_state", None)
    if not has_probe:
        source.pop("fault_semantic_state", None)
    state_note = None
    state = _result_state_payload(row)
    if has_probe and isinstance(state, dict):
        source["semantic_state"] = state
    return checks.bundle_observation(source, inputs), state_note


def _run_dry_run(stage_root: Path, config: Dict[str, Any], observation: Dict[str, Any]) -> Dict[str, Any]:
    request = stage_root / "dry_run.json"
    request.write_text(
        json.dumps({"config": config, "observation": observation}), encoding="utf-8"
    )
    try:
        run = subprocess.run(
            [sys.executable, str(stage_root / CHECKER_REL), str(stage_root), "--dry-run", str(request)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, errors="replace", timeout=120,
            # Keep compiled files out of the tree that becomes the bundle.
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
    finally:
        request.unlink(missing_ok=True)
    if run.returncode != 0:
        raise BundleChecksError(
            "the bundled checker could not evaluate the profile's checks: "
            + (run.stderr.strip().splitlines() or ["exit {}".format(run.returncode)])[-1]
        )
    return json.loads(run.stdout)


def _keys(failures: List[Dict[str, Any]]) -> Counter:
    return Counter(checks.evidence_key(item) for item in failures)


def prepare_bundle_checks(
    *,
    row: Optional[Dict[str, Any]],
    profile: Any,
    report_data: Optional[Dict[str, Any]],
    point_name: str,
    repo_root: Path,
) -> BundleChecks:
    """Decide what the bundle for ``row`` checks; raise if it cannot check a recorded failure."""
    prepared = BundleChecks()
    if not isinstance(row, dict):
        return prepared
    repo_root = Path(repo_root).resolve()

    memory_failures = checks.cycle_memory_check_failures(row)
    recorded_cut_word = checks.uncorrectable_cut_word_failures(row)
    recorded_invariants = checks.invariant_failures(row.get("invariant_violations"))
    recorded_assertions = checks.semantic_failures(
        {"semantic_assertion_failures": row.get("semantic_assertion_failures")}
    )
    recorded_observations = checks.semantic_failures(
        {"semantic_observation_failures": row.get("semantic_observation_failures")}
    )
    for violation in row.get("metadata_delta_violations") or ():
        if isinstance(violation, dict):
            prepared.unchecked_failures.append(
                "metadata delta {} ({}): measured across the interrupted update, "
                "which a bundle does not run".format(
                    violation.get("field"), violation.get("finding_category")
                )
            )

    from result_checks import _resolve_uncorrectable_cut_address

    inputs = _json_safe(_row_inputs(row, report_data, profile))
    read_logging_available = _platform_supports_uncorrectable_read_log(profile, repo_root)
    resolved_cut_addr = _resolve_uncorrectable_cut_address(inputs)
    expected_cut_word: List[Dict[str, Any]] = []
    if recorded_cut_word:
        if read_logging_available and resolved_cut_addr is not None:
            expected_cut_word = list(recorded_cut_word)
            check_uncorrectable_cut_word = True
        else:
            check_uncorrectable_cut_word = False
            reason_detail = (
                "uncorrectable read-address logging is unavailable for this platform"
                if not read_logging_available
                else "the report row does not identify an unambiguous cut word address"
            )
            for item in recorded_cut_word:
                prepared.unchecked_failures.append(
                    "{}: {}".format(checks.describe_failure(item), reason_detail)
                )
    else:
        check_uncorrectable_cut_word = bool(
            read_logging_available and resolved_cut_addr is not None
        )

    configured = [str(name).strip() for name in getattr(profile, "invariants", None) or () if str(name).strip()]
    assertions = _json_safe(getattr(profile, "semantic_assertions", None) or {})
    has_assertions = any(assertions.get(scope) for scope in ("always", "faulted"))
    probe = getattr(profile, "state_probe", None)
    probe_script = str(getattr(probe, "script", "") or "")
    recorded_evaluated = recorded_invariants + recorded_assertions + recorded_observations

    def refuse(failures: List[Dict[str, Any]], reason: str) -> BundleChecksError:
        return BundleChecksError(
            "cannot export point {!r}: a bundle cannot observe {} recorded failure(s) again "
            "({}): {}".format(
                point_name, len(failures), reason,
                "; ".join(checks.describe_failure(item) for item in failures),
            )
        )

    if not (configured or has_assertions or probe_script):
        if recorded_evaluated:
            raise refuse(recorded_evaluated, "the profile configures no check that produces them")
        prepared.expected_failures = memory_failures + expected_cut_word
        criteria = [getattr(profile, "success_criteria", None)]
        criteria.append(getattr(getattr(profile, "faulted_update_phase", None), "success_criteria", None))
        has_memory_checks = any(getattr(item, "memory_checks", None) for item in criteria)
        if memory_failures or expected_cut_word or prepared.unchecked_failures or has_memory_checks:
            prepared.config = {
                "schema_version": 1,
                "check_uncorrectable_cut_word": check_uncorrectable_cut_word,
                "row_inputs": inputs,
            }
            prepared.stage_dir = _stage_root() / checks.CHECKS_DIR_NAME
            stage_check_sources(
                [SCRIPT_DIR / "repro_bundle_checks.py", SCRIPT_DIR / "result_checks.py"],
                prepared.stage_dir, repo_root,
            )
        return prepared

    stage_root = _stage_root()
    stage_dir = stage_root / checks.CHECKS_DIR_NAME
    prepared.stage_dir = stage_dir
    try:
        providers = [
            Path(profile.resolve_path(repo_root, provider)).resolve()
            for provider in getattr(profile, "invariant_providers", None) or ()
        ]
        seeds = [SCRIPT_DIR / "repro_bundle_checks.py", SCRIPT_DIR / "result_checks.py"] + providers
        probe_path = Path(profile.resolve_path(repo_root, probe_script)).resolve() if probe_script else None
        if probe_path is not None:
            seeds.append(probe_path)
        placed = stage_check_sources(seeds, stage_dir, repo_root)

        required_paths = list(getattr(probe, "required_paths", None) or ()) if probe is not None else None
        memory = profile.memory
        config: Dict[str, Any] = {
            "schema_version": 1,
            "configured_invariants": configured,
            "invariants": [],
            "invariant_providers": [placed[path] for path in providers],
            "invariant_config": _json_safe(getattr(profile, "invariant_config", None) or {}),
            "ownership_plan": _json_safe(getattr(profile, "ownership_plan", None)),
            "slots": {
                name: {"base": int(slot.base), "size": int(slot.size)}
                for name, slot in memory.slots.items()
            },
            "write_granularity": int(memory.write_granularity),
            "boot_register_values": _json_safe(
                getattr(profile.success_criteria, "boot_register_values", None) or None
            ),
            "semantic_assertions": assertions,
            "check_semantic_assertions": False,
            "state_probe": placed[probe_path] if probe_path is not None else None,
            "state_probe_required_paths": required_paths,
            "check_semantic_observations": False,
            "check_uncorrectable_cut_word": check_uncorrectable_cut_word,
            "row_inputs": inputs,
            "skipped_checks": [],
        }
        if probe is not None and getattr(probe, "config", None):
            config["state_probe_config"] = _json_safe(probe.config)
        observation, state_note = _recorded_observation(row, inputs, bool(probe_script))
        evaluated = _run_dry_run(stage_root, config, _json_safe(observation))
        reason = state_note or _UNOBSERVABLE

        remaining = _keys(recorded_invariants)
        for name in configured:
            produced = _keys(checks.invariant_failures(evaluated["invariants"].get(name)))
            if all(remaining[key] >= count for key, count in produced.items()):
                remaining -= produced
                config["invariants"].append(name)
            else:
                config["skipped_checks"].append({"check": "invariant " + name, "reason": reason})
        unobserved = []
        for item in recorded_invariants:
            key = checks.evidence_key(item)
            if remaining[key] > 0:
                remaining[key] -= 1
                unobserved.append(item)

        for label, flag, field_name, recorded in (
            ("semantic assertions", "check_semantic_assertions", "semantic_assertion_failures", recorded_assertions),
            ("state probe contract", "check_semantic_observations", "semantic_observation_failures", recorded_observations),
        ):
            configured_here = has_assertions or bool(required_paths) or bool(recorded)
            produced_items = checks.semantic_failures({field_name: evaluated[field_name]})
            if _keys(produced_items) == _keys(recorded):
                config[flag] = configured_here
            elif recorded:
                unobserved.extend(recorded)
            else:
                config["skipped_checks"].append({"check": label, "reason": reason})
        if unobserved:
            raise refuse(unobserved, reason)
    except BaseException:
        prepared.cleanup()
        raise

    prepared.config = config
    prepared.expected_failures = recorded_evaluated + memory_failures + expected_cut_word
    return prepared


def _stage_root() -> Path:
    return Path(tempfile.mkdtemp(prefix="tardigrade_repro_checks_"))

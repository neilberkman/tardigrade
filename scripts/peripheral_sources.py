#!/usr/bin/env python3
"""Which C# peripheral sources a platform needs, read from the sources.

Renode compiles each ``include``d ``.cs`` file into its own assembly, so a
file can only use a type from another file that was included before it.  This
module reads the type declarations and the identifiers of every source in a
peripherals directory and answers three questions without a maintained list:

* which file declares a type a platform description names,
* which other files a file needs (the types it mentions that another file
  declares), transitively,
* in which order a set of files has to be included.

Every place that assembles a peripheral set (the reproducer exporter, the
Robot suites' include lists, the boot scripts, the installed runtime data)
is checked against the same graph.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping, Sequence


class PeripheralSourceError(ValueError):
    """The peripheral sources cannot be ordered or resolved."""


class UnresolvedInclude(ValueError):
    """A dependency cannot be determined before calibration."""


_TYPE_DECLARATION = re.compile(
    r"\b(?:class|interface|enum|struct|record)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_DELEGATE_DECLARATION = re.compile(
    r"\bdelegate\s+[A-Za-z_][A-Za-z0-9_.<>\[\],\s]*?\s+([A-Za-z_][A-Za-z0-9_]*)\s*[(<]"
)
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NAMESPACE = re.compile(r"\bnamespace\s+[A-Za-z_][A-Za-z0-9_.]*\s*$")
_REPL_STRING = r'""".*?"""|"(?:\\.|[^"\\])*"'
_REPL_USING = re.compile(_REPL_STRING + r'|\busing\s*"([^"]+)"', re.DOTALL)
_REPL_COMMENTS = re.compile(_REPL_STRING + r'|(?<!:)//[^\r\n]*|/\*.*?\*/', re.DOTALL)
_REPL_INCLUDED_SOURCE = re.compile(r"@([^'\"`\s]+\.cs)\b")


def strip_csharp_comments_and_literals(text: str) -> str:
    """Return ``text`` with comments, string and character literals blanked.

    Braces and identifiers that remain are code.  Line structure is kept.
    Interpolated strings are blanked whole; an identifier used only inside an
    interpolation hole is not seen.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append("".join("\n" if c == "\n" else " " for c in text[i:end]))
            i = end
            continue
        if ch in "@$" and (nxt == '"' or (nxt in "@$" and text[i + 2 : i + 3] == '"')):
            prefix_end = text.index('"', i)
            verbatim = "@" in text[i:prefix_end]
            j = prefix_end + 1
            while j < n:
                if text[j] == '"':
                    if verbatim and text[j + 1 : j + 2] == '"':
                        j += 2
                        continue
                    break
                if not verbatim and text[j] == "\\":
                    j += 2
                    continue
                j += 1
            out.append("".join("\n" if c == "\n" else " " for c in text[i : j + 1]))
            i = j + 1
            continue
        if ch == '"' or ch == "'":
            j = i + 1
            while j < n and text[j] != ch and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            out.append(" " * (min(j, n - 1) - i + 1))
            i = j + 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def declared_top_level_types(text: str) -> tuple[str, ...]:
    """Names of the types ``text`` declares directly in a namespace.

    Nested types are left out: another file reaches them only through the
    enclosing type, whose name it then mentions.
    """
    code = strip_csharp_comments_and_literals(text)
    names: list[str] = []
    # Depth of each open brace that is a namespace body; a declaration is
    # top-level when every enclosing brace is one of those.
    namespace_depths: list[int] = []
    depth = 0
    statement_start = 0
    for index, ch in enumerate(code):
        if ch not in "{};":
            continue
        head = code[statement_start:index]
        if ch == "{":
            if len(namespace_depths) == depth:
                for pattern in (_TYPE_DECLARATION, _DELEGATE_DECLARATION):
                    for match in pattern.finditer(head):
                        names.append(match.group(1))
            if _NAMESPACE.search(head.strip()) and len(namespace_depths) == depth:
                namespace_depths.append(depth)
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
            while namespace_depths and namespace_depths[-1] >= depth:
                namespace_depths.pop()
        elif len(namespace_depths) == depth:
            # A delegate is the one type declaration that ends in a semicolon.
            for match in _DELEGATE_DECLARATION.finditer(head):
                names.append(match.group(1))
        statement_start = index + 1
    seen: dict[str, None] = {}
    for name in names:
        seen.setdefault(name)
    return tuple(seen)


def referenced_identifiers(text: str) -> frozenset[str]:
    return frozenset(_IDENTIFIER.findall(strip_csharp_comments_and_literals(text)))


_SCAN_CACHE: dict[tuple, "PeripheralSources"] = {}


@dataclass(frozen=True)
class PeripheralSources:
    """The declaration and dependency graph of one or more peripherals directories."""

    directory: Path
    # file name -> type names it declares at namespace level
    declares: Mapping[str, tuple[str, ...]]
    # file name -> names of the files it needs directly
    requires: Mapping[str, tuple[str, ...]]
    # file name -> other files that declare one of the same type names
    alternatives: Mapping[str, tuple[str, ...]]
    # file name -> resolved source path on disk
    files: Mapping[str, Path] = ()  # type: ignore[assignment]

    def path_for(self, name: str) -> Path:
        if isinstance(self.files, Mapping) and name in self.files:
            return self.files[name]
        return self.directory / name

    @classmethod
    def scan(cls, directory: Path) -> "PeripheralSources":
        return cls.scan_directories((directory,))

    @classmethod
    def scan_directories(cls, directories: Iterable[Path]) -> "PeripheralSources":
        resolved_dirs: list[Path] = []
        for raw_dir in directories:
            resolved = Path(raw_dir).resolve()
            if resolved not in resolved_dirs:
                resolved_dirs.append(resolved)
        if not resolved_dirs:
            raise PeripheralSourceError("no peripherals directories provided")

        # Earlier directories take precedence when a filename exists in more
        # than one directory (e.g. repo-local override over built-in sources).
        file_map: dict[str, Path] = {}
        for directory in resolved_dirs:
            if not directory.is_dir():
                continue
            for path in sorted(directory.glob("*.cs")):
                file_map.setdefault(path.name, path.resolve())

        paths = [file_map[name] for name in sorted(file_map)]
        # Unchanged files give the same graph; a changed, added or removed
        # file changes the signature.
        signature = (
            tuple(str(d) for d in resolved_dirs),
            tuple((str(p), p.stat().st_size, p.stat().st_mtime_ns) for p in paths),
        )
        cached = _SCAN_CACHE.get(signature)
        if cached is not None:
            return cached
        texts = {
            path.name: path.read_text(encoding="utf-8", errors="replace")
            for path in paths
        }
        declares = {name: declared_top_level_types(text) for name, text in texts.items()}
        owners: dict[str, list[str]] = {}
        for name, types in declares.items():
            for type_name in types:
                owners.setdefault(type_name, []).append(name)
        # Two files that declare the same type cannot be loaded together; they
        # are alternatives (a platform picks one), never dependencies of
        # another file, because nothing in the sources says which one is meant.
        alternatives: dict[str, set[str]] = {name: set() for name in texts}
        for type_name, files in owners.items():
            if len(files) > 1:
                for name in files:
                    alternatives[name].update(f for f in files if f != name)
        requires: dict[str, tuple[str, ...]] = {}
        for name, text in texts.items():
            identifiers = referenced_identifiers(text)
            needed: set[str] = set()
            for identifier in identifiers:
                files = owners.get(identifier)
                if not files or name in files:
                    continue
                if len(files) > 1:
                    raise PeripheralSourceError(
                        "{} uses {}, which {} all declare; the sources do not say "
                        "which one it needs".format(name, identifier, ", ".join(sorted(files)))
                    )
                needed.add(files[0])
            requires[name] = tuple(sorted(needed))
        primary_dir = next((d for d in resolved_dirs if d.is_dir()), resolved_dirs[0])
        scanned = cls(
            directory=primary_dir,
            declares=declares,
            requires=requires,
            alternatives={name: tuple(sorted(others)) for name, others in alternatives.items()},
            files=dict(file_map),
        )
        _SCAN_CACHE.clear()
        _SCAN_CACHE[signature] = scanned
        return scanned

    def files_declaring(self, type_name: str) -> tuple[str, ...]:
        return tuple(
            name for name, types in self.declares.items() if type_name in types
        )

    def files_used_by(self, text: str) -> tuple[str, ...]:
        """The files that declare a type ``text`` (C# source from outside this
        directory) mentions."""
        needed: set[str] = set()
        for identifier in referenced_identifiers(text):
            files = self.files_declaring(identifier)
            if len(files) > 1:
                raise PeripheralSourceError(
                    "an extra peripheral uses {}, which {} all declare".format(
                        identifier, ", ".join(sorted(files))
                    )
                )
            needed.update(files)
        return tuple(sorted(needed))

    def closure(self, names: Iterable[str]) -> list[str]:
        """``names`` and everything they need, each file after what it needs.

        Files with no ordering constraint between them come out in name order,
        so the result depends only on the sources.
        """
        wanted: set[str] = set()
        stack = sorted(set(names))
        while stack:
            name = stack.pop()
            if name in wanted:
                continue
            if name not in self.requires:
                raise PeripheralSourceError(
                    "peripheral source {} is not in {}".format(name, self.directory)
                )
            wanted.add(name)
            stack.extend(self.requires[name])
        ordered: list[str] = []
        placed: set[str] = set()
        remaining = sorted(wanted)
        while remaining:
            ready = [
                name
                for name in remaining
                if all(dep in placed for dep in self.requires[name])
            ]
            if not ready:
                raise PeripheralSourceError(
                    "peripheral sources need each other in a cycle and cannot be "
                    "included in any order: {}".format(", ".join(remaining))
                )
            # One at a time keeps the order stable: lowest name that is ready.
            ordered.append(ready[0])
            placed.add(ready[0])
            remaining.remove(ready[0])
        return ordered

    def include_order_problems(self, included: Sequence[str]) -> list[str]:
        """What is wrong with an include list, in words; empty when sound.

        Names that are not in this directory (a test double, an extra
        peripheral) are ignored.
        """
        problems: list[str] = []
        position: dict[str, int] = {}
        for index, name in enumerate(included):
            position.setdefault(name, index)
        for index, name in enumerate(included):
            if position[name] != index:
                continue
            for dep in self.requires.get(name, ()):
                if dep not in position:
                    problems.append("{} needs {}, which is not included".format(name, dep))
                elif position[dep] > index:
                    problems.append(
                        "{} needs {}, which is included after it".format(name, dep)
                    )
        return problems


def platform_description_files(
    main_repl: Path, repo_root: Path, *, for_cache: bool = False,
) -> list[Path]:
    """Return the platform and its using chain in first-visit order.

    Renode searches beside the description before its working directory.
    The runner identity covers names supplied by the installation.
    """
    found: list[Path] = []
    seen: set[Path] = set()

    def visit(path: Path) -> None:
        resolved = path.resolve()
        if resolved in seen:
            return
        if not resolved.is_file():
            if for_cache:
                raise UnresolvedInclude(f"cannot resolve platform description {path}")
            return
        seen.add(resolved)
        found.append(resolved)
        text = resolved.read_text(encoding="utf-8", errors="ignore")
        for match in _REPL_USING.finditer(strip_repl_comments(text)):
            target = match.group(1)
            if target is None:
                continue
            if for_cache and any(mark in target for mark in ("$", "`", "://")):
                raise UnresolvedInclude(f'{resolved}: cannot resolve using "{target}"')
            for candidate in (resolved.parent / target, repo_root / target):
                if candidate.is_file():
                    visit(candidate)
                    break

    visit(Path(main_repl))
    return found


def strip_repl_comments(text: str) -> str:
    def replace(match: re.Match) -> str:
        token = match.group()
        return token if token.startswith('"') else " " + "\n" * token.count("\n")

    return _REPL_COMMENTS.sub(replace, text)


def platform_included_sources(repl_texts: Iterable[str]) -> frozenset[str]:
    """Names of the ``.cs`` files a platform description includes itself."""
    text = "\n".join(strip_repl_comments(chunk) for chunk in repl_texts)
    return frozenset(
        Path(match.group(1)).name for match in _REPL_INCLUDED_SOURCE.finditer(text)
    )


@dataclass(frozen=True)
class PlatformPeripherals:
    # Files to ``include`` before the platform is loaded, in order.
    include: tuple[str, ...]
    # Files the platform description compiles itself (``include @x.cs`` inside
    # a .repl); they must be present next to the others but are not included
    # by the script.  Alternatives the description chooses between at load
    # time are all listed.
    platform_included: tuple[str, ...]

    @property
    def all_files(self) -> tuple[str, ...]:
        return self.include + tuple(
            name for name in self.platform_included if name not in self.include
        )


def resolve_platform_peripherals(
    sources: PeripheralSources,
    repl_texts: Iterable[str],
    extra_types: Iterable[str] = (),
) -> PlatformPeripherals:
    """The peripheral files a platform description needs.

    A file is needed when the description names a type it declares, or names
    the file itself in an ``include``, or one of ``extra_types`` (types the
    run attaches from a script and not from the description) is declared in
    it; plus whatever those files need.
    """
    repl_texts = list(repl_texts)
    text = "\n".join(strip_repl_comments(chunk) for chunk in repl_texts)
    identifiers = set(_IDENTIFIER.findall(text))
    named = platform_included_sources(repl_texts)
    missing = sorted(named - set(sources.declares))
    if missing:
        raise PeripheralSourceError(
            "platform includes {}, which is not in {}".format(
                ", ".join(missing), sources.directory
            )
        )
    platform_included = sorted(named)
    platform_set = set(platform_included)
    wanted: set[str] = set()
    for type_name in sorted(identifiers | set(extra_types)):
        files = sources.files_declaring(type_name)
        if not files:
            continue
        if len(files) > 1:
            # The description picks one of these itself when it names the
            # files; a script cannot.
            if not set(files) & platform_set:
                raise PeripheralSourceError(
                    "platform names {}, which {} all declare".format(
                        type_name, ", ".join(sorted(files))
                    )
                )
            continue
        wanted.add(files[0])
    # Every alternative needs the same treatment for its own dependencies.
    ordered = sources.closure(wanted | platform_set)
    include = tuple(name for name in ordered if name not in platform_set)
    return PlatformPeripherals(include=include, platform_included=tuple(platform_included))


def builtin_peripherals_dir() -> Path:
    """Return Tardigrade's own built-in peripherals directory."""
    return (Path(__file__).resolve().parent.parent / "peripherals").resolve()


def peripheral_search_dirs(repo_root: Path) -> list[Path]:
    """Return deduplicated peripheral directories: caller repo first, then Tardigrade built-ins."""
    dirs: list[Path] = []
    for candidate in (
        (Path(repo_root) / "peripherals").resolve(),
        builtin_peripherals_dir(),
    ):
        if candidate.is_dir() and candidate not in dirs:
            dirs.append(candidate)
    if not dirs:
        dirs.append((Path(repo_root) / "peripherals").resolve())
    return dirs


def resolve_runtime_peripheral_sources(
    platform_repl: Path | str,
    repo_root: Path | str,
    *,
    extra_peripherals: Sequence[Path | str] = (),
    extra_types: Iterable[str] = (),
    include_power_reset_domain: bool = True,
) -> tuple[Path, ...]:
    """Return the minimal ordered C# peripheral sources a runtime audit needs.

    Includes only the bundled sources referenced by ``platform_repl`` (and its
    ``using`` chain), ``extra_types``, ``PowerResetDomain`` (when enabled for
    the runtime reset overlay), and transitive bundled dependencies of
    ``extra_peripherals``, excluding sources the platform description compiles
    itself (such as ``STM32H7Constructors.cs``), followed by any non-bundled
    ``extra_peripherals`` in declaration order.
    """
    main_repl = Path(platform_repl).resolve()
    root = Path(repo_root).resolve()
    if not main_repl.is_file():
        raise PeripheralSourceError(
            "platform description not found: {}".format(main_repl)
        )

    repl_files = platform_description_files(main_repl, root)
    repl_texts = [
        path.read_text(encoding="utf-8", errors="ignore")
        for path in repl_files
    ]
    script_types = [str(name) for name in extra_types if str(name).strip()]
    if include_power_reset_domain and "PowerResetDomain" not in script_types:
        script_types.append("PowerResetDomain")

    sources = PeripheralSources.scan_directories(peripheral_search_dirs(root))
    needed = resolve_platform_peripherals(sources, repl_texts, script_types)
    tracked: set[str] = set(needed.include)
    untracked_extras: list[Path] = []
    seen_extras: set[Path] = set()

    for raw_extra in extra_peripherals:
        text_path = str(raw_extra or "").strip()
        if not text_path:
            continue
        extra_path = Path(text_path).resolve()
        if extra_path in seen_extras:
            continue
        seen_extras.add(extra_path)
        if not extra_path.is_file():
            raise PeripheralSourceError(
                "extra peripheral source not found: {}".format(extra_path)
            )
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
        name
        for name in sources.closure(tracked)
        if name not in needed.platform_included
    ]
    ordered = [sources.path_for(name) for name in include_names]
    ordered.extend(untracked_extras)
    return tuple(ordered)

#!/usr/bin/env python3
# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Export a failing audit point or state as a standalone reproducer bundle."""

from __future__ import annotations

import argparse
import base64
import binascii
from dataclasses import dataclass, replace
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any
import zlib

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from boot_outcomes import FAULT_EXCEPTION_NUMBERS  # noqa: E402
from debug_point import (  # noqa: E402
    CODE_TO_FAULT_NAME,
    DEFAULT_RENODE_TEST,
    DEFAULT_ROBOT_SUITE,
    DebugError,
    DebugTarget,
    _cleanup_generated_robot_vars,
    _kill_process_group,
    _load_input_file,
    build_debug_robot_vars,
    resolve_debug_target,
)
from export_repro_licenses import detect_gpl_license_marker, load_license_policy  # noqa: E402
from peripheral_sources import (  # noqa: E402
    PeripheralSourceError,
    PeripheralSources,
    peripheral_search_dirs,
    platform_description_files,
    platform_included_sources,
    resolve_platform_peripherals,
)
from profile_loader import (  # noqa: E402
    InputDigestError,
    ProfileError,
    load_profile_raw,
    mcuboot_validated_image_extent,
)
from profile_schema import raw_reader_paths  # noqa: E402
from recovery_checkpoint import restore_snapshots, select_snapshot  # noqa: E402
from recovery_search import first_persistent_difference  # noqa: E402
from recovery_state import PersistentState  # noqa: E402
from repro_bundle_checks import describe_failure  # noqa: E402
from repro_bundle_export import (  # noqa: E402
    CHECKER_REL,
    BundleChecks,
    BundleChecksError,
    prepare_bundle_checks,
    stage_runtime_sources,
)
from renode_runner import (  # noqa: E402
    DOCKER_RENODE_PREFIX,
    ensure_tool,
    externalize_large_runtime_payloads,
    prepare_renode_command,
    prepare_run_environment,
)


REPRO_RENODE_VERSION = "1.17.1"
REPRO_RENODE_URL = "https://github.com/renode/renode/releases/download/v1.17.1/renode-1.17.1.linux-portable.tar.gz"
REPRO_RENODE_SHA256 = "ac94177678f0ad8f76f0a95bb1b8ad666b448d9a71545b1a06c80b3a847f8d9c"

PROHIBITED_LICENSE_TOKEN_RE = re.compile(
    r"\b(?:A|L)?GPL(?:-[0-9.]+(?:-(?:only|or-later)|\+)?)?\b"
    r"|\bMPL(?:-[0-9.]+)?\b"
    r"|\bCDDL(?:-[0-9.]+)?\b"
    r"|\bEPL(?:-[0-9.]+)?\b"
    r"|\bSLA0044\b"
    r"|\bProprietary\b"
    r"|\bNon-?Commercial\b"
    r"|\bForbid(?:den)?\b",
    re.IGNORECASE,
)

KNOWN_NON_REDISTRIBUTABLE_TARGETS: dict[str, dict[str, str]] = {
    "wolfboot": {
        "license_spdx": "GPL-3.0-or-later",
        "repository": "https://github.com/wolfSSL/wolfBoot.git",
        "commit": "ad8dc62131fc0067a3ab25edc1b7e731397712d4",
        "submodule_url": "https://github.com/wolfSSL/wolfssl.git",
        "submodule_commit": "f8a805dd64321bb4b396b99fa99b170b5b9cd3d7",
        "shipped_config": "config/examples/stm32f407-discovery.config",
        "recipe": "wolfboot",
    },
    "openblt": {
        "license_spdx": "GPL-3.0-or-later",
        "repository": "https://github.com/feaser/openblt.git",
        "commit": "64beeee6f24490f7ca3373185bfcd3188a6d3b15",
        "recipe": "openblt",
    },
    "uboot": {
        "license_spdx": "GPL-2.0-or-later",
        "recipe": "none",
    },
    "u-boot": {
        "license_spdx": "GPL-2.0-or-later",
        "recipe": "none",
    },
    "barebox": {
        "license_spdx": "GPL-2.0-only",
        "recipe": "none",
    },
}

class ExportReproError(DebugError):
    """Raised when a finding cannot be exported as a standalone reproducer."""


@dataclass(frozen=True)
class LicenseDecision:
    redistributable: bool
    license_spdx: str
    reason: str
    fetch_and_build_script: str | None = None
    target_source: dict[str, Any] | None = None


@dataclass(frozen=True)
class ReconstructedState:
    nvm_bytes: bytes
    base_address: int
    size: int
    sha256: str
    state_identity: str
    backend_kind: str
    flash_backend: str
    uncorrectable_offsets: tuple[int, ...]
    uncorrectable_words: tuple[str, ...]
    mram_torn_word: str
    torn_word: str
    persistent_values: dict[str, str]
    renode_version: str | None = None
    state_source: str = "emulator_capture"
    fully_specified: bool = True
    specified_regions: tuple[dict[str, Any], ...] = ()
    unspecified_regions: tuple[dict[str, Any], ...] = ()


def _reword_debug_error(message: str) -> str:
    text = re.sub(r"\bcannot debug\b", "cannot export", str(message))
    text = re.sub(r"\bwhen debugging\b", "when exporting", text)
    text = re.sub(r"\bto debug\b", "to export", text)
    return text


def resolve_export_target(
    *,
    report: Path | None = None,
    point: str | None = None,
    state: str | None = None,
    reproduction: str | Path | None = None,
    profile: Path | None = None,
    elf: Path | None = None,
    repo_root: Path | None = None,
) -> DebugTarget:
    import debug_point as _dp

    orig_loader = _dp._load_profile_and_elf

    def _export_load_profile_and_elf(
        profile_path: Path,
        *,
        explicit_elf: Path | None,
        component: str | None,
        repo_root: Path,
    ):
        try:
            return orig_loader(
                profile_path,
                explicit_elf=explicit_elf,
                component=component,
                repo_root=repo_root,
            )
        except DebugError as exc:
            msg = str(exc)
            if explicit_elf is None and msg.startswith("bootloader ELF not found: "):
                raw_missing = msg[len("bootloader ELF not found: ") :].split(";", 1)[0].strip()
                missing_elf = Path(raw_missing)
                from profile_loader import format_profile_warnings_as_lines

                with format_profile_warnings_as_lines():
                    prof_obj = _dp.load_profile(profile_path, repo_root=repo_root)
                low_name = prof_obj.name.lower()
                if any(
                    low_name.startswith(k) or elf_path_matches_known(missing_elf, k)
                    for k in KNOWN_NON_REDISTRIBUTABLE_TARGETS
                ):
                    return prof_obj, missing_elf
            raise

    _dp._load_profile_and_elf = _export_load_profile_and_elf
    try:
        report_data = _load_input_file(report) if report is not None else None
        effective_root = _dp._effective_report_repo_root(repo_root, report_data)
        target = resolve_debug_target(
            report=report,
            point=point,
            state=state,
            reproduction=reproduction,
            profile=profile,
            elf=elf,
            stop_at="recovery-reset",
            repo_root=effective_root,
            _report_data=report_data,
        )
    except DebugError as exc:
        raise ExportReproError(_reword_debug_error(str(exc))) from exc
    finally:
        _dp._load_profile_and_elf = orig_loader

    if target.is_control:
        raise ExportReproError(
            f"cannot export clean control point {target.point_name!r}: "
            "export-repro requires a faulted point or recovery state"
        )

    row = target.row or {}
    if getattr(target.profile.memory, "flash_timing", None) and _row_has_busy_released_frame(row):
        raise ExportReproError(
            f"cannot export point {target.point_name!r}: a stimulus frame was "
            "released by the memory busy state under memory.flash_timing, and a "
            "bundle does not apply that operation timing"
        )
    if target.row is None and _profile_can_release_frame_on_busy(target.profile):
        # Only the row records how a frame was released. A reproduction block
        # without the report, or one the report holds no single row for,
        # leaves that unknown.
        raise ExportReproError(
            f"cannot export point {target.point_name!r} without its report row: "
            "under memory.flash_timing this profile can release a stimulus frame "
            "on the memory busy state, a bundle does not apply that operation "
            "timing, and only the row records whether one was; pass the audit "
            "report with --report, and --point when more than one row matches"
        )
    if isinstance(row.get("word_wear"), dict):
        raise ExportReproError(
            f"cannot export point {target.point_name!r}: the row was recorded with "
            "memory.word_wear, and a bundle does not carry the per-word program "
            "counts its recovery boots continue from"
        )
    if getattr(target.profile.memory, "word_wear", None):
        # Also without a row at hand: a unit may hold completed programs at
        # the cut whether or not the report listed it as worn.
        raise ExportReproError(
            f"cannot export point {target.point_name!r}: the profile sets "
            "memory.word_wear, and a bundle does not carry the per-word program "
            "counts its recovery boots continue from"
        )
    raw_outcome = str(row.get("boot_outcome") or target.expected_outcome or "").strip()
    if raw_outcome in ("pending_shard_merge", "checkpoint_pending"):
        if target.pre_recovery_state is None and target.checkpoint_snapshot is None:
            raise ExportReproError(
                f"cannot export unbooted point {target.point_name!r} ({raw_outcome}): "
                "state has not been evaluated and has no persistent snapshot"
            )

    if not target.cuts and target.pre_recovery_state is None and target.checkpoint_snapshot is None:
        raise ExportReproError(
            f"cannot export point {target.point_name!r}: "
            "point has neither a cut sequence nor a pre-recovery persistent state snapshot"
        )

    for cut_idx, (_cut_at, cut_code) in enumerate(target.cuts, start=1):
        base_code = str(cut_code or "w").split(":", 1)[0]
        if base_code not in ("w", "e", "a", "t", "op", "m"):
            fault_label = CODE_TO_FAULT_NAME.get(base_code, cut_code)
            raise ExportReproError(
                f"cannot export point {target.point_name!r}: cut {cut_idx} fault type "
                f"{fault_label!r} ({cut_code}) does not produce a reconstructible "
                "power-loss recovery state"
            )

    return replace(target, _report_data=report_data) if isinstance(report_data, dict) else target


def _is_license_allowed(spdx_expr: str, policy_decisions: dict[str, str]) -> bool:
    expr = str(spdx_expr or "").strip()
    if not expr:
        return True
    if expr in policy_decisions:
        return policy_decisions[expr] == "allow"
    if PROHIBITED_LICENSE_TOKEN_RE.search(expr):
        return False
    tokens = [
        tok.strip()
        for tok in re.split(r"\s+(?:AND|OR|WITH)\s+|[()/]", expr, flags=re.I)
        if tok.strip()
    ]
    if not tokens:
        return False
    for tok in tokens:
        if tok in policy_decisions:
            if policy_decisions[tok] != "allow":
                return False
        elif PROHIBITED_LICENSE_TOKEN_RE.search(tok):
            return False
        else:
            return False
    return True


def _detect_file_gpl_or_prohibited(path: Path) -> str | None:
    if not path.is_file():
        return None
    try:
        data = path.read_bytes()
    except OSError:
        return None
    text = data.decode("utf-8", errors="ignore")
    for match in re.finditer(
        r"SPDX-License-Identifier\s*:\s*([^\r\n*/]+)",
        text,
        re.IGNORECASE,
    ):
        spdx_expr = match.group(1).strip()
        if PROHIBITED_LICENSE_TOKEN_RE.search(spdx_expr):
            return f"SPDX-License-Identifier: {spdx_expr}"
    if re.search(
        r"redistribute(?:\s|\*)+it(?:\s|\*)+and/or(?:\s|\*)+modify(?:\s|\*)+it"
        r"(?:\s|\*)+under(?:\s|\*)+the(?:\s|\*)+terms(?:\s|\*)+of(?:\s|\*)+the"
        r"(?:\s|\*)+GNU(?:\s|\*)+(?:(?:Affero|Lesser|Library)(?:\s|\*)+)?"
        r"General(?:\s|\*)+Public(?:\s|\*)+License",
        text,
        re.IGNORECASE,
    ):
        return "GNU General Public License grant notice"
    return None


def _render_wolfboot_fetch_and_build_script(
    *,
    elf_rel_name: str,
    exec_img_rel_name: str | None,
    staging_img_rel_name: str | None,
    repository: str,
    commit: str,
    submodule_url: str,
    submodule_commit: str,
    shipped_config: str,
) -> str:
    lines = [
        "#!/usr/bin/env bash",
        "# Fetch and build wolfBoot from pinned upstream sources.",
        "# wolfBoot is licensed under GPL-3.0-or-later; Tardigrade does not bundle",
        "# its source or binary artifacts in exported reproducer bundles.",
        "set -euo pipefail",
        "",
        'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
        'FIRMWARE_DIR="${SCRIPT_DIR}/firmware"',
        'WORK_DIR="${WOLFBOOT_BUILD_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/repro-wolfboot-build.XXXXXX")}"',
        f'REPO_URL={shlex.quote(repository)}',
        f'PINNED_COMMIT={shlex.quote(commit)}',
        f'SUBMODULE_URL={shlex.quote(submodule_url)}',
        f'SUBMODULE_COMMIT={shlex.quote(submodule_commit)}',
        f'SHIPPED_CONFIG={shlex.quote(shipped_config)}',
        "",
        'if [[ "${1:-}" != "--force" && -f "${FIRMWARE_DIR}/' + elf_rel_name + '" ]]; then',
        "    exit 0",
        "fi",
        "",
        "for tool in git make arm-none-eabi-gcc arm-none-eabi-objcopy; do",
        '    if ! command -v "${tool}" >/dev/null 2>&1; then',
        '        echo "ERROR: ${tool} is required to fetch and build wolfBoot from pinned sources" >&2',
        "        exit 1",
        "    fi",
        "done",
        "",
        'mkdir -p "${FIRMWARE_DIR}" "${WORK_DIR}"',
        'SRC_DIR="${WORK_DIR}/wolfBoot"',
        'git clone --no-checkout "${REPO_URL}" "${SRC_DIR}"',
        'git -C "${SRC_DIR}" fetch --depth 1 origin "${PINNED_COMMIT}"',
        'git -C "${SRC_DIR}" checkout --force --detach "${PINNED_COMMIT}"',
        'ACTUAL_COMMIT="$(git -C "${SRC_DIR}" rev-parse HEAD)"',
        'if [[ "${ACTUAL_COMMIT}" != "${PINNED_COMMIT}" ]]; then',
        '    echo "ERROR: wolfBoot HEAD ${ACTUAL_COMMIT} != pinned ${PINNED_COMMIT}" >&2',
        "    exit 1",
        "fi",
        'git -C "${SRC_DIR}" submodule update --init --depth 1 lib/wolfssl',
        'ACTUAL_SUB="$(git -C "${SRC_DIR}/lib/wolfssl" rev-parse HEAD)"',
        'if [[ "${ACTUAL_SUB}" != "${SUBMODULE_COMMIT}" ]]; then',
        '    echo "ERROR: wolfssl submodule ${ACTUAL_SUB} != pinned ${SUBMODULE_COMMIT}" >&2',
        "    exit 1",
        "fi",
        'cp "${SRC_DIR}/${SHIPPED_CONFIG}" "${SRC_DIR}/.config"',
        'make -C "${SRC_DIR}" keytools',
        '(cd "${SRC_DIR}" && ./tools/keytools/keygen --ed25519 -g wolfboot_signing_private_key.der)',
        'make -C "${SRC_DIR}" wolfboot.bin test-app/image.bin',
        '(cd "${SRC_DIR}" && ./tools/keytools/sign --ed25519 --sha256 test-app/image.bin wolfboot_signing_private_key.der 1)',
        '(cd "${SRC_DIR}" && ./tools/keytools/sign --ed25519 --sha256 test-app/image.bin wolfboot_signing_private_key.der 2)',
        f'cp "${{SRC_DIR}}/wolfboot.elf" "${{FIRMWARE_DIR}}/{elf_rel_name}"',
    ]
    if exec_img_rel_name:
        lines.append(
            f'cp "${{SRC_DIR}}/test-app/image_v1_signed.bin" "${{FIRMWARE_DIR}}/{exec_img_rel_name}"'
        )
    if staging_img_rel_name:
        lines.append(
            f'cp "${{SRC_DIR}}/test-app/image_v2_signed.bin" "${{FIRMWARE_DIR}}/{staging_img_rel_name}"'
        )
    lines.append('echo "[fetch_and_build] Built wolfBoot ${PINNED_COMMIT} into ${FIRMWARE_DIR}"')
    return "\n".join(lines) + "\n"


def _render_generic_pinned_fetch_and_build_script(
    *,
    target_name: str,
    repository: str,
    commit: str,
    elf_rel_name: str,
    build_command: str | None = None,
) -> str:
    build_cmd_line = (
        build_command
        if build_command
        else f'make -C "${{SRC_DIR}}" && cp "${{SRC_DIR}}"/*.elf "${{FIRMWARE_DIR}}/{elf_rel_name}"'
    )
    return (
        "#!/usr/bin/env bash\n"
        f"# Fetch and build {target_name} from pinned upstream source {repository} @ {commit}.\n"
        "set -euo pipefail\n\n"
        'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"\n'
        'FIRMWARE_DIR="${SCRIPT_DIR}/firmware"\n'
        f'if [[ "${{1:-}}" != "--force" && -f "${{FIRMWARE_DIR}}/{elf_rel_name}" ]]; then\n'
        "    exit 0\n"
        "fi\n"
        f'REPO_URL={shlex.quote(repository)}\n'
        f'PINNED_COMMIT={shlex.quote(commit)}\n'
        'WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/repro-build.XXXXXX")"\n'
        'SRC_DIR="${WORK_DIR}/src"\n'
        'mkdir -p "${FIRMWARE_DIR}" "${SRC_DIR}"\n'
        'git clone --no-checkout "${REPO_URL}" "${SRC_DIR}"\n'
        'git -C "${SRC_DIR}" fetch --depth 1 origin "${PINNED_COMMIT}"\n'
        'git -C "${SRC_DIR}" checkout --force --detach "${PINNED_COMMIT}"\n'
        'ACTUAL_COMMIT="$(git -C "${SRC_DIR}" rev-parse HEAD)"\n'
        'if [[ "${ACTUAL_COMMIT}" != "${PINNED_COMMIT}" ]]; then\n'
        '    echo "ERROR: HEAD ${ACTUAL_COMMIT} != pinned ${PINNED_COMMIT}" >&2\n'
        "    exit 1\n"
        "fi\n"
        f"{build_cmd_line}\n"
    )


def resolve_upstream_provenance(
    target: DebugTarget,
    report_data: dict[str, Any] | None,
    raw_profile: dict[str, Any] | None,
    repo_root: Path,
) -> dict[str, str]:
    """Return upstream commit, repository, and target name for the finding."""
    sources = []
    if isinstance(report_data, dict) and isinstance(report_data.get("target_source"), dict):
        sources.append(report_data["target_source"])
    if isinstance(raw_profile, dict) and isinstance(raw_profile.get("target_source"), dict):
        sources.append(raw_profile["target_source"])
    prof_ts = getattr(target.profile, "target_source", None)
    if prof_ts is not None:
        if hasattr(prof_ts, "to_dict"):
            sources.append(prof_ts.to_dict())
        elif isinstance(prof_ts, dict):
            sources.append(prof_ts)

    for src in sources:
        rev = str(src.get("revision") or src.get("commit") or "").strip()
        repo = str(src.get("repository") or "").strip()
        name = str(src.get("name") or target.profile.name).strip()
        if rev:
            out = {"commit": rev, "name": name}
            if repo:
                out["repository"] = repo
            return out

    # Check adjacent <elf_stem>_commit.txt or mcuboot_head_commit.txt
    elf_path = target.elf_path
    commit_candidates = [
        elf_path.with_name(f"{elf_path.stem}_commit.txt"),
        elf_path.parent / "mcuboot_head_commit.txt",
    ]
    for cand in commit_candidates:
        if cand.is_file():
            try:
                commit_txt = cand.read_text(encoding="utf-8").strip().splitlines()[0].strip()
                if re.fullmatch(r"[0-9a-fA-F]{40}", commit_txt):
                    return {
                        "name": "mcuboot",
                        "repository": "https://github.com/mcu-tools/mcuboot",
                        "commit": commit_txt.lower(),
                    }
            except Exception:
                pass

    # Check adjacent provenance.json (e.g. targets/zephyr_external_nvm/build/provenance.json)
    prov_file = elf_path.parent / "provenance.json"
    if prov_file.is_file():
        try:
            prov_data = json.loads(prov_file.read_text(encoding="utf-8"))
            srcs = prov_data.get("sources") or {}
            if "nvs_broken" in elf_path.name and isinstance(srcs.get("zephyr_nvs_broken"), dict):
                s = srcs["zephyr_nvs_broken"]
                return {
                    "name": "zephyr-nvs-before-fix-c200ff1",
                    "repository": str(s.get("repository", "https://github.com/zephyrproject-rtos/zephyr")),
                    "commit": str(s.get("commit", "")),
                }
            if "nvs_fixed" in elf_path.name and isinstance(srcs.get("zephyr_nvs_fixed"), dict):
                s = srcs["zephyr_nvs_fixed"]
                return {
                    "name": "zephyr-nvs-fix-c200ff1",
                    "repository": str(s.get("repository", "https://github.com/zephyrproject-rtos/zephyr")),
                    "commit": str(s.get("commit", "")),
                }
        except Exception:
            pass

    if isinstance(report_data, dict):
        git_meta = report_data.get("git")
        if isinstance(git_meta, dict) and git_meta.get("commit") and git_meta["commit"] != "unavailable":
            return {
                "name": target.profile.name,
                "commit": str(git_meta["commit"]).strip(),
            }
        inputs_meta = report_data.get("inputs")
        if isinstance(inputs_meta, dict) and inputs_meta.get("tardigrade_revision"):
            return {
                "name": target.profile.name,
                "commit": str(inputs_meta["tardigrade_revision"]).strip(),
            }

    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return {
                "name": target.profile.name,
                "commit": proc.stdout.strip(),
            }
    except Exception:
        pass

    return {
        "name": target.profile.name,
        "commit": "unknown",
    }


def classify_target_license(
    target: DebugTarget,
    report_data: dict[str, Any] | None,
    raw_profile: dict[str, Any] | None,
    repo_root: Path,
) -> LicenseDecision:
    policy_decisions = load_license_policy()
    provenance = resolve_upstream_provenance(target, report_data, raw_profile, repo_root)

    declared_licenses: list[str] = []
    license_paths = raw_reader_paths("export_repro_license")
    for obj in (report_data, raw_profile):
        if not isinstance(obj, dict):
            continue
        for parent_section, keys in license_paths:
            container = obj if parent_section is None else obj.get(parent_section)
            if not isinstance(container, dict):
                continue
            for key in keys:
                val = container.get(key)
                if isinstance(val, str) and val.strip():
                    declared_licenses.append(val.strip())

    target_name_low = str(provenance.get("name") or target.profile.name).strip().lower()
    profile_name_low = target.profile.name.strip().lower()
    elf_str_low = str(target.elf_path).lower()

    known_entry = None
    for known_key, entry in KNOWN_NON_REDISTRIBUTABLE_TARGETS.items():
        if (
            target_name_low == known_key
            or profile_name_low.startswith(known_key)
            or f"/{known_key}/" in elf_str_low
            or elf_path_matches_known(target.elf_path, known_key)
        ):
            known_entry = entry
            break

    if known_entry is not None and not declared_licenses:
        declared_licenses.append(known_entry["license_spdx"])

    # Also scan ELF/image files and any adjacent LICENSE/COPYING file for GPL/prohibited markers
    file_markers: list[str] = []
    files_to_check = [target.elf_path]
    for img_path_str in target.profile.images.values():
        try:
            resolved_img = Path(target.profile.resolve_path(repo_root, img_path_str))
            files_to_check.append(resolved_img)
        except Exception:
            pass
    for check_path in files_to_check:
        marker = _detect_file_gpl_or_prohibited(check_path)
        if marker:
            file_markers.append(f"{check_path.name} ({marker})")
        for lic_name in ("LICENSE", "COPYING", "COPYING.GPL", "LICENSE.txt"):
            adj_lic = check_path.parent / lic_name
            if adj_lic.is_file() and adj_lic != (repo_root / "LICENSE"):
                adj_marker = _detect_file_gpl_or_prohibited(adj_lic)
                if adj_marker:
                    file_markers.append(f"{adj_lic.name} ({adj_marker})")

    license_spdx = declared_licenses[0] if declared_licenses else "Apache-2.0"
    is_allowed = all(_is_license_allowed(lic, policy_decisions) for lic in declared_licenses)
    if file_markers:
        is_allowed = False
        if license_spdx == "Apache-2.0":
            license_spdx = file_markers[0]

    exec_img_name = (
        Path(target.profile.images["exec"]).name if "exec" in target.profile.images else None
    )
    staging_img_name = (
        Path(target.profile.images["staging"]).name if "staging" in target.profile.images else None
    )

    if not is_allowed:
        if known_entry and known_entry.get("recipe") == "wolfboot":
            script_text = _render_wolfboot_fetch_and_build_script(
                elf_rel_name=target.elf_path.name,
                exec_img_rel_name=exec_img_name,
                staging_img_rel_name=staging_img_name,
                repository=provenance.get("repository") or known_entry["repository"],
                commit=provenance.get("commit") if provenance.get("commit") != "unknown" else known_entry["commit"],
                submodule_url=known_entry["submodule_url"],
                submodule_commit=known_entry["submodule_commit"],
                shipped_config=known_entry["shipped_config"],
            )
            return LicenseDecision(
                redistributable=False,
                license_spdx=license_spdx,
                reason=f"license {license_spdx} forbids binary redistribution; generated fetch_and_build.sh from pinned sources",
                fetch_and_build_script=script_text,
                target_source=provenance,
            )

        repo_url = provenance.get("repository") or (known_entry or {}).get("repository") or ""
        commit_sha = provenance.get("commit") or (known_entry or {}).get("commit") or ""
        raw_ts = (
            (raw_profile or {}).get("target_source")
            if isinstance((raw_profile or {}).get("target_source"), dict)
            else {}
        )
        build_cmd = raw_ts.get("build_command") if isinstance(raw_ts, dict) else None
        if repo_url and commit_sha and commit_sha != "unknown" and (not known_entry or known_entry.get("recipe") != "none"):
            script_text = _render_generic_pinned_fetch_and_build_script(
                target_name=provenance.get("name", target.profile.name),
                repository=repo_url,
                commit=commit_sha,
                elf_rel_name=target.elf_path.name,
                build_command=str(build_cmd) if build_cmd else None,
            )
            return LicenseDecision(
                redistributable=False,
                license_spdx=license_spdx,
                reason=f"license {license_spdx} forbids binary redistribution; generated fetch_and_build.sh from pinned sources",
                fetch_and_build_script=script_text,
                target_source=provenance,
            )

        raise ExportReproError(
            f"cannot export target {target.profile.name!r}: third-party license {license_spdx!r} "
            "forbids redistribution and no pinned upstream source repository/commit build script is available"
        )

    # Permissive target: check if it also has a pinned target_source / build script (e.g. zephyr_external_nvm)
    fetch_script = None
    if provenance.get("repository") and provenance.get("commit") and provenance["commit"] != "unknown":
        fetch_script = _render_generic_pinned_fetch_and_build_script(
            target_name=provenance.get("name", target.profile.name),
            repository=provenance["repository"],
            commit=provenance["commit"],
            elf_rel_name=target.elf_path.name,
        )

    return LicenseDecision(
        redistributable=True,
        license_spdx=license_spdx,
        reason=f"permissive license ({license_spdx}) permits bundling artifacts",
        fetch_and_build_script=fetch_script,
        target_source=provenance,
    )


def elf_path_matches_known(elf_path: Path, known_key: str) -> bool:
    name = elf_path.name.lower()
    return name.startswith(known_key)


def resolve_platform_and_peripherals(
    target: DebugTarget,
    repo_root: Path,
) -> tuple[list[Path], list[Path]]:
    """Return (repl_files, peripheral_cs_files) required by target.profile."""
    main_repl = Path(target.profile.resolve_path(repo_root, target.profile.platform)).resolve()
    if not main_repl.is_file():
        raise ExportReproError(f"platform description not found: {main_repl}")

    repl_files: list[Path] = []
    combined_repl_text: list[str] = []
    for resolved in platform_description_files(main_repl, repo_root):
        marker = (
            detect_gpl_license_marker(repo_root, resolved.relative_to(repo_root))
            if _is_under(resolved, repo_root)
            else _detect_file_gpl_or_prohibited(resolved)
        )
        if marker:
            raise ExportReproError(
                f"cannot bundle platform description {resolved.name}: prohibited license ({marker})"
            )
        repl_files.append(resolved)
        combined_repl_text.append(resolved.read_text(encoding="utf-8", errors="ignore"))

    # Types the run attaches from a script, which no platform description names.
    script_types: list[str] = []
    if getattr(target.profile, "otp_peripheral", None):
        script_types.append("OTPMemory")
    if getattr(target.profile, "nvm_controller", None):
        script_types.append("GenericNvmController")

    search_dirs = peripheral_search_dirs(repo_root)
    # A profile's extra peripherals load after the tracked ones.  One that is
    # itself a tracked source, or uses a tracked type, brings in what it needs.
    extra_paths: list[Path] = []
    for extra in getattr(target.profile, "extra_peripherals", None) or ():
        extra_path = Path(target.profile.resolve_path(repo_root, extra)).resolve()
        if not extra_path.is_file():
            raise ExportReproError(f"extra peripheral not found: {extra_path}")
        if extra_path not in extra_paths:
            extra_paths.append(extra_path)

    try:
        sources = PeripheralSources.scan_directories(search_dirs)
        needed = resolve_platform_peripherals(sources, combined_repl_text, script_types)
        if not needed.all_files:
            needed = resolve_platform_peripherals(
                sources, combined_repl_text, [*script_types, "FaultTracker"]
            )
        tracked = set(needed.include)
        untracked_extras: list[Path] = []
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
    except PeripheralSourceError as exc:
        raise ExportReproError(f"cannot resolve peripheral sources: {exc}") from exc
    # reproduce.resc includes every bundled file except the ones the platform
    # description compiles itself; those are only copied.
    ordered_cs_paths: list[Path] = [
        sources.path_for(cs_name)
        for cs_name in (*include_names, *needed.platform_included)
    ]
    ordered_cs_paths.extend(untracked_extras)

    for cs_path in ordered_cs_paths:
        marker = (
            detect_gpl_license_marker(repo_root, cs_path.relative_to(repo_root))
            if _is_under(cs_path, repo_root)
            else _detect_file_gpl_or_prohibited(cs_path)
        )
        if marker:
            raise ExportReproError(
                f"cannot bundle peripheral source {cs_path.name}: prohibited license ({marker})"
            )

    return repl_files, ordered_cs_paths


def _is_under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def detect_renode_version(
    *,
    explicit_version: str | None,
    report_data: dict[str, Any] | None,
    reconstructed_version: str | None,
    renode_test: str | None,
) -> str:
    if explicit_version and str(explicit_version).strip():
        return _normalize_renode_version_str(str(explicit_version).strip())

    candidates: list[str] = []
    if isinstance(report_data, dict):
        for val in (
            report_data.get("renode_version"),
            (report_data.get("execution") or {}).get("renode_version")
            if isinstance(report_data.get("execution"), dict)
            else None,
            (report_data.get("inputs") or {}).get("renode_version")
            if isinstance(report_data.get("inputs"), dict)
            else None,
            (
                ((report_data.get("summary") or {}).get("recovery_state_search") or {}).get("partition")
                or {}
            ).get("renode_version")
            if isinstance(report_data.get("summary"), dict)
            else None,
            (report_data.get("tool_versions") or {}).get("renode")
            if isinstance(report_data.get("tool_versions"), dict)
            else None,
        ):
            if isinstance(val, str) and val.strip():
                candidates.append(val.strip())

    if reconstructed_version and reconstructed_version.strip():
        candidates.append(reconstructed_version.strip())

    if renode_test and not str(renode_test).startswith(DOCKER_RENODE_PREFIX):
        runner_path = shutil.which(str(renode_test)) or (
            str(renode_test) if Path(str(renode_test)).is_file() else None
        )
        if runner_path:
            renode_bin = Path(runner_path).resolve().with_name("renode")
            for probe_bin in (renode_bin, Path(runner_path).resolve()):
                if probe_bin.is_file():
                    try:
                        proc = subprocess.run(
                            [str(probe_bin), "--version"],
                            capture_output=True,
                            text=True,
                            timeout=8,
                            check=False,
                        )
                        out = (proc.stdout or proc.stderr or "").strip()
                        if out:
                            candidates.append(out)
                            break
                    except Exception:
                        pass

    for raw in candidates:
        norm = _normalize_renode_version_str(raw)
        if norm:
            return norm

    return REPRO_RENODE_VERSION


def _version_matches_allow_spec(version: str, allow_spec: str | bool | None) -> bool:
    if not allow_spec:
        return False
    if allow_spec is True:
        return True
    for raw_token in str(allow_spec).split(","):
        token = raw_token.strip().lower()
        if not token:
            continue
        if token in ("any", "*", "true", "1"):
            return True
        if token.endswith(".x") or token.endswith(".*"):
            prefix = token[:-1]
            if version.lower().startswith(prefix):
                return True
        elif _normalize_renode_version_str(token) == version:
            return True
    return False


def _require_repro_renode_version(
    version: str,
    *,
    allow_renode_version: str | bool | None = None,
) -> None:
    if version == REPRO_RENODE_VERSION:
        return
    if _version_matches_allow_spec(version, allow_renode_version):
        return
    raise ExportReproError(
        f"Cannot export a reproducible bundle for Renode {version}. "
        f"Run the audit with Renode {REPRO_RENODE_VERSION} and export that result, "
        f"or pass --allow-renode-version {version} to permit exporting across versions."
    )


def _normalize_renode_version_str(raw: str) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict) and obj.get("version"):
                text = str(obj["version"])
        except Exception:
            pass
    m = re.search(r"(?:^|[^\d.])(1\.\d+\.\d+)(?:$|[^\d])", text)
    if m:
        return m.group(1)
    return text.splitlines()[0].strip()


def _infer_platform_nvm_geometry(target: DebugTarget, repo_root: Path) -> tuple[int, int, str, int]:
    """Return (base_address, size, backend_kind, erase_fill) from platform .repl and profile."""
    repl_path = Path(target.profile.resolve_path(repo_root, target.profile.platform)).resolve()
    repl_text = repl_path.read_text(encoding="utf-8", errors="ignore") if repl_path.is_file() else ""
    fb = str(target.profile.flash_backend or "").strip()
    if fb.startswith("sysbus."):
        fb = fb[len("sysbus."):]

    erase_fill = (
        int(target.profile.memory.erase_fill)
        if target.profile.memory.erase_fill is not None
        else 0xFF
    )

    if (
        fb == "mramTracker"
        or "MappedMRAMTracker" in repl_text
        or "CustomMemoryFaultTracker" in repl_text
    ):
        m_base = re.search(r"FlashBaseAddress:\s*(0x[0-9A-Fa-f]+|\d+)", repl_text)
        m_size = re.search(r"FlashSize:\s*(0x[0-9A-Fa-f]+|\d+)", repl_text)
        m_fill = re.search(r"EraseFill:\s*(0x[0-9A-Fa-f]+|\d+)", repl_text)
        base = int(m_base.group(1), 0) if m_base else int(target.profile.slots.exec_base)
        size = int(m_size.group(1), 0) if m_size else 0x4000
        if target.profile.memory.erase_fill is None and m_fill:
            erase_fill = int(m_fill.group(1), 0)
        elif target.profile.memory.erase_fill is None:
            erase_fill = 0x00
        return base, size, "mram", erase_fill

    if fb == "spiNor":
        m_block = re.search(
            r"spiNor:\s*SPI\.SPINORFlash[^\n]*\n((?:[ \t]+[^\n]+\n?)*)",
            repl_text,
        )
        block = m_block.group(1) if m_block else repl_text
        m_base = re.search(r"flashBaseAddress:\s*(0x[0-9A-Fa-f]+|\d+)", block)
        m_size = re.search(r"size:\s*(0x[0-9A-Fa-f]+|\d+)", block)
        base = int(m_base.group(1), 0) if m_base else 0x60000000
        size = int(m_size.group(1), 0) if m_size else 0x200000
        return base, size, "fast", erase_fill

    if fb == "i2cEeprom":
        m_block = re.search(
            r"i2cEeprom:\s*I2C\.I2CEEPROM[^\n]*\n((?:[ \t]+[^\n]+\n?)*)",
            repl_text,
        )
        block = m_block.group(1) if m_block else repl_text
        m_base = re.search(r"flashBaseAddress:\s*(0x[0-9A-Fa-f]+|\d+)", block)
        m_size = re.search(r"size:\s*(0x[0-9A-Fa-f]+|\d+)", block)
        base = int(m_base.group(1), 0) if m_base else 0x61000000
        size = int(m_size.group(1), 0) if m_size else 0x8000
        return base, size, "fast", erase_fill

    m_base = re.search(r"FlashBaseAddress:\s*(0x[0-9A-Fa-f]+|\d+)", repl_text)
    m_size = re.search(r"FlashSize:\s*(0x[0-9A-Fa-f]+|\d+)", repl_text)
    if m_base and m_size:
        return int(m_base.group(1), 0), int(m_size.group(1), 0), "fast", erase_fill

    slot_bases = [s.base for s in target.profile.memory.slots.values()]
    slot_ends = [s.base + s.size for s in target.profile.memory.slots.values()]
    min_base = min(slot_bases)
    max_end = max(slot_ends)
    return min_base, max_end - min_base, "fast", erase_fill


def _verify_rebuilt_state_python(
    rebuilt_state: PersistentState,
    *,
    expected_state_id: str | None = None,
    expected_explanation: dict[str, Any] | None = None,
    preloaded_state: PersistentState | None = None,
) -> str:
    actual_state_id = rebuilt_state.identity_hex().lower()
    exp_id = str(expected_state_id or "").strip().lower()
    if exp_id and not actual_state_id.startswith(exp_id):
        raise ExportReproError(
            f"rebuilt persistent state {actual_state_id} does not match expected state {exp_id}"
        )

    nvm_region = rebuilt_state.region("nvm")
    base_addr = int(nvm_region.base_address)
    rebuilt_bytes = bytearray(rebuilt_state.materialize()["nvm"])
    rebuilt_mark_addrs = {
        base_addr + int(off)
        for rname, off in rebuilt_state.uncorrectable_words
        if rname == "nvm"
    }
    rebuilt_pv_map = dict(rebuilt_state.persistent_values)

    if preloaded_state is not None:
        observed_values = {name: bytearray(val) for name, val in rebuilt_pv_map.items()}
        diff = first_persistent_difference(
            preloaded_state,
            {"nvm": rebuilt_bytes},
            rebuilt_state.uncorrectable_words,
            observed_values,
        )
        if diff is not None:
            raise ExportReproError(
                f"rebuilt persistent state differs from expected snapshot at "
                f"{diff.get('address', diff.get('name', 'unknown'))} "
                f"({diff.get('kind', 'mismatch')}; expected={diff.get('expected', 'n/a')} "
                f"observed={diff.get('observed', 'n/a')})"
            )

    if not isinstance(expected_explanation, dict):
        return actual_state_id

    fault_snap = expected_explanation.get("fault_snapshot")
    if isinstance(fault_snap, dict):
        exp_sha = str(fault_snap.get("sha256") or "").strip().lower()
        if exp_sha:
            actual_sha = hashlib.sha256(bytes(rebuilt_bytes)).hexdigest().lower()
            if actual_sha != exp_sha:
                raise ExportReproError(
                    f"rebuilt fault snapshot sha256 {actual_sha} does not match report fault_snapshot {exp_sha}"
                )
        if "uncorrectable_words" in fault_snap and fault_snap["uncorrectable_words"] is not None:
            exp_marks = {
                int(str(item), 0)
                for item in (fault_snap.get("uncorrectable_words") or ())
            }
            if rebuilt_mark_addrs != exp_marks:
                raise ExportReproError(
                    f"rebuilt uncorrectable words {sorted(rebuilt_mark_addrs)} do not match "
                    f"report fault_snapshot {sorted(exp_marks)}"
                )
        closest = fault_snap.get("closest_declared_image")
        if isinstance(closest, dict) and closest.get("ranges_truncated") is False:
            for span in closest.get("differing_ranges") or ():
                if not isinstance(span, dict) or span.get("bytes_truncated"):
                    continue
                addr = int(str(span["address"]), 0)
                exp_hex = str(span.get("actual_hex") or "").strip().lower()
                if not exp_hex:
                    continue
                span_len = len(exp_hex) // 2
                rel = addr - base_addr
                if 0 <= rel and rel + span_len <= len(rebuilt_bytes):
                    obs_hex = binascii.hexlify(bytes(rebuilt_bytes[rel : rel + span_len])).decode("ascii").lower()
                    if obs_hex != exp_hex:
                        raise ExportReproError(
                            f"rebuilt bytes at 0x{addr:08X} ({obs_hex}) do not match "
                            f"fault_snapshot differing_ranges ({exp_hex})"
                        )

    comparison = expected_explanation.get("state_comparison")
    if isinstance(comparison, dict):
        for span in comparison.get("ranges") or ():
            if not isinstance(span, dict) or not span.get("address"):
                continue
            exp_hex = str(span.get("failing_hex") or "").strip().lower()
            if not exp_hex:
                continue
            addr = int(str(span["address"]), 0)
            span_len = len(exp_hex) // 2
            rel = addr - base_addr
            if 0 <= rel and rel + span_len <= len(rebuilt_bytes):
                obs_hex = binascii.hexlify(bytes(rebuilt_bytes[rel : rel + span_len])).decode("ascii").lower()
                if obs_hex != exp_hex:
                    raise ExportReproError(
                        f"rebuilt bytes at 0x{addr:08X} ({obs_hex}) do not match "
                        f"failure_explanation state_comparison ({exp_hex})"
                    )
        for item in comparison.get("uncorrectable_only_in_failing") or ():
            addr = int(str(item), 0)
            if addr not in rebuilt_mark_addrs:
                raise ExportReproError(
                    f"rebuilt state is missing uncorrectable ECC mark at 0x{addr:08X} "
                    "required by failure_explanation"
                )
        for item in comparison.get("uncorrectable_only_in_passing") or ():
            addr = int(str(item), 0)
            if addr in rebuilt_mark_addrs:
                raise ExportReproError(
                    f"rebuilt state unexpectedly has uncorrectable ECC mark at 0x{addr:08X} "
                    "prohibited by failure_explanation"
                )
        for pv in comparison.get("persistent_values") or ():
            if not isinstance(pv, dict):
                continue
            pv_name = str(pv.get("name") or "").strip()
            exp_pv_hex = str(pv.get("failing_hex") or "").strip().lower()
            if pv_name and exp_pv_hex:
                obs_pv = rebuilt_pv_map.get(pv_name)
                obs_pv_hex = (
                    binascii.hexlify(bytes(bytearray(obs_pv))).decode("ascii").lower()
                    if obs_pv is not None
                    else ""
                )
                if obs_pv_hex != exp_pv_hex:
                    raise ExportReproError(
                        f"rebuilt persistent value {pv_name!r} ({obs_pv_hex}) does not match "
                        f"failure_explanation ({exp_pv_hex})"
                    )

    return actual_state_id


def _decode_preloaded_state_from_target(
    target: DebugTarget,
    report_data: dict[str, Any] | None = None,
) -> PersistentState | None:
    for ckpt_source in (target.checkpoint_snapshot, report_data):
        if isinstance(ckpt_source, dict) and ckpt_source.get("snapshots") and ckpt_source.get("chunks") is not None:
            snapshots = ckpt_source["snapshots"]
            sid = target.state_identity if target.state_identity in snapshots else next(iter(snapshots))
            subset = ckpt_source if ckpt_source is target.checkpoint_snapshot else select_snapshot(ckpt_source, sid)
            return restore_snapshots(subset)[sid]
    if isinstance(target.pre_recovery_state, dict) and target.pre_recovery_state.get("zlib_b64"):
        encoded = target.pre_recovery_state
        raw = zlib.decompress(base64.b64decode(encoded["zlib_b64"]))
        base = int(str(encoded.get("base_address", "0")), 0)
        marks = []
        for item in encoded.get("uncorrectable_words") or ():
            addr = int(str(item), 0)
            if addr >= base:
                marks.append(("nvm", addr - base))
        persistent_values = {}
        for name, val_b64 in (encoded.get("persistent_values") or {}).items():
            if isinstance(val_b64, str) and val_b64:
                persistent_values[str(name)] = bytearray(base64.b64decode(val_b64))
        return PersistentState.from_bytes(
            bytearray(raw),
            name="nvm",
            base_address=base,
            uncorrectable_words=tuple(marks),
            persistent_values=persistent_values,
        )
    return None


def _reconstruct_state_via_renode(
    target: DebugTarget,
    *,
    renode_test: str,
    timeout: int,
    repo_root: Path,
) -> ReconstructedState:
    runner = ensure_tool(renode_test)
    robot_suite = DEFAULT_ROBOT_SUITE

    with tempfile.TemporaryDirectory(prefix="tardigrade_export_") as tmp_dir_raw:
        work_dir = Path(tmp_dir_raw).resolve()
        ready_file = work_dir / "debug_ready.json"
        export_state_file = work_dir / "exported_state.json"
        result_file = work_dir / "result.json"
        rf_results = work_dir / "robot"
        temp_root = work_dir / ".tmp"
        bundle_dir = work_dir / ".dotnet_bundle"
        renode_config = work_dir / "renode.config"
        bundle_dir.mkdir(parents=True, exist_ok=True)
        notice_dir = work_dir / "notices"
        notice_dir.mkdir()

        timeout_s = max(0.001, float(timeout))
        robot_timeout_m = max(5, int(math.ceil((timeout_s + 180.0) / 60.0)))
        robot_vars, base_vars_for_cleanup = build_debug_robot_vars(
            target,
            stop_at="recovery-reset",
            port=3333,
            ready_file=ready_file,
            timeout_s=timeout_s,
            repo_root=repo_root,
        )
        robot_vars.append("NOTICE_DIR:" + str(notice_dir))
        try:
            expected_state_file = ready_file.parent / "debug_expected_state.json"
            if expected_state_file.is_file():
                expected_payload = json.loads(expected_state_file.read_text(encoding="utf-8"))
            else:
                expected_payload = {"state_identity": target.state_identity}
                robot_vars.append(f"DEBUG_EXPECTED_STATE_FILE:{expected_state_file}")
            expected_payload["export_state_file"] = str(export_state_file)
            expected_payload["no_gdb"] = True
            expected_state_file.write_text(
                json.dumps(expected_payload, sort_keys=True),
                encoding="utf-8",
            )

            robot_vars = externalize_large_runtime_payloads(robot_vars, work_dir)
            env = prepare_run_environment(os.environ.copy(), bundle_dir, temp_root)
            cmd = [
                runner,
                "--renode-config",
                str(renode_config),
                robot_suite,
                "--results-dir",
                str(rf_results),
                "--variable",
                f"RESULT_FILE:{result_file}",
                "--variable",
                "CALIBRATION_MODE:false",
                "--variable",
                f"TEST_TIMEOUT:{robot_timeout_m} minutes",
            ]
            for rv in robot_vars:
                cmd.extend(["--variable", rv])
            cmd = prepare_renode_command(runner, cmd, repo_root, env)

            process = subprocess.Popen(
                cmd,
                cwd=str(repo_root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
            try:
                stdout, stderr = process.communicate(timeout=float(timeout_s) + 30.0)
            except subprocess.TimeoutExpired as exc:
                _kill_process_group(process)
                process.communicate()
                raise ExportReproError(
                    f"state reconstruction exceeded {timeout_s}s timeout"
                ) from exc

            if ready_file.is_file():
                try:
                    ready_payload = json.loads(ready_file.read_text(encoding="utf-8"))
                except Exception:
                    ready_payload = {}
                if ready_payload.get("error"):
                    raise ExportReproError(str(ready_payload["error"]))

            if process.returncode != 0:
                raise ExportReproError(
                    f"Renode state reconstruction failed (exit {process.returncode})\n"
                    f"STDOUT:\n{stdout}\nSTDERR:\n{stderr}"
                )

            if not export_state_file.is_file():
                raise ExportReproError(
                    "Renode state reconstruction did not produce an exported state file"
                )
            meta = json.loads(export_state_file.read_text(encoding="utf-8"))
            bin_path = Path(str(meta.get("binary_file") or (str(export_state_file) + ".bin")))
            if not bin_path.is_file():
                raise ExportReproError(
                    f"Renode state reconstruction binary file missing: {bin_path}"
                )
            nvm_bytes = bin_path.read_bytes()
            base_addr = int(str(meta.get("base_address", "0")), 0)
            uncorr_offsets = tuple(int(x) for x in (meta.get("uncorrectable_offsets") or ()))
            uncorr_words = tuple(str(x) for x in (meta.get("uncorrectable_words") or ()))
            pv_map_b64 = {
                str(k): str(v)
                for k, v in (meta.get("persistent_values") or {}).items()
            }
            pv_bytes = {
                k: bytearray(base64.b64decode(v))
                for k, v in pv_map_b64.items()
            }
            rebuilt_state = PersistentState.from_bytes(
                bytearray(nvm_bytes),
                name="nvm",
                base_address=base_addr,
                uncorrectable_words=tuple(("nvm", off) for off in uncorr_offsets),
                persistent_values=pv_bytes,
            )
            verified_id = _verify_rebuilt_state_python(
                rebuilt_state,
                expected_state_id=target.state_identity,
                expected_explanation=target.expected_explanation,
                preloaded_state=_decode_preloaded_state_from_target(target),
            )
            return ReconstructedState(
                nvm_bytes=nvm_bytes,
                base_address=base_addr,
                size=len(nvm_bytes),
                sha256=hashlib.sha256(nvm_bytes).hexdigest().lower(),
                state_identity=verified_id,
                backend_kind=str(meta.get("backend_kind") or "fast"),
                flash_backend=str(meta.get("flash_backend") or target.profile.flash_backend or "faultFlash"),
                uncorrectable_offsets=uncorr_offsets,
                uncorrectable_words=uncorr_words,
                mram_torn_word=str(meta.get("mram_torn_word") or target.profile.fault_sweep.mram_torn_word or "half"),
                torn_word=str(meta.get("torn_word") or target.profile.fault_sweep.torn_word or "fixed"),
                persistent_values=pv_map_b64,
                renode_version=str(meta.get("renode_version") or "") or None,
                state_source="emulator_capture",
                fully_specified=True,
                specified_regions=(
                    {
                        "address": f"0x{base_addr:08X}",
                        "offset": 0,
                        "size": len(nvm_bytes),
                        "reason": "captured directly from Renode emulator at recovery-reset",
                    },
                ),
                unspecified_regions=(),
            )
        finally:
            try:
                from script_notices import notice_lines, read_notices
                for line in notice_lines(read_notices(str(notice_dir))):
                    print(line, file=sys.stderr)
            finally:
                _cleanup_generated_robot_vars(base_vars_for_cleanup)


def _merge_byte_intervals(
    total_size: int,
    intervals: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    clipped: list[tuple[int, int]] = []
    for start, end in intervals:
        s = max(0, min(int(total_size), int(start)))
        e = max(0, min(int(total_size), int(end)))
        if e > s:
            clipped.append((s, e))
    if not clipped:
        return []
    clipped.sort()
    merged: list[tuple[int, int]] = [clipped[0]]
    for s, e in clipped[1:]:
        prev_s, prev_e = merged[-1]
        if s <= prev_e:
            merged[-1] = (prev_s, max(prev_e, e))
        else:
            merged.append((s, e))
    return merged


def _complement_byte_intervals(
    total_size: int,
    intervals: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    merged = _merge_byte_intervals(total_size, intervals)
    if not merged:
        return [(0, int(total_size))] if total_size > 0 else []
    comp: list[tuple[int, int]] = []
    cursor = 0
    for s, e in merged:
        if s > cursor:
            comp.append((cursor, s))
        cursor = max(cursor, e)
    if cursor < total_size:
        comp.append((cursor, int(total_size)))
    return comp


def _resolve_op_offset(
    op: dict[str, Any],
    *,
    base_addr: int,
    nvm_size: int,
) -> int | None:
    for key in ("flash_offset", "offset"):
        if op.get(key) is not None:
            try:
                off = int(str(op[key]), 0)
                if 0 <= off < nvm_size:
                    return off
                rel = off - base_addr
                if 0 <= rel < nvm_size:
                    return rel
            except Exception:
                pass
    if op.get("address") not in (None, ""):
        try:
            addr = int(str(op["address"]), 0)
            rel = addr - base_addr
            if 0 <= rel < nvm_size:
                return rel
        except Exception:
            pass
    return None


def _resolve_erase_size(
    op: dict[str, Any],
    *,
    rel_offset: int,
    base_addr: int,
    target: DebugTarget,
) -> int:
    for key in ("erase_size", "size"):
        if op.get(key) is not None:
            try:
                sz = int(str(op[key]), 0)
                if sz > 0:
                    return sz
            except Exception:
                pass
    abs_addr = base_addr + rel_offset
    for region in getattr(target.profile.memory, "erase_regions", None) or ():
        r_base = int(region.base)
        r_size = int(region.size)
        if r_base <= abs_addr < r_base + r_size and int(region.sector_size) > 0:
            return int(region.sector_size)
    return int(getattr(target.profile.memory, "page_size", 4096) or 4096)


def _replay_report_trace_operations(
    buf: bytearray,
    *,
    target: DebugTarget,
    report_data: dict[str, Any] | None,
    base_addr: int,
    nvm_size: int,
    erase_fill: int,
) -> tuple[bool, list[tuple[int, int]]]:
    """Replay completed Phase 1 and Phase 2 trace operations from report_data into buf."""
    if not target.cuts or not isinstance(report_data, dict):
        return False, []

    default_width = int(getattr(target.profile.memory, "write_granularity", 4) or 4)
    touched_spans: list[tuple[int, int]] = []
    rows = [
        r
        for r in (report_data.get("runtime_sweep_results") or ())
        if isinstance(r, dict)
    ]

    p1_writes_by_idx: dict[int, dict[str, Any]] = {}
    p1_erases_by_idx: dict[int, dict[str, Any]] = {}
    p1_ops_by_seq: dict[int, dict[str, Any]] = {}

    for r in rows:
        fw = r.get("fault_window")
        if not isinstance(fw, dict):
            continue
        for slot in ("before", "at", "after"):
            op = fw.get(slot)
            if not isinstance(op, dict):
                continue
            kind = str(op.get("kind") or "").strip().lower()
            if kind == "write" and op.get("write_index") is not None:
                wi = int(op["write_index"])
                p1_writes_by_idx.setdefault(wi, op)
            elif kind == "erase" and op.get("erase_index") is not None:
                ei = int(op["erase_index"])
                p1_erases_by_idx.setdefault(ei, op)
            if op.get("sequence") is not None:
                p1_ops_by_seq.setdefault(int(op["sequence"]), op)

    # Backfill earlier Phase 1 writes/erases when a Phase 2 restart re-executes the same prefix
    if p1_writes_by_idx and min(p1_writes_by_idx) > 1:
        min_known_wi = min(p1_writes_by_idx)
        for r in rows:
            p2 = r.get("phase2_fault")
            if not isinstance(p2, dict):
                continue
            p2_w_list = [w for w in (p2.get("p2_write_trace") or ()) if isinstance(w, dict) and w.get("write_index") is not None]
            p2_by_wi = {int(w["write_index"]): w for w in p2_w_list}
            overlap = [wi for wi in p1_writes_by_idx if wi in p2_by_wi]
            if not overlap:
                continue
            matches_overlap = True
            for wi in overlap:
                off1 = _resolve_op_offset(p1_writes_by_idx[wi], base_addr=base_addr, nvm_size=nvm_size)
                off2 = _resolve_op_offset(p2_by_wi[wi], base_addr=base_addr, nvm_size=nvm_size)
                val1 = int(str(p1_writes_by_idx[wi].get("value", 0)), 0)
                val2 = int(str(p2_by_wi[wi].get("value", 0)), 0)
                if off1 != off2 or val1 != val2:
                    matches_overlap = False
                    break
            if matches_overlap:
                for wi in range(1, min_known_wi):
                    if wi in p2_by_wi:
                        p1_writes_by_idx.setdefault(wi, p2_by_wi[wi])
                if not p1_erases_by_idx:
                    for e in p2.get("p2_erase_trace") or ():
                        if isinstance(e, dict) and int(e.get("writes_at_this_point", 0)) == 0 and e.get("erase_index") is not None:
                            p1_erases_by_idx.setdefault(int(e["erase_index"]), e)
                if all(wi in p1_writes_by_idx for wi in range(1, min_known_wi)):
                    break

    def _apply_write_op(op: dict[str, Any]) -> None:
        rel = _resolve_op_offset(op, base_addr=base_addr, nvm_size=nvm_size)
        if rel is None:
            return
        width = int(op.get("width") or op.get("write_width") or default_width)
        if width <= 0 or rel + width > nvm_size:
            return
        val_raw = op.get("completed_value", op.get("value", 0))
        val = int(str(val_raw), 0) if isinstance(val_raw, str) else int(val_raw)
        mask = (1 << (8 * width)) - 1
        buf[rel : rel + width] = (val & mask).to_bytes(width, "little")
        touched_spans.append((rel, rel + width))

    def _apply_erase_op(op: dict[str, Any]) -> None:
        rel = _resolve_op_offset(op, base_addr=base_addr, nvm_size=nvm_size)
        if rel is None:
            return
        sz = _resolve_erase_size(op, rel_offset=rel, base_addr=base_addr, target=target)
        end = min(nvm_size, rel + sz)
        if end > rel:
            buf[rel:end] = bytes([erase_fill & 0xFF]) * (end - rel)
            touched_spans.append((rel, end))

    cut1_at, cut1_code = target.cuts[0]
    cut1_base = str(cut1_code or "w").split(":", 1)[0]
    p1_complete = False

    if cut1_base == "w":
        target_wi = int(cut1_at) + 1
        cut_op = p1_writes_by_idx.get(target_wi)
        cut_seq = int(cut_op["sequence"]) if isinstance(cut_op, dict) and cut_op.get("sequence") is not None else None
        applied_erases: set[int] = set()
        for wi in range(1, target_wi):
            w_op = p1_writes_by_idx.get(wi)
            w_seq = int(w_op["sequence"]) if isinstance(w_op, dict) and w_op.get("sequence") is not None else None
            for ei in sorted(p1_erases_by_idx):
                if ei in applied_erases:
                    continue
                e_op = p1_erases_by_idx[ei]
                e_wat = e_op.get("writes_at_this_point")
                e_seq = e_op.get("sequence")
                if (e_wat is not None and int(e_wat) < wi) or (
                    e_seq is not None and w_seq is not None and int(e_seq) < w_seq
                ):
                    _apply_erase_op(e_op)
                    applied_erases.add(ei)
            if w_op is not None:
                _apply_write_op(w_op)
        for ei in sorted(p1_erases_by_idx):
            if ei in applied_erases:
                continue
            e_op = p1_erases_by_idx[ei]
            e_wat = e_op.get("writes_at_this_point")
            e_seq = e_op.get("sequence")
            if (e_wat is not None and int(e_wat) < target_wi) or (
                e_seq is not None and cut_seq is not None and int(e_seq) < cut_seq
            ):
                _apply_erase_op(e_op)
                applied_erases.add(ei)
        p1_complete = all(wi in p1_writes_by_idx for wi in range(1, target_wi))
        if isinstance(cut_op, dict):
            cut_rel = _resolve_op_offset(cut_op, base_addr=base_addr, nvm_size=nvm_size)
            cut_w = int(cut_op.get("width") or default_width)
            if cut_rel is not None and cut_rel + cut_w <= nvm_size:
                touched_spans.append((cut_rel, cut_rel + cut_w))
    elif cut1_base in ("e", "a"):
        target_ei = int(cut1_at) + 1
        cut_op = p1_erases_by_idx.get(target_ei)
        cut_seq = int(cut_op["sequence"]) if isinstance(cut_op, dict) and cut_op.get("sequence") is not None else None
        if cut_seq is not None:
            for seq in sorted(k for k in p1_ops_by_seq if k < cut_seq):
                op = p1_ops_by_seq[seq]
                if str(op.get("kind") or "").lower() == "erase":
                    _apply_erase_op(op)
                else:
                    _apply_write_op(op)
            p1_complete = all(s in p1_ops_by_seq for s in range(1, cut_seq))

    if len(target.cuts) == 1:
        return p1_complete, touched_spans

    # Phase 2 cut replay
    row = target.row or {}
    p2 = row.get("phase2_fault")
    if len(target.cuts) == 2 and isinstance(p2, dict):
        cut2_at, cut2_code = target.cuts[1]
        cut2_base = str(cut2_code or "w").split(":", 1)[0]
        p2_writes = [
            w
            for w in (p2.get("p2_write_trace") or ())
            if isinstance(w, dict) and w.get("write_index") is not None
        ]
        p2_erases = [
            e
            for e in (p2.get("p2_erase_trace") or ())
            if isinstance(e, dict)
        ]
        p2_by_wi = {int(w["write_index"]): w for w in p2_writes}
        if cut2_base == "w":
            target_p2_wi = int(cut2_at) + 1
            applied_p2_erases: set[int] = set()
            for wi in range(1, target_p2_wi):
                for idx_e, e_op in enumerate(p2_erases):
                    if idx_e in applied_p2_erases:
                        continue
                    if int(e_op.get("writes_at_this_point", 0)) < wi:
                        _apply_erase_op(e_op)
                        applied_p2_erases.add(idx_e)
                if wi in p2_by_wi:
                    _apply_write_op(p2_by_wi[wi])
            for idx_e, e_op in enumerate(p2_erases):
                if idx_e in applied_p2_erases:
                    continue
                if int(e_op.get("writes_at_this_point", 0)) < target_p2_wi:
                    _apply_erase_op(e_op)
                    applied_p2_erases.add(idx_e)
            if target_p2_wi in p2_by_wi:
                cut2_op = p2_by_wi[target_p2_wi]
                cut2_rel = _resolve_op_offset(cut2_op, base_addr=base_addr, nvm_size=nvm_size)
                cut2_w = int(cut2_op.get("width") or default_width)
                if cut2_rel is not None and cut2_rel + cut2_w <= nvm_size:
                    touched_spans.append((cut2_rel, cut2_rel + cut2_w))
            p2_complete = (
                (p2.get("p2_write_trace") is not None or p2.get("p2_erase_trace") is not None)
                and all(wi in p2_by_wi for wi in range(1, target_p2_wi))
            )
            return (p1_complete and p2_complete), touched_spans

    return False, touched_spans


def _synthesize_offline_state(
    target: DebugTarget,
    repo_root: Path,
    report_data: dict[str, Any] | None = None,
) -> ReconstructedState:
    """Reconstruct persistent state offline from profile images, pre_boot_state, trace operations, and report ranges."""
    base_addr, nvm_size, backend_kind, erase_fill = _infer_platform_nvm_geometry(target, repo_root)
    buf = bytearray([erase_fill & 0xFF]) * nvm_size
    explicit_spans: list[tuple[int, int]] = []

    load_addrs = target.profile.effective_image_load_addresses()
    for slot_name, img_rel in target.profile.images.items():
        try:
            img_path = Path(target.profile.resolve_path(repo_root, img_rel)).resolve()
        except Exception:
            continue
        if not img_path.is_file():
            continue
        img_bytes = img_path.read_bytes()
        load_addr = int(load_addrs[slot_name])
        rel = load_addr - base_addr
        if 0 <= rel < nvm_size:
            end = min(nvm_size, rel + len(img_bytes))
            buf[rel:end] = img_bytes[: end - rel]

    for entry in getattr(target.profile, "pre_boot_state", None) or ():
        addr = int(entry.address)
        rel = addr - base_addr
        if entry.u32 is not None and 0 <= rel <= nvm_size - 4:
            val = int(entry.u32) & 0xFFFFFFFF
            buf[rel : rel + 4] = val.to_bytes(4, "little")
            explicit_spans.append((rel, rel + 4))
        elif getattr(entry, "bytes_data", None) is not None and 0 <= rel < nvm_size:
            raw_b = bytes(entry.bytes_data)
            end = min(nvm_size, rel + len(raw_b))
            buf[rel:end] = raw_b[: end - rel]
            explicit_spans.append((rel, end))

    trace_complete, trace_spans = _replay_report_trace_operations(
        buf,
        target=target,
        report_data=report_data,
        base_addr=base_addr,
        nvm_size=nvm_size,
        erase_fill=erase_fill,
    )
    explicit_spans.extend(trace_spans)

    uncorr_addrs: set[int] = set()
    row = target.row or {}
    has_full_snapshot_file = False
    if isinstance(row.get("fault_snapshot_file"), str) and row["fault_snapshot_file"]:
        snap_file = Path(row["fault_snapshot_file"])
        if snap_file.is_file():
            file_bytes = snap_file.read_bytes()
            if len(file_bytes) == nvm_size:
                buf[:] = file_bytes
                has_full_snapshot_file = True

    explanation = target.expected_explanation or {}
    fault_snap = explanation.get("fault_snapshot")
    if isinstance(fault_snap, dict):
        for item in fault_snap.get("uncorrectable_words") or ():
            uncorr_addrs.add(int(str(item), 0))
        closest = fault_snap.get("closest_declared_image")
        if isinstance(closest, dict):
            if closest.get("ranges_truncated") is False and fault_snap.get("identity_slot_base") and fault_snap.get("identity_slot_extent"):
                try:
                    id_base = int(str(fault_snap["identity_slot_base"]), 0)
                    id_ext = int(fault_snap["identity_slot_extent"])
                    id_rel = id_base - base_addr
                    if 0 <= id_rel and id_rel + id_ext <= nvm_size:
                        explicit_spans.append((id_rel, id_rel + id_ext))
                except Exception:
                    pass
            for span in closest.get("differing_ranges") or ():
                if not isinstance(span, dict) or not span.get("address") or not span.get("actual_hex"):
                    continue
                addr = int(str(span["address"]), 0)
                raw_span = bytes.fromhex(str(span["actual_hex"]))
                rel = addr - base_addr
                if 0 <= rel and rel + len(raw_span) <= nvm_size:
                    buf[rel : rel + len(raw_span)] = raw_span
                    explicit_spans.append((rel, rel + len(raw_span)))

    comparison = explanation.get("state_comparison")
    if isinstance(comparison, dict):
        for span in comparison.get("ranges") or ():
            if not isinstance(span, dict) or not span.get("address") or not span.get("failing_hex"):
                continue
            addr = int(str(span["address"]), 0)
            raw_span = bytes.fromhex(str(span["failing_hex"]))
            rel = addr - base_addr
            if 0 <= rel and rel + len(raw_span) <= nvm_size:
                buf[rel : rel + len(raw_span)] = raw_span
                explicit_spans.append((rel, rel + len(raw_span)))
        for item in comparison.get("uncorrectable_only_in_failing") or ():
            uncorr_addrs.add(int(str(item), 0))

    if (
        not uncorr_addrs
        and backend_kind == "mram"
        and str(target.profile.fault_sweep.mram_torn_word or "").lower() == "uncorrectable"
    ):
        search = row.get("recovery_state_search") or {}
        for cut in search.get("cuts") or ((search.get("chain") or {}).get("cuts") or ()):
            if isinstance(cut, dict) and cut.get("address"):
                uncorr_addrs.add(int(str(cut["address"]), 0))
        if not uncorr_addrs and row.get("fault_address"):
            addr_val = int(str(row["fault_address"]), 0)
            if base_addr <= addr_val < base_addr + nvm_size:
                uncorr_addrs.add(addr_val)

    uncorr_offsets = tuple(
        sorted(addr - base_addr for addr in uncorr_addrs if base_addr <= addr < base_addr + nvm_size)
    )
    uncorr_words = tuple(f"0x{base_addr + off:08X}" for off in uncorr_offsets)

    pv_map_b64: dict[str, str] = {}
    pv_bytes: dict[str, bytearray] = {}
    if isinstance(comparison, dict):
        for pv in comparison.get("persistent_values") or ():
            if isinstance(pv, dict) and pv.get("name") and pv.get("failing_hex"):
                raw_pv = bytes.fromhex(str(pv["failing_hex"]))
                pv_map_b64[str(pv["name"])] = base64.b64encode(raw_pv).decode("ascii")
                pv_bytes[str(pv["name"])] = bytearray(raw_pv)

    state_obj = PersistentState.from_bytes(
        buf,
        name="nvm",
        base_address=base_addr,
        uncorrectable_words=tuple(("nvm", off) for off in uncorr_offsets),
        persistent_values=pv_bytes,
    )

    verified_id = _verify_rebuilt_state_python(
        state_obj,
        expected_state_id=target.state_identity,
        expected_explanation=target.expected_explanation,
        preloaded_state=None,
    )
    raw_bytes = bytes(buf)
    has_verified_sha256 = isinstance(fault_snap, dict) and bool(str(fault_snap.get("sha256") or "").strip())
    has_verified_state_id = bool(str(target.state_identity or "").strip())
    is_fully_specified = bool(
        has_full_snapshot_file
        or has_verified_sha256
        or has_verified_state_id
        or trace_complete
    )

    if is_fully_specified:
        if has_verified_sha256 and has_verified_state_id:
            spec_reason = "offline reconstruction verified against report fault_snapshot SHA-256 and PersistentState identity"
        elif has_verified_sha256:
            spec_reason = "offline reconstruction verified against report fault_snapshot SHA-256"
        elif has_verified_state_id:
            spec_reason = "offline reconstruction verified against report PersistentState identity"
        elif trace_complete:
            spec_reason = "offline reconstruction from profile seed images, pre_boot_state, and complete pre-cut operation trace"
        else:
            spec_reason = "offline reconstruction from fault_snapshot_file"
        specified_regions: tuple[dict[str, Any], ...] = (
            {
                "address": f"0x{base_addr:08X}",
                "offset": 0,
                "size": len(raw_bytes),
                "reason": spec_reason,
            },
        )
        unspecified_regions: tuple[dict[str, Any], ...] = ()
    else:
        merged_spec = _merge_byte_intervals(len(raw_bytes), explicit_spans)
        unspec_spans = _complement_byte_intervals(len(raw_bytes), merged_spec)
        specified_regions = tuple(
            {
                "address": f"0x{base_addr + s:08X}",
                "offset": s,
                "size": e - s,
                "reason": "explicitly specified by report state_comparison / fault_snapshot ranges or pre_boot_state",
            }
            for s, e in merged_spec
        )
        unspecified_regions = tuple(
            {
                "address": f"0x{base_addr + s:08X}",
                "offset": s,
                "size": e - s,
                "reason": "report omits pre-recovery snapshot, full state digest, and complete pre-cut write trace for this region",
            }
            for s, e in unspec_spans
        )

    return ReconstructedState(
        nvm_bytes=raw_bytes,
        base_address=base_addr,
        size=len(raw_bytes),
        sha256=hashlib.sha256(raw_bytes).hexdigest().lower(),
        state_identity=verified_id,
        backend_kind=backend_kind,
        flash_backend=str(target.profile.flash_backend or ("mramTracker" if backend_kind == "mram" else "faultFlash")),
        uncorrectable_offsets=uncorr_offsets,
        uncorrectable_words=uncorr_words,
        mram_torn_word=str(target.profile.fault_sweep.mram_torn_word or "half"),
        torn_word=str(target.profile.fault_sweep.torn_word or "fixed"),
        persistent_values=pv_map_b64,
        renode_version=None,
        state_source="offline_reconstruction",
        fully_specified=is_fully_specified,
        specified_regions=specified_regions,
        unspecified_regions=unspecified_regions,
    )


def reconstruct_persistent_state(
    target: DebugTarget,
    *,
    report_data: dict[str, Any] | None = None,
    renode_test: str = DEFAULT_RENODE_TEST,
    timeout: int = 300,
    repo_root: Path = REPO_ROOT,
) -> ReconstructedState:
    if report_data is None:
        report_data = target._report_data

    preloaded = _decode_preloaded_state_from_target(target, report_data=report_data)
    if preloaded is not None:
        verified_id = _verify_rebuilt_state_python(
            preloaded,
            expected_state_id=target.state_identity,
            expected_explanation=target.expected_explanation,
            preloaded_state=preloaded,
        )
        nvm_reg = preloaded.region("nvm")
        base_addr = int(nvm_reg.base_address)
        raw_bytes = bytes(preloaded.materialize()["nvm"])
        _, _, backend_kind, _ = _infer_platform_nvm_geometry(target, repo_root)
        uncorr_offsets = tuple(
            sorted(int(off) for rname, off in preloaded.uncorrectable_words if rname == "nvm")
        )
        uncorr_words = tuple(f"0x{base_addr + off:08X}" for off in uncorr_offsets)
        pv_b64 = {
            str(k): base64.b64encode(bytes(bytearray(v))).decode("ascii")
            for k, v in dict(preloaded.persistent_values).items()
        }
        is_ckpt = any(
            isinstance(s, dict) and s.get("snapshots") and s.get("chunks") is not None
            for s in (target.checkpoint_snapshot, report_data)
        )
        src_kind = "checkpoint_snapshot" if is_ckpt else "embedded_snapshot"
        return ReconstructedState(
            nvm_bytes=raw_bytes,
            base_address=base_addr,
            size=len(raw_bytes),
            sha256=hashlib.sha256(raw_bytes).hexdigest().lower(),
            state_identity=verified_id,
            backend_kind=backend_kind,
            flash_backend=str(target.profile.flash_backend or ("mramTracker" if backend_kind == "mram" else "faultFlash")),
            uncorrectable_offsets=uncorr_offsets,
            uncorrectable_words=uncorr_words,
            mram_torn_word=str(target.profile.fault_sweep.mram_torn_word or "half"),
            torn_word=str(target.profile.fault_sweep.torn_word or "fixed"),
            persistent_values=pv_b64,
            renode_version=None,
            state_source=src_kind,
            fully_specified=True,
            specified_regions=(
                {
                    "address": f"0x{base_addr:08X}",
                    "offset": 0,
                    "size": len(raw_bytes),
                    "reason": f"restored full pre-recovery persistent state from {src_kind}",
                },
            ),
            unspecified_regions=(),
        )

    runner_available = False
    if renode_test:
        if str(renode_test).startswith(DOCKER_RENODE_PREFIX):
            runner_available = shutil.which("docker") is not None
        elif os.path.isabs(str(renode_test)):
            runner_available = Path(str(renode_test)).is_file()
        else:
            runner_available = shutil.which(str(renode_test)) is not None

    if not runner_available and isinstance(
        (target.row or {}).get("mram_torn_word_adjacent"), dict
    ):
        # Offline reconstruction replays the clean trace up to the cut and
        # would leave the adjoining program completed.
        raise ExportReproError(
            f"cannot export point {target.point_name!r} without the emulator: its "
            "cut also tore the adjoining program, and the report holds no "
            "snapshot of that state; pass --renode-test so the cut is replayed"
        )

    if runner_available:
        return _reconstruct_state_via_renode(
            target,
            renode_test=renode_test,
            timeout=timeout,
            repo_root=repo_root,
        )

    if renode_test and renode_test != "renode-test" and not runner_available:
        raise ExportReproError(f"renode-test executable not found: {renode_test}")

    return _synthesize_offline_state(target, repo_root, report_data=report_data)


def verify_exported_state_against_emulator(
    exported: Path | ReconstructedState | dict[str, Any],
    emulator_bytes: bytes,
    *,
    emulator_uncorrectable_words: tuple[str | int, ...] | list[str | int] | None = None,
) -> dict[str, Any]:
    """Verify that an exported reproducer state matches the emulator state in every specified byte."""
    if isinstance(exported, ReconstructedState):
        exported_bytes = bytes(exported.nvm_bytes)
        base_addr = int(exported.base_address)
        spec_regs = list(exported.specified_regions)
        unspec_regs = list(exported.unspecified_regions)
        fully_spec = bool(exported.fully_specified)
        exp_uncorr_addrs = {int(str(w), 0) for w in exported.uncorrectable_words} | {
            base_addr + int(off) for off in exported.uncorrectable_offsets
        }
    elif isinstance(exported, Path):
        p = exported.resolve()
        if p.is_dir():
            meta_file = p / "state" / "persistent_state.json"
        else:
            meta_file = p
        if not meta_file.is_file():
            raise ExportReproError(f"exported persistent_state.json not found: {meta_file}")
        payload = json.loads(meta_file.read_text(encoding="utf-8"))
        ps = payload.get("persistent_state") or payload
        bundle_root = meta_file.parent.parent if meta_file.parent.name == "state" else meta_file.parent
        bin_rel = str(ps.get("binary_file") or "state/persistent_state.bin")
        bin_file = (bundle_root / bin_rel).resolve()
        if not bin_file.is_file():
            raise ExportReproError(f"exported persistent_state.bin not found: {bin_file}")
        exported_bytes = bin_file.read_bytes()
        base_addr = int(str(ps.get("base_address", "0")), 0)
        spec_regs = list(ps.get("specified_regions") or ())
        unspec_regs = list(ps.get("unspecified_regions") or ())
        fully_spec = bool(ps.get("fully_specified", not unspec_regs))
        exp_uncorr_addrs = {int(str(w), 0) for w in (ps.get("uncorrectable_words") or ())} | {
            base_addr + int(off) for off in (ps.get("uncorrectable_offsets") or ())
        }
    elif isinstance(exported, dict):
        ps = exported.get("persistent_state") if isinstance(exported.get("persistent_state"), dict) else exported
        raw_b = ps.get("nvm_bytes")
        if not isinstance(raw_b, (bytes, bytearray)):
            raise ExportReproError("dict passed to verify_exported_state_against_emulator must include nvm_bytes")
        exported_bytes = bytes(raw_b)
        base_addr = int(str(ps.get("base_address", "0")), 0)
        spec_regs = list(ps.get("specified_regions") or ())
        unspec_regs = list(ps.get("unspecified_regions") or ())
        fully_spec = bool(ps.get("fully_specified", not unspec_regs))
        exp_uncorr_addrs = {int(str(w), 0) for w in (ps.get("uncorrectable_words") or ())} | {
            base_addr + int(off) for off in (ps.get("uncorrectable_offsets") or ())
        }
    else:
        raise ExportReproError(f"unsupported exported state object: {type(exported)!r}")

    emu_bytes = bytes(emulator_bytes)
    if len(exported_bytes) != len(emu_bytes):
        raise ExportReproError(
            f"exported state image size ({len(exported_bytes)} bytes) differs from "
            f"emulator state size ({len(emu_bytes)} bytes)"
        )

    total_size = len(emu_bytes)
    unspec_intervals = _merge_byte_intervals(
        total_size,
        [
            (int(r["offset"]), int(r["offset"]) + int(r["size"]))
            for r in unspec_regs
            if isinstance(r, dict) and r.get("offset") is not None and r.get("size") is not None
        ],
    )
    if spec_regs:
        spec_intervals = _merge_byte_intervals(
            total_size,
            [
                (int(r["offset"]), int(r["offset"]) + int(r["size"]))
                for r in spec_regs
                if isinstance(r, dict) and r.get("offset") is not None and r.get("size") is not None
            ],
        )
    else:
        spec_intervals = _complement_byte_intervals(total_size, unspec_intervals)

    if fully_spec and (unspec_intervals or spec_intervals != ([(0, total_size)] if total_size > 0 else [])):
        raise ExportReproError(
            "exported state marks fully_specified=true but does not specify all bytes"
        )

    verified_byte_count = 0
    for s, e in spec_intervals:
        verified_byte_count += e - s
        if exported_bytes[s:e] != emu_bytes[s:e]:
            # Find exact first differing span inside [s, e)
            diff_start = s
            while diff_start < e and exported_bytes[diff_start] == emu_bytes[diff_start]:
                diff_start += 1
            diff_end = diff_start + 1
            while diff_end < e and exported_bytes[diff_end] != emu_bytes[diff_end]:
                diff_end += 1
            preview_end = min(diff_end, diff_start + 32)
            exp_hex = exported_bytes[diff_start:preview_end].hex()
            emu_hex = emu_bytes[diff_start:preview_end].hex()
            raise ExportReproError(
                f"exported state image differs from emulator state at specified offset "
                f"0x{diff_start:06X} (address 0x{base_addr + diff_start:08X}, length {diff_end - diff_start}): "
                f"exported={exp_hex} vs emulator={emu_hex}"
            )

    if emulator_uncorrectable_words is not None:
        emu_uncorr_addrs: set[int] = set()
        for item in emulator_uncorrectable_words:
            val = int(str(item), 0) if isinstance(item, str) else int(item)
            emu_uncorr_addrs.add(val if val >= base_addr else base_addr + val)
        if exp_uncorr_addrs != emu_uncorr_addrs:
            raise ExportReproError(
                f"exported uncorrectable words {[f'0x{a:08X}' for a in sorted(exp_uncorr_addrs)]} "
                f"differ from emulator uncorrectable words {[f'0x{a:08X}' for a in sorted(emu_uncorr_addrs)]}"
            )

    unspec_byte_count = sum(e - s for s, e in unspec_intervals)
    return {
        "total_bytes": total_size,
        "verified_bytes": verified_byte_count,
        "unspecified_bytes": unspec_byte_count,
        "fully_specified": fully_spec and unspec_byte_count == 0,
        "byte_identical": exported_bytes == emu_bytes,
    }


def _resolve_elf_symbol_addrs(elf_path: Path, symbols: list[str]) -> dict[str, str]:
    if not symbols or not elf_path.is_file():
        return {}
    resolved: dict[str, str] = {}
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection

        with elf_path.open("rb") as stream:
            elffile = ELFFile(stream)
            for section in elffile.iter_sections():
                if not isinstance(section, SymbolTableSection):
                    continue
                for sym in section.iter_symbols():
                    if sym.name in symbols:
                        val = int(sym["st_value"]) & ~1
                        if val > 0:
                            resolved[sym.name] = f"0x{val:08X}"
    except Exception:
        pass
    if len(resolved) < len(symbols):
        nm_bin = shutil.which("arm-none-eabi-nm") or shutil.which("nm")
        if nm_bin:
            try:
                proc = subprocess.run(
                    [nm_bin, str(elf_path)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if proc.returncode == 0:
                    for line in proc.stdout.splitlines():
                        parts = line.split()
                        if len(parts) >= 3 and parts[2] in symbols:
                            addr = int(parts[0], 16) & ~1
                            if addr > 0:
                                resolved.setdefault(parts[2], f"0x{addr:08X}")
            except Exception:
                pass
    return resolved


def _elf_symbol_address_table(elf_path: Path) -> dict[str, list[int]]:
    """Return every defined symbol name and its distinct Thumb-cleared addresses."""
    if not elf_path.is_file():
        return {}
    addresses: dict[str, set[int]] = {}
    parsed_symbol_table = False
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection

        with elf_path.open("rb") as stream:
            elffile = ELFFile(stream)
            for section in elffile.iter_sections():
                if not isinstance(section, SymbolTableSection):
                    continue
                parsed_symbol_table = True
                for sym in section.iter_symbols():
                    name = str(sym.name or "")
                    if not name or sym["st_shndx"] == "SHN_UNDEF":
                        continue
                    symbol_type = str(sym["st_info"]["type"])
                    if symbol_type in {"STT_FILE", "STT_SECTION"}:
                        continue
                    addresses.setdefault(name, set()).add(int(sym["st_value"]) & ~1)
    except Exception:
        parsed_symbol_table = False

    if not parsed_symbol_table:
        nm_bin = shutil.which("arm-none-eabi-nm") or shutil.which("nm")
        if nm_bin:
            try:
                proc = subprocess.run(
                    [nm_bin, str(elf_path)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if proc.returncode == 0:
                    for line in proc.stdout.splitlines():
                        parts = line.split()
                        if len(parts) < 3:
                            continue
                        try:
                            address = int(parts[0], 16) & ~1
                        except ValueError:
                            continue
                        addresses.setdefault(parts[2], set()).add(address)
            except Exception:
                pass
    return {
        name: sorted(values)
        for name, values in addresses.items()
        if values
    }


def _reproducer_symbol_addresses(
    prof: Any,
    repo_root: Path,
) -> dict[str, list[str]]:
    """Resolve analysis-ELF symbols without bundling or loading that ELF."""
    if not getattr(prof, "symbols_elf", None):
        return {}
    source = Path(prof.resolve_path(repo_root, prof.symbols_elf)).resolve()
    # Setup scripts may choose hook and pacing names from runtime data, so a
    # static scan cannot determine the subset the standalone run will need.
    return {
        name: [f"0x{address:08X}" for address in addresses]
        for name, addresses in _elf_symbol_address_table(source).items()
    }


def _reproducer_bootloader_symbol_addresses(
    elf_path: Path | None,
    prof: Any,
    repo_root: Path,
) -> dict[str, list[str]]:
    """Resolve bootloader-ELF symbols for standalone glob and exact lookups."""
    if elf_path is None or not elf_path.is_file():
        return {}
    resolved = elf_path.resolve()
    if getattr(prof, "symbols_elf", None):
        symbols_source = Path(prof.resolve_path(repo_root, prof.symbols_elf)).resolve()
        if symbols_source == resolved:
            return {}
    return {
        name: [f"0x{address:08X}" for address in addresses]
        for name, addresses in _elf_symbol_address_table(resolved).items()
    }


def _slot_scrub_extent(
    prof: Any,
    repo_root: Path,
    slot_size: int,
    slot_bytes: bytes,
) -> tuple[int, str]:
    """How many bytes from the start of a slot may hold image code, and why.

    Images move between slots during an update, so every configured image
    counts for every slot.  The whole slot is scrubbed unless each configured
    image can be read and measured; then the longest of them sets the extent,
    and what lies beyond it (a trailer at the end of the slot) stays in the
    bundle.  An image that fills the slot leaves nothing beyond it.
    """
    if slot_size <= 0:
        return 0, "slot"
    image_paths: list[str] = []
    image_sets = [prof.images or {}]
    for phase in getattr(prof, "update_sequence", None) or ():
        image_sets.append(getattr(phase, "start_images", None) or {})
    for image_set in image_sets:
        for rel in image_set.values():
            if rel:
                image_paths.append(str(Path(prof.resolve_path(repo_root, rel)).resolve()))
    if not image_paths:
        return slot_size, "slot"
    extent = 0
    for path_text in image_paths:
        path = Path(path_text)
        if not path.is_file():
            return slot_size, "slot"
        blob = prof._read_image_bytes(path)
        occupied = mcuboot_validated_image_extent(blob, slot_size=slot_size)
        if occupied is None:
            occupied = len(blob)
        extent = max(extent, int(occupied))
    # An image the state holds in this slot under an MCUboot header counts too.
    held = mcuboot_validated_image_extent(slot_bytes, slot_size=slot_size)
    if held is not None:
        extent = max(extent, int(held))
    if extent >= slot_size:
        return slot_size, "slot"
    return extent, "image_extent"


def _reproducer_runtime_script_values(
    profile: Any,
) -> tuple[str | None, str | None]:
    phase = profile.faulted_update_phase
    setup_script = (
        getattr(phase, "setup_script", None) if phase is not None else None
    ) or profile.setup_script
    boot_cycle_hook = (
        getattr(phase, "boot_cycle_hook", None) if phase is not None else None
    ) or profile.fault_sweep.boot_cycle_hook
    return (
        str(setup_script) if setup_script else None,
        str(boot_cycle_hook) if boot_cycle_hook else None,
    )


def _recorded_initial_reset_kind(target: DebugTarget) -> str:
    """The reset before the boot a bundle reproduces, as the report row records it."""
    row = target.row if isinstance(target.row, dict) else {}
    role = row.get("boot_role") if isinstance(row.get("boot_role"), dict) else {}
    for value in (role.get("reset_kind"), row.get("initial_reset_kind")):
        if value in ("power_loss", "power_on", "warm", "firmware_requested"):
            return str(value)
    return "power_loss"


def _profile_can_release_frame_on_busy(profile: Any) -> bool:
    """Whether a run of the profile can send a frame because the memory was busy.

    That takes ``memory.flash_timing`` and a frame delivered
    ``during_operation``: one the profile or a phase declares, or one a setup
    script or a boot-cycle hook queues, which cannot be told from the profile.
    """
    if not getattr(profile.memory, "flash_timing", None):
        return False
    holders = [profile, getattr(profile, "fault_sweep", None)]
    holders.extend(getattr(profile, "update_sequence", None) or ())
    holders.extend(getattr(profile, "initial_states", None) or ())
    for holder in holders:
        # Both kinds of script are handed the stimulus API.
        if getattr(holder, "setup_script", None) or getattr(holder, "boot_cycle_hook", None):
            return True
        for frame in getattr(holder, "stimulus_frames", None) or ():
            if isinstance(frame, dict) and frame.get("delivery") == "during_operation":
                return True
    return False


def _row_has_busy_released_frame(row: Any) -> bool:
    """Whether a boot of the row sent a frame because the memory backend was busy."""
    pending = [row]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            operation = node.get("operation")
            if (
                node.get("status") == "delivered"
                and isinstance(operation, dict)
                and operation.get("source") == "busy"
            ):
                return True
            # A row without boot-cycle records keeps the stimulus status only.
            sources = node.get("operation_sources")
            if isinstance(sources, dict) and sources.get("busy"):
                return True
            pending.extend(v for v in node.values() if isinstance(v, (dict, list)))
        elif isinstance(node, list):
            pending.extend(v for v in node if isinstance(v, (dict, list)))
    return False


def _reported_volatile_regions(target: DebugTarget) -> list[dict[str, Any]] | None:
    """Return the runtime-resolved volatile map recorded by an auto profile."""
    if not getattr(target.profile.memory, "volatile_regions_auto", False):
        return None
    candidates: list[Any] = []
    if isinstance(target.row, dict):
        candidates.append(target.row.get("resolved_volatile_regions"))
    report = target._report_data
    if isinstance(report, dict):
        summary = report.get("summary")
        runtime = summary.get("runtime_sweep") if isinstance(summary, dict) else None
        if isinstance(runtime, dict):
            candidates.append(runtime.get("resolved_volatile_regions"))
    for candidate in candidates:
        if not isinstance(candidate, list):
            continue
        resolved: list[dict[str, Any]] = []
        try:
            for index, region in enumerate(candidate):
                if not isinstance(region, dict):
                    raise ValueError
                base = int(str(region["base"]), 0) if isinstance(region["base"], str) else int(region["base"])
                size = int(str(region["size"]), 0) if isinstance(region["size"], str) else int(region["size"])
                if base < 0 or size <= 0 or base + size > 0x100000000:
                    raise ValueError
                entry = {
                    "name": str(region.get("name") or "volatile_{}".format(index)),
                    "base": "0x{:08X}".format(base),
                    "size": size,
                    "source": str(region.get("source") or "auto"),
                }
                fill = int(region.get("fill", 0) or 0)
                if not 0 <= fill <= 0xFF:
                    raise ValueError
                if "fill" in region or region.get("fill_data"):
                    entry["fill"] = fill
                if region.get("fill_data"):
                    fill_data = str(region["fill_data"])
                    if len(bytes.fromhex(fill_data)) > size:
                        raise ValueError
                    entry["fill_data"] = fill_data
                resolved.append(entry)
        except (KeyError, TypeError, ValueError):
            continue
        return resolved
    return None


def _volatile_auto_exclusions(profile: Any, repo_root: Path) -> list[dict[str, Any]]:
    """Ranges an auto-discovering bundle must retain rather than clear."""
    exclusions = [
        {
            "name": str(region.name or "retained_{}".format(index)),
            "base": "0x{:08X}".format(int(region.base)),
            "size": int(region.size),
        }
        for index, region in enumerate(profile.memory.retained_regions or ())
    ]
    from layout_validation import parse_elf_load_intervals

    elf_path = Path(profile.resolve_path(repo_root, profile.bootloader_elf)).resolve()
    for interval in parse_elf_load_intervals(str(elf_path)):
        exclusions.append({
            "name": str(interval["name"]),
            "base": "0x{:08X}".format(int(interval["start"])),
            "size": int(interval["end"]) - int(interval["start"]),
        })
    return exclusions


def _fallback_auto_volatile_regions(
    memory: Any, explicit: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    """Serialize declared volatile spans as runtime auto discovery would.

    ``explicit`` is the profile's volatile-region payload; it carries the
    reset fill of each declared region.
    """
    if explicit is None:
        explicit = [
            {
                "name": region.name or "volatile_{}".format(index),
                "base": int(region.base),
                "size": int(region.size),
            }
            for index, region in enumerate(memory.volatile_regions or ())
        ]
    declared = [
        {
            "name": "sram",
            "base": int(memory.sram_start),
            "size": int(memory.sram_end) - int(memory.sram_start),
            "source": "memory.sram",
        }
    ] + [dict(region, source="explicit") for region in explicit]
    retained = [
        (int(region.base), int(region.base) + int(region.size))
        for region in memory.retained_regions or ()
    ]
    resolved: list[dict[str, Any]] = []
    for region in declared:
        pieces = [(int(region["base"]), int(region["base"]) + int(region["size"]))]
        for excluded_start, excluded_end in retained:
            remaining = []
            for start, end in pieces:
                if excluded_end <= start or end <= excluded_start:
                    remaining.append((start, end))
                    continue
                if start < excluded_start:
                    remaining.append((start, excluded_start))
                if excluded_end < end:
                    remaining.append((excluded_end, end))
            pieces = remaining
        for start, end in pieces:
            name = str(region["name"])
            if len(pieces) > 1:
                name += "@0x{:X}".format(start)
            piece = {
                "name": name,
                "base": "0x{:08X}".format(start),
                "size": end - start,
                "source": str(region["source"]),
            }
            if "fill" in region or region.get("fill_data"):
                piece["fill"] = int(region.get("fill", 0) or 0)
            if region.get("fill_data"):
                hex_start = 2 * (start - int(region["base"]))
                piece_hex = str(region["fill_data"])[hex_start:hex_start + 2 * (end - start)]
                if piece_hex:
                    piece["fill_data"] = piece_hex
            resolved.append(piece)
    return resolved


def _recovery_success_context(profile: ProfileConfig) -> tuple[Any, Mapping[str, Any]]:
    """Select criteria and starting images from the faulted recovery phase."""
    faulted_phase = profile.faulted_update_phase
    if faulted_phase is not None:
        return faulted_phase.success_criteria, faulted_phase.start_images
    return profile.success_criteria, profile.images


def _build_recovery_config_dict(
    target: DebugTarget,
    state: ReconstructedState,
    license_decision: LicenseDecision,
    repo_root: Path,
) -> tuple[dict[str, Any], bytes, list[dict[str, Any]]]:
    """Return (recovery_config_dict, final_state_bytes, scrubbed_code_regions)."""
    prof = target.profile
    mem = prof.memory
    fs = prof.fault_sweep
    sc, check_images = _recovery_success_context(prof)
    overrides = (
        prof.success_criteria_overrides.get(CODE_TO_FAULT_NAME.get(target.fault_type_code), {})
        if sc.has_image_scoped_checks else {}
    )

    elf_rel = f"firmware/{target.elf_path.name}"
    load_addrs = prof.effective_image_load_addresses()
    images_meta: dict[str, dict[str, Any]] = {}
    for slot_name, img_rel_raw in prof.images.items():
        img_path = Path(prof.resolve_path(repo_root, img_rel_raw)).resolve()
        img_sha = hashlib.sha256(img_path.read_bytes()).hexdigest().lower() if img_path.is_file() else ""
        images_meta[slot_name] = {
            "file": f"firmware/{img_path.name}",
            "load_address": f"0x{int(load_addrs[slot_name]):08X}",
            "sha256": img_sha,
        }

    # Pre-compute slot image digests matching ProfileConfig._compute_image_digests / approved_image_running
    slot_image_digests: dict[str, str] = {}
    try:
        slot_image_digests = prof._compute_image_digests(repo_root, check_images, sc)
    except ProfileError as exc:
        # An image that the hashed extent does not cover is refused, not skipped.
        if sc.image_hash or sc.approved_image_running is not None:
            raise DebugError(str(exc)) from exc
    except Exception:
        if sc.has_image_scoped_checks:
            raise
    # The same per-slot extents the sweep runtime received; the reproducer
    # hashes a slot without an MCUboot header over exactly these.
    image_hash_extents: dict[str, dict[str, Any]] = {}
    if sc.image_hash or sc.approved_image_running is not None:
        try:
            image_hash_extents = {
                name: {"extent": int(extent), "source": source}
                for name, (extent, source) in prof.image_hash_extents(
                    repo_root, check_images, sc
                ).items()
            }
        except ProfileError as exc:
            raise DebugError(str(exc)) from exc

    approved_running_dict = None
    try:
        approved_running_dict = prof._approved_image_running_runtime_dict(
            repo_root, sc, prof.images
        )
    except Exception:
        approved_running_dict = None

    success_checks = prof._success_checks_runtime_dict(sc)

    no_hash_bypass = target.fault_type_code.startswith("i:")
    bypass_syms = (
        []
        if no_hash_bypass
        else list(getattr(fs, "sweep_hash_bypass_symbols", None) or [])
    )
    bypass_addrs = _resolve_elf_symbol_addrs(target.elf_path, bypass_syms)
    symbol_addresses = _reproducer_symbol_addresses(prof, repo_root)
    bootloader_symbol_addresses = _reproducer_bootloader_symbol_addresses(
        target.elf_path, prof, repo_root
    )

    rec_tracking_start = (
        int(fs.recovery_tracking_start_address)
        if fs.recovery_tracking_start_address is not None
        else (int(fs.tracking_start_address or 0) if target.state_search_gated else 0)
    )
    phase = prof.faulted_update_phase
    setup_args = dict(getattr(prof, "setup_args", None) or {})
    stimulus_frames = list(getattr(prof, "stimulus_frames", None) or ())
    if phase is not None:
        setup_args.update(getattr(phase, "setup_args", None) or {})
        stimulus_frames.extend(getattr(phase, "stimulus_frames", None) or ())
    setup_script, boot_cycle_hook = _reproducer_runtime_script_values(prof)
    boot_cycles = int(
        (getattr(phase, "boot_cycles", None) if phase is not None else None)
        or fs.boot_cycles
        or 1
    )
    recorded_cycles = (target.row or {}).get("boot_cycles")
    if isinstance(recorded_cycles, list):
        boot_cycles = max(boot_cycles, len(recorded_cycles))

    scrubbed_regions: list[dict[str, Any]] = []
    final_bytes = bytearray(state.nvm_bytes)
    if not license_decision.redistributable:
        # Scrub bootloader code region and application slot regions from persistent_state.bin
        # so zero bytes of non-redistributable object code are stored in the bundle.
        erase_fill = int(mem.erase_fill) if mem.erase_fill is not None else 0xFF
        code_spans: list[tuple[str, int, int, str]] = []
        if prof.bootloader_region is not None:
            code_spans.append((
                "bootloader",
                int(prof.bootloader_region.base),
                int(prof.bootloader_region.size),
                "bootloader_region",
            ))
        else:
            min_slot = min(s.base for s in mem.slots.values())
            if min_slot > state.base_address:
                # Preserve trailer sectors (e.g. 0x08004000..0x0800BFFF in wolfBoot); scrub only sector 0 boot code
                boot_code_size = min(0x4000, min_slot - state.base_address)
                code_spans.append(
                    ("bootloader_sector0", state.base_address, boot_code_size, "first_sector")
                )
        for s_name, s_cfg in mem.slots.items():
            slot_rel = int(s_cfg.base) - state.base_address
            data_len, extent_source = _slot_scrub_extent(
                prof,
                repo_root,
                int(s_cfg.size),
                bytes(final_bytes[max(0, slot_rel):max(0, slot_rel + int(s_cfg.size))]),
            )
            if data_len > 0:
                code_spans.append((f"slot_{s_name}", int(s_cfg.base), data_len, extent_source))
        for label, span_base, span_size, extent_source in code_spans:
            rel_start = max(0, span_base - state.base_address)
            rel_end = min(len(final_bytes), span_base + span_size - state.base_address)
            if rel_end > rel_start:
                final_bytes[rel_start:rel_end] = bytes([erase_fill & 0xFF]) * (rel_end - rel_start)
                scrubbed_regions.append({
                    "name": label,
                    "address": f"0x{state.base_address + rel_start:08X}",
                    "offset": rel_start,
                    "size": rel_end - rel_start,
                    "fill": f"0x{erase_fill & 0xFF:02X}",
                    "extent_source": extent_source,
                })

    expected_exec_sha = ""
    if sc.image_hash:
        exp_img_key = sc.expected_image or "staging"
        expected_exec_sha = slot_image_digests.get(exp_img_key, "")

    allowed_hashes = [
        {"name": name, "sha256": slot_image_digests[name]}
        for name in (sc.allowed_images or ())
        if name in slot_image_digests
    ]
    if sc.has_image_scoped_checks and (
        len(allowed_hashes) != len(sc.allowed_images)
        or len({entry["sha256"] for entry in allowed_hashes}) != len(allowed_hashes)
    ):
        raise DebugError("image-scoped checks require distinct digests for all allowed images")

    resolved_volatile_regions = _reported_volatile_regions(target)
    if resolved_volatile_regions is not None:
        # The row already records every range with its reset bytes, so the
        # profile's fill_file is not read again.
        exported_volatile_regions = resolved_volatile_regions
    elif getattr(mem, "volatile_regions_auto", False):
        exported_volatile_regions = _fallback_auto_volatile_regions(
            mem, prof.volatile_region_payload(repo_root)
        )
    else:
        exported_volatile_regions = [
            dict(region, base=f"0x{int(region['base']):08X}")
            for region in prof.volatile_region_payload(repo_root)
        ]
    from result_checks import _named_persistent_regions

    recovery_cfg: dict[str, Any] = {
        "bootloader_elf": elf_rel,
        "bootloader_entry": f"0x{int(prof.bootloader_entry):08X}",
        "sram_start": f"0x{int(mem.sram_start):08X}",
        "sram_end": f"0x{int(mem.sram_end):08X}",
        "write_granularity": int(mem.write_granularity),
        "page_size": int(getattr(mem, "page_size", 4096) or 4096),
        "erase_fill": int(mem.erase_fill) if mem.erase_fill is not None else 0xFF,
        "erase_regions": [
            {
                "base": int(r.base),
                "size": int(r.size),
                "sector_size": int(r.sector_size),
            }
            for r in (mem.erase_regions or ())
        ],
        **(
            {
                "uncorrectable_mark_regions": [
                    [int(start), int(end), str(region_id)]
                    for start, end, region_id in _named_persistent_regions(prof)
                ]
            }
            if getattr(prof.fault_sweep, "report_uncorrectable_marks", False)
            else {}
        ),
        "volatile_regions": exported_volatile_regions,
        "initial_reset_kind": _recorded_initial_reset_kind(target),
        "retained_regions": [
            {
                "base": "0x{:08X}".format(int(region.base)),
                "size": int(region.size),
                "fill": int(region.power_loss_fill or 0) & 0xFF,
            }
            for region in (mem.retained_regions or ())
        ],
        "volatile_regions_auto": bool(
            getattr(mem, "volatile_regions_auto", False)
            and resolved_volatile_regions is None
        ),
        "volatile_auto_exclusions": (
            _volatile_auto_exclusions(prof, repo_root)
            if getattr(mem, "volatile_regions_auto", False)
            and resolved_volatile_regions is None
            else []
        ),
        "boot_register_pre_writes": [
            {
                "address": f"0x{int(pw.address):08X}",
                "value": f"0x{int(pw.value):08X}",
            }
            for pw in (prof.boot_register_pre_writes or ())
        ],
        "hash_bypass_addrs": bypass_addrs,
        "tracking_start_address": f"0x{int(fs.tracking_start_address or 0):08X}",
        "recovery_tracking_start_address": f"0x{rec_tracking_start:08X}",
        "run_duration_s": float(fs.run_duration or 1.0),
        "phase2_time_slice_s": float(
            fs.phase2_time_slice or (0.05 if sc.has_image_scoped_checks else 0.02)
        ),
        "phase2_wall_timeout_s": float(fs.phase2_wall_timeout_s or 30.0),
        "progress_stall_timeout_s": float(getattr(fs, "progress_stall_timeout_s", 5.0) or 5.0),
        "vtor_settle_iters": int(fs.vtor_settle_iters or 0),
        "watchdog_frequency": getattr(prof, "watchdog_frequency", None),
        "otp_peripheral": getattr(prof, "otp_peripheral", None) or "",
        "nvm_controller": getattr(prof, "nvm_controller", None) or "",
        "setup_script": (
            "hooks/" + Path(str(setup_script)).name if setup_script else ""
        ),
        "boot_cycle_hook": (
            "hooks/" + Path(str(boot_cycle_hook)).name if boot_cycle_hook else ""
        ),
        "boot_cycles": boot_cycles,
        "firmware_reset_symbol": fs.firmware_reset_symbol or "",
        "stimulus_tick_counter_symbol": fs.stimulus_tick_counter_symbol or "",
        "stimulus_scheduler_state_symbol": fs.stimulus_scheduler_state_symbol or "",
        "slots": {
            s_name: {
                "base": f"0x{int(s_cfg.base):08X}",
                "size": f"0x{int(s_cfg.size):08X}",
            }
            for s_name, s_cfg in mem.slots.items()
        },
        "images": images_meta,
        "success_criteria": {
            "vtor_in_slot": overrides.get("vtor_in_slot", sc.vtor_in_slot) or "",
            "vector_table_offset": f"0x{int(sc.vector_table_offset or 0):08X}",
            "pc_in_slot": sc.pc_in_slot or "",
            "terminal_after_reset": bool(sc.terminal_after_reset),
            "allow_fault_after_success": bool(sc.allow_fault_after_success),
            "marker_address": f"0x{int(sc.marker_address):08X}" if sc.marker_address is not None else "0x00000000",
            "marker_value": f"0x{int(sc.marker_value):08X}" if sc.marker_value is not None else "0x00000000",
            "image_hash": bool(sc.image_hash),
            "image_hash_slot": overrides.get("image_hash_slot", sc.image_hash_slot) or "",
            "image_hash_extents": image_hash_extents,
            "image_digests": slot_image_digests,
            "previous_image": sc.previous_image or "exec",
            "anti_rollback": bool(getattr(prof.security_policy, "anti_rollback", False)),
            "max_reset_vector_offset": sc.max_reset_vector_offset,
            "expected_exec_sha256": expected_exec_sha,
            "allowed_image_hashes": allowed_hashes,
            "approved_image_running": approved_running_dict,
            "memory_checks": success_checks.get("memory_checks") or [],
            "config_checks": success_checks.get("config_checks") or [],
            "bootloader_integrity": bool(success_checks.get("bootloader_integrity")),
            "bootloader_region": success_checks.get("bootloader_region"),
        },
    }
    if symbol_addresses:
        recovery_cfg["symbol_addresses"] = symbol_addresses
    if bootloader_symbol_addresses:
        recovery_cfg["bootloader_symbol_addresses"] = bootloader_symbol_addresses
    if setup_args:
        recovery_cfg["setup_args"] = setup_args
    setup_phases = list(
        (getattr(phase, "setup_phases", None) if phase is not None else None)
        or getattr(prof, "setup_phases", ())
        or ()
    )
    if setup_phases:
        recovery_cfg["setup_phases"] = setup_phases
    setup_on_recovery = (
        bool(getattr(phase, "setup_on_recovery", True))
        if phase is not None and getattr(phase, "setup_script", None)
        else bool(getattr(prof, "setup_on_recovery", True))
    )
    if not setup_on_recovery:
        recovery_cfg["setup_on_recovery"] = False
    if stimulus_frames:
        recovery_cfg["stimulus_frames"] = stimulus_frames
    ses_cfg = getattr(fs, "stimulus_early_stop", None)
    if (
        isinstance(ses_cfg, dict)
        and str(ses_cfg.get("mode", "off") or "off").strip().lower() != "off"
    ):
        recovery_cfg["stimulus_early_stop"] = dict(ses_cfg)
    machine_properties = dict(getattr(prof, "machine_properties", None) or {})
    if machine_properties:
        recovery_cfg["machine_properties"] = machine_properties
    return recovery_cfg, bytes(final_bytes), scrubbed_regions


def peripheral_include_lines(
    repl_files: list[Path],
    peripheral_files: list[Path],
) -> list[str]:
    """The ``include`` lines reproduce.resc starts with, in bundle-relative form."""
    # A source the platform description includes itself is compiled when the
    # description loads; including it here as well would declare it twice.
    platform_included = platform_included_sources(
        repl.read_text(encoding="utf-8", errors="ignore") for repl in repl_files
    )
    return [
        f"include @peripherals/{cs_path.name}"
        for cs_path in peripheral_files
        if cs_path.name not in platform_included
    ]


def _render_reproduce_resc(
    *,
    target: DebugTarget,
    state: ReconstructedState,
    repl_files: list[Path],
    peripheral_files: list[Path],
    expected_control_outcome: str,
    report_outcome: str,
) -> str:
    main_repl_name = repl_files[0].name
    elf_name = target.elf_path.name
    lines = [
        "# Standalone Renode reproducer script generated by tardigrade export-repro",
        f"# Profile: {target.profile.name}",
        f"# Point: {target.point_name}",
        f"# Expected outcome: {expected_control_outcome}",
        f"# Observed outcome in report: {report_outcome}",
        "",
    ]
    lines.extend(peripheral_include_lines(repl_files, peripheral_files))
    lines.extend([
        "",
        'mach create "repro"',
        f"machine LoadPlatformDescription @platforms/{main_repl_name}",
    ])
    wf = getattr(target.profile, "watchdog_frequency", None)
    if wf:
        lines.append(f"watchdogNs ClockFrequency {wf}")
    lines.extend([
        f"sysbus LoadELF @firmware/{elf_name}",
        f"# Persistent state image: state/persistent_state.bin @ {f'0x{state.base_address:08X}'} ({state.size} bytes)",
    ])
    if state.uncorrectable_words:
        lines.append(
            "# Uncorrectable / torn marks: " + ", ".join(state.uncorrectable_words)
        )
    lines.extend([
        "",
        'python """',
        "import os as _os",
        "_bundle_dir = _os.environ.get('REPRO_BUNDLE_DIR') or ''",
        "if not _bundle_dir or not _os.path.isfile(_os.path.join(_bundle_dir, 'reproduce_recovery.py')):",
        "    for _p in list(getattr(monitor, 'CurrentPathPrefixes', ()) or ()) + [_os.getcwd()]:",
        "        _cand = str(_p)",
        "        if _os.path.isfile(_os.path.join(_cand, 'reproduce_recovery.py')):",
        "            _bundle_dir = _cand",
        "            break",
        "if not _bundle_dir:",
        "    _bundle_dir = _os.getcwd()",
        "_os.environ['REPRO_BUNDLE_DIR'] = _bundle_dir",
        "_script = _os.path.join(_bundle_dir, 'reproduce_recovery.py')",
        "with open(_script, 'rb') as _f:",
        "    _src = _f.read()",
        "exec(compile(_src, _script, 'exec'), globals(), globals())",
        '"""',
        "quit",
    ])
    return "\n".join(lines) + "\n"


def _render_reproduce_recovery_py() -> str:
    """Return the recovery boot and outcome script for Renode's IronPython 2.7."""
    shared_checks = (SCRIPT_DIR / "success_checks.py").read_text(encoding="utf-8")
    stimulus_api = (SCRIPT_DIR / "stimulus.py").read_text(encoding="utf-8")
    boot_outcomes_src = (SCRIPT_DIR / "boot_outcomes.py").read_text(encoding="utf-8")
    notices_src = (SCRIPT_DIR / "script_notices.py").read_text(encoding="utf-8")
    return shared_checks + "\n" + stimulus_api + "\n" + boot_outcomes_src + "\n" + notices_src + '''

# Standalone Renode recovery boot and outcome evaluator (IronPython 2.7 compatible).

import base64
import binascii
import hashlib
import json
import os
import struct
import sys
import time as _time

from Antmicro.Renode.Peripherals.CPU import RegisterValue
from System import Array, Byte, Convert
from System.IO import File as NetFile

try:
    string_types = (basestring,)
except NameError:
    string_types = (str,)


_reproducer_notice_texts = set()
_reproducer_notice_lock = threading.RLock()


def record_notice(text):
    text = validate_notice_text(text)
    with _reproducer_notice_lock:
        if text in _reproducer_notice_texts:
            return
        line = 'NOTICE: ' + json.dumps(text, ensure_ascii=True)
        directory = os.environ.get('REPRO_BUNDLE_DIR') or os.getcwd()
        with open(os.path.join(directory, 'notices.log'), 'a') as stream:
            stream.write(line + '\\n')
        print(line)
        _reproducer_notice_texts.add(text)


def _as_int(val):
    if hasattr(val, 'RawValue'):
        return int(val.RawValue) & 0xFFFFFFFF
    try:
        return int(val) & 0xFFFFFFFF
    except Exception:
        return int(str(val), 0) & 0xFFFFFFFF


def _fmt_u32(val):
    return '0x{:08X}'.format(_as_int(val))


def _resolve_peripheral(m_ref, name):
    if not name:
        return None
    for cand in (name, 'sysbus.' + name):
        try:
            dev = m_ref[cand]
            if dev is not None:
                return dev
        except Exception:
            pass
    return None


def _subtract_bundle_ranges(base, size, exclusions):
    pieces = [(int(base), int(base) + int(size))]
    for ex_base, ex_size in exclusions:
        ex_start = int(ex_base)
        ex_end = ex_start + int(ex_size)
        next_pieces = []
        for start, end in pieces:
            if ex_end <= start or end <= ex_start:
                next_pieces.append((start, end))
                continue
            if start < ex_start:
                next_pieces.append((start, ex_start))
            if ex_end < end:
                next_pieces.append((ex_end, end))
        pieces = next_pieces
    return [(start, end - start) for start, end in pieces if end > start]


def _bundle_operation_in_progress(backend_dev, controller=None):
    """Whether the memory backend has a program or erase in progress (None: unknown).

    Probes what the sweep runtime probes: the data peripheral, its ``Nvm`` and
    the profile's separate controller.
    """
    candidates = [backend_dev]
    if backend_dev is not None:
        candidates.append(getattr(backend_dev, 'Nvm', None))
    candidates.append(controller)
    known = False
    for candidate in candidates:
        if candidate is None:
            continue
        probe = getattr(candidate, 'IsWriteInProgress', None)
        if callable(probe):
            known = True
            if bool(probe()):
                return True
        for attr in ('WriteInProgress', 'EraseInProgress'):
            if hasattr(candidate, attr):
                known = True
                if bool(getattr(candidate, attr)):
                    return True
    return False if known else None


def _reset_bundle_volatile_region(bus, vreg):
    """Write a volatile region's reset contents: zero, or its fill and image."""
    v_base = int(str(vreg['base']), 0)
    v_size = int(vreg['size'])
    if v_size <= 0:
        return
    reset_buf = Array.CreateInstance(Byte, v_size)
    fill = int(vreg.get('fill', 0) or 0) & 0xFF
    data_hex = str(vreg.get('fill_data') or '')[:2 * v_size]
    if fill:
        for byte_index in range(v_size):
            reset_buf[byte_index] = fill
    for byte_index in range(len(data_hex) // 2):
        reset_buf[byte_index] = int(data_hex[2 * byte_index:2 * byte_index + 2], 16)
    bus.WriteBytes(reset_buf, v_base)


def _reset_bundle_volatile_memory(bus, volatile_regions, retained_regions, reset_kind):
    """Reset every volatile range, then keep or refill the retained bytes.

    Retained bytes survive a warm reset, take their power-loss fill after a
    power loss, and read zero after power-on, as in the sweep runtime.
    """
    saved_retained = []
    if reset_kind == 'warm':
        for region in retained_regions:
            r_base = int(str(region['base']), 0)
            saved_retained.append((r_base, bus.ReadBytes(r_base, int(region['size']))))
    for vreg in volatile_regions:
        _reset_bundle_volatile_region(bus, vreg)
    if reset_kind == 'warm':
        for r_base, r_bytes in saved_retained:
            bus.WriteBytes(r_bytes, r_base)
        return
    for region in retained_regions:
        r_size = int(region['size'])
        r_fill = 0 if reset_kind == 'power_on' else int(region.get('fill', 0) or 0) & 0xFF
        fill_buf = Array.CreateInstance(Byte, r_size)
        if r_fill:
            for byte_index in range(r_size):
                fill_buf[byte_index] = r_fill
        bus.WriteBytes(fill_buf, int(str(region['base']), 0))


def _discover_bundle_volatile_regions(machine, rcfg, backend_dev, nvm_base, nvm_size):
    if not rcfg.get('volatile_regions_auto'):
        return []
    try:
        import clr
        from Antmicro.Renode.Peripherals.Memory import MappedMemory
        mapped = machine.GetPeripheralsOfType(clr.GetClrType(MappedMemory))
    except Exception as exc:
        raise RuntimeError('could not discover volatile mapped memory: {}'.format(exc))
    persistent_objects = []
    if backend_dev is not None:
        persistent_objects.append(backend_dev)
        for attr in ('Flash', 'BackingMemory', 'Nvm'):
            try:
                candidate = getattr(backend_dev, attr)
            except Exception:
                candidate = None
            if candidate is not None:
                persistent_objects.append(candidate)

    def same_peripheral(left, right):
        if left is right:
            return True
        try:
            return bool(left.Equals(right))
        except Exception:
            return False

    exclusions = [(int(nvm_base), int(nvm_size))]
    for region in rcfg.get('volatile_regions') or ():
        exclusions.append((int(str(region['base']), 0), int(region['size'])))
    for region in rcfg.get('volatile_auto_exclusions') or ():
        exclusions.append((int(str(region['base']), 0), int(region['size'])))
    mapped = list(mapped)
    for peripheral in mapped:
        if not any(
                same_peripheral(peripheral, persistent)
                for persistent in persistent_objects):
            continue
        try:
            registrations = machine.SystemBus.GetRegistrationPoints(peripheral)
        except Exception as exc:
            raise RuntimeError(
                'could not inspect persistent mapped memory registrations: {}'.format(exc)
            )
        for registration in registrations:
            address_range = getattr(registration, 'Range', None)
            if address_range is None:
                continue
            base = int(address_range.StartAddress)
            size = int(address_range.EndAddress) + 1 - base
            if size > 0:
                exclusions.append((base, size))

    discovered = []
    for peripheral in mapped:
        if any(
                same_peripheral(peripheral, persistent)
                for persistent in persistent_objects):
            continue
        try:
            name = str(machine.GetLocalName(peripheral))
            registrations = machine.SystemBus.GetRegistrationPoints(peripheral)
        except Exception as exc:
            raise RuntimeError('could not inspect mapped memory registrations: {}'.format(exc))
        for registration in registrations:
            address_range = getattr(registration, 'Range', None)
            if address_range is None:
                continue
            base = int(address_range.StartAddress)
            size = int(address_range.EndAddress) + 1 - base
            for piece_base, piece_size in _subtract_bundle_ranges(base, size, exclusions):
                exclusions.append((piece_base, piece_size))
                discovered.append({
                    'name': 'auto:{}@0x{:X}'.format(name, piece_base),
                    'base': piece_base,
                    'size': piece_size,
                    'source': 'auto',
                })
    discovered.sort(key=lambda item: (int(item['base']), int(item['size']), item['name']))
    return discovered


def _read_machine_virtual_s(m_ref):
    try:
        evt = getattr(m_ref, 'ElapsedVirtualTime', None)
        if evt is None:
            return 0.0
        te = getattr(evt, 'TimeElapsed', evt)
        us = getattr(te, 'TotalMicroseconds', None)
        if us is not None:
            return float(us) / 1000000.0
        sec = getattr(te, 'TotalSeconds', None)
        if sec is not None:
            return float(sec)
    except Exception:
        pass
    return 0.0


def _is_terminal_halt_pc(bus, pc_value):
    pc_addr = _as_int(pc_value) & ~1
    try:
        insn = _as_int(bus.ReadWord(pc_addr)) & 0xFFFF
    except Exception:
        return False
    if insn in (0xE7FE, 0xBF30, 0xBE00):
        return True
    if insn == 0xE7FD and pc_addr >= 2:
        try:
            prev_insn = _as_int(bus.ReadWord(pc_addr - 2)) & 0xFFFF
            if prev_insn == 0xBF30:
                return True
        except Exception:
            pass
    # Check 16-bit unconditional self-branch B . (0xE000..0xE7FF with imm11 == -2 -> 0xE7FE)
    # or 32-bit B.W . (0xF7FF 0xBFFE)
    if insn == 0xF7FF:
        try:
            insn2 = _as_int(bus.ReadWord(pc_addr + 2)) & 0xFFFF
            if insn2 == 0xBFFE:
                return True
        except Exception:
            pass
    return False


def _read_nvm_bytes(bus, backend_dev, backend_kind, nvm_base, start_addr, count):
    count = int(count)
    if count <= 0:
        return b''
    rel = int(start_addr) - int(nvm_base)
    try:
        if backend_kind == 'mram' and backend_dev is not None and rel >= 0:
            clr_arr = backend_dev.ReadBytes(rel, count)
            return bytes(bytearray(int(b) & 0xFF for b in clr_arr))
        if backend_kind == 'slow' and backend_dev is not None and hasattr(backend_dev, 'Nvm') and rel >= 0:
            clr_arr = backend_dev.Nvm.ReadBytes(rel, count)
            return bytes(bytearray(int(b) & 0xFF for b in clr_arr))
        if backend_dev is not None and hasattr(backend_dev, 'Flash') and rel >= 0:
            clr_arr = backend_dev.Flash.ReadBytes(rel, count)
            return bytes(bytearray(int(b) & 0xFF for b in clr_arr))
    except Exception:
        pass
    clr_arr = bus.ReadBytes(int(start_addr), count)
    return bytes(bytearray(int(b) & 0xFF for b in clr_arr))


def _resolve_slot_hash_extent(bus, backend_dev, backend_kind, nvm_base, slot_base, slot_size, erase_regions, page_size, raw_extent=None):
    # Returns (extent, source): MCUboot header in the slot, else the extent
    # recorded at export time (raw_extent), else slot minus last erase
    # sector, else the whole slot.  Same order as the sweep runtime.
    if isinstance(raw_extent, dict):
        raw_extent = (raw_extent.get('extent'), raw_extent.get('source'))
    slot_base = int(slot_base)
    slot_size = int(slot_size)
    if slot_size >= 32:
        hdr = _read_nvm_bytes(bus, backend_dev, backend_kind, nvm_base, slot_base, 32)
        if len(hdr) >= 32:
            ih_magic = struct.unpack_from('<I', hdr, 0)[0]
            if ih_magic == 0x96F3B83D:
                ih_hdr_size, ih_protect_tlv_size, ih_img_size = struct.unpack_from('<HHI', hdr, 8)
                unprot_off = int(ih_hdr_size) + int(ih_img_size) + int(ih_protect_tlv_size)
                if ih_hdr_size >= 32 and unprot_off + 4 <= slot_size:
                    tlv_hdr = _read_nvm_bytes(bus, backend_dev, backend_kind, nvm_base, slot_base + unprot_off, 4)
                    if len(tlv_hdr) == 4:
                        tlv_magic, tlv_tot = struct.unpack_from('<HH', tlv_hdr, 0)
                        if tlv_magic == 0x6907 and tlv_tot >= 4:
                            ext = unprot_off + int(tlv_tot)
                            if 0 < ext <= slot_size:
                                return ext, 'mcuboot_header'
    if raw_extent is not None and raw_extent[0] is not None and 0 < int(raw_extent[0]) <= slot_size:
        return int(raw_extent[0]), str(raw_extent[1])
    if slot_size > 0:
        slot_end = slot_base + slot_size
        last_addr = slot_end - 1
        for entry in erase_regions or ():
            r_base = int(entry['base'])
            r_size = int(entry['size'])
            sec_size = int(entry['sector_size'])
            r_end = r_base + r_size
            if r_base <= last_addr < r_end and sec_size > 0:
                sec_start = r_base + ((last_addr - r_base) // sec_size) * sec_size
                last_sec = min(sec_size, slot_end - max(slot_base, sec_start))
                if 0 < last_sec < slot_size:
                    return slot_size - last_sec, 'last_erase_sector'
        if page_size and 0 < int(page_size) < slot_size:
            return slot_size - int(page_size), 'last_erase_sector'
    return slot_size, 'slot'


def _slot_has_uncorrectable_words(backend_dev, nvm_base, start, end):
    target = backend_dev
    if not hasattr(target, 'UncorrectableWordsToString'):
        target = getattr(target, 'Nvm', None)
    if not hasattr(target, 'UncorrectableWordsToString'):
        return False
    width = int(getattr(target, 'WordSize', getattr(target, 'ProgramUnitSize', 8)) or 8)
    for line in str(target.UncorrectableWordsToString()).splitlines():
        offset, address = (int(item, 0) for item in line.split(':', 1))
        if address == offset:
            address += nvm_base
        if address < end and address + width > start:
            return True
    return False


def _live_marked_offsets(target, method_name, fallback_offsets):
    live_target = target
    if live_target is not None and not hasattr(live_target, method_name):
        live_target = getattr(live_target, 'Nvm', None)
    if live_target is None or not hasattr(live_target, method_name):
        return [int(offset) for offset in fallback_offsets or ()]
    offsets = []
    for line in str(getattr(live_target, method_name)()).splitlines():
        try:
            offset, _address = (int(item, 0) for item in line.split(':', 1))
            offsets.append(offset)
        except Exception:
            pass
    return sorted(set(offsets))


def _parse_uncorrectable_words_table(raw_text, bus_base=0):
    entries = []
    if not raw_text:
        return entries
    for raw_line in str(raw_text).splitlines():
        line = raw_line.strip()
        if not line or ':' not in line:
            continue
        parts = line.split(':', 1)
        try:
            offset = int(parts[0], 0)
            addr_val = int(parts[1], 0)
            if addr_val == offset and bus_base:
                addr_val = int(bus_base) + offset
            entries.append({
                'offset': offset,
                'address': _fmt_u32(addr_val),
                'address_int': addr_val,
            })
        except Exception:
            continue
    return entries


def _parse_uncorrectable_reads_table(raw_text, bus_base=0):
    entries = []
    if not raw_text:
        return entries
    for raw_line in str(raw_text).splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(':')
        if len(parts) < 6:
            continue
        try:
            word_offset = int(parts[1], 0)
            word_addr = int(parts[2], 0)
            access_addr = int(parts[3], 0)
            width = int(parts[4], 0)
            pc = int(parts[5], 0)
            if word_addr == word_offset and bus_base:
                word_addr = int(bus_base) + word_offset
            if access_addr < int(bus_base) and bus_base:
                access_addr = int(bus_base) + access_addr
            entries.append({
                'index': int(parts[0], 0),
                'word_offset': word_offset,
                'word_address': _fmt_u32(word_addr),
                'access_address': _fmt_u32(access_addr),
                'width': width,
                'pc': _fmt_u32(pc),
            })
        except Exception:
            continue
    return entries


def _snapshot_uncorrectable_addresses(target, bus_base=0, fallback_words=None):
    live_target = target
    if live_target is not None and not hasattr(live_target, 'UncorrectableWordsToString'):
        live_target = getattr(live_target, 'Nvm', None)
    if live_target is not None and hasattr(live_target, 'UncorrectableWordsToString'):
        try:
            raw_text = live_target.UncorrectableWordsToString()
        except Exception:
            raw_text = ''
        return [
            entry['address']
            for entry in _parse_uncorrectable_words_table(raw_text, bus_base=bus_base)
        ]
    return list(fallback_words or ())


def _collect_uncorrectable_read_observation(
    target, bus_base, boot_outcome, stop_reason, marked_at_fault
):
    live_target = target
    if live_target is not None and not hasattr(live_target, 'UncorrectableReadsToString'):
        live_target = getattr(live_target, 'Nvm', None)
    if (
        live_target is None
        or not hasattr(live_target, 'UncorrectableReadsToString')
        or not hasattr(live_target, 'UncorrectableReadCount')
    ):
        return False, None
    try:
        read_count = int(getattr(live_target, 'UncorrectableReadCount', 0) or 0)
    except Exception:
        read_count = 0
    try:
        raw_reads = live_target.UncorrectableReadsToString()
    except Exception:
        raw_reads = ''
    reads = _parse_uncorrectable_reads_table(raw_reads, bus_base=bus_base)
    remaining_words = _snapshot_uncorrectable_addresses(live_target, bus_base=bus_base)
    marked_list = list(marked_at_fault or ())
    if read_count <= 0 and not reads:
        return True, {
            'read_observed': False,
            'read_count': 0,
            'word_address': None,
            'word_addresses': [],
            'reads': [],
            'remaining_marked_words': remaining_words,
            'cleared_by_recovery': False,
        }
    word_addresses = []
    for entry in reads:
        waddr = entry.get('word_address')
        if waddr and waddr not in word_addresses:
            word_addresses.append(waddr)
    if not word_addresses:
        last_word = int(getattr(live_target, 'LastUncorrectableReadWordAddress', 0) or 0)
        if last_word:
            word_addresses.append(_fmt_u32(last_word))
        elif marked_list:
            word_addresses.append(marked_list[0])
    outcome_norm = str(boot_outcome or '').strip().lower()
    reason_norm = str(stop_reason or '').strip().lower()
    if outcome_norm == 'success':
        disposition = 'recovered'
    elif outcome_norm in ('hard_fault', 'bus_fault'):
        disposition = 'faulted'
    elif outcome_norm in ('no_boot', 'timeout') or any(
        tok in reason_norm for tok in ('stall', 'timeout', 'budget', 'no_progress', 'no_boot')
    ):
        disposition = 'stalled'
    else:
        disposition = 'failed'
    cleared_by_recovery = bool(
        word_addresses and all(addr not in remaining_words for addr in word_addresses)
    )
    return True, {
        'read_observed': True,
        'read_count': max(read_count, len(reads)),
        'word_address': word_addresses[0] if word_addresses else None,
        'word_addresses': word_addresses,
        'reads': [
            {
                'word_address': entry['word_address'],
                'access_address': entry['access_address'],
                'width': entry['width'],
                'pc': entry['pc'],
            }
            for entry in reads[:16]
        ],
        'outcome': disposition,
        'handled': disposition == 'recovered',
        'remaining_marked_words': remaining_words,
        'cleared_by_recovery': cleared_by_recovery,
    }


def _attach_uncorrectable_read_signals(
    signals_dict, target, bus_base, boot_outcome, stop_reason, marked_at_fault,
    torn_word_mode=None,
):
    marked_list = list(marked_at_fault or ())
    remaining = _snapshot_uncorrectable_addresses(target, bus_base=bus_base)
    if marked_list:
        signals_dict['uncorrectable_words_at_fault'] = marked_list
        signals_dict['uncorrectable_words_remaining'] = remaining
        if torn_word_mode:
            signals_dict['mram_torn_word_mode'] = torn_word_mode
    mark_regions = globals().get('uncorrectable_mark_regions')
    if not marked_list and remaining and mark_regions is not None:
        signals_dict['uncorrectable_words_remaining'] = remaining
    if mark_regions is not None and signals_dict.get('uncorrectable_words_remaining'):
        signals_dict['uncorrectable_marks'] = uncorrectable_mark_entries(
            signals_dict['uncorrectable_words_remaining'], mark_regions
        )
    logging_available, obs = _collect_uncorrectable_read_observation(
        target, bus_base, boot_outcome, stop_reason, marked_list
    )
    if obs is not None and (obs.get('read_observed') or marked_list):
        signals_dict['uncorrectable_read'] = obs
    return logging_available


class ProbeMemory(object):
    """CPU-independent reads and model metadata for bundle state probes."""
    def __init__(self, bus, backend_dev, backend_kind, nvm_base, nvm_size, pstate):
        self._bus = bus
        self._backend = backend_dev
        self._kind = backend_kind
        self._base = int(nvm_base)
        self._size = int(nvm_size)
        self._pstate = pstate

    def read_range(self, address, size):
        start = int(address)
        count = int(size)
        if count < 0:
            raise ValueError('probe read size must be non-negative')
        if start < self._base or start + count > self._base + self._size:
            raise ValueError('probe read extends beyond the selected memory peripheral')
        return _read_nvm_bytes(
            self._bus, self._backend, self._kind, self._base, start, count
        )

    def bus_read_range(self, address, size):
        count = int(size)
        if count < 0:
            raise ValueError('probe read size must be non-negative')
        return bytes(bytearray(self._bus.ReadBytes(int(address), count)))

    def _marked_words(self, method_name, fallback_offsets):
        target = self._backend
        if not hasattr(target, method_name):
            target = getattr(target, 'Nvm', None)
        entries = []
        can_report = target is not None and hasattr(target, method_name)
        if can_report:
            for line in str(getattr(target, method_name)()).splitlines():
                try:
                    offset, address = (int(item, 0) for item in line.split(':', 1))
                    if address == offset:
                        address += self._base
                    entries.append(address)
                except Exception:
                    pass
        if not can_report:
            entries = [self._base + int(offset) for offset in fallback_offsets or ()]
        return entries

    def _words_in_range(self, addresses, address, size):
        start = int(address)
        end = start + int(size)
        target = self._backend
        if target is None:
            target = getattr(self._backend, 'Nvm', None)
        width = int(getattr(target, 'WordSize', getattr(target, 'ProgramUnitSize', 8)) or 8)
        return [
            _fmt_u32(word) for word in sorted(set(addresses))
            if word < end and word + width > start
        ]

    def uncorrectable_words(self, address, size):
        words = self._marked_words(
            'UncorrectableWordsToString', self._pstate.get('uncorrectable_offsets')
        )
        return self._words_in_range(words, address, size)

    def torn_words(self, address, size):
        words = self._marked_words(
            'TornWordsToString', self._pstate.get('torn_word_offsets')
        )
        words.extend(
            self._marked_words(
                'UncorrectableWordsToString', self._pstate.get('uncorrectable_offsets')
            )
        )
        return self._words_in_range(words, address, size)


def _probe_memory_context(bus, backend_dev, backend_kind, nvm_base, nvm_size, pstate):
    probe_memory = ProbeMemory(
        bus, backend_dev, backend_kind, nvm_base, nvm_size, pstate
    )
    return {
        'probe_memory': probe_memory,
        'read_range': probe_memory.read_range,
        'raw_read_range': probe_memory.read_range,
        'bus_read_range': probe_memory.bus_read_range,
        'uncorrectable_words': probe_memory.uncorrectable_words,
        'raw_uncorrectable_words': probe_memory.uncorrectable_words,
        'torn_words': probe_memory.torn_words,
        'raw_torn_words': probe_memory.torn_words,
    }


def _enrich_probe_context_with_boot_role(context, boot_role, cycle):
    role = dict(boot_role or {})
    role.setdefault('phase', 'recovery')
    role.setdefault('generation', 1)
    role.setdefault('source', 'computed_source')
    role.setdefault('is_computed_source', True)
    role.setdefault('is_live_injection', False)
    role.setdefault('preceding_cut', None)
    role.setdefault('preceding_cuts', [])
    role.setdefault('cut', role.get('preceding_cut'))
    role.setdefault('reset_kind', 'power_on')
    role['cycle'] = int(cycle)
    if isinstance(role.get('preceding_cut'), dict):
        role['preceding_cut'] = dict(role['preceding_cut'])
        role['cut'] = dict(role['preceding_cut'])
    else:
        role['preceding_cut'] = None
        role['cut'] = None
    role['preceding_cuts'] = [
        dict(item) for item in (role.get('preceding_cuts') or ())
        if isinstance(item, dict)
    ]
    context['boot_role'] = role
    context.setdefault('phase', role['phase'])
    context.setdefault('boot_phase', role['phase'])
    context.setdefault('generation', int(role['generation']))
    context.setdefault('boot_generation', int(role['generation']))
    context.setdefault('source', role['source'])
    context.setdefault('boot_source', role['source'])
    context.setdefault('is_computed_source', bool(role['is_computed_source']))
    context.setdefault('is_live_injection', bool(role['is_live_injection']))
    context.setdefault('preceding_cut', role['preceding_cut'])
    context.setdefault('preceding_cuts', role['preceding_cuts'])
    context.setdefault('cut', role['preceding_cut'])
    context.setdefault('reset_kind', role['reset_kind'])
    context.setdefault('boot_reset_kind', role['reset_kind'])
    context.setdefault('cycle', int(role['cycle']))
    context.setdefault('boot_index', int(role['cycle']))
    context.setdefault('boot_previous_reset_kind', role['reset_kind'])
    if role['phase'] == 'recovery' and int(role['generation']) > 0:
        context.setdefault('recovery_state_generation', int(role['generation']))
        context.setdefault('phase2_cut', int(role['generation']))
    return context


def _standalone_symbol_addresses(bus, recovery_config, symbol, allow_numeric=True):
    text = str(symbol or '').strip()
    if not text:
        return []
    is_glob = False
    for ch in ('*', '?', '['):
        if ch in text:
            is_glob = True
            break
    if allow_numeric and not is_glob:
        try:
            return [int(text, 0) & ~1]
        except Exception:
            pass
    import fnmatch as _fnmatch
    for table_key in ('symbol_addresses', 'bootloader_symbol_addresses'):
        table = (recovery_config or {}).get(table_key) or {}
        if not table:
            continue
        found = set()
        if is_glob:
            for name, values in table.items():
                if _fnmatch.fnmatch(str(name), text):
                    if not isinstance(values, (list, tuple)):
                        values = [values]
                    for value in values:
                        try:
                            found.add(int(str(value), 0) & ~1)
                        except Exception:
                            pass
        else:
            values = table.get(text)
            if values is not None:
                if not isinstance(values, (list, tuple)):
                    values = [values]
                for value in values:
                    try:
                        found.add(int(str(value), 0) & ~1)
                    except Exception:
                        pass
        if found:
            return sorted(found)
    if not is_glob and bus is not None:
        try:
            return [int(bus.GetSymbolAddress(text)) & ~1]
        except Exception:
            pass
    return []


def _standalone_resolve_symbols(bus, recovery_config, pattern):
    _str_types = globals().get('string_types', (str,))
    if not isinstance(pattern, _str_types):
        raise ValueError('resolve_symbols: pattern must be a non-empty string')
    query = str(pattern).strip()
    if not query:
        raise ValueError('resolve_symbols: pattern must not be empty')
    return [
        int(addr)
        for addr in _standalone_symbol_addresses(
            bus, recovery_config, query, allow_numeric=False
        )
    ]


def _standalone_resolve_symbol(bus, recovery_config, name):
    _str_types = globals().get('string_types', (str,))
    if not isinstance(name, _str_types):
        raise ValueError('resolve_symbol: symbol name must be a non-empty string')
    query = str(name).strip()
    if not query:
        raise ValueError('resolve_symbol: symbol name must not be empty')
    addresses = [
        int(addr)
        for addr in _standalone_symbol_addresses(
            bus, recovery_config, query, allow_numeric=False
        )
    ]
    if not addresses:
        raise ValueError('symbol {!r} was not found'.format(query))
    if len(addresses) > 1:
        formatted = ', '.join('0x{:08X}'.format(int(addr)) for addr in addresses)
        raise ValueError(
            'symbol {!r} is ambiguous; matched {} addresses: {}'.format(
                query, len(addresses), formatted
            )
        )
    return int(addresses[0])


def _collect_probe_state(meta, cwd, bus, stage, boot_outcome, boot_slot, signals,
                         backend_dev=None, backend_kind='fast', nvm_base=0,
                         nvm_size=0, pstate=None, cycle=0, boot_role=None):
    # The profile's state probe, called as the sweep calls it: on the restored
    # state before the boot ('fault_snapshot') and after the boot ('post_boot').
    probe_rel = str((meta.get('result_checks') or {}).get('state_probe') or '')
    if not probe_rel:
        return None
    probe_path = os.path.join(cwd, 'checks', probe_rel)
    rcfg = meta['recovery_config']
    geometry = {}
    # Probes read the layout from the monitor variables the sweep defines.
    variables = [
        ('bootloader_entry', int(str(rcfg.get('bootloader_entry', '0')), 0)),
        ('sram_start', int(str(rcfg.get('sram_start', '0')), 0)),
        ('sram_end', int(str(rcfg.get('sram_end', '0')), 0)),
    ]
    for s_name, s_info in (rcfg.get('slots') or {}).items():
        geometry[str(s_name)] = {
            'base': int(str(s_info['base']), 0),
            'size': int(str(s_info['size']), 0),
        }
        variables.append(('slot_{}_base'.format(s_name), geometry[str(s_name)]['base']))
        variables.append(('slot_{}_size'.format(s_name), geometry[str(s_name)]['size']))
    for v_name, v_value in variables:
        monitor.Parse('${}=0x{:08X}'.format(v_name, v_value))
    context = {
        'boot_outcome': boot_outcome,
        'boot_slot': boot_slot,
        'fault_injected': True,
        'stage': stage,
        'slot_geometry': geometry,
        'config': dict(
            (meta.get('result_checks') or {}).get('state_probe_config') or {}
        ),
    }
    _enrich_probe_context_with_boot_role(context, boot_role, cycle)
    context.update(_probe_memory_context(
        bus, backend_dev, backend_kind, nvm_base, nvm_size, pstate or {}
    ))
    if signals is not None:
        context['signals'] = signals
    _probe_stim = globals().get('stimulus')
    if (
        'stimulus_status' not in context
        and _probe_stim is not None
        and hasattr(_probe_stim, 'status')
    ):
        try:
            context['stimulus_status'] = _probe_stim.status()
        except Exception:
            pass
    with open(probe_path, 'r') as pf:
        code = compile(pf.read(), probe_path, 'exec')
    probe_ns = {'__builtins__': __builtins__, '__file__': probe_path}
    exec(code, probe_ns)
    collect_fn = probe_ns.get('collect_state')
    if not callable(collect_fn):
        raise RuntimeError('state_probe must define callable collect_state(bus, monitor, context)')
    try:
        state = collect_fn(bus=bus, monitor=monitor, context=context)
    except TypeError:
        state = collect_fn(bus, monitor, context)
    if state is not None and not isinstance(state, dict):
        raise RuntimeError('state_probe collect_state must return dict or None')
    return state


def run_standalone_reproducer():
    cwd = os.environ.get('REPRO_BUNDLE_DIR') or os.getcwd()
    hooks_path = os.path.join(cwd, 'hooks')
    for _sp_entry in (cwd, hooks_path):
        if _sp_entry and os.path.isdir(_sp_entry) and _sp_entry not in sys.path:
            sys.path.insert(0, _sp_entry)
    meta_path = os.path.join(cwd, 'state', 'persistent_state.json')
    with open(meta_path, 'r') as f:
        meta = json.loads(f.read())

    pstate = meta['persistent_state']
    rcfg = meta['recovery_config']
    sc = rcfg['success_criteria']
    # Named regions for listing surviving marks; absent unless the profile
    # sets fault_sweep.report_uncorrectable_marks.
    globals()['uncorrectable_mark_regions'] = rcfg.get('uncorrectable_mark_regions')

    bin_rel = pstate.get('binary_file', 'state/persistent_state.bin')
    bin_path = os.path.join(cwd, bin_rel)
    if not os.path.isfile(bin_path):
        raise RuntimeError('Persistent state binary not found: ' + bin_path)

    clr_bytes = NetFile.ReadAllBytes(bin_path)
    py_raw = bytes(bytearray(int(b) & 0xFF for b in clr_bytes))
    actual_sha = hashlib.sha256(py_raw).hexdigest().lower()
    expected_sha = str(pstate.get('sha256') or '').strip().lower()
    if expected_sha and actual_sha != expected_sha:
        raise RuntimeError(
            'Persistent state binary SHA-256 mismatch: expected {}, got {}'.format(
                expected_sha, actual_sha
            )
        )

    m_ref = monitor.Machine
    bus = m_ref.SystemBus
    cpu_ref = m_ref['sysbus.cpu']
    monitor.Parse('machine Pause')

    def _apply_repro_machine_properties():
        props_map = rcfg.get('machine_properties')
        if not isinstance(props_map, dict) or not props_map:
            return
        for periph_name in sorted(props_map.keys()):
            prop_dict = props_map.get(periph_name)
            if not isinstance(prop_dict, dict):
                continue
            dev = _resolve_peripheral(m_ref, periph_name)
            if dev is None:
                raise RuntimeError(
                    'machine_properties: peripheral {!r} not found on machine'.format(
                        periph_name
                    )
                )
            for prop_path in sorted(prop_dict.keys()):
                val = prop_dict[prop_path]
                parts = [p for p in str(prop_path).split('.') if p]
                if not parts:
                    continue
                target = dev
                for seg in parts[:-1]:
                    target = getattr(target, seg)
                attr = parts[-1]
                if not hasattr(target, attr):
                    raise RuntimeError(
                        'machine_properties: peripheral {!r} has no property {!r}'.format(
                            periph_name, prop_path
                        )
                    )
                try:
                    setattr(target, attr, val)
                except Exception as first_exc:
                    coerced = val
                    try:
                        import System as _clr_sys
                        prop_info = target.GetType().GetProperty(attr)
                        if prop_info is not None:
                            prop_type = prop_info.PropertyType
                            if prop_type.IsEnum and not isinstance(val, bool):
                                coerced = _clr_sys.Enum.Parse(prop_type, str(val), True)
                            elif not isinstance(val, bool) or prop_type == _clr_sys.Boolean:
                                coerced = _clr_sys.Convert.ChangeType(val, prop_type)
                    except Exception:
                        pass
                    try:
                        setattr(target, attr, coerced)
                    except Exception as second_exc:
                        raise RuntimeError(
                            'machine_properties: failed to set {}.{}={!r}: {} ({})'.format(
                                periph_name, prop_path, val, second_exc, first_exc
                            )
                        )

    _apply_repro_machine_properties()

    sram_start = int(str(rcfg.get('sram_start', '0x20000000')), 0)
    sram_end = int(str(rcfg.get('sram_end', '0x20040000')), 0)
    marker_addr = int(str(sc.get('marker_address', '0')), 0)
    marker_value = int(str(sc.get('marker_value', '0')), 0)
    if marker_addr != 0 and sram_start <= marker_addr < sram_end:
        bus.WriteDoubleWord(marker_addr, 0)

    nvm_base = int(str(pstate.get('base_address', '0')), 0)
    nvm_size = int(pstate.get('size', len(py_raw)))
    backend_kind = str(pstate.get('backend_kind') or 'fast')
    flash_backend = str(pstate.get('flash_backend') or 'faultFlash')
    backend_dev = _resolve_peripheral(m_ref, flash_backend)
    volatile_regions = [dict(region) for region in rcfg.get('volatile_regions') or ()]
    volatile_regions.extend(_discover_bundle_volatile_regions(
        m_ref, rcfg, backend_dev, nvm_base, nvm_size
    ))
    retained_regions = [dict(region) for region in rcfg.get('retained_regions') or ()]
    # The reproduced boot follows the reset the report row recorded (the
    # power-loss cut unless it says otherwise). The same kind resets the RAM
    # and is what setup scripts and stimulus see.
    initial_reset_kind = str(rcfg.get('initial_reset_kind') or 'power_loss')
    _reset_bundle_volatile_memory(bus, volatile_regions, retained_regions, initial_reset_kind)
    boot_role = {
        'phase': 'recovery',
        'generation': 1,
        'source': 'computed_source',
        'is_computed_source': True,
        'is_live_injection': False,
        'preceding_cut': (meta.get('cuts') or [None])[-1],
        'preceding_cuts': list(meta.get('cuts') or ()),
        'cut': (meta.get('cuts') or [None])[-1],
        'reset_kind': initial_reset_kind,
        'cycle': 0,
    }

    def _install_stimulus_hook(symbol, callback):
        addresses = _standalone_symbol_addresses(bus, rcfg, symbol)
        if not addresses:
            raise RuntimeError(
                'stimulus idle/reset symbol not found: {}'.format(symbol)
            )
        tokens = []
        for address in addresses:
            def hook(cpu, hook_address, _callback=callback):
                _callback(cpu, hook_address)
            cpu_ref.AddHook(address, hook)
            tokens.append((cpu_ref, address, hook))
        return tokens

    def _remove_stimulus_hook(tokens):
        for hooked_cpu, address, callback in list(tokens or ()):
            try:
                hooked_cpu.RemoveHook(int(address), callback)
            except Exception:
                pass

    def _stimulus_symbol_value(value):
        addresses = _standalone_symbol_addresses(bus, rcfg, value)
        if len(addresses) != 1:
            raise RuntimeError(
                'stimulus pacing symbol {!r} resolved to {} addresses; '
                'expected exactly one'.format(value, len(addresses))
            )
        return _as_int(bus.ReadDoubleWord(addresses[0]))

    stimulus = StimulusAPI(
        peripheral_resolver=lambda value: (
            _resolve_peripheral(m_ref, value) if isinstance(value, string_types) else value
        ),
        hook_installer=_install_stimulus_hook,
        hook_remover=_remove_stimulus_hook,
        boot_index_provider=lambda: int(boot_role['cycle']),
        reset_kind_provider=lambda: str(boot_role['reset_kind']),
        symbol_value_reader=_stimulus_symbol_value,
        default_tick_counter=(rcfg.get('stimulus_tick_counter_symbol') or None),
        default_scheduler_gate=(rcfg.get('stimulus_scheduler_state_symbol') or None),
        time_provider=lambda: _read_machine_virtual_s(m_ref),
        operation_busy_provider=lambda: _bundle_operation_in_progress(
            backend_dev,
            (
                _resolve_peripheral(m_ref, rcfg.get('nvm_controller'))
                if rcfg.get('nvm_controller')
                else None
            ),
        ),
    )

    # Reload ELF and any base images for slow/scrubbed backends before applying persistent state
    if backend_kind == 'slow' or pstate.get('scrubbed_code_regions'):
        elf_path = os.path.join(cwd, rcfg['bootloader_elf'])
        if os.path.isfile(elf_path):
            monitor.Parse('sysbus LoadELF @{}'.format(elf_path))
        for _sname, img_info in (rcfg.get('images') or {}).items():
            img_p = os.path.join(cwd, img_info['file'])
            load_a = int(str(img_info['load_address']), 0)
            if os.path.isfile(img_p):
                monitor.Parse('sysbus LoadBinary @{} 0x{:08X}'.format(img_p, load_a))

    if pstate.get('scrubbed_code_regions'):
        # Splice locally built code regions from bus into clr_bytes before restoring backend
        scrub_set = []
        for sreg in pstate.get('scrubbed_code_regions') or ():
            s_off = int(sreg['offset'])
            s_len = int(sreg['size'])
            s_addr = nvm_base + s_off
            live_code = bus.ReadBytes(s_addr, s_len)
            Array.Copy(live_code, 0, clr_bytes, s_off, s_len)

    if backend_kind == 'mram' and backend_dev is not None:
        restore_raw = getattr(backend_dev, 'RestoreSnapshotRaw', None)
        if restore_raw is not None:
            restore_raw(clr_bytes)
        else:
            backend_dev.WriteBytes(0, clr_bytes, 0, clr_bytes.Length)
    elif backend_kind == 'slow' and backend_dev is not None and hasattr(backend_dev, 'Nvm'):
        restore_raw = getattr(backend_dev.Nvm, 'RestoreSnapshotRaw', None)
        if restore_raw is not None:
            restore_raw(clr_bytes)
        else:
            backend_dev.Nvm.WriteBytes(0, clr_bytes, 0, clr_bytes.Length)
    elif backend_kind == 'otp' and backend_dev is not None:
        test_restore = getattr(backend_dev, 'TestRestore', None)
        if test_restore is not None:
            test_restore(clr_bytes)
        else:
            backend_dev.WriteBytes(0, clr_bytes, 0, clr_bytes.Length)
    elif backend_dev is not None and hasattr(backend_dev, 'Flash'):
        backend_dev.Flash.WriteBytes(0, clr_bytes)
    else:
        bus.WriteBytes(clr_bytes, nvm_base)

    # Verify that the emulator's restored NVM state matches persistent_state.bin in every specified byte
    spec_regions = pstate.get('specified_regions')
    unspec_regions = pstate.get('unspecified_regions') or []
    if not spec_regions and not unspec_regions:
        spec_regions = [{'offset': 0, 'size': len(py_raw)}]
    specified_bytes_verified = 0
    for sreg in spec_regions or ():
        s_off = int(sreg.get('offset', 0))
        s_len = int(sreg.get('size', 0))
        if s_len <= 0:
            continue
        emu_span = _read_nvm_bytes(bus, backend_dev, backend_kind, nvm_base, nvm_base + s_off, s_len)
        exp_span = py_raw[s_off : s_off + s_len]
        if emu_span != exp_span:
            raise RuntimeError(
                'Emulator NVM state mismatch in specified region at offset 0x{:06X} (len {})'.format(
                    s_off, s_len
                )
            )
        specified_bytes_verified += s_len
    unspecified_bytes_count = sum(int(ureg.get('size', 0)) for ureg in unspec_regions)

    # Restore OTP or auxiliary persistent values
    pv_map = pstate.get('persistent_values') or {}
    otp_name = str(rcfg.get('otp_peripheral') or '')
    if otp_name and 'otp' in pv_map:
        otp_dev = _resolve_peripheral(m_ref, otp_name)
        if otp_dev is not None and hasattr(otp_dev, 'TestRestore'):
            otp_dev.TestRestore(Convert.FromBase64String(str(pv_map['otp'])))

    # Reset controller tracking & disarm faults
    rec_track_start = int(str(rcfg.get('recovery_tracking_start_address', '0')), 0)
    if backend_dev is not None:
        try:
            backend_dev.Reset()
        except Exception:
            pass
        for attr, val in (
            ('FaultAtWordWrite', 0),
            ('FaultAtPageErase', 0),
            ('TrackingStartAddress', rec_track_start),
        ):
            if hasattr(backend_dev, attr):
                try:
                    setattr(backend_dev, attr, val)
                except Exception:
                    pass
        if backend_kind == 'slow' and hasattr(backend_dev, 'Nvm'):
            for attr, val in (
                ('FaultAtWordWrite', 0),
                ('FaultAtPageErase', 0),
                ('TrackingStartAddress', rec_track_start),
            ):
                if hasattr(backend_dev.Nvm, attr):
                    try:
                        setattr(backend_dev.Nvm, attr, val)
                    except Exception:
                        pass

    # Restore MRAM uncorrectable / torn word marks AFTER controller Reset()
    mram_target = None
    if backend_dev is not None and hasattr(backend_dev, 'MarkWordUncorrectable'):
        mram_target = backend_dev
    elif backend_dev is not None and hasattr(getattr(backend_dev, 'Nvm', None), 'MarkWordUncorrectable'):
        mram_target = backend_dev.Nvm
    if mram_target is not None:
        if hasattr(mram_target, 'ClearUncorrectableWords'):
            mram_target.ClearUncorrectableWords()
        if hasattr(mram_target, 'TornWordMode') and pstate.get('mram_torn_word'):
            try:
                mram_target.TornWordMode = str(pstate['mram_torn_word'])
            except Exception:
                pass
        for off in pstate.get('uncorrectable_offsets') or ():
            mram_target.MarkWordUncorrectable(int(off))
        if hasattr(mram_target, 'ClearUncorrectableReadLog'):
            mram_target.ClearUncorrectableReadLog()
    cycle0_marked_at_fault = _snapshot_uncorrectable_addresses(
        mram_target, nvm_base, pstate.get('uncorrectable_words')
    )

    def resolve_symbols(pattern):
        return _standalone_resolve_symbols(bus, rcfg, pattern)

    def resolve_symbol(name):
        return _standalone_resolve_symbol(bus, rcfg, name)

    probe_helpers = _probe_memory_context(
        bus, backend_dev, backend_kind, nvm_base, nvm_size, pstate
    )
    globals().update(probe_helpers)
    globals().update({
        'stimulus': stimulus,
        'stimulus_api': stimulus,
        'resolve_symbol': resolve_symbol,
        'resolve_symbols': resolve_symbols,
        'boot_role': boot_role,
        'boot_index': 0,
        'boot_previous_reset_kind': initial_reset_kind,
        'setup_args': dict(rcfg.get('setup_args') or {}),
    })

    _apply_repro_machine_properties()
    setup_rel = str(rcfg.get('setup_script') or '').strip()
    setup_path = os.path.join(cwd, setup_rel) if setup_rel else ''
    stimulus.hold_delivery()
    try:
        for group_index, group in enumerate(rcfg.get('stimulus_frames') or ()):
            stimulus.queue_frames(
                str(group.get('peripheral') or ''),
                list(group.get('frames') or ()),
                boot_index=int(group.get('boot_index', 0)),
                idle_symbol=group.get('idle_symbol'),
                quiet_gap=int(group.get('quiet_gap', 1)),
                not_before_tick=group.get('not_before_tick'),
                handoff=group.get('handoff'),
                label='profile:recovery:{}'.format(group_index),
                delivery=group.get('delivery'),
                operation_symbol=group.get('operation_symbol'),
                after_operations=int(group.get('after_operations', 0) or 0),
            )
        if setup_rel:
            _repro_on_recovery = bool(rcfg.get('setup_on_recovery', True))
            _repro_phases = [
                str(p).strip().lower()
                for p in (rcfg.get('setup_phases') or ())
                if str(p).strip()
            ]
            _repro_role_phase = str(boot_role.get('phase') or 'recovery').strip().lower()
            _run_repro_setup = True
            if not _repro_on_recovery and _repro_role_phase == 'recovery':
                _run_repro_setup = False
            if _repro_phases and _repro_role_phase not in _repro_phases:
                _run_repro_setup = False
            if _run_repro_setup:
                _setup_dir = os.path.dirname(os.path.abspath(setup_path))
                for _sp_dir in (cwd, hooks_path, _setup_dir):
                    if _sp_dir and os.path.isdir(_sp_dir) and _sp_dir not in sys.path:
                        sys.path.insert(0, _sp_dir)
                if setup_path.lower().endswith('.py'):
                    setup_globals = dict(globals())
                    setup_globals.update({
                        '__name__': '__tardigrade_recovery_setup__',
                        '__file__': setup_path,
                        'monitor': monitor,
                        'machine': m_ref,
                        'bus': bus,
                        'resolve_symbol': resolve_symbol,
                        'resolve_symbols': resolve_symbols,
                        'repo_root': cwd,
                        'boot_role': boot_role,
                        'boot_phase': boot_role.get('phase'),
                        'boot_generation': boot_role.get('generation'),
                        'boot_source': boot_role.get('source'),
                        'boot_preceding_cut': boot_role.get('preceding_cut'),
                        'boot_preceding_cuts': boot_role.get('preceding_cuts'),
                        'boot_reset_kind': boot_role.get('reset_kind'),
                        'boot_cycle': boot_role.get('cycle'),
                        'setup_args': dict(rcfg.get('setup_args') or {}),
                    })
                    with open(setup_path, 'r') as setup_file:
                        exec(compile(setup_file.read(), setup_path, 'exec'), setup_globals, setup_globals)
                else:
                    monitor.Parse('include @' + setup_path)
    finally:
        stimulus.release_delivery()
    if setup_rel or rcfg.get('stimulus_frames'):
        while stimulus.pump(None) is not None:
            pass

    sticky_vtor = {'captured': False, 'value': 0, 'slot': None}
    sticky_pc = {'captured': False, 'value': 0, 'slot': None}
    reset_completion = {'observed': False}

    def _clear_sticky_after_reset():
        sticky_vtor.update(captured=False, value=0, slot=None)
        sticky_pc.update(captured=False, value=0, slot=None)

    firmware_reset_symbol = str(rcfg.get('firmware_reset_symbol') or '').strip()
    if firmware_reset_symbol:
        def _firmware_reset_requested(_cpu=None, _address=None):
            boot_role['reset_kind'] = 'firmware_requested'
            boot_role['cycle'] = stimulus.observe_reset('firmware_requested')
        _install_stimulus_hook(firmware_reset_symbol, _firmware_reset_requested)

    def _machine_reset_observed(_machine=None):
        if not stimulus.reset_pending:
            boot_role['cycle'] = stimulus.observe_reset('warm')
            boot_role['reset_kind'] = 'warm'
        _apply_repro_machine_properties()
        stimulus.after_machine_reset()
        reset_completion['observed'] = True
        _clear_sticky_after_reset()

    try:
        m_ref.MachineReset += _machine_reset_observed
    except Exception:
        pass

    probe_error = None
    fault_semantic_state = None
    try:
        fault_semantic_state = _collect_probe_state(
            meta, cwd, bus, 'fault_snapshot', 'power_loss_boundary', None, None,
            backend_dev, backend_kind, nvm_base, nvm_size, pstate,
            cycle=0, boot_role=boot_role
        )
    except Exception as probe_exc:
        probe_error = 'fault_snapshot: {}: {}'.format(type(probe_exc).__name__, probe_exc)

    # Apply register pre-writes and hash bypass patches
    for pw in rcfg.get('boot_register_pre_writes') or ():
        bus.WriteDoubleWord(int(str(pw['address']), 0), int(str(pw['value']), 0))

    for _sym, addr_str in (rcfg.get('hash_bypass_addrs') or {}).items():
        b_addr = int(str(addr_str), 0) & ~1
        if b_addr > 0:
            bus.WriteWord(b_addr, 0x2000)
            bus.WriteWord(b_addr + 2, 0x4770)

    # Prime bootloader entry vector (SP, PC, VTOR)
    boot_entry = int(str(rcfg.get('bootloader_entry', '0')), 0)
    init_sp = _as_int(bus.ReadDoubleWord(boot_entry))
    init_pc = _as_int(bus.ReadDoubleWord(boot_entry + 4))
    cpu_ref.SetRegisterUnsafe(13, RegisterValue.Create(init_sp, 32))
    cpu_ref.PC = RegisterValue.Create(init_pc, 32)
    bus.WriteDoubleWord(0xE000ED08, boot_entry)
    cpu_ref.IsHalted = False
    if firmware_reset_symbol:
        def _reset_entry_observed(_cpu=None, _address=None):
            if stimulus.reset_pending:
                stimulus.after_machine_reset()
                boot_role['cycle'] = int(stimulus.boot_index)
                boot_role['reset_kind'] = str(stimulus.previous_reset_kind)
                reset_completion['observed'] = True
                _clear_sticky_after_reset()
                globals().update({
                    'boot_index': int(boot_role['cycle']),
                    'boot_previous_reset_kind': boot_role['reset_kind'],
                })
        cpu_ref.AddHook(init_pc & ~1, _reset_entry_observed)

    slot_ranges = {}
    for s_name, s_info in (rcfg.get('slots') or {}).items():
        s_base = int(str(s_info['base']), 0)
        s_size = int(str(s_info['size']), 0)
        slot_ranges[str(s_name)] = (s_base, s_base + s_size)

    def _check_vtor(vtor_val):
        v = _as_int(vtor_val)
        if v != 0:
            for sn, (s_lo, s_hi) in slot_ranges.items():
                if s_lo <= v < s_hi:
                    sticky_vtor['captured'] = True
                    sticky_vtor['value'] = v
                    sticky_vtor['slot'] = sn
                    break

    def _check_pc(pc_val):
        p = _as_int(pc_val) & ~1
        for sn, (s_lo, s_hi) in slot_ranges.items():
            if s_lo <= p < s_hi:
                sticky_pc['captured'] = True
                sticky_pc['value'] = p
                sticky_pc['slot'] = sn
                break

    # Run recovery boot loop
    image_scoped_checks = has_image_scoped_checks(sc)
    terminal_after_reset = bool(sc.get('terminal_after_reset'))

    def _reset_gate_satisfied():
        return (
            not terminal_after_reset
            or bool(reset_completion.get('observed'))
        )

    time_slice_s = float(rcfg.get('phase2_time_slice_s', 0.02) or 0.02)
    time_slice_s = max(0.001, time_slice_s)
    slice_str = '{:.3f}'.format(time_slice_s)
    run_duration_s = float(rcfg.get('run_duration_s', 2.0) or 2.0)
    wall_timeout_s = max(10.0, float(rcfg.get('phase2_wall_timeout_s', 30.0) or 30.0))
    stall_timeout_s = float(rcfg.get('progress_stall_timeout_s', 5.0) or 5.0)
    settle_iters = int(rcfg.get('vtor_settle_iters', 0) or 0)

    eff_vtor_slot = str(sc.get('vtor_in_slot') or '').strip()
    eff_pc_slot = str(sc.get('pc_in_slot') or '').strip()
    vec_offset = int(str(sc.get('vector_table_offset', '0')), 0)

    page_size = int(rcfg.get('page_size', 4096) or 4096)
    erase_regions = rcfg.get('erase_regions') or []
    hash_extents = sc.get('image_hash_extents') or {}
    hash_evidence = {}
    poll_address_checks = bool(sc.get('memory_checks') or image_scoped_checks)
    if image_scoped_checks:
        max_iters = DEFAULT_BOOT_OBSERVATION_SLICES
    else:
        max_iters = max(20, int(max(0.1, run_duration_s) / time_slice_s) + 10)

    def evaluate_boot_checks(boot_slot):
        hash_ok = True
        matched_image = None
        booted_digest = None
        booted_extent = None
        image_policy_rejected = False
        if sc.get('image_hash'):
            hash_slot = str(sc.get('image_hash_slot') or '').strip()
            if not hash_slot or hash_slot == 'any':
                hash_slot = boot_slot
            if hash_slot == boot_slot and hash_slot in slot_ranges:
                hs_lo, hs_hi = slot_ranges[hash_slot]
                extent, extent_source = _resolve_slot_hash_extent(
                    bus, backend_dev, backend_kind, nvm_base,
                    hs_lo, hs_hi - hs_lo, erase_regions, page_size,
                    hash_extents.get(hash_slot),
                )
                contents = _read_nvm_bytes(bus, backend_dev, backend_kind, nvm_base, hs_lo, extent)
                digest = hashlib.sha256(contents).hexdigest()
                hash_evidence.update({
                    'image_hash_actual': digest,
                    'image_hash_slot': hash_slot,
                    'image_hash_extent': int(extent),
                    'image_hash_extent_source': extent_source,
                })
                booted_digest = digest
                booted_extent = extent
                allowed_hashes = sc.get('allowed_image_hashes') or []
                matched_image = match_allowed_image(digest, allowed_hashes)
                if allowed_hashes:
                    hash_ok = matched_image is not None
                    image_policy_rejected = not hash_ok
                elif sc.get('expected_exec_sha256'):
                    hash_ok = digest == sc['expected_exec_sha256'].lower()
                    image_policy_rejected = not hash_ok
        if image_scoped_checks and matched_image is None:
            hash_ok = False
        checks = evaluate_success_checks(
            sc, bus, _as_int, _fmt_u32, matched_image,
            int(str(rcfg.get('sram_start', '0')), 0),
            int(str(rcfg.get('sram_end', '0')), 0),
        )
        return hash_ok, matched_image, checks, booted_digest, booted_extent, image_policy_rejected

    def _current_uncorrectable_read_count():
        if mram_target is None:
            return 0
        try:
            return int(getattr(mram_target, 'UncorrectableReadCount', 0) or 0)
        except Exception:
            return 0

    _active_irq_begin_observer = [None]
    _irq_begin_hook_cpus = []

    def _dispatch_irq_begin(exc_idx):
        cb = _active_irq_begin_observer[0]
        if callable(cb):
            try:
                cb(exc_idx)
            except Exception:
                pass

    def _ensure_irq_begin_hook(c_ref):
        if c_ref is None or not hasattr(c_ref, 'AddHookAtInterruptBegin'):
            return False
        for existing in _irq_begin_hook_cpus:
            if existing is c_ref or existing == c_ref:
                return True
        try:
            try:
                from System import Action as _NetAction, UInt64 as _NetUInt64
                delegate = _NetAction[_NetUInt64](_dispatch_irq_begin)
            except Exception:
                delegate = _dispatch_irq_begin
            c_ref.AddHookAtInterruptBegin(delegate)
            _irq_begin_hook_cpus.append(c_ref)
            return True
        except Exception:
            return False

    def _resolve_nvic(mach):
        if mach is None:
            return None
        for nvic_name in ('sysbus.nvic', 'nvic'):
            try:
                return mach[nvic_name]
            except Exception:
                pass
        return None

    nvic_ref = _resolve_nvic(m_ref)
    allow_fault_after_success = bool(sc.get('allow_fault_after_success', False))

    def _criteria_hold_now(sticky_vtor_ref, sticky_pc_ref, vtor_val, pc_val, reset_gate_fn):
        if not reset_gate_fn():
            return False
        cur_vtor = sticky_vtor_ref['value'] if sticky_vtor_ref['captured'] else _as_int(vtor_val)
        cur_slot = None
        for sn, (s_lo, s_hi) in slot_ranges.items():
            if s_lo <= cur_vtor < s_hi:
                cur_slot = sn
                break
        if cur_slot is None and sticky_pc_ref['captured']:
            cur_slot = sticky_pc_ref['slot']
        if cur_slot is None and eff_pc_slot in slot_ranges:
            s_lo, s_hi = slot_ranges[eff_pc_slot]
            if s_lo <= (_as_int(pc_val) & ~1) < s_hi:
                cur_slot = eff_pc_slot
        if cur_slot is None:
            return False
        if cur_vtor % 128 != 0:
            return False
        v_ok = not bool(eff_vtor_slot)
        if eff_vtor_slot == 'any':
            if vec_offset > 0:
                v_ok = cur_slot in slot_ranges and cur_vtor == slot_ranges[cur_slot][0] + vec_offset
            else:
                v_ok = cur_slot is not None
        elif eff_vtor_slot in slot_ranges:
            s_lo, s_hi = slot_ranges[eff_vtor_slot]
            if vec_offset > 0:
                v_ok = (s_lo <= cur_vtor < s_hi) and (cur_vtor == s_lo + vec_offset)
            else:
                v_ok = (s_lo <= cur_vtor < s_hi)
        if not v_ok:
            return False
        p_ok = True
        if eff_pc_slot in slot_ranges:
            s_lo, s_hi = slot_ranges[eff_pc_slot]
            p_lo = s_lo + vec_offset
            p_norm = _as_int(pc_val) & ~1
            p_ok = (p_lo <= p_norm < s_hi) or (
                sticky_pc_ref['captured'] and sticky_pc_ref['slot'] == eff_pc_slot
            )
        if not p_ok:
            return False
        if marker_addr != 0:
            if _as_int(bus.ReadDoubleWord(marker_addr)) != marker_value:
                return False
        h_ok, _m_img, chk_res, _bd, _be, _ipr = evaluate_boot_checks(cur_slot)
        if (
            not h_ok
            or not chk_res['config_checks_ok']
            or not chk_res['bootloader_integrity_ok']
            or not chk_res['memory_checks_ok']
        ):
            return False
        app_cfg_now = sc.get('approved_image_running')
        if isinstance(app_cfg_now, dict):
            app_slot_now = str(app_cfg_now.get('slot') or 'exec').strip()
            if app_slot_now in slot_ranges:
                as_lo, as_hi = slot_ranges[app_slot_now]
                ext_now, _ = _resolve_slot_hash_extent(
                    bus, backend_dev, backend_kind, nvm_base,
                    as_lo, as_hi - as_lo, erase_regions, page_size,
                    hash_extents.get(app_slot_now),
                )
                slot_bytes_now = _read_nvm_bytes(
                    bus, backend_dev, backend_kind, nvm_base, as_lo, ext_now
                )
                actual_h_now = hashlib.sha256(slot_bytes_now).hexdigest().lower()
                if not any(
                    isinstance(e, dict)
                    and str(e.get('sha256') or '').strip().lower() == actual_h_now
                    for e in (app_cfg_now.get('images') or ())
                ):
                    return False
        return True

    def _make_fault_timing_tracker(
        sticky_vtor_ref,
        sticky_pc_ref,
        reset_gate_fn,
        check_vtor_fn,
        check_pc_fn,
        start_virt_s,
    ):
        state = {
            'checks_first_held': None,
            'fault_first_active': None,
            'uncorrectable_read_triggered_fault': False,
            'seen_uncorrectable_reads': _current_uncorrectable_read_count(),
            'interrupt_hook_installed': False,
            'current_iter': 0,
            'seq': 0,
            'evaluating': False,
        }

        def _next_seq():
            state['seq'] += 1
            return state['seq']

        def _now_insns():
            try:
                return int(getattr(cpu_ref, 'ExecutedInstructions', 0) or 0)
            except Exception:
                return 0

        def _now_emulated_s():
            return round(max(0.0, _read_machine_virtual_s(m_ref) - start_virt_s), 6)

        def _safe_criteria_hold(vtor_val, pc_val):
            if state['evaluating']:
                return False
            state['evaluating'] = True
            try:
                return _criteria_hold_now(
                    sticky_vtor_ref, sticky_pc_ref, vtor_val, pc_val, reset_gate_fn
                )
            except Exception:
                return False
            finally:
                state['evaluating'] = False

        def on_interrupt_begin(exc_idx):
            try:
                exc_num = int(exc_idx)
            except Exception:
                return
            if exc_num != 5 or nvic_ref is None:
                return
            try:
                raw_pending = nvic_ref.FindPendingInterrupt()
                if raw_pending is None:
                    return
                pending = int(raw_pending)
            except Exception:
                return
            if pending not in FAULT_EXCEPTION_NUMBERS:
                return
            try:
                cur_ipsr = _as_int(getattr(cpu_ref, 'XProgramStatusRegister', 0)) & 0x1FF
            except Exception:
                cur_ipsr = 0
            if cur_ipsr in FAULT_EXCEPTION_NUMBERS:
                return
            now_s = _now_emulated_s()
            now_insns = _now_insns()
            uncorr_now = _current_uncorrectable_read_count()
            uncorr_triggered = bool(uncorr_now > state['seen_uncorrectable_reads'])
            if uncorr_now > state['seen_uncorrectable_reads']:
                state['seen_uncorrectable_reads'] = uncorr_now
            if (
                reset_gate_fn()
                and state['checks_first_held'] is None
                and not uncorr_triggered
            ):
                pc_h = _as_int(cpu_ref.GetRegisterUnsafe(15))
                vtor_h = _as_int(bus.ReadDoubleWord(0xE000ED08))
                check_pc_fn(pc_h)
                check_vtor_fn(vtor_h)
                if _safe_criteria_hold(vtor_h, pc_h):
                    state['checks_first_held'] = {
                        'emulated_s': now_s,
                        'instructions': now_insns,
                        'iter': state['current_iter'],
                        'ipsr': cur_ipsr,
                        'source': 'pre_fault_entry',
                        'seq': _next_seq(),
                        'before_fault_entry': True,
                    }
            checks_held_at_entry = bool(
                state['checks_first_held'] is not None and not uncorr_triggered
            )
            state['fault_first_active'] = {
                'emulated_s': now_s,
                'instructions': now_insns,
                'iter': state['current_iter'],
                'exception': pending,
                'source': 'interrupt_begin',
                'seq': _next_seq(),
                'checks_held_at_entry': checks_held_at_entry,
                'uncorrectable_read_triggered': uncorr_triggered,
            }
            state['uncorrectable_read_triggered_fault'] = uncorr_triggered

        def record_slice(iter_idx, vtor_val, pc_val, ipsr_now):
            now_s = _now_emulated_s()
            now_insns = _now_insns()
            uncorr_now = _current_uncorrectable_read_count()
            if ipsr_now in FAULT_EXCEPTION_NUMBERS:
                if state['fault_first_active'] is None:
                    uncorr_triggered = bool(
                        uncorr_now > state['seen_uncorrectable_reads']
                    )
                    if uncorr_now > state['seen_uncorrectable_reads']:
                        state['seen_uncorrectable_reads'] = uncorr_now
                    checks_held_at_entry = bool(
                        state['checks_first_held'] is not None and not uncorr_triggered
                    )
                    state['fault_first_active'] = {
                        'emulated_s': now_s,
                        'instructions': now_insns,
                        'iter': int(iter_idx),
                        'exception': int(ipsr_now),
                        'source': 'slice_poll',
                        'seq': _next_seq(),
                        'checks_held_at_entry': checks_held_at_entry,
                        'uncorrectable_read_triggered': uncorr_triggered,
                    }
                    state['uncorrectable_read_triggered_fault'] = uncorr_triggered
            else:
                if state['fault_first_active'] is not None:
                    state['fault_first_active'] = None
                    state['uncorrectable_read_triggered_fault'] = False
                if uncorr_now > state['seen_uncorrectable_reads']:
                    state['seen_uncorrectable_reads'] = uncorr_now
                if state['checks_first_held'] is None:
                    if _safe_criteria_hold(vtor_val, pc_val):
                        state['checks_first_held'] = {
                            'emulated_s': now_s,
                            'instructions': now_insns,
                            'iter': int(iter_idx),
                            'ipsr': int(ipsr_now),
                            'source': 'slice_poll',
                            'seq': _next_seq(),
                        }

        def build_snapshot(current_ipsr_now):
            ipsr_val = int(current_ipsr_now)
            checks_rec = state['checks_first_held']
            fault_rec = state['fault_first_active']
            fault_active_now = ipsr_val in FAULT_EXCEPTION_NUMBERS
            uncorr_triggered = bool(state['uncorrectable_read_triggered_fault'])
            if not fault_active_now:
                checks_held_before_fault = None
            elif fault_rec is not None and fault_rec.get('uncorrectable_read_triggered'):
                checks_held_before_fault = False
                uncorr_triggered = True
            elif checks_rec is None:
                checks_held_before_fault = False
            elif checks_rec.get('ipsr', 0) in FAULT_EXCEPTION_NUMBERS:
                checks_held_before_fault = False
            elif fault_rec is None:
                uncorr_now = _current_uncorrectable_read_count()
                if uncorr_now > state['seen_uncorrectable_reads']:
                    checks_held_before_fault = False
                    uncorr_triggered = True
                else:
                    checks_held_before_fault = True
            else:
                c_key = (
                    float(checks_rec.get('emulated_s', 0.0)),
                    int(checks_rec.get('instructions', 0)),
                    int(checks_rec.get('seq', 0)),
                )
                f_key = (
                    float(fault_rec.get('emulated_s', 0.0)),
                    int(fault_rec.get('instructions', 0)),
                    int(fault_rec.get('seq', 0)),
                )
                checks_held_before_fault = bool(c_key < f_key)
            return {
                'checks_first_held': dict(checks_rec) if checks_rec is not None else None,
                'fault_first_active': dict(fault_rec) if fault_rec is not None else None,
                'checks_held_before_fault': checks_held_before_fault,
                'fault_exception_active_at_stop': fault_active_now,
                'uncorrectable_read_triggered_fault': uncorr_triggered,
                'interrupt_hook_installed': bool(state['interrupt_hook_installed']),
            }

        return {
            'state': state,
            'on_interrupt_begin': on_interrupt_begin,
            'record_slice': record_slice,
            'build_snapshot': build_snapshot,
        }

    def _make_repro_stimulus_early_stop(
        vtor_state,
        pc_state,
        reset_gate_fn,
        check_vtor_fn,
        check_pc_fn,
        boot_start_virt,
        settle_remaining_fn=None,
    ):
        raw_ses = rcfg.get('stimulus_early_stop')
        ses_cfg = raw_ses if isinstance(raw_ses, dict) else {}
        ses_mode = str(ses_cfg.get('mode', 'off') or 'off').strip().lower()
        try:
            ses_settle_s = max(0.0, float(ses_cfg.get('settle_s', 0.0) or 0.0))
        except Exception:
            ses_settle_s = 0.0
        ses_active = bool(
            ses_mode in ('slice', 'immediate')
            and hasattr(stimulus, 'has_pending')
        )
        configured_rt = None
        if ses_cfg.get('response_timeout_s') is not None:
            try:
                parsed_rt = float(ses_cfg.get('response_timeout_s'))
                if parsed_rt > 0.0:
                    configured_rt = parsed_rt
            except Exception:
                configured_rt = None
        total_budget_s = float(max_iters) * float(time_slice_s)
        if configured_rt is not None:
            resp_timeout_s = configured_rt
        elif ses_active:
            if total_budget_s > float(time_slice_s):
                resp_timeout_s = min(
                    total_budget_s - float(time_slice_s),
                    max(float(time_slice_s), 0.5 * total_budget_s),
                )
            else:
                resp_timeout_s = max(float(time_slice_s), 0.05)
        else:
            resp_timeout_s = None

        ses_state = {
            'mode': ses_mode if ses_active else 'off',
            'settle_s': round(ses_settle_s, 6) if ses_active else 0.0,
            'response_timeout_s': (
                round(resp_timeout_s, 6)
                if (ses_active and resp_timeout_s is not None)
                else None
            ),
            'triggered': False,
            'halted_mid_slice': False,
            'deferred_slices': 0,
            'completed_boot_index': None,
            'completed_at_emulated_s': None,
            'completed_at_virtual_s': None,
            'criteria_held_since_s': None,
            'deferred_stop_reason': None,
            'timed_out_frames': [],
            'stopped_at_iter': None,
            'stopped_at_emulated_s': None,
            'completed_event': None,
        }
        prev_obs = {'completion': None, 'queue': None, 'installed': False}

        def cpu_in_fault_or_lockup():
            try:
                if bool(getattr(cpu_ref, 'IsLockedUp', False)):
                    return True
            except Exception:
                pass
            try:
                pc_v = _as_int(cpu_ref.GetRegisterUnsafe(15))
                if (pc_v & ~1) == 0xEFFFFFFE:
                    return True
            except Exception:
                pass
            try:
                ipsr_v = _as_int(getattr(cpu_ref, 'XProgramStatusRegister', 0)) & 0x1FF
                if ipsr_v in FAULT_EXCEPTION_NUMBERS:
                    return True
            except Exception:
                pass
            return False

        def blocks_early_stop(cur_virt):
            if not ses_active:
                return False
            if cpu_in_fault_or_lockup():
                return False
            try:
                if hasattr(stimulus, 'expire_overdue_responses'):
                    expired = stimulus.expire_overdue_responses(
                        now_s=float(cur_virt),
                        default_timeout_s=resp_timeout_s,
                        criteria_held_since_s=ses_state.get('criteria_held_since_s'),
                    )
                    if expired:
                        ses_state['timed_out_frames'].extend(expired)
                if bool(stimulus.has_pending()):
                    ses_state['completed_at_emulated_s'] = None
                    return True
                if ses_settle_s > 0.0 and bool(stimulus.has_items_for_boot()):
                    if ses_state['completed_at_emulated_s'] is None:
                        ses_state['completed_at_emulated_s'] = float(cur_virt)
                    elapsed_settle = float(cur_virt) - float(
                        ses_state['completed_at_emulated_s']
                    )
                    return (elapsed_settle + 1e-9) < ses_settle_s
            except Exception:
                return False
            return False

        def note_deferred(cur_virt, reason_label):
            ses_state['deferred_slices'] += 1
            if ses_state.get('criteria_held_since_s') is None:
                ses_state['criteria_held_since_s'] = float(cur_virt)
            if ses_state.get('deferred_stop_reason') is None:
                ses_state['deferred_stop_reason'] = str(reason_label)

        def note_triggered(cur_iter, cur_virt):
            if not ses_active:
                return
            try:
                if bool(stimulus.is_complete_for_boot()):
                    ses_state['triggered'] = True
                    ses_state['stopped_at_iter'] = int(cur_iter)
                    rel_emulated = max(0.0, float(cur_virt) - float(boot_start_virt))
                    mid_v = ses_state.get('completed_at_virtual_s')
                    if ses_state.get('halted_mid_slice') and mid_v is not None:
                        rel_emulated = min(rel_emulated, float(mid_v))
                    ses_state['stopped_at_emulated_s'] = round(rel_emulated, 6)
            except Exception:
                pass

        def criteria_ready_mid_slice():
            if not reset_gate_fn():
                return False
            if cpu_in_fault_or_lockup():
                return False
            try:
                check_pc_fn(_as_int(cpu_ref.GetRegisterUnsafe(15)))
            except Exception:
                pass
            try:
                check_vtor_fn(_as_int(bus.ReadDoubleWord(0xE000ED08)))
            except Exception:
                pass
            def _cur_settle_remaining():
                if settle_remaining_fn is not None:
                    try:
                        return int(settle_remaining_fn())
                    except Exception:
                        pass
                return int(settle_iters)

            sample_slot = vtor_state['slot'] or pc_state['slot']
            if poll_address_checks:
                if not sample_slot:
                    return False
                if vtor_state['captured'] and _cur_settle_remaining() > 0:
                    return False
                try:
                    h_ok, _m, chk, _d, _e, _r = evaluate_boot_checks(sample_slot)
                    return bool(
                        h_ok
                        and chk.get('config_checks_ok')
                        and chk.get('bootloader_integrity_ok')
                        and chk.get('memory_checks_ok')
                    )
                except Exception:
                    return False
            if vtor_state['captured']:
                return _cur_settle_remaining() == 0
            if eff_pc_slot:
                return bool(pc_state['captured'] and pc_state.get('slot') == eff_pc_slot)
            return not bool(eff_vtor_slot)

        def on_complete(boot_idx, trigger_event):
            if (
                not ses_active
                or ses_mode != 'immediate'
                or ses_settle_s > 0.0
                or ses_state.get('halted_mid_slice')
                or cpu_in_fault_or_lockup()
            ):
                return
            if (
                isinstance(trigger_event, dict)
                and str(trigger_event.get('status') or '').strip().lower() == 'delivered'
            ):
                return
            if not criteria_ready_mid_slice():
                return
            ses_state['halted_mid_slice'] = True
            ses_state['completed_boot_index'] = int(boot_idx)
            ses_state['completed_at_virtual_s'] = round(
                max(0.0, _read_machine_virtual_s(m_ref) - float(boot_start_virt)), 6
            )
            ses_state['completed_event'] = (
                dict(trigger_event) if isinstance(trigger_event, dict) else None
            )
            try:
                cpu_ref.IsHalted = True
            except Exception:
                pass

        def on_queued(boot_idx, _frame_id):
            if not ses_state.get('halted_mid_slice'):
                return
            completed_boot = ses_state.get('completed_boot_index')
            if completed_boot is not None and int(boot_idx) != int(completed_boot):
                return
            ses_state['halted_mid_slice'] = False
            ses_state['completed_boot_index'] = None
            ses_state['completed_at_emulated_s'] = None
            ses_state['completed_at_virtual_s'] = None
            try:
                if not cpu_in_fault_or_lockup():
                    cpu_ref.IsHalted = False
            except Exception:
                pass

        def install():
            if ses_active and ses_mode == 'immediate' and ses_settle_s == 0.0:
                if hasattr(stimulus, 'set_completion_observer'):
                    prev_obs['completion'] = stimulus.set_completion_observer(on_complete)
                if hasattr(stimulus, 'set_queue_observer'):
                    prev_obs['queue'] = stimulus.set_queue_observer(on_queued)
                prev_obs['installed'] = True

        def uninstall():
            if prev_obs['installed']:
                if hasattr(stimulus, 'set_completion_observer'):
                    stimulus.set_completion_observer(prev_obs['completion'])
                if hasattr(stimulus, 'set_queue_observer'):
                    stimulus.set_queue_observer(prev_obs['queue'])
                prev_obs['installed'] = False

        def resume_if_mid_slice_halted():
            if ses_state.get('halted_mid_slice'):
                ses_state['halted_mid_slice'] = False
                ses_state['completed_boot_index'] = None
                ses_state['completed_at_virtual_s'] = None
                try:
                    if not cpu_in_fault_or_lockup():
                        cpu_ref.IsHalted = False
                except Exception:
                    pass

        def try_expire_on_stall(cur_virt, include_undelivered=False):
            if (
                ses_active
                and ses_state.get('criteria_held_since_s') is not None
                and hasattr(stimulus, 'expire_overdue_responses')
            ):
                expired = stimulus.expire_overdue_responses(
                    now_s=float(cur_virt),
                    default_timeout_s=0.0,
                    criteria_held_since_s=ses_state.get('criteria_held_since_s'),
                    force=True,
                    include_undelivered=bool(include_undelivered),
                )
                if expired:
                    ses_state['timed_out_frames'].extend(expired)
                if not blocks_early_stop(cur_virt):
                    return str(ses_state.get('deferred_stop_reason') or 'success_checks_held')
            return None

        return {
            'active': ses_active,
            'state': ses_state,
            'blocks': blocks_early_stop,
            'note_deferred': note_deferred,
            'note_triggered': note_triggered,
            'install': install,
            'uninstall': uninstall,
            'resume_if_mid_slice_halted': resume_if_mid_slice_halted,
            'try_expire_on_stall': try_expire_on_stall,
        }

    started_wall = _time.time()
    start_virt = _read_machine_virtual_s(m_ref)
    last_progress_virt = start_virt
    last_progress_wall = started_wall
    last_key = None
    last_pc_norm = None
    halt_hits = 0
    vtor_settle_remaining = settle_iters
    stop_reason = 'budget'
    exception_active = 0
    lockup_observed = False

    cycle0_ft = _make_fault_timing_tracker(
        sticky_vtor, sticky_pc, _reset_gate_satisfied, _check_vtor, _check_pc, start_virt
    )
    cycle0_ses = _make_repro_stimulus_early_stop(
        sticky_vtor,
        sticky_pc,
        _reset_gate_satisfied,
        _check_vtor,
        _check_pc,
        start_virt,
        settle_remaining_fn=lambda: vtor_settle_remaining,
    )
    _prev_irq_obs_c0 = _active_irq_begin_observer[0]
    if _ensure_irq_begin_hook(cpu_ref):
        _active_irq_begin_observer[0] = cycle0_ft['on_interrupt_begin']
        cycle0_ft['state']['interrupt_hook_installed'] = True
    cycle0_ses['install']()

    try:
        for _it in range(1, max_iters + 1):
            cycle0_ft['state']['current_iter'] = _it
            monitor.Parse('emulation RunFor "{}"'.format(slice_str))
            now_wall = _time.time()
            now_virt = _read_machine_virtual_s(m_ref)
            pc_now = _as_int(cpu_ref.GetRegisterUnsafe(15))
            vtor_now = _as_int(bus.ReadDoubleWord(0xE000ED08))
            _check_vtor(vtor_now)
            _check_pc(pc_now)

            ipsr = 0
            try:
                xpsr = _as_int(getattr(cpu_ref, 'XProgramStatusRegister', 0))
                ipsr = xpsr & 0x1FF
                if ipsr in FAULT_EXCEPTION_NUMBERS:
                    exception_active = ipsr
            except Exception:
                pass

            try:
                if bool(getattr(cpu_ref, 'IsLockedUp', False)) or (pc_now & ~1) == 0xEFFFFFFE:
                    lockup_observed = True
            except Exception:
                pass

            cycle0_ft['record_slice'](_it, vtor_now, pc_now, ipsr)
            c0_stim_pending = cycle0_ses['blocks'](now_virt)
            if c0_stim_pending:
                cycle0_ses['resume_if_mid_slice_halted']()

            pending_checks = False
            if poll_address_checks:
                if lockup_observed or exception_active in FAULT_EXCEPTION_NUMBERS:
                    stop_reason = 'fault_exception'
                    break
                sample_slot = sticky_vtor['slot'] or sticky_pc['slot']
                if sample_slot:
                    if not _reset_gate_satisfied():
                        pending_checks = True
                    elif sticky_vtor['captured'] and vtor_settle_remaining > 0:
                        vtor_settle_remaining -= 1
                        pending_checks = True
                    else:
                        hash_ok, _matched_image, checks, _bd, _be, _ipr = evaluate_boot_checks(sample_slot)
                        if not hash_ok or not checks['config_checks_ok'] or not checks['bootloader_integrity_ok']:
                            stop_reason = 'content_mismatch'
                            break
                        if checks['memory_checks_ok']:
                            if c0_stim_pending:
                                cycle0_ses['note_deferred'](now_virt, 'success_checks_held')
                            else:
                                cycle0_ses['note_triggered'](_it, now_virt)
                                stop_reason = 'success_checks_held'
                                break
                        else:
                            pending_checks = True
            else:
                if sticky_vtor['captured'] and _reset_gate_satisfied():
                    if c0_stim_pending:
                        cycle0_ses['note_deferred'](now_virt, 'vtor_captured')
                    elif vtor_settle_remaining > 0:
                        vtor_settle_remaining -= 1
                    else:
                        cycle0_ses['note_triggered'](_it, now_virt)
                        stop_reason = 'vtor_captured'
                        break

                if (
                    eff_pc_slot
                    and sticky_pc['captured']
                    and sticky_pc['slot'] == eff_pc_slot
                    and _reset_gate_satisfied()
                ):
                    if c0_stim_pending:
                        cycle0_ses['note_deferred'](now_virt, 'pc_captured')
                    else:
                        cycle0_ses['note_triggered'](_it, now_virt)
                        stop_reason = 'pc_captured'
                        break

                if lockup_observed or exception_active in FAULT_EXCEPTION_NUMBERS:
                    stop_reason = 'fault_exception'
                    break

            pc_norm = pc_now & ~1
            if (
                not pending_checks
                and not c0_stim_pending
                and last_pc_norm == pc_norm
                and _is_terminal_halt_pc(bus, pc_now)
            ):
                halt_hits += 1
                if halt_hits >= 2:
                    stop_reason = 'no_boot_terminal_loop'
                    break
            else:
                halt_hits = 0
            last_pc_norm = pc_norm

            try:
                insns = int(cpu_ref.ExecutedInstructions)
            except Exception:
                insns = 0
            w_cnt = int(getattr(backend_dev, 'TotalWordWrites', 0) or 0) if backend_dev is not None else 0
            e_cnt = int(getattr(backend_dev, 'TotalPageErases', 0) or 0) if backend_dev is not None else 0
            cur_key = (w_cnt, e_cnt, sticky_vtor['captured'], sticky_pc['captured'], pc_norm)
            if cycle0_ses['active']:
                try:
                    cur_key = cur_key + (
                        int(stimulus.event_count()),
                        int(stimulus.pending_count()),
                    )
                except Exception:
                    pass
            if pending_checks or last_key is None or cur_key != last_key:
                last_key = cur_key
                last_progress_virt = now_virt
                last_progress_wall = now_wall
            elif stall_timeout_s > 0 and (now_virt - last_progress_virt) >= max(0.05, stall_timeout_s):
                _stall_release = cycle0_ses['try_expire_on_stall'](now_virt) if c0_stim_pending else None
                if _stall_release is not None:
                    cycle0_ses['note_triggered'](_it, now_virt)
                    stop_reason = _stall_release
                    break
                stop_reason = 'no_boot_stall'
                break

            if (now_wall - started_wall) >= wall_timeout_s:
                stop_reason = 'wall_timeout'
                break
            cycle0_ses['resume_if_mid_slice_halted']()
        if stop_reason == 'budget' and cycle0_ses['active'] and cycle0_ses['blocks'](now_virt):
            _budget_release = cycle0_ses['try_expire_on_stall'](now_virt, include_undelivered=True)
            if _budget_release is not None:
                cycle0_ses['note_triggered'](_it, now_virt)
                stop_reason = _budget_release
    finally:
        cycle0_ses['uninstall']()
        _active_irq_begin_observer[0] = _prev_irq_obs_c0

    # Evaluate outcome
    final_vtor = _as_int(bus.ReadDoubleWord(0xE000ED08))
    final_pc = _as_int(cpu_ref.GetRegisterUnsafe(15))
    actual_vtor = sticky_vtor['value'] if sticky_vtor['captured'] else final_vtor
    vtor_aligned = (actual_vtor % 128 == 0)
    no_boot_without_vtor = stop_reason.startswith('no_boot') and not sticky_vtor['captured']

    boot_slot = None
    for sn, (s_lo, s_hi) in slot_ranges.items():
        if s_lo <= actual_vtor < s_hi:
            boot_slot = sn
            break
    if boot_slot is None and sticky_pc['captured'] and not no_boot_without_vtor:
        boot_slot = sticky_pc['slot']
    if boot_slot is None and eff_pc_slot in slot_ranges and not no_boot_without_vtor:
        s_lo, s_hi = slot_ranges[eff_pc_slot]
        if s_lo <= (final_pc & ~1) < s_hi:
            boot_slot = eff_pc_slot
    execution_observed = boot_slot is not None

    vtor_ok = not bool(eff_vtor_slot)
    if eff_vtor_slot == 'any':
        if vec_offset > 0:
            if boot_slot in slot_ranges:
                vtor_ok = (actual_vtor == slot_ranges[boot_slot][0] + vec_offset)
            else:
                vtor_ok = False
        else:
            vtor_ok = (boot_slot is not None)
    elif eff_vtor_slot in slot_ranges:
        s_lo, s_hi = slot_ranges[eff_vtor_slot]
        if vec_offset > 0:
            vtor_ok = (s_lo <= actual_vtor < s_hi) and (actual_vtor == s_lo + vec_offset)
        else:
            vtor_ok = (s_lo <= actual_vtor < s_hi)

    pc_ok = True
    if eff_pc_slot in slot_ranges:
        s_lo, s_hi = slot_ranges[eff_pc_slot]
        pc_lo = s_lo + vec_offset
        pc_norm = final_pc & ~1
        pc_ok = (pc_lo <= pc_norm < s_hi) or (
            sticky_pc['captured'] and sticky_pc['slot'] == eff_pc_slot and not no_boot_without_vtor
        )

    marker_ok = True
    marker_addr_ok = True
    actual_marker = 0
    if marker_addr != 0:
        actual_marker = _as_int(bus.ReadDoubleWord(marker_addr))
        marker_addr_ok = (actual_marker == marker_value)
        marker_ok = marker_addr_ok

    allowed_list = sc.get('allowed_image_hashes') or []
    (
        hash_ok,
        matched_image,
        check_results,
        booted_digest,
        booted_extent,
        image_policy_rejected,
    ) = evaluate_boot_checks(boot_slot)

    approved_cfg = sc.get('approved_image_running')
    approved_failed_part = None
    if isinstance(approved_cfg, dict):
        app_slot = str(approved_cfg.get('slot') or 'exec').strip()
        if app_slot in slot_ranges:
            as_lo, as_hi = slot_ranges[app_slot]
            ext, ext_source = _resolve_slot_hash_extent(
                bus, backend_dev, backend_kind, nvm_base, as_lo, as_hi - as_lo, erase_regions, page_size,
                hash_extents.get(app_slot),
            )
            slot_data = _read_nvm_bytes(bus, backend_dev, nvm_base if False else backend_kind, nvm_base, as_lo, ext)
            actual_hash = hashlib.sha256(slot_data).hexdigest().lower()
            if not hash_evidence:
                hash_evidence.update({
                    'image_hash_actual': actual_hash,
                    'image_hash_slot': app_slot,
                    'image_hash_extent': int(ext),
                    'image_hash_extent_source': ext_source,
                })
            app_images = approved_cfg.get('images') or []
            digest_ok = False
            for entry in app_images:
                if isinstance(entry, dict) and str(entry.get('sha256') or '').strip().lower() == actual_hash:
                    digest_ok = True
                    break
            if not digest_ok:
                approved_failed_part = 'digest'
                marker_ok = False
                if app_slot == boot_slot and booted_digest is None:
                    booted_digest = actual_hash

    failed_mem_checks = []
    unmet_mem_checks = []
    for check in check_results['memory_checks']:
        if not check['ok']:
            failure = dict(check)
            idx = check.get('index')
            addr_str = check.get('address') or 'unknown'
            op_str = str(check.get('op') or 'eq')
            if check.get('error'):
                summary = 'memory_check[{}] @ {}: {}'.format(idx, addr_str, check.get('error'))
            elif op_str == 'nonzero':
                summary = 'memory_check[{}] @ {}: actual {} ({}) is zero (expected nonzero)'.format(
                    idx, addr_str, check.get('actual_hex', check.get('actual')), check.get('actual')
                )
            else:
                summary = 'memory_check[{}] @ {}: actual {} ({}) does not satisfy {} {}'.format(
                    idx, addr_str, check.get('actual_hex', check.get('actual')), check.get('actual'),
                    op_str, check.get('expected')
                )
            check_image = check.get('image') or matched_image
            if check_image is not None:
                failure['image'] = check_image
                summary = 'image {}: {}'.format(check_image, summary)
            failure['summary'] = summary
            failed_mem_checks.append(failure)
            unmet_mem_checks.append(summary)

    cycle0_fault_timing = cycle0_ft['build_snapshot'](exception_active)
    cycle0_checks_held_before_fault = bool(
        cycle0_fault_timing.get('checks_held_before_fault') is True
        and not cycle0_fault_timing.get('uncorrectable_read_triggered_fault')
    )
    cycle0_expectations_met = bool(
        execution_observed
        and vtor_aligned
        and pc_ok
        and vtor_ok
        and marker_ok
        and hash_ok
        and approved_failed_part is None
        and check_results['config_checks_ok']
        and check_results['bootloader_integrity_ok']
        and check_results['memory_checks_ok']
    )
    cycle0_suppress_post_success_fault = bool(
        allow_fault_after_success
        and cycle0_checks_held_before_fault
        and not lockup_observed
        and cycle0_expectations_met
    )
    cycle0_fault_fatal = bool(
        exception_active in FAULT_EXCEPTION_NUMBERS
        and not cycle0_suppress_post_success_fault
    )

    if approved_failed_part == 'digest':
        observed_outcome = 'wrong_image'
    elif cycle0_fault_fatal and exception_active == 5:
        observed_outcome = 'bus_fault'
    elif (cycle0_fault_fatal and exception_active in (3, 4, 6)) or lockup_observed:
        observed_outcome = 'hard_fault'
    elif stop_reason == 'wall_timeout':
        observed_outcome = 'timeout'
    elif not execution_observed:
        observed_outcome = 'no_boot'
    elif not vtor_aligned:
        observed_outcome = 'misaligned_vtor'
    elif not pc_ok:
        observed_outcome = 'wrong_pc'
    elif (not vtor_ok or not marker_ok or not hash_ok
          or not check_results['config_checks_ok'] or not check_results['bootloader_integrity_ok']):
        observed_outcome = 'wrong_image'
    elif not check_results['memory_checks_ok']:
        observed_outcome = 'memory_checks_unmet'
    else:
        observed_outcome = 'success'

    previous_image_evidence = None
    failure_reason = None
    if observed_outcome == 'wrong_image':
        previous_hash = (sc.get('image_digests') or {}).get(sc.get('previous_image') or 'exec')
        if not previous_hash or not booted_digest:
            previous_image_evidence = 'unavailable'
        elif booted_digest != previous_hash:
            previous_image_evidence = 'different'
        else:
            slot_base, slot_end = slot_ranges[boot_slot]
            if _slot_has_uncorrectable_words(backend_dev, nvm_base, slot_base, slot_end):
                previous_image_evidence = 'unavailable'
            else:
                previous_image_evidence = 'matched'
                reset_offset_ok = True
                max_reset_offset = sc.get('max_reset_vector_offset')
                if max_reset_offset is not None:
                    reset_offset = _as_int(bus.ReadDoubleWord(actual_vtor + 4)) - slot_base
                    reset_offset_ok = 0 <= reset_offset <= max_reset_offset
                if (
                    vtor_ok
                    and image_policy_rejected
                    and marker_addr_ok
                    and check_results['config_checks_ok']
                    and check_results['bootloader_integrity_ok']
                    and approved_failed_part is None
                    and (allowed_list or not sc.get('anti_rollback'))
                    and reset_offset_ok
                    and slot_base + vec_offset <= (final_pc & ~1) < slot_base + booted_extent
                ):
                    observed_outcome = 'previous_image'
                    failure_reason = (
                        "The previous image booted intact. Include it in the profile's "
                        'allowed images (success_criteria.allowed_images) to accept it.'
                    )

    expected_outcome = str(meta.get('expected_outcome') or 'success')
    report_outcome = str(meta.get('report_outcome') or observed_outcome)

    result_payload = {
        'profile': meta.get('profile'),
        'point_name': meta.get('point_name'),
        'observed_outcome': observed_outcome,
        'boot_outcome': observed_outcome,
        'final_boot_outcome': observed_outcome,
        'expected_outcome': expected_outcome,
        'report_outcome': report_outcome,
        'matches_report': (observed_outcome == report_outcome),
        'boot_slot': boot_slot,
        'stop_reason': stop_reason,
        'emulated_s': round(max(0.0, _read_machine_virtual_s(m_ref) - start_virt), 6),
        'vtor': _fmt_u32(actual_vtor),
        'pc': _fmt_u32(final_pc),
        'marker_actual': _fmt_u32(actual_marker) if marker_addr != 0 else None,
        'state_identity': pstate.get('state_identity'),
        'state_sha256': actual_sha,
        'specified_bytes_verified': specified_bytes_verified,
        'unspecified_bytes': unspecified_bytes_count,
        'uncorrectable_words': pstate.get('uncorrectable_words') or [],
        'resolved_volatile_regions': volatile_regions,
        'matched_image': matched_image,
        'matched_allowed_image': matched_image,
        'image_hash_actual': hash_evidence.get('image_hash_actual'),
        'image_hash_slot': hash_evidence.get('image_hash_slot'),
        'image_hash_extent': hash_evidence.get('image_hash_extent'),
        'image_hash_extent_source': hash_evidence.get('image_hash_extent_source'),
        'success_checks': check_results,
        'failed_memory_checks': failed_mem_checks,
        'unmet_memory_checks': unmet_mem_checks,
        'memory_checks_failure_reason': '; '.join(unmet_mem_checks) if unmet_mem_checks else None,
    }
    # What the bundle's checker reads: the signals a sweep row also carries
    # and the state the profile's probe reports after this boot.
    check_signals = {}
    if check_results.get('requested'):
        check_signals['success_checks'] = check_results
    if matched_image is not None:
        check_signals['matched_image'] = matched_image
        check_signals['matched_allowed_image'] = matched_image
    if cycle0_ses['active'] and (
        cycle0_ses['state'].get('triggered')
        or cycle0_ses['state'].get('halted_mid_slice')
        or int(cycle0_ses['state'].get('deferred_slices', 0)) > 0
        or bool(cycle0_ses['state'].get('timed_out_frames'))
    ):
        check_signals['stimulus_early_stop'] = dict(cycle0_ses['state'])
    check_signals['recovery_execution'] = {
        'ipsr': int(exception_active),
        'fault_exception_active': bool(exception_active in FAULT_EXCEPTION_NUMBERS),
        'lockup_observed': bool(lockup_observed),
        'allow_fault_after_success': bool(allow_fault_after_success),
        'checks_held_before_fault': bool(
            cycle0_checks_held_before_fault and cycle0_expectations_met
        ),
        'post_success_fault_suppressed': bool(
            exception_active in FAULT_EXCEPTION_NUMBERS and cycle0_suppress_post_success_fault
        ),
        'fault_timing': dict(cycle0_fault_timing),
    }
    cycle0_read_logging_available = _attach_uncorrectable_read_signals(
        check_signals,
        mram_target,
        nvm_base,
        observed_outcome,
        stop_reason,
        cycle0_marked_at_fault,
        torn_word_mode=pstate.get('mram_torn_word'),
    )
    result_payload['signals'] = check_signals
    result_payload['uncorrectable_read_logging_available'] = bool(cycle0_read_logging_available)
    try:
        probe_state = _collect_probe_state(
            meta, cwd, bus, 'post_boot', observed_outcome, boot_slot, check_signals,
            backend_dev, backend_kind, nvm_base, nvm_size, pstate,
            cycle=0, boot_role=boot_role
        )
        if probe_state is not None:
            result_payload['semantic_state'] = probe_state
    except Exception as probe_exc:
        probe_error = 'post_boot: {}: {}'.format(type(probe_exc).__name__, probe_exc)
    if fault_semantic_state is not None:
        result_payload['fault_semantic_state'] = fault_semantic_state
    stimulus_events = stimulus.report()
    if stimulus_events:
        result_payload['stimulus'] = stimulus_events
    _repro_stim_status_all = (
        stimulus.status('all') if hasattr(stimulus, 'status') else None
    )
    if isinstance(_repro_stim_status_all, dict) and (
        _repro_stim_status_all.get('has_stimulus')
        or _repro_stim_status_all.get('sessions')
    ):
        result_payload['stimulus_status'] = _repro_stim_status_all
    _repro_c0_stim_status = (
        stimulus.status(boot_index=0) if hasattr(stimulus, 'status') else None
    )
    first_cycle_events, first_event_start, first_event_end = stimulus.drain_report()
    _cycle0_rec = {
        'cycle': 0,
        'boot_outcome': observed_outcome,
        'boot_slot': boot_slot,
        'stop_reason': stop_reason,
        'success_checks': check_results,
        'failed_memory_checks': failed_mem_checks,
        'signals': dict(check_signals),
        'semantic_state': result_payload.get('semantic_state'),
        'stimulus': first_cycle_events,
        'stimulus_event_bounds': {
            'start': first_event_start, 'end': first_event_end,
        },
        'reset_kind': str(boot_role.get('reset_kind') or 'power_on'),
    }
    if isinstance(_repro_c0_stim_status, dict) and (
        _repro_c0_stim_status.get('has_stimulus')
        or _repro_c0_stim_status.get('sessions')
    ):
        _cycle0_rec['stimulus_status'] = _repro_c0_stim_status
    cycle_records = [_cycle0_rec]

    def _run_boot_cycle_hook(next_cycle_index):
        hook_rel = str(rcfg.get('boot_cycle_hook') or '').strip()
        if not hook_rel:
            return
        hook_path = os.path.join(cwd, hook_rel)
        hook_globals = dict(globals())
        hook_globals.update(probe_helpers)
        hook_globals.update({
            '__name__': '__tardigrade_boot_cycle_hook__',
            '__file__': hook_path,
            'monitor': monitor,
            'bus': bus,
            'cycle_records': cycle_records,
            'previous_record': cycle_records[-1],
            'next_cycle_index': int(next_cycle_index),
            'success_vtor_slot': eff_vtor_slot,
            'stimulus': stimulus,
            'stimulus_api': stimulus,
            'resolve_symbol': resolve_symbol,
            'resolve_symbols': resolve_symbols,
            'boot_index': int(stimulus.boot_index),
            'boot_previous_reset_kind': cycle_records[-1].get('reset_kind'),
            'boot_role': boot_role,
            'boot_phase': boot_role.get('phase'),
            'boot_generation': boot_role.get('generation'),
            'boot_source': boot_role.get('source'),
            'boot_preceding_cut': boot_role.get('preceding_cut'),
            'boot_preceding_cuts': boot_role.get('preceding_cuts'),
            'boot_reset_kind': boot_role.get('reset_kind'),
            'boot_cycle': boot_role.get('cycle'),
            'setup_args': dict(rcfg.get('setup_args') or {}),
        })
        if hook_path.lower().endswith('.py'):
            with open(hook_path, 'r') as hook_file:
                exec(compile(hook_file.read(), hook_path, 'exec'), hook_globals, hook_globals)
        else:
            monitor.Parse('include @' + hook_path)

    def _followup_cycle(cycle_index):
        live_uncorrectable_offsets = _live_marked_offsets(
            mram_target,
            'UncorrectableWordsToString',
            pstate.get('uncorrectable_offsets'),
        )
        stimulus.begin_machine_reset()
        boot_role.update({
            'cycle': int(cycle_index),
            'reset_kind': 'warm',
        })
        globals().update({
            'boot_role': boot_role,
            'boot_index': int(cycle_index),
            'boot_previous_reset_kind': 'warm',
        })
        _run_boot_cycle_hook(cycle_index)
        stimulus.hold_delivery()
        try:
            monitor.Parse('machine Reset')
            monitor.Parse('machine Pause')
            _apply_repro_machine_properties()
            _reset_bundle_volatile_memory(bus, volatile_regions, retained_regions, 'warm')
            if marker_addr != 0 and sram_start <= marker_addr < sram_end:
                bus.WriteDoubleWord(marker_addr, 0)
            if mram_target is not None:
                if hasattr(mram_target, 'ClearUncorrectableWords'):
                    mram_target.ClearUncorrectableWords()
                for marked_offset in live_uncorrectable_offsets:
                    mram_target.MarkWordUncorrectable(int(marked_offset))
                if hasattr(mram_target, 'ClearUncorrectableReadLog'):
                    mram_target.ClearUncorrectableReadLog()
        finally:
            stimulus.release_delivery()
        cycle_marked_at_fault = _snapshot_uncorrectable_addresses(
            mram_target,
            nvm_base,
            [_fmt_u32(nvm_base + int(off)) for off in live_uncorrectable_offsets]
            if live_uncorrectable_offsets
            else pstate.get('uncorrectable_words'),
        )

        next_sp = _as_int(bus.ReadDoubleWord(boot_entry))
        next_pc = _as_int(bus.ReadDoubleWord(boot_entry + 4))
        cpu_ref.SetRegisterUnsafe(13, RegisterValue.Create(next_sp, 32))
        cpu_ref.PC = RegisterValue.Create(next_pc, 32)
        bus.WriteDoubleWord(0xE000ED08, boot_entry)
        cpu_ref.IsHalted = False
        stimulus.after_machine_reset()

        local_vtor = {'captured': False, 'value': 0, 'slot': None}
        local_pc = {'captured': False, 'value': 0, 'slot': None}

        def _check_local_vtor(v_val):
            v_int = _as_int(v_val)
            if v_int != 0:
                for name, bounds in slot_ranges.items():
                    if bounds[0] <= v_int < bounds[1]:
                        local_vtor.update(captured=True, value=v_int, slot=name)
                        break

        def _check_local_pc(p_val):
            p_norm = _as_int(p_val) & ~1
            for name, bounds in slot_ranges.items():
                if bounds[0] <= p_norm < bounds[1]:
                    local_pc.update(captured=True, value=p_norm, slot=name)
                    break

        local_stop = 'budget'
        local_exception = 0
        local_lockup = False
        local_start_wall = _time.time()
        local_start_virt = _read_machine_virtual_s(m_ref)
        local_last_progress = local_start_virt
        local_last_pc = None
        local_halt_hits = 0
        settle_remaining = settle_iters

        cycle_ft = _make_fault_timing_tracker(
            local_vtor, local_pc, lambda: True, _check_local_vtor, _check_local_pc, local_start_virt
        )
        cycle_ses = _make_repro_stimulus_early_stop(
            local_vtor,
            local_pc,
            lambda: True,
            _check_local_vtor,
            _check_local_pc,
            local_start_virt,
            settle_remaining_fn=lambda: settle_remaining,
        )
        _prev_irq_obs_cyc = _active_irq_begin_observer[0]
        if _ensure_irq_begin_hook(cpu_ref):
            _active_irq_begin_observer[0] = cycle_ft['on_interrupt_begin']
            cycle_ft['state']['interrupt_hook_installed'] = True
        cycle_ses['install']()

        try:
            local_last_stim_key = None
            for _cycle_it in range(1, max_iters + 1):
                cycle_ft['state']['current_iter'] = _cycle_it
                monitor.Parse('emulation RunFor "{}"'.format(slice_str))
                now_virt = _read_machine_virtual_s(m_ref)
                pc_value = _as_int(cpu_ref.GetRegisterUnsafe(15))
                vtor_value = _as_int(bus.ReadDoubleWord(0xE000ED08))
                _check_local_vtor(vtor_value)
                _check_local_pc(pc_value)
                ipsr = 0
                try:
                    ipsr = _as_int(getattr(cpu_ref, 'XProgramStatusRegister', 0)) & 0x1FF
                    if ipsr in FAULT_EXCEPTION_NUMBERS:
                        local_exception = ipsr
                    if bool(getattr(cpu_ref, 'IsLockedUp', False)) or (pc_value & ~1) == 0xEFFFFFFE:
                        local_lockup = True
                except Exception:
                    pass
                cycle_ft['record_slice'](_cycle_it, vtor_value, pc_value, ipsr)
                cyc_stim_pending = cycle_ses['blocks'](now_virt)
                if cyc_stim_pending:
                    cycle_ses['resume_if_mid_slice_halted']()
                sample_slot = local_vtor['slot'] or local_pc['slot']
                if sample_slot and poll_address_checks:
                    if local_lockup or local_exception in FAULT_EXCEPTION_NUMBERS:
                        local_stop = 'fault_exception'
                        break
                    if settle_remaining > 0:
                        settle_remaining -= 1
                    else:
                        _hash_ok, _matched, _checks, _digest, _extent, _rejected = evaluate_boot_checks(sample_slot)
                        if (not _hash_ok or not _checks['config_checks_ok']
                                or not _checks['bootloader_integrity_ok']):
                            local_stop = 'content_mismatch'
                            break
                        if _checks['memory_checks_ok']:
                            if cyc_stim_pending:
                                cycle_ses['note_deferred'](now_virt, 'success_checks_held')
                            else:
                                cycle_ses['note_triggered'](_cycle_it, now_virt)
                                local_stop = 'success_checks_held'
                                break
                elif local_vtor['captured']:
                    if cyc_stim_pending:
                        cycle_ses['note_deferred'](now_virt, 'vtor_captured')
                    elif settle_remaining > 0:
                        settle_remaining -= 1
                    else:
                        cycle_ses['note_triggered'](_cycle_it, now_virt)
                        local_stop = 'vtor_captured'
                        break
                elif (
                    eff_pc_slot
                    and not poll_address_checks
                    and local_pc['captured']
                    and local_pc['slot'] == eff_pc_slot
                ):
                    if cyc_stim_pending:
                        cycle_ses['note_deferred'](now_virt, 'pc_captured')
                    else:
                        cycle_ses['note_triggered'](_cycle_it, now_virt)
                        local_stop = 'pc_captured'
                        break
                if local_lockup or local_exception:
                    local_stop = 'fault_exception'
                    break
                pc_norm = pc_value & ~1
                if not cyc_stim_pending and local_last_pc == pc_norm and _is_terminal_halt_pc(bus, pc_value):
                    local_halt_hits += 1
                    if local_halt_hits >= 2:
                        local_stop = 'no_boot_terminal_loop'
                        break
                else:
                    local_halt_hits = 0
                cyc_stim_key = None
                if cycle_ses['active']:
                    try:
                        cyc_stim_key = (int(stimulus.event_count()), int(stimulus.pending_count()))
                    except Exception:
                        cyc_stim_key = None
                if local_last_pc != pc_norm or (
                    cyc_stim_key is not None and cyc_stim_key != local_last_stim_key
                ):
                    local_last_progress = now_virt
                    local_last_stim_key = cyc_stim_key
                elif stall_timeout_s > 0 and now_virt - local_last_progress >= max(0.05, stall_timeout_s):
                    _cyc_stall_release = cycle_ses['try_expire_on_stall'](now_virt) if cyc_stim_pending else None
                    if _cyc_stall_release is not None:
                        cycle_ses['note_triggered'](_cycle_it, now_virt)
                        local_stop = _cyc_stall_release
                        break
                    local_stop = 'no_boot_stall'
                    break
                local_last_pc = pc_norm
                if _time.time() - local_start_wall >= wall_timeout_s:
                    local_stop = 'wall_timeout'
                    break
                cycle_ses['resume_if_mid_slice_halted']()
            if local_stop == 'budget' and cycle_ses['active'] and cycle_ses['blocks'](now_virt):
                _cyc_budget_release = cycle_ses['try_expire_on_stall'](now_virt, include_undelivered=True)
                if _cyc_budget_release is not None:
                    cycle_ses['note_triggered'](_cycle_it, now_virt)
                    local_stop = _cyc_budget_release
        finally:
            cycle_ses['uninstall']()
            _active_irq_begin_observer[0] = _prev_irq_obs_cyc

        final_cycle_vtor = _as_int(bus.ReadDoubleWord(0xE000ED08))
        final_cycle_pc = _as_int(cpu_ref.GetRegisterUnsafe(15))
        cycle_vtor = local_vtor['value'] if local_vtor['captured'] else final_cycle_vtor
        cycle_slot = local_vtor['slot'] or local_pc['slot']
        cycle_hash_ok, cycle_image, cycle_checks, _digest, _extent, _rejected = evaluate_boot_checks(cycle_slot)
        cycle_vtor_ok = not bool(eff_vtor_slot)
        if eff_vtor_slot == 'any':
            cycle_vtor_ok = cycle_slot is not None
        elif eff_vtor_slot in slot_ranges:
            lo, hi = slot_ranges[eff_vtor_slot]
            cycle_vtor_ok = lo <= cycle_vtor < hi
        cycle_pc_ok = True
        if eff_pc_slot in slot_ranges:
            lo, hi = slot_ranges[eff_pc_slot]
            cycle_pc_ok = lo + vec_offset <= (final_cycle_pc & ~1) < hi or local_pc['slot'] == eff_pc_slot
        cycle_marker = _as_int(bus.ReadDoubleWord(marker_addr)) if marker_addr else 0
        cycle_marker_ok = not marker_addr or cycle_marker == marker_value
        cycle_fault_timing = cycle_ft['build_snapshot'](local_exception)
        cycle_checks_held_before_fault = bool(
            cycle_fault_timing.get('checks_held_before_fault') is True
            and not cycle_fault_timing.get('uncorrectable_read_triggered_fault')
        )
        cycle_expectations_met = bool(
            cycle_slot is not None
            and (cycle_vtor % 128 == 0)
            and cycle_pc_ok
            and cycle_vtor_ok
            and cycle_marker_ok
            and cycle_hash_ok
            and cycle_checks['config_checks_ok']
            and cycle_checks['bootloader_integrity_ok']
            and cycle_checks['memory_checks_ok']
        )
        cycle_suppress_post_success_fault = bool(
            allow_fault_after_success
            and cycle_checks_held_before_fault
            and not local_lockup
            and cycle_expectations_met
        )
        cycle_fault_fatal = bool(
            local_exception in FAULT_EXCEPTION_NUMBERS
            and not cycle_suppress_post_success_fault
        )
        if cycle_fault_fatal and local_exception == 5:
            cycle_outcome = 'bus_fault'
        elif (cycle_fault_fatal and local_exception in (3, 4, 6)) or local_lockup:
            cycle_outcome = 'hard_fault'
        elif local_stop == 'wall_timeout':
            cycle_outcome = 'timeout'
        elif cycle_slot is None:
            cycle_outcome = 'no_boot'
        elif cycle_vtor % 128:
            cycle_outcome = 'misaligned_vtor'
        elif not cycle_pc_ok:
            cycle_outcome = 'wrong_pc'
        elif (not cycle_vtor_ok or not cycle_marker_ok or not cycle_hash_ok
              or not cycle_checks['config_checks_ok']
              or not cycle_checks['bootloader_integrity_ok']):
            cycle_outcome = 'wrong_image'
        elif not cycle_checks['memory_checks_ok']:
            cycle_outcome = 'memory_checks_unmet'
        else:
            cycle_outcome = 'success'
        cycle_failed = []
        for check in cycle_checks['memory_checks']:
            if not check['ok']:
                failure = dict(check)
                failure['summary'] = 'memory_check[{}] @ {} did not pass'.format(
                    check.get('index'), check.get('address') or 'unknown'
                )
                cycle_failed.append(failure)
        cycle_signals = {}
        if cycle_checks.get('requested'):
            cycle_signals['success_checks'] = cycle_checks
        if cycle_image is not None:
            cycle_signals['matched_image'] = cycle_image
            cycle_signals['matched_allowed_image'] = cycle_image
        if cycle_ses['active'] and (
            cycle_ses['state'].get('triggered')
            or cycle_ses['state'].get('halted_mid_slice')
            or int(cycle_ses['state'].get('deferred_slices', 0)) > 0
            or bool(cycle_ses['state'].get('timed_out_frames'))
        ):
            cycle_signals['stimulus_early_stop'] = dict(cycle_ses['state'])
        cycle_signals['recovery_execution'] = {
            'ipsr': int(local_exception),
            'fault_exception_active': bool(local_exception in FAULT_EXCEPTION_NUMBERS),
            'lockup_observed': bool(local_lockup),
            'allow_fault_after_success': bool(allow_fault_after_success),
            'checks_held_before_fault': bool(
                cycle_checks_held_before_fault and cycle_expectations_met
            ),
            'post_success_fault_suppressed': bool(
                local_exception in FAULT_EXCEPTION_NUMBERS and cycle_suppress_post_success_fault
            ),
            'fault_timing': dict(cycle_fault_timing),
        }
        _attach_uncorrectable_read_signals(
            cycle_signals,
            mram_target,
            nvm_base,
            cycle_outcome,
            local_stop,
            cycle_marked_at_fault,
            torn_word_mode=pstate.get('mram_torn_word'),
        )
        cycle_state = None
        try:
            cycle_state = _collect_probe_state(
                meta, cwd, bus, 'post_boot', cycle_outcome, cycle_slot,
                cycle_signals, backend_dev, backend_kind, nvm_base, nvm_size,
                pstate, cycle=cycle_index, boot_role=boot_role
            )
        except Exception as cycle_probe_exc:
            result_payload['state_probe_error'] = 'cycle {}: {}: {}'.format(
                cycle_index, type(cycle_probe_exc).__name__, cycle_probe_exc
            )
        cycle_events, event_start, event_end = stimulus.drain_report()
        _cyc_stim_status = (
            stimulus.status(boot_index=int(stimulus.boot_index))
            if hasattr(stimulus, 'status')
            else None
        )
        _cyc_rec = {
            'cycle': int(cycle_index),
            'boot_outcome': cycle_outcome,
            'boot_slot': cycle_slot,
            'stop_reason': local_stop,
            'vtor': _fmt_u32(cycle_vtor),
            'pc': _fmt_u32(final_cycle_pc),
            'success_checks': cycle_checks,
            'failed_memory_checks': cycle_failed,
            'semantic_state': cycle_state,
            'signals': cycle_signals,
            'matched_allowed_image': cycle_image,
            'stimulus': cycle_events,
            'stimulus_event_bounds': {'start': event_start, 'end': event_end},
            'reset_kind': str(boot_role['reset_kind']),
            'emulated_s': round(max(0.0, _read_machine_virtual_s(m_ref) - local_start_virt), 6),
        }
        if isinstance(_cyc_stim_status, dict) and (
            _cyc_stim_status.get('has_stimulus')
            or _cyc_stim_status.get('sessions')
        ):
            _cyc_rec['stimulus_status'] = _cyc_stim_status
        return _cyc_rec

    for cycle_index in range(1, int(rcfg.get('boot_cycles', 1) or 1)):
        cycle_records.append(_followup_cycle(cycle_index))
    if len(cycle_records) > 1:
        _repro_stim_status_final = (
            stimulus.status('all') if hasattr(stimulus, 'status') else None
        )
        if isinstance(_repro_stim_status_final, dict) and (
            _repro_stim_status_final.get('has_stimulus')
            or _repro_stim_status_final.get('sessions')
        ):
            result_payload['stimulus_status'] = _repro_stim_status_final
        final_cycle = cycle_records[-1]
        result_payload.update({
            'observed_outcome': final_cycle['boot_outcome'],
            'matches_report': final_cycle['boot_outcome'] == report_outcome,
            'boot_slot': final_cycle['boot_slot'],
            'stop_reason': final_cycle['stop_reason'],
            'vtor': final_cycle['vtor'],
            'pc': final_cycle['pc'],
            'success_checks': final_cycle['success_checks'],
            'failed_memory_checks': final_cycle['failed_memory_checks'],
            'signals': final_cycle['signals'],
            'matched_image': final_cycle['matched_allowed_image'],
            'matched_allowed_image': final_cycle['matched_allowed_image'],
            'semantic_state': final_cycle['semantic_state'],
            'stimulus': stimulus.report(),
            'final_boot_outcome': final_cycle['boot_outcome'],
        })
    result_payload['boot_cycles'] = cycle_records
    if probe_error is not None:
        result_payload['state_probe_error'] = probe_error
    if previous_image_evidence is not None:
        result_payload['previous_image_evidence'] = previous_image_evidence
    if failure_reason is not None:
        result_payload['failure_reason'] = failure_reason
    res_path = os.path.join(cwd, 'result.json')
    with open(res_path, 'w') as rf:
        rf.write(json.dumps(result_payload, indent=2, sort_keys=True) + '\\n')

    print('Observed outcome: {}'.format(result_payload['observed_outcome']))
    print('Expected outcome: {}'.format(expected_outcome))


run_standalone_reproducer()
'''


def _render_dockerfile() -> str:
    return (
        "FROM ubuntu:22.04@sha256:0e0a0fc6d18feda9db1590da249ac93e8d5abfea8f4c3c0c849ce512b5ef8982\n\n"
        "ARG DEBIAN_FRONTEND=noninteractive\n"
        f"ARG RENODE_VERSION={REPRO_RENODE_VERSION}\n"
        f"ARG RENODE_URL={REPRO_RENODE_URL}\n"
        f"ARG RENODE_SHA256={REPRO_RENODE_SHA256}\n\n"
        'RUN arch="$(dpkg --print-architecture)" && \\\n'
        '    test "${arch}" = "amd64" || \\\n'
        '    { echo "ERROR: reproducer image requires linux/amd64 (got ${arch})" >&2; exit 1; }\n\n'
        "RUN apt-get update && apt-get install -y --no-install-recommends \\\n"
        "    ca-certificates \\\n"
        "    curl \\\n"
        "    libicu70 \\\n"
        "    python3 && \\\n"
        "    rm -rf /var/lib/apt/lists/*\n\n"
        "RUN curl --fail --location --proto '=https' --tlsv1.2 \"${RENODE_URL}\" \\\n"
        "      --output /tmp/renode.tar.gz && \\\n"
        "    echo \"${RENODE_SHA256}  /tmp/renode.tar.gz\" | sha256sum -c - && \\\n"
        "    mkdir -p /opt/renode && \\\n"
        "    tar -xzf /tmp/renode.tar.gz -C /opt/renode --strip-components=1 && \\\n"
        "    rm /tmp/renode.tar.gz && \\\n"
        "    /opt/renode/renode --version\n\n"
        "ENV PATH=/opt/renode:${PATH}\n"
        "ENV REPRO_BUNDLE_DIR=/repro\n"
        "WORKDIR /repro\n"
        'CMD ["/bin/bash"]\n'
    )


def _render_run_sh(
    *,
    renode_version: str,
    has_fetch_script: bool,
    redistributable: bool,
    elf_rel_path: str,
    needs_checker: bool = False,
) -> str:
    lines = [
        "#!/usr/bin/env bash",
        "# Standalone reproducer runner (Docker-based by default, native Renode optional).",
        "set -euo pipefail",
        "",
        'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
        'cd "${SCRIPT_DIR}"',
        'export REPRO_BUNDLE_DIR="${SCRIPT_DIR}"',
        "",
        f'RECORDED_RENODE_VERSION={shlex.quote(renode_version)}',
        'MODE="auto"',
        'RENODE_BIN="${RENODE:-}"',
        'DOCKER_IMAGE="${REPRO_DOCKER_IMAGE:-}"',
        'RUNNER_DOCKER_IMAGE="tardigrade-runner:${RECORDED_RENODE_VERSION}"',
        'FALLBACK_DOCKER_IMAGE="rpx-repro-renode:${RECORDED_RENODE_VERSION}"',
        'CONTAINER_PREFIX="${REPRO_CONTAINER_PREFIX:-rpx-repro}"',
        'ALLOW_VERSION_MISMATCH=0',
        'VERBOSE=0',
        "",
        "while [[ $# -gt 0 ]]; do",
        '    case "$1" in',
        "        --docker)",
        '            MODE="docker"',
        "            shift",
        "            ;;",
        "        --native)",
        '            MODE="native"',
        "            shift",
        "            ;;",
        "        --renode)",
        '            MODE="native"',
        '            RENODE_BIN="$2"',
        "            ALLOW_VERSION_MISMATCH=1",
        "            shift 2",
        "            ;;",
        "        --docker-image)",
        '            MODE="docker"',
        '            DOCKER_IMAGE="$2"',
        "            shift 2",
        "            ;;",
        "        --allow-version-mismatch)",
        "            ALLOW_VERSION_MISMATCH=1",
        "            shift",
        "            ;;",
        "        --verbose|-v)",
        "            VERBOSE=1",
        "            shift",
        "            ;;",
        "        --help|-h)",
        '            echo "Usage: ./run.sh [--docker | --native | --renode PATH] [--docker-image IMAGE] [--allow-version-mismatch] [--verbose]"',
        "            exit 0",
        "            ;;",
        "        *)",
        '            echo "Unknown option: $1" >&2',
        "            exit 2",
        "            ;;",
        "    esac",
        "done",
        "",
    ]
    if has_fetch_script:
        lines.extend([
            f'if [[ ! -f "${{SCRIPT_DIR}}/{elf_rel_path}" ]]; then',
            '    if [[ -x "${SCRIPT_DIR}/fetch_and_build.sh" ]]; then',
            '        "${SCRIPT_DIR}/fetch_and_build.sh"',
            "    fi",
            "fi",
            "",
        ])
    lines.extend([
        'if [[ "${MODE}" == "auto" ]]; then',
        '    if [[ -n "${RENODE_BIN}" ]]; then',
        '        MODE="native"',
        '    elif command -v docker >/dev/null 2>&1 && docker version >/dev/null 2>&1; then',
        '        MODE="docker"',
        '    elif command -v renode >/dev/null 2>&1; then',
        '        MODE="native"',
        "    else",
        '        echo "ERROR: Neither Docker nor native Renode (${RECORDED_RENODE_VERSION}) is available." >&2',
        "        exit 1",
        "    fi",
        "fi",
        "",
        'rm -f "${SCRIPT_DIR}/notices.log" "${SCRIPT_DIR}/result.json" "${SCRIPT_DIR}/renode.log"',
        "",
        'if [[ "${MODE}" == "native" ]]; then',
        '    if [[ -z "${RENODE_BIN}" ]]; then',
        '        RENODE_BIN="$(command -v renode || true)"',
        "    fi",
        '    if [[ -z "${RENODE_BIN}" || ! -x "${RENODE_BIN}" ]]; then',
        '        echo "ERROR: Native Renode executable not found. Pass --renode /path/to/renode or run with Docker." >&2',
        "        exit 1",
        "    fi",
        '    ACTUAL_VER="$("${RENODE_BIN}" --version 2>&1 | head -n 1 || true)"',
        '    if [[ "${ALLOW_VERSION_MISMATCH}" -eq 0 && "${ACTUAL_VER}" != *"${RECORDED_RENODE_VERSION}"* ]]; then',
        '        echo "ERROR: Recorded Renode version is ${RECORDED_RENODE_VERSION}, but ${RENODE_BIN} reported: ${ACTUAL_VER}" >&2',
        '        echo "Pass --allow-version-mismatch to run with a different Renode version." >&2',
        "        exit 1",
        "    fi",
        '    DOTNET_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rpx-dotnet.XXXXXX")"',
        '    trap \'rm -rf "${DOTNET_DIR}"\' EXIT',
        '    export DOTNET_BUNDLE_EXTRACT_BASE_DIR="${DOTNET_DIR}"',
        '    if [[ "${VERBOSE}" -eq 1 ]]; then',
        '        "${RENODE_BIN}" --disable-xwt --console "${SCRIPT_DIR}/reproduce.resc" 2>&1 | tee "${SCRIPT_DIR}/renode.log"',
        "    else",
        '        if ! "${RENODE_BIN}" --disable-xwt --console "${SCRIPT_DIR}/reproduce.resc" >"${SCRIPT_DIR}/renode.log" 2>&1; then',
        '            cat "${SCRIPT_DIR}/renode.log" >&2',
        "            exit 1",
        "        fi",
        "    fi",
        "else",
        '    if [[ -z "${DOCKER_IMAGE}" ]]; then',
        '        if docker image inspect "${RUNNER_DOCKER_IMAGE}" >/dev/null 2>&1; then',
        '            DOCKER_IMAGE="${RUNNER_DOCKER_IMAGE}"',
        "        else",
        '            DOCKER_IMAGE="${FALLBACK_DOCKER_IMAGE}"',
        "        fi",
        "    fi",
        '    if ! docker image inspect "${DOCKER_IMAGE}" >/dev/null 2>&1; then',
        '        docker build --platform linux/amd64 -t "${DOCKER_IMAGE}" "${SCRIPT_DIR}" >/dev/null',
        "    fi",
        '    CONTAINER_NAME="${CONTAINER_PREFIX}-$$-${RANDOM}"',
        '    DOCKER_USER_ARGS=(--user "$(id -u):$(id -g)" -e HOME=/tmp)',
        '    DOCKER_RUN_ARGS=(--rm --platform linux/amd64 --name "${CONTAINER_NAME}" "${DOCKER_USER_ARGS[@]}" --entrypoint /opt/renode/renode -e REPRO_BUNDLE_DIR=/repro -v "${SCRIPT_DIR}:/repro" -w /repro "${DOCKER_IMAGE}" --disable-xwt --console /repro/reproduce.resc)',
        '    if [[ "${VERBOSE}" -eq 1 ]]; then',
        '        docker run "${DOCKER_RUN_ARGS[@]}" 2>&1 | tee "${SCRIPT_DIR}/renode.log"',
        "    else",
        '        if ! docker run "${DOCKER_RUN_ARGS[@]}" >"${SCRIPT_DIR}/renode.log" 2>&1; then',
        '            cat "${SCRIPT_DIR}/renode.log" >&2',
        "            exit 1",
        "        fi",
        "    fi",
        "fi",
        "",
        'if [[ ! -f "${SCRIPT_DIR}/result.json" ]]; then',
        '    echo "ERROR: Reproducer did not write result.json" >&2',
        '    [[ -f "${SCRIPT_DIR}/renode.log" ]] && cat "${SCRIPT_DIR}/renode.log" >&2',
        "    exit 1",
        "fi",
        "",
        'if [[ "${VERBOSE}" -eq 0 && -f "${SCRIPT_DIR}/notices.log" ]]; then',
        '    cat "${SCRIPT_DIR}/notices.log"',
        'fi',
        "",
    ])
    if needs_checker:
        # The checker compares the outcome and the row's recorded failures.
        lines.extend([
            f'CHECKER={shlex.quote(CHECKER_REL)}',
            'if [[ "${MODE}" == "native" ]]; then',
            '    PYTHON_BIN="${REPRO_PYTHON:-$(command -v python3 || true)}"',
            '    if [[ -z "${PYTHON_BIN}" ]]; then',
            '        echo "ERROR: python3 is needed to evaluate the checks of the report row. Set REPRO_PYTHON or run with Docker." >&2',
            "        exit 1",
            "    fi",
            '    PYTHONDONTWRITEBYTECODE=1 "${PYTHON_BIN}" "${SCRIPT_DIR}/${CHECKER}" "${SCRIPT_DIR}"',
            "else",
            '    docker run --rm --platform linux/amd64 --name "${CONTAINER_PREFIX}-check-$$-${RANDOM}" --user "$(id -u):$(id -g)" -e HOME=/tmp --entrypoint python3 -e PYTHONDONTWRITEBYTECODE=1 -v "${SCRIPT_DIR}:/repro" -w /repro "${DOCKER_IMAGE}" "/repro/${CHECKER}" /repro',
            "fi",
        ])
        return "\n".join(lines) + "\n"
    lines.extend([
        'OBS="$(sed -n \'s/.*"observed_outcome"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p\' "${SCRIPT_DIR}/result.json" | head -n 1)"',
        'EXP="$(sed -n \'s/.*"expected_outcome"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p\' "${SCRIPT_DIR}/result.json" | head -n 1)"',
        'REP="$(sed -n \'s/.*"report_outcome"[[:space:]]*:[[:space:]]*"\\([^"]*\\)".*/\\1/p\' "${SCRIPT_DIR}/result.json" | head -n 1)"',
        'echo "Observed outcome: ${OBS}"',
        'echo "Expected outcome: ${EXP}"',
        'if [[ -n "${REP}" && "${OBS}" != "${REP}" ]]; then',
        '    echo "ERROR: Observed outcome (${OBS}) does not match report outcome (${REP})" >&2',
        "    exit 1",
        "fi",
    ])
    return "\n".join(lines) + "\n"


def _format_cut_chain_text(target: DebugTarget) -> str:
    row = target.row or {}
    search = row.get("recovery_state_search") or {}
    chain = search.get("chain") if isinstance(search.get("chain"), dict) else {}
    if chain.get("text"):
        return str(chain["text"])
    if target.cuts:
        return " -> ".join(
            f"{CODE_TO_FAULT_NAME.get(code, code)}[{idx}]"
            for idx, code in target.cuts
        )
    return target.point_name


def _render_readme_md(
    *,
    target: DebugTarget,
    state: ReconstructedState,
    provenance: dict[str, str],
    renode_version: str,
    license_decision: LicenseDecision,
    expected_control_outcome: str,
    report_outcome: str,
    repl_files: list[Path],
    peripheral_files: list[Path],
    final_state_sha256: str | None = None,
    fully_specified: bool | None = None,
    specified_regions: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
    unspecified_regions: list[dict[str, Any]] | tuple[dict[str, Any], ...] | None = None,
    bundle_checks: BundleChecks | None = None,
) -> str:
    row = target.row or {}
    explanation = row.get("failure_explanation") if isinstance(row.get("failure_explanation"), dict) else None
    cut_chain_text = _format_cut_chain_text(target)
    upstream_commit = provenance.get("commit", "unknown")
    upstream_repo = provenance.get("repository", "")
    upstream_name = provenance.get("name", target.profile.name)

    lines = [
        f"# Standalone Power-Loss Reproducer: `{target.profile.name}`",
        "",
        "## Overview",
        "",
        f"- **Profile**: `{target.profile.name}`",
        f"- **Point / State**: `{target.point_name}`",
        f"- **Cut Chain**: `{cut_chain_text}`",
        f"- **Observed Outcome**: `{report_outcome}`",
        f"- **Expected Outcome**: `{expected_control_outcome}`",
    ]
    if target.expected_fault_class:
        lines.append(f"- **Fault Class**: `{target.expected_fault_class}`")
    if state.state_identity:
        lines.append(f"- **State Identity**: `{state.state_identity}`")
    if upstream_repo:
        lines.append(f"- **Upstream Target**: `{upstream_name}` ({upstream_repo})")
    else:
        lines.append(f"- **Upstream Target**: `{upstream_name}`")
    lines.extend([
        f"- **Upstream Commit**: `{upstream_commit}`",
        f"- **Renode Version**: `{renode_version}`",
        f"- **Target License**: `{license_decision.license_spdx}` ({'bundled' if license_decision.redistributable else 'fetched & built from pinned sources; binaries not bundled'})",
        "",
        "## Quick Start",
        "",
        "Run with Docker (default, requires only Docker and no Tardigrade checkout):",
        "",
        "```sh",
        "./run.sh",
        "```",
        "",
        f"Run with a local installation of Renode `{renode_version}`:",
        "",
        "```sh",
        "./run.sh --native",
        "# or specify an explicit Renode executable:",
        "./run.sh --renode /path/to/renode",
        "```",
        "",
        "`./run.sh` boots the recovery from the reconstructed persistent state in `state/persistent_state.bin` and prints:",
        "",
        "```text",
        f"Observed outcome: {report_outcome}",
        f"Expected outcome: {expected_control_outcome}",
        "```",
        "",
    ])
    lines.extend(_readme_check_lines(bundle_checks))
    lines.extend([
        "## Cut Chain",
        "",
        f"Cut sequence: `{cut_chain_text}`",
        "",
    ])

    exp_cuts = explanation.get("cuts") if isinstance(explanation, dict) and isinstance(explanation.get("cuts"), list) else None
    if exp_cuts:
        for idx, cut_info in enumerate(exp_cuts, start=1):
            if not isinstance(cut_info, dict):
                continue
            op = cut_info.get("operation", "write")
            op_idx = cut_info.get("operation_index", 0)
            ft = cut_info.get("fault_type", "power_loss")
            addr = cut_info.get("address", "")
            pc = cut_info.get("pc", "")
            src = cut_info.get("source") if isinstance(cut_info.get("source"), dict) else {}
            src_desc = ""
            if src.get("function"):
                src_desc = f" in `{src['function']}`"
                if src.get("file") and src.get("line"):
                    src_desc += f" (`{src['file']}:{src['line']}`)"
            line = f"{idx}. `{op}[{op_idx}]` (`{ft}`)"
            if addr:
                line += f" at `{addr}`"
            if pc:
                line += f", PC `{pc}`"
            line += src_desc
            lines.append(line)
            chain = cut_info.get("call_chain")
            if isinstance(chain, list) and chain:
                chain_str = " <- ".join(
                    f"{frame.get('function', '?')} ({frame.get('pc', '?')})"
                    for frame in chain
                    if isinstance(frame, dict)
                )
                if chain_str:
                    lines.append(f"   - Call chain: `{chain_str}`")
        lines.append("")
    elif target.cuts:
        for idx, (c_at, c_code) in enumerate(target.cuts, start=1):
            ft_name = CODE_TO_FAULT_NAME.get(c_code, c_code)
            lines.append(f"{idx}. `{ft_name}[{c_at}]` (wire code `{c_code}`)")
        lines.append("")

    lines.extend([
        "## Failure Explanation (`failure_explanation`)",
        "",
    ])
    if isinstance(explanation, dict):
        msg = explanation.get("message")
        if msg:
            lines.extend([
                f"> {msg}",
                "",
            ])
        comparison = explanation.get("state_comparison")
        if isinstance(comparison, dict):
            reference = explanation.get("comparison_reference")
            peer = "compared cut" if isinstance(reference, dict) and reference.get("kind") == "differing_cut" else "passing"
            lines.append(f"- **State Comparison Status**: `{comparison.get('status', 'n/a')}`")
            for span in comparison.get("ranges") or ():
                if isinstance(span, dict):
                    field = " / ".join(span.get("fields") or ()) or span.get("field")
                    field_note = f" ({field})" if field else ""
                    lines.append(
                        f"  - Address `{span.get('address')}`{field_note}: "
                        f"failing `{span.get('failing_hex')}` vs {peer} `{span.get('passing_hex')}`"
                    )
            for u_addr in comparison.get("uncorrectable_only_in_failing") or ():
                lines.append(f"  - Uncorrectable ECC mark only in failing state: `{u_addr}`")
            lines.append("")
        sibling = explanation.get("passing_sibling")
        if isinstance(sibling, dict):
            lines.append(
                f"- **Passing Sibling**: `{sibling.get('fault_type', 'power_loss')}[{sibling.get('operation_index', '?')}]`"
                + (f" (state `{sibling['state_identity']}`)" if sibling.get("state_identity") else "")
            )
            lines.append("")
        lines.extend([
            "```json",
            json.dumps(explanation, indent=2, sort_keys=True),
            "```",
            "",
        ])
    else:
        lines.extend([
            f"Point `{target.point_name}` (cuts `{cut_chain_text}`) observed `{report_outcome}` "
            f"(expected `{expected_control_outcome}`).",
            "",
        ])

    eff_sha = final_state_sha256 or state.sha256
    eff_spec = list(specified_regions if specified_regions is not None else state.specified_regions)
    eff_unspec = list(unspecified_regions if unspecified_regions is not None else state.unspecified_regions)
    eff_fully_spec = (
        bool(fully_specified)
        if fully_specified is not None
        else (bool(state.fully_specified) and not eff_unspec)
    )
    spec_bytes_total = sum(int(r.get("size", 0)) for r in eff_spec if isinstance(r, dict))
    unspec_bytes_total = sum(int(r.get("size", 0)) for r in eff_unspec if isinstance(r, dict))

    lines.extend([
        "## Reconstructed Persistent State",
        "",
        "- **Binary Image**: `state/persistent_state.bin`",
        "- **Metadata**: `state/persistent_state.json`",
        f"- **State Source**: `{state.state_source}`",
        f"- **Base Address**: `0x{state.base_address:08X}`",
        f"- **Size**: `{state.size}` bytes",
        f"- **SHA-256**: `{eff_sha}`",
        f"- **State Identity**: `{state.state_identity}`",
        f"- **Flash Backend**: `{state.flash_backend}` (`{state.backend_kind}`)",
        f"- **Uncorrectable / Torn Word Marks**: `{list(state.uncorrectable_words)}` (offsets `{list(state.uncorrectable_offsets)}`)",
        f"- **Torn-Word Mode**: MRAM `{state.mram_torn_word}`, Flash `{state.torn_word}`",
    ])
    if eff_fully_spec and unspec_bytes_total == 0:
        lines.append(
            f"- **Specification Status**: `fully_specified` (`{state.size}` / `{state.size}` bytes specified; `0` unspecified bytes)"
        )
    else:
        lines.append(
            f"- **Specification Status**: `partially_specified` (`{spec_bytes_total}` / `{state.size}` bytes specified; `{unspec_bytes_total}` bytes unspecified)"
        )
        for ureg in eff_unspec:
            if not isinstance(ureg, dict):
                continue
            u_addr = ureg.get("address", f"0x{state.base_address + int(ureg.get('offset', 0)):08X}")
            u_off = int(ureg.get("offset", 0))
            u_sz = int(ureg.get("size", 0))
            u_reason = ureg.get("reason", "unspecified")
            lines.append(
                f"  - Unspecified region `{u_addr}` (offset `0x{u_off:06X}`, `{u_sz}` bytes): {u_reason}"
            )
    lines.extend([
        "",
        "## Bundle Contents",
        "",
        "- `run.sh`: One-command reproducer runner (Docker by default, `--native` / `--renode` optional)",
        f"- `Dockerfile`: Container definition pinning Renode `{renode_version}`",
        "- `reproduce.resc`: Renode script that compiles the peripherals, loads the platform, ELF, and reconstructed persistent state, and boots recovery",
        "- `reproduce_recovery.py`: Self-contained Renode recovery boot and outcome check script",
    ])
    if bundle_checks is not None and bundle_checks.needs_checker:
        lines.append(
            "- `checks/`: The checker `run.sh` runs after the boot, the check modules it imports, "
            "and the profile's invariant providers and state probe"
        )
    lines.extend([
        "- `platforms/`: " + ", ".join(f"`{p.name}`" for p in repl_files),
        "- `peripherals/`: " + ", ".join(f"`{p.name}`" for p in peripheral_files),
        "- `state/persistent_state.bin` & `state/persistent_state.json`: Reconstructed persistent memory image and uncorrectable/torn word marks",
    ])
    if not license_decision.redistributable:
        lines.append("- `fetch_and_build.sh`: Fetches and builds the target from pinned upstream sources before running")
    elif license_decision.fetch_and_build_script:
        lines.append("- `firmware/` & `fetch_and_build.sh`: Bundled firmware artifacts plus optional rebuild script from pinned upstream sources")
    else:
        lines.append("- `firmware/`: Bundled bootloader ELF and slot images")
    return "\n".join(lines) + "\n"


def _readme_check_lines(bundle_checks: BundleChecks | None) -> list[str]:
    """The README section that says what run.sh compares with the report row."""
    if bundle_checks is None or not bundle_checks.needs_checker:
        return []
    config = bundle_checks.config or {}
    lines = [
        "## Checked Failures",
        "",
        "After the boot, `run.sh` runs `" + CHECKER_REL + "` (Python 3; inside the container in Docker mode). "
        "It evaluates the profile's checks on this boot and exits 0 only when the boot outcome matches "
        "and the failures below, and no others, are observed.",
        "",
    ]
    if bundle_checks.expected_failures:
        lines.append("Failures the report row recorded:")
        lines.append("")
        lines.extend(f"- {describe_failure(item)}" for item in bundle_checks.expected_failures)
    else:
        lines.append("The report row recorded no check failure; any failure the bundle observes is reported.")
    lines.append("")
    evaluated = [f"invariant `{name}`" for name in config.get("invariants") or ()]
    if config.get("check_semantic_assertions"):
        evaluated.append("semantic assertions")
    if config.get("check_semantic_observations"):
        evaluated.append("state probe contract")
    evaluated.append("memory checks")
    if config.get("check_uncorrectable_cut_word"):
        evaluated.append("uncorrectable cut-word read attribution")
    lines.extend(["Evaluated: " + ", ".join(evaluated) + ".", ""])
    for item in config.get("skipped_checks") or ():
        lines.append(f"- Not evaluated: {item.get('check')} ({item.get('reason')})")
    for item in bundle_checks.unchecked_failures:
        lines.append(f"- Recorded but not checked: {item}")
    if config.get("skipped_checks") or bundle_checks.unchecked_failures:
        lines.append("")
    return lines


def _slugify(text: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", str(text or "").strip()).strip("_")
    return slug[:64] if slug else "point"


def export_reproducer(
    *,
    report: Path | None = None,
    point: str | None = None,
    state: str | None = None,
    reproduction: str | Path | None = None,
    profile: Path | None = None,
    elf: Path | None = None,
    output: Path | None = None,
    archive: bool = False,
    renode_test: str = DEFAULT_RENODE_TEST,
    renode_version: str | None = None,
    allow_renode_version: str | bool | None = None,
    timeout: float = 300.0,
    repo_root: Path | None = None,
) -> Path:
    if (
        timeout is None
        or isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or float(timeout) <= 0
    ):
        raise ExportReproError("--timeout must be a finite positive number")
    import debug_point as _dp

    target = resolve_export_target(
        report=report,
        point=point,
        state=state,
        reproduction=reproduction,
        profile=profile,
        elf=elf,
        repo_root=repo_root,
    )

    report_data = target._report_data
    effective_root = _dp._effective_report_repo_root(repo_root, report_data)

    try:
        bundle_checks = prepare_bundle_checks(
            row=target.row,
            profile=target.profile,
            report_data=report_data,
            point_name=target.point_name,
            repo_root=effective_root,
        )
    except BundleChecksError as exc:
        raise ExportReproError(str(exc)) from exc
    try:
        return _export_resolved_reproducer(
            target=target,
            bundle_checks=bundle_checks,
            output=output,
            archive=archive,
            renode_test=renode_test,
            renode_version=renode_version,
            allow_renode_version=allow_renode_version,
            timeout=timeout,
            repo_root=effective_root,
        )
    finally:
        bundle_checks.cleanup()


def _export_resolved_reproducer(
    *,
    target: DebugTarget,
    bundle_checks: BundleChecks,
    output: Path | None,
    archive: bool,
    renode_test: str,
    renode_version: str | None,
    allow_renode_version: str | bool | None = None,
    timeout: int = 300,
    repo_root: Path = REPO_ROOT,
) -> Path:
    report_data = target._report_data
    _require_repro_renode_version(
        detect_renode_version(
            explicit_version=renode_version,
            report_data=report_data,
            reconstructed_version=None,
            renode_test=None,
        ),
        allow_renode_version=allow_renode_version,
    )

    raw_profile: dict[str, Any] = {}
    if target.profile_path.is_file():
        try:
            raw_profile = load_profile_raw(target.profile_path)
        except Exception:
            raw_profile = {}

    license_decision = classify_target_license(target, report_data, raw_profile, repo_root)
    provenance = license_decision.target_source or resolve_upstream_provenance(
        target, report_data, raw_profile, repo_root
    )
    repl_files, peripheral_files = resolve_platform_and_peripherals(target, repo_root)
    reconstructed = reconstruct_persistent_state(
        target,
        report_data=report_data,
        renode_test=renode_test,
        timeout=timeout,
        repo_root=repo_root,
    )

    recorded_renode_version = detect_renode_version(
        explicit_version=renode_version,
        report_data=report_data,
        reconstructed_version=reconstructed.renode_version,
        renode_test=renode_test,
    )
    _require_repro_renode_version(
        recorded_renode_version,
        allow_renode_version=allow_renode_version,
    )

    expected_control_outcome = str(
        ((report_data or {}).get("expect") or {}).get("control_outcome")
        or getattr(getattr(target.profile, "expect", None), "control_outcome", None)
        or "success"
    )
    report_outcome = str(
        target.expected_outcome
        or (target.row or {}).get("boot_outcome")
        or "unknown"
    )

    default_name = f"repro-{_slugify(target.profile.name)}-{_slugify(target. state_identity[:12] if target.state_identity else target.point_name)}"
    if output is None:
        out_path = (Path.cwd() / (default_name + (".tar.gz" if archive else ""))).resolve()
    else:
        out_path = Path(output).expanduser().resolve()

    is_archive = archive or out_path.name.endswith((".tar.gz", ".tgz", ".tar"))

    with tempfile.TemporaryDirectory(prefix="tardigrade_repro_stage_") as stage_raw:
        if is_archive:
            bundle_stem = re.sub(r"\.(?:tar\.gz|tgz|tar)$", "", out_path.name) or default_name
            bundle_dir = Path(stage_raw) / bundle_stem
        else:
            if out_path.exists():
                if out_path.is_dir():
                    shutil.rmtree(out_path)
                else:
                    out_path.unlink()
            bundle_dir = out_path

        platforms_dir = bundle_dir / "platforms"
        peripherals_dir = bundle_dir / "peripherals"
        firmware_dir = bundle_dir / "firmware"
        state_dir = bundle_dir / "state"
        for d in (platforms_dir, peripherals_dir, firmware_dir, state_dir):
            d.mkdir(parents=True, exist_ok=True)

        for repl_file in repl_files:
            shutil.copy2(repl_file, platforms_dir / repl_file.name)

        for cs_file in peripheral_files:
            shutil.copy2(cs_file, peripherals_dir / cs_file.name)
        bundle_checks.install(bundle_dir)

        if license_decision.redistributable:
            shutil.copy2(target.elf_path, firmware_dir / target.elf_path.name)
            for _slot_name, img_rel in target.profile.images.items():
                img_src = Path(target.profile.resolve_path(repo_root, img_rel)).resolve()
                if img_src.is_file():
                    marker = _detect_file_gpl_or_prohibited(img_src)
                    if marker:
                        raise ExportReproError(
                            f"cannot bundle image {img_src.name}: prohibited license ({marker})"
                        )
                    shutil.copy2(img_src, firmware_dir / img_src.name)

        if license_decision.fetch_and_build_script:
            fetch_sh = bundle_dir / "fetch_and_build.sh"
            fetch_sh.write_text(license_decision.fetch_and_build_script, encoding="utf-8")
            fetch_sh.chmod(0o755)

        recovery_cfg, final_state_bytes, scrubbed_regions = _build_recovery_config_dict(
            target,
            reconstructed,
            license_decision,
            repo_root,
        )
        hooks_dir = bundle_dir / "hooks"
        runtime_script_values = [
            value
            for value in _reproducer_runtime_script_values(target.profile)
            if value
        ]
        runtime_scripts = [
            Path(target.profile.resolve_path(repo_root, value)).resolve()
            for value in runtime_script_values
        ]
        support_paths = [
            Path(target.profile.resolve_path(repo_root, value)).resolve()
            for value in getattr(target.profile, "bundle_support_files", ()) or ()
        ]
        try:
            runtime_manifest_files = stage_runtime_sources(
                scripts=runtime_scripts,
                support_paths=support_paths,
                stage_dir=hooks_dir,
                repo_root=repo_root,
            )
        except (FileNotFoundError, OSError, ValueError) as exc:
            raise ExportReproError(str(exc)) from exc
        final_state_sha256 = hashlib.sha256(final_state_bytes).hexdigest().lower()

        total_len = len(final_state_bytes)
        if scrubbed_regions:
            base_unspec_spans = [
                (int(r["offset"]), int(r["offset"]) + int(r["size"]))
                for r in reconstructed.unspecified_regions
                if isinstance(r, dict)
            ]
            scrub_spans = [
                (int(r["offset"]), int(r["offset"]) + int(r["size"]))
                for r in scrubbed_regions
                if isinstance(r, dict)
            ]
            all_unspec_spans = _merge_byte_intervals(total_len, base_unspec_spans + scrub_spans)
            final_spec_spans = _complement_byte_intervals(total_len, all_unspec_spans)
            final_specified_regions = [
                {
                    "address": f"0x{reconstructed.base_address + s:08X}",
                    "offset": s,
                    "size": e - s,
                    "reason": "preserved persistent metadata/trailer bytes outside license-scrubbed code regions",
                }
                for s, e in final_spec_spans
            ]
            final_unspecified_regions = [
                {
                    "name": sreg.get("name", "scrubbed_code"),
                    "address": sreg["address"],
                    "offset": int(sreg["offset"]),
                    "size": int(sreg["size"]),
                    "fill": sreg.get("fill", "0xFF"),
                    "reason": (
                        f"scrubbed to {sreg.get('fill', '0xFF')} because target license "
                        f"({license_decision.license_spdx}) forbids binary redistribution; "
                        "populated at runtime from fetch_and_build.sh"
                    ),
                }
                for sreg in scrubbed_regions
            ] + [
                dict(ureg)
                for ureg in reconstructed.unspecified_regions
                if isinstance(ureg, dict)
            ]
            final_fully_specified = False
        else:
            final_specified_regions = [dict(r) for r in reconstructed.specified_regions] or [
                {
                    "address": f"0x{reconstructed.base_address:08X}",
                    "offset": 0,
                    "size": total_len,
                    "reason": f"full persistent state from {reconstructed.state_source}",
                }
            ]
            final_unspecified_regions = [dict(r) for r in reconstructed.unspecified_regions]
            final_fully_specified = bool(reconstructed.fully_specified and not final_unspecified_regions)

        state_bin_path = state_dir / "persistent_state.bin"
        state_bin_path.write_bytes(final_state_bytes)

        cuts_list = []
        for idx, (c_at, c_code) in enumerate(target.cuts, start=1):
            cuts_list.append({
                "cut": idx,
                "operation_index": int(c_at),
                "fault_type": CODE_TO_FAULT_NAME.get(c_code, c_code),
                "code": str(c_code),
            })

        state_json_payload: dict[str, Any] = {
            "schema_version": 1,
            "profile": target.profile.name,
            "point_name": target.point_name,
            "point_kind": target.point_kind,
            "fault_at": int(target.fault_at),
            "fault_type_code": target.fault_type_code,
            "cuts": cuts_list,
            "cut_chain": _format_cut_chain_text(target),
            "expected_outcome": expected_control_outcome,
            "report_outcome": report_outcome,
            "report_fault_class": target.expected_fault_class,
            "report_boot_slot": (target.row or {}).get("boot_slot"),
            "report_boot_cycles": (target.row or {}).get("boot_cycles") or [],
            "renode_version": recorded_renode_version,
            **(
                {
                    "source_renode_version": recorded_renode_version,
                    "bundle_renode_version": REPRO_RENODE_VERSION,
                    "renode_version_override": str(allow_renode_version),
                }
                if recorded_renode_version != REPRO_RENODE_VERSION
                else {}
            ),
            "upstream_commit": provenance.get("commit", "unknown"),
            "target_source": provenance,
            "license": {
                "spdx": license_decision.license_spdx,
                "redistributable": license_decision.redistributable,
                "reason": license_decision.reason,
            },
            "persistent_state": {
                "binary_file": "state/persistent_state.bin",
                "base_address": f"0x{reconstructed.base_address:08X}",
                "size": len(final_state_bytes),
                "sha256": final_state_sha256,
                "unscrubbed_sha256": reconstructed.sha256,
                "state_identity": reconstructed.state_identity,
                "state_source": reconstructed.state_source,
                "fully_specified": final_fully_specified,
                "specified_regions": final_specified_regions,
                "unspecified_regions": final_unspecified_regions,
                "backend_kind": reconstructed.backend_kind,
                "flash_backend": reconstructed.flash_backend,
                "uncorrectable_offsets": list(reconstructed.uncorrectable_offsets),
                "uncorrectable_words": list(reconstructed.uncorrectable_words),
                "mram_torn_word": reconstructed.mram_torn_word,
                "torn_word": reconstructed.torn_word,
                "persistent_values": reconstructed.persistent_values,
                "scrubbed_code_regions": scrubbed_regions,
            },
            "recovery_config": recovery_cfg,
            "failure_explanation": (target.row or {}).get("failure_explanation"),
            "marginal_operations": (target.row or {}).get("marginal_operations"),
            "expected_failures": bundle_checks.expected_failures,
            "unchecked_failures": bundle_checks.unchecked_failures,
            "result_checks": bundle_checks.config,
            "bundle_manifest": {
                "runtime_files": runtime_manifest_files,
            },
        }
        state_json_path = state_dir / "persistent_state.json"
        state_json_path.write_text(
            json.dumps(state_json_payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        resc_text = _render_reproduce_resc(
            target=target,
            state=reconstructed,
            repl_files=repl_files,
            peripheral_files=peripheral_files,
            expected_control_outcome=expected_control_outcome,
            report_outcome=report_outcome,
        )
        (bundle_dir / "reproduce.resc").write_text(resc_text, encoding="utf-8")
        (bundle_dir / "reproduce_recovery.py").write_text(
            _render_reproduce_recovery_py(),
            encoding="utf-8",
        )
        (bundle_dir / "Dockerfile").write_text(
            _render_dockerfile(),
            encoding="utf-8",
        )

        run_sh_path = bundle_dir / "run.sh"
        run_sh_path.write_text(
            _render_run_sh(
                renode_version=recorded_renode_version,
                has_fetch_script=bool(license_decision.fetch_and_build_script),
                redistributable=license_decision.redistributable,
                elf_rel_path=f"firmware/{target.elf_path.name}",
                needs_checker=bundle_checks.needs_checker,
            ),
            encoding="utf-8",
        )
        run_sh_path.chmod(0o755)

        readme_text = _render_readme_md(
            target=target,
            state=reconstructed,
            provenance=provenance,
            renode_version=recorded_renode_version,
            license_decision=license_decision,
            expected_control_outcome=expected_control_outcome,
            report_outcome=report_outcome,
            repl_files=repl_files,
            peripheral_files=peripheral_files,
            final_state_sha256=final_state_sha256,
            fully_specified=final_fully_specified,
            specified_regions=final_specified_regions,
            unspecified_regions=final_unspecified_regions,
            bundle_checks=bundle_checks,
        )
        (bundle_dir / "README.md").write_text(readme_text, encoding="utf-8")

        repo_license = REPO_ROOT / "LICENSE"
        if not repo_license.is_file():
            repo_license = repo_root / "LICENSE"
        if repo_license.is_file():
            shutil.copy2(repo_license, bundle_dir / "LICENSE")
        notices = REPO_ROOT / "THIRD_PARTY_NOTICES.md"
        if not notices.is_file():
            notices = repo_root / "THIRD_PARTY_NOTICES.md"
        if license_decision.redistributable and notices.is_file():
            shutil.copy2(notices, bundle_dir / "THIRD_PARTY_NOTICES.md")

        if is_archive:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            mode = "w:gz" if out_path.name.endswith((".tar.gz", ".tgz")) or archive else "w"
            if archive and not out_path.name.endswith((".tar.gz", ".tgz", ".tar")):
                out_path = out_path.with_name(out_path.name + ".tar.gz")
            with tarfile.open(out_path, mode) as tf:
                tf.add(bundle_dir, arcname=bundle_dir.name)

    return out_path


class _DeprecatedReportAliasAction(argparse.Action):
    def __call__(self, parser_obj, namespace, values, option_string=None):
        if option_string in ("--input", "--sarif"):
            print(
                f"{parser_obj.prog}: warning: {option_string} is deprecated and will be removed "
                "in a future release; use --report instead",
                file=sys.stderr,
            )
        setattr(namespace, self.dest, values)


def build_arg_parser(prog: str | None = None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Export a failing audit point or state as a standalone reproducer bundle.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "positional",
        nargs="*",
        help="Positional arguments: <report> <point or state id> [output].",
    )
    parser.add_argument(
        "--report",
        dest="report",
        type=Path,
        help="Audit JSON report, state-search checkpoint, or SARIF 2.1.0 report file.",
    )
    deprecated_report = parser.add_argument(
        "--input",
        "--sarif",
        dest="report",
        type=Path,
        action=_DeprecatedReportAliasAction,
        help=argparse.SUPPRESS,
    )
    deprecated_report._tardigrade_deprecated_alias = "--report"  # type: ignore[attr-defined]
    parser.add_argument(
        "--point",
        help="Point or state selector within --report (e.g. '3,0', 'w[11]', '#1', or state identity).",
    )
    parser.add_argument(
        "--state",
        help="State identity/prefix or chain corpus entry id from recovery_state_search.",
    )
    parser.add_argument(
        "--reproduction",
        help="SARIF reproduction block (or SARIF point/result JSON) as inline JSON or file path.",
    )
    parser.add_argument(
        "--profile",
        type=Path,
        help="Profile YAML path (optional when --report records profile_path).",
    )
    parser.add_argument(
        "--elf",
        type=Path,
        help="Override bootloader ELF path.",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        help="Output directory or .tar.gz archive path.",
    )
    parser.add_argument(
        "--archive",
        action="store_true",
        help="Write a .tar.gz archive instead of a plain directory.",
    )
    parser.add_argument(
        "--renode-test",
        default=DEFAULT_RENODE_TEST,
        help="Path to renode-test executable used to rebuild state if needed.",
    )
    parser.add_argument(
        "--renode-version",
        help="Explicit Renode version to record in the bundle (auto-detected by default).",
    )
    parser.add_argument(
        "--allow-renode-version",
        nargs="?",
        const="any",
        default=None,
        metavar="VERSION",
        help=(
            "Permit exporting reports recorded under a different Renode version "
            "(for example --allow-renode-version 1.17.0, 1.17.x, or any)."
        ),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Wall-clock timeout in seconds for state reconstruction (default: 300).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Repository or runtime root directory (defaults to report project_root when present).",
    )
    return parser


def _parse_export_args(
    parser: argparse.ArgumentParser,
    argv: list[str] | None,
) -> argparse.Namespace:
    args = parser.parse_args(argv)
    pos = list(args.positional or ())
    if pos:
        if args.report is None and args.reproduction is None:
            args.report = Path(pos.pop(0))
        if pos and args.point is None and args.state is None:
            args.point = str(pos.pop(0))
        if pos and args.output is None:
            args.output = Path(pos.pop(0))
        if pos:
            raise ExportReproError(f"unexpected positional arguments: {' '.join(pos)}")
    return args


def main(argv: list[str] | None = None, prog: str | None = None) -> int:
    parser = build_arg_parser(prog=prog)
    try:
        args = _parse_export_args(parser, argv)
        out_path = export_reproducer(
            report=args.report,
            point=args.point,
            state=args.state,
            reproduction=args.reproduction,
            profile=args.profile,
            elf=args.elf,
            output=args.output,
            archive=args.archive,
            renode_test=args.renode_test,
            renode_version=args.renode_version,
            allow_renode_version=args.allow_renode_version,
            timeout=args.timeout,
            repo_root=args.repo_root,
        )
        print(str(out_path), flush=True)
        return 0
    except (ExportReproError, DebugError, InputDigestError, OSError, ValueError, RuntimeError) as exc:
        prefix = prog or parser.prog
        parser.exit(2, f"{prefix}: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())

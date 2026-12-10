#!/usr/bin/env python3
"""Acceptance tests for profile_schema, generated reference, license keys, and docs key lint."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Dict, List, Set, Tuple

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import export_repro  # noqa: E402
import generate_profile_reference  # noqa: E402
import profile_loader  # noqa: E402
import profile_schema  # noqa: E402

_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_DOTTED_KEY_RE = re.compile(
    r"^[a-z][a-z0-9_]*(?:\[\d*\])?(?:\.[A-Za-z0-9_<>*-]+(?:\[\d*\])?)+$"
)

# Extensions that indicate filenames rather than dotted profile keys.
_FILE_SUFFIXES = frozenset({
    "py", "yaml", "yml", "json", "md", "repl", "elf", "bin", "csv", "txt",
    "sh", "resc", "robot", "cs", "c", "h", "rs", "toml", "log", "gz", "tar",
    "zip", "whl", "cfg", "ini", "out", "diff", "patch", "html", "xml",
})

# Non-profile dotted identifiers that share a root name with a profile section:
# report JSON fields, Python hook APIs, Linux cgroup files, or CLI/code objects.
NON_PROFILE_DOTTED_ALLOWLIST: frozenset[str] = frozenset({
    # Linux cgroup v2 files
    "memory.max",
    "memory.events",
    "memory.current",
    "memory.peak",
    "memory.high",
    "memory.swap",
    # Audit / memory report JSON fields (docs/performance-tuning.md, etc.)
    "memory.peak_rss_bytes",
    "memory.limit_bytes",
    "memory.available_bytes",
    "memory.per_worker_bytes",
    "memory.workers",
    "memory.effective_limit_bytes",
    "memory.host_total_bytes",
    "memory.host_available_bytes",
    "memory.cgroup_limit_bytes",
    "memory.cgroup_current_bytes",
    "memory.worker_rss_bytes",
    "memory.sampled_peak_rss_bytes",
    "memory.baseline_rss_bytes",
    "memory.headroom",
    "memory.growth_factor",
    "memory.cap_reason",
    "memory.oom_kills",
    "memory.process_peak_rss_bytes",
    "memory.parent_peak_rss_bytes",
    "memory.worker_peak_rss_bytes",
    "memory.total_peak_rss_bytes",
    "memory.peak_rss_mb",
    "memory.budget_bytes",
    "memory.max_worker_peak_rss_bytes",
    "memory.run_peak_rss_bytes",
    "memory.calibration_peak_rss_bytes",
    "memory.cgroup_memory_peak_bytes",
    "memory.memory_limit_bytes",
    "memory.memory_limit_source",
    # Export-repro config / report fields
    "success_criteria.image_hash_extents",
    "phase2_fault.p1_fault_at",
    "phase2_fault.p1_fault_type",
    "phase2_fault.p2_fault_at",
    "phase2_fault.p2_fault_type",
    "phase2_fault.p1_torn_word",
    "phase2_fault.p1_mram_torn_word",
    "phase2_fault.p2_mram_torn_word",
    "phase2_fault.p1_fault_semantic_state",
    "phase2_fault.p2_fault_semantic_state",
    "phase2_fault.recovery_boot_signals",
    "update_sequence.phase_records",
    "recovery_coverage.profile_block_begin_hook",
    "recovery_coverage.mechanism_selection",
    "recovery_coverage.sharding",
    "recovery_coverage.blocks_hit",
    "recovery_coverage.total_blocks",
    "recovery_coverage.functions_hit",
    "recovery_coverage.covered_blocks",
    # Stimulus Python hook API (setup_script / stimulus object)
    "stimulus.queue_frame",
    "stimulus.boot_index",
    "stimulus.previous_reset_kind",
    "stimulus.on_boot",
    "stimulus.on_reset",
    "stimulus.reset",
    "stimulus.send",
    "stimulus.send_frame",
    "stimulus.send_bytes",
    "stimulus.expect",
    "stimulus.wait",
    "stimulus.mark_complete",
    "stimulus.is_complete",
    "stimulus.state",
    "stimulus.boot_count",
    "stimulus.reset_count",
    # Report / corpus / summary fields
    "corpus.entries_available",
    "corpus.entries_replayed",
    "corpus.entries_exact",
    "corpus.entries_approximate",
    "corpus.entries_not_found",
    "corpus.entries_deferred",
    "corpus.entries_retired",
    "corpus.entries_added",
    "corpus.active_entries",
    "corpus.retired_entries",
    "corpus.schema_version",
    "corpus.entries",
    "corpus.retired",
    "corpus.replay_boots",
    "state_search.status",
    "state_search.complete",
    "state_search.stop_reason",
    "state_search.states_discovered",
    "state_search.boots_run",
    "state_search.wall_time_s",
    "state_search.chains_tested",
    "state_search.findings",
    "state_search.corpus_replay",
    "state_search.sharding",
    "state_search.read_set_reuse.hits",
    "state_search.read_set_reuse.misses",
    "state_search.snapshot_start.hits",
    "state_search.snapshot_start.misses",
    # Generic example / report object names
    "bootloader.build",
    "bootloader.version",
    "bootloader.size",
    "bootloader.name",
    "bootloader.path",
    "bootloader.bin",
    "expect.verdict",
    "known_findings.matched",
    "known_findings.unmatched",
    "target_source.source",
    "update_protocol.verdict",
    "authorization_review.verdict",
})


def lint_markdown_text(text: str, *, source_name: str = "<string>") -> List[Tuple[int, str]]:
    """Return ``[(line_no, invalid_dotted_key), ...]`` for inline code spans in Markdown."""
    issues: List[Tuple[int, str]] = []
    in_fence = False
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for match in _INLINE_CODE_RE.finditer(raw_line):
            span = match.group(1).strip()
            # Handle forms like `key: value` or `key=value`? Only lint bare dotted paths.
            if not _DOTTED_KEY_RE.match(span):
                continue
            parts = span.split(".")
            first = parts[0].split("[", 1)[0]
            last = parts[-1].split("[", 1)[0].lower()
            if last in _FILE_SUFFIXES:
                continue
            if first not in profile_schema.LINT_ROOT_SECTIONS:
                continue
            normalized = profile_schema._normalize_dotted_candidate(span)
            if span in NON_PROFILE_DOTTED_ALLOWLIST or normalized in NON_PROFILE_DOTTED_ALLOWLIST:
                continue
            if not profile_schema.is_valid_dotted_profile_key(span):
                issues.append((line_no, span))
    return issues


def _minimal_profile_dict(tmp_path: Path) -> Dict[str, object]:
    repl = tmp_path / "board.repl"
    repl.write_text(
        'cpu: CPU.CortexM @ sysbus\n    cpuType: "cortex-m4"\n'
        "flash: Memory.MappedMemory @ sysbus 0x00000000\n    size: 0x20000\n",
        encoding="utf-8",
    )
    elf = tmp_path / "boot.elf"
    elf.write_bytes(b"\x7fELFboot")
    app = tmp_path / "app.bin"
    app.write_bytes(b"\x00" * 64)
    return {
        "schema_version": 1,
        "name": "schema_test",
        "platform": str(repl.name),
        "bootloader": {"elf": str(elf.name), "entry": 0x0},
        "memory": {
            "sram": {"start": 0x20000000, "end": 0x20010000},
            "write_granularity": 4,
            "page_size": 0x400,
            "slots": {
                "exec": {"base": 0x4000, "size": 0x8000},
                "staging": {"base": 0xC000, "size": 0x8000},
            },
        },
        "images": {"exec": str(app.name), "staging": str(app.name)},
        "success_criteria": {"marker_address": 0x20000100, "marker_value": 1},
        "fault_sweep": {"evaluation_mode": "execute"},
    }


def test_generated_profile_reference_is_up_to_date() -> None:
    doc_path = ROOT / "docs" / "writing-profiles.md"
    current = doc_path.read_text(encoding="utf-8")
    expected = generate_profile_reference.splice_reference(
        current, generate_profile_reference.render_profile_reference()
    )
    assert current == expected, (
        "docs/writing-profiles.md profile key reference appendix is out of date; "
        "run: python3 scripts/generate_profile_reference.py --write"
    )


def test_every_strict_table_key_appears_in_generated_reference() -> None:
    rendered = generate_profile_reference.render_profile_reference()
    documented_tokens: Set[str] = set(_INLINE_CODE_RE.findall(rendered))

    loader_tables = {
        "_STRICT_TOP_LEVEL_KEYS": profile_loader._STRICT_TOP_LEVEL_KEYS,
        "_STRICT_SUCCESS_CRITERIA_KEYS": profile_loader._STRICT_SUCCESS_CRITERIA_KEYS,
        "_STRICT_FAULT_SWEEP_KEYS": profile_loader._STRICT_FAULT_SWEEP_KEYS,
        "_STRICT_UPDATE_TRIGGER_KEYS": profile_loader._STRICT_UPDATE_TRIGGER_KEYS,
        "_STRICT_UPDATE_PHASE_KEYS": profile_loader._STRICT_UPDATE_PHASE_KEYS,
        "_STRICT_COMPONENT_KEYS": profile_loader._STRICT_COMPONENT_KEYS,
        "_STRICT_INVARIANT_CONFIG_KEYS": profile_loader._STRICT_INVARIANT_CONFIG_KEYS,
        "_EXPECT_KEYS": profile_loader._EXPECT_KEYS,
        "_BOOT_CYCLE_HOOK_MAPPING_KEYS": profile_loader._BOOT_CYCLE_HOOK_MAPPING_KEYS,
    }
    missing: List[str] = []
    for table_name, keys in loader_tables.items():
        for key in sorted(keys):
            if key not in documented_tokens:
                missing.append(f"{table_name}.{key}")
    for section in profile_schema.PROFILE_SECTIONS:
        for key in sorted(section.strict_key_set()):
            if key not in documented_tokens:
                missing.append(f"{section.section_id}.{key}")

    assert not missing, f"Strict key-table entries missing from generated reference: {missing}"
    # Internal-only Python constructor flag must not leak into YAML key tables.
    assert "rc_injection_config_explicit" not in profile_loader._STRICT_FAULT_SWEEP_KEYS


def test_semantic_state_stage_reference_names_the_stages_the_loader_accepts() -> None:
    section = next(
        s for s in profile_schema.PROFILE_SECTIONS if s.section_id == "invariant_config"
    )
    field = next(f for f in section.fields if f.name == "semantic_state_stage")
    documented = _INLINE_CODE_RE.findall(field.description)
    default = _INLINE_CODE_RE.findall(field.default)

    assert sorted(documented) == ["fault_snapshot", "final"]
    assert default == ["final"]
    for stage in documented:
        parsed = profile_loader._parse_invariant_config({"semantic_state_stage": stage})
        assert parsed["semantic_state_stage"] == stage
    with pytest.raises(profile_loader.ProfileError, match="semantic_state_stage"):
        profile_loader._parse_invariant_config({"semantic_state_stage": "after_cut"})


def test_export_repro_license_locations_load_by_default_and_strict(tmp_path: Path) -> None:
    license_paths = profile_schema.raw_reader_paths("export_repro_license")
    assert license_paths, "export_repro_license raw reader paths must be declared in profile_schema"

    for parent_section, keys in license_paths:
        for key in keys:
            data = _minimal_profile_dict(tmp_path)
            data["target_source"] = {
                "name": "demo-target",
                "repository": "https://example.invalid/demo-target",
                "commit": "a" * 40,
                "build_command": "make boot.elf",
            }
            if parent_section is None:
                data[key] = "GPL-3.0-only"
            elif parent_section == "target_source":
                assert isinstance(data["target_source"], dict)
                data["target_source"][key] = "GPL-3.0-only"
            elif parent_section == "bootloader":
                assert isinstance(data["bootloader"], dict)
                data["bootloader"][key] = "GPL-3.0-only"
            else:
                raise AssertionError(f"Unexpected license parent section: {parent_section}")

            p = tmp_path / f"prof_{parent_section or 'root'}_{key}.yaml"
            p.write_text(yaml.safe_dump(data), encoding="utf-8")

            # Loads both by default and strictly (using relative paths).
            loaded_default = profile_loader.load_profile(p, repo_root=tmp_path)
            loaded_strict = profile_loader.load_profile(p, strict=True, repo_root=tmp_path)
            assert loaded_default.name == "schema_test"
            assert loaded_strict.name == "schema_test"

            # Exporter actually reads this exact location and classifies it.
            target = SimpleNamespace(
                profile=loaded_default,
                elf_path=tmp_path / "boot.elf",
            )
            decision = export_repro.classify_target_license(
                target=target,  # type: ignore[arg-type]
                report_data=None,
                raw_profile=data,
                repo_root=tmp_path,
            )
            assert decision.redistributable is False, (
                f"export_repro did not detect license at {parent_section or 'root'}.{key}"
            )
            assert "GPL-3.0-only" in decision.license_spdx
            assert decision.fetch_and_build_script is not None
            assert "make boot.elf" in decision.fetch_and_build_script


def test_docs_dotted_profile_key_lint_catches_invalid_keys() -> None:
    sample_bad = (
        "Set `read_fault_config.regions` and `bootloader.region` and "
        "`writeback.flush_trigger` and `fault_sweep.heuristic_config`.\n"
    )
    issues = lint_markdown_text(sample_bad)
    flagged = {key for _line, key in issues}
    assert flagged == {
        "read_fault_config.regions",
        "bootloader.region",
        "writeback.flush_trigger",
        "fault_sweep.heuristic_config",
    }

    sample_good = (
        "Set `read_fault_config.target_regions`, `bootloader_region.base`, "
        "`writeback.barriers`, `fault_sweep.heuristic.tier2_step`, "
        "`target_source.license`, `bootloader.license_spdx`, and "
        "`multi_component.components[].flash_backend`.\n"
    )
    assert lint_markdown_text(sample_good) == []


def test_docs_dotted_profile_keys_match_schema() -> None:
    all_issues: List[str] = []
    for doc_path in sorted((ROOT / "docs").glob("*.md")):
        issues = lint_markdown_text(
            doc_path.read_text(encoding="utf-8"),
            source_name=str(doc_path.relative_to(ROOT)),
        )
        for line_no, key in issues:
            all_issues.append(f"{doc_path.relative_to(ROOT)}:{line_no}: `{key}`")

    assert not all_issues, (
        "Found backticked dotted profile keys in docs/*.md that are not in "
        "scripts/profile_schema.py:\n  " + "\n  ".join(all_issues)
    )

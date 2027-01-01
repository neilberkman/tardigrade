#!/usr/bin/env python3
"""Single source of truth for Tardigrade profile YAML keys and schema metadata.

Consumed by:
- ``scripts/profile_loader.py`` to build strict and default key tables.
- ``scripts/export_repro.py`` to read raw license metadata keys.
- ``scripts/generate_profile_reference.py`` to render the generated key
  reference appendix in ``docs/writing-profiles.md``.
- ``tests/test_profile_schema_and_docs_lint.py`` to check docs key references
  and keep the generated reference synchronized.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class FieldSpec:
    """Declarative specification for one profile key."""

    name: str
    type: str
    default: str = "—"
    condition: str = "always"
    description: str = ""
    aliases: Tuple[str, ...] = ()
    raw_reader: Optional[str] = None
    in_strict_table: bool = True

    def strict_names(self) -> Tuple[str, ...]:
        if not self.in_strict_table:
            return ()
        return (self.name,) + tuple(self.aliases)


@dataclass(frozen=True)
class SectionSpec:
    """Schema table for one profile YAML mapping section."""

    section_id: str
    path: str
    title: str
    fields: Tuple[FieldSpec, ...]
    description: str = ""
    dynamic_keys: bool = False

    def strict_key_set(self) -> FrozenSet[str]:
        keys: List[str] = []
        for field in self.fields:
            keys.extend(field.strict_names())
        return frozenset(keys)


def _f(
    name: str,
    type_name: str,
    default: str = "—",
    condition: str = "always",
    description: str = "",
    *,
    aliases: Tuple[str, ...] = (),
    raw_reader: Optional[str] = None,
    in_strict_table: bool = True,
) -> FieldSpec:
    return FieldSpec(
        name=name,
        type=type_name,
        default=default,
        condition=condition,
        description=description,
        aliases=aliases,
        raw_reader=raw_reader,
        in_strict_table=in_strict_table,
    )


PROFILE_SECTIONS: Tuple[SectionSpec, ...] = (
    SectionSpec(
        section_id="profile",
        path="profile",
        title="Top-level profile keys",
        description="Root keys of a profile YAML document.",
        fields=(
            _f("schema_version", "int", "required", "always", "Profile schema version (currently `1`)."),
            _f("base_profile", "string (path)", "none", "resolved before validation", "Optional parent profile YAML whose mappings merge under this profile.", in_strict_table=False),
            _f("name", "string", "required", "always", "Unique identifier for the profile."),
            _f("description", "string", "`\"\"`", "always", "Human-readable description of the audit scenario."),
            _f("platform", "string (path)", "required", "always", "Path to the Renode `.repl` platform description."),
            _f("bootloader", "mapping", "required", "always", "Bootloader ELF, entry point, algorithm, and optional provenance/license keys."),
            _f("memory", "mapping", "required", "always", "SRAM, slot layout, write granularity, page size, erase/retained/volatile regions, and flash timing/wear."),
            _f("images", "mapping<slot, path>", "`{}`", "always", "Mapping of slot name to firmware binary path."),
            _f("input_sha256", "mapping<profile key, SHA-256>", "`{}`", "always", "Expected SHA-256 digests of the original input files. For supported keys, see [Pinning image and ELF contents](#pinning-image-and-elf-contents)."),
            _f("pre_boot_state", "list<mapping>", "`[]`", "always", "Explicit 32-bit memory writes applied before the first boot."),
            _f("update_trigger", "string | mapping", "none", "always", "Named trigger preset (`auto` opts into automatic trigger discovery in `execute` mode when `pre_boot_state` and `update_sequence` are absent; omitting `update_trigger` does not enable discovery) or MCUboot/custom trailer configuration."),
            _f("setup_script", "string | mapping", "none", "always", "Python setup hook executed before booting (or `{path, phases, on_recovery}`)."),
            _f("setup_phases", "list<string>", "none", "with `setup_script`", "Phases in which `setup_script` runs (`calibration`, `sweep`, `recovery`)."),
            _f("setup_on_recovery", "bool", "`false`", "with `setup_script`", "Whether `setup_script` also runs before recovery boots."),
            _f("setup_args", "mapping<string, any>", "`{}`", "with `setup_script`", "JSON-compatible keyword arguments passed to `setup_script`."),
            _f("stimulus", "mapping", "`{}`", "always", "Stimulus completion requirements for UART/bus-driven firmware."),
            _f("stimulus_frames", "list<mapping>", "`[]`", "always", "Scripted input frames delivered to a peripheral during emulation."),
            _f("bundle_support_files", "list<path>", "`[]`", "always", "Additional support files copied into exported reproducer bundles."),
            _f("emulation", "mapping", "`{advance_immediately: true}`", "always", "Emulation clock settings (for example `advance_immediately`)."),
            _f("machine_properties", "mapping<periph, mapping>", "`{}`", "always", "Renode peripheral property overrides applied after loading the platform.", aliases=("peripheral_properties",)),
            _f("flash_backend", "string", "required on fault-backend platforms", "always", "Name of the fault-injection flash/NVM peripheral in the platform `.repl`."),
            _f("nvm_controller", "string", "none", "NVM controller faults", "Name of the `GenericNvmController` peripheral in the platform `.repl`."),
            _f("otp_peripheral", "string", "none", "OTP fuse faults", "Name of the `FaultableOTP` peripheral in the platform `.repl`."),
            _f("extra_peripherals", "list<path>", "`[]`", "always", "Additional C# peripheral source files compiled into Renode."),
            _f("state_probe", "string | mapping", "none", "always", "Python probe script and contract used to inspect semantic firmware state."),
            _f("success_criteria", "mapping", "required", "always", "Checks that determine whether a boot succeeded."),
            _f("success_criteria_overrides", "mapping<fault_type, mapping>", "`{}`", "always", "Per-fault-type overrides for selected `success_criteria` keys."),
            _f("fault_sweep", "mapping", "defaults", "always", "Fault types, evaluation mode, sweep strategy, timing, phase-2, and state-search settings."),
            _f("update_sequence", "list<mapping>", "`[]`", "always", "Ordered multi-phase update scenario combining clean setup and faulted phases."),
            _f("state_fuzzer", "mapping", "disabled", "always", "Synthetic persistent-metadata fuzzer configuration."),
            _f("security_policy", "mapping", "none", "always", "Declared anti-rollback, minimum-version, and TOCTOU policy assertions."),
            _f("update_protocol", "mapping", "none", "always", "Static update-protocol analyzer model (content, bindings, events, sequences)."),
            _f("authorization_review", "mapping", "none", "always", "Static authorization-review analyzer model (scalars, collections, digests, events, sequences)."),
            _f("firmware_elf", "string (path)", "none", "always", "Optional application firmware ELF used for symbol lookups and diagnostics."),
            _f("symbols_elf", "string (path)", "none", "always", "Optional ELF providing symbols instead of or alongside `bootloader.elf`."),
            _f("fuzz_corpus", "string (path)", "none", "always", "Optional fuzzing corpus path for crash-to-profile workflows."),
            _f("expect", "mapping", "regression defaults", "always", "Expected audit verdict, control outcome, and per-point expectations."),
            _f("semantic_assertions", "mapping", "`{}`", "with `state_probe`", "Expected semantic state values on control, faulted, always, or named phases."),
            _f("invariants", "list<string>", "`[]`", "always", "Built-in or custom invariant names evaluated on every sweep result."),
            _f("invariant_providers", "string | list<path>", "`[]`", "always", "Custom Python modules supplying additional invariant functions."),
            _f("invariant_config", "mapping", "`{}`", "with `invariants`", "Configuration sub-blocks for built-in and custom invariants."),
            _f("initial_states", "list<mapping>", "`[]`", "always", "Multiple starting-state variants expanded into separate sweep runs."),
            _f("metadata_fault_regions", "list<mapping>", "`[]`", "always", "Named flash/NVM metadata regions targeted by metadata faults or ownership checks."),
            _f("multi_component", "mapping", "none", "always", "Multi-SoC / multi-component coordinated fault-injection configuration."),
            _f("nvs_region", "mapping", "none", "always", "NVS storage region bounds and optional initial snapshot."),
            _f("bootloader_region", "mapping", "none", "always", "Top-level bootloader flash region `{base, size}` for integrity and ownership checks."),
            _f("boot_register_pre_writes", "list<mapping>", "`[]`", "always", "Register `{address, value}` writes applied before boot."),
            _f("boot_registers", "list<mapping>", "`[]`", "always", "Named registers `{address, name}` sampled after boot."),
            _f("write_order_constraints", "list<mapping>", "`[]`", "always", "Ordering constraints between persistent write address ranges."),
            _f("residual_image", "mapping", "none", "always", "Pre-existing residual firmware image seeded into a slot before the sweep."),
            _f("scenario", "string", "`runtime`", "always", "Profile scenario kind (`runtime` or `freshness_oracle`)."),
            _f("skip_self_test", "bool", "`false`", "always", "Exclude this profile from automated self-test runs.", raw_reader="self_test"),
            _f("requires_build", "string", "none", "always", "Optional build command or preparation instructions printed when declared runtime inputs are missing."),
            _f("strict_validation", "bool", "`false`", "always", "Opt the profile into strict validation on every load."),
            _f("persistent_state_layout", "mapping", "none", "always", "Security-state erase regions and field layout for write-order and cutpoint analysis."),
            _f("ownership_manifest_complete", "bool", "`false`", "always", "Assert that declared slots, partitions, and regions completely map durable memory."),
            _f("terminal_error_paths", "list<mapping>", "`[]`", "always", "Terminal error-handler escape specifications."),
            _f("boundary_campaigns", "list<mapping>", "`[]`", "execute + `update_sequence`", "Parameterized boundary-value campaigns across integer widths and capacities."),
            _f("target_source", "string | mapping", "none", "always", "Declared upstream target provenance (`name`, `repository`, `revision`/`commit`, `license`)."),
            _f("license", "string", "none", "always", "Declared target SPDX license identifier evaluated by reproducer export.", aliases=("license_spdx",), raw_reader="export_repro_license"),
            _f("known_findings", "mapping | list<mapping>", "`[]`", "always", "Named finding matchers for classifying known issues in audit reports."),
            _f("driver_functions", "list<string>", "`[]`", "always", "Flash/storage driver function names stripped from call-chain keys."),
        ),
    ),
    SectionSpec(
        section_id="emulation",
        path="emulation",
        title="Emulation settings (`emulation`)",
        description="Renode emulation clock settings.",
        fields=(
            _f(
                "advance_immediately",
                "bool",
                "`true`",
                "execute mode",
                "Enable Renode `emulation SetGlobalAdvanceImmediately` so idle wait-for-interrupt time advances without host-clock pacing. Set `false` for targets whose stimulus or peripherals depend on host pacing.",
            ),
        ),
    ),
    SectionSpec(
        section_id="bootloader",
        path="bootloader",
        title="`bootloader`",
        fields=(
            _f("elf", "string (path)", "required", "always", "Path to the bootloader ELF binary."),
            _f("entry", "int (address)", "required", "always", "Reset or entry address of the bootloader."),
            _f("algorithm", "string", "none", "always", "Optional bootloader algorithm tag (e.g. `swap-move`, `swap-scratch`, `overwrite-only`)."),
            _f("driver_functions", "list<string>", "`[]`", "always", "Driver function names stripped from call chains (merged with top-level `driver_functions`)."),
            _f("license", "string", "none", "always", "Declared bootloader SPDX license identifier evaluated by reproducer export.", aliases=("license_spdx",), raw_reader="export_repro_license"),
        ),
    ),
    SectionSpec(
        section_id="target_source",
        path="target_source",
        title="`target_source`",
        fields=(
            _f("name", "string", "none", "always", "Human-readable upstream target name."),
            _f("repository", "string", "none", "always", "Upstream repository URL or identifier."),
            _f("revision", "string", "required (or `commit`)", "always", "Immutable target source revision identifier."),
            _f("commit", "string (hex SHA)", "required (or `revision`)", "always", "Full Git SHA-1/SHA-256 commit ID (canonicalized into `revision`)."),
            _f("license", "string", "none", "always", "Declared target-source SPDX license identifier evaluated by reproducer export.", aliases=("license_spdx",), raw_reader="export_repro_license"),
            _f("build_command", "string", "none", "always", "Optional build command emitted into `fetch_and_build.sh` for non-redistributable reproducer exports.", raw_reader="export_repro_build"),
        ),
    ),
    SectionSpec(
        section_id="memory",
        path="memory",
        title="`memory`",
        fields=(
            _f("sram", "mapping", "required", "always", "SRAM address bounds (`start`, `end`)."),
            _f("write_granularity", "int", "`4`", "always", "Minimum flash/NVM write alignment in bytes (must be `>= 1`)."),
            _f("page_size", "int", "model unit, otherwise `4096`", "always", "Run erase sector/page fallback in bytes; an explicit value must agree with the storage model's unit. MRAM uses the declared value or 4096 independently of its program word."),
            _f("erase_fill", "int (0..255)", "`0xFF` (backend default)", "always", "Byte value produced by an erase operation."),
            _f("slots", "mapping<name, mapping>", "required", "always", "Named firmware image slots (`base`, `size`, optional `compiled_offset`)."),
            _f("flash_timing", "string | bool | mapping", "`off`", "`mode: runtime`, `evaluation_mode: execute`", "Datasheet flash program/erase timing model (`off`, `typical`, `maximum`, or `{program_us, erase_us}`)."),
            _f("flash_wear", "string | bool | mapping", "`off`", "`scenario: runtime`, `evaluation_mode: execute`", "Flash endurance tracking or wear-failure injection (`off` or `{mode, endurance_cycles, seed, cycles}`)."),
            _f("word_wear", "string | bool | mapping", "`off`", "word-granular memory model, `evaluation_mode: execute`", "Wear of one program unit by its count of completed programs (`off` or `{correctable_after, uncorrectable_after}`). A campaign control, not a datasheet behaviour."),
            _f("bootloader_region", "mapping", "none", "always", "Bootloader flash region `{base, size}`."),
            _f("trace_address_map", "list<mapping>", "`[]`", "always", "Offset-to-address translation intervals for write/erase traces."),
            _f("erase_regions", "list<mapping>", "`[]`", "always", "Declared durable flash erase regions and sector sizes."),
            _f("postmortem_partitions", "list<mapping>", "`[]`", "always", "Partitions captured and inspected during postmortem analysis."),
            _f("volatile_regions", "list<mapping> | `auto`", "`[]`", "always", "Volatile RAM/retention regions cleared across power loss."),
            _f("retained_regions", "list<mapping>", "`[]`", "always", "Battery-backed RAM regions preserved across power loss when `vbat_present` is true."),
            _f("vbat_present", "bool", "none", "with `retained_regions`", "Whether VBAT power preserves `retained_regions` across power cuts."),
            _f("persistent_ranges", "list<mapping>", "`[]`", "always", "Named persistent byte ranges referenced by state search and ownership checks."),
        ),
    ),
    SectionSpec(
        section_id="memory.sram",
        path="memory.sram",
        title="`memory.sram`",
        fields=(
            _f("start", "int (address)", "required", "always", "Inclusive SRAM start address."),
            _f("end", "int (address)", "required", "always", "Exclusive SRAM end address."),
        ),
    ),
    SectionSpec(
        section_id="memory.slots.*",
        path="memory.slots.<name>",
        title="`memory.slots.<name>`",
        fields=(
            _f("base", "int (address)", "required", "always", "Base address of the slot."),
            _f("size", "int (bytes)", "required", "always", "Size of the slot in bytes."),
            _f("compiled_offset", "int (bytes)", "none", "always", "Optional flash offset expected by compiled partition-map checks."),
        ),
    ),
    SectionSpec(
        section_id="memory.erase_regions[]",
        path="memory.erase_regions[]",
        title="`memory.erase_regions[]`",
        fields=(
            _f("base", "int (address)", "required", "always", "Base address of the erase region."),
            _f("size", "int (bytes)", "required", "always", "Total byte length of the erase region."),
            _f("name", "string", "none", "always", "Optional label for the region."),
            _f("sector_size", "int (bytes)", "none", "always", "Erase sector size within this region.", aliases=("erase_size",)),
        ),
    ),
    SectionSpec(
        section_id="memory.postmortem_partitions[]",
        path="memory.postmortem_partitions[]",
        title="`memory.postmortem_partitions[]`",
        fields=(
            _f("base", "int (address)", "required", "always", "Base address of the partition."),
            _f("size", "int (bytes)", "required", "always", "Total byte length of the partition."),
            _f("name", "string", "none", "always", "Label for the partition."),
            _f("sector_size", "int (bytes)", "none", "always", "Sector size of the partition.", aliases=("erase_size",)),
            _f("parent", "string", "none", "always", "Optional containing owner name for nested ownership manifests."),
        ),
    ),
    SectionSpec(
        section_id="memory.volatile_regions[]",
        path="memory.volatile_regions[]",
        title="`memory.volatile_regions[]`",
        fields=(
            _f("base", "int (address)", "required", "always", "Base address of the volatile region."),
            _f("size", "int (bytes)", "required", "always", "Size of the volatile region in bytes."),
            _f("name", "string", "none", "always", "Optional label for the region."),
            _f("fill", "int (0..255)", "`0`", "always", "Byte written across the region before a recovery or follow-up boot, in place of zero."),
            _f("fill_file", "string (path)", "none", "always", "File whose bytes are written from the region base before a recovery or follow-up boot; at most the region size and 4096 bytes. Bytes past the file take `fill`."),
        ),
    ),
    SectionSpec(
        section_id="memory.retained_regions[]",
        path="memory.retained_regions[]",
        title="`memory.retained_regions[]`",
        fields=(
            _f("base", "int (address)", "required", "always", "Base address of the retained region."),
            _f("size", "int (bytes)", "required", "always", "Size of the retained region in bytes."),
            _f("name", "string", "none", "always", "Optional label for the region."),
            _f("fill", "int (0..255)", "`0`", "always", "Byte fill value used when VBAT is absent."),
        ),
    ),
    SectionSpec(
        section_id="memory.persistent_ranges[]",
        path="memory.persistent_ranges[]",
        title="`memory.persistent_ranges[]`",
        fields=(
            _f("name", "string", "none", "always", "Optional name referenced by `state_search.address_ranges` or `metadata_fault_regions`."),
            _f("base", "int (address)", "required (or `start`/`end`)", "always", "Start address when using `{base, size}` form."),
            _f("size", "int (bytes)", "required with `base`", "always", "Length in bytes when using `{base, size}` form."),
            _f("start", "int (address)", "required (or `base`/`size`)", "always", "Inclusive start address when using `{start, end}` form."),
            _f("end", "int (address)", "required with `start`", "always", "Inclusive/exclusive end address when using `{start, end}` form."),
        ),
    ),
    SectionSpec(
        section_id="memory.bootloader_region",
        path="memory.bootloader_region",
        title="`memory.bootloader_region` / `bootloader_region`",
        fields=(
            _f("base", "int (address)", "required", "always", "Base address of the bootloader flash region."),
            _f("size", "int (bytes)", "required", "always", "Size of the bootloader flash region in bytes."),
        ),
    ),
    SectionSpec(
        section_id="memory.trace_address_map[]",
        path="memory.trace_address_map[]",
        title="`memory.trace_address_map[]`",
        fields=(
            _f("offset_start", "int", "required", "always", "Inclusive trace-offset start of the mapped interval."),
            _f("offset_end", "int", "required", "always", "Exclusive trace-offset end of the mapped interval."),
            _f("address_addend", "int", "required", "always", "Signed addend translating trace offsets to CPU addresses."),
        ),
    ),
    SectionSpec(
        section_id="memory.flash_timing",
        path="memory.flash_timing",
        title="`memory.flash_timing` (mapping form)",
        fields=(
            _f("program_us", "int (> 0)", "required in mapping form", "`mode: runtime`, `evaluation_mode: execute`", "Flash program latency in microseconds."),
            _f("erase_us", "int (> 0)", "required in mapping form", "`mode: runtime`, `evaluation_mode: execute`", "Flash sector erase latency in microseconds."),
        ),
    ),
    SectionSpec(
        section_id="memory.flash_wear",
        path="memory.flash_wear",
        title="`memory.flash_wear` (mapping form)",
        fields=(
            _f("mode", "string", "`count`", "`scenario: runtime`, `evaluation_mode: execute`", "Wear mode: `count` (track cycles) or `fail` (inject wear failures)."),
            _f("endurance_cycles", "int", "none", "`mode: fail`", "Erase endurance limit before wear failures occur."),
            _f("seed", "int (uint32)", "`0`", "always", "PRNG seed for probabilistic wear failure."),
            _f("cycles", "int (>= 1)", "`1`", "always", "Simulated prior erase cycles."),
        ),
    ),
    SectionSpec(
        section_id="pre_boot_state[]",
        path="pre_boot_state[]",
        title="`pre_boot_state[]`",
        fields=(
            _f("address", "int (address)", "required", "always", "Target bus address written before boot."),
            _f("u32", "int (uint32)", "required", "always", "32-bit little-endian word written to `address`."),
        ),
    ),
    SectionSpec(
        section_id="update_trigger",
        path="update_trigger",
        title="`update_trigger`",
        fields=(
            _f("type", "string", "required", "always", "Trigger generator type (e.g. `mcuboot_trailer`, `mcuboot_revert`, `none`)."),
            _f("slot", "string", "`staging`", "always", "Target slot name where the trigger trailer is written."),
            _f("max_align", "int", "`8`", "always", "MCUboot flash alignment (`1`, `2`, `4`, `8`, `16`, or `32`)."),
            _f("unprotected_tlv_sizes", "int (uint32)", "none", "MCUboot trailers", "Unprotected TLV sizes word written ahead of `swap_info` in the trailer."),
            _f("image_ok", "int (0..255)", "none", "MCUboot trailers", "Explicit `image_ok` trailer byte value (e.g. `0x01` confirmed, `0xFF` unconfirmed)."),
            _f("copy_done", "int (0..255)", "none", "MCUboot trailers", "Explicit `copy_done` trailer byte value."),
            _f("swap_info", "int (0..255)", "none", "MCUboot trailers", "Explicit `swap_info` trailer byte value."),
            _f("swap_type", "int", "none", "MCUboot trailers", "Explicit MCUboot swap type field."),
            _f("image_num", "int", "`0`", "MCUboot trailers", "Image pair index for multi-image MCUboot layouts."),
            _f("swap_size", "int", "none", "MCUboot trailers", "Explicit swap size recorded in the trailer."),
            _f("hdr_len", "int", "none", "MCUboot trailers", "Image header length override."),
            _f("version", "string", "none", "MCUboot trailers", "Optional trailer version tag."),
        ),
    ),
    SectionSpec(
        section_id="setup_script",
        path="setup_script",
        title="`setup_script` (mapping form)",
        fields=(
            _f("path", "string (path)", "required", "always", "Path to the Python setup hook script; call `record_notice(text)` to include informational text in the audit report."),
            _f("phases", "list<string>", "none", "always", "Phases where the setup script runs."),
            _f("on_recovery", "bool", "`false`", "always", "Whether to re-run the setup script on recovery boots."),
        ),
    ),
    SectionSpec(
        section_id="state_probe",
        path="state_probe",
        title="`state_probe`",
        fields=(
            _f("script", "string (path)", "required", "always", "Path to the Python state-probe module exporting `collect_state()`."),
            _f("required_paths", "string | list<string>", "`[]`", "always", "Dotted state paths that must be present in probe output."),
            _f("contract_version", "int | string", "none", "always", "Optional expected probe contract version."),
            _f("format", "string", "none", "always", "Optional probe output format identifier."),
            _f("config", "mapping", "`{}`", "always", "Free-form configuration mapping passed to the probe script."),
        ),
    ),
    SectionSpec(
        section_id="success_criteria",
        path="success_criteria",
        title="`success_criteria`",
        fields=(
            _f("vtor_in_slot", "string", "none", "always", "Declared slot name (or `any`) that Cortex-M VTOR must point into."),
            _f("vector_table_offset", "int", "`0`", "with `vtor_in_slot`", "Offset from slot base to the application vector table (e.g. MCUboot header size)."),
            _f("pc_in_slot", "string", "none", "always", "Declared slot name (or `any`) that PC must reside in after boot."),
            _f("marker_address", "int (address)", "none", "always", "Address checked against `marker_value` after boot."),
            _f("marker_value", "int (uint32)", "none", "with `marker_address`", "Expected 32-bit word at `marker_address`."),
            _f("image_hash", "bool", "`false`", "effective only in `evaluation_mode: execute`", "Verify SHA-256 of the booted slot matches an allowed image."),
            _f("expected_image", "string", "none", "always", "Declared image key in `images` expected on a clean/upgraded boot."),
            _f("allowed_images", "list<string>", "`[]`", "always", "Declared image keys considered valid booted images."),
            _f("previous_image", "string", "none", "always", "Declared image key representing a valid rollback to the prior image."),
            _f("image_hash_slot", "string", "`exec` (or `any`)", "with `image_hash`", "Declared slot name to hash, or `any` to check all declared slots."),
            _f("image_hash_extent", "string | int", "`auto`", "with `image_hash`", "Byte extent hashed (`auto`, `slot`, `image`, or explicit byte count)."),
            _f("otadata_expect", "string | mapping", "none", "ESP32/OTA targets", "Expected active OTA partition metadata after boot."),
            _f("otadata_expect_scope", "string", "`always`", "with `otadata_expect`", "Scope where `otadata_expect` applies (`always`, `control`, `faulted`)."),
            _f("bootloader_integrity", "bool", "`false`", "always", "Verify bootloader flash bytes are unmodified after boot."),
            _f("config_checks", "list<mapping>", "`[]`", "always", "Post-boot memory/register configuration assertions."),
            _f("boot_register_values", "mapping<name, int>", "`{}`", "with `boot_registers` and the `boot_registers_match` invariant, in `evaluation_mode: execute`", "Expected values for named `boot_registers`, compared by the `boot_registers_match` invariant."),
            _f("max_reset_vector_offset", "int", "none", "always", "Maximum allowed offset of the reset vector from slot base."),
            _f("memory_checks", "list<mapping>", "`[]`", "always", "Post-boot word/halfword/byte memory comparison assertions."),
            _f("terminal_after_reset", "bool", "`false`", "`evaluation_mode: execute`", "Require execution to reach a terminal state after reset."),
            _f("allow_fault_after_success", "bool", "`false`", "`evaluation_mode: execute`", "Suppress deliberate post-success fault handlers (`IPSR` 2-6: NMI, HardFault, MemManage, BusFault, UsageFault; fault-vector entry; and active-handler `CFSR`/`HFSR`) when all success criteria held before the fault and still hold at run end."),
            _f("approved_image_running", "mapping", "none", "`evaluation_mode: execute`", "Verify an approved image continues executing across a post-boot dwell window."),
        ),
    ),
    SectionSpec(
        section_id="success_criteria.approved_image_running",
        path="success_criteria.approved_image_running",
        title="`success_criteria.approved_image_running`",
        fields=(
            _f("slot", "string", "`exec`", "`evaluation_mode: execute`", "Slot name expected to hold the running image."),
            _f("images", "list<string>", "from `allowed_images`/`expected_image`", "`evaluation_mode: execute`", "Declared image names approved to run."),
            _f("dwell_s", "float (> 0)", "`0.25`", "`evaluation_mode: execute`", "Emulated dwell duration in seconds after reaching the image."),
        ),
    ),
    SectionSpec(
        section_id="success_criteria.memory_checks[]",
        path="success_criteria.memory_checks[]",
        title="`success_criteria.memory_checks[]`",
        fields=(
            _f("address", "int (address)", "required (or `symbol`)", "always", "Memory address to read."),
            _f("symbol", "string", "required (or `address`)", "always", "ELF symbol name resolved to an address."),
            _f("expected_value", "int", "required", "always", "Expected integer value."),
            _f("mask", "int", "none", "always", "Optional bitmask applied before comparing."),
            _f("op", "string", "`eq`", "always", "Comparison operator (`eq`, `ne`, `gt`, `ge`, `lt`, `le`)."),
            _f("image", "string", "none", "always", "Optional image name restricting when this check applies."),
            _f("width", "int (1|2|4)", "`4`", "always", "Read width in bytes."),
        ),
    ),
    SectionSpec(
        section_id="success_criteria.config_checks[]",
        path="success_criteria.config_checks[]",
        title="`success_criteria.config_checks[]`",
        fields=(
            _f("address", "int (address)", "required (or `symbol`)", "always", "Address to read."),
            _f("symbol", "string", "required (or `address`)", "always", "ELF symbol resolved to an address."),
            _f("expected", "int", "none", "always", "Exact expected value."),
            _f("nonzero", "bool", "`false`", "always", "Require the read value to be non-zero."),
            _f("range", "mapping `{min, max}`", "none", "always", "Inclusive numeric bounds `{min, max}`."),
            _f("mask", "int", "none", "with `expected_masked`", "Bitmask applied before checking `expected_masked`."),
            _f("expected_masked", "int", "none", "with `mask`", "Expected value after `(value & mask)`."),
            _f("image", "string", "none", "always", "Optional image name restricting when this check applies."),
        ),
    ),
    SectionSpec(
        section_id="success_criteria.config_checks[].range",
        path="success_criteria.config_checks[].range",
        title="`success_criteria.config_checks[].range`",
        fields=(
            _f("min", "int", "required", "always", "Inclusive minimum value."),
            _f("max", "int", "required", "always", "Inclusive maximum value."),
        ),
    ),
    SectionSpec(
        section_id="success_criteria_overrides.*",
        path="success_criteria_overrides.<fault_type>",
        title="`success_criteria_overrides.<fault_type>`",
        fields=(
            _f("vtor_in_slot", "string", "inherited", "always", "Override `vtor_in_slot` for this fault type."),
            _f("image_hash", "bool", "inherited", "always", "Override `image_hash` for this fault type."),
            _f("image_hash_slot", "string", "inherited", "always", "Override `image_hash_slot` for this fault type."),
            _f("memory_checks", "list<mapping>", "inherited", "always", "Override `memory_checks` for this fault type."),
            _f("config_checks", "list<mapping>", "inherited", "always", "Override `config_checks` for this fault type."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep",
        path="fault_sweep",
        title="`fault_sweep`",
        fields=(
            _f("mode", "string", "`runtime`", "always", "Sweep execution mode (only `runtime` is supported)."),
            _f("max_writes", "int | `auto`", "`auto`", "always", "Maximum write points to plan (`0` for control-only, or `auto` from calibration)."),
            _f("max_otp_blows", "int (> 0)", "none", "OTP platforms", "Cap on planned OTP fuse-blow fault points."),
            _f("max_writes_cap", "int (> 0)", "`100000`", "always", "Safety ceiling for enumerated write indices, including explicit `max_writes`. Execute-mode automatic calibration (including trigger discovery and cached calibration) refuses totals above the cap or evidence that the count was truncated by it; raise the cap and recalibrate, or use an explicit integer. A completed automatic calibration equal to the cap is accepted. Geometry-derived state-mode counts and explicit integer bounds can be capped. Single-profile audits then record `summary.runtime_sweep.writes_cap`, set `has_warnings: true`, and append the uncut requested range to the verdict. Component sweeps cap each component independently and retain its pre-cap count. Explicit trace-selected or multi-fault cuts can lie beyond this enumeration ceiling."),
            _f("max_step_limit", "int (> 0)", "none", "always", "Maximum CPU instructions per boot before timeout."),
            _f("run_duration", "float | string (> 0)", "`\"0.5\"`", "always", "Emulated virtual-time budget per boot in seconds."),
            _f("calibration_time_slice", "float | string (> 0)", "none", "always", "Emulated polling interval during calibration in seconds."),
            _f("phase1_time_slice", "float | string (> 0)", "none", "always", "Emulated polling interval during Phase 1 fault runs in seconds."),
            _f("phase2_time_slice", "float | string (> 0)", "`calibration_time_slice`", "always", "Emulated polling interval during Phase 2 recovery runs in seconds."),
            _f("phase1_wall_timeout_s", "float (> 0)", "none", "always", "Wall-clock timeout in seconds for Phase 1 runs."),
            _f("phase2_wall_timeout_s", "float (> 0)", "`30.0`", "always", "Wall-clock timeout in seconds for Phase 2 recovery runs."),
            _f("runfor_watchdog_timeout_s", "float (> 0)", "`300.0`", "always", "Host wall-clock watchdog timeout for a single Renode `RunFor` call."),
            _f("fault_types", "list<string>", "`[power_loss]`", "always", "Fault types to plan and inject during the single-fault sweep."),
            _f("evaluation_mode", "string", "platform-derived (`execute` or `state`)", "always", "Recovery evaluation mode: `execute` (re-boot target) or `state` (inspect vector/flash state)."),
            _f("sweep_strategy", "string", "`heuristic`", "always", "Point selection strategy: `heuristic`, `exhaustive`, or `distinct_states`."),
            _f("sweep_hash_bypass_symbols", "list<string>", "`[]`", "always", "Optional verification symbols bypassed during calibration/sweep speedup."),
            _f("progress_stall_timeout_s", "float (>= 0)", "none", "always", "Emulated-time progress-stall timeout after writes settle (`0` disables); set above the longest silent computation of a correct recovery (such as image verification)."),
            _f("boot_cycles", "int (>= 1)", "`1`", "always", "Number of consecutive post-fault boot cycles evaluated per point."),
            _f("boot_cycle_hook", "string | mapping", "none", "`boot_cycles >= 2`", "Hook executed between consecutive boot cycles (or `{path|script, mutates_state, skip_on_terminal_fault}`)."),
            _f("boot_cycle_hook_mutates_state", "bool", "`true`", "with `boot_cycle_hook`", "Whether `boot_cycle_hook` may mutate persistent state."),
            _f("boot_cycle_hook_skip_on_terminal_fault", "bool", "`false`", "with `boot_cycle_hook`", "Skip running `boot_cycle_hook` when a boot already ended in a terminal fault."),
            _f("firmware_reset_symbol", "string", "none", "always", "ELF symbol indicating firmware-initiated reset."),
            _f("stimulus_tick_counter_symbol", "string", "none", "with `stimulus_frames`", "ELF symbol of the firmware tick counter for `not_before_tick` delivery."),
            _f("stimulus_scheduler_state_symbol", "string", "none", "with `stimulus_frames`", "ELF symbol of the firmware scheduler state for stimulus handoff."),
            _f("setup_once_per_machine", "bool", "`false`", "always", "Run `setup_script` once per worker machine instead of per point."),
            _f("vtor_settle_iters", "int (>= 0)", "`0`", "always", "Extra settle iterations after VTOR enters the target slot."),
            _f("tracking_start_address", "int (>= 0)", "`0`", "always", "PC address at which write/erase tracking starts during Phase 1."),
            _f("tracking_start_symbol", "string", "none", "always", "ELF symbol resolved to `tracking_start_address`."),
            _f("recovery_tracking_start_address", "int (>= 0)", "none", "`evaluation_mode: execute`", "PC address at which tracking starts during Phase 2 recovery."),
            _f("recovery_tracking_start_symbol", "string", "none", "`evaluation_mode: execute`", "ELF symbol resolved to `recovery_tracking_start_address`."),
            _f("calibration_stop", "mapping", "none", "`evaluation_mode: execute`", "Early-stop address/symbol or success criteria for calibration."),
            _f("expected_rollback_at_cycle", "int (>= 2)", "none", "`boot_cycles >= 2`", "Boot cycle on which an unconfirmed image is expected to roll back."),
            _f("phase2_fault", "mapping", "disabled", "always", "Secondary/chained power-loss fault injection and recovery state search."),
            _f("hook_fault", "mapping", "disabled", "`boot_cycles >= 2` + `boot_cycle_hook`", "Fault injection during `boot_cycle_hook` execution."),
            _f("confirm_cycle", "mapping", "disabled", "`evaluation_mode: execute`, fast or MRAM backend", "Fault injection during post-boot image confirmation cycles."),
            _f("multi_fault", "mapping", "disabled", "always", "Multi-stage combined fault sequences."),
            _f("read_fault_config", "mapping", "none", "`read_bit_flip` in fault types", "Read-time bit-flip target regions, bit count, probability, and seed."),
            _f("instruction_skip_config", "mapping", "none", "`instruction_skip` in fault types", "Instruction-skip target ranges/symbols, skip count, literal pools, and severity model."),
            _f("timed_bit_corruption_config", "mapping", "none", "`timed_bit_corruption` in fault types", "PC-triggered flash bit-corruption pairs."),
            _f("verification_probes", "list<mapping>", "`[]`", "always", "Return-value probes monitoring signature/hash verification functions."),
            _f("function_return_probes", "list<mapping>", "`[]`", "`mode: runtime`, `evaluation_mode: execute`", "Function return-value telemetry probes for `success_implies_effect` contracts."),
            _f("verification_bypass_probe", "mapping", "disabled", "always", "Multi-layer verification-bypass detection probe."),
            _f("metadata_fault", "mapping", "disabled", "always", "Targeted faults restricted to `metadata_fault_regions`."),
            _f("metadata_delta", "mapping", "disabled", "single-cut `evaluation_mode: execute`", "Post-fault metadata delta assertions on counter/version fields."),
            _f("partial_staging", "mapping", "disabled", "always", "Truncated/partial staging-image campaign configuration."),
            _f("nvs_corruption", "mapping", "disabled", "`nvs_corruption` in fault types", "NVS corruption modes, bit-flip counts, erase fractions, truncation offsets, and seed."),
            _f("fault_distribution", "mapping", "`{mode: uniform}`", "`bit_corruption` in fault types", "Spatial distribution of bit-corruption faults (`uniform` or `clustered`)."),
            _f("heuristic", "mapping", "defaults", "`sweep_strategy: heuristic`", "Tiered heuristic point-selection parameters and critical regions."),
            _f("max_heuristic_points", "int (> 0) | `null`", "`2000`", "`sweep_strategy: heuristic`", "Target write-indexed heuristic point budget (`null` disables). With `heuristic.preserve_critical_tiers: true` (default), tiers 0/1 and first/last endpoints are never trimmed below this budget."),
            _f("max_distinct_states", "int (> 0)", "none", "`sweep_strategy: distinct_states`", "Maximum distinct first-cut states selected by `distinct_states` strategy."),
            _f("quick_use_heuristic", "bool", "`false`", "always", "Use heuristic selection when `--quick` is requested and an address-bearing trace is available (falls back to `--quick` three-point reduction otherwise)."),
            _f("reset_mode", "string", "`warm`", "always", "Reset mode between fault and recovery (`warm` or `cold`). Both run `machine Reset` and clear `volatile_regions` without recreating peripherals; `cold` also saves and restores NVM around the reset."),
            _f("i2c_fault_config", "mapping", "none", "I2C fault type in fault types", "I2C proxy fault peripheral, address, fault types, transaction index, and seed."),
            _f("durability_model", "string", "`direct`", "`writeback` requires `evaluation_mode: execute`", "Persistence model: `direct` (write-through) or `writeback` (buffered)."),
            _f("writeback", "mapping", "defaults", "`durability_model: writeback`", "Writeback buffer capacity, domains, explicit flush barriers, and erase-flush behavior."),
            _f("rc_injection_config", "mapping", "defaults", "`rc_injection` in fault types", "Return-code fault injection symbols, return value/register, and severity model."),
            _f("mram_torn_word", "string | list", "`half`", "MRAM/tracked backend", "Torn-word mode or weighted mode list for `MRAMMemory` / `CustomMemoryFaultTracker`."),
            _f("mram_torn_word_seed", "int (uint32)", "`0`", "MRAM/tracked backend", "PRNG seed for `mram_torn_word`."),
            _f("mram_torn_word_overrides", "mapping", "`{}`", "MRAM/tracked backend", "Per-range or per-point torn-word mode overrides."),
            _f("mram_torn_word_adjacent", "bool", "`false`", "MRAM backend, `mram_torn_word` list of two or more modes", "A program cut also leaves the unit programmed just before it, when that unit adjoins the interrupted one, in a second listed mode."),
            _f("torn_word", "string | list", "`fixed`", "always", "Torn-word fault mode (`fixed`, `half`, `partial_bits`, `uncorrectable`, or weighted list)."),
            _f("torn_word_seed", "int (uint32)", "`0`", "always", "PRNG seed for `torn_word`."),
            _f("torn_word_overrides", "mapping", "`{}`", "always", "Per-range or per-point overrides for `torn_word`."),
            _f("include_erase_fault_points", "bool", "`true` if erase fault types enabled, else `false`", "always", "Include erase fault points alongside write points in sweeps and phase-2 chains."),
            _f("require_planned_points_per_kind", "bool", "`false`", "always", "Require every configured fault kind to produce at least one planned point."),
            _f("require_evaluated_points_per_kind", "bool", "`false`", "always", "Require every configured fault kind to produce at least one evaluated point."),
            _f("require_judged_points_per_mode", "bool", "`false`", "always", "Require every configured torn-word mode to produce judged points."),
            _f("allow_followup_timeout", "bool", "`false`", "always", "Allow follow-up boot cycles to time out without failing the point."),
            _f("points", "list<string | int>", "`[]`", "always", "Explicit single-fault point IDs or write indices to test."),
            _f("trace_replay_cross_check_every", "int (>= 0)", "`100`", "always", "Interval for live cross-checking trace-replayed points (`0` disables)."),
            _f("report_uncorrectable_marks", "bool", "`false`", "always", "List every uncorrectable-word mark that survives a boot, including marks the cut did not make, with the named regions holding each (`signals.uncorrectable_marks`)."),
            _f("trace_replay_cross_check", "bool | mapping", "derived from `trace_replay_cross_check_every`", "always", "Structured cross-check schedule (`false` or `{first, last, every_sampled, every}`)."),
            _f("driver_functions", "list<string>", "`[]`", "always", "Driver function names stripped from call chains (merged with top-level `driver_functions`)."),
            _f("recovery_coverage", "mapping", "disabled", "`evaluation_mode: execute`", "Recovery code-coverage tracking configuration."),
            _f("marginal_operations", "mapping", "disabled", "`evaluation_mode: execute`", "Marginal flash program/erase retention-corruption campaign settings."),
            _f("fault_handler_early_stop", "bool | string | mapping", "`off`", "always", "Stop recovery early at provable self-branching fault handlers (`true`/`self_branch`), any fault handler entry (`any`), or explicit targets (`{mode, symbols, addresses}`)."),
            _f("skip_followup_on_terminal_fault", "bool", "`false`", "always", "Skip follow-up cycles after cycle 0 hits lockup, erased-vector lockup, unmapped fetch, fault-handler early stop, or a provable self-branch with zero writes and erases."),
            _f("cut_rotation", "mapping `{count, index}`", "none", "always", "Run `index` of a `count`-run rotation over the planned program and erase cuts and the listed torn-word modes."),
            _f("stimulus_early_stop", "bool | string | mapping", "`off`", "with `stimulus_frames`", "Stop booting once stimulus exchanges complete (`off`, `immediate`, or `{mode, settle_s}`)."),
            _f("stimulus", "mapping", "`{}`", "always", "Sweep-scoped stimulus completion requirements."),
            _f("workers", "int | `auto` | mapping", "none (CLI default)", "always", "Parallel worker count (`int`, `auto`, or sizing mapping)."),
            _f("max_workers", "int (> 0)", "none", "always", "Upper cap on automatically sized workers."),
            _f("worker_memory_headroom", "float (0..1)", "none", "always", "Fraction of available memory reserved as headroom when sizing workers."),
            _f("worker_memory_growth_factor", "float (> 0)", "`1.0` (runner default)", "always", "Multiplier applied to measured worker RSS when sizing workers."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.boot_cycle_hook",
        path="fault_sweep.boot_cycle_hook",
        title="`fault_sweep.boot_cycle_hook` (mapping form)",
        fields=(
            _f("path", "string (path)", "required (or `script`)", "`boot_cycles >= 2`", "Path to the Python boot-cycle hook script.", aliases=("script",)),
            _f("mutates_state", "bool", "`true`", "always", "Whether the hook mutates persistent memory."),
            _f("skip_on_terminal_fault", "bool", "`false`", "always", "Skip running the hook if the prior boot ended in a terminal fault."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.phase2_fault",
        path="fault_sweep.phase2_fault",
        title="`fault_sweep.phase2_fault`",
        fields=(
            _f("enabled", "bool", "`false`", "always", "Enable secondary power-loss faults during recovery."),
            _f("first_fault_types", "list<string>", "derived from `fault_sweep.fault_types`", "always", "First-cut fault types (`power_loss`, `interrupted_erase`)."),
            _f("fault_types", "list<string>", "`[power_loss]`", "always", "Follow-up fault types injected during recovery."),
            _f("max_points", "int (>= 0)", "`0` (default cap)", "always", "Cap each measured recovery operation range before sampling; zero uses the smaller of 50 and the first-stage write bound (at least one). Explicit pairs and chains ignore this cap."),
            _f("pairs", "list", "`[]`", "always", "Explicit `[p1, p2]` pairs or typed cut-pair mappings (also accepts runner keys `fault_points_csv`/`FAULT_POINTS_CSV`, `fault_type_csv`/`FAULT_TYPE_CSV`)."),
            _f("chains", "list", "`[]`", "`evaluation_mode: execute`", "Explicit multi-cut chains of length `2..8` (`[operation_index, fault_type]`)."),
            _f("state_search", "mapping", "disabled", "`mode: runtime`, `evaluation_mode: execute`, `durability_model: direct`", "Stateful multi-cut recovery explorer settings."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.phase2_fault.state_search",
        path="fault_sweep.phase2_fault.state_search",
        title="`fault_sweep.phase2_fault.state_search`",
        fields=(
            _f("enabled", "bool", "`false`", "`evaluation_mode: execute`", "Enable stateful multi-cut recovery exploration."),
            _f("plan_only", "bool", "`false`", "always", "Stop after planning first cuts and printing shard/plan summaries."),
            _f("replay_only", "bool", "`false`", "with `corpus`", "Replay corpus chains only without exploring new states."),
            _f("first_cuts", "mapping", "`{mode: quick}` (or `distinct_states` with `sweep_strategy: distinct_states`)", "always", "First-cut selection mapping (`{mode, ranges, keys}`). Defaults to `quick` (first, middle, and last operation per selected domain) when omitted, unless `fault_sweep.sweep_strategy: distinct_states` is set."),
            _f("max_cuts", "int (>= 2)", "`2`", "always", "Maximum chain depth (number of cuts)."),
            _f("max_new_states", "int (>= 1)", "`1000`", "always", "Maximum newly discovered persistent states before stopping."),
            _f("max_wall_time_s", "float (> 0)", "`900.0`", "always", "Wall-clock budget in seconds for the state search."),
            _f("address_ranges", "list<mapping> | `persistent_ranges`", "derived from `memory.persistent_ranges`", "always", "Address ranges restricting which recovery operations become candidate later cuts (operations outside these ranges still update the computed persistent state and full region hashes used for state identity)."),
            _f("cross_check_every", "int (>= 0)", "`100`", "always", "Live cross-check interval for generation-2+ state-search transitions (`0` disables; when `> 0`, checks the first generation-2+ state and every Nth boot by global search boot ordinal, including first cuts)."),
            _f("determinism_preflight", "int (>= 0)", "`0` (`1` with `read_set_reuse` or `recovery_coverage`)", "always", "Number of determinism preflight re-runs before exploration."),
            _f("shard_count", "int (>= 1)", "`1`", "always", "Total number of static search shards."),
            _f("shard_index", "int (`0..shard_count-1`)", "`0`", "always", "Zero-based index of this search shard."),
            _f("shard_partition", "string", "`state_identity`", "always", "Shard partitioning key (`state_identity` or `call_context`)."),
            _f("order", "string", "`breadth_first`", "always", "Frontier scheduling order (`breadth_first` or `best_first`)."),
            _f("max_boots_without_new_coverage", "int (> 0)", "none", "`recovery_coverage` enabled", "Stop search after this many boots without new recovery coverage.", aliases=("plateau_boots",)),
            _f("recovery_coverage", "mapping", "inherited from `fault_sweep.recovery_coverage`", "always", "State-search-scoped recovery coverage configuration."),
            _f("corpus", "string (path) | mapping", "none", "always", "Persistent chain corpus input path or mapping (output, replay limits, and regression gates)."),
            _f("read_set_reuse", "bool | mapping", "disabled", "always", "Reuse cached boot results when a state's read bytes are unchanged."),
            _f("snapshot_start", "bool | mapping", "disabled", "always", "Snapshot the VM at a pre-persistent-read PC to speed up recovery boots."),
            _f("workers", "int | `auto` | mapping", "`1`", "always", "Worker count for parallel state search."),
            _f("max_workers", "int (> 0)", "none", "always", "Upper cap on state-search workers."),
            _f("worker_memory_headroom", "float (0..1)", "none", "always", "Memory headroom fraction reserved when sizing state-search workers."),
            _f("worker_memory_growth_factor", "float (> 0)", "`1.0` (runner default)", "always", "RSS growth factor used when sizing state-search workers."),
            _f("strip_driver_functions", "bool", "`true`", "always", "Strip configured `driver_functions` frames from chain call keys."),
            _f("chain_keys", "bool | string", "enabled", "always", "Control stable call-chain key recording during search."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.phase2_fault.state_search.first_cuts",
        path="fault_sweep.phase2_fault.state_search.first_cuts",
        title="`fault_sweep.phase2_fault.state_search.first_cuts`",
        fields=(
            _f("mode", "string", "`quick`", "always", "Selection mode (`quick`, `all`, `distinct_states`, `ranges`, `keys`). Defaults to `quick` when omitted (or `distinct_states` when `sweep_strategy: distinct_states`)."),
            _f("ranges", "list<mapping>", "`[]`", "`mode: ranges`", "Index or address ranges restricting first cuts."),
            _f("keys", "list<mapping>", "`[]`", "`mode: keys`", "Stable chain keys selecting specific first cuts."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.phase2_fault.state_search.address_ranges[]",
        path="fault_sweep.phase2_fault.state_search.address_ranges[]",
        title="`state_search.address_ranges[]`",
        fields=(
            _f("start", "int (address)", "required with `end`", "always", "Inclusive range start address."),
            _f("end", "int (address)", "required with `start`", "always", "Inclusive range end address."),
            _f("base", "int (address)", "required with `size`", "always", "Range base address."),
            _f("size", "int (bytes)", "required with `base`", "always", "Range length in bytes."),
            _f("range", "string", "required (or address bounds)", "always", "Name of an entry in `memory.persistent_ranges`.", aliases=("persistent_range",)),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.phase2_fault.state_search.read_set_reuse",
        path="fault_sweep.phase2_fault.state_search.read_set_reuse",
        title="`state_search.read_set_reuse`",
        fields=(
            _f("enabled", "bool", "`true` when mapping present", "always", "Enable read-set memoization of recovery boots."),
            _f("verify_every", "int (>= 1)", "`10`", "always", "Re-execute the first cache hit and every Nth cache hit live to verify soundness (`0` is refused)."),
            _f("max_entries", "int (> 0)", "`4096`", "always", "Maximum cached read-set entries retained in memory."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.phase2_fault.state_search.snapshot_start",
        path="fault_sweep.phase2_fault.state_search.snapshot_start",
        title="`state_search.snapshot_start`",
        fields=(
            _f("enabled", "bool", "`true` when mapping present", "always", "Enable VM snapshot restore before the first persistent read."),
            _f("address", "int (address)", "auto-detected", "always", "Explicit PC address at which to capture the snapshot."),
            _f("verify_every", "int (>= 1)", "`10`", "always", "Run the first snapshot boot and every Nth boot cold to verify snapshot equivalence (`0` is refused)."),
            _f("followup_cycles", "bool", "`true`", "always", "Allow snapshot restore on follow-up boot cycles."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.phase2_fault.state_search.corpus",
        path="fault_sweep.phase2_fault.state_search.corpus",
        title="`state_search.corpus`",
        fields=(
            _f("path", "string (path)", "none", "always", "Path to an input/output YAML chain corpus file."),
            _f("output_path", "string (path)", "`path`", "always", "Separate output path for writing updated corpus entries."),
            _f("replay_max_entries", "int (>= 0)", "`100`", "always", "Maximum corpus entries replayed in one audit (`0` disables live replay; ignored under `replay_only`)."),
            _f("replay_max_wall_time_s", "float (> 0)", "none", "always", "Wall-clock budget in seconds for corpus replay."),
            _f("retain_not_found_runs", "int (>= 0)", "`3`", "always", "Consecutive misses before an unprotected corpus entry is retired."),
            _f("max_entries", "int (> 0)", "`1000`", "always", "Cap on total active entries stored in the corpus."),
            _f("error_on_regression", "bool", "`false`", "always", "Fail if a previously passing corpus entry now fails."),
            _f("error_on_different_failure", "bool", "`false`", "always", "Fail if a corpus entry fails with a different signature."),
            _f("error_on_not_found", "bool", "`false`", "always", "Fail if a corpus entry's chain cannot be resolved."),
            _f("error_on_deferred", "bool", "`false` (`true` under `replay_only`)", "always", "Fail if replay budget defers active corpus entries."),
            _f("error_on_approximate", "bool", "`false`", "always", "Fail if a keyed cut resolves only approximately."),
            _f("accept_group_size_change", "bool", "`false`", "always", "Allow `error_on_approximate` to accept replays whose only resolution difference is `group_size` so refreshed `group_size_hint` values can publish."),
            _f("seed_chains", "list<string>", "`[]`", "always", "Fixed point-ID chains imported into a new or existing corpus on startup."),
            _f("replay_shard", "int (>= 0) | `all`", "`0`", "always", "Shard index (or `all`) that performs live corpus replay."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.hook_fault",
        path="fault_sweep.hook_fault",
        title="`fault_sweep.hook_fault`",
        fields=(
            _f("enabled", "bool", "`false`", "`boot_cycles >= 2` + `boot_cycle_hook`", "Enable fault injection during boot-cycle hooks."),
            _f("fault_types", "list<string>", "`[power_loss]`", "always", "Fault types injected during hook execution."),
            _f("max_points", "int (>= 0)", "`0` (default cap)", "always", "Cap the measured hook write range before sampling; zero uses the smaller of 50 and the first-stage write bound (at least one)."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.confirm_cycle",
        path="fault_sweep.confirm_cycle",
        title="`fault_sweep.confirm_cycle`",
        fields=(
            _f("enabled", "bool", "`false`", "always", "Enable fault injection during image confirmation."),
            _f("confirm_function", "string", "required when enabled", "always", "ELF symbol or hex address of the confirmation function."),
            _f("post_confirm_assertions", "list<mapping>", "`[]`", "always", "Memory assertions verified after confirmation completes."),
            _f("expected_ratchet_version", "int", "none", "always", "Expected anti-rollback ratchet counter after confirmation."),
            _f("fault_types", "list<string>", "`[power_loss]`", "always", "Fault types injected during the confirm cycle."),
            _f("max_points", "int (>= 0)", "`0` (default cap)", "always", "Cap the measured confirmation write range before sampling; zero uses the smaller of 50 and the first-stage write bound (at least one)."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.confirm_cycle.post_confirm_assertions[]",
        path="fault_sweep.confirm_cycle.post_confirm_assertions[]",
        title="`fault_sweep.confirm_cycle.post_confirm_assertions[]`",
        fields=(
            _f("address", "int (address)", "required", "always", "Address read after confirmation."),
            _f("expected", "int (uint32) | list<int>", "required", "always", "Expected 32-bit value, or a non-empty list of accepted 32-bit values."),
            _f("label", "string", "none", "always", "Human-readable assertion label."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.multi_fault",
        path="fault_sweep.multi_fault",
        title="`fault_sweep.multi_fault`",
        fields=(
            _f("enabled", "bool", "`false`", "always", "Enable multi-stage combined fault sequences."),
            _f("max_faults_per_run", "int (>= 2)", "`2`", "always", "Number of fault stages per sequence."),
            _f("strategy", "string", "`pairwise_interesting`", "always", "Sequence planning strategy (`pairwise_interesting`, `boundary_pairs`, `random_pairs`, `explicit`)."),
            _f("fallback_strategy", "string", "`boundary_pairs`", "always", "Fallback strategy when `pairwise_interesting` finds no seed points."),
            _f("max_pairs", "int (>= 1)", "`5000`", "always", "Maximum multi-fault sequences to plan."),
            _f("seed", "int (uint32)", "none", "always", "PRNG seed for `random_pairs`."),
            _f("sequences", "list<list>", "`[]`", "always", "Explicit multi-fault index sequences."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.read_fault_config",
        path="fault_sweep.read_fault_config",
        title="`fault_sweep.read_fault_config`",
        fields=(
            _f("target_regions", "list<mapping>", "`[]`", "`read_bit_flip` in fault types", "Address ranges `{start, end}` eligible for read bit-flips."),
            _f("bit_flip_count", "int (>= 1)", "`1`", "`read_bit_flip` in fault types", "Number of bits flipped per read fault."),
            _f("fault_probability", "float (`0.0..1.0`)", "`1.0`", "`read_bit_flip` in fault types", "Probability of corrupting each matching read."),
            _f("seed", "int (uint32)", "`0`", "`read_bit_flip` in fault types", "PRNG seed for read bit-flip selection."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.read_fault_config.target_regions[]",
        path="fault_sweep.read_fault_config.target_regions[]",
        title="`fault_sweep.read_fault_config.target_regions[]`",
        fields=(
            _f("start", "int (address)", "required", "always", "Inclusive start address."),
            _f("end", "int (address)", "required", "always", "Exclusive end address (`> start`)."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.instruction_skip_config",
        path="fault_sweep.instruction_skip_config",
        title="`fault_sweep.instruction_skip_config`",
        fields=(
            _f("skip_count", "int (>= 1)", "`1`", "`instruction_skip` in fault types", "Number of consecutive instructions skipped at each target PC."),
            _f("target_addresses", "list<mapping>", "`[]`", "`instruction_skip` in fault types", "Code regions `{start, end}` or `{symbol}` targeted for instruction skips."),
            _f("include_literal_pools", "bool", "`false`", "`instruction_skip` in fault types", "Include literal-pool halfwords when enumerating Thumb instruction addresses."),
            _f("severity_model", "string", "`security`", "`instruction_skip` in fault types", "Severity classification model for skip findings."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.instruction_skip_config.target_addresses[]",
        path="fault_sweep.instruction_skip_config.target_addresses[]",
        title="`instruction_skip_config.target_addresses[]` / `heuristic.critical_regions[]`",
        fields=(
            _f("start", "int (address)", "required (or `symbol`)", "always", "Inclusive start address."),
            _f("end", "int (address)", "required with `start`", "always", "Exclusive end address."),
            _f("symbol", "string", "required (or `start`/`end`)", "always", "ELF function symbol resolved to `[start, end)`."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.timed_bit_corruption_config",
        path="fault_sweep.timed_bit_corruption_config",
        title="`fault_sweep.timed_bit_corruption_config`",
        fields=(
            _f("pairs", "list<mapping>", "`[]`", "`timed_bit_corruption` in fault types", "Trigger-PC and target-address bit-corruption pairs."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.timed_bit_corruption_config.pairs[]",
        path="fault_sweep.timed_bit_corruption_config.pairs[]",
        title="`fault_sweep.timed_bit_corruption_config.pairs[]`",
        fields=(
            _f("trigger", "mapping `{address}`", "required", "always", "PC address that triggers the corruption."),
            _f("corrupt_address", "int (address)", "required", "always", "Flash/NVM address corrupted when the trigger PC hits."),
            _f("bit_flips", "int (>= 1)", "`1`", "always", "Number of bits flipped at `corrupt_address`."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.timed_bit_corruption_config.pairs[].trigger",
        path="fault_sweep.timed_bit_corruption_config.pairs[].trigger",
        title="`timed_bit_corruption_config.pairs[].trigger`",
        fields=(
            _f("address", "int (address)", "required", "always", "Explicit PC address triggering corruption."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.calibration_stop",
        path="fault_sweep.calibration_stop",
        title="`fault_sweep.calibration_stop`",
        fields=(
            _f("address", "int (address)", "none", "`evaluation_mode: execute`", "Stop calibration once PC reaches this address."),
            _f("symbol", "string", "none", "`evaluation_mode: execute`", "ELF symbol resolved to `address`."),
            _f("success_criteria", "bool", "`false`", "`evaluation_mode: execute`", "Stop calibration as soon as `success_criteria` are satisfied."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.verification_probes[]",
        path="fault_sweep.verification_probes[]",
        title="`fault_sweep.verification_probes[]`",
        fields=(
            _f("symbol", "string", "required", "always", "Verification function symbol to instrument."),
            _f("return_register", "string | int", "`r0`", "always", "Register carrying the function return code."),
            _f("success_value", "int", "`0`", "always", "Return value indicating verification succeeded."),
            _f("label", "string", "`symbol`", "always", "Report label for this probe."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.function_return_probes[]",
        path="fault_sweep.function_return_probes[]",
        title="`fault_sweep.function_return_probes[]`",
        fields=(
            _f("symbol", "string", "required", "`mode: runtime`, `evaluation_mode: execute`", "Function symbol to record return values for."),
            _f("return_register", "string | int", "`r0`", "always", "Register carrying the return value."),
            _f("label", "string", "`symbol`", "always", "Probe label referenced by `success_implies_effect` contracts."),
            _f("capture", "string", "`all`", "always", "Capture policy (`all`, `first`, `last`)."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.verification_bypass_probe",
        path="fault_sweep.verification_bypass_probe",
        title="`fault_sweep.verification_bypass_probe`",
        fields=(
            _f("enabled", "bool", "`false`", "always", "Enable multi-layer verification-bypass detection."),
            _f("probe_functions", "list<mapping>", "`[]`", "always", "Verification functions monitored across defense layers."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.verification_bypass_probe.probe_functions[]",
        path="fault_sweep.verification_bypass_probe.probe_functions[]",
        title="`verification_bypass_probe.probe_functions[]`",
        fields=(
            _f("symbol", "string", "required", "always", "Function symbol to monitor."),
            _f("return_register", "string | int", "`r0`", "always", "Return-value register."),
            _f("expected_success_value", "int", "`0`", "always", "Expected return value on successful verification."),
            _f("layer", "string", "none", "always", "Defense-in-depth layer name."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.metadata_fault",
        path="fault_sweep.metadata_fault",
        title="`fault_sweep.metadata_fault`",
        fields=(
            _f("enabled", "bool", "`false`", "with `metadata_fault_regions`", "Enable targeted faults on `metadata_fault_regions`."),
            _f("fault_types", "list<string>", "`[bit_corruption]`", "always", "Fault types injected into metadata regions."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.metadata_delta",
        path="fault_sweep.metadata_delta",
        title="`fault_sweep.metadata_delta`",
        fields=(
            _f("enabled", "bool", "`false`", "always", "Enable metadata field delta checks between control and faulted runs."),
            _f("fields", "list<mapping>", "`[]`", "always", "Metadata fields with allowed `[min_delta, max_delta]` bounds."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.metadata_delta.fields[]",
        path="fault_sweep.metadata_delta.fields[]",
        title="`fault_sweep.metadata_delta.fields[]`",
        fields=(
            _f("address", "int (address)", "required", "always", "Address of the 32-bit metadata field."),
            _f("name", "string", "required", "always", "Field name shown in findings."),
            _f("min_delta", "int", "none", "always", "Minimum permitted delta from baseline."),
            _f("max_delta", "int", "none", "always", "Maximum permitted delta from baseline."),
            _f("when", "string", "`always`", "always", "Condition under which the delta constraint applies."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.partial_staging",
        path="fault_sweep.partial_staging",
        title="`fault_sweep.partial_staging`",
        fields=(
            _f("enabled", "bool", "`true` when mapping present", "always", "Enable partial/truncated staging image tests."),
            _f("staging_slot", "string", "`staging`", "always", "Slot name holding the staged image."),
            _f("staging_image", "string (path)", "from `images[staging_slot]`", "always", "Optional override path to the staging binary."),
            _f("fill_pattern", "int (0..255)", "`0xFF`", "always", "Byte value filling the unprogrammed tail."),
            _f("header_size", "int (>= 0)", "`0`", "always", "Image header size in bytes used for structural truncation points."),
            _f("trailer_size", "int (>= 0)", "`0`", "always", "Trailer size in bytes reserved at the end of the slot."),
            _f("truncation_points", "int | list<int>", "auto", "always", "Count of automatic truncation points or explicit byte offsets."),
            _f("offsets", "list<int>", "`[]`", "always", "Explicit byte truncation offsets."),
            _f("max_points", "int (> 0)", "default cap", "always", "Maximum truncation points generated."),
            _f("sector_size", "int (> 0)", "`memory.page_size`", "always", "Sector size for sector-boundary truncation points."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.nvs_corruption",
        path="fault_sweep.nvs_corruption",
        title="`fault_sweep.nvs_corruption`",
        fields=(
            _f("enabled", "bool", "`false`", "`nvs_corruption` in fault types", "Enable structured NVS corruption points."),
            _f("modes", "list<string>", "defaults", "`nvs_corruption` in fault types", "Corruption modes (`bit_flip`, `partial_erase`, `truncate`, etc.)."),
            _f("bit_flip_counts", "list<int>", "`[1]`", "`nvs_corruption` in fault types", "Bit-flip counts tested per NVS corruption point."),
            _f("erase_fractions", "list<float>", "defaults", "`nvs_corruption` in fault types", "Fractional sector-erase proportions tested."),
            _f("truncate_offsets", "list<int>", "`[]`", "`nvs_corruption` in fault types", "Explicit NVS truncation offsets in bytes."),
            _f("seed", "int (uint32)", "`0`", "`nvs_corruption` in fault types", "PRNG seed for NVS corruption."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.fault_distribution",
        path="fault_sweep.fault_distribution",
        title="`fault_sweep.fault_distribution`",
        fields=(
            _f("mode", "string", "`uniform`", "`bit_corruption` in fault types", "Spatial distribution mode (`uniform` or `clustered`)."),
            _f("cluster_sectors", "list<int>", "`[]`", "`mode: clustered`", "Sector indices forming the high-probability fault cluster."),
            _f("cluster_start", "int (address)", "none", "`mode: clustered`", "Cluster start address."),
            _f("cluster_end", "int (address)", "none", "`mode: clustered`", "Cluster end address."),
            _f("flip_probability_in_cluster", "float (`0.0..1.0`)", "`0.1`", "`mode: clustered`", "Bit-flip probability inside the cluster."),
            _f("flip_probability_outside", "float (`0.0..1.0`)", "`0.001`", "`mode: clustered`", "Bit-flip probability outside the cluster."),
            _f("seed", "int (uint32)", "`0`", "`bit_corruption` in fault types", "PRNG seed for clustered distribution."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.cut_rotation",
        path="fault_sweep.cut_rotation",
        title="`fault_sweep.cut_rotation`",
        fields=(
            _f("count", "int (>= 1)", "required", "always", "Number of runs in the rotation; at least the number of listed torn-word modes."),
            _f("index", "int (0..count-1)", "required", "always", "Which run of the rotation this is. `--rotation-index` overrides it."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.heuristic",
        path="fault_sweep.heuristic",
        title="`fault_sweep.heuristic`",
        fields=(
            _f("tier2_step", "int (>= 1)", "`4`", "`sweep_strategy: heuristic`", "Sampling stride for tier-2 structural writes."),
            _f("tier3_step", "int (>= 1)", "`16`", "`sweep_strategy: heuristic`", "Sampling stride for tier-3 bulk writes."),
            _f("discontinuity_window", "int (>= 0)", "`2`", "`sweep_strategy: heuristic`", "Extra writes sampled on either side of address discontinuities."),
            _f("target_points", "int (>= 1)", "none", "`sweep_strategy: heuristic`", "Optional target total heuristic point budget; trims tiers 2–3 only unless `preserve_critical_tiers: false`."),
            _f("preserve_critical_tiers", "bool", "`true`", "`sweep_strategy: heuristic`", "Keep all tier-0/tier-1 critical writes and first/last endpoints even when they exceed `target_points` / `max_heuristic_points` (set `false` for a strict cap)."),
            _f("shard_count", "int (>= 1)", "`1`", "`sweep_strategy: heuristic`", "Number of deterministic shards partitioning tier-3 bulk writes (tier-0/1/2 and endpoints are shared by every shard)."),
            _f("shard_index", "int (`0..shard_count-1`)", "`0`", "`sweep_strategy: heuristic`", "Zero-based shard index for this run."),
            _f("random_tail_budget", "int (>= 0)", "`0`", "`sweep_strategy: heuristic`", "Additional pseudo-random tail points sampled from unselected writes."),
            _f("critical_regions", "list<mapping>", "`[]`", "`sweep_strategy: heuristic`", "Address ranges `{start, end}` or `{symbol}` promoted to tier-0 exhaustive coverage."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.i2c_fault_config",
        path="fault_sweep.i2c_fault_config",
        title="`fault_sweep.i2c_fault_config`",
        fields=(
            _f("peripheral_name", "string", "required", "I2C fault type in fault types", "Full Renode name of the `I2CFaultProxy` peripheral (e.g. `sysbus.i2c_proxy`)."),
            _f("target_address", "int (0..127)", "`0`", "I2C fault type in fault types", "7-bit I2C device address targeted for fault injection."),
            _f("fault_types", "list<string>", "from `fault_sweep.fault_types`", "I2C fault type in fault types", "When supplied, must be nonempty and match the I2C fault types in `fault_sweep.fault_types` (`i2c_nack`, `i2c_timeout`, `i2c_bit_flip`, `i2c_truncated`, `i2c_wrong_address`)."),
            _f("fault_at_transaction", "int (>= 0)", "`0`", "I2C fault type in fault types", "Zero-based I2C transaction index to fault."),
            _f("fault_seed", "int (uint32)", "`0`", "I2C fault type in fault types", "PRNG seed for byte corruption."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.writeback",
        path="fault_sweep.writeback",
        title="`fault_sweep.writeback`",
        fields=(
            _f("buffer_capacity", "int (> 0) | `auto`", "`auto`", "`durability_model: writeback`", "Maximum buffered uncommitted writes (`auto` derives from `page_size / write_granularity`)."),
            _f("domains", "list<mapping>", "`[]`", "`durability_model: writeback`", "Optional address-domain partitions with separate buffers."),
            _f("barriers", "list<mapping>", "`[]`", "`durability_model: writeback`", "Explicit write addresses or ELF symbols that flush buffered writes."),
            _f("erase_flushes_domain", "bool", "`false`", "`durability_model: writeback`", "Whether an erase flushes buffered writes before erasing."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.writeback.barriers[]",
        path="fault_sweep.writeback.barriers[]",
        title="`fault_sweep.writeback.barriers[]`",
        fields=(
            _f("address", "int (address)", "required (or `symbol`)", "`durability_model: writeback`", "Explicit bus address whose write acts as a flush barrier."),
            _f("symbol", "string", "required (or `address`)", "`durability_model: writeback`", "ELF symbol resolved to a flush-barrier address at profile load."),
            _f("type", "string", "none", "`durability_model: writeback`", "Optional barrier descriptor label."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.rc_injection_config",
        path="fault_sweep.rc_injection_config",
        title="`fault_sweep.rc_injection_config`",
        fields=(
            _f("symbols", "list<string>", "`[flash_area_write]`", "`rc_injection` in fault types", "Function symbols whose return value is replaced with `return_value`."),
            _f("return_value", "int", "`-5`", "`rc_injection` in fault types", "Injected error return code."),
            _f("return_register", "int | string", "`0` (`r0`)", "`rc_injection` in fault types", "CPU register receiving `return_value`."),
            _f("require_applied", "bool", "`true`", "`rc_injection` in fault types", "Require the fault hook to actually fire during the run."),
            _f("severity_model", "string", "`security`", "`rc_injection` in fault types", "Severity classification model for return-code injection findings."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.recovery_coverage",
        path="fault_sweep.recovery_coverage",
        title="`fault_sweep.recovery_coverage` / `state_search.recovery_coverage`",
        fields=(
            _f("enabled", "bool", "`false` omitted, `true` present", "`evaluation_mode: execute`", "Enable recovery basic-block/function coverage tracking."),
            _f("functions", "list<string>", "`[]`", "always", "Function names or patterns included in coverage scoring."),
            _f("source_files", "list<string>", "`[]`", "always", "Source file filters for DWARF-based coverage scoping."),
            _f("address_ranges", "list<mapping>", "`[]`", "always", "Explicit code address ranges `{start, end}` scored for coverage."),
            _f("mechanism", "string", "`auto`", "always", "Coverage instrumentation mechanism (`auto`, `block_hook`, `pc_trace`)."),
            _f("function_match", "string", "`substring`", "always", "Function-name matching mode (`substring`, `exact`, `prefix`, `glob`)."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.marginal_operations",
        path="fault_sweep.marginal_operations",
        title="`fault_sweep.marginal_operations`",
        fields=(
            _f("enabled", "bool", "`true` when mapping present", "`evaluation_mode: execute`", "Enable marginal flash operation corruption campaign."),
            _f("window_us", "float (> 0)", "`75.0`", "always", "Vulnerability window width in microseconds."),
            _f("bit_fraction", "float (`0..1`)", "`0.125`", "always", "Fraction of written/erased bits disturbed."),
            _f("decay", "bool | string", "none", "always", "Optional time-decay model for disturbed bits."),
            _f("seed", "int (uint32)", "`0`", "always", "PRNG seed for bit disturbance selection."),
            _f("direction", "string", "`auto`", "always", "Bit drift direction (`auto`, `to_erased`, `to_programmed`, `both`)."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.trace_replay_cross_check",
        path="fault_sweep.trace_replay_cross_check",
        title="`fault_sweep.trace_replay_cross_check` (mapping form)",
        fields=(
            _f("first", "bool", "none", "always", "Include (`true`) or exclude (`false`) the first planned cut of each kind; setting this switches to position mode."),
            _f("last", "bool", "none", "always", "Include (`true`) or exclude (`false`) the last planned cut of each kind; setting this switches to position mode."),
            _f("every_sampled", "int (>= 0)", "none", "always", "Live cross-check every Nth planned cut by position within each kind; setting this switches to position mode."),
            _f("every", "int (>= 0)", "none (`trace_replay_cross_check_every`, default `100`, in interval mode)", "always", "Live cross-check planned cuts whose zero-based fault index is divisible by `every`. In position mode, the interval rule applies only when `every` is also explicitly set in this mapping."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.fault_handler_early_stop",
        path="fault_sweep.fault_handler_early_stop",
        title="`fault_sweep.fault_handler_early_stop` (mapping form)",
        fields=(
            _f("mode", "string", "`off`", "always", "Early-stop mode (`off`, `self_branch`, `any`)."),
            _f("symbols", "list<string>", "`[]`", "always", "Fault-handler symbol names that trigger early stop."),
            _f("addresses", "list<int>", "`[]`", "always", "Fault-handler PC addresses that trigger early stop."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.stimulus_early_stop",
        path="fault_sweep.stimulus_early_stop",
        title="`fault_sweep.stimulus_early_stop` (mapping form)",
        fields=(
            _f("mode", "string", "`off`", "with `stimulus_frames`", "Early-stop mode (`off`, `slice`, or `immediate`)."),
            _f("settle_s", "float (>= 0)", "`0.0`", "with `stimulus_frames`", "Additional emulated settle time in seconds after stimulus completion."),
            _f("response_timeout_s", "float (> 0)", "slice-bounded default", "with `stimulus_frames`", "Emulated-time deadline for unanswered stimulus replies."),
        ),
    ),
    SectionSpec(
        section_id="fault_sweep.workers",
        path="fault_sweep.workers / state_search.workers",
        title="`fault_sweep.workers` / `state_search.workers` (mapping form)",
        fields=(
            _f("mode", "string", "`auto`", "always", "Automatic worker sizing mode (`auto`)."),
            _f("max_workers", "int (> 0)", "none", "always", "Upper cap on automatically sized workers.", aliases=("max",)),
            _f("memory_headroom", "float (0..1)", "none", "always", "Usable fraction of available memory budget.", aliases=("headroom",)),
            _f("memory_growth_factor", "float (> 0)", "`1.0`", "always", "Multiplier applied to calibrated worker RSS.", aliases=("growth_factor",)),
        ),
    ),
    SectionSpec(
        section_id="nvs_region",
        path="nvs_region",
        title="`nvs_region`",
        fields=(
            _f("address", "int (address)", "required", "always", "Base address of the NVS region."),
            _f("size", "int (bytes)", "required", "always", "Byte size of the NVS region."),
            _f("snapshot", "string (path)", "none", "always", "Optional binary file pre-loaded into the NVS region."),
            _f("parent", "string", "none", "always", "Optional containing owner name for nested ownership manifests."),
        ),
    ),
    SectionSpec(
        section_id="expect",
        path="expect",
        title="`expect` / `initial_states[].expect`",
        fields=(
            _f("mode", "string", "`regression`", "always", "Expectation mode: `regression` (strict expected findings) or `exploratory` (zero findings still passes)."),
            _f("should_find_issues", "bool", "`false`", "always", "Whether the audit is expected to find issues."),
            _f("control_outcome", "string", "`success`", "always", "Expected outcome of the clean control boot, and the outcome every faulted point is compared against: a faulted point whose effective outcome differs from it is a `boot_outcome` issue, including `success` when `control_outcome` is `wrong_image`."),
            _f("allow_semantic_only_issues", "bool", "`false`", "always", "Self-test only (`scripts/self_test.py`): allow semantic-only findings (0 bricks) to satisfy `should_find_issues: true`; `tardigrade audit` verdicts ignore this key."),
            _f("allow_control_only_issues", "bool", "`false`", "always", "Allow control-only findings without faulted-point findings; when `control_outcome` is `success`, still requires a control finding (such as non-zero `control.issue_count`, failed control checks, finding codes, or passing `semantic_assertions.control`)."),
            _f("allow_followup_timeout", "bool", "`false`", "always", "Allow follow-up boot cycles to time out."),
            _f("required_issue_reasons", "list<string>", "`[]`", "always", "Exact `issue_reasons` keys that must appear in findings when `should_find_issues: true` (enforced by both `tardigrade audit` and `scripts/self_test.py`)."),
            _f("ignored_issue_fault_types", "list<string>", "`[]`", "always", "Fault types whose issue points are excluded from verdict gating in both `tardigrade audit` and `scripts/self_test.py`."),
            _f("findings_per_mode", "bool | list<string>", "`false`", "with weighted `torn_word` modes", "Require findings across configured torn-word modes."),
            _f("points", "mapping<point_id, mapping>", "`{}`", "always", "Per-point expected outcome/class assertions."),
        ),
    ),
    SectionSpec(
        section_id="security_policy",
        path="security_policy",
        title="`security_policy`",
        fields=(
            _f("anti_rollback", "bool", "`false`", "always", "Require anti-rollback protection."),
            _f("minimum_version", "string | int", "none", "always", "Minimum permitted firmware version."),
            _f("toctou_protection", "bool", "`false`", "always", "Require time-of-check-to-time-of-use protection."),
        ),
    ),
    SectionSpec(
        section_id="state_fuzzer",
        path="state_fuzzer",
        title="`state_fuzzer`",
        fields=(
            _f("enabled", "bool", "`false`", "always", "Enable synthetic metadata state fuzzing."),
            _f("metadata_model", "mapping", "none", "when enabled", "Base address, fill byte, and structured field descriptors."),
            _f("iterations", "int (>= 1)", "`100`", "always", "Number of mutated metadata states tested."),
            _f("seed", "int (uint32)", "`0`", "always", "PRNG seed for metadata fuzzing."),
        ),
    ),
    SectionSpec(
        section_id="state_fuzzer.metadata_model",
        path="state_fuzzer.metadata_model",
        title="`state_fuzzer.metadata_model`",
        fields=(
            _f("base_address", "int (address)", "required", "always", "Base address of the metadata buffer."),
            _f("fields", "list<mapping>", "required", "always", "Field definitions inside the metadata buffer."),
            _f("fill", "int (0..255)", "`0xFF`", "always", "Default fill byte for unspecified bytes."),
        ),
    ),
    SectionSpec(
        section_id="state_fuzzer.metadata_model.fields[]",
        path="state_fuzzer.metadata_model.fields[]",
        title="`state_fuzzer.metadata_model.fields[]`",
        fields=(
            _f("name", "string", "required", "always", "Field identifier."),
            _f("offset", "int (>= 0)", "required", "always", "Byte offset from `base_address`."),
            _f("size", "int (> 0)", "required", "always", "Field width in bytes."),
            _f("type", "string", "none", "always", "Field semantic type (e.g. `magic`, `counter`, `flags`, `crc`)."),
            _f("valid", "list<int>", "none", "always", "Discrete valid values for this field."),
            _f("valid_range", "list<int>", "none", "always", "Two-element `[min, max]` valid value range."),
        ),
    ),
    SectionSpec(
        section_id="residual_image",
        path="residual_image",
        title="`residual_image`",
        fields=(
            _f("slot", "string", "required", "always", "Declared slot pre-populated with a prior image."),
            _f("prior_image", "string (path)", "none", "always", "Binary image pre-written into `slot`."),
            _f("fill_pattern", "int (0..255)", "none", "always", "Byte pattern pre-filled into `slot`."),
        ),
    ),
    SectionSpec(
        section_id="metadata_fault_regions[]",
        path="metadata_fault_regions[]",
        title="`metadata_fault_regions[]`",
        fields=(
            _f("name", "string", "required", "always", "Unique label for the metadata region."),
            _f("start", "int (address)", "absolute form", "always", "Inclusive start address (pair with `end`)."),
            _f("end", "int (address)", "absolute form", "always", "Exclusive end address (pair with `start`)."),
            _f("base", "int (address)", "base/size form", "always", "Base address (pair with `size`)."),
            _f("range", "string", "range-ref form", "always", "Name of an entry in `memory.persistent_ranges`."),
            _f("slot", "string", "slot-relative form", "always", "Declared slot name (pair with `offset`/`size` or `end_offset`)."),
            _f("offset", "int", "slot-relative form", "always", "Byte offset from slot base."),
            _f("size", "int (> 0)", "base/size or relative form", "always", "Region size in bytes."),
            _f("end_offset", "int", "slot-relative form", "always", "Exclusive end offset from slot base."),
            _f("parent", "string", "none", "always", "Optional containing owner name for nested ownership manifests."),
        ),
    ),
    SectionSpec(
        section_id="boot_register_pre_writes[]",
        path="boot_register_pre_writes[]",
        title="`boot_register_pre_writes[]`",
        fields=(
            _f("address", "int (address)", "required", "always", "Register address written before boot."),
            _f("value", "int (uint32)", "required", "always", "32-bit value written to the register."),
        ),
    ),
    SectionSpec(
        section_id="boot_registers[]",
        path="boot_registers[]",
        title="`boot_registers[]`",
        fields=(
            _f("address", "int (address)", "required", "always", "Register address sampled after boot."),
            _f("name", "string", "required", "always", "Register name referenced by `success_criteria.boot_register_values`."),
        ),
    ),
    SectionSpec(
        section_id="write_order_constraints[]",
        path="write_order_constraints[]",
        title="`write_order_constraints[]`",
        fields=(
            _f("first", "mapping `{start, size}`", "required", "always", "Region that must be written first."),
            _f("then", "mapping `{start, size}`", "required", "always", "Region that must be written after `first`."),
            _f("label", "string", "none", "always", "Human-readable constraint label."),
            _f("bidirectional", "bool", "`false`", "always", "Allow either strict ordering without interleaving."),
        ),
    ),
    SectionSpec(
        section_id="write_order_constraints[].endpoint",
        path="write_order_constraints[].first / .then",
        title="`write_order_constraints[].first` / `.then`",
        fields=(
            _f("start", "int (address)", "required", "always", "Start address of the constrained region."),
            _f("size", "int (> 0)", "required", "always", "Byte size of the constrained region."),
        ),
    ),
    SectionSpec(
        section_id="initial_states[]",
        path="initial_states[]",
        title="`initial_states[]`",
        fields=(
            _f("name", "string", "required", "always", "Unique identifier for the initial-state variant."),
            _f("description", "string", "`\"\"`", "always", "Optional description of the starting state."),
            _f("pre_boot_state", "list<mapping>", "inherited", "always", "Pre-boot memory writes for this variant."),
            _f("setup_script", "string (path)", "inherited", "always", "Setup script override for this variant."),
            _f("update_trigger", "string | mapping", "inherited", "always", "Update trigger override for this variant."),
            _f("expect", "mapping", "inherited", "always", "Per-variant expectation overrides."),
        ),
    ),
    SectionSpec(
        section_id="update_sequence[]",
        path="update_sequence[]",
        title="`update_sequence[]`",
        fields=(
            _f("name", "string", "required", "always", "Unique name for this update phase."),
            _f("description", "string", "`\"\"`", "always", "Optional phase description."),
            _f("images", "mapping<slot, path>", "`{}`", "always", "Images staged into slots at the start of this phase."),
            _f("setup_script", "string | mapping", "none", "always", "Phase-specific setup script."),
            _f("setup_phases", "list<string>", "none", "always", "Phases in which `setup_script` runs."),
            _f("setup_on_recovery", "bool", "`false`", "always", "Whether `setup_script` runs on recovery boots in this phase."),
            _f("setup_args", "mapping<string, any>", "`{}`", "always", "Phase-specific keyword arguments merged onto top-level `setup_args`."),
            _f("stimulus_frames", "list<mapping>", "`[]`", "always", "Phase-specific peripheral input frames."),
            _f("pre_boot_state", "list<mapping>", "`[]`", "always", "Pre-boot memory writes applied before this phase."),
            _f("success_criteria", "mapping", "inherited", "always", "Phase-specific success criteria (`expected_image` required on clean phases before later phases)."),
            _f("boot_cycles", "int (>= 1)", "inherited", "always", "Boot cycle count override for this phase."),
            _f("boot_cycle_hook", "string | mapping", "inherited", "always", "Boot-cycle hook override for this phase."),
            _f("boot_cycle_hook_mutates_state", "bool", "inherited", "always", "Override `boot_cycle_hook_mutates_state` for this phase."),
            _f("boot_cycle_hook_skip_on_terminal_fault", "bool", "inherited", "always", "Override `boot_cycle_hook_skip_on_terminal_fault` for this phase."),
            _f("expected_rollback_at_cycle", "int (>= 2)", "inherited", "always", "Override `expected_rollback_at_cycle` for this phase."),
            _f("fault_injection", "bool", "`true`", "always", "Set `false` for clean setup phases that precede a faulted phase."),
            _f("fault_types", "list<string>", "inherited", "always", "Phase-specific fault types."),
        ),
    ),
    SectionSpec(
        section_id="boundary_campaigns[]",
        path="boundary_campaigns[]",
        title="`boundary_campaigns[]`",
        fields=(
            _f("name", "string", "required", "`evaluation_mode: execute` + `update_sequence`", "Campaign identifier."),
            _f("parameter", "string", "required", "always", "Parameter name varied across boundary candidates."),
            _f("type", "string", "required", "always", "Parameter kind (`uint`, `int`, `capacity`, etc.)."),
            _f("width_bits", "int", "required for integer types", "always", "Bit width of the integer parameter (e.g. `16`, `32`, `64`)."),
            _f("capacity", "mapping `{storage_bytes, element_bytes}`", "required for capacity type", "always", "Storage and element byte sizes deriving capacity boundary values."),
            _f("values", "list<string | int>", "required", "always", "Candidate boundary selectors (e.g. `zero`, `one`, `max_minus_one`, `max`, `wrap`)."),
            _f("setup_environment", "mapping<string, string>", "`{}`", "always", "Environment variables passed to setup hooks."),
            _f("follow_up", "mapping `{parameter_value, expect}`", "none", "always", "Follow-up phase candidate relation (e.g. `next`, `previous`, `same`) and expected outcome."),
        ),
    ),
    SectionSpec(
        section_id="boundary_campaigns[].follow_up",
        path="boundary_campaigns[].follow_up",
        title="`boundary_campaigns[].follow_up`",
        fields=(
            _f("parameter_value", "string | int", "required", "always", "Follow-up value selector (`next`, `previous`, `same`, or explicit integer)."),
            _f("expect", "string", "required", "always", "Expected follow-up result (`accept`, `reject`, etc.)."),
        ),
    ),
    SectionSpec(
        section_id="terminal_error_paths[]",
        path="terminal_error_paths[]",
        title="`terminal_error_paths[]`",
        fields=(
            _f("name", "string", "required", "always", "Terminal error path name."),
            _f("handler_symbols", "list<string>", "`[]`", "always", "Symbols representing terminal error handlers."),
            _f("containing_symbols", "list<string>", "`[]`", "always", "Calling/containing function symbols scoped to this path."),
            _f("forbidden_sink_symbols", "list<string>", "`[]`", "always", "Symbols that must never be reached after entering the error path."),
            _f("expected_control", "string", "none", "always", "Expected control behavior (`halt`, `reset`, `reject`)."),
            _f("required_failure_marker", "mapping", "none", "always", "Memory marker `{address, expected_value, mask, op}` required on failure."),
            _f("observation_window", "int | float", "none", "always", "Window over which escape to forbidden sinks is observed."),
        ),
    ),
    SectionSpec(
        section_id="terminal_error_paths[].required_failure_marker",
        path="terminal_error_paths[].required_failure_marker",
        title="`terminal_error_paths[].required_failure_marker`",
        fields=(
            _f("address", "int (address)", "required", "always", "Marker address."),
            _f("expected_value", "int", "required", "always", "Expected marker value."),
            _f("mask", "int", "none", "always", "Optional bitmask."),
            _f("op", "string", "`eq`", "always", "Comparison operator (`eq`, `ne`, etc.)."),
        ),
    ),
    SectionSpec(
        section_id="multi_component",
        path="multi_component",
        title="`multi_component`",
        fields=(
            _f("components", "list<mapping>", "required", "always", "List of component sub-profiles in the multi-component system."),
            _f("fault_matrix", "string", "`independent`", "always", "Fault pairing matrix across components (`independent` or `cross_product`)."),
        ),
    ),
    SectionSpec(
        section_id="multi_component.components[]",
        path="multi_component.components[]",
        title="`multi_component.components[]`",
        fields=(
            _f("name", "string", "required", "always", "Unique component identifier."),
            _f("platform", "string (path)", "required", "always", "Path to this component's `.repl` platform file."),
            _f("bootloader", "mapping", "required", "always", "Component bootloader ELF and entry point."),
            _f("memory", "mapping", "required", "always", "Component SRAM and slot map."),
            _f("images", "mapping<slot, path>", "`{}`", "always", "Component firmware binaries."),
            _f("pre_boot_state", "list<mapping>", "`[]`", "always", "Component pre-boot memory writes."),
            _f("setup_script", "string (path)", "none", "always", "Component setup hook."),
            _f("extra_peripherals", "list<path>", "`[]`", "always", "Component extra C# peripherals."),
            _f("success_criteria", "mapping", "required", "always", "Component success criteria."),
            _f("fault_sweep", "mapping", "inherited", "always", "Optional component-specific fault sweep overrides."),
            _f("flash_backend", "string", "inherited from parent `flash_backend`", "required on fault-backend platforms", "Component fault-injection peripheral name; overrides the parent's `flash_backend` when the component uses a different platform."),
        ),
    ),
    SectionSpec(
        section_id="invariant_config",
        path="invariant_config",
        title="`invariant_config`",
        fields=(
            _f("semantic_state_stage", "string", "`final`", "with `state_probe`", "Semantic state invariants evaluate: `final` (the state after recovery) or `fault_snapshot` (the state probed at the fault, before recovery)."),
            _f("stimulus_completion", "mapping", "`{}`", "with `stimulus_completion` invariant", "Stimulus completion gate configuration."),
            _f("success_implies_effect", "list<mapping>", "required when `success_implies_effect` listed", "always", "Contracts linking function return values to persistent effects."),
            _f("state_relations", "list<mapping>", "required when `state_relations` listed", "always", "Relational predicates across semantic state paths."),
            _f("transaction_state_isolation", "mapping", "required when `transaction_state_isolation` listed", "always", "Phases and state paths that must stay isolated across transactions."),
            _f("reference_state_atomicity", "mapping", "required when `reference_state_atomicity` listed", "always", "Allowed clean/baseline/tolerated state sets for atomic updates."),
            _f("persistent_state_fail_closed", "mapping", "required when `persistent_state_fail_closed` listed", "always", "Fail-closed semantic state assertions on rejected updates."),
            _f("atomic_state_groups", "list<mapping>", "required when `atomic_state_groups` listed", "always", "Groups of state paths that must transition atomically together."),
            _f("monotonic_state_fields", "list | mapping", "required when `monotonic_state_fields` listed", "always", "Monotonic counter/version state paths and direction (`nondecreasing` / `nonincreasing`)."),
            _f("zephyr_fcb_durability", "mapping", "none", "with `zephyr_fcb_durability` invariant", "Configuration for Zephyr FCB durability invariant."),
        ),
    ),
    SectionSpec(
        section_id="invariant_config.atomic_state_groups[]",
        path="invariant_config.atomic_state_groups[]",
        title="`invariant_config.atomic_state_groups[]`",
        fields=(
            _f("name", "string", "optional label", "always", "Group identifier."),
            _f("members", "list<mapping>", "required (>= 2 members)", "always", "Member state paths with `{path, before, after}` values."),
        ),
    ),
    SectionSpec(
        section_id="invariant_config.atomic_state_groups[].members[]",
        path="invariant_config.atomic_state_groups[].members[]",
        title="`invariant_config.atomic_state_groups[].members[]`",
        fields=(
            _f("path", "string", "required", "always", "Dotted semantic state path."),
            _f("before", "any", "required", "always", "Pre-update value."),
            _f("after", "any", "required", "always", "Post-update value."),
        ),
    ),
    SectionSpec(
        section_id="invariant_config.monotonic_state_fields",
        path="invariant_config.monotonic_state_fields",
        title="`invariant_config.monotonic_state_fields`",
        fields=(
            _f("paths", "list<string | mapping>", "required", "always", "State paths (or `{path, direction}` entries) checked for monotonicity.", aliases=("fields",)),
            _f("direction", "string", "`nondecreasing`", "always", "Default direction (`nondecreasing` or `nonincreasing`)."),
        ),
    ),
    SectionSpec(
        section_id="invariant_config.monotonic_state_fields.paths[]",
        path="invariant_config.monotonic_state_fields.paths[]",
        title="`invariant_config.monotonic_state_fields.paths[]` (mapping form)",
        fields=(
            _f("path", "string", "required", "always", "Dotted semantic state path."),
            _f("direction", "string", "inherited", "always", "Per-path direction (`nondecreasing` or `nonincreasing`)."),
        ),
    ),
    SectionSpec(
        section_id="invariant_config.transaction_state_isolation",
        path="invariant_config.transaction_state_isolation",
        title="`invariant_config.transaction_state_isolation`",
        fields=(
            _f("reset_phases", "list<string>", "required", "always", "Phase names that reset or clear transaction state.", aliases=("clear_phases",)),
            _f("paths", "list<string>", "required", "always", "Semantic state paths checked for isolation.", aliases=("fields",)),
        ),
    ),
    SectionSpec(
        section_id="stimulus",
        path="stimulus / fault_sweep.stimulus / invariant_config.stimulus_completion",
        title="`stimulus` / `fault_sweep.stimulus` / `invariant_config.stimulus_completion`",
        fields=(
            _f("require_completion", "bool", "`false`", "`stimulus` / `fault_sweep.stimulus` only", "Require scripted stimulus exchanges to complete before boot finishes."),
            _f("require_on_control", "bool", "`true` when completion required", "always", "Enforce stimulus completion on control boots."),
            _f("require_on_clean_phases", "bool", "`true` when completion required", "always", "Enforce stimulus completion on clean `update_sequence` phases."),
            _f("require_on_faulted", "bool", "`true`", "always", "Enforce stimulus completion on faulted runs."),
            _f("require_stimulus_present", "bool | mapping", "`false`", "always", "Require stimulus metadata to be present on evaluated runs."),
            _f("require_exchanges", "list<string>", "`[]`", "always", "Specific exchange labels that must complete."),
            _f("scopes", "list<string>", "none", "always", "Boot scopes to evaluate (`control`, `clean_phases`, `faulted`)."),
            _f("only_on_success_boots", "bool", "`false`", "always", "Evaluate completion only on boots whose outcome is `success`."),
            _f("ignore_boot_outcomes", "list<string>", "`[]`", "always", "Boot outcomes exempt from stimulus completion failures."),
        ),
    ),
    SectionSpec(
        section_id="stimulus_frames[]",
        path="stimulus_frames[]",
        title="`stimulus_frames[]`",
        fields=(
            _f("peripheral", "string", "required", "always", "Target Renode peripheral name (e.g. `sysbus.usart1`)."),
            _f("boot_index", "int (>= 0)", "`0`", "always", "Zero-based boot index on which frames are injected."),
            _f("frames", "list<string | mapping>", "required", "always", "Ordered frame payloads delivered to `peripheral`."),
            _f("idle_symbol", "string", "none", "always", "ELF idle-loop symbol triggering frame delivery."),
            _f("quiet_gap", "int (>= 1)", "`1`", "always", "Idle iterations waited between consecutive frames."),
            _f("not_before_tick", "int (>= 0)", "none", "with `stimulus_tick_counter_symbol`", "Minimum firmware tick value before delivering frames."),
            _f("handoff", "mapping", "none", "with `stimulus_scheduler_state_symbol`", "Scheduler handoff trigger configuration."),
            _f("delivery", "string", "`idle`", "always", "What releases each frame once the frame before it is handled: `idle` (idle hook, idle line and `quiet_gap`), `back_to_back` (as soon as the previous frame is sent), or `during_operation` (a memory operation is observed)."),
            _f("operation_symbol", "string", "none", "with `delivery: during_operation`", "ELF symbol whose execution marks a memory operation in progress. Without it the idle hook polls the memory backend's busy state."),
            _f("after_operations", "int (>= 0)", "`0`", "with `operation_symbol`", "Hits of `operation_symbol` to let pass before the frame is sent."),
        ),
    ),
    SectionSpec(
        section_id="known_findings[]",
        path="known_findings.<name> / known_findings[]",
        title="`known_findings`",
        fields=(
            _f("name", "string", "mapping key or required", "always", "Known-finding class identifier."),
            _f("finding_codes", "list<string> | mapping", "`[]`", "always", "Legacy any-overlap finding codes (combined with legacy `failed_checks` and `failed_memory_checks` as one OR test; use `exactly_*` / `none_*` or `{exact, none}` to require each dimension independently), with aliases `exactly_finding_codes` / `exact_finding_codes` / `finding_codes_exact` and `none_finding_codes` / `excluded_finding_codes` / `finding_codes_none`.", aliases=("exactly_finding_codes", "exact_finding_codes", "finding_codes_exact", "none_finding_codes", "excluded_finding_codes", "finding_codes_none")),
            _f("fault_class", "string | list<string>", "`[]`", "always", "Matching fault class(es).", aliases=("fault_classes",)),
            _f("failed_checks", "list<string>", "`[]`", "always", "Legacy any-overlap non-memory failed check labels (excludes `kind: memory_check`; forms one OR test together with legacy `finding_codes` and `failed_memory_checks`), with `exactly_*` and `none_*` variants for independent AND matching.", aliases=("exactly_failed_checks", "exact_failed_checks", "failed_checks_exact", "failed_checks_exactly", "none_failed_checks", "excluded_failed_checks", "failed_checks_none")),
            _f("failed_memory_checks", "list<string>", "`[]`", "always", "Legacy any-overlap failed `memory_checks` labels (forms one OR test together with legacy `finding_codes` and `failed_checks`), with `exactly_*` and `none_*` variants for independent AND matching.", aliases=("exactly_failed_memory_checks", "exact_failed_memory_checks", "failed_memory_checks_exact", "failed_memory_checks_exactly", "none_failed_memory_checks", "excluded_failed_memory_checks", "failed_memory_checks_none")),
            _f("cut_index_ranges", "list<mapping>", "`[]`", "always", "Cut-index ranges matching single-fault cuts.", aliases=("cut_index_range", "cut_ranges", "cut_indices")),
            _f("cut_chain", "mapping", "none", "always", "Chain matcher (`length`, `positions` with `indices`/`position`/`cut_ranges`, `stable_chain_ids`).", aliases=("cut_chain_matcher", "chain_matcher", "chain_cuts", "chain_length", "cut_chain_length", "stable_chain_ids", "chain_ids", "stable_chain_keys", "corpus_entry_ids")),
            _f("paths_after_cut", "mapping", "none", "always", "Semantic state path changes (`unchanged`, `lost`, `changed`) after the first cut.", aliases=("paths_after_repeat", "paths", "unchanged_paths", "lost_paths", "changed_paths")),
            _f("written_path_values", "mapping", "none", "always", "Expected written values by stage (`after_cut`, `after_repeat`).", aliases=("written_values", "stage_written_values")),
            _f("boot_outcomes", "list<string> | mapping", "none", "always", "Matching per-cycle boot outcomes.", aliases=("cycle_boot_outcomes", "cycle_outcomes")),
        ),
    ),
    SectionSpec(
        section_id="semantic_assertions",
        path="semantic_assertions",
        title="`semantic_assertions`",
        fields=(
            _f("control", "mapping<path, any>", "`{}`", "with `state_probe`", "Assertions evaluated on clean control boots."),
            _f("faulted", "mapping<path, any>", "`{}`", "with `state_probe`", "Assertions evaluated on faulted boots."),
            _f("always", "mapping<path, any>", "`{}`", "with `state_probe`", "Assertions evaluated on every boot."),
            _f("phases", "mapping<phase, mapping>", "`{}`", "with `update_sequence`", "Per-phase semantic state assertions."),
            _f("allowed_keys_under", "mapping<prefix, list<string>>", "`{}`", "with `state_probe`", "Whitelist of allowed sub-keys under a dotted state prefix.", aliases=("forbidden_prefix_except",)),
        ),
    ),
    SectionSpec(
        section_id="authorization_review",
        path="authorization_review",
        title="`authorization_review`",
        fields=(
            _f("scalars", "mapping<name, mapping>", "`{}`", "always", "Named scalar fields reviewed/authorized (`path`, `type`, `review`, `authorization`, `width_bits`, `encoding`, `max_encoded_bytes`, `max_bytes`, `max_chars`, `enum_values`)."),
            _f("collections", "mapping<name, mapping>", "`{}`", "always", "Named collection fields (`path`, `max_items`, `review`, `authorization`, `normalization`, `item_scalars`)."),
            _f("digests", "mapping<name, mapping>", "`{}`", "always", "Named SHA-256 digests (`algorithm`, `covers`)."),
            _f("events", "mapping<name, mapping>", "required", "always", "Protocol events (`kind`, `produces`, `reviews`, `requires`, `digest`)."),
            _f("sequences", "list<mapping>", "required", "always", "Ordered event sequences (`name`, `events`) analyzed for review/authorization gaps."),
        ),
    ),
    SectionSpec(
        section_id="authorization_review.scalars.*",
        path="authorization_review.scalars.<name>",
        title="`authorization_review.scalars.<name>` / `.item_scalars.<name>`",
        fields=(
            _f("path", "string", "scalar name", "top-level scalars only", "Dotted logical path of the field."),
            _f("type", "string", "required", "always", "Scalar type (`uint`, `int`, `bool`, `string`, `bytes`, `enum`)."),
            _f("review", "string", "`required`", "always", "Review requirement (`required`)."),
            _f("authorization", "string", "none", "top-level scalars only", "Set `required` if authorization must bind this scalar."),
            _f("width_bits", "int", "`128`", "`type: uint|int`", "Integer bit width (`8`, `16`, `32`, `64`, `128`)."),
            _f("encoding", "string", "required for `uint`/`int`", "`type: uint|int`", "Wire encoding (`big_endian_fixed`, `little_endian_fixed`, `varint`)."),
            _f("max_encoded_bytes", "int (> 0)", "`32`", "`encoding: varint`", "Maximum encoded varint byte length."),
            _f("max_bytes", "int (> 0)", "default cap", "`type: bytes`", "Maximum byte-string length."),
            _f("max_chars", "int (> 0)", "default cap", "`type: string`", "Maximum character length."),
            _f("enum_values", "list<string>", "required for `enum`", "`type: enum`", "Allowed non-empty enum string values."),
        ),
    ),
    SectionSpec(
        section_id="authorization_review.collections.*",
        path="authorization_review.collections.<name>",
        title="`authorization_review.collections.<name>`",
        fields=(
            _f("path", "string", "required", "always", "Dotted logical path of the collection."),
            _f("max_items", "int (> 0)", "default cap", "always", "Maximum allowed collection items."),
            _f("review", "string", "`required`", "always", "Review requirement (`required`)."),
            _f("authorization", "string", "none", "always", "Set `required` if authorization must bind the collection."),
            _f("normalization", "string", "none", "always", "Optional normalization mode (`ordered`)."),
            _f("item_scalars", "mapping<name, mapping>", "required", "always", "Scalar schema for each item in the collection."),
        ),
    ),
    SectionSpec(
        section_id="authorization_review.digests.*",
        path="authorization_review.digests.<name>",
        title="`authorization_review.digests.<name>`",
        fields=(
            _f("algorithm", "string", "required (`sha256`)", "always", "Digest algorithm."),
            _f("covers", "list<string>", "required", "always", "Scalar and collection names covered by the digest."),
        ),
    ),
    SectionSpec(
        section_id="authorization_review.events.*",
        path="authorization_review.events.<name>",
        title="`authorization_review.events.<name>`",
        fields=(
            _f("kind", "string", "required", "always", "Event kind (`parse`, `user_review`, `digest`, `signature`, `authorization`)."),
            _f("produces", "list<string>", "`[]`", "`kind: parse`", "Fields produced by parsing."),
            _f("reviews", "list<string>", "`[]`", "`kind: user_review`", "Fields reviewed by the user."),
            _f("requires", "list<string>", "`[]`", "`kind: authorization`", "Fields required for authorization."),
            _f("digest", "string", "none", "`kind: digest|signature`", "Digest name computed or signed by this event."),
        ),
    ),
    SectionSpec(
        section_id="update_protocol",
        path="update_protocol",
        title="`update_protocol`",
        fields=(
            _f("metadata", "mapping", "`{}`", "always", "Protocol metadata attributes."),
            _f("content", "mapping<name, mapping>", "`{}`", "always", "Named update content items (`semantic`, `size`)."),
            _f("destinations", "mapping<name, mapping>", "`{}`", "always", "Named target storage destinations (`role`, `require_modeled_content`)."),
            _f("content_bindings", "list<mapping>", "`[]`", "always", "Parent-to-child authenticity bindings (`authenticated_parent`, `child`, `method`)."),
            _f("events", "mapping<name, mapping>", "`{}`", "always", "Named protocol step definitions."),
            _f("bindings", "list<mapping>", "`[]`", "always", "Field authentication bindings (`fields`, `before`, `required`)."),
            _f("sequences", "list<mapping>", "`[]`", "always", "Ordered event sequences (`name`, `events`) checked against policy."),
            _f("required_policies", "list<string>", "`[]`", "always", "Security policies enforced on `sequences`."),
        ),
    ),
    SectionSpec(
        section_id="persistent_state_layout",
        path="persistent_state_layout",
        title="`persistent_state_layout`",
        fields=(
            _f("erase_regions", "list<mapping>", "`[]`", "always", "Erase regions (`base`, `size`, `sector_size`/`erase_size`, `name`)."),
            _f("fields", "list<mapping>", "`[]`", "always", "Persistent security-state fields (`name`, `address`/`base`, `size`, `role`, `parent`)."),
        ),
    ),
)


_SECTION_BY_ID: Dict[str, SectionSpec] = {s.section_id: s for s in PROFILE_SECTIONS}


def get_section(section_id: str) -> SectionSpec:
    """Return the ``SectionSpec`` for ``section_id``."""
    try:
        return _SECTION_BY_ID[section_id]
    except KeyError as exc:
        raise KeyError(f"Unknown profile schema section: {section_id!r}") from exc


def strict_keys(section_id: str) -> FrozenSet[str]:
    """Return the frozenset of keys permitted in strict/default validation for ``section_id``."""
    return get_section(section_id).strict_key_set()


def raw_reader_paths(reader_name: str) -> Tuple[Tuple[Optional[str], Tuple[str, ...]], ...]:
    """Return ``((parent_section_or_None, (key, ...)), ...)`` for a raw YAML reader.

    For example, ``raw_reader_paths("export_repro")`` returns::

        (
            (None, ("license", "license_spdx")),
            ("bootloader", ("license", "license_spdx")),
            ("target_source", ("license", "license_spdx")),
        )
    """
    result: List[Tuple[Optional[str], Tuple[str, ...]]] = []
    for section in PROFILE_SECTIONS:
        keys: List[str] = []
        for field in section.fields:
            if field.raw_reader == reader_name:
                keys.append(field.name)
                keys.extend(field.aliases)
        if keys:
            parent = None if section.section_id == "profile" else section.section_id
            result.append((parent, tuple(keys)))
    return tuple(result)


# ---------------------------------------------------------------------------
# Dotted-path resolution for documentation linting
# ---------------------------------------------------------------------------

# Sections whose direct child keys are user-chosen identifiers (slot names,
# peripheral names, finding names, semantic paths, etc.).
DYNAMIC_CHILD_PREFIXES: FrozenSet[str] = frozenset({
    "images",
    "setup_args",
    "machine_properties",
    "peripheral_properties",
    "memory.slots",
    "success_criteria.boot_register_values",
    "success_criteria_overrides",
    "expect.points",
    "state_probe.config",
    "semantic_assertions.control",
    "semantic_assertions.faulted",
    "semantic_assertions.always",
    "semantic_assertions.phases",
    "semantic_assertions.allowed_keys_under",
    "known_findings",
    "fault_sweep.mram_torn_word_overrides",
    "fault_sweep.torn_word_overrides",
    "update_sequence.setup_args",
    "update_sequence.images",
    "boundary_campaigns.setup_environment",
    "invariant_config.reference_state_atomicity",
    "invariant_config.state_relations",
    "invariant_config.success_implies_effect",
    "invariant_config.persistent_state_fail_closed",
    "invariant_config.zephyr_fcb_durability",
    "update_protocol.metadata",
    "update_protocol.content",
    "update_protocol.destinations",
    "update_protocol.events",
    "authorization_review.scalars",
    "authorization_review.collections",
    "authorization_review.digests",
    "authorization_review.events",
})


def _normalize_schema_prefix(section_id: str) -> str:
    if section_id == "profile":
        return ""
    return section_id.replace("[]", "").replace(".*", "")


def _build_known_paths() -> Tuple[FrozenSet[str], FrozenSet[str]]:
    """Build (exact_dotted_paths, known_section_roots) for docs linting."""
    exact: set[str] = set()
    roots: set[str] = set()

    # Map every section's normalized path and relative suffixes.
    section_paths: Dict[str, Tuple[str, ...]] = {}
    for section in PROFILE_SECTIONS:
        norm = _normalize_schema_prefix(section.section_id)
        if not norm:
            section_paths[section.section_id] = ("",)
            continue
        parts = norm.split(".")
        # Allow both full path and any non-trivial suffix starting from a nested section
        # (e.g. "fault_sweep.read_fault_config" and "read_fault_config",
        # "fault_sweep.phase2_fault.state_search" and "state_search" / "phase2_fault.state_search").
        variants: List[str] = [norm]
        for idx in range(1, len(parts)):
            suffix = ".".join(parts[idx:])
            variants.append(suffix)
        section_paths[section.section_id] = tuple(dict.fromkeys(variants))
        for variant in variants:
            exact.add(variant)
            first = variant.split(".", 1)[0]
            if first not in ("profile",):
                roots.add(first)

    for section in PROFILE_SECTIONS:
        prefixes = section_paths[section.section_id]
        for field in section.fields:
            names = (field.name,) + tuple(field.aliases)
            for name in names:
                for prefix in prefixes:
                    full = f"{prefix}.{name}" if prefix else name
                    exact.add(full)
                    if section.section_id == "profile":
                        # Only container sections are lint roots (avoid matching
                        # filenames or C symbols for scalar top-level keys).
                        if any(
                            token in field.type
                            for token in ("mapping", "list")
                        ) or field.name in (
                            "bootloader",
                            "memory",
                            "success_criteria",
                            "fault_sweep",
                            "expect",
                            "target_source",
                            "update_trigger",
                            "setup_script",
                            "state_probe",
                            "state_fuzzer",
                            "security_policy",
                            "update_protocol",
                            "authorization_review",
                            "persistent_state_layout",
                            "multi_component",
                            "invariant_config",
                            "known_findings",
                            "semantic_assertions",
                            "stimulus",
                            "nvs_region",
                            "bootloader_region",
                            "residual_image",
                        ):
                            roots.add(name)

    # Extra known sub-key paths for dynamic/semi-structured nested shapes that
    # are valid profile keys in docs.
    extra_exact = {
        # write_order_constraints[].first / .then
        "write_order_constraints.first.start",
        "write_order_constraints.first.size",
        "write_order_constraints.then.start",
        "write_order_constraints.then.size",
        # boundary_campaigns[].capacity
        "boundary_campaigns.capacity.storage_bytes",
        "boundary_campaigns.capacity.element_bytes",
        # update_protocol sub-objects
        "update_protocol.content_bindings.authenticated_parent",
        "update_protocol.content_bindings.child",
        "update_protocol.content_bindings.method",
        "update_protocol.bindings.fields",
        "update_protocol.bindings.before",
        "update_protocol.bindings.required",
        "update_protocol.sequences.name",
        "update_protocol.sequences.events",
        # authorization_review sub-objects
        "authorization_review.sequences.name",
        "authorization_review.sequences.events",
        # persistent_state_layout sub-objects
        "persistent_state_layout.fields.name",
        "persistent_state_layout.fields.address",
        "persistent_state_layout.fields.base",
        "persistent_state_layout.fields.size",
        "persistent_state_layout.fields.role",
        "persistent_state_layout.fields.parent",
        "persistent_state_layout.erase_regions.base",
        "persistent_state_layout.erase_regions.size",
        "persistent_state_layout.erase_regions.sector_size",
        "persistent_state_layout.erase_regions.erase_size",
        "persistent_state_layout.erase_regions.name",
        # stimulus_frames[].handoff
        "stimulus_frames.handoff",
        # phase2_fault.pairs/chains runner aliases
        "phase2_fault.pairs.fault_points_csv",
        "phase2_fault.pairs.FAULT_POINTS_CSV",
        "phase2_fault.pairs.fault_type_csv",
        "phase2_fault.pairs.FAULT_TYPE_CSV",
        "fault_sweep.phase2_fault.pairs.fault_points_csv",
        "fault_sweep.phase2_fault.pairs.FAULT_POINTS_CSV",
        "fault_sweep.phase2_fault.pairs.fault_type_csv",
        "fault_sweep.phase2_fault.pairs.FAULT_TYPE_CSV",
        # known_findings structured matchers
        "known_findings.finding_codes.any",
        "known_findings.finding_codes.exact",
        "known_findings.finding_codes.exactly",
        "known_findings.finding_codes.none",
        "known_findings.cut_chain.length",
        "known_findings.cut_chain.positions",
        "known_findings.cut_chain.stable_chain_ids",
        "known_findings.cut_chain.replay_positions",
        "known_findings.cut_chain.cut_ranges",
        "known_findings.cut_chain.indices",
        "known_findings.cut_chain.position",
        "known_findings.paths_after_cut.unchanged",
        "known_findings.paths_after_cut.lost",
        "known_findings.paths_after_cut.changed",
        "known_findings.paths_after_repeat.unchanged",
        "known_findings.paths_after_repeat.lost",
        "known_findings.paths_after_repeat.changed",
        "known_findings.written_path_values.after_cut",
        "known_findings.written_path_values.after_repeat",
        # fault_sweep.heuristic.critical_regions[]
        "fault_sweep.heuristic.critical_regions.start",
        "fault_sweep.heuristic.critical_regions.end",
        "fault_sweep.heuristic.critical_regions.symbol",
        "heuristic.critical_regions.start",
        "heuristic.critical_regions.end",
        "heuristic.critical_regions.symbol",
        # top-level bootloader_region
        "bootloader_region.base",
        "bootloader_region.size",
        # state_search.recovery_coverage (mirrors fault_sweep.recovery_coverage)
        *(
            f"state_search.recovery_coverage.{field.name}"
            for field in get_section("fault_sweep.recovery_coverage").fields
        ),
        *(
            f"phase2_fault.state_search.recovery_coverage.{field.name}"
            for field in get_section("fault_sweep.recovery_coverage").fields
        ),
        *(
            f"fault_sweep.phase2_fault.state_search.recovery_coverage.{field.name}"
            for field in get_section("fault_sweep.recovery_coverage").fields
        ),
        # fault_sweep.stimulus (mirrors stimulus section)
        *(
            f"fault_sweep.stimulus.{field.name}"
            for field in get_section("stimulus").fields
        ),
        # invariant_config.stimulus_completion (mirrors stimulus without require_completion)
        *(
            f"invariant_config.stimulus_completion.{field.name}"
            for field in get_section("stimulus").fields
            if field.name != "require_completion"
        ),
        *(
            f"stimulus_completion.{field.name}"
            for field in get_section("stimulus").fields
            if field.name != "require_completion"
        ),
        # multi_component.components[].<nested>
        *(
            f"multi_component.components.{path}"
            for path in list(exact)
            if path.startswith(
                (
                    "bootloader.",
                    "memory.",
                    "success_criteria.",
                    "fault_sweep.",
                    "pre_boot_state.",
                )
            )
        ),
        # update_sequence[].<nested>
        *(
            f"update_sequence.{path}"
            for path in list(exact)
            if path.startswith(
                (
                    "success_criteria.",
                    "pre_boot_state.",
                    "setup_script.",
                    "stimulus_frames.",
                    "boot_cycle_hook.",
                )
            )
        ),
        # initial_states[].<nested>
        *(
            f"initial_states.{path}"
            for path in list(exact)
            if path.startswith(("expect.", "pre_boot_state.", "update_trigger."))
        ),
        # workers mapping keys
        "fault_sweep.workers.mode",
        "fault_sweep.workers.max_workers",
        "fault_sweep.workers.memory_headroom",
        "fault_sweep.workers.growth_factor",
        "state_search.workers.mode",
        "state_search.workers.max_workers",
        "state_search.workers.memory_headroom",
        "state_search.workers.growth_factor",
        "workers.mode",
        "workers.max_workers",
        "workers.memory_headroom",
        "workers.growth_factor",
    }
    exact.update(extra_exact)
    # Remove single-word generic suffixes that collide with non-profile prose
    # (e.g. "fields.x", "pairs.x", "trigger.x", "range.x", "components.x", "corpus.x"
    # is fine, keep specific profile section names as lint roots).
    roots -= {
        "sram",
        "slots",
        "fields",
        "pairs",
        "trigger",
        "range",
        "endpoint",
        "barriers",
        "components",
        "follow_up",
        "scalars",
        "collections",
        "digests",
        "events",
        "sequences",
        "address_ranges",
        "target_regions",
        "target_addresses",
        "critical_regions",
        "probe_functions",
        "post_confirm_assertions",
        "required_failure_marker",
        "members",
        "paths",
        "erase_regions",
        "postmortem_partitions",
        "volatile_regions",
        "retained_regions",
        "persistent_ranges",
        "trace_address_map",
    }
    return frozenset(exact), frozenset(roots)


KNOWN_DOTTED_PATHS, LINT_ROOT_SECTIONS = _build_known_paths()


def _normalize_dotted_candidate(token: str) -> str:
    """Normalize index/wildcard notations such as ``[]``, ``[0]``, ``<name>``, ``*``."""
    parts: List[str] = []
    for raw_part in token.split("."):
        part = raw_part.strip()
        if not part:
            continue
        # Strip trailing list brackets: foo[], foo[0], foo[i]
        bracket = part.find("[")
        if bracket != -1:
            part = part[:bracket]
        if part:
            parts.append(part)
    return ".".join(parts)


def is_valid_dotted_profile_key(token: str) -> bool:
    """Return True if ``token`` matches a valid profile key path in the schema."""
    normalized = _normalize_dotted_candidate(token)
    if not normalized:
        return False
    if normalized in KNOWN_DOTTED_PATHS:
        return True

    parts = normalized.split(".")
    # Handle dynamic user-keyed mappings such as memory.slots.<slot>.base,
    # known_findings.<name>.failed_checks, multi_component.<comp>.flash_backend, etc.
    for prefix in DYNAMIC_CHILD_PREFIXES:
        p_parts = prefix.split(".")
        if len(parts) > len(p_parts) and parts[: len(p_parts)] == p_parts:
            # If this dynamic mapping has structured sub-fields, check them!
            if prefix == "memory.slots":
                if len(parts) == len(p_parts) + 1:
                    return True
                rem = ".".join(parts[len(p_parts) + 1 :])
                return f"memory.slots.{rem}" in KNOWN_DOTTED_PATHS
            if prefix == "success_criteria_overrides":
                if len(parts) == len(p_parts) + 1:
                    return True
                rem = ".".join(parts[len(p_parts) + 1 :])
                return f"success_criteria_overrides.{rem}" in KNOWN_DOTTED_PATHS
            if prefix == "known_findings":
                if len(parts) == len(p_parts) + 1:
                    return True
                rem = ".".join(parts[len(p_parts) + 1 :])
                # Either a known_findings field or user path under paths_after_*/written_path_values
                if f"known_findings.{rem}" in KNOWN_DOTTED_PATHS:
                    return True
                first_sub = parts[len(p_parts) + 1]
                if first_sub in (
                    "paths_after_cut",
                    "paths_after_repeat",
                    "paths",
                    "written_path_values",
                    "written_values",
                    "stage_written_values",
                    "cut_chain",
                    "finding_codes",
                ):
                    return True
                return False
            if prefix in ("authorization_review.scalars", "authorization_review.collections",
                          "authorization_review.digests", "authorization_review.events"):
                if len(parts) == len(p_parts) + 1:
                    return True
                rem = ".".join(parts[len(p_parts) + 1 :])
                if f"{prefix}.{rem}" in KNOWN_DOTTED_PATHS:
                    return True
                if prefix == "authorization_review.collections" and parts[len(p_parts) + 1] == "item_scalars":
                    if len(parts) <= len(p_parts) + 3:
                        return True
                    sub_rem = ".".join(parts[len(p_parts) + 3 :])
                    return f"authorization_review.scalars.{sub_rem}" in KNOWN_DOTTED_PATHS
                return False
            return True

    # Also allow suffix-form dynamic prefixes (e.g. slots.<slot>.base,
    # components.<name>.flash_backend, multi_component.<comp>.flash_backend)
    if len(parts) >= 3 and parts[0] == "multi_component" and parts[1] != "components":
        rem = ".".join(parts[2:])
        if f"multi_component.components.{rem}" in KNOWN_DOTTED_PATHS:
            return True
    if len(parts) >= 2 and parts[0] == "memory" and parts[1] == "slots":
        return True
    return False
